// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bata94/northstar/acl"
	"github.com/bata94/northstar/api"
	"github.com/bata94/northstar/cache"
	"github.com/bata94/northstar/config"
	"github.com/bata94/northstar/dhcp"
	"github.com/bata94/northstar/filter"
	"github.com/bata94/northstar/hooks"
	"github.com/bata94/northstar/log"
	"github.com/bata94/northstar/metrics"
	"github.com/bata94/northstar/node"
	"github.com/bata94/northstar/resolver"
	"github.com/bata94/northstar/tls"
	"github.com/bata94/northstar/tracing"
	"github.com/bata94/northstar/upstream"
	"github.com/bata94/northstar/zone"
	"go.opentelemetry.io/otel/trace"
)

var Version = "dev"

func main() {
	if len(os.Args) > 1 && os.Args[1] == "check-config" {
		os.Exit(config.ValidateAndExit())
	}

	cfgPath, isTOML := config.ResolveConfigPath()

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(1)
	}

	if _, err := os.Stat(cfgPath); os.IsNotExist(err) {
		if isTOML {
			if wErr := config.WriteDefaultConfigTOML(cfgPath); wErr != nil {
				slog.Error("Failed to write default TOML config", "error", wErr)
			} else {
				slog.Info("Generated default TOML config file", "path", cfgPath)
			}
		} else {
			if wErr := config.WriteEffectiveConfig(cfgPath, &cfg); wErr != nil {
				slog.Error("Failed to write default config", "error", wErr)
			} else {
				slog.Info("Generated default config file", "path", cfgPath, "mode", cfg.Mode)
			}
		}
	}

	if cfg.TimeZone != "" {
		if loc, err := time.LoadLocation(cfg.TimeZone); err == nil {
			time.Local = loc
		} else {
			panic("invalid timezone: " + err.Error())
		}
	}

	logMode := cfg.LogMode
	if logMode == "" {
		logMode = cfg.Mode
	}
	logLevel := cfg.LogLevel
	if logLevel == "" {
		switch logMode {
		case "dev":
			logLevel = "debug"
		default:
			logLevel = "warn"
		}
	}
	slog.SetDefault(log.New(logLevel, logMode, cfg.LogDir, cfg.LogRetention))
	slog.Warn("starting northstar", "version", Version, "instance_id", node.InstanceID(), "node_name", node.NodeName(cfg.NodeName))

	m := metrics.New()

	tracer, err := tracing.New(tracing.Config{
		Enable:      cfg.Tracing.Enable,
		Endpoint:    cfg.Tracing.Endpoint,
		ServiceName: cfg.Tracing.ServiceName,
		SampleRate:  cfg.Tracing.SampleRate,
		InstanceID:  node.InstanceID(),
		NodeName:    node.NodeName(cfg.NodeName),
	})
	if err != nil {
		slog.Warn("Tracing initialization failed, continuing without tracing", "error", err)
	}
	if tracer != nil {
		resolver.SetTracer(tracer.Tracer())
	}
	defer func() {
		if tracer != nil {
			shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := tracer.Shutdown(shutdownCtx); err != nil {
				slog.Error("Tracing shutdown error", "error", err)
			}
		}
	}()

	var backend cache.Cache
	switch {
	case cfg.CacheAddr != "" && cfg.CacheFile != "":
		slog.Warn("Both CacheAddr and CacheFile set, using Valkey")
		fallthrough
	case cfg.CacheAddr != "":
		b, err := cache.NewValkey(cfg.CacheAddr, cfg.StaleAge, m)
		if err != nil {
			slog.Error("Valkey unreachable, using in-memory cache", "error", err)
			backend = cache.NewMemory(cfg.CacheMaxEntries, m)
		} else {
			slog.Info("Using Valkey cache", "addr", cfg.CacheAddr)
			backend = b
		}
	case cfg.CacheFile != "":
		b, err := cache.NewBbolt(cfg.CacheFile, cfg.StaleAge, m)
		if err != nil {
			slog.Error("Bbolt cache open failed, using in-memory cache", "error", err)
			backend = cache.NewMemory(cfg.CacheMaxEntries, m)
		} else {
			slog.Info("Using bbolt cache", "file", cfg.CacheFile)
			backend = b
		}
	default:
		backend = cache.NewMemory(cfg.CacheMaxEntries, m)
	}
	if cfg.CachePersistPath != "" {
		if mem, ok := backend.(*cache.Memory); ok {
			if err := mem.Load(cfg.CachePersistPath); err != nil {
				slog.Warn("Failed to load persisted cache", "path", cfg.CachePersistPath, "error", err)
			} else {
				slog.Info("Loaded persisted cache", "path", cfg.CachePersistPath, "entries", mem.Len())
			}
		}
	}
	defer backend.Close()

	if cfg.CacheWarmup {
		warmupCtx, warmupCancel := context.WithTimeout(context.Background(), 30*time.Second)
		go func() {
			defer warmupCancel()
			slog.Info("Starting cache warmup...")
			if err := backend.Warmup(warmupCtx, backend); err != nil {
				slog.Error("Cache warmup failed", "error", err)
			} else {
				slog.Info("Cache warmup completed")
			}
		}()
	}

	upstreamGroup, err := upstream.NewGroup(&cfg, m)
	if err != nil {
		slog.Error("Failed to initialize upstream group", "error", err)
		os.Exit(1)
	}
	defer upstreamGroup.Close()

	zoneList, err := parseZones(&cfg)
	if err != nil {
		slog.Error("Failed to parse zones", "error", err)
		os.Exit(1)
	}
	authHook := hooks.NewAuthoritativeHook(zoneList)

	aclRuleset, err := acl.NewRuleSet(cfg.ACLs)
	if err != nil {
		slog.Error("Failed to parse ACLs", "error", err)
		os.Exit(1)
	}
	aclHook := hooks.NewAclHook(aclRuleset)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	clientStats := filter.NewClientStatsCollector(1000)

	var dhcpWatcher *dhcp.Watcher
	if cfg.DHCP.Enabled && cfg.DHCP.LeaseFile != "" {
		dhcpWatcher = dhcp.NewWatcher(cfg.DHCP.LeaseFile, cfg.DHCP.Format, time.Duration(cfg.DHCP.PollInterval)*time.Second)
		if err := dhcpWatcher.Start(ctx.Done()); err != nil {
			slog.Warn("DHCP lease file watcher failed to start", "error", err, "path", cfg.DHCP.LeaseFile)
			dhcpWatcher = nil
		} else {
			slog.Info("DHCP lease file watcher started", "path", cfg.DHCP.LeaseFile, "format", cfg.DHCP.Format)
		}
	}

	blockingHook, hks := buildHooksWithBlocking(ctx, &cfg, backend, m, authHook, aclHook, clientStats, dhcpWatcher)
	blockingPtr := &atomic.Pointer[hooks.BlockingHook]{}
	blockingPtr.Store(blockingHook)
	resolver.SetPipeline(buildPipeline(tracer.Tracer(), hks))

	runtimeCfg := config.NewRuntimeConfig(&cfg)

	if cfg.PrefetchEnable {
		resolver.StartCachePrefetch(ctx, backend, m, &cfg, runtimeCfg, upstreamGroup)
	}

	// applyReload rebuilds all live runtime state from a freshly loaded
	// config: runtime values, upstream group, zones, ACLs, logger, and
	// the hook pipeline. It is shared between the SIGHUP handler and the
	// API /reload endpoint so both paths apply the same changes.
	applyReload := func(newCfg *config.Config) {
		runtimeCfg.ApplyConfig(newCfg)
		if err := upstreamGroup.ReloadConfig(newCfg); err != nil {
			slog.Error("Upstream reload failed", "error", err)
		}
		upstreamGroup.StartHealthChecks(context.Background(), m)
		upstreamGroup.StartSpeedAssessment(context.Background())
		if newZones, err := parseZones(newCfg); err == nil {
			authHook.ReplaceZones(newZones)
		} else {
			slog.Error("Zone reload failed", "error", err)
		}
		if newACLs, err := acl.NewRuleSet(newCfg.ACLs); err == nil {
			aclHook.ReplaceRules(newACLs)
		} else {
			slog.Error("ACL reload failed", "error", err)
		}
		if newLogLevel, ok := runtimeCfg.LogLevel.Load().(string); ok {
			newLogMode, _ := runtimeCfg.LogMode.Load().(string)
			if newLogMode == "" {
				newLogMode = newCfg.Mode
			}
			if newLogLevel == "" {
				switch newLogMode {
				case "dev":
					newLogLevel = "debug"
				default:
					newLogLevel = "warn"
				}
			}
			slog.SetDefault(log.New(newLogLevel, newLogMode, newCfg.LogDir, newCfg.LogRetention))
		}
		newBlocking, newHooks := buildHooksWithBlocking(context.Background(), newCfg, backend, m, authHook, aclHook, clientStats, dhcpWatcher)
		resolver.SetPipeline(buildPipeline(tracer.Tracer(), newHooks))
		// Close the previous blocking hook so its URL blocklist sources
		// stop downloading (they otherwise leak until shutdown).
		if old := blockingPtr.Swap(newBlocking); old != nil && old != newBlocking {
			old.Close()
		}
		slog.Warn("Config reloaded")
	}

	reloadFn := func() (*config.Config, error) {
		newCfg, err := config.Reload()
		if err != nil {
			return nil, err
		}
		applyReload(&newCfg)
		return &newCfg, nil
	}

	sighupCh := make(chan os.Signal, 1)
	signal.Notify(sighupCh, syscall.SIGHUP)

	go func() {
		for range sighupCh {
			slog.Warn("SIGHUP received, reloading config...")
			if _, err := reloadFn(); err != nil {
				slog.Error("Config reload failed", "error", err)
			}
		}
	}()

	if cfg.MetricsEnable {
		metricsAddr := fmt.Sprintf(":%d", cfg.MetricsPort)
		go func() {
			if err := metrics.Serve(ctx, metricsAddr, m, cfg.DebugEnable); err != nil {
				slog.Error("Metrics server error", "error", err)
			}
		}()
	}

	if cfg.APIEnable {
		apiSrv := api.New(&cfg, cfgPath, upstreamGroup, backend, m, blockingPtr, authHook, aclHook, clientStats, reloadFn)
		go func() {
			if err := apiSrv.Serve(ctx); err != nil {
				slog.Error("API server error", "error", err)
			}
		}()
	}

	upstreamGroup.StartHealthChecks(ctx, m)
	upstreamGroup.StartSpeedAssessment(ctx)

	if cfg.DoTEnabled || cfg.DoHEnabled || cfg.DoQEnabled {
		tlsCfg, err := tls.ServerConfig(cfg.TLS)
		if err != nil {
			slog.Error("Failed to create TLS config for encrypted DNS", "error", err)
		} else {
			if cfg.DoHEnabled {
				dohAddr := fmt.Sprintf(":%d", cfg.DoHPort)
				go func() {
					if err := resolver.ServeDOH(ctx, dohAddr, tlsCfg, upstreamGroup, backend, runtimeCfg, m); err != nil {
						slog.Error("DoH server error", "error", err)
					}
				}()
				slog.Warn("DoH server starting", "addr", dohAddr)
			}
			if cfg.DoTEnabled {
				dotAddr := fmt.Sprintf(":%d", cfg.DoTPort)
				go func() {
					if err := resolver.ServeDOT(ctx, dotAddr, tlsCfg, upstreamGroup, backend, runtimeCfg, m); err != nil {
						slog.Error("DoT server error", "error", err)
					}
				}()
				slog.Warn("DoT server starting", "addr", dotAddr)
			}
			if cfg.DoQEnabled {
				doqAddr := fmt.Sprintf(":%d", cfg.DoQPort)
				go func() {
					if err := resolver.ServeDOQ(ctx, doqAddr, tlsCfg, upstreamGroup, backend, runtimeCfg, m); err != nil {
						slog.Error("DoQ server error", "error", err)
					}
				}()
				slog.Warn("DoQ server starting", "addr", doqAddr)
			}
		}
	}

	workers := cfg.ReusePortWorkers
	if workers < 1 {
		workers = 1
	}
	errCap := len(cfg.Listeners) * workers
	if !cfg.TcpDisable {
		errCap *= 2
	}
	errChan := make(chan error, errCap)
	for _, l := range cfg.Listeners {
		l := l
		for range workers {
			go func() {
				errChan <- resolver.Serve(ctx, l, upstreamGroup, backend, runtimeCfg, m)
			}()
		}
		if !cfg.TcpDisable {
			for range workers {
				go func() {
					errChan <- resolver.ServeTCP(ctx, l, upstreamGroup, backend, runtimeCfg, m, cfg.MaxTCPConnsPerClient)
				}()
			}
		}
	}

	slog.Warn("Server listening", "listeners", cfg.Listeners, "tcp_disabled", cfg.TcpDisable, "metrics_enabled", cfg.MetricsEnable)

	select {
	case err := <-errChan:
		if err != nil {
			slog.Error("Fatal error", "error", err)
		}
		cancel()
		slog.Warn("Initiating shutdown after error...")
		time.Sleep(time.Second)
	case <-ctx.Done():
		slog.Warn("Shutting down...")
	}

	if cfg.CachePersistPath != "" {
		if mem, ok := backend.(*cache.Memory); ok {
			slog.Warn("Persisting cache to disk...")
			if err := mem.Save(cfg.CachePersistPath); err != nil {
				slog.Error("Failed to persist cache", "error", err)
			} else {
				slog.Info("Cache persisted", "path", cfg.CachePersistPath)
			}
		}
	}

	slog.Warn("Goodbye.")
}

func buildPipeline(tr trace.Tracer, hooksList []hooks.Hook) *hooks.Pipeline {
	p := hooks.NewPipeline()
	if tr != nil {
		p.SetTracer(tr)
	}
	for _, h := range hooksList {
		p.Register(h)
	}
	return p
}

func buildHooksWithBlocking(ctx context.Context, cfg *config.Config, c cache.Cache, m *metrics.Metrics, authHook *hooks.AuthoritativeHook, aclHook *hooks.AclHook, clientStats *filter.ClientStatsCollector, dhcpWatcher *dhcp.Watcher) (*hooks.BlockingHook, []hooks.Hook) {
	var result []hooks.Hook
	var blockHook *hooks.BlockingHook

	if authHook != nil && authHook.Enabled() {
		result = append(result, authHook)
	}
	if aclHook != nil && aclHook.Enabled() {
		result = append(result, aclHook)
	}

	if len(cfg.ForwardingZones) > 0 {
		result = append(result, hooks.NewForwardingZoneHook(cfg.ForwardingZones))
		slog.Info("Forwarding zones enabled", "count", len(cfg.ForwardingZones))
	}

	if dhcpWatcher != nil {
		dhcpHook := hooks.NewDHCPHook(dhcpWatcher, cfg.DHCP.Domain, cfg.DHCP.TTL)
		if dhcpHook.Enabled() {
			result = append(result, dhcpHook)
			slog.Info("DHCP hook enabled", "domain", cfg.DHCP.Domain, "lease_file", cfg.DHCP.LeaseFile)
		}
	}

	specialCfg := cfg.Hooks.SpecialDomain
	if specialCfg.Enabled {
		result = append(result, hooks.NewSpecialDomainHook(
			specialCfg.Enabled,
			specialCfg.Priority,
		))
		slog.Info("Special domain hook enabled")
	}

	tbCfg := cfg.Hooks.TokenBucket
	if tbCfg.Rate > 0 && tbCfg.Enabled {
		if tbCfg.Burst == 0 {
			tbCfg.Burst = tbCfg.Rate
		}
		hook := hooks.NewTokenBucketRateLimitHook(
			tbCfg.Rate,
			tbCfg.Burst,
			tbCfg.Action,
			tbCfg.Priority,
			tbCfg.Enabled,
			tbCfg.Mode,
		)
		result = append(result, hook)
		slog.Info("Token bucket rate limiting enabled", "rate", tbCfg.Rate, "burst", tbCfg.Burst, "mode", tbCfg.Mode)
	} else {
		rateCfg := cfg.Hooks.RateLimiting
		if rateCfg.Rate == 0 && cfg.RateLimit > 0 {
			rateCfg.Rate = cfg.RateLimit
		}
		result = append(result, hooks.NewRateLimitHook(
			rateCfg.Rate,
			rateCfg.Action,
			rateCfg.Priority,
			rateCfg.Enabled,
			cfg.RateLimitFailClose,
		))
	}

	blockCfg := cfg.Hooks.Blocking
	if blockCfg.Enabled {
		rpzConfigs := make([]struct{ Path, Action string }, len(blockCfg.RPZ))
		for i, r := range blockCfg.RPZ {
			rpzConfigs[i] = struct{ Path, Action string }{r.Path, r.Action}
		}
		hook, err := hooks.NewBlockingHook(struct {
			Enabled         bool
			Priority        int
			BlockAction     string
			SinkholeAddr    string
			Blocklists      []string
			Allowlists      []string
			BlocklistURLs   []config.BlocklistURLConfig
			DomainRPS       int
			RPZ             []struct{ Path, Action string }
			StatsEnabled    bool
			StatsMaxDomains int
			StatsMaxClients int
			StatsRetention  int
		}{
			Enabled:         blockCfg.Enabled,
			Priority:        blockCfg.Priority,
			BlockAction:     blockCfg.BlockAction,
			SinkholeAddr:    blockCfg.SinkholeAddr,
			Blocklists:      blockCfg.Blocklists,
			Allowlists:      blockCfg.Allowlists,
			BlocklistURLs:   blockCfg.BlocklistURLs,
			DomainRPS:       blockCfg.DomainRPS,
			RPZ:             rpzConfigs,
			StatsEnabled:    blockCfg.StatsEnabled,
			StatsMaxDomains: blockCfg.StatsMaxDomains,
			StatsMaxClients: blockCfg.StatsMaxClients,
			StatsRetention:  blockCfg.StatsRetention,
		}, m, ctx)
		if err != nil {
			slog.Error("Failed to create blocking hook", "error", err)
		} else {
			slog.Info("Blocking hook created", "blocklists", blockCfg.Blocklists, "allowlists", blockCfg.Allowlists, "action", blockCfg.BlockAction)
			result = append(result, hook)
			blockHook = hook
		}
	}

	qminCfg := cfg.Hooks.QMinimizer
	if qminCfg.Enabled {
		pre, post := hooks.NewQMinimizerHooks(true, qminCfg.Priority, qminCfg.Priority+1, qminCfg.KeepLabels)
		result = append(result, pre, post)
		slog.Info("QNAME minimization enabled", "keep_labels", qminCfg.KeepLabels)
	}

	anyQueryCfg := cfg.Hooks.AnyQuery
	result = append(result, hooks.NewAnyQueryHook(
		anyQueryCfg.Enabled,
		anyQueryCfg.Priority,
		anyQueryCfg.Action,
	))

	dns64Cfg := cfg.Hooks.Dns64
	if dns64Cfg.Enabled && dns64Cfg.Prefix != "" {
		result = append(result, hooks.NewDns64Hook(
			dns64Cfg.Enabled,
			dns64Cfg.Priority,
			dns64Cfg.Prefix,
		))
		slog.Info("DNS64 enabled", "prefix", dns64Cfg.Prefix)
	}

	ecsCfg := cfg.Hooks.ECS
	if ecsCfg.Enabled {
		result = append(result, hooks.NewEcsHook(
			ecsCfg.Enabled,
			ecsCfg.Priority,
			ecsCfg.PrefixV4,
			ecsCfg.PrefixV6,
		))
		slog.Info("ECS enabled", "prefix_v4", ecsCfg.PrefixV4, "prefix_v6", ecsCfg.PrefixV6)
	}

	dnssecCfg := cfg.Hooks.Dnssec
	if dnssecCfg.Enabled {
		result = append(result, hooks.NewDnssecHook(
			dnssecCfg.Enabled,
			dnssecCfg.Priority,
			dnssecCfg.Validation,
			dnssecCfg.TrustAnchor,
		))
		slog.Info("DNSSEC validation enabled", "mode", dnssecCfg.Validation)
	}

	queryLogCfg := cfg.Hooks.QueryLog
	if queryLogCfg.Enabled {
		result = append(result, hooks.NewQueryLogHook(
			queryLogCfg.Enabled,
			queryLogCfg.Priority,
			queryLogCfg.File,
			queryLogCfg.RetentionDays,
		))
		slog.Info("Query log enabled", "file", queryLogCfg.File)
	}

	if clientStats != nil && clientStats.Enabled() {
		result = append(result, hooks.NewClientStatsHook(
			true,
			910,
			clientStats,
		))
	}

	rrlCfg := cfg.Hooks.ResponseRateLimiting
	if rrlCfg.Rate > 0 || rrlCfg.Enabled {
		result = append(result, hooks.NewResponseRateLimitHook(
			rrlCfg.Rate,
			rrlCfg.Slip,
			rrlCfg.Action,
			rrlCfg.Priority,
			rrlCfg.Enabled,
		))
		if rrlCfg.Enabled {
			slog.Info("Response Rate Limiting enabled", "rate", rrlCfg.Rate, "slip", rrlCfg.Slip, "action", rrlCfg.Action)
		}
	}

	return blockHook, result
}

func parseZones(cfg *config.Config) ([]*zone.Zone, error) {
	if len(cfg.Zones) == 0 {
		return nil, nil
	}

	type result struct {
		z   *zone.Zone
		err error
	}

	results := make([]result, len(cfg.Zones))
	var wg sync.WaitGroup
	for i, zc := range cfg.Zones {
		wg.Add(1)
		i, zc := i, zc
		go func() {
			defer wg.Done()
			z, err := zone.ParseZoneConfig(zc)
			results[i] = result{z, err}
		}()
	}
	wg.Wait()

	zones := make([]*zone.Zone, 0, len(cfg.Zones))
	for _, r := range results {
		if r.err != nil {
			return nil, r.err
		}
		zones = append(zones, r.z)
	}
	return zones, nil
}
