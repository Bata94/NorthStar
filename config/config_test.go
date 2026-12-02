// Copyright (c) 2026 bata94
// SPDX-License-Identifier: MIT WITH Commons-Clause

package config

import (
	"os"
	"path/filepath"
	"testing"
)

func clearEnv() {
	for _, key := range []string{
		"NORTHSTAR_MODE",
		"NORTHSTAR_DNS_PORT",
		"NORTHSTAR_UPSTREAM",
		"NORTHSTAR_CACHE_ADDR",
		"NORTHSTAR_DNS_IPV4_DISABLE",
		"NORTHSTAR_DNS_IPV6_DISABLE",
		"NORTHSTAR_TCP_DISABLE",
		"NORTHSTAR_DNS_RATE_LIMIT",
		"NORTHSTAR_DNS_STALE_AGE",
		"NORTHSTAR_UPSTREAM_POOL_SIZE",
		"NORTHSTAR_UPSTREAM_POOL_IDLE",
		"NORTHSTAR_LOG_LEVEL",
		"NORTHSTAR_LOG_MODE",
		"NORTHSTAR_LOG_DIR",
		"NORTHSTAR_LOG_RETENTION",
		"NORTHSTAR_TZ",
		"NORTHSTAR_METRICS_ENABLE",
		"NORTHSTAR_METRICS_PORT",
		"NORTHSTAR_CONFIG",
		"NORTHSTAR_TRACING_ENABLE",
		"NORTHSTAR_TRACING_ENDPOINT",
		"NORTHSTAR_TRACING_SERVICE_NAME",
		"NORTHSTAR_TRACING_SAMPLE_RATE",
		"NORTHSTAR_API_ENABLE",
		"NORTHSTAR_API_KEY",
		"NORTHSTAR_REBINDING_ENABLED",
		"NORTHSTAR_REBINDING_ACTION",
		"NORTHSTAR_REBINDING_NETWORKS",
	} {
		_ = os.Unsetenv(key)
	}
}

func TestDefaults(t *testing.T) {
	clearEnv()
	cfg, _ := Load()

	if cfg.Mode != "prod" {
		t.Errorf("Mode = %s, want prod", cfg.Mode)
	}
	if cfg.DNSPort != 53 {
		t.Errorf("DNSPort = %d, want 53", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "8.8.8.8:53" {
		t.Errorf("UpstreamAddr = %s, want 8.8.8.8:53", cfg.UpstreamAddr)
	}
	if cfg.CacheAddr != "" {
		t.Errorf("CacheAddr = %s, want empty", cfg.CacheAddr)
	}
	if cfg.TcpDisable {
		t.Error("TcpDisable should be false")
	}
	if cfg.RateLimit != 50 {
		t.Errorf("RateLimit = %d, want 50 (secure default)", cfg.RateLimit)
	}
	if cfg.StaleAge != 60 {
		t.Errorf("StaleAge = %d, want 60", cfg.StaleAge)
	}
	if cfg.TTLMax != 86400 {
		t.Errorf("TTLMax = %d, want 86400 (secure default)", cfg.TTLMax)
	}
	if cfg.NegativeTTL != 3600 {
		t.Errorf("NegativeTTL = %d, want 3600 (secure default)", cfg.NegativeTTL)
	}
	if cfg.CacheMaxEntries != 100000 {
		t.Errorf("CacheMaxEntries = %d, want 100000 (secure default)", cfg.CacheMaxEntries)
	}
	if !cfg.Hooks.RateLimiting.Enabled {
		t.Error("RateLimiting hook should be enabled by default")
	}
	if !cfg.Hooks.TokenBucket.Enabled {
		t.Error("TokenBucket hook should be enabled by default")
	}
	if !cfg.Hooks.ResponseRateLimiting.Enabled {
		t.Error("ResponseRateLimiting hook should be enabled by default")
	}
	if !cfg.Hooks.AnyQuery.Enabled {
		t.Error("AnyQuery hook should be enabled by default")
	}
	if !cfg.Rebinding.Enabled {
		t.Error("Rebinding protection should be enabled by default")
	}
	if cfg.UpstreamPoolSize != 10 {
		t.Errorf("UpstreamPoolSize = %d, want 10", cfg.UpstreamPoolSize)
	}
	if cfg.UpstreamPoolIdle != 30 {
		t.Errorf("UpstreamPoolIdle = %d, want 30", cfg.UpstreamPoolIdle)
	}
	if cfg.Ipv4Disable || cfg.Ipv6Disable {
		t.Error("default: both v4 and v6 should be enabled")
	}
	if len(cfg.Listeners) != 1 {
		t.Fatalf("expected 1 listener (dual-stack), got %d", len(cfg.Listeners))
	}
	if cfg.Listeners[0].IP != "::" {
		t.Errorf("listener IP = %s, want ::", cfg.Listeners[0].IP)
	}
	if cfg.Listeners[0].Port != 53 {
		t.Errorf("listener Port = %d, want 53", cfg.Listeners[0].Port)
	}
	if cfg.MetricsEnable {
		t.Error("MetricsEnable should be false by default")
	}
	if cfg.MetricsPort != 9153 {
		t.Errorf("MetricsPort = %d, want 9153", cfg.MetricsPort)
	}
	if cfg.LogDir != "." {
		t.Errorf("LogDir = %s, want .", cfg.LogDir)
	}
	if cfg.LogRetention != 7 {
		t.Errorf("LogRetention = %d, want 7", cfg.LogRetention)
	}
	if cfg.TimeZone != "" {
		t.Errorf("TimeZone = %s, want empty", cfg.TimeZone)
	}
}

func TestMetricsConfig(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_METRICS_ENABLE", "true")
	_ = os.Setenv("NORTHSTAR_METRICS_PORT", "9090")
	defer clearEnv()

	cfg, _ := Load()
	if !cfg.MetricsEnable {
		t.Error("MetricsEnable should be true")
	}
	if cfg.MetricsPort != 9090 {
		t.Errorf("MetricsPort = %d, want 9090", cfg.MetricsPort)
	}
}

func TestCustomPortAndUpstream(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_PORT", "8053")
	_ = os.Setenv("NORTHSTAR_UPSTREAM", "1.1.1.1:53")
	defer clearEnv()

	cfg, _ := Load()

	if cfg.DNSPort != 8053 {
		t.Errorf("DNSPort = %d, want 8053", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "1.1.1.1:53" {
		t.Errorf("UpstreamAddr = %s, want 1.1.1.1:53", cfg.UpstreamAddr)
	}
}

func TestIpv4Only(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_IPV6_DISABLE", "true")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.Ipv4Disable {
		t.Error("Ipv4Disable should be false")
	}
	if !cfg.Ipv6Disable {
		t.Error("Ipv6Disable should be true")
	}
	if len(cfg.Listeners) != 1 {
		t.Fatalf("expected 1 listener, got %d", len(cfg.Listeners))
	}
	if cfg.Listeners[0].IP != "0.0.0.0" {
		t.Errorf("listener IP = %s, want 0.0.0.0", cfg.Listeners[0].IP)
	}
}

func TestIpv6Only(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_IPV4_DISABLE", "true")
	defer clearEnv()

	cfg, _ := Load()
	if !cfg.Ipv4Disable {
		t.Error("Ipv4Disable should be true")
	}
	if cfg.Ipv6Disable {
		t.Error("Ipv6Disable should be false")
	}
	if len(cfg.Listeners) != 1 {
		t.Fatalf("expected 1 listener, got %d", len(cfg.Listeners))
	}
	if cfg.Listeners[0].IP != "::" {
		t.Errorf("listener IP = %s, want ::", cfg.Listeners[0].IP)
	}
}

func TestBothDisabledErrors(t *testing.T) {
	clearEnv()
	defer clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_IPV4_DISABLE", "true")
	_ = os.Setenv("NORTHSTAR_DNS_IPV6_DISABLE", "true")

	if _, err := Load(); err == nil {
		t.Error("expected error when both v4 and v6 are disabled")
	}
}

func TestTcpDisable(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_TCP_DISABLE", "true")
	defer clearEnv()

	cfg, _ := Load()
	if !cfg.TcpDisable {
		t.Error("TcpDisable should be true")
	}
}

func TestRateLimit(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_RATE_LIMIT", "100")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.RateLimit != 100 {
		t.Errorf("RateLimit = %d, want 100", cfg.RateLimit)
	}
}

func TestStaleAge(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_DNS_STALE_AGE", "30")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.StaleAge != 30 {
		t.Errorf("StaleAge = %d, want 30", cfg.StaleAge)
	}
}

func TestPoolConfig(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_UPSTREAM_POOL_SIZE", "20")
	_ = os.Setenv("NORTHSTAR_UPSTREAM_POOL_IDLE", "60")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.UpstreamPoolSize != 20 {
		t.Errorf("UpstreamPoolSize = %d, want 20", cfg.UpstreamPoolSize)
	}
	if cfg.UpstreamPoolIdle != 60 {
		t.Errorf("UpstreamPoolIdle = %d, want 60", cfg.UpstreamPoolIdle)
	}
}

func TestCacheAddr(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_CACHE_ADDR", "localhost:6379")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.CacheAddr != "localhost:6379" {
		t.Errorf("CacheAddr = %s, want localhost:6379", cfg.CacheAddr)
	}
}

func TestMode(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_MODE", "dev")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.Mode != "dev" {
		t.Errorf("Mode = %s, want dev", cfg.Mode)
	}
}

func TestTimeZone(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_TZ", "Europe/Berlin")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.TimeZone != "Europe/Berlin" {
		t.Errorf("TimeZone = %s, want Europe/Berlin", cfg.TimeZone)
	}
}

func TestLogConfig(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_LOG_LEVEL", "debug")
	_ = os.Setenv("NORTHSTAR_LOG_MODE", "dev")
	_ = os.Setenv("NORTHSTAR_LOG_DIR", "/var/log/northstar")
	_ = os.Setenv("NORTHSTAR_LOG_RETENTION", "30")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %s, want debug", cfg.LogLevel)
	}
	if cfg.LogMode != "dev" {
		t.Errorf("LogMode = %s, want dev", cfg.LogMode)
	}
	if cfg.LogDir != "/var/log/northstar" {
		t.Errorf("LogDir = %s, want /var/log/northstar", cfg.LogDir)
	}
	if cfg.LogRetention != 30 {
		t.Errorf("LogRetention = %d, want 30", cfg.LogRetention)
	}
}

func TestEnvVarPrecedence(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_MODE", "prod")
	_ = os.Setenv("NORTHSTAR_DNS_PORT", "8053")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.Mode != "prod" {
		t.Errorf("Mode = %s, want prod", cfg.Mode)
	}
	if cfg.DNSPort != 8053 {
		t.Errorf("DNSPort = %d, want 8053", cfg.DNSPort)
	}
}

func TestLoadFromFile(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	if err := WriteDefaultConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	cfg, _ := Load()
	if cfg.Mode != "prod" {
		t.Errorf("Mode = %s, want prod", cfg.Mode)
	}
	if cfg.ConfigPath != cfgPath {
		t.Errorf("ConfigPath = %s, want %s", cfg.ConfigPath, cfgPath)
	}
}

func TestFileEnvOverride(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	if err := WriteDefaultConfig(cfgPath); err != nil {
		t.Fatal(err)
	}
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	_ = os.Setenv("NORTHSTAR_DNS_PORT", "8053")
	_ = os.Setenv("NORTHSTAR_UPSTREAM", "1.1.1.1:53")
	defer clearEnv()

	cfg, _ := Load()
	if cfg.DNSPort != 8053 {
		t.Errorf("DNSPort = %d, want 8053 (env should override file)", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "1.1.1.1:53" {
		t.Errorf("UpstreamAddr = %s, want 1.1.1.1:53", cfg.UpstreamAddr)
	}
}

func TestWriteDefaultConfigRoundTrip(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	if err := WriteDefaultConfig(cfgPath); err != nil {
		t.Fatal(err)
	}

	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	cfg, _ := Load()
	if cfg.Mode != "prod" {
		t.Errorf("Mode = %s, want prod", cfg.Mode)
	}
	if cfg.DNSPort != 53 {
		t.Errorf("DNSPort = %d, want 53", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "8.8.8.8:53" {
		t.Errorf("UpstreamAddr = %s, want 8.8.8.8:53", cfg.UpstreamAddr)
	}
	if cfg.RateLimit != 50 {
		t.Errorf("RateLimit = %d, want 50 (secure default written to file)", cfg.RateLimit)
	}
	if cfg.StaleAge != 60 {
		t.Errorf("StaleAge = %d, want 60", cfg.StaleAge)
	}
	if cfg.Hooks.RateLimiting.Priority != 100 {
		t.Errorf("Hook priority = %d, want 100", cfg.Hooks.RateLimiting.Priority)
	}
}

func TestFileOverridesDefaults(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	tomlContent := `
mode = "dev"
dns_port = 8053
upstream = "9.9.9.9:53"
rate_limit = 50
stale_age = 120
upstream_pool_size = 20
upstream_pool_idle = 60
log_level = "debug"
log_mode = "dev"
metrics_enable = true

[hooks.rate_limiting]
enabled = true
priority = 200
rate = 100
action = "drop"
`
	if err := os.WriteFile(cfgPath, []byte(tomlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, _ := Load()
	if cfg.Mode != "dev" {
		t.Errorf("Mode = %s, want dev", cfg.Mode)
	}
	if cfg.DNSPort != 8053 {
		t.Errorf("DNSPort = %d, want 8053", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "9.9.9.9:53" {
		t.Errorf("UpstreamAddr = %s, want 9.9.9.9:53", cfg.UpstreamAddr)
	}
	if cfg.RateLimit != 50 {
		t.Errorf("RateLimit = %d, want 50", cfg.RateLimit)
	}
	if cfg.StaleAge != 120 {
		t.Errorf("StaleAge = %d, want 120", cfg.StaleAge)
	}
	if !cfg.MetricsEnable {
		t.Error("MetricsEnable should be true")
	}
	if !cfg.Hooks.RateLimiting.Enabled {
		t.Error("Hook should be enabled")
	}
	if cfg.Hooks.RateLimiting.Priority != 200 {
		t.Errorf("Hook priority = %d, want 200", cfg.Hooks.RateLimiting.Priority)
	}
	if cfg.Hooks.RateLimiting.Action != "drop" {
		t.Errorf("Hook action = %s, want drop", cfg.Hooks.RateLimiting.Action)
	}
}

func TestFileEnvHierarchy(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	tomlContent := `
dns_port = 8053
upstream = "9.9.9.9:53"
log_level = "debug"
`
	if err := os.WriteFile(cfgPath, []byte(tomlContent), 0644); err != nil {
		t.Fatal(err)
	}

	_ = os.Setenv("NORTHSTAR_DNS_PORT", "9053")
	_ = os.Setenv("NORTHSTAR_UPSTREAM", "1.1.1.1:53")

	cfg, _ := Load()
	// Env overrides file
	if cfg.DNSPort != 9053 {
		t.Errorf("DNSPort = %d, want 9053 (env > file)", cfg.DNSPort)
	}
	if cfg.UpstreamAddr != "1.1.1.1:53" {
		t.Errorf("UpstreamAddr = %s, want 1.1.1.1:53 (env > file)", cfg.UpstreamAddr)
	}
	// File value used when env not set
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %s, want debug (file > default)", cfg.LogLevel)
	}
	// Default used when neither file nor env set
	if cfg.StaleAge != 60 {
		t.Errorf("StaleAge = %d, want 60 (default)", cfg.StaleAge)
	}
}

func TestReload(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	tomlContent := `rate_limit = 50
stale_age = 120
`
	if err := os.WriteFile(cfgPath, []byte(tomlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Reload()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RateLimit != 50 {
		t.Errorf("RateLimit = %d, want 50", cfg.RateLimit)
	}
	if cfg.StaleAge != 120 {
		t.Errorf("StaleAge = %d, want 120", cfg.StaleAge)
	}
}

func TestTracingDefaults(t *testing.T) {
	clearEnv()
	cfg, _ := Load()
	if cfg.Tracing.Enable {
		t.Error("Tracing.Enable should be false by default")
	}
	if cfg.Tracing.Endpoint != "localhost:4317" {
		t.Errorf("Tracing.Endpoint = %s, want localhost:4317", cfg.Tracing.Endpoint)
	}
	if cfg.Tracing.ServiceName != "northstar" {
		t.Errorf("Tracing.ServiceName = %s, want northstar", cfg.Tracing.ServiceName)
	}
	if cfg.Tracing.SampleRate != 0.1 {
		t.Errorf("Tracing.SampleRate = %f, want 0.1", cfg.Tracing.SampleRate)
	}
}

func TestTracingEnvOverrides(t *testing.T) {
	clearEnv()
	_ = os.Setenv("NORTHSTAR_TRACING_ENABLE", "true")
	_ = os.Setenv("NORTHSTAR_TRACING_ENDPOINT", "jaeger:4317")
	_ = os.Setenv("NORTHSTAR_TRACING_SERVICE_NAME", "northstar-prod")
	_ = os.Setenv("NORTHSTAR_TRACING_SAMPLE_RATE", "0.5")
	defer clearEnv()

	cfg, _ := Load()
	if !cfg.Tracing.Enable {
		t.Error("Tracing.Enable should be true")
	}
	if cfg.Tracing.Endpoint != "jaeger:4317" {
		t.Errorf("Tracing.Endpoint = %s, want jaeger:4317", cfg.Tracing.Endpoint)
	}
	if cfg.Tracing.ServiceName != "northstar-prod" {
		t.Errorf("Tracing.ServiceName = %s, want northstar-prod", cfg.Tracing.ServiceName)
	}
	if cfg.Tracing.SampleRate != 0.5 {
		t.Errorf("Tracing.SampleRate = %f, want 0.5", cfg.Tracing.SampleRate)
	}
}

func TestTracingFileConfig(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	tomlContent := `
[tracing]
enable = true
endpoint = "tempo:4317"
service_name = "northstar-test"
sample_rate = 0.25
`
	if err := os.WriteFile(cfgPath, []byte(tomlContent), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, _ := Load()
	if !cfg.Tracing.Enable {
		t.Error("Tracing.Enable should be true from file")
	}
	if cfg.Tracing.Endpoint != "tempo:4317" {
		t.Errorf("Tracing.Endpoint = %s, want tempo:4317", cfg.Tracing.Endpoint)
	}
	if cfg.Tracing.ServiceName != "northstar-test" {
		t.Errorf("Tracing.ServiceName = %s, want northstar-test", cfg.Tracing.ServiceName)
	}
	if cfg.Tracing.SampleRate != 0.25 {
		t.Errorf("Tracing.SampleRate = %f, want 0.25", cfg.Tracing.SampleRate)
	}
}

func TestTracingEnvOverridesFile(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	defer clearEnv()

	tomlContent := `
[tracing]
endpoint = "tempo:4317"
sample_rate = 0.25
`
	if err := os.WriteFile(cfgPath, []byte(tomlContent), 0644); err != nil {
		t.Fatal(err)
	}

	_ = os.Setenv("NORTHSTAR_TRACING_ENDPOINT", "override:4317")

	cfg, _ := Load()
	if cfg.Tracing.Endpoint != "override:4317" {
		t.Errorf("Tracing.Endpoint = %s, want override:4317 (env > file)", cfg.Tracing.Endpoint)
	}
	if cfg.Tracing.SampleRate != 0.25 {
		t.Errorf("Tracing.SampleRate = %f, want 0.25 (file > default)", cfg.Tracing.SampleRate)
	}
}

func TestWriteEffectiveConfig(t *testing.T) {
	clearEnv()
	dir := t.TempDir()
	cfgPath := dir + "/test.toml"
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)
	_ = os.Setenv("NORTHSTAR_MODE", "dev")
	_ = os.Setenv("NORTHSTAR_DNS_PORT", "8053")
	defer clearEnv()

	cfg, _ := Load()

	if err := WriteEffectiveConfig(cfgPath, &cfg); err != nil {
		t.Fatal(err)
	}

	clearEnv()
	_ = os.Setenv("NORTHSTAR_CONFIG", cfgPath)

	loaded, _ := Load()
	if loaded.Mode != "dev" {
		t.Errorf("Mode = %s, want dev (file contains effective value)", loaded.Mode)
	}
	if loaded.DNSPort != 8053 {
		t.Errorf("DNSPort = %d, want 8053 (file contains effective value)", loaded.DNSPort)
	}
}

func TestDns64AndEcsEnvWiredIntoHooks(t *testing.T) {
	clearEnv()
	t.Setenv("NORTHSTAR_CONFIG", filepath.Join(t.TempDir(), "missing.toml"))
	t.Setenv("NORTHSTAR_DNS64_PREFIX", "2001:db8::/96")
	t.Setenv("NORTHSTAR_ECS_PREFIX_V4", "20")
	t.Setenv("NORTHSTAR_ECS_PREFIX_V6", "48")

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Dns64Prefix != "2001:db8::/96" {
		t.Errorf("Dns64Prefix = %q", cfg.Dns64Prefix)
	}
	if cfg.Hooks.Dns64.Prefix != "2001:db8::/96" {
		t.Errorf("hooks.dns64.prefix = %q, env override not propagated", cfg.Hooks.Dns64.Prefix)
	}
	if cfg.EcsPrefixV4 != 20 || cfg.Hooks.ECS.PrefixV4 != 20 {
		t.Errorf("ECS v4 = %d / hook %d, want 20/20", cfg.EcsPrefixV4, cfg.Hooks.ECS.PrefixV4)
	}
	if cfg.EcsPrefixV6 != 48 || cfg.Hooks.ECS.PrefixV6 != 48 {
		t.Errorf("ECS v6 = %d / hook %d, want 48/48", cfg.EcsPrefixV6, cfg.Hooks.ECS.PrefixV6)
	}
}

func TestSecureDefaults(t *testing.T) {
	clearEnv()
	t.Setenv("NORTHSTAR_CONFIG", filepath.Join(t.TempDir(), "missing.toml"))

	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}

	checks := []struct {
		name string
		got  any
		want any
	}{
		{"RateLimit", cfg.RateLimit, 50},
		{"TTLMax", cfg.TTLMax, 86400},
		{"CacheMaxEntries", cfg.CacheMaxEntries, 100000},
		{"Rebinding.Enabled", cfg.Rebinding.Enabled, true},
		{"Hooks.AnyQuery.Enabled", cfg.Hooks.AnyQuery.Enabled, true},
		{"Hooks.RateLimiting.Enabled", cfg.Hooks.RateLimiting.Enabled, true},
		{"Hooks.RateLimiting.Rate", cfg.Hooks.RateLimiting.Rate, 50},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s = %v, want %v", c.name, c.got, c.want)
		}
	}

	policy, err := ParseRebindingPolicy(cfg.Rebinding)
	if err != nil {
		t.Fatal(err)
	}
	if policy == nil || !policy.Enabled {
		t.Fatal("expected rebinding protection enabled by default")
	}
	if len(policy.Networks) != len(DefaultRebindingNetworks) {
		t.Errorf("default rebinding networks = %d, want %d", len(policy.Networks), len(DefaultRebindingNetworks))
	}
}
