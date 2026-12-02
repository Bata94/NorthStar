# northstar — Agent Context

## Project
`github.com/bata94/northstar` — a learning DNS server in Go (1.26) that forwards queries to upstream resolvers, caches responses (in-memory/Valkey/bbolt), serves authoritative zones with DNSSEC signing/NSEC3/key rollover, filters with blocklists/RPZ/ACLs/URL sources, enforces rate limits (fixed-window/token-bucket/RRL), integrates with DHCP, supports split-horizon views, zone transfers, and responds to clients over plain DNS, DoT, DoH, and DoQ.

## Architecture

```
main.go
  └─ config.Load() → Config{Mode, NodeName, DNSPort, UpstreamAddr, Upstreams[], ConditionalRoutes[], ForwardingZones[], UpstreamConcurrency, CacheAddr, CacheFile, CachePersistPath, PrefetchEnable, PrefetchThreshold, PrefetchWindow, PrefetchInterval, Listeners, Ipv4Disable, Ipv6Disable, TcpDisable, RateLimit, StaleAge, NegativeTTL, NegativeTTLMin, TTLMin, TTLMax, CacheMaxEntries, MaxTCPConnsPerClient, UpstreamPoolSize, UpstreamPoolIdle, LogLevel, LogMode, LogDir, LogRetention, TimeZone, TLS{CertFile,KeyFile,CAFile,MinVersion,AutoSelfSigned}, DoTEnabled, DoTPort, DoHEnabled, DoHPort, DoQEnabled, DoQPort, EDNSPaddingBlockSize, DebugEnable, MetricsEnable, MetricsPort, APIEnable, APIPort, APIKey, APITLSEnable, ConfigPath, Dns64Prefix, EcsPrefixV4, EcsPrefixV6, Zones[], DHCP{Enabled,LeaseFile,Format,Domain,TTL,PollInterval}, ACLs[], ReusePort, ReusePortWorkers, RateLimitFailClose, Rebinding{Enabled,Action,Networks}, Tracing{Enable,Endpoint,ServiceName,SampleRate}, Hooks{RateLimiting,TokenBucket,ResponseRateLimiting,Blocking,QMinimizer,AnyQuery,Dns64,ECS,Dnssec,QueryLog,SpecialDomain}}
  │    └─ load .env (godotenv, no-overwrite) + TOML file + env vars
  │    └─ overlay env vars on top (env > file > defaults)
  │    └─ TOML only — a .yaml/.yml config path is rejected with a clear error
  │    └─ auto-generate default TOML file if missing (main.go pre-flight)
  └─ node.InstanceID() + node.NodeName(cfg.NodeName) → instance identity (startup log, API /status)
  └─ config.NewRuntimeConfig(&cfg) → atomic runtime values for SIGHUP reload
  └─ buildPipeline(...) → resolver.SetPipeline(p) (atomic swap)
  │    └─ registers hooks: Authoritative, Acl, ForwardingZone, DHCP, SpecialDomain, RateLimit/TokenBucket, Blocking (filter+RPZ), QMinimizer (pre+post), AnyQuery, DNS64, ECS, Dnssec, QueryLog, ClientStats, ResponseRateLimit
  └─ cache.NewMemory(maxEntries, m) or cache.NewValkey(addr, staleAge, m) or cache.NewBbolt(path, staleAge, m) → cache.Cache (metrics for eviction counters; TryLock/Unlock for cross-node coordination)
  └─ log.New(level, mode, dir, retention) → slog.Logger (consoleHandler + JSON file)
  └─ metrics.New() → *metrics.Metrics (custom prometheus registry, 18+ collectors)
  └─ if DebugEnable → /debug/pprof/ mounted on metrics HTTP server
  └─ upstream.NewGroup(cfg, m) → *Group (health checking, concurrent forwarding, conditional routing, adaptive timeouts); each Upstream builds its own UDP/TCP pool.Pool
  └─ if APIEnable → api.New(cfg, cfgPath, group, cache, metrics, blockingPtr, authHook, aclHook, clientStats, reloadFn).Serve() → REST API on port 9163
  └─ if Tracing.Enable → tracing.New(...) → OTLP gRPC exporter, graceful shutdown
  └─ signal.NotifyContext → ctx (SIGTERM/SIGINT)
  └─ signal.Notify → sighupCh (SIGHUP → reload config + rebuild pipeline)
  └─ if MetricsEnable → metrics.Serve(ctx, addr, m) (goroutine)
  └─ resolver.Serve(ctx, Listener, group, cache, runtimeCfg, m)  (× listeners)
  │    └─ if !TcpDisable → resolver.ServeTCP(ctx, Listener, group, cache, runtimeCfg, m, maxTCPConns)
  │    └─ if DoTEnabled → resolver.ServeDOT(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)
  │    └─ if DoHEnabled → resolver.ServeDOH(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)
  │    └─ if DoQEnabled → resolver.ServeDOQ(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)
  │
  ├─ Serve: UDP read loop (1s deadline for ctx polling)
  │    └─ go handleRequest(ctx, data, remoteAddr, conn, group, cache, runtimeCfg, m)
  │         └─ processQuery(ctx, req, network, clientIP, maxPayload, do, version, send, group, cache, runtimeCfg, m)
  │              ├─ reject EDNS version > 0 (BADVERS) and non-IN class (REFUSED)
  │              ├─ m.QueriesTotal (by qtype)
  │              ├─ pipeline.Run(PreResolve, hookCtx) — priority order
  │              │    ├─ DHCPHook (prio 45): DHCP lease resolution for LAN clients
  │              │    ├─ ForwardingZoneHook (prio 55): forward-only/forward-first zone delegation
  │              │    ├─ SpecialDomainHook (prio 60): localhost→loopback, invalid/test→NXDOMAIN, local→REFUSED
  │              │    ├─ RateLimitHook (prio 100): fixed-window via cache.Incr or token bucket → SERVFAIL/drop
  │              │    ├─ AclHook (prio 150): subnet/zone/protocol matching → allow/refuse/drop/route
  │              │    ├─ AuthoritativeHook (prio 160): longest-suffix zone match, serve zone records, DNSSEC signing, AXFR/IXFR (per-zone allow_transfer CIDRs)
  │              │    ├─ BlockingHook (prio 200): blocklist/allowlist/RPZ/per-domain rate limit, URL sources → nxdomain/sinkhole/refused/drop
  │              │    ├─ QMinimizerPreHook (prio 300): RFC 7816 progressive suffix NS lookups via ResolveFunc
  │              │    ├─ AnyQueryHook (prio 400): HINFO response per RFC 8482
  │              │    └─ EcsHook (prio 600): inject EDNS0 client subnet option
  │              ├─ hookCtx.ResolveFunc (available to PreResolve hooks) → resolve(...) without re-running the pipeline
  │              ├─ resolve(ctx, Name, Type, group, cache, maxPayload, network, runtimeCfg, do, m, ecsData, preferredUpstream, forwardOnly)
  │              │    ├─ m.CacheLookups.Inc()
  │              │    ├─ cache.Peek(ctx, domain, qtype) → fresh hit → m.CacheHits.Inc(), return
  │              │    ├─ stale-while-revalidate: if staleAge > 0 && stale.Peek → refreshCache() goroutine, return stale
  │              │    │   └─ cross-node: cache.TryLock("northstar:inflight:stale:...") → elects one refresher
  │              │    ├─ inflight dedup: inflightKey{domain,qtype} → wait or become leader (local-only)
  │              │    ├─ cross-node dedup: cache.TryLock("northstar:inflight:...") → leader fetches, losers poll Peek
  │              │    │   └─ lock key: "northstar:inflight:<domain>:<qtype>" with 10s TTL
  │              │    │   └─ poll loop: 50ms sleep × 100 iterations (5s max)
  │              │    │   └─ on poll timeout → fall through to direct fetch
  │              │    └─ fetchFromUpstream(ctx, domain, qtype, maxPayload, network, u, do, m, ttlMin, ttlMax, negativeTTLMin, negativeTTLCap, ecsData, paddingBlockSize, rebinding)
  │              │         └─ selects upstream (or preferred from ACL route), acquires conn, forwards, parses reply, releases
  │              │         └─ concurrent forwarding: raceUpstreams() queries N upstreams in parallel, return first valid
  │              │         └─ validates reply ID/question, applies rebinding policy, strips OPT before caching
  │              ├─ pipeline.Run(PostResolve, hookCtx)
  │              │    ├─ QMinimizerPostHook (prio 301): restore original name
  │              │    ├─ Dns64Hook (prio 500): AAAA synthesis from cached A records
  │              │    └─ DnssecHook (prio 700): RRSIG verification + trust anchor validation, sets AuthenticData
  │              ├─ entry.CopyRecordsWithAdjustedTTL() → build response
  │              ├─ pipeline.Run(PreResponse, hookCtx)
  │              │    └─ ResponseRateLimitHook (prio 800): RRL with slip/truncate/drop
  │              ├─ if len(packed) > maxPayload → set TC bit, truncate
  │              ├─ send(respPacked)
  │              └─ pipeline.Run(PostResponse, hookCtx)
  │                   ├─ QueryLogHook (prio 900): CSV log with daily rotation
  │                   └─ ClientStatsHook (prio 910): per-client query statistics
  │
  ├─ ServeTCP: TCP accept loop (1s deadline)
  │    └─ go handleTCPConnection(ctx, conn, group, cache, runtimeCfg, m)
  │         └─ processQuery(...) (same flow as UDP)
  │
  ├─ ServeDOT: TCP + TLS handshake → handleTCPConnection (same flow)
  │
  ├─ ServeDOH: HTTP server on /dns-query, POST (application/dns-message) + GET (base64url ?dns=)
  │    └─ processQuery(...) (same flow)
  │
  └─ ServeDOQ: QUIC listener (quic-go), per-stream DNS query
       └─ processQuery(...) (same flow)
```

## Packages

### `config`
- Structs: `Config` (50+ fields), `Listener`, `TLSConfig`, `UpstreamConfig`, `ConditionalRouteConfig`, `ForwardingZoneConfig`, `ZoneConfig`, `ZoneRolloverConfig`, `ACLConfig`, `RebindingConfig`, `TracingConfig`, `HookConfig`, `BlockingHookConfig`, `RateLimitHookConfig`, `TokenBucketHookConfig`, `ResponseRateLimitHookConfig`, `QMinimizerHookConfig`, `AnyQueryHookConfig`, `Dns64HookConfig`, `EcsHookConfig`, `DnssecHookConfig`, `SpecialDomainHookConfig`, `QueryLogHookConfig`, `RPZConfig`
- `Load()` reads `.env` (godotenv, no-overwrite) + TOML file + env vars
- Override hierarchy: defaults < TOML file < environment variables
- **TOML only**: a `.yaml`/`.yml` `NORTHSTAR_CONFIG` path is rejected; there is no YAML loader
- **Rebinding protection is env-only** (`NORTHSTAR_REBINDING_ENABLED/ACTION/NETWORKS`); it has no TOML section yet
- Env keys: NORTHSTAR_MODE, NORTHSTAR_DNS_PORT, NORTHSTAR_UPSTREAM, NORTHSTAR_CACHE_ADDR, NORTHSTAR_CACHE_FILE, NORTHSTAR_CACHE_PERSIST_PATH, NORTHSTAR_CACHE_PREFETCH_ENABLE, NORTHSTAR_CACHE_PREFETCH_THRESHOLD, NORTHSTAR_CACHE_PREFETCH_WINDOW, NORTHSTAR_CACHE_PREFETCH_INTERVAL, NORTHSTAR_DNS_IPV4_DISABLE, NORTHSTAR_DNS_IPV6_DISABLE, NORTHSTAR_TCP_DISABLE, NORTHSTAR_DNS_RATE_LIMIT, NORTHSTAR_DNS_STALE_AGE, NORTHSTAR_DNS_NEGATIVE_TTL, NORTHSTAR_DNS_NEGATIVE_TTL_MIN, NORTHSTAR_DNS_TTL_MIN, NORTHSTAR_DNS_TTL_MAX, NORTHSTAR_DNS_CACHE_MAX_ENTRIES, NORTHSTAR_MAX_TCP_CONNS_PER_CLIENT, NORTHSTAR_UPSTREAM_POOL_SIZE, NORTHSTAR_UPSTREAM_POOL_IDLE, NORTHSTAR_UPSTREAM_CONCURRENCY, NORTHSTAR_LOG_LEVEL, NORTHSTAR_LOG_MODE, NORTHSTAR_LOG_DIR, NORTHSTAR_LOG_RETENTION, NORTHSTAR_TZ, NORTHSTAR_METRICS_ENABLE, NORTHSTAR_METRICS_PORT, NORTHSTAR_DEBUG_ENABLE, NORTHSTAR_TLS_CERT_FILE, NORTHSTAR_TLS_KEY_FILE, NORTHSTAR_TLS_CA_FILE, NORTHSTAR_TLS_MIN_VERSION, NORTHSTAR_TLS_AUTO_SELF_SIGNED, NORTHSTAR_DOT_ENABLED, NORTHSTAR_DOT_PORT, NORTHSTAR_DOH_ENABLED, NORTHSTAR_DOH_PORT, NORTHSTAR_DOQ_ENABLED, NORTHSTAR_DOQ_PORT, NORTHSTAR_EDNS_PADDING_BLOCK_SIZE, NORTHSTAR_DNS64_PREFIX, NORTHSTAR_ECS_PREFIX_V4, NORTHSTAR_ECS_PREFIX_V6, NORTHSTAR_API_ENABLE, NORTHSTAR_API_PORT, NORTHSTAR_API_KEY, NORTHSTAR_API_TLS_ENABLE, NORTHSTAR_REUSE_PORT, NORTHSTAR_REUSE_PORT_WORKERS, NORTHSTAR_TOKEN_BUCKET_RATE, NORTHSTAR_TOKEN_BUCKET_BURST, NORTHSTAR_TOKEN_BUCKET_ACTION, NORTHSTAR_TOKEN_BUCKET_MODE, NORTHSTAR_RRL_ENABLED, NORTHSTAR_RRL_RATE, NORTHSTAR_RRL_SLIP, NORTHSTAR_RRL_ACTION, NORTHSTAR_RATE_LIMIT_FAIL_CLOSE, NORTHSTAR_REBINDING_ENABLED, NORTHSTAR_REBINDING_ACTION, NORTHSTAR_REBINDING_NETWORKS, NORTHSTAR_NODE_NAME, NORTHSTAR_TRACING_ENABLE, NORTHSTAR_TRACING_ENDPOINT, NORTHSTAR_TRACING_SERVICE_NAME, NORTHSTAR_TRACING_SAMPLE_RATE, NORTHSTAR_CONFIG
- `CacheAddr` defaults to `""` (in-memory); set to Valkey address for external cache
- `CacheFile` enables bbolt file-based cache (Low RAM Mode)
- If both v4+v6 enabled → single `::` listener (dual-stack bind)
- If one disabled → separate listeners for the enabled family
- `ConfigPath` — path to TOML file (env `NORTHSTAR_CONFIG`, default `./northstar.toml`)
- `Load()` auto-generates default TOML file if missing (done in main.go pre-flight)
- `Reload()` — re-reads config file + env vars for SIGHUP hot-reload
- `RuntimeConfig` — atomic values for hot-swappable settings (StaleAge, NegativeTTL, NegativeTTLMin, TTLMin, TTLMax, PaddingBlockSize, LogLevel, LogMode, Rebinding); pipeline-affecting settings are rebuilt on reload
- `WriteDefaultConfig(path)` — writes a complete TOML file with all defaults and hierarchy explanation header

#### Secure defaults (out of the box)
- Fixed-window rate limit **50 qps/client** (`RateLimit`/`Hooks.RateLimiting`) and a token bucket **50 qps, burst 100** (`Hooks.TokenBucket`, enabled by default; the token bucket takes precedence when its rate > 0).
- RRL enabled at **200 identical responses/sec**, slip 2, `drop`.
- ANY queries answered with an RFC 8482 HINFO response (`Hooks.AnyQuery`, priority 400).
- In-memory cache capped at **100k entries** (LRU) and upstream TTLs capped at **86400s**.
- EDNS payload clamp: client-advertised sizes are honored only in **512–4096** bytes.
- DNS-rebinding protection enabled (`nxdomain`) for loopback/RFC1918/link-local (incl. cloud metadata)/CGNAT/unspecified/multicast/reserved/ULA IPv4+IPv6 ranges.
- REST API refuses to start without `api_key`; auth compares the `X-API-Key` header in constant time.
- Upstream queries use 0x20 case randomization and replies are validated (transaction ID + question) before caching.
- AXFR/IXFR denied unless the client matches a zone's `allow_transfer` CIDR list.
- QNAME minimization and DNSSEC validation are **off** by default (opt-in); DoT/DoH/DoQ listeners are **on** by default.

### `dns`
- Wire-format types: `Header`, `Question`, `ResourceRecord`, `Message`
- `Message.Parse(data)` — decodes with compression, fresh `visited` map per name read
- `Message.Pack()` — encodes with name compression via suffix map
- `ResourceRecord.A()` / `AAAA()` — typed accessors
- `readName` / `writeName` — unexported label helpers
- `BuildECSOption(clientIP, prefixLen)` — EDNS0 option for ECS
- `RandomizeCase(name)` — 0x20 encoding used for upstream queries (case-insensitive reply match)
- DNSSEC: RRSIG validation helpers (RSASHA256, RSASHA512, ECDSAP256, ECDSAP384, Ed25519)
- TSIG primitives (`dns/tsig.go`): `ParseTSIG`, `PackTSIG`, `ExtractTSIG`, `RemoveTSIG`, `SignMessage`, `VerifyTSIG`, `TSIGHashForAlgorithm` (HMAC-SHA1/224/256/384/512), `TSIGKeyLength`. These are wire-level helpers with unit tests; they are **not wired into zone-transfer authorization** — AXFR/IXFR is gated by per-zone `allow_transfer` CIDRs only.

### `cache`
- `Cache` interface: `Get(ctx, domain, qtype)`, `Peek(ctx, domain, qtype)`, `Set(ctx, entry)`, `Incr(ctx, key, ttl)`, `Delete(ctx, domain, qtype)`, `DeleteDomain(ctx, domain)`, `Len()`, `Evictions()`, `Warmup(ctx, dest Cache)`, `TryLock(ctx, key, ttl)`, `Unlock(ctx, key)`, `Flush(ctx)`, `Close()`
- Three backends: `Memory` (in-memory, `sync.RWMutex`-protected), `Valkey` (Valkey/Redis-compatible, via `valkey-go`), `Bbolt` (file-based, via `go.etcd.io/bbolt`)
- Keyed by `(domain, qtype)` — each query type cached independently
- `NewEntry(domain, qtype, answers, auth, addl, rcode, negativeTTL, ttlMin, ttlMax)` — computes expiry from min TTL or SOA minimum; negative entries have separate TTL
- `Entry.Expired()` — `time.Now().After(ExpiresAt)`
- `Entry.CopyRecordsWithAdjustedTTL()` — deep copies with remaining TTL (floors at 1s)
- `Entry.RCode` — reflects upstream response RCODE
- `Entry.AuthenticData` — AD bit from upstream
- `Entry.Flags` — full upstream header flags
- `Entry.HitCount` / `RecordHit()` — access pattern tracking for LRU eviction
- `Entry.lastHitAt` — timestamp of last access
- Valkey backend: raw `dns.Message.Pack()` wire bytes as value, native key TTL, `valkey.IsValkeyNil` for cache misses
- Bbolt backend: binary value format with version byte, expiration timestamp, hit count
- `Memory` has LRU eviction (container/list + map) with max entry limit
- Eviction goroutine (5min ticker) removes expired entries and expired rate-limit counters
- Cache warming: `Bbolt.Warmup()` iterates entries and pushes to destination cache

### `log`
- Custom `consoleHandler` — colored output in dev mode (DBG=cyan, INF=green, WRN=yellow, ERR=red), plain in prod
- `multiHandler` — writes to both console (colored) and `northstar.log` (JSON)
- `New(levelStr, mode, logDir, maxAge)` — creates `slog.Logger`; level from config (`NORTHSTAR_LOG_LEVEL`, falling back to `debug` in dev mode and `warn` in prod), daily-rotated `northstar.log` (JSON) plus colored console

### Log Level Conventions
Default prod level is `warn`.
- **`Error`** — real service degradation: upstream failures, cache backend errors, drain timeouts, cache set failures, SERVFAIL returned, background refresh failures, response truncation. Also syscall/IO failures.
- **`Warn`** — lifecycle events operators should see in prod: server startup/shutdown, listener addresses, shutdown initiation, draining. Notable anomalies: rate limit exceeded, malformed client requests, Valkey operational errors, DNSSEC validation failures (opportunistic mode).
- **`Info`** — notable operational events visible only when `logLevel=info`: stale-while-revalidate behavior, response truncation, cache backend choice, query log rotation, speed assessment results.
- **`Debug`** — high-frequency per-query tracing: cache hit/miss, query completion, inflight dedup waits. Only visible in dev mode.

### Error Handling Conventions

- **Never silently discard errors.** Every returned error must be handled:
  - Return it to the caller if the caller can meaningfully react.
  - Log it with `slog.Error` (service degradation) or `slog.Warn` (notable anomalies)
    if the operation can degrade gracefully.
  - Only use `slog.Debug` for high-frequency per-query errors (e.g., prefetch failures).
- **Cleanup in error paths**: when a resource must be cleaned up after a failure
  (e.g., close a temp file, remove a temp file), log the cleanup error but never
  mask the original error:
  ```go
  if cerr := f.Close(); cerr != nil {
      slog.Error("failed to close temp file", "error", cerr)
  }
  return originalErr
  ```
- **Deferred Close**: always check and log the error from deferred Close calls:
  ```go
  defer func() {
      if err := f.Close(); err != nil {
          slog.Error("failed to close file", "path", path, "error", err)
      }
  }()
  ```

### `hooks`
- `Lifecycle` enum: `PreResolve`, `PostResolve`, `PreResponse`, `PostResponse`
- `Context` struct carrying request state (`Ctx`, `Request`, `Response`, `Entry`, `ClientIP`, `Network`, `Cache`, `Metrics`, `Send`, `Upstream`, `ECSData`, `PreferredUpstream`, `ForwardOnly`, `ResolveFunc`, `StartTime`, `QMinOriginal`)
- `Hook` interface: `Name()`, `Lifecycle()`, `Priority()`, `Enabled()`, `Handle(*Context) error`
- `ErrHookStop` — short-circuits pipeline (used by AnyQueryHook, AclHook, BlockingHook)
- `Pipeline` — thread-safe sorted slices per lifecycle; `Register()` inserts by priority, `Run()` iterates enabled hooks; `ResolveFunc` lets PreResolve hooks perform side lookups without recursion
- Built-in hooks, grouped by lifecycle and priority:
  - **PreResolve**
    - `DHCPHook` (45) — DHCP lease resolution for LAN clients
    - `ForwardingZoneHook` (55) — forward-only/forward-first zone delegation
    - `SpecialDomainHook` (60) — RFC 6761 handling
    - `RateLimitHook` (100) — per-client fixed-window limit via cache.Incr, or a token bucket (memory or Valkey-backed)
    - `AclHook` (150) — network ACL evaluation
    - `AuthoritativeHook` (160) — local zone serving + DNSSEC signing + AXFR/IXFR; runs after ACLs and rate limits so local answers are protected too
    - `BlockingHook` (200) — blocklist/allowlist/RPZ/per-domain rate limit, URL sources, analytics
    - `QMinimizerPreHook` (300) — RFC 7816 progressive QNAME minimization via ResolveFunc (NXDOMAIN cut → early answer)
    - `AnyQueryHook` (400) — RFC 8482 ANY handling
    - `EcsHook` (600) — EDNS client subnet injection
  - **PostResolve**
    - `QMinimizerPostHook` (301) — restore original name
    - `Dns64Hook` (500) — AAAA synthesis from cached A records (must run after resolution, hence PostResolve)
    - `DnssecHook` (700) — RRSIG verification + trust anchor validation
  - **PreResponse**
    - `ResponseRateLimitHook` (800) — RRL with slip/truncate/drop
  - **PostResponse**
    - `QueryLogHook` (900) — CSV query log with daily rotation
    - `ClientStatsHook` (910) — per-client statistics collector
- All hooks enable/disable and reorderable via config

### `lock`
- Distributed mutex backed by Valkey (`SET NX EX` for TryLock, Lua script for safe Unlock)
- `NewMutex(client, key, ttl)` — generates random owner ID
- `InProcessMutex` — in-process sync.Mutex fallback for non-Valkey backends

### `node`
- `InstanceID()` — random UUID generated once per process via `crypto/rand`
- `NodeName(cfgName)` — configurable name, falls back to `os.Hostname()`

### `resolver`
- No globals except `inflightCalls` map and `pipelinePtr` atomic (package-level, shared across listeners)
- `SetPipeline(p)` — atomically swaps the hook pipeline; called at startup and on SIGHUP reload
- `processQuery` loads the current pipeline via `pipelinePtr.Load()` on each request
- `Serve(ctx, Listener, group, cache, runtimeCfg, m)` (UDP) / `ServeTCP(..., maxTCPConns)` — accept loops with 1s deadline for ctx polling, graceful drain (5s timeout)
- `ServeDOT(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)` — TCP + TLS, delegates to handleTCPConnection
- `ServeDOH(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)` — HTTP server on /dns-query, POST + GET methods
- `ServeDOQ(ctx, addr, tlsCfg, group, cache, runtimeCfg, m)` — QUIC listener via quic-go, per-stream query
- Hot-reloaded settings (stale age, TTL/negative-TTL caps, EDNS padding, rebinding policy, log level/mode) come from `*config.RuntimeConfig`; rate-limit and hook changes are applied by rebuilding the pipeline
- SO_REUSEPORT: `listenConfig(reusePort bool)` returns `net.ListenConfig` with `Control` func setting SO_REUSEPORT socket option
- Multiple workers: when `ReusePortWorkers > 1`, main.go spawns N goroutines per listener with independent sockets
- `inflightKey{domain, qtype}` / `inflightCall{done, entry, err, once}` — dedup concurrent queries
- `refreshCache()` — background goroutine for stale-while-revalidate
- `fetchFromUpstream()` — acquires a connection, forwards the query (UDP/TCP/TLS/DoH/DoQ) with 0x20 case randomization, validates the reply ID/question, applies TTL/negative-TTL/ECS/padding/rebinding policies, strips OPT, and releases the connection; measures latency
- `clientEDNS()` — parses OPT for client payload size (clamped to 512–4096) and DO bit/version
- `stripOPT()` — removes OPT record before caching
- On upstream error → SERVFAIL (RCODE 2), never caches failures
- Response truncation (TC bit) when packed message exceeds `maxPayload`
- Workers spawned via `go handleRequest(...)` / `go handleTCPConnection(...)`
- TCP/DoT reads: `SetReadDeadline(10s)`, goroutine closes conn on `ctx.Done()`
- TCP/DoT writes: `SetWriteDeadline(10s)` in `writeTCPResponse()`
- Upstream writes: `SetWriteDeadline(10s)`, goroutine closes conn on `ctx.Done()`
- Failed inflight calls → removed from map, fall through to direct upstream fetch
- Cross-node dedup: Valkey-based TryLock before upstream fetch; losers poll Peek() with 50ms interval

### `pool` (top-level package, not `resolver/pool`)
- `Pool` struct — `[]idleConn` slice, `sync.Mutex`, max idle count, idle timeout
- `New(upstream, network, maxIdle, idleTO)` — UDP or TCP pool for one upstream address
- `Acquire(ctx)` — pops from idle or dials; `Release(conn, err)` — returns to pool on nil err, closes on error or if full/closed
- `SetTLSConfig(tc)` — enables TLS for pooled TCP connections
- `sweeper()` — goroutine ticks at `idleTO / 2`, evicts stale idle connections
- Pools are created inside `upstream.NewGroup` per upstream (not in `main.go`)

### `upstream`
- `Upstream` struct — `Name`, `Config`, `UDPPool`, `TCPPool`, `DoH`/`DoQ` client, `healthy` atomic, `failCount`, `ewmaLatency`
- `Group` struct — upstream list sorted by priority/latency, `byName` map, conditional routes, concurrency limit, health checker
- `Group.SelectN(ctx, domain, n)` — returns N healthiest upstreams for a domain (considering conditional routes)
- `Group.GetByName(name)` — for ACL route lookups
- Concurrent forwarding: when `UpstreamConcurrency > 1`, queries N upstreams in parallel and returns the first valid response
- Selection: respects `PreferredUpstream` from an ACL `route` rule, health status, priority tier, and EWMA latency
- `HealthChecker` — periodic probes (jittered interval), tracks fail count, demotes/promotes upstreams
- Speed assessment: 5-minute ticker logs EWMA latency rankings
- Adaptive timeouts: `Upstream.AdaptiveTimeout()` = max(static, EWMA * factor)
- `DoHClient` — HTTP POST to DoH URL with application/dns-message content type
- `DoQClient` — QUIC-based DNS query via quic-go
- Upstream config: `address`, `priority`, `timeout`, `tcp_only`, `tls`, `tls_server_name`, `doh_url`, `doq`, `health_check`, `health_interval`, `health_timeout`, `max_fails`, `adaptive_timeout_factor`, `http_proxy_address`, `http_proxy_auth`, `http2_enabled`, `max_idle_conns_per_host`

### `filter`
- `Filter` struct — `blocklist *List` + `allowlist *List` with wildcard/glob support
- `List` — `[]rule` with raw string + isWildcard bool
- `RPZSet` — Response Policy Zones, each with `*List` + `Action`
- `Match(domain)` — checks allowlist first (takes precedence), then blocklist
- `MatchRPZ(domain)` — checks RPZ entries
- Parser supports: bare domain, `*.example.com`, `||example.com^` (AdGuard), `0.0.0.0 example.com` (Pi-hole), comments (`#`/`!`)
- URL sources: `NewURLSource(url, interval)` — auto-downloads blocklists from URLs with periodic refresh
- Hot-reload via `LoadFiles()` / `LoadRPZFiles()` — atomically swaps rule sets

### `zone`
- `Zone` struct — `Name`, `Records []Record`, `DNSSEC *DNSSECConfig`, `SigningKey crypto.Signer`, `byName map`, `ZSKKey`, `KSKFile`, `Rollover *ZoneRollover`, `Views []ZoneView`
- `Set` struct — sorted zones by name length desc (longest suffix first)
- `Record` interface: `DNSName()`, `DNSType()`, `TTL()`, `RData()` (wire format)
- Concrete record types: `ARecord`, `AAAARecord`, `CNAMERecord`, `NSRecord`, `MXRecord`, `SOARecord`, `TXTRecord`, `SRVRecord`, `DNSKEYRecord`, `RRSIGRecord`, `NSECRecord`, `NSEC3Record`, `NSEC3PARAMRecord`
- `ParseZoneConfig(cfg ZoneConfig)` — builds Zone from config, including `Rollover`
- `FindBest(name)` / `Set.Lookup(name)` — longest-suffix zone match
- `BuildResponse(req, zone, qname, qtype)` — builds DNS response with NXDOMAIN/NODATA as appropriate
- `BuildViewResponse(req, zone, qname, qtype, viewRecords)` — split-horizon response from view records
- `AttachDNSSEC(zone, resp, req, key)` — attaches RRSIG, NSEC/NSEC3, DNSKEY records; publishes extra rollover keys
- DNSSEC signing: ECDSA P-256/P-384 key loading/generation, RRSIG generation, NSEC chain building, NSEC3 hash computation with configurable iterations/salt/opt-out
- `GenerateKey(path, algorithm)` — auto-generates signing key with 10-year validity
- `ZoneRollover` — independent ZSK and KSK rotation state machines (double-KSK pre-publish → DS propagation `max(PrePublish, 2×SOA TTL)` → overlap → cleanup) with zero-downtime re-signing; `SigningKey()`/`ActiveKSK()` are mutex-guarded
- `AllowTransfer(clientIP)` — deny-by-default; requires a match against the zone's `allow_transfer` CIDRs
- `BuildAXFRMessages(zone)` / `BuildIXFRMessages(zone)` — zone transfer message construction from the `ZoneHistory` diff

### `acl`
- `Rule` struct — `Name`, `Action` (allow/refuse/drop/route), `Subnet *net.IPNet`, `Zone`, `Protocol`, `Upstream`
- `RuleSet` struct — sorted rules for sequential matching
- `Match(clientIP, zone, protocol)` — returns first matching rule or nil
- All fields optional — empty field = match any

### `dhcp`
- `Watcher` struct — polls DHCP lease files on a configurable interval; `format` is `dnsmasq` (default) or `isc`
- `Lease` struct — MAC, IP, hostname, expiry parsed from lease file (`DnsmasqParser`, `ISCParser`); ISC parser keeps the last block per IP, skips free/abandoned/released states, and handles `ends never`
- `BuildDHCPZone(domain, ttl)` — builds an authoritative zone from active leases
- `DHCPHook` (PreResolve, prio 45) — resolves hostname and PTR queries from DHCP leases

### `api`
- `Server` struct — wraps config, upstream group, cache, metrics, blocking hook, authoritative hook, ACL hook
- `envelope` — JSON response envelope `{ok, data, error}`
- Auth via the `X-API-Key` header only (query parameters are rejected; health endpoint unauthenticated)
- REST API at `/api/v1/*` on configurable port (default 9163), optionally over TLS (`api_tls_enable`)
- Full CRUD for upstreams, zones, ACLs; cache inspection/management; filter status/reload; system health/status/config; blocking analytics; client statistics

### `tls`
- `ServerConfig(cfg)` — creates `*tls.Config` for DoT/DoH/DoQ server listeners and the optional HTTPS API (`api_tls_enable`)
- `ClientConfig(cfg, serverName)` — creates `*tls.Config` for upstream TLS connections
- `ensureSelfSigned(certFile, keyFile)` — auto-generates ECDSA P-256 self-signed cert (1 year validity, SAN: localhost, northstar.local, 127.0.0.1, ::1)

### `tracing`
- `Config` struct — `Enable`, `Endpoint`, `ServiceName`, `SampleRate`, `InstanceID`, `NodeName`
- `Init(cfg)` — creates OTLP gRPC exporter, batch span processor, tracer provider
- `SetTracer(t)` — registers tracer for use across packages
- 4 span types: `dns.query`, `dns.resolve`, `dns.upstream_query`, `dns.hook.<name>`
- Resource attributes: `service.name`, `service.instance.id`, `node.name`
- Sampler: ParentBased(TraceIDRatioBased, sampleRate)
- Graceful shutdown with 5s timeout
- Noop tracer fallback when disabled or on init error

### `metrics`
- `Metrics` struct with 18+ collectors + custom `prometheus.Registry`
  - `QueriesTotal` — CounterVec by `qtype`
  - `CacheLookups` / `CacheHits` — Counter
  - `CacheEvictionsTotal` — CounterVec by `backend` (memory/valkey/bbolt)
  - `NegativeCacheLookups` / `NegativeCacheHits` — Counter
  - `UpstreamLatency` — HistogramVec by `name` (buckets: 1ms–5s)
  - `UpstreamProbeDuration` — HistogramVec by `name`
  - `UpstreamQueries` / `UpstreamFails` — CounterVec by `name`
  - `UpstreamConditionalHits` — CounterVec by `name`, `pattern`
  - `UpstreamHealthy` — GaugeVec by `name`
  - `ErrorsTotal` — CounterVec by `type` (parse_error, rate_limited, servfail)
  - `ActiveHandlers` — Gauge
  - `BlockedTotal` — CounterVec by `action`, `qtype`
  - `DnssecValidationStatus` — CounterVec by `status`
  - `Dns64SynthesesTotal` — Counter
  - `EcsQueriesTotal` — CounterVec by `family`
  - `ZoneQueriesTotal` — CounterVec by `zone`, `qtype`
- `New()` — creates registry and registers all collectors
- `Handler()` — `promhttp.HandlerFor(m.Registry, ...)`
- `Serve(ctx, addr, m)` — HTTP server on address, `/metrics` handler, graceful shutdown

## Dependencies
- `github.com/joho/godotenv` — `.env` loading
- `github.com/valkey-io/valkey-go` — Valkey/Redis-compatible cache backend
- `github.com/prometheus/client_golang/prometheus` — Prometheus metrics
- `github.com/prometheus/client_golang/prometheus/promhttp` — HTTP handler for metrics
- `go.etcd.io/bbolt` — file-based cache backend (Low RAM Mode)
- `github.com/quic-go/quic-go` — DNS-over-QUIC transport
- `go.opentelemetry.io/otel` — OpenTelemetry tracing SDK + OTLP gRPC exporter

## Tests
- 53 test files / ~490 tests across the packages
- `internal/testutil/` — shared helpers: MockUpstream (UDP/TCP), DNS builders, metrics/config/group factories, SendUDPQuery
- `resolver/testdata/domains.go` — 1000+ curated domains (popular, niche, IDN, edge, diverse TLDs)
- `resolver/output_test.go` — integration test comparing northstar vs 9.9.9.9/8.8.8.8/1.1.1.1 (build tag `integration`)
- `resolver/blast_test.go` — blast tests: concurrent throughput, cache stress, inflight dedup stress
- `resolver/bench_test.go` — benchmarks: resolve cache hit/miss/NXDOMAIN, parse message, pack message, concurrent resolve
- Cross-node integration tests (docker-compose.test.yml) — 2 northstar instances + 1 Valkey; 7 tests for lock, stampede, stale-revalidate, rate-limit, cache flush, coordination, DNS query
- RFC correctness tests — EDNS version negotiation, truncation, unknown RR types, special-use domains, negative caching, class handling, name compression
- Fuzz tests — 3 fuzz functions (parse message, compression pointers, write/read name), 380k+ execs
- Recipes:
  - `just test` — basic tests (no race, no cover)
  - `just test-fast` — `go test -count=1 -race -shuffle=on ./...`
  - `just test-cover` — `go test -coverprofile=coverage.out -covermode=atomic ./...`
  - `just test-all` — `go test -count=1 -race -shuffle=on -tags=integration -coverprofile=...`
  - `just test-blast` — blast + benchmark tests only
  - `just bench` — all benchmarks

After big changes and before commits, run `just check` to run all tests and linters.

## Usage (Docker-only)

The server runs exclusively inside Docker containers.

### Production (distroless)
```shell
docker compose up northstar
```

### Development (hot-reload with air)
```shell
docker compose up northstar-dev
```
### Lint
```shell
just lint
```

## New Features

After big changes and before commits, run `just check` to run all tests and linters.
Add new features to `README.md`.

### Git

For commits use commonly used conventions and prefix commit messages with `feat:`, `fix:`, `docs:`, `style:`, `refactor:`, `test:`, or `chore:`.

## Build
- `Dockerfile` — multi-stage, `gcr.io/distroless/static-debian12:nonroot`, ~5 MB, non-root (uid 65532)
- `Dockerfile.dev` — `golang:1.26-alpine` + `github.com/air-verse/air` hot reload
- `CGO_ENABLED=0 go build -ldflags="-s -w"` (inside Dockerfile; local builds optional)

## Docker
- `docker-compose.yml` — three services (`northstar`, `northstar-dev`, `valkey`), `cap_add: NET_BIND_SERVICE` for ports <1024
- Valkey service: `valkey/valkey:8-alpine`, ephemeral (no volume), `restart: unless-stopped`
- Default port 8053 (override via `NORTHSTAR_DNS_PORT`)
- Resource limits: 2 CPUs, 2048M memory per service
- `.env` + `environment:` compose block for configuration
- `docker-compose.test.yml` — 2 northstar instances + 1 Valkey for cross-node integration tests
- Multi-node same-host: set `NORTHSTAR_REUSE_PORT=true`, shared `NORTHSTAR_CACHE_ADDR=valkey:6379`, distinct ports for metrics/API
- Cross-node dedup: uses `cache.TryLock` via Valkey; each node's `inflightCalls` map adds fast local dedup on top

## License
- MIT + Commons Clause v1.0 — see `LICENSE`
- Permits personal, home, and non-profit use
- Prohibits selling the software itself (i.e., distributing or offering it as a service without adding significant value)
