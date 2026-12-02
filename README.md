# NorthStar

[![Go](https://img.shields.io/badge/Go-1.26.2-blue?logo=go)](https://go.dev)
[![License](https://img.shields.io/badge/License-MIT_+_Commons_Clause-yellow)](#license)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)](https://github.com/bata94/northstar/pulls)
[![Go Reference](https://pkg.go.dev/badge/github.com/bata94/northstar.svg)](https://pkg.go.dev/github.com/bata94/northstar)
[![Go Report Card](https://goreportcard.com/badge/github.com/bata94/northstar)](https://goreportcard.com/report/github.com/bata94/northstar)

A lightweight, high-performance recursive DNS forwarder with on-device caching, per-client rate limiting, DNSSEC validation, authoritative zones, encrypted transports (DoT/DoH/DoQ), a REST API, and a hook-based middleware pipeline. Designed as an alternative to Technitium, AdGuard Home, or Pi-hole for users who want full visibility and control over their DNS infrastructure.

Disclaimer: This is a prototype. A lot of it is AI-coded as a proof of concept. The goal is to land all features first, then refactor to production quality once the design is validated.
Until v1.0.0 changes are rapid and not checked for backwards-compatibility! Development is done in the main branch. After v1.0.0, feature branches with stable patch releases and potentially breaking changes in minor/major releases.

Built for Docker, configured via TOML and environment variables, instrumented with Prometheus and OpenTelemetry out of the box.

## Features

### DNS Forwarding & Upstream Management
- **DNS forwarding** — queries forwarded to any upstream resolver over UDP, TCP, TLS, DoH, or DoQ
- **Multiple upstreams** — configure multiple resolvers with priority tiers (primary/fallback)
- **Health checking** — periodic probes with automatic failover; unhealthy upstreams removed from rotation
- **Concurrent forwarding** — query multiple upstreams in parallel; return first valid response
- **Speed assessment** — periodic EWMA latency measurement; automatically prefer fastest upstreams
- **Adaptive timeouts** — per-upstream timeouts based on historical latency
- **Conditional forwarding** — route by domain suffix (e.g., `*.internal.corp` → private resolver)
- **Upstream connection pooling** — reusable UDP and TCP connections with configurable idle limits
- **HTTP CONNECT proxy for DoH upstream** — tunnel outbound DoH queries through an egress proxy
- **HTTP/2 connection coalescing for DoH upstream** — reuse a single connection for concurrent queries to the same upstream

### Caching
- **In-memory or Valkey-backed cache** — shared cache for multi-instance deployments
- **bbolt file-based cache** — on-disk storage for low RAM mode (`NORTHSTAR_CACHE_FILE`)
- **Negative caching (RFC 2308)** — cache NXDOMAIN and NODATA with separate TTLs
- **TTL overwrite** — configurable global min/max TTL
- **LRU eviction** — configurable max entry count evicts oldest + least-used entries
- **Hit counter + last-hit timestamp** — per-entry access patterns
- **Stale-while-revalidate** — serve stale entries while refreshing in background
- **Cache persistence to disk on shutdown** — save in-memory cache to file for warm restart
- **Adaptive prefetch** — proactively refresh popular entries before expiry (configurable threshold and window)
- **Aggressive negative TTL override** — separate min/cap for negative TTL, overrides SOA minimum
- **Cache stampede prevention** — cross-node distributed lock + poll for thundering herd avoidance

### Blocking & Filtering
- **Blocklists** — file-based, one domain per line, wildcard support (`*.example.com`)
- **Allowlists** — takes precedence over blocklists
- **Configurable block action** — NXDOMAIN / sinkhole (127.0.0.1) / REFUSED / silent drop
- **Response Policy Zones (RPZ)** — policy zone file support
- **Format compatibility** — AdGuard Home (`||example.com^`) and Pi-hole (`0.0.0.0 example.com`) formats
- **Per-domain rate limiting** — limit queries to specific domains to prevent DDoS amplification
- **URL-based blocklist sources** — auto-download from URLs with periodic refresh and local caching
- **Ad blocking analytics** — top blocked domains, top blocked clients, blocked-vs-allowed ratios via API
- **Hot-reload** — SIGHUP reloads filter files without restart

### Authoritative DNS Zones
- **Full RFC 1035 zone serving** — SOA, NS, A, AAAA, CNAME, MX, TXT, SRV records
- **Longest-suffix matching** — zone lookup by most specific parent domain
- **DNSSEC signing** — RRSIG generation with ECDSA P-256/P-384, NSEC chain, DNSKEY inclusion
- **Auto-generated signing keys** — if no key file configured
- **NSEC3 support** — authenticated denial of existence with configurable iterations, salt, and opt-out
- **DNSSEC key rollover (KSK/ZSK)** — automated rotation with overlap period and zero-downtime re-signing
- **Zone transfers (AXFR/IXFR)** — outbound zone transfers for secondary DNS replication
- **Split-horizon views** — different responses per client subnet via ACL-based views
- **Full CRUD via API** — manage zones at runtime

### Encrypted Transports
- **DNS-over-TLS (DoT)** — client-facing listener + upstream support on port 853
- **DNS-over-HTTPS (DoH)** — client-facing listener + upstream support on port 443
- **DNS-over-QUIC (DoQ)** — client-facing listener + upstream support on port 853
- **Auto self-signed certificates** — generated on first run (ECDSA P-256, valid 1 year)

### DNS Protocol
- **DNSSEC validation** — RRSIG verification with "required" or "opportunistic" mode
- **DNSSEC passthrough** — preserves DO and AD bits between client and upstream
- **ANY query handling (RFC 8482)** — respond with HINFO instead of forwarding
- **EDNS Client Subnet (ECS / RFC 7871)** — forward client subnet for geo-aware responses
- **DNS64 / NAT64 (RFC 6147)** — synthesize AAAA records for IPv6-only clients
- **QNAME minimization (RFC 7816)** — progressive suffix (NS) lookups with RFC 8020 NXDOMAIN cuts
- **0x20 case randomization** — randomizes the query-name case sent upstream to raise the bar for off-path spoofing
- **Special-use domain handling (RFC 6761)** — localhost, invalid, test, example, local
- **EDNS padding (RFC 7830)** — configurable block-size padding for query privacy over encrypted transports
- **DNSSEC trust anchor store (RFC 5011 hold-down state)** — loads anchors from a file and tracks observed keys during validation
- **EDNS0** — respects client payload size; truncates with TC bit when necessary

### Advanced Networking
- **DNS forwarding zones** — delegate resolution for entire zones to specific upstreams with forward-only or forward-first semantics
- **DHCP integration** — consume DHCP lease files (dnsmasq or ISC dhcpd format) for automatic hostname resolution of LAN clients
- **Zone transfers (AXFR/IXFR)** — outbound zone transfers for secondary DNS replication; denied by default, allowed per-zone via `allow_transfer` CIDRs (the `dns` package also ships TSIG wire helpers, but transfer auth is CIDR-based)
- **Split-horizon DNS** — zone views keyed by client subnet; different responses per network

### Access Control & Rate Limiting
- **Network-level ACLs** — per-listener IP whitelist/blacklist
  - Block/allow by client subnet (CIDR)
  - Zone-restricted access (which clients can query which zones)
  - Upstream routing (different upstreams per client subnet)
  - Protocol restrictions (limit certain subnets to UDP only)
- **Per-client rate limiting** — fixed-window counters, shareable across instances via Valkey
- **Token bucket rate limiting** — burst support with configurable rate, burst, and action (memory or Valkey backend)
- **Response Rate Limiting (RRL)** — limit identical responses to the same client; slip/truncate/drop actions
- **Per-client statistics** — track query patterns per client IP (top domains, blocked/allowed, qtype) exposed via API
- **TCP connection limits per client** — separate from query rate limiting
- **Configurable action** — SERVFAIL or silent drop for rate-limited queries

### Tooling & Configuration
- **TOML config file** — single config format with env var override hierarchy
- **Configuration validation** — `northstar check-config` validates the config file and reports all errors before starting
- **Parallel zone parsing** — parse authoritative zone files concurrently at startup to reduce cold-start latency

### REST API
- **System** — health, status, config endpoints
- **Upstreams** — CRUD upstream resolvers with TOML persistence
- **Cache** — stats, inspect, flush, delete by domain/qtype
- **Blocking** — list blocklists/allowlists, reload, test domain, stats
- **Zones** — CRUD authoritative zones
- **ACLs** — CRUD access control rules
- **Auth** — `X-API-Key` header (query parameters are not accepted)
- **Port** — 9163 (configurable)
- **TLS** — optional HTTPS listener using the shared TLS certificate (`api_tls_enable`)

### Observability
- **Prometheus metrics** — 18+ collectors (queries, cache, upstream, blocking, DNSSEC, DNS64, ECS, zones)
- **OpenTelemetry tracing** — OTLP gRPC exporter with 4 span types (query, resolve, upstream, hook)
- **pprof debug endpoints** — CPU, memory, goroutine, mutex profiling
- **Rotatable query log (CSV)** — per-request log via PostResponse hook with daily rotation
- **Grafana dashboard** — pre-built at [`grafana/dashboard.json`](grafana/dashboard.json)
- **Structured logging** — colored console in dev mode, JSON file for production

### Multi-Node & Scaling
- **SO_REUSEPORT** — multiple listener goroutines sharing the same port for better CPU utilization
- **Instance identity** — UUID per process, configurable NodeName
- **Distributed lock package** — Valkey-based `SET NX EX` + Lua safe unlock; in-process fallback
- **Cross-node cache coordination** — stampede prevention, stale-revalidate, rate-limit counters
- **Rate limit fail-close** — on Valkey error, fail closed (SERVFAIL all) vs fail open (allow all)

## Roadmap

The audit and implementation plan in [Plan.md](./Plan.md) is complete (Phases 1–5:
security hardening, correctness fixes, refactoring/TOML-only config, new features, docs).
Everything documented above is implemented. The only remaining backlog item is optional
**Lua scripting** for user-defined hook logic.

## Quick Start

```shell
docker compose up northstar-dev
dig @localhost -p 8053 example.com
```

For production:

```shell
docker compose up northstar
```

> Port 8053 is the default. Set `NORTHSTAR_DNS_PORT=53` and add `cap_add: NET_BIND_SERVICE` to the compose service for privileged port binding.

## Configuration

NorthStar layers three configuration sources with a clear override hierarchy:

```
built-in defaults  <  TOML config file  <  environment variables
```

**Environment variables always win** — if a restart with different env vars should override a config file value, just set the env var.

### Config file

On first startup, the server auto-generates a default `northstar.toml` with all settings and explanatory comments. You can edit this file and the server will pick it up on restart (or on `SIGHUP`). Only TOML is supported; a `.yaml` path is rejected with a clear error.

To use a custom path, set `NORTHSTAR_CONFIG`:

```shell
export NORTHSTAR_CONFIG=/etc/northstar/config.toml
```

### Environment variables

| Variable | Default | Description |
|---|---|---|
| `NORTHSTAR_CONFIG` | `./northstar.toml` | Path to TOML config file (auto-generated if missing) |
| `NORTHSTAR_MODE` | `prod` | Runtime mode. `dev` enables colored console output |
| `NORTHSTAR_DNS_PORT` | `53` | DNS listener port (UDP and TCP) |
| `NORTHSTAR_UPSTREAM` | `8.8.8.8:53` | Upstream resolver address (legacy, use `[[upstreams]]` in TOML) |
| `NORTHSTAR_CACHE_ADDR` | _(empty)_ | Valkey address (`host:port`). Empty uses in-memory cache |
| `NORTHSTAR_CACHE_FILE` | _(empty)_ | Path to bbolt cache file for on-disk storage |
| `NORTHSTAR_CACHE_PERSIST_PATH` | _(empty)_ | Path to persist in-memory cache on graceful shutdown |
| `NORTHSTAR_CACHE_PREFETCH_ENABLE` | `false` | Enable adaptive prefetch of popular cache entries |
| `NORTHSTAR_CACHE_PREFETCH_THRESHOLD` | `5` | Hit count threshold to trigger prefetch |
| `NORTHSTAR_CACHE_PREFETCH_WINDOW` | `30` | Seconds before expiry to start prefetching |
| `NORTHSTAR_CACHE_PREFETCH_INTERVAL` | `30` | Seconds between prefetch scan cycles |
| `NORTHSTAR_DNS_IPV4_DISABLE` | `false` | Disable IPv4 listener |
| `NORTHSTAR_DNS_IPV6_DISABLE` | `false` | Disable IPv6 listener (default: dual-stack `::`) |
| `NORTHSTAR_TCP_DISABLE` | `false` | Disable TCP listener |
| `NORTHSTAR_DNS_RATE_LIMIT` | `50` | Max queries/second per client (legacy fixed-window; `0` disables) |
| `NORTHSTAR_DNS_STALE_AGE` | `60` | Seconds to serve stale entries while refreshing in background |
| `NORTHSTAR_DNS_NEGATIVE_TTL` | `3600` | TTL cap for negative cache entries (NXDOMAIN/NODATA) |
| `NORTHSTAR_DNS_NEGATIVE_TTL_MIN` | `0` | Minimum negative TTL override (0 = no override) |
| `NORTHSTAR_DNS_TTL_MIN` | `0` | Minimum TTL override (0 = no override) |
| `NORTHSTAR_DNS_TTL_MAX` | `86400` | Maximum TTL override (0 = no override) |
| `NORTHSTAR_DNS_CACHE_MAX_ENTRIES` | `100000` | Max cache entries before LRU eviction |
| `NORTHSTAR_MAX_TCP_CONNS_PER_CLIENT` | `0` | Max concurrent TCP connections per client IP (0 = unlimited) |
| `NORTHSTAR_UPSTREAM_POOL_SIZE` | `10` | Max idle upstream connections per pool (UDP + TCP separate) |
| `NORTHSTAR_UPSTREAM_POOL_IDLE` | `30` | Seconds before an idle upstream connection is closed |
| `NORTHSTAR_UPSTREAM_CONCURRENCY` | `1` | Max upstreams to query in parallel (0/1 = disabled) |
| `NORTHSTAR_LOG_LEVEL` | `warn` | Log level: `debug`, `info`, `warn`, `error` |
| `NORTHSTAR_LOG_MODE` | _(matches MODE)_ | Log mode override. `dev` adds color to console output |
| `NORTHSTAR_LOG_DIR` | `.` | Log file output directory |
| `NORTHSTAR_LOG_RETENTION` | `7` | Days to retain log files |
| `NORTHSTAR_TZ` | _(empty)_ | Timezone (e.g. `Europe/Berlin`) |
| `NORTHSTAR_METRICS_ENABLE` | `false` | Enable Prometheus metrics endpoint |
| `NORTHSTAR_METRICS_PORT` | `9153` | Metrics HTTP server port |
| `NORTHSTAR_DEBUG_ENABLE` | `false` | Enable pprof debug endpoints |
| `NORTHSTAR_TLS_CERT_FILE` | _(auto)_ | TLS certificate file path |
| `NORTHSTAR_TLS_KEY_FILE` | _(auto)_ | TLS key file path |
| `NORTHSTAR_TLS_CA_FILE` | _(empty)_ | TLS CA file for mutual TLS |
| `NORTHSTAR_TLS_MIN_VERSION` | `1.2` | Minimum TLS version (`1.2` or `1.3`) |
| `NORTHSTAR_TLS_AUTO_SELF_SIGNED` | `true` | Auto-generate self-signed cert if missing |
| `NORTHSTAR_DOT_ENABLED` | `true` | Enable DNS-over-TLS listener |
| `NORTHSTAR_DOT_PORT` | `853` | DoT listener port |
| `NORTHSTAR_DOH_ENABLED` | `true` | Enable DNS-over-HTTPS listener |
| `NORTHSTAR_DOH_PORT` | `443` | DoH listener port |
| `NORTHSTAR_DOQ_ENABLED` | `true` | Enable DNS-over-QUIC listener |
| `NORTHSTAR_DOQ_PORT` | `853` | DoQ listener port |
| `NORTHSTAR_EDNS_PADDING_BLOCK_SIZE` | `0` | EDNS padding block size (power of 2). 0 = disabled |
| `NORTHSTAR_DNS64_PREFIX` | `64:ff9b::/96` | NAT64 prefix for DNS64 synthesis |
| `NORTHSTAR_ECS_PREFIX_V4` | `24` | Source prefix length for IPv4 ECS |
| `NORTHSTAR_ECS_PREFIX_V6` | `56` | Source prefix length for IPv6 ECS |
| `NORTHSTAR_API_ENABLE` | `false` | Enable REST API |
| `NORTHSTAR_API_PORT` | `9163` | REST API port |
| `NORTHSTAR_API_KEY` | _(empty)_ | API authentication key — **required** when the API is enabled; the server refuses to start without it |
| `NORTHSTAR_API_TLS_ENABLE` | `false` | Serve the REST API over HTTPS using the shared TLS certificate |
| `NORTHSTAR_REUSE_PORT` | `true` | Enable SO_REUSEPORT for multi-worker listeners |
| `NORTHSTAR_REUSE_PORT_WORKERS` | `0` | Number of REUSEPORT worker goroutines (0 = auto) |
| `NORTHSTAR_TOKEN_BUCKET_RATE` | `50` | Token bucket refill rate (queries/sec). 0 = disabled |
| `NORTHSTAR_TOKEN_BUCKET_BURST` | `100` | Token bucket burst size |
| `NORTHSTAR_TOKEN_BUCKET_ACTION` | `servfail` | Token bucket action (`servfail` or `drop`) |
| `NORTHSTAR_TOKEN_BUCKET_MODE` | `memory` | Backend for token bucket (`memory` or `valkey`) |
| `NORTHSTAR_RRL_ENABLED` | `true` | Enable Response Rate Limiting |
| `NORTHSTAR_RRL_RATE` | `200` | RRL max identical responses/sec |
| `NORTHSTAR_RRL_SLIP` | `2` | RRL slip factor (every Nth response allowed through) |
| `NORTHSTAR_RRL_ACTION` | `drop` | RRL action (`drop` or `truncate`) |
| `NORTHSTAR_RATE_LIMIT_FAIL_CLOSE` | `false` | Fail closed (SERVFAIL) on rate-limit backend error |
| `NORTHSTAR_REBINDING_ENABLED` | `true` | Block private/link-local/metadata IPs in upstream answers (DNS-rebinding protection) |
| `NORTHSTAR_REBINDING_ACTION` | `nxdomain` | Rebinding action (`nxdomain` or `filter`) |
| `NORTHSTAR_REBINDING_NETWORKS` | _(built-in list)_ | Comma-separated CIDRs to block; empty = built-in default list |
| `NORTHSTAR_NODE_NAME` | _(hostname)_ | Human-readable node name |
| `NORTHSTAR_TRACING_ENABLE` | `false` | Enable OpenTelemetry tracing |
| `NORTHSTAR_TRACING_ENDPOINT` | `localhost:4317` | OTLP gRPC endpoint |
| `NORTHSTAR_TRACING_SERVICE_NAME` | `northstar` | Service name for traces |
| `NORTHSTAR_TRACING_SAMPLE_RATE` | `0.1` | Trace sample rate (0.0–1.0) |

> `NORTHSTAR_REBINDING_*` is environment-variable only: there is no `[rebinding]` TOML table yet.
> All other settings can be set in `northstar.toml` and are overridden by the matching env var.

## Security defaults

northstar ships with security-relevant features **enabled by default**:

- **Rate limiting** — token bucket at 50 qps/client (burst 100), plus RRL limiting
  identical responses to 200/sec.
- **Amplification clamp** — client-advertised EDNS payload sizes are honored only up to
  4096 bytes (minimum 512), so a spoofed 64-byte query cannot elicit a ~1000× response.
- **ANY minimization** — ANY queries get an RFC 8482 HINFO response instead of being
  forwarded (which would make the server an amplification vector).
- **Cache & TTL caps** — the in-memory cache is limited to 100k entries (LRU) and upstream TTLs are
  capped at 86400s, preventing water-torture memory exhaustion.
- **DNS-rebinding protection** — A/AAAA answers resolving to loopback, RFC1918,
  link-local (`169.254.0.0/16` incl. cloud metadata IPs), CGNAT, multicast, unspecified,
  and ULA/link-local IPv6 ranges are turned into NXDOMAIN (or filtered) before caching.
  Controlled via `NORTHSTAR_REBINDING_*`.
- **API auth mandatory** — enabling the REST API without an API key is refused at startup.
  The key is accepted via the `X-API-Key` header only and compared in constant time.
- **Upstream reply validation** — upstream responses are checked against the outgoing
  query (random transaction ID + question match) before they are cached.
- **Zone transfers denied by default** — AXFR/IXFR requires the client to match a zone's
  `allow_transfer` CIDR list; authoritative queries also pass through ACLs and rate limits.

To revert any of these, set the corresponding env var or config file value (see the
table above), e.g. `NORTHSTAR_REBINDING_ENABLED=false`.

## REST API

When `api_enable: true`, northstar exposes a REST API on port 9163.

### Authentication

Set `api_key` in config (required — the server refuses to start the API without it).
Clients provide the key via the `X-API-Key` header only. The `/api/v1/health` endpoint
is unauthenticated.

Set `api_tls_enable: true` to serve the API over HTTPS; it uses the same certificate
settings as DoT/DoH (`tls.cert_file`, `tls.key_file`, and auto self-signed generation).

### Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/api/v1/health` | Health check (no auth) |
| `GET` | `/api/v1/status` | Full system status |
| `GET` | `/api/v1/config` | Current config (API key masked) |
| `GET` | `/api/v1/upstreams` | List upstream resolvers |
| `GET` | `/api/v1/upstreams/{name}` | Get upstream details |
| `POST` | `/api/v1/upstreams` | Create upstream |
| `PUT` | `/api/v1/upstreams/{name}` | Update upstream |
| `DELETE` | `/api/v1/upstreams/{name}` | Delete upstream |
| `GET` | `/api/v1/cache` | Cache stats |
| `DELETE` | `/api/v1/cache` | Flush cache |
| `DELETE` | `/api/v1/cache/{domain}` | Delete domain entries |
| `DELETE` | `/api/v1/cache/{domain}/{qtype}` | Delete specific entry |
| `GET` | `/api/v1/cache/{domain}/{qtype}` | Inspect cache entry |
| `GET` | `/api/v1/filter/blocklists` | List blocklist paths + counts |
| `GET` | `/api/v1/filter/allowlists` | List allowlist paths + counts |
| `POST` | `/api/v1/filter/reload` | Reload filter files |
| `POST` | `/api/v1/filter/test` | Test if domain is blocked |
| `GET` | `/api/v1/filter/stats` | Filter statistics |
| `GET` | `/api/v1/zones` | List authoritative zones |
| `GET` | `/api/v1/zones/{name}` | Get zone config |
| `POST` | `/api/v1/zones` | Create zone |
| `PUT` | `/api/v1/zones/{name}` | Update zone |
| `DELETE` | `/api/v1/zones/{name}` | Delete zone |
| `POST` | `/api/v1/zones/{name}/reload` | Reload zone from config |
| `GET` | `/api/v1/acls` | List ACL rules |
| `GET` | `/api/v1/acls/{name}` | Get ACL rule |
| `POST` | `/api/v1/acls` | Create ACL rule |
| `PUT` | `/api/v1/acls/{name}` | Update ACL rule |
| `DELETE` | `/api/v1/acls/{name}` | Delete ACL rule |
| `POST` | `/api/v1/reload` | Reload config (SIGHUP equivalent) |

## Monitoring & Observability

### Metrics

Set `metrics_enable: true` in the config (default port `9153`) to expose a `/metrics` endpoint.

| Metric | Type | Labels | Description |
|---|---|---|---|
| `northstar_dns_queries_total` | Counter | `qtype` | Total DNS queries received |
| `northstar_dns_errors_total` | Counter | `type` | Errors by category (parse_error, servfail, rate_limited) |
| `northstar_dns_active_handlers` | Gauge | — | Current in-flight request handlers |
| `northstar_cache_lookups_total` | Counter | — | Total cache lookups |
| `northstar_cache_hits_total` | Counter | — | Fresh cache hits |
| `northstar_cache_negative_lookups_total` | Counter | — | Negative cache lookups |
| `northstar_cache_negative_hits_total` | Counter | — | Negative cache hits (NXDOMAIN/NODATA) |
| `northstar_cache_evictions_total` | Counter | `backend` | Evictions by backend (memory, valkey, bbolt) |
| `northstar_upstream_latency_seconds` | Histogram | `name` | Upstream query latency |
| `northstar_upstream_probe_duration_seconds` | Histogram | `name` | Health probe duration |
| `northstar_upstream_healthy` | Gauge | `name` | Upstream health status (1=healthy) |
| `northstar_upstream_queries_total` | Counter | `name` | Queries sent per upstream |
| `northstar_upstream_fails_total` | Counter | `name` | Upstream failures |
| `northstar_upstream_conditional_hits_total` | Counter | `name, pattern` | Conditional route matches |
| `northstar_filter_blocked_total` | Counter | `action, qtype` | Blocked queries |
| `northstar_dnssec_validation_status_total` | Counter | `status` | DNSSEC validation results |
| `northstar_dns64_syntheses_total` | Counter | — | AAAA record syntheses |
| `northstar_ecs_queries_total` | Counter | `family` | ECS-injected queries |
| `northstar_zone_queries_total` | Counter | `zone, qtype` | Authoritative zone queries |

A pre-built Grafana dashboard is available at [`grafana/dashboard.json`](grafana/dashboard.json). Example Prometheus scrape config at [`prometheus.yml`](prometheus.yml).

### pprof Debug Endpoints

Set `debug_enable: true` in the config to mount Go runtime profiling endpoints on the metrics HTTP server:

- `/debug/pprof/` — profiling index
- `/debug/pprof/profile` — CPU profile
- `/debug/pprof/heap` — heap profile
- `/debug/pprof/goroutine` — goroutine dump
- `/debug/pprof/trace` — execution trace

Usage:
```shell
go tool pprof http://localhost:9153/debug/pprof/profile
```

### OpenTelemetry Tracing

Configure tracing in TOML:

```toml
[tracing]
enable = true
endpoint = "otel-collector:4317"
service_name = "northstar"
sample_rate = 0.1
```

Produces spans at four lifecycle points:
- `dns.query` — entire query lifecycle
- `dns.resolve` — cache lookup + upstream fetch
- `dns.upstream_query` — individual upstream query
- `dns.hook.<name>` — per-hook execution

### Query Log

Enable the query log via `hooks > query_log` in the config:

```toml
[hooks.query_log]
enabled = true
priority = 900
file = "./query.log"
retention_days = 7
```

Produces daily-rotated CSV files (`query-YYYY-MM-DD.log`) with fields: timestamp, client IP, query name, query type, RCODE, latency (ms), cache decision, upstream.

## Configuration Examples

### Minimal secure config

The defaults already enable rate limiting, ANY minimization, RRL, and cache/TTL caps,
so a working resolver needs very little:

```toml
mode = "prod"
dns_port = 53
upstream = "9.9.9.9:53"

[[upstreams]]
name = "quad9"
address = "9.9.9.9:53"
priority = 0
timeout = 5
health_check = true

# Explicit for clarity — these are the defaults.
rate_limit = 50
ttl_max = 86400
cache_max_entries = 100000

[tls]
auto_self_signed = true

[hooks.token_bucket]
enabled = true
rate = 50
burst = 100
action = "servfail"

[hooks.any_query]
enabled = true

[hooks.response_rate_limiting]
enabled = true
rate = 200
slip = 2
action = "drop"
```

### Blocking

```toml
[hooks.blocking]
enabled = true
block_action = "nxdomain"
blocklists = ["./blocklist.txt"]
allowlists = ["./allowlist.txt"]
domain_rps = 0

[[hooks.blocking.rpz]]
path = "./rpz.txt"
action = "nxdomain"
```

### Multiple Upstreams with Conditional Forwarding

```toml
[[upstreams]]
name = "cloudflare"
address = "1.1.1.1:53"
priority = 1
health_check = true
timeout = 5

[[upstreams]]
name = "internal"
address = "10.0.0.1:53"
priority = 0
health_check = true

[[conditional_routes]]
domain = "internal.corp"
upstream = "internal"
```

### Encrypted Transports

```toml
dot_enabled = true
dot_port = 853
doh_enabled = true
doh_port = 443
doq_enabled = true
doq_port = 853

[tls]
cert_file = "/etc/northstar/cert.pem"
key_file = "/etc/northstar/key.pem"
auto_self_signed = true
```

### Authoritative Zones with DNSSEC Signing

```toml
[[zones]]
name = "example.com"
# AXFR/IXFR allowed only from these CIDRs (default: denied for everyone)
allow_transfer = ["192.0.2.0/24", "2001:db8::/32"]

[[zones.records]]
name = "@"
type = "SOA"
ttl = 3600
mname = "ns1.example.com"
rname = "admin.example.com"
serial = 2026000001
refresh = 3600
retry = 900
expire = 86400
minimum = 3600

[[zones.records]]
name = "@"
type = "A"
ttl = 300
ip = "192.0.2.1"

[[zones.records]]
name = "www"
type = "CNAME"
ttl = 300
target = "example.com"

[zones.dnssec]
enabled = true
algorithm = "ECDSAP256SHA256"
```

### Access Control Lists

```toml
[[acls]]
name = "block-dnssec"
action = "refuse"
subnet = "10.0.0.0/24"
zone = "."

[[acls]]
name = "route-internal"
action = "route"
subnet = "192.168.0.0/16"
zone = "internal.corp"
upstream = "internal-dns"

[[acls]]
name = "allow-local"
action = "allow"
subnet = "127.0.0.0/8"

[[acls]]
name = "block-tcp"
action = "drop"
protocol = "tcp"
subnet = "0.0.0.0/0"
```

### Rate Limiting and Token Bucket

```toml
# Fixed-window fallback (used only when the token bucket rate is 0)
[hooks.rate_limiting]
enabled = true
rate = 50            # queries/second per client
action = "servfail"  # or "drop"

# Token bucket (takes precedence when rate > 0; enabled by default)
[hooks.token_bucket]
enabled = true
rate = 50
burst = 100
action = "servfail"
mode = "memory"      # "valkey" shares buckets across nodes (requires cache_addr)

# Response Rate Limiting
[hooks.response_rate_limiting]
enabled = true
rate = 200
slip = 2
action = "drop"      # or "truncate"
```

### QNAME Minimization and 0x20

```toml
[hooks.qminimizer]
enabled = true
priority = 300
keep_labels = 2   # stop minimizing once this many labels remain
```

0x20 case randomization is always applied to upstream queries; reply matching is
case-insensitive, so there is nothing to configure.

### Forwarding Zones

```toml
# Routes the whole zone to named upstreams; "forward-only" never falls back
# to the recursive path, "forward-first" tries these first.
[[forwarding_zones]]
domain = "corp.internal"
upstreams = ["internal"]
mode = "forward-only"

[[forwarding_zones]]
domain = "partner.example"
upstreams = ["cloudflare", "quad9"]
mode = "forward-first"
```

### DHCP Lease Integration

```toml
[dhcp]
enabled = true
lease_file = "/var/lib/dhcp/dhcpd.leases"
format = "isc"           # "dnsmasq" (default) or "isc"
domain = "lan"
ttl = 300
poll_interval = 30
```

### DNSSEC NSEC3 and Key Rollover

```toml
[[zones]]
name = "example.com"
allow_transfer = ["192.0.2.0/24"]

[zones.dnssec]
enabled = true
algorithm = "ECDSAP256SHA256"
key_file = "/etc/northstar/example.com.ksk.pem"
zsk_file = "/etc/northstar/example.com.zsk.pem"

[zones.dnssec.nsec3]
enabled = true
iterations = 0
salt = ""        # empty = auto-generate
opt_out = false

[zones.rollover]
enabled = true
zsk_days = 30
ksk_days = 365
overlap_days = 7
pre_publish_days = 2
```

Keys are ephemeral when `key_file`/`zsk_file` are omitted, so configure both files
for a stable signed zone across restarts.

### REST API over TLS

```toml
api_enable = true
api_port = 9163
api_key = "change-me"   # required when the API is enabled
api_tls_enable = true   # reuse the shared TLS certificate settings

[tls]
cert_file = "/etc/northstar/cert.pem"
key_file = "/etc/northstar/key.pem"
```

## Architecture

NorthStar accepts DNS queries on configurable ports over UDP, TCP, TLS, DoH, and DoQ. Each query passes through a hook pipeline before resolution:

```
Client ──► Listener (UDP/TCP/TLS/DoH/DoQ)
                │
                ▼
         Hook Pipeline (PreResolve, by priority)
                │
                ├── DHCPHook           (45)  DHCP leases
                ├── ForwardingZoneHook (55)  zone delegation
                ├── SpecialDomainHook  (60)  RFC 6761
                ├── RateLimitHook      (100) per-client / token bucket
                ├── AclHook            (150) access control
                ├── AuthoritativeHook  (160) local zones + DNSSEC + AXFR
                ├── BlockingHook       (200) block/allow/RPZ
                ├── QMinimizerPreHook  (300) RFC 7816 suffix walk
                ├── AnyQueryHook       (400) RFC 8482
                └── EcsHook            (600) EDNS client subnet
                │
                ▼
         resolve() ──► Cache Lookup ──► Inflight Dedup ──► Upstream Pool
                │                           │                    │
                ▼                           ▼                    ▼
         Hook Pipeline (PostResolve)  Cache Stampede      Prometheus Metrics
                │                     Prevention          + OTel Tracing
                ├── QMinimizerPostHook (301) restore question
                ├── Dns64Hook          (500) AAAA synthesis
                └── DnssecHook         (700) RRSIG validation
                │
                ▼
         Build Response ──► Hook Pipeline (PreResponse)
                │                    └── ResponseRateLimitHook (800)
                ▼
         Hook Pipeline (PostResponse)
                ├── QueryLogHook    (900)
                └── ClientStatsHook (910)
                │
                ▼
              Client
```

The cache backend can be in-process memory, bbolt file, or a shared Valkey instance for multi-instance deployments. Metrics and tracing provide full observability.

## Development

```shell
just build          # go build -o northstar
just test           # go test -v ./...
just test-fast      # race + shuffle
just test-cover     # coverage profile
just test-all       # race + shuffle + integration-tag
just test-blast     # blast + benchmark tests (resolver)
just bench          # benchmarks
just lint           # golangci-lint run
just check-config   # validate northstar.toml and exit
just check          # fmt + lint + test + build + test-fast + test-cover + test-all + test-blast + bench
```

Cross-node coordination tests need Docker and Valkey:

```shell
just test-cross-node
```

For hot-reload development:

```shell
docker compose up northstar-dev
```

Source changes trigger an automatic rebuild and restart inside the container.

## Dependencies

- [godotenv](https://github.com/joho/godotenv) — `.env` file loading
- [valkey-go](https://github.com/valkey-io/valkey-go) — Valkey/Redis-compatible cache client
- [prometheus/client_golang](https://github.com/prometheus/client_golang) — Prometheus metrics
- [bbolt](https://go.etcd.io/bbolt) — file-based cache backend
- [quic-go](https://github.com/quic-go/quic-go) — DNS-over-QUIC transport
- [OpenTelemetry Go SDK](https://go.opentelemetry.io/otel) — distributed tracing
- [BurntSushi/toml](https://github.com/BurntSushi/toml) — TOML config file support

## License

MIT + Commons Clause v1.0. See [LICENSE](LICENSE).

Permitted uses include personal, home, and non-profit operation. The software itself may not be sold or offered as a commercial service without adding significant value.
