# northstar — Action Plan

> Generated from a full codebase review (feature audit, security review, code-quality review).
> Work through phases in order; each item is self-contained and checkable. Run `just check`
> after each phase and commit with a conventional prefix (`fix:`, `feat:`, `refactor:`, …).

## Locked-in decisions

- Exposure model: **sometimes public** → open-resolver / amplification issues are treated as critical.
- **Secure defaults** out of the box (rate limiting, RRL, ANY-minimal, cache + TTL caps, EDNS clamp).
- Config: **TOML only** — YAML support is removed entirely (project not rolled out yet, no migration needed).
- **Dead code and silent no-op stubs are removed**, not documented around.
- Each phase ends with: `go vet ./...`, `go test -count=1 -race -shuffle=on ./...`, `just lint`, `just build`.

---

## Phase 1 — Security hardening

> **Status: ✅ DONE** (all items 1.1–1.10 implemented, tested, committed).
> **Bailiwick note (1.1):** strict bailiwick checks were evaluated and deliberately dropped —
> the cache is keyed by `(query name, qtype)`, not by record owner, so out-of-bailiwick records
> cannot poison other names, while owner checks would break legitimate CDN CNAME chains.
> **Extras:** `Load()` now returns `(Config, error)` (panic replaced with error); duplicate
> defaults blocks consolidated into `defaultConfig()`; test mocks echo query IDs like a real
> upstream; pre-existing flaky `TestBlockingStatsTopDomains` fixed (stable sort) to keep the
> phase gate green. New tests: `dns/security_test.go`, `resolver/security_test.go`,
> `api/api_test.go`, `config/security_test.go`.

### 1.1 Upstream response validation (cache-poisoning defense)
**Files:** `resolver/resolver.go:688,840-855` (+ DoQ path 724-736, DoH path 740-755)

Currently `fetchFromUpstream` never checks that the reply belongs to the query it sent.
- Replace `queryID := uint16(time.Now().UnixNano() & 0xFFFF)` with `crypto/rand` (reject error → use fallback).
- After `reply.Parse(buf)` (all transports: UDP/TCP, and in `upstream/doh.go` / `upstream/doq.go` clients):
  - `reply.Header.ID == queryID`, else drop reply + retry once or return error.
  - Question present and matches: name case-insensitive equal, qtype equal, class equal.
- Add unit tests: wrong ID → rejected; wrong question → rejected; correct → accepted.
- Bailiwick check (answer names must equal qname or be under it, allowing CNAME chain): implement as
  a helper `dns.InBailiwick(name, qname) bool` and apply before caching. Mark optional-but-recommended.

**Verify:** `go test ./resolver/ ./upstream/ -run 'ResponseValidation|Upstream'`

### 1.2 Secure defaults
**Files:** `config/config.go` defaults (~lines 393-470)

| Setting | New default |
|---|---|
| `RateLimiting.Enabled` / `Rate` | on, 50 qps per client |
| `TokenBucket.Enabled` / `Rate` / `Burst` | on, 50 rate / 100 burst |
| `ResponseRateLimiting.Enabled` / `Rate` / `Slip` | on, 200 rps, slip 2 |
| `AnyQuery.Enabled` | on (RFC 8482 HINFO) |
| `CacheMaxEntries` | 100000 (memory backend enforces LRU eviction) |
| `TTLMax` | 86400 |
| `NegativeTTL` (cap) | 3600 |
| EDNS client size clamp | server-side max 4096, min 512 (`resolver.go:827-831` + `processQuery`) |
| `APIEnable` | unchanged (off), but see 1.4 |

- Implement EDNS clamp: `maxPayload = min(max(maxPayload, 512), 4096)` in `clientEDNS` handling.
- Update `WriteDefaultConfig` + README defaults table to match.

**Verify:** start with no config → `/metrics` shows rate-limit counters; EDNS 65535 query gets ≤4096-size upstream buffer.

### 1.3 DNS-rebinding protection (blocked answer addresses)
**Files:** new config section + `resolver/resolver.go` (filter before `cache.NewEntry`)

- New config: `rebinding: { enabled: true, networks: [list of CIDRs], action: nxdomain }` (default enabled).
- Default blocked networks: `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`,
  `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`,
  `::1/128`, `::/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`.
- Implement `dns.FilterAnswers(records []ResourceRecord, blocked []*net.IPNet) (clean []ResourceRecord, blockedAny bool)`
  filtering A/AAAA RDATA (CNAME targets are names — only A/AAAA RDATA filtered).
- Apply in `fetchFromUpstream` for every transport **before** `cache.NewEntry`; if `blockedAny` and
  action `nxdomain` → synthesize NXDOMAIN entry (with negative TTL). Action `drop` (optional later) → rewrite to `0.0.0.0`.
- Tests: upstream answer containing `169.254.169.254` → client gets NXDOMAIN and cache stores nothing.

**Verify:** `go test ./resolver/ -run Rebind`

### 1.4 API auth + transport hardening
**Files:** `api/api.go:74-88,141-142`, `config/validate.go`, `api/system.go:90-95`

- Refuse startup when `APIEnable && APIKey == ""` (validation error in `config.Load`/`validate`).
- Constant-time compare: `crypto/subtle.ConstantTimeCompare`.
- Remove `?api_key=` query-param auth (header `X-API-Key` only).
- Redact `HTTPProxyAuth` (and `TLS.KeyFile`/`CAFile` paths) in `/api/v1/config` response.
- Add `http.Server` timeouts: Read 10s, Write 30s, Idle 60s.
- Optional (Phase 4 candidate): TLS for the API listener.

**Verify:** starting with `API_ENABLE=true` and no key exits with clear error; tests for auth paths (new `api` tests).

### 1.5 DoT handshake deadline
**Files:** `resolver/dot.go:38-43`

- Before `tlsConn.Handshake()`: `tcpConn.SetDeadline(time.Now().Add(10 * time.Second))`;
  after success: `tcpConn.SetDeadline(time.Time{})` (per-connection deadlines are set later by handlers).

**Verify:** connect to DoT port and hold the handshake open > 10s → connection closed, listener keeps accepting.

### 1.6 Panic recovery on handler goroutines
**Files:** `resolver/resolver.go:90-94,143-148`, `resolver/doq.go:81-141`, `resolver/doh.go`

- Add `defer recover()` wrapper (helper `func safeHandle(name string, m *metrics.Metrics, f func())`)
  in: UDP `handleRequest` goroutine, TCP `handleTCPConnection` goroutine, DoQ stream handler,
  DoH HTTP handler.
- On panic: `slog.Error` with `runtime/debug.Stack()`, `m.ErrorsTotal{type:"panic"}`, best-effort SERVFAIL/drop.

**Verify:** unit test with a hook that panics (test-only hook) → request dropped, process alive.

### 1.7 Upstream dial / TLS handshake timeout
**Files:** `resolver/resolver.go:765-778`, `pool/pool.go:60-73`

- In `fetchFromUpstream`, wrap the Acquire/Write/Read region with
  `ctx, cancel := context.WithTimeout(ctx, timeout)` (timeout = `u.AdaptiveTimeout()` + margin);
  also apply to DoQ client `Query` calls if they don't derive from a deadline ctx already.

**Verify:** upstream that accepts TCP but never replies → `fetchFromUpstream` returns in bounded time; no goroutine growth in blast test.

### 1.8 API upstream input validation (SSRF)
**Files:** `api/upstreams.go:88-176,294-300`

- Reuse `validateUpstreams` logic in create/update handlers (extract shared func from `config/validate.go`).
- `DoHURL` must be `https://`; `Address` must parse as host:port.
- Wrap request bodies in `http.MaxBytesReader` (e.g., 1 MB).

**Verify:** `POST /api/v1/upstreams` with `doh_url: http://…` → 400.

### 1.9 Blocklist URL source hardening
**Files:** `filter/urlsource.go:79-150`

- Cap download: `io.LimitReader(resp.Body, 100<<20)`; on overflow → error, discard.
- Cache dir: configurable, default `0700` perms; reject pre-existing symlinks in cache tree (`Lstat` check).
- Restrict to `http`/`https` schemes.

**Verify:** oversized response rejected; perms correct (`ls -la`).

### 1.10 Listener exposure notes (documentation)
**Files:** `README.md`, default config header

- Document that listeners bind all interfaces by default and the mitigations now on by default (1.2).
- Optional future: `listen_addrs: [...]` config (defer to Phase 4 backlog if wanted).

---

## Phase 2 — Correctness bugs

> **Status: ✅ DONE** (all items 2.1–2.13 implemented, tested, committed).
> Notes:
> - **2.1/2.3** — added `cache.Entry.Clone()` (deep copy incl. RData bytes); DNS64 and
>   QNAME-minimizer Post hooks now mutate a clone, never the cached entry. The minimizer
>   also lost its global `map[*dns.Message]string` (leak) in favor of `hooks.Context.QMinOriginal`.
> - **2.2** — `refreshCache` releases the stale lock via `defer`; Memory/Bbolt `TryLock`
>   store expiry and steal expired locks; expired locks are swept in the evict loops.
> - **2.4** — reload compares effective `http2Enabled()` values (not `*bool` pointers);
>   reloaded/API-created upstreams get the same defaults as `NewGroup`.
> - **2.5** — hooks are built once at startup; `Group` tracks health checkers and the speed
>   assessor, stops the previous generation on restart/reload; the old `BlockingHook` is
>   `Close()`d after a pipeline rebuild (stops URL sources).
> - **2.6** — `BlockingHook.filter/rpz`, `AclHook.aclSet`, `AuthoritativeHook.zoneSet`,
>   `ForwardingZoneHook.zones` are `atomic.Pointer`; enabled flags are `atomic.Bool`;
>   `acl.RuleSet` has an RWMutex. Concurrent reload-vs-query test added.
> - **2.7** — ACL zones are normalized (lowercase, no trailing dot) and matched on a label
>   boundary; `acl` package now has tests.
> - **2.8** — already fixed in Phase 1 (stable sort + name tie-break); verified with
>   `-count=20`.
> - **2.9** — reload logic extracted into a shared `applyReload` closure in `main.go`, passed
>   to the API as a callback; API `/reload` now rebuilds runtime config, upstreams, zones,
>   ACLs and the pipeline. API upstream CRUD restarts health checks.
> - **2.10** — token-bucket map capped at 100k (batch eviction of oldest-idle, 1 min sweep,
>   2 min idle retention); fixed-window counters capped at 100k; bbolt sweeps expired counters.
> - **2.11** — `AuthoritativeHook` priority 50 → 160 (after ACL/rate-limit, before blocking);
>   new `allow_transfer` CIDR list per zone (YAML + TOML), **empty = transfers denied**;
>   AXFR/IXFR from non-allowed clients answered REFUSED.
> - **2.12** — only NXDOMAIN and NOERROR/NODATA-with-SOA are cacheable; referrals
>   (NS without SOA) are served but not cached (`Entry.Cacheable`).
> - **2.13** — a waiter on a finished in-flight call with no entry/error now re-checks the
>   cache and serves the stale entry instead of returning SERVFAIL.
> - **Extras fixed while here:** `/api/v1/config` redaction no longer mutates the live
>   config (the shallow struct copy shared the upstreams backing array, so redacting
>   `HTTPProxyAuth` corrupted the real credentials).
> - **New tests:** `acl/acl_test.go`, `cache/security_test.go`, `hooks/dns64_test.go`,
>   `hooks/authoritative_test.go`, `hooks/reload_test.go`, `upstream/upstream_test.go`,
>   plus referral/inflight/API-reload cases in existing suites.

### 2.1 DNS64 mutates shared cache entry
**Files:** `hooks/dns64.go:135`

`ctx.Entry.Answers = append(ctx.Entry.Answers, ...)` appends to the cached entry → cache pollution + data race.
- Build the synthetic AAAA list, then assign `ctx.Entry = clonedEntry` where the clone deep-copies
  `Answers` (copy slice + copy each `RData` byte slice) before appending.

**Verify:** `go test -race ./hooks/ -run Dns64`; new test asserts cache entry unchanged after AAAA synthesis.

### 2.2 Stale-refresh lock never released; locks ignore TTL
**Files:** `resolver/resolver.go:936-941`, `cache/cache.go:282-290`, `cache/bbolt.go:304-315`

- `refreshCache`: `defer c.Unlock(ctx, key)` for the `northstar:inflight:stale:*` lock.
- Memory + Bbolt `TryLock`: store expiry (`time.Now().Add(ttl)`) in the lock map value; on TryLock,
  treat expired entries as absent (steal). `Unlock` deletes.

**Verify:** new cache tests: TTL expiry steals lock; stale refresh leaves no lock behind; Valkey path unchanged.

### 2.3 QNAME minimizer map leak
**Files:** `hooks/qminimizer.go:53-73,83-95`

Global `originals map[*dns.Message]...` leaks one full request Message per failed/SERVFAIL query.
- Store the original name on `hooks.Context` (new field, e.g. `QMinOriginal string`); Pre hook sets it,
  Post hook reads it. Delete the map.

**Verify:** `go test -race ./hooks/ -run QMinimizer`; upstream-outage test shows no growth.

### 2.4 Reload recreates every upstream (pointer comparison)
**Files:** `upstream/upstream.go:410`

`existing.Config.HTTP2Enabled == uc.HTTP2Enabled` compares `*bool` values; fresh configs have `nil`,
`NewGroup`'s local copy has `&true` → always unequal → full recreation on every SIGHUP.
- Add helper `http2Enabled(cfg) bool` (nil → true) and compare effective values. Same for any other
  pointer-field comparisons in that function.

**Verify:** reload twice; assert (via logs/metrics) pools/health are not reset.

### 2.5 Reload goroutine leaks
**Files:** `main.go:198-199,331,348-349,375`, `upstream/health.go:20`

- `buildHooksWithBlocking` currently runs twice at startup → call once, reuse.
- `HealthChecker` + `SpeedAssessment`: add `Close()`/stop-channel; on reload stop the old ones
  (they belong to the old group) before starting new.
- On pipeline rebuild, call `Close()` on the previous `BlockingHook` (stops URL sources).

**Verify:** with a URL blocklist source, SIGHUP twice → goroutine count (`pprof`/`runtime.NumGoroutine` in test) stable.

### 2.6 Data races on hot-reloaded hook state
**Files:** `hooks/blocking.go:126-148`, `hooks/acl.go:24-27`, `hooks/authoritative.go:24-54`,
`hooks/forwarding_zone.go:23-26`, `acl/acl.go:125-127`

- `BlockingHook.filter`/`rpz` → `atomic.Pointer[filter.Filter]` / `atomic.Pointer[filter.RPZSet]`.
- `AclHook`/`AuthoritativeHook`/`ForwardingZoneHook` `Replace*` + `enabled` → `atomic.Pointer` + `atomic.Bool`.
- `acl.RuleSet` → guard `Replace`/`Match` with `sync.RWMutex` (or make RuleSet itself an atomic.Pointer in hooks).

**Verify:** `go test -race ./hooks/ ./acl/`; add a concurrent reload-vs-query test.

### 2.7 ACL zone matching broken (trailing dot + no boundary)
**Files:** `acl/acl.go:65-67,72-91`

- Normalize rule zone at construction: trim trailing dot, lowercase.
- Normalize query name at match: trim trailing dot, lowercase.
- Match with label boundary: `name == zone || strings.HasSuffix(name, "."+zone)`.
- Add tests (`acl` package currently has none).

**Verify:** `go test ./acl/` — zone rule matches `www.example.com` for zone `example.com`, not `badexample.com`.

### 2.8 Flaky test: unstable top-N sort
**Files:** `filter/stats.go` (`topN()`), `stats_test.go`

- `sort.SliceStable` with tie-break (count desc, then name asc).

**Verify:** `go test -count=20 ./filter/ -run TopDomains` — always green.

### 2.9 API reload doesn't apply security changes
**Files:** `api/system.go:79-88`, `api/upstreams.go`

- Extract the SIGHUP reload body (rebuild runtime config, group, pipeline, zone/ACL sets) into a shared
  `reloadRuntime()` used by both paths.
- API upstream CRUD: after `ReloadConfig`, start health checks for the new group (and stop old checkers — see 2.5).

**Verify:** API call changing ACL rules → immediately enforced on queries.

### 2.10 Bounded rate-limit state
**Files:** `cache/tokenbucket.go:22-43,73-93`, `cache/cache.go:387-401`, `cache/bbolt.go:266-302`

- Token-bucket map: cap at 100k entries; on overflow evict oldest-idle. Shorten sweep to 1 min, idle retention 2 min.
- Fixed-window counters: rely on the same sweep; ensure counter map bounded the same way.
- Bbolt `Incr` counters: sweep expired counters in the existing `evictLoop`.

**Verify:** spoofed-source flood test → map size bounded.

### 2.11 Authoritative queries bypass ACL / rate limiting; zone transfers open
**Files:** `hooks/authoritative.go` (priority), `config` ZoneConfig, `zone/`

- Move `AuthoritativeHook` default priority from 50 to **160** (after RateLimit 100 and Acl 150,
  before Blocking 200) so local zones stay exempt from blocklists but not from ACLs/rate limits.
  Keep `DHCPHook` at 45.
- Add `allow_transfer: [cidrs]` to `ZoneConfig`; `AuthoritativeHook` checks client IP for AXFR/IXFR;
  default empty = transfers denied (secure default).

**Verify:** AXFR from allowed client works, from other client REFUSED; zone queries counted by rate limiter.

### 2.12 Referrals cached as negatives
**Files:** `cache/cache.go:104`

- `isNegative` should be true only for NXDOMAIN, or NOERROR/NODATA with SOA in authority.
  NOERROR with NS-without-SOA in authority (referral) → do not cache.

**Verify:** referral response test → cache miss on repeat.

### 2.13 Stale-lock loser serves SERVFAIL
**Files:** `resolver/resolver.go:941-949`

- When the poll loop times out or the stale leader finishes, return the stale entry (already fetched via
  `Peek`) instead of the inflight-failure error path.

**Verify:** `TestResolveStaleWhileRevalidate` variants with contention.

---

## Phase 3 — Refactoring & cleanup

> **Status: ✅ DONE** (3.1–3.12 implemented; `golangci-lint` now reports **0 issues**).
> Notes:
> - **3.1** — new `dns/flags.go` (QR/AA/TC/RD/RA/AD/CD, DO, RcodeMask) and `dns/helpers.go`
>   (`BuildErrorResponse`, `Message.MaxPayload/DO`, `EncodeName`, `TrimDot`,
>   `ReadMessageTCP`/`WriteMessageTCP`). Replaced the four error-response builders,
>   six OPT-extraction copies, five TCP/DoQ framing copies, the trailing-dot trims
>   and inline header hex throughout `resolver`, `hooks`, `zone`, `dhcp` and `upstream`.
> - **3.2** — shared `cache/wire.go` (`encodeEntry`/`decodeEntry`/`entryFromMessage`);
>   Valkey and bbolt now use one encoder/decoder, and Valkey gets a single legacy
>   (raw DNS wire + TTL) decode path.
> - **3.3** — `BuildResponse` and `BuildViewResponse` share `buildResponse`; the only
>   difference is the record source and the NXDOMAIN authority check.
> - **3.4** — `Message.Parse` uses one `parseRRs` loop for answer/authority/additional.
> - **3.5** — removed `lock/` (unused, superseded by `cache.TryLock`),
>   `acl.RuleSet.MatchUpstream`, `hooks.Pipeline.Reset`, `resolver/pool.go` alias,
>   `upstream.Group.Acquire/Release`, `RuntimeConfig.RateLimit`,
>   `ClientStatsCollector.SetEnabled`, `dhcpParseIP`, `Config.NodeID`,
>   `UpstreamConfig.Weight`, `CacheWarmup` (its only call site warmed a backend into
>   itself), and the hardcoded API `"version": "dev"` (now `api.Version` from `main`).
> - **3.6** — TOML is the only config format: `ResolveConfigPath` defaults to
>   `./northstar.toml`; the YAML parser/loader, YAML marshal writer and
>   `go.yaml.in/yaml/v3` are gone. The `File*TOML` structs are canonical and the old
>   `File*` names are aliases, so the apply/convert code is single-source. TOML now
>   also supports `blocklist_urls` and `rpz`. API persistence writes TOML
>   (`WriteEffectiveConfig` → `writeFileTOML`). `WriteDefaultConfig` emits TOML;
>   `main.go` always generates TOML; a `.yaml` path is rejected with a clear error.
>   The default file is now generated from `defaultConfig()` via `configToFile`, so a
>   fresh install's TOML mirrors the secure defaults exactly (previously the hand-written
>   template emitted `rate_limit = 0`, `ttl_max = 0`, `cache_max_entries = 0`).
>   Config tests, README examples, compose files, `Justfile` docs, `.gitignore` and
>   `AGENTS.md` were updated.
> - **3.7** — `/api/v1/cache` and `/status` report real eviction counts for Valkey and
>   bbolt (both backends now keep an atomic counter alongside the metric); the
>   self-warming no-op call site was removed.
> - **3.8** — `Valkey.Len` uses incremental `SCAN` instead of blocking `KEYS`.
> - **3.9** — query log fields are RFC 4180 escaped and control characters are stripped
>   from the QNAME.
> - **3.10** — deferred/ignored close errors and `rand.Read` are handled across
>   resolver transports, pool, TLS, bbolt, Valkey and DoH.
> - **3.11** — `recordToRR` reports failure; callers skip the record and log instead of
>   emitting a type-0 RR.
> - **3.12** — ECS chooses the v4/v6 prefix from the client address family, not qtype.
> - **Lint:** all 14 pre-existing issues fixed (errcheck, staticcheck struct
>   conversions/De Morgan/nil-len/ecdsa deprecation, unused TOML converters).

### 3.1 DNS helper extraction
**New in `dns` package:**
- `BuildErrorResponse(req *Message, rcode uint8, maxPayload uint16) *Message` — replaces
  `resolver.sendServfail/sendRefused` (`resolver/resolver.go:528-556`), `hooks/rate_limit.go:111-124`,
  `hooks/acl.go:73-95`, `zone/response.go:218-235`.
- `(*Message).MaxPayload()` / `(*Message).DO()` — replaces 6 OPT-extraction duplicates
  (`resolver.go:259-267`, `hooks/blocking.go:234-241`, `hooks/any_query.go:54-60`,
  `hooks/special_domain.go:52-58`, `zone/response.go:237-244`, `hooks/dnssec.go:149-156`).
- `EncodeName(name string) []byte` — replaces `zone/response.go:246-259`, `hooks/dhcp.go:180-191`,
  `dhcp/watcher.go:187`, `hooks/special_domain.go:187-219`.
- `ReadMessageTCP(r io.Reader) ([]byte, error)` / `WriteMessageTCP(w io.Writer, data []byte) error` —
  replaces 5 framing duplicates.
- `TrimDot(name string) string` — replaces ~14 trailing-dot trims.
- Named constants: `FlagQR/AA/TC/RD/RA/AD`, `RcodeSuccess/NXDomain/ServFail/Refused/...` — replace all
  inline hex (`0x8000`, `0x0080`, `0x0020`, `0x8500`, `0x8503`, `0x8005`, `0x0010`, …).

**Verify:** `go vet ./...` + full test suite (pure refactor, no behavior change).

### 3.2 Dedupe cache wire encoding
**Files:** `cache/valkey.go:132-174`, `cache/bbolt.go:181-223`

- Extract shared `encodeEntry(entry, staleAge) []byte` and `decodeEntry(data) (*Entry, error)`
  (Valkey.Get re-implements decode partially — unify).

**Verify:** cache tests all green.

### 3.3 Parameterize zone response builders
**Files:** `zone/response.go:10-169`

- Merge `BuildResponse` / `BuildViewResponse` (~85% identical) — parameterize by record source.

### 3.4 Extract RR-section parser
**Files:** `dns/message.go:157-227`

- Three byte-identical section loops → `parseRRs(data []byte, off int, count uint16, rrs *[]ResourceRecord)`.

### 3.5 Remove dead code
- `lock/` package (whole — superseded by `cache.TryLock`; also drops its vendored dep usage).
- `acl.RuleSet.MatchUpstream` (`acl/acl.go:93-119`).
- `hooks.Pipeline.Reset` (`hooks/hooks.go:164-171`).
- `resolver/pool.go` alias wrapper → import `pool` directly in resolver.
- `upstream.Group.Acquire/Release` (`upstream/upstream.go:354-374`).
- `config.RuntimeConfig.RateLimit` (never read).
- `filter.ClientStatsCollector.SetEnabled`.
- `hooks/dhcp.go:176-178` `dhcpParseIP` wrapper.
- Config fields: `NodeID` (instance ID comes from `node.InstanceID()`), `UpstreamConfig.Weight`
  (selection = priority + EWMA; remove from config + API structs + docs).
- `api/system.go` hardcoded `"version": "dev"` → use `main.Version`.

**Verify:** `grep -rn` each removed symbol returns nothing outside tests; full suite green.

### 3.6 Consolidate config to TOML only
**Files:** `config/config_file.go` (delete), `config/toml.go` (+ its bridge `tomlConfigToFileConfig`), `config/config.go`, `main.go`, `docker-compose*.yml`, `Justfile`, `.envrc`, docs

- Delete YAML parser + `go.yaml.in/yaml` deps (`go.mod`, vendor).
- Default `ConfigPath` → `./northstar.toml` (`config/config.go:22`, `config/validate.go:38`); env `NORTHSTAR_CONFIG` unchanged.
- `WriteDefaultConfig` → emits TOML; main.go pre-flight generation updated.
- Update `docker-compose.yml` env (`NORTHSTAR_CONFIG`), Justfile `check-config`, README examples,
  remove `northstar.yaml` from repo / .gitignore.

**Verify:** fresh start generates `northstar.toml`; `check-config` accepts TOML; YAML file rejected with clear error.

### 3.7 Cache interface: kill silent no-ops
**Files:** `cache/cache.go` (interface), backends

- Split optional capabilities: `type Warmer interface{ Warmup(ctx, dest) error }`, `EvictionCounter`,
  with feature detection in `main.go`/API — OR implement faithfully:
  - `Memory.Warmup` → real behavior (warm from bbolt/Valkey is already the use; define semantics) or remove call site.
  - `Valkey/Bbolt.Evictions` → real counters (both already track evictions into metrics — expose them).
  - `TryLock` TTL (see 2.2).
  - Bbolt `Incr` counter expiry (see 2.10).

**Verify:** `/api/v1/cache` reports true eviction counts for valkey/bbolt.

### 3.8 `Valkey.Len` via SCAN
**Files:** `cache/valkey.go:265-274`

- Replace `KEYS` with the existing SCAN pattern (as `Warmup`/`Flush` already do) to avoid O(n) blocking.

### 3.9 CSV escaping in query log
**Files:** `hooks/querylog.go:76-85`

- RFC 4180 quote fields containing `"`/`,`/newline; strip other control chars from qname.

### 3.10 Fix silent error discards
**Files:** `resolver/doq.go:31`, `resolver/dot.go:22,41`, `upstream/doh.go:97`, `tls/tls.go:137,149`,
`pool/pool.go:68`, `cache/bbolt.go:37,339`, `api/api.go:58`, `cache/valkey.go:49` (`rand.Read` unchecked)

- Per AGENTS.md: log deferred-Close errors, check `rand.Read`, handle JSON encode errors.

### 3.11 `recordToRR` broken RR on error
**Files:** `zone/response.go:203-216`

- On `RData()` error: skip the record + log, instead of appending an empty RR (Type 0).

### 3.12 ECS prefix family from client IP
**Files:** `hooks/ecs.go:49-52`

- Choose v4/v6 prefix from the client IP family (`net.ParseIP(clientIP).To4() != nil`), not the qtype.

---

## Phase 4 — New features / completing dead config

> **Status: ✅ DONE** (4.1–4.10 implemented).
> Notes:
> - **4.1** — `TokenBucketHookConfig.Mode = "valkey"` now uses a Lua-scripted
>   bucket (`northstar:tb:<clientIP>`) shared across nodes; `main.go` injects a
>   `TokenBucketFactory` from the active `*cache.Valkey` and falls back to memory
>   with a warning when the cache backend is not Valkey.
> - **4.2** — `dhcp.ISCParser` parses `dhcpd.leases` blocks (last block per IP
>   wins, free/abandoned/released states skipped, `ends never` handled) and
>   `Format: "isc"` is accepted by validation.
> - **4.3** — `ZoneRollover` now runs independent ZSK and KSK state machines;
>   KSK pre-publishes a second key for at least `max(PrePublish, 2×SOA TTL)`,
>   signs with the new KSK during the overlap, then retires the old one.
>   `InitZoneRollover` is wired into `ParseZoneConfig`; `ReplaceZones` stops
>   rollover goroutines for replaced zones. Signing reads keys through the
>   rollover mutex (no data race with the background tick).
> - **4.4** — `QMinimizerPreHook` performs progressive RFC 7816 suffix NS
>   lookups through a new pre-resolve `ResolveFunc`, never rewrites the question,
>   and short-circuits with NXDOMAIN on an RFC 8020 cut.
> - **4.5** — `dns.RandomizeCase` applies 0x20 encoding to upstream queries;
>   reply validation stays case-insensitive.
> - **4.6** — `zone.DNSSECConfig` carries `NSEC3Iterations/NSEC3Salt/NSEC3OptOut`
>   from config (hex salt, auto-generated when empty) and signing uses them.
> - **4.7** — `DNS64_PREFIX` / `ECS_PREFIX_V4` / `ECS_PREFIX_V6` (env and file)
>   now update both the top-level config and the hook configs `main.go` reads.
> - **4.8** — added tests for `node`, split-horizon views, upstream conditional
>   routing (case-insensitive/wildcard), health probe promote/demote.
> - **4.9** — defaults e2e tests assert secure defaults (rate limit 50 on, RRL,
>   ANY hook, rebinding networks) and the EDNS 4096 cap.
> - **4.10** — optional API TLS (`api_tls_enable`) reuses `tls.ServerConfig`.

### 4.1 Valkey-backed token bucket
- [x] Implemented `cache.ValkeyTokenBucket` (Lua refill/consume) and
  `NewTokenBucketRateLimitHookWithFactory`; `main.go` wires the Valkey factory.

### 4.2 ISC DHCP lease format
- [x] `dhcp/isc.go` parser, `Format: "isc"` validation, unit tests, docs.

### 4.3 KSK rollover
- [x] Double-KSK phases, DS propagation delay, `KSKDays`, stop/replace wiring.

### 4.4 Iterative QNAME minimization
- [x] RFC 7816 progressive suffix walk with NXDOMAIN cut.

### 4.5 0x20 case randomization
- [x] `dns.RandomizeCase` on upstream queries; case-insensitive reply check.

### 4.6 NSEC3 tuning from config
- [x] Iterations/salt/opt-out carried from `ZoneNSEC3Config` into signing.

### 4.7 Wire env config for DNS64/ECS
- [x] Env/file values copied into hook configs.

### 4.8 Tests for untested packages
- [x] `node`, split-horizon views, upstream routing/health tests.

### 4.9 Defaults e2e tests
- [x] Secure-default and EDNS amplification clamp tests.

### 4.10 API TLS option
- [x] `api_tls_enable` serves the REST API through `tls.ServerConfig`.

---

## Phase 5 — Documentation

> **Status: ✅ DONE** (5.1–5.3).
> Notes:
> - **5.1** — `AGENTS.md` architecture and package sections were reconciled with
>   the code: `pool` is top-level (built inside `upstream.NewGroup`), DNS64 runs
>   in `PostResolve`, `AuthoritativeHook` is priority 160 (after ACL/rate limit),
>   `ForwardingZoneHook` is 55, `ClientStatsHook` (910) was added, hook context
>   fields and resolver/API signatures were corrected, and TSIG is documented as
>   wire-level helpers (not wired into transfer auth). TOML-only config,
>   env-only rebinding protection, and the secure-default matrix are documented.
> - **5.2** — `README.md` defaults were corrected (`upstream_concurrency = 1`,
>   `reuse_port = true`), removed the stale cache-warmup claim, clarified
>   zone-transfer auth, added minimal/rate-limit/QNAME/forwarding/DHCP/NSEC3+
>   rollover/API-TLS TOML examples, documented the env-only rebinding controls,
>   updated the architecture diagram and the `just` recipes.
> - **5.3** — README roadmap now points at the completed plan; Lua scripting is
>   recorded as the only open backlog item.

- [x] **5.1 AGENTS.md** — fixed drift (`pool` top-level, DNS64 `PostResolve`, TSIG,
  TOML-only config, secure defaults, rebinding protection, authoritative priority 160).
- [x] **5.2 README.md** — corrected defaults, added TOML examples, API key requirement,
  rebinding protection, `allow_transfer`, and updated `just` recipes.
- [x] **5.3 Roadmap** — archived the completed checklist in this plan; Lua scripting is the
  only open backlog item.

---

## Backlog

- **Lua scripting for user-defined hook logic** — optional, not scheduled. Everything
  else in this plan and the README is implemented.

---

## Order of execution

1. **Phase 1** (1.1–1.10) — security first, given "sometimes public".
2. **Phase 2** (2.1–2.13) — correctness, races, leaks.
3. **Phase 3.5 + 3.1–3.4** (cleanup + shared helpers) → **rest of Phase 3** (3.6 TOML consolidation last,
   since it touches many files).
4. **Phase 4** — features; 4.8 (tests) can start in parallel with earlier phases.
5. **Phase 5** — after behavior changes land.

Run `just check` after every phase. Note: races in 2.6 need concurrent tests — `-race` alone won't
catch them without exercising reload-vs-query paths.
