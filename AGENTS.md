# AGENTS.md — Model Router

Stdlib-only Go binary pooling provider API keys behind one OpenAI-compatible
`/v1` router key, plus Anthropic/Responses/SystemOne translation, embedded web
UI and MCP server. Target low-power ARM/Linux: no dependencies, light
allocations, cheap storage writes.

## Commands

```sh
make build          # native ./modelrouter
make amd64 armv7 arm64
go test ./...       # fake-upstream tests; add tests here for new behavior
go test -race ./... && go vet ./... && gofmt -w .
./modelrouter       # http://127.0.0.1:8471 (prints URL)
```

Go 1.23+. Docker: `Dockerfile` builds a scratch static binary on 8471 and must
copy every `go:embed` asset. License WTFPL v2 (`LICENSE`) with provider/trademark
attribution in `THIRD_PARTY_NOTICES.md`; both embedded and served at `/license`
and `/third-party-notices`. No third-party source.

## Layout

- `main.go`: HTTP server, config, UI/API routing, `/v1` core (`executeChat`,
  `tryStream`, `classify`, probing), auth/CSRF/SSRF/static handlers.
- `store.go`: `data.json` state, built-in + custom providers, canonical models,
  scoring/ranking, accounts, stats/events, backups, flushing.
- `crypto.go`: AES-256-GCM secrets, master key, password/KDF/backup encryption.
- `anthropic.go`: Anthropic Messages ↔ OpenAI + Anthropic SSE writer.
- `responses.go`: Responses ↔ Chat + SSE writer; embeddings routing.
- `systemone.go`: `POST /v1/systemone` verbatim failover proxy.
- `mcp.go`: `/mcp` JSON-RPC server (`tools/list`, `tools/call`, …).
- `ui.html`: embedded console UI (no external assets/CDNs); `login.html`:
  embedded sign-in; `favicon.svg`: served at `/favicon.svg` (`/favicon.ico`
  redirects).
- `main_test.go`: fake-upstream tests (behavior keyed off Bearer secret).

## Architecture invariants

- **Routing:** `planAttempts()` → `(attempts, autoName, canon)`. Auto tries ≤6
  score-ranked models; named ≤8. `autoName` is `""` for named,
  `model-router` for auto (excludes free and uncensored/heretic),
  `model-router-free` for free-named models only (`FreeModelsDetail`/
  `FreeCandidatesFor`; aliases `model router free`, `auto-free`), and
  `model-router-uncensored` for canonical names containing `uncensored` or
  `heretic` (`UncensoredModelsDetail`/`UncensoredCandidatesFor`; aliases
  `model router uncensored`, `auto-uncensored`). `planAutoAttempts(exclude,
  limit, mode)` selects the pool, orders by `Score` descending, and subtracts 8
  per active model from `modelAutoRank`; `autoName` is echoed and recorded.
  Auto → `executeChat()` (non-stream) or `tryStream()`. Failover uses
  `classify()` (401/403 invalid, 429 rate-limited, 402/quota exhausted,
  5xx/network retryable). Rate-limit waits come from `rateLimitWaitSec(header,
  body)` (`Retry-After` seconds/HTTP date or body hint like “next request in 57
  min 4 s” via `parseRetryHint`), pause the key via `CooldownUntil` (cap
  `maxCooldownSec` = 24h) across routing, streaming, probes and verification
  (`NoteRateLimit`/`NoteVerifyOK`). Once a stream returns 200 it is committed:
  no failover mid-stream.
- **Concurrency/storage:** transient `active`/`activeModel` maps
  (`BeginAttempt`/`EndAttempt` in `tryOnce`/`tryStream`). Transports: 64 idle /
  16 per host, HTTP/2, GCPercent 100, 128 MB soft heap limit. Any <10m recovery
  (probe/request/verify) sets `SkipVerifyUntil = now+10m`; `resumeUnverified`
  skips keys until then. `data.json` is compact gzip (BestSpeed) v2 JSON with
  shared string table + positional rows (`storeFileV2`); `LoadStore` reads
  legacy plain v1 and marks dirty to migrate. `ExportConfig`/backups stay
  logical JSON. `Flush` serializes via `flushMu`, snapshots under lock, streams
  v2 gzip to `.tmp` through a 32 KiB buffer outside lock, and restores `dirty`
  on write failure. HTTP server: 60s `ReadTimeout`, 64 KiB header cap.
- **Throughput:** `RecordThroughput` keeps completion-token/sec EWMA per
  key+raw model (`UpstreamKey.ModelTPS`; ignore <3 tokens or <20ms).
  `CandidatesFor()` ranks by TPS descending (unknown 0 last), then
  failures/least-used/latency. `POST /api/models/benchmark {"model":…}`,
  `POST /api/models/benchmark-all`, `GET /api/models/benchmark`: once per
  provider per model, `benchPrompt` (`max_tokens=48`, low credits, streaming),
  2 concurrent with `verifyPace`, measures TTFT/TPS, `RecordBenchmark` writes
  `ModelBench[raw] = BenchResult{TTFTMS,TPS,At}` + `ModelTPS[raw]` on every key
  of that provider serving the model. `BenchProviderCandidatesFor` groups keys
  by provider preference (available/idle first, cooling fallback);
  `benchmarkProviderAttempt` retries next key on failure; `-all` covers all
  non-hidden models. `ModelDetail.Benchmarks` is provider-level
  (`ProviderBench`, fastest first). Auto `modelAutoRank` adds ≤+40 speed bonus.
  No capability-eval or published-score fetch.
- **Thinking modes:** bodies may carry `thinking_mode` (`low|medium|high|max`;
  Playground Off/Low/High/Max). `rebuildBody` strips it and injects
  `reasoning_effort` only for `thinkingModelSupported` families (OpenAI
  o1/o3/o4/gpt-5/codex/gpt-oss, Gemini 2.5/3, Claude 3.7/4, DeepSeek reasoning,
  Qwen3/QwQ, GLM-4.5+/5, Kimi K2, Grok 4, names containing
  reasoner/reasoning/thinking); unsupported models no-op. `executeChat` and all
  streaming loops retry once with `rebuildBodyPlain` (no `reasoning_effort`) on
  upstream 400/422. Anthropic `thinking` budgets and Responses
  `reasoning.effort` set `thinking_mode`; explicit `reasoning_effort` passes
  through. Playground/UI use custom comboboxes (`createHSelect`), not native
  `<select>`.
- **Unavailable-key backoff:** probe/request failure and `NoteRateLimit` set
  `UpstreamKey.DownSince`/`NextProbe`; success (`RecordProbe`, ok
  `RecordAttempt`, `NoteVerifyOK`, re-enable) clears. `keyAvailable` requires
  `DownSince == 0`. `nextUnavailableProbe` schedule: 30s×2m, 1m×15m, 30m×2h,
  1h×4h, 6h→1d, daily→3d, wait→7d, 10m×1h, 3d, plus 30d+5m check.
  `probeDueUnavailable` runs every 5s in `main()`; automatic `probeAll(true)`
  skips unavailable keys, refreshes healthy on `PROBE_INTERVAL`.
- **Auto failover:** `executeChat` and all stream loops track tried key+raw
  pairs and replan via `planAutoAttempts(tried, 6, auto)` on any retryable
  failure up to `maxAutoAttempts` (128).
- **Retry hints:** `retryHintApplies(status, body)` (body contains `retry` or
  `try again`, excluding 401/402/200/network-0) marks model-level busy (e.g.
  “every provider is rate limiting this model. please retry”). Handled in
  `executeChat`, `tryStream`, `testModelAccess` (`retry_slow`), `systemone`:
  `RecordModelRetry` sets check `ok` and pins `ModelTPS` to `retrySlowTPS` (-1,
  sorts below unknown 0, chosen only when no other provider offers model); key
  is not paused (`RecordAttempt` skipped). Real completion overwrites sentinel
  via `RecordThroughput` (EWMA only when prev > 0).
- **Per-model checks:** `POST /api/upstream-keys/{id}/verify-models` and
  `POST /api/verify-models` test each probed model with minimal chat
  (`max_tokens:1`), storing `ModelChecks` (`ok|unavailable|error`) per key+raw
  model. Only checks with last `ok` within 30 days
  (`modelVerifiedWindowSeconds`, `recentOKCheck`) are indexed in
  `ModelsDetail()`, counted in `Stats.ModelsExposed`, routed by
  `CandidatesFor()`; untested/error/unavailable/stale pairs excluded. Real
  requests record checks too (repeated ok refreshes `CheckedAt`; model-scoped
  4xx never invalidates whole key). Verification background: `verifySem` (2)
  bounds keys, `orderVerifyModels` checks `:free` first, `verifyPace` pauses.
  `429` is transient (`rate_limited`): not recorded, releases `verifySem`,
  sleeps `Retry-After`/body hint (≤15m inline, ≤3 pauses) then resumes; waits
  (≤3h) schedule deferred resume via `verifyAfter` keeping verifying flag
  without slot. `401` aborts. Manual per-key Verify uses `restartVerify` (new
  generation supersedes paused/deferred; `verifyGen` monotonic, never reset).
  Verify 429s also `NoteRateLimit` the key; ok calls `NoteVerifyOK`; fresh run
  on cooling key defers via `verifyAfter` until cooldown ends
  (`resuming=true`). `startVerify` prefills `handled` from `resolvedModels`
  (recent ok/unavailable) so interrupted runs only resume unresolved models;
  `restartVerify` re-checks all. New keys (REST/MCP `add_provider_key`,
  re-enabled) auto probe+verify via `probeAndVerify`.
- **Models:** `CanonicalModel`: lowercase; drop `(available/total)` and
  `:variant`; drop leading provider namespace (base after last `/`, e.g.
  `stepfun/step-5`, `models/…`, `~vendor/…`); fold `_`, `.`, spaces to `-`
  (collapse runs); drop trailing `-free`/`-preview` repeatedly. Examples:
  `step-5-preview:free` ≡ `stepfun/step-5` → `step-5`; `muse-ember-1.1` ≡
  `muse-ember-1-1`; `glm-5.3-flash-free` ≡ `z-ai/glm-5.3-flash:free` →
  `glm-5-3-flash`. Exception: gateway aliases (`routerAliasBases`: free, auto,
  auto-beta, auto-code, fusion, pareto-code, balanced) keep namespace folded
  (`openrouter-free`, `kilo-auto-free`, `vaaya-free`, `openrouter-auto`) and
  skip suffix trimming—they are routing pseudo-models. Only the namespace owner
  serves them (mirrored aliases like Kilo `openrouter/free` ignored for
  `openrouter-free`; `kilo-auto/free` belongs to Kilo); stored events
  re-attributed to owner on load. Leading hyphenated vendor prefixes
  (`zai-glm-5-3-flash`, `openai-gpt-oss-20b`, `google-gemma-…`,
  `meta-llama-…`) stripped so aliases fold to base model. Provider raw `auto`
  ids (`isAutoAliasModel`: canonical `"auto"`, e.g. Inferbase) hidden from
  `ModelsDetail`/`ModelsDetailAll`/`Stats.ModelsExposed`/`/v1/models`/named
  requests, included only in `planAutoAttempts` for `model-router` via
  `AutoAliasModelsDetail()`. Free-named canonicals (`isFreeModel`, contains
  `free`) hidden from `ModelsDetail()`/`ModelsDetailAll()`/
  `Stats.ModelsExposed`/`/v1/models`/named `CandidatesFor()`; routed only via
  `model-router-free` with `FreeModelsDetail()`/`FreeCandidatesFor()`.
  Uncensored/heretic (`isUncensoredModel`, contains `uncensored`/`heretic`)
  stay in normal catalog/`/v1/models`/UI/named routing, but ordinary auto
  excludes them; routed via `model-router-uncensored` using
  `UncensoredModelsDetail()`/`UncensoredCandidatesFor()`. `autoModelName()`
  maps `model-router`/`Model Router`/`auto`, `model-router-free`/`Model Router
  Free`/`auto-free`, `model-router-uncensored`/`Model Router Uncensored`/
  `auto-uncensored`. Dashboard caption: “plus model-router, model-router-free,
  model-router-uncensored”. `scoreModel()` uses dash-normalized patterns
  (`gpt-4-1`, `gemini-2-5-pro`, `glm-4-6`, `llama-3-3-70b`, `qwen2-5`).
  `LoadStore` re-canonicalizes `HiddenModels`. `ModelsDetail()` indexes only
  probed models with recent ok check, excluding hidden; `ModelsDetailAll()`
  adds `Hidden` flags; API lists (`/v1/models`, `/v1/models/{id}`, MCP
  `list_models` with `DisplayID` reset to `Canonical`) expose canonical ids +
  virtual auto aliases (Anthropic display aliases if Anthropic shape); the
  `(available/total)` `DisplayID` stays in UI `/api/models`/Playground.
  `HiddenModels` (`SetModelHidden`, `POST /api/models/hide`, MCP
  `set_model_hidden`; persisted) removes a canonical model from
  `/v1/models`, `/v1/models/{id}`, `CandidatesFor()` (named/auto/embeddings/
  responses/playground), `Stats` and MCP `list_models`; UI still lists it
  grayed.
- **Probing:** every key probed on add + every `PROBE_INTERVAL` (5m default).
  Probe/real-request outcomes set status/cooldowns/limits accounting.
  Automatic passes use `probeAll(true)`/`resumeUnverified()` (skip cooling,
  resume unresolved checks); manual `/api/probe-all`, MCP `probe_all_keys`,
  per-key Probe use `probeAll(false)`/`probeOne`. `probeDueUnavailable` skips
  cooling keys, acquires slot before claiming `NextProbe` (no duplicates), and
  clamps `NextProbe` to `CooldownUntil` after rate-limit/failure. Routing keeps
  `DownSince != 0` keys only as optimistic tier-1 fallbacks; `keyTryable`
  matches for SystemOne.
- **APIs:** `/v1/chat/completions|completions` (OpenAI), `/v1/messages` +
  `count_tokens` (Anthropic, `x-api-key` or Bearer), `/v1/systemone` (verbatim
  failover only for SystemOne-capable keys: built-in Kilo Code + custom
  providers with `system_one`), `GET /v1/models` (Anthropic shape when
  `anthropic-version` present), `/mcp` (HTTP Basic or session; read tools any
  role; `chat_completion`, `probe_all_keys`, `probe_provider_key`,
  `verify_provider_key_models`, `add_provider_key`, `add_router_key`,
  `rename_provider_key`, `delete_provider_key`, `delete_router_key`,
  `set_model_hidden` operator+; `add_router_key` returns full key once).
  `/v1/responses`, `/v1/embeddings` reuse routing core. UI API adds
  `/api/requests` (full history newest-first), `/api/stats` (recent entries
  capped 10), `/api/models` + `/api/models/hide`, `POST /api/stats/reset`
  (`ResetStats` clears events + key/router token/request counters, keeps
  keys/models). History capped at `maxEventBytes` (10 MB): `Store` tracks
  `eventSizes`/`eventBytes` (not persisted, init in `LoadStore`);
  `trimEventsLocked()` drops oldest on `RecordEvent`/`Flush`; `EventsList()`
  serves `/api/requests`. `Event` stores metadata only—never prompts/responses.
- **Accounts:** UI login only, separate from `/v1` router keys. Roles: admin
  (all incl. accounts) and operator (keys/providers, Playground, MCP writes);
  viewer removed—legacy `viewer`/invalid accounts disabled and sessions dropped
  in `LoadStore` (fail closed); enforced centrally in `handleAPI`/
  `callMCPTool`. Bootstrap admin = `ADMIN_PASSWORD` or generated per run into
  `<data dir>/bootstrap-password.txt` (0600, not logged, only when env unset;
  legacy login accepts any username). Bootstrap sessions store a hash
  fingerprint of current `ADMIN_PASSWORD` and invalidate when it changes.
  Fully-open fallback requires explicit `cfg.OpenAdmin` (tests/embedders only);
  `loadConfig()` never sets it, `main()` aborts if password generation fails.

## Security invariants (do not break)

- **Provider keys:** AES-256-GCM (`enc:v2:` with AAD bound to record id; legacy
  `enc:v1:` migrates on load) in `data.json` (0600). Master key from
  `MODELROUTER_MASTER_KEY` (64-hex recommended, or PBKDF2-stretched passphrase
  using `master.salt`, with startup migration of old unsalted SHA-256
  passphrase key) or generated `master.key` (0600) beside data. Startup rejects
  undecryptable keys and tightens loose file modes; back up master key +
  `master.salt` + data together. Never store/return plaintext secrets (UI/MCP/
  APIs show masked `••••last4`). API keys optional: blank = keyless provider
  (OVHcloud free, LLM7.io, Kilo free pool); every upstream helper (`probeOne`,
  `testModelAccess`, `tryOnce`, `tryStream`) sets `Authorization: Bearer` only
  when secret non-empty; `toUpstreamJSON` reports `no API key`; `AddUpstream`
  skips duplicate-secret check for empty secrets.
- **Router keys/sessions:** router keys stored SHA-256 hash only, full key
  shown once; request limits reserved atomically in `ReserveRouter` on auth.
  `/v1/*` fails closed while `routerCount() == 0` unless explicit
  `ALLOW_OPEN_V1=1`. Browser session tokens stored only as SHA-256 hashes
  (`sessions`), survive restarts until expiry/sign-out; bootstrap sessions
  bound to `ADMIN_PASSWORD` fingerprint; disabling an account or import clears
  sessions. Sessions capped at `maxSessions` (oldest evicted); `SessionByHash`
  RLock fast path.
- **Account passwords:** PBKDF2-HMAC-SHA256 210k iterations for new/reset;
  legacy salted iterated SHA-256 (≥100k) verifies and rehashes on login; checks
  pad one PBKDF2 + one legacy derivation across legacy/PBKDF2/unknown paths
  (timing parity). Never returned plaintext.
- **Transport/CSRF:** default `HOST=127.0.0.1`; `HOST=0.0.0.0` explicit.
  Cookies `HttpOnly`, `SameSite=Strict`, `Secure` under built-in HTTPS.
  Mutations require full same-origin `Origin`/`Sec-Fetch-Site`/`Referer`
  validation (cookie-authenticated browser writes must provide one; headerless
  Basic/router-key clients allowed); Host must match `ALLOWED_HOSTS`/bind.
  JSON `Content-Type` required for `/api`, `/mcp`, `/v1`, including empty
  unsafe bodies. Reject duplicate `Origin`/`Sec-Fetch-Site`/`Referer`/
  `Content-Type`/`Authorization`/`x-api-key` headers and invalid/conflicting
  `Referer`. JSON responses `no-store`/`nosniff`; HTML hash-based CSP
  (`htmlCSP`, no `'unsafe-inline'` for script/style/style-attr),
  `frame-ancestors 'none'`, `X-Frame-Options: DENY`, `Permissions-Policy`,
  COOP/CORP; HSTS when TLS/secure cookies active. Optional
  `TLS_CERT`/`TLS_KEY` enables HTTPS. `/healthz` (GET/HEAD only) returns only
  `status`; `/favicon.svg`, `/favicon.ico`, `/license`, `/third-party-notices`
  GET/HEAD only (wrong method 405 + `Allow`, static HEAD sets
  `Content-Length`); `/` and `/login` support GET/HEAD, redirects carry
  `no-store`, wrong `/login` method 405 + `Allow: GET, HEAD, POST`, wrong
  `/logout` 405 + `Allow: POST`. Route errors keep API shapes
  (OpenAI/Anthropic/SystemOne, 405 in endpoint shape; `/v1/systemone/*`
  SystemOne, unknown paths included).
- **Login/auth throttling:** bounded 8 KiB form parser, control-char/UTF-8
  rejection (`maxLoginFields`). Uniform sliding 5-minute windows: per-IP limit
  40 and per-(IP, username) limit 8, no account-existence branch; capped
  15-minute lockouts + `Retry-After`. Concurrent failures open only one block
  step (`blocks`/`lastBlock` reset after 30m; no burst jump to cap). Successful
  login clears only username bucket, shared IP counter decays. Legacy accounts
  require ≥100k iterations; login checks pad one PBKDF2 + one legacy derivation
  for legacy/PBKDF2/unknown. Invalid `/v1` router-key attempts checked/recorded
  atomically after key validation so valid keys pass from throttled IPs. Legacy
  unsalted bootstrap session rows purged on load (new `hmac:v1:`
  fingerprints). `reqSem` caps in-flight handlers but exempts `/login` and
  static/health; `/login` has per-IP active-read cap `maxLoginPerIP`; listener
  caps open connections (`maxConns`); request body >16 MiB on `/v1/*` → 413;
  JSON decoders reject trailing data. Write deadlines and upstream stream idle
  timeouts bounded. Downstream client disconnect/write timeout wrapped as
  `clientStreamError` (not provider failure); upstream read failures/SSE error
  events logged and marked error.
- **Upstream SSRF:** `validBaseURL` rejects credentials/query/fragment.
  Upstream dialer blocks loopback/private/link-local/metadata/CGNAT/
  benchmarking/documentation/broadcast IPs plus IPv6 transition/reserved
  prefixes (NAT64, 6to4, Teredo, deprecated site-local/compatible, 6bone)
  unless `ALLOW_PRIVATE_UPSTREAMS=1`. Redirects limited to same host+scheme;
  dial/TLS/header timeouts and response-header size cap. Upstream error bodies
  scrubbed of attempted provider secret (incl. JSON-escaped) at
  `tryOnce`/`tryStream`/probe/test/benchmark boundaries before storage/relay;
  persisted errors re-scrubbed on load/import; short `last4` never returns a
  whole secret; error text truncates input. Client 400/422 never counts
  against key health; failed/errored streams not recorded as successful.
- **Usage/backups:** `Event`s never store prompts/responses. Error shapes must
  match client API (`writeErr`, `writeAnthropicErr`, `writeSystemOneErr`,
  `authenticateFmt`). Config backups (`/api/config/export|import`, admin only,
  Settings) are password-encrypted JSON: AES-256-GCM with PBKDF2-HMAC-SHA256
  key, payload version 2; legacy v1 SHA-256 backups still decrypt; password ≥12
  chars. Payload: provider secrets (re-encrypted under target master key on
  import), router key hashes, account password hashes, hidden models, request
  events/history metadata (v2 replaces stats/events; legacy v1 keeps existing
  target events); excludes sessions. Import clears all sessions and rejects
  invalid roles/KDF metadata/versions.
- **Writes/throttling:** background flusher every `FLUSH_INTERVAL` (15m),
  writes only when dirty; key/account/provider/config CRUD + startup migrations
  call `Flush()` synchronously (REST 500/MCP error on failure); graceful
  shutdown flushes and logs errors. `Flush()` clears `dirty` under lock —
  preserve. Router token limits are checked at auth against committed usage and
  charged on completion, so concurrent in-flight requests can overshoot; request
  limits are atomic.

## Config (env)

`HOST` (`127.0.0.1`), `PORT` (`8471`), `DATA_DIR`/`DATA_FILE`,
`MODELROUTER_MASTER_KEY`, `ADMIN_PASSWORD` (unset = generated per run, written
to `<data dir>/bootstrap-password.txt`, 0600), `ALLOW_OPEN_V1`,
`ALLOW_PRIVATE_UPSTREAMS`, `ALLOWED_HOSTS`, `TLS_CERT`/`TLS_KEY`,
`PROBE_INTERVAL` (`5m`), `PROBE_TIMEOUT` (`10s`), `UPSTREAM_TIMEOUT` (`120s`),
`FLUSH_INTERVAL` (`15m`).

## Conventions

- Stdlib only; no new deps without strong reason. `gofmt` everything; keep
  handlers thin, state logic in `store.go`.
- New endpoints: register in `route()`/`handleV1`, keep API error shape and
  auth domain, add fake-upstream test in `main_test.go`.
- Fake upstream (bearer secret): `badchat` → chat 429; `key3` + `quota3` →
  probe 429; `/systemone` → canned noul answer; `stream:true` → SSE;
  `echokey-secret` → 400 reflecting key (redaction test); `streamerr-secret` →
  200 SSE error event. Compose publishes loopback only by default
  (`ALLOWED_HOSTS` default `127.0.0.1,localhost`); LAN exposure needs explicit
  port mapping + `ALLOWED_HOSTS`.
- Known shortcuts (documented in README): chars/4 token estimates when
  providers omit `usage`; Anthropic/Responses translations drop provider-specific
  output thinking/reasoning blocks, documents, server-tool blocks (input
  thinking modes mapped where supported). Framing normalization (CL+TE, bare-LF,
  obs-fold) delegated to reverse proxy; host normalizes those before handler.
- Local data/credentials: `data/`, `opencode.json`, `*.key`, `*.tmp`, built
  binaries are gitignored—never commit provider keys, master key,
  bootstrap/admin passwords, router keys, or MCP Basic credentials. Rotate
  credentials if a local data file is shared; MCP clients use HTTP Basic
  against `/mcp`.
