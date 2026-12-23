# AGENTS.md — Model Router

Single-binary Go app (stdlib only, no dependencies) that pools provider API keys
behind one OpenAI-compatible `/v1` router key, with Anthropic + SystemOne
translation, an embedded web UI, and an embedded MCP server. Designed to run
well on low-power ARM/Linux hardware: keep it dependency-free,
allocation-light, and storage-friendly.

## Commands

```sh
make build        # native binary ./modelrouter
make amd64 / armv7 / arm64 # cross-compile Linux binaries
go test ./...     # fake-upstream tests (add tests here for new behavior)
go test -race ./... && go vet ./... && gofmt -w .
./modelrouter      # http://127.0.0.1:8471 by default (prints the URL)
```

Go 1.23+. Docker: `Dockerfile` (scratch + static binary, port 8471; copies all
`go:embed` assets — keep its `COPY` list in sync when adding embedded files).
License: WTFPL v2 for the original code (`LICENSE`); no third-party source
code is bundled. `THIRD_PARTY_NOTICES.md` records provider-name/trademark
attribution; both files are embedded and served at `/license` and
`/third-party-notices`.

## Layout

| File | What |
|---|---|
| `main.go` | HTTP server, config, `/` UI, `/api/*` admin API, `/v1/*` routing core (`executeChat`, `tryStream`, `classify`, probing) |
| `store.go` | State (`data.json`), providers (built-in `builtinProviders` + custom), canonical models, scoring, candidate ranking, accounts, stats |
| `crypto.go` | AES-256-GCM secret encryption, master key, password hashing |
| `anthropic.go` | Anthropic Messages ↔ OpenAI translation + Anthropic SSE stream writer |
| `systemone.go` | `POST /v1/systemone` failover proxy |
| `responses.go` | OpenAI Responses API ↔ Chat translation (+ SSE writer), embeddings routing |
| `mcp.go` | MCP server at `POST /mcp` (JSON-RPC tools/list, tools/call, …) |
| `ui.html` | The whole console UI (embedded via `go:embed`, no external assets/CDN) |
| `login.html` | Self-contained HTML sign-in page (session cookie auth; Basic still accepted for API/MCP clients) |
| `favicon.svg` | Embedded site favicon served at `/favicon.svg` (`/favicon.ico` redirects to it) |
| `LICENSE` / `THIRD_PARTY_NOTICES.md` | Project WTFPL v2 license and provider-name/trademark notice; embedded and served at `/license` and `/third-party-notices` |
| `main_test.go` | Tests against a fake upstream (behavior keyed off the Bearer secret) |

## Architecture invariants

- **Routing:** `planAttempts()` returns `(attempts, autoName, canon)`; auto =
  score-ranked models first, ≤6 tries; named = ≤8. `autoName` is `""` for a
  named model, `"model-router"` for auto (excludes free and uncensored/heretic
  models), `"model-router-free"` for auto over free-named models only
  (`FreeModelsDetail`/`FreeCandidatesFor`; aliases `model router free`,
  `auto-free`), or `"model-router-uncensored"` for auto over models whose
  canonical contains `uncensored` or `heretic`
  (`UncensoredModelsDetail`/`UncensoredCandidatesFor`; aliases
  `model router uncensored`, `auto-uncensored`). `autoName` is echoed as the
  response model and recorded in events; `planAutoAttempts(exclude, limit,
  mode)` selects the pool by mode and orders verified models by heuristic
  `Score` descending. Plans either auto path
  → `executeChat()` (non-stream) or `tryStream()` (stream).
  Failover uses `classify()` (401/403 invalid, 429 rate-limited, 402/quota
  exhausted, 5xx/network retryable). Rate-limit waits come from
  `rateLimitWaitSec(header, body)` — `Retry-After` (seconds/HTTP date) or a
  body hint like “next request in 57 min 4 s” (`parseRetryHint`) — and pause
  the key via `CooldownUntil` (capped at `maxCooldownSec` = 24h) across
  routing, streaming, probes and verification (`NoteRateLimit` /
  `NoteVerifyOK`). Once a stream returns 200 it is committed — no failover
  mid-stream.
- **Concurrency:** Store keeps transient `active`/`activeModel` maps
  (`BeginAttempt`/`EndAttempt` in `tryOnce` and `tryStream`); `planAutoAttempts`
  subtracts 8 per active model from `modelAutoRank`, and `candidatesFor` sorts
  idle keys before TPS. Transports allow 64 idle / 16 per host, HTTP/2,
  GCPercent 100 / 128 MB soft heap limit. Short (<10m) recovery (probe, request
  or verify) sets `SkipVerifyUntil = now+10m`; `resumeUnverified` skips keys
  until then. `data.json` is gzip (BestSpeed) compressed compact v2 JSON with a
  shared string table and positional rows (schema `storeFileV2`); `LoadStore`
  still reads legacy plain v1 JSON and marks it dirty to migrate on flush;
  `ExportConfig`/backups remain logical JSON. `Flush` serializes via `flushMu`,
  snapshots under the lock and streams v2 JSON through gzip into `.tmp` through
  a 32 KiB buffer outside the lock, restoring `dirty` if a write fails. HTTP
  server sets a 60s `ReadTimeout` and 64 KiB header cap.
- **Throughput:** `RecordThroughput` keeps an EWMA of completion tokens/sec per
  key+raw model (`UpstreamKey.ModelTPS`, ignored for <3 tokens or <20 ms).
  `CandidatesFor()` ranks available candidates by `Attempt.TPS` descending
  (unknown = 0 sorts last) before failures/least-used/latency; auto mode
  inherits it via `CandidatesFor`. Local speed benchmark
  (`POST /api/models/benchmark {"model":…}`, `POST /api/models/benchmark-all`,
  status `GET /api/models/benchmark`) benchmarks once per provider per model
  (`BenchProviderCandidatesFor` groups keys by provider in preference order —
  available/idle first, cooling fallback — and `benchmarkProviderAttempt`
  retries the provider's next key on failure; all non-hidden models for -all) with the
  same tiny streaming prompt (`benchPrompt`, `max_tokens=48`, low credits),
  2 concurrent with `verifyPace`, measures TTFT and Tok/s, and stores the
  provider result via `RecordBenchmark` on every key of that provider serving
  the model (`ModelBench[raw] = BenchResult{TTFTMS,TPS,At}` +
  `ModelTPS[raw]`). `ModelDetail.Benchmarks` is provider-level
  (`ProviderBench{Provider,ProviderName,Available,TTFTMS,TPS,At}`, fastest
  first); auto `modelAutoRank` adds up to +40 speed bonus. No capability-eval
  or published-score fetch.
- **Thinking modes:** request bodies may carry `thinking_mode`
  (`low|medium|high|max`, Playground exposes Off/Low/High/Max); `rebuildBody`
  strips it and injects OpenAI-compatible `reasoning_effort` only for
  `thinkingModelSupported` families (OpenAI o1/o3/o4/gpt-5/codex/gpt-oss,
  Gemini 2.5/3, Claude 3.7/4, DeepSeek reasoning, Qwen3/QwQ, GLM-4.5+/5,
  Kimi K2, Grok 4, names containing reasoner/reasoning/thinking). Unsupported
  models are untouched (no-op). `executeChat` and all streaming loops retry
  once with `rebuildBodyPlain` (no `reasoning_effort`) when upstream returns
  400/422. Anthropic `/v1/messages` `thinking` budgets and Responses
  `reasoning.effort` set `thinking_mode`; explicit client `reasoning_effort`
  is passed through. Playground/UI use custom HTML comboboxes (`createHSelect`,
  searchable for providers/models), not native `<select>`.
- **Unavailable-key backoff:** `UpstreamKey.DownSince`/`NextProbe` are set on
  probe/request failure and `NoteRateLimit`, cleared on success (`RecordProbe`,
  `RecordAttempt` ok, `NoteVerifyOK`, re-enable). `keyAvailable` requires
  `DownSince == 0`. `nextUnavailableProbe` computes the schedule (30s×2m, 1m×15m,
  30m×2h, 1h×4h, 6h→1d, daily→3d, wait→7d, 10m×1h, 3d, plus 30d+5m check).
  `probeDueUnavailable` runs every 5s in `main()` for due unavailable keys;
  automatic `probeAll(true)` skips unavailable keys and only refreshes healthy
  ones on `PROBE_INTERVAL`.
- **Auto failover:** `executeChat` and all streaming loops (OpenAI chat,
  Anthropic, Responses) track tried key+raw pairs and replan with
  `planAutoAttempts(tried, 6, auto)` after any retryable failure up to
  `maxAutoAttempts` (128), not just after model-scoped rejections.
- **Retry hints:** `retryHintApplies(status, body)` (body contains `retry` or
  `try again`, except 401/402/200/network-0) marks a model-level busy response
  — e.g. “every provider is rate limiting this model. please retry”. Handled
  in `executeChat`, `tryStream`, `testModelAccess` (`retry_slow`) and
  `systemone`: `RecordModelRetry` sets the check `ok` and pins `ModelTPS` to
  `retrySlowTPS` (-1, sorts below unknown 0 → chosen only when no other
  provider offers the model); the key is NOT paused (`RecordAttempt` skipped)
  and failover continues. A later real completion overwrites the sentinel via
  `RecordThroughput` (EWMA only applies when prev > 0).
- **Per-model checks:** `POST /api/upstream-keys/{id}/verify-models` and
  `POST /api/verify-models` test each probed model with one minimal chat request
  (`max_tokens: 1`) and store `ModelChecks` (`ok|unavailable|error`) per key+raw
  model. Only pairs whose last check is `ok` within 30 days
  (`modelVerifiedWindowSeconds`, `recentOKCheck`) are indexed in
  `ModelsDetail()`, counted in `Stats.ModelsExposed`, and routed by
  `CandidatesFor()` — untested, error, unavailable, and stale pairs are
  excluded entirely. Real requests record checks too (repeated `ok` refreshes
  `CheckedAt`; model-scoped 4xx never invalidates the whole key). Verification
  runs in the background: `verifySem` (2) bounds concurrent keys,
  `orderVerifyModels` checks `:free` first, `verifyPace` pauses between models.
  A `429` is transient (`rate_limited`): the model is not recorded, the run
  releases `verifySem`, sleeps the `Retry-After`/body hint (≤15 min inline, ≤3
  pauses) and resumes pending models; hourly-style waits (≤3h) schedule a
  deferred resume via `verifyAfter` keeping the verifying flag set without a
  worker slot; `401` aborts; per-key manual Verify uses `restartVerify` (new
  generation supersedes a paused/deferred run; `verifyGen` is monotonic and
  never reset). Verification 429s also `NoteRateLimit` the key (pausing routing
  too; an ok result calls `NoteVerifyOK`), and a fresh run on an already
  cooling-down key defers via `verifyAfter` until the cooldown ends
  (`resuming=true` on resume). `startVerify` prefills `handled` from
  `resolvedModels` (recent ok / unavailable) so interrupted runs resume only
  unresolved models; `restartVerify` re-checks everything. Newly created keys
  (REST + MCP `add_provider_key`, and re-enabled keys) are probed then verified
  automatically via `probeAndVerify`.
- **Models:** provider-native ids are canonicalized by `CanonicalModel`:
  lower-case; drop `(available/total)` and `:variant` suffixes; drop any
  leading provider namespace (base name after the last `/`: `stepfun/step-5`,
  `particle-ai/particle-1`, `crowllm/solar-mini4`, `models/…`, `~vendor/…`);
  fold `_`, `.` and spaces to `-` (runs collapsed); drop trailing `-free` and
  `-preview` markers (repeated). E.g. `step-5-preview:free` ≡
  `stepfun/step-5` → `step-5`; `muse-ember-1.1` ≡ `muse-ember-1-1`;
  `glm-5.3-flash-free` ≡ `z-ai/glm-5.3-flash:free` → `glm-5-3-flash`.
  Exception: gateway router aliases (`routerAliasBases`: free, auto,
  auto-beta, auto-code, fusion, pareto-code, balanced) keep their namespace
  folded in (`openrouter-free`, `kilo-auto-free`, `vaaya-free`,
  `openrouter-auto`) and skip `-free`/`-preview` trimming — they are routing
  pseudo-models, never one model. Their namespace owner is the only provider
  allowed to serve them (mirrored aliases like Kilo's `openrouter/free` are
  ignored for `openrouter-free`; `kilo-auto/free` belongs to Kilo), and stored
  events are re-attributed to the owner on load. Leading hyphenated vendor
  namespaces (`zai-glm-5-3-flash`, `openai-gpt-oss-20b`, `google-gemma-…`,
  `meta-llama-…`) are stripped so gateway aliases fold onto the base model.
  Provider raw `auto` ids (`isAutoAliasModel`: canonical `"auto"`, e.g.
  Inferbase) are hidden from `ModelsDetail`/`ModelsDetailAll`/`Stats.ModelsExposed`/
  `/v1/models`/named requests but included only in `planAutoAttempts` for
  `model-router` via `AutoAliasModelsDetail()`.
  Free-named canonical models (`isFreeModel`, any canonical containing `free`)
  are hidden from `ModelsDetail()`, `ModelsDetailAll()`, `Stats.ModelsExposed`,
  `/v1/models` and named `CandidatesFor()`; they are routed only through the
  virtual `model-router-free` auto model via `FreeModelsDetail()` /
  `FreeCandidatesFor()`. Uncensored/heretic models (`isUncensoredModel`, any
  canonical containing `uncensored` or `heretic`) stay in the ordinary catalog
  (`ModelsDetail`, `/v1/models`, Models UI) and named routing, but
  `planAutoAttempts` excludes them from ordinary `model-router` auto and routes
  them for `model-router-uncensored` via `UncensoredModelsDetail()` /
  `UncensoredCandidatesFor()`. `autoModelName()` maps requests to the virtual
  auto names (`model-router`/`Model Router`/`auto`,
  `model-router-free`/`Model Router Free`/`auto-free`,
  `model-router-uncensored`/`Model Router Uncensored`/`auto-uncensored`).
  Dashboard caption is “plus model-router, model-router-free,
  model-router-uncensored”.
  `scoreModel()` patterns use dash-normalized names (`gpt-4-1`,
  `gemini-2-5-pro`, `glm-4-6`, `llama-3-3-70b`, `qwen2-5`). `LoadStore`
  re-canonicalizes `HiddenModels` keys on load. `ModelsDetail()` builds the index only from
  probed models with a recent successful check and excludes hidden models;
  `ModelsDetailAll()` adds `Hidden` flags for the Models page; `scoreModel()`
  is a name-based heuristic. API model lists (`/v1/models`, `/v1/models/{id}`
  and MCP `list_models` with `DisplayID` reset to `Canonical`) expose canonical
  ids plus the virtual auto aliases (and Anthropic display aliases when
  requested in Anthropic shape) — the `(available/total)` `DisplayID` string
  stays in the web UI's `/api/models` table/Playground. `HiddenModels` (persisted in `data.json`,
  `SetModelHidden`, `POST /api/models/hide`, MCP `set_model_hidden`) removes a
  canonical model from `/v1/models`, `/v1/models/{id}`, `CandidatesFor()`
  (thus named/auto routing, embeddings, responses, playground), `Stats` and
  MCP `list_models`, while the UI still lists it grayed out.
- **Probing:** every key probed on add + every `PROBE_INTERVAL` (default 5m).
  Probe + real-request outcomes set status/cooldowns/limits accounting.
  Automatic passes call `probeAll(true)`/`resumeUnverified()` (skip keys whose
  cooldown is active, then resume unresolved model checks); manual
  `/api/probe-all`, MCP `probe_all_keys` and per-key Probe use
  `probeAll(false)`/`probeOne` and force a check. `probeDueUnavailable()` skips
  actively cooling keys, acquires a probe slot before claiming `NextProbe`
  (no duplicate queued probes), and `NextProbe` is clamped to
  `CooldownUntil` after rate-limit/failure outcomes. Candidate routing keeps
  `DownSince != 0` keys as optimistic tier-1 fallbacks only while
  `snapAvailable`/`keyAvailable` report them unavailable; `keyTryable` matches
  the optimistic fallback for SystemOne.
- **APIs:** `/v1/chat/completions|completions` (OpenAI), `/v1/messages` +
  `count_tokens` (Anthropic, `x-api-key` or Bearer), `/v1/systemone`
  (verbatim failover proxy for SystemOne-capable keys only: built-in Kilo Code +
  custom providers flagged `system_one`), `GET /v1/models` (Anthropic shape when `anthropic-version`
  header present), `/mcp` (HTTP Basic or session cookie auth; read tools any role,
  `chat_completion`/`probe_all_keys`/`probe_provider_key`/
  `verify_provider_key_models`/`add_provider_key`/`add_router_key`/
  `rename_provider_key`/`delete_provider_key`/`delete_router_key`/
  `set_model_hidden` operator+;
  `add_router_key` returns the full new key once). `/v1/responses` +
  `/v1/embeddings` reuse the same routing core. UI API adds `/api/requests` (full
  request history newest-first), `/api/stats` recent entries capped at 10, and
  `/api/models` / `/api/models/hide`, and `POST /api/stats/reset` (clears events +
  key/router token/request counters via `Store.ResetStats`, keeps keys/models).
  Request history is capped at `maxEventBytes` (10 MB): `Store` tracks event
  sizes (`eventSizes`/`eventBytes`, not persisted, initialized in `LoadStore`),
  `trimEventsLocked()` drops oldest events on `RecordEvent`/`Flush`, and
  `EventsList()` serves `/api/requests`; `Event` itself stores metadata only,
  never prompts or responses.
- **Accounts:** UI login only (separate from `/v1` router keys). Roles:
  admin (all incl. accounts) and operator (keys/providers, Playground, MCP
  write tools); the viewer role was removed — legacy `viewer`/invalid accounts
  are disabled and their sessions dropped in `LoadStore` (fail closed) instead
  of gaining operator access; enforced centrally in `handleAPI`/`callMCPTool`.
  Bootstrap admin = `ADMIN_PASSWORD` env or generated-on-run password written
  to `<data dir>/bootstrap-password.txt` (0600, not logged; only created when
  `ADMIN_PASSWORD` is unset; any username accepted — legacy). Bootstrap sessions store a hash fingerprint of
  the current `ADMIN_PASSWORD` and are invalidated when it changes. The
  fully-open fallback requires explicit `cfg.OpenAdmin` (tests/embedders only);
  `loadConfig()` never sets it and `main()` aborts if password generation
  fails.

## Security invariants (do not break)

- Provider keys: AES-256-GCM (`enc:v2:` with AAD bound to the record id;
  legacy `enc:v1:` migrates on load) in `data.json` (0600); master key from
  `MODELROUTER_MASTER_KEY` (64-hex or PBKDF2-stretched passphrase using
  `master.salt`, with startup migration from the old unsalted SHA-256
  passphrase key) or `master.key` (0600) beside the data file. Never
  store or return plaintext secrets (UI/MCP/APIs show masked `••••last4` only).
  API keys are optional: blank means a keyless provider (OVHcloud free models,
  LLM7.io, Kilo free pool) — every upstream request helper (`probeOne`,
  `testModelAccess`, `tryOnce`, `tryStream`) sets `Authorization: Bearer` only
  when the secret is non-empty, `toUpstreamJSON` reports `no API key`, and
  `AddUpstream` skips the duplicate-secret check for empty secrets.
- Router keys: SHA-256 hash only; full key shown once at creation. Request
  limits are reserved atomically in `ReserveRouter` on authentication.
  `/v1/*` fails closed while `routerCount() == 0` unless explicit
  `ALLOW_OPEN_V1=1` opt-in. Browser session tokens are stored only as SHA-256
  hashes (`sessions` in `data.json`), survive restarts until expiry/sign-out,
  and bootstrap sessions are bound to the `ADMIN_PASSWORD` fingerprint.
  Disabling an account or importing config clears sessions.
- Account passwords: PBKDF2-HMAC-SHA256 (210k iterations) for new/reset
  accounts; legacy salted iterated SHA-256 (>=100k) still verifies and is
  rehashed on successful login; checks pad one PBKDF2 + one legacy derivation
  for legacy/PBKDF2/unknown usernames (timing parity). Never returned plaintext.
- Transport/CSRF: default `HOST=127.0.0.1`; `HOST=0.0.0.0` is explicit. Cookies
  are `HttpOnly`, `SameSite=Strict`, `Secure` under built-in HTTPS.
  Mutations require full same-origin `Origin`/`Sec-Fetch-Site`/`Referer`
  validation (cookie-authenticated browser writes must provide one; headerless
  Basic/router-key clients remain allowed), duplicate `Origin`/`Sec-Fetch-Site`/
  `Content-Type`/`Authorization` headers are rejected, and JSON
  `Content-Type` is required for `/api`, `/mcp`, `/v1`; Host must match
  `ALLOWED_HOSTS`/bind address; JSON responses are `no-store`/`nosniff`; HTML
  uses hash-based CSP hashes (`htmlCSP`, no script/style/style-attr
  `'unsafe-inline'`), `frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `Permissions-Policy`; HSTS when TLS/secure
  cookies are active. Optional `TLS_CERT`/`TLS_KEY` enables HTTPS. `/healthz`
  and `/favicon.svg` are GET/HEAD only, `/healthz` returns only `status`, and
  route-level errors use Anthropic/SystemOne shapes on those `/v1` endpoints.
  Login uses a bounded 8 KiB form parser with control-char/UTF-8 rejection;
  auth throttling uses uniform per-IP (limit 40) and per-(IP, username) (limit
  8) sliding 5-minute windows with no account-existence branch, capped
  15-minute lockouts and `Retry-After`; concurrent failures open only one block
  step (`blocks`/`lastBlock` reset after 30m, no burst jump to the cap), and a
  successful login clears only the username bucket so the shared IP counter
  decays. Legacy accounts require >=100k iterations and login checks pad one
  PBKDF2 plus one legacy derivation across legacy/PBKDF2/unknown paths.
  Invalid `/v1` router-key attempts are checked/recorded atomically after key
  validation so valid keys still pass from a throttled IP. Legacy unsalted
  bootstrap session rows are purged on load (new fingerprints carry
  `hmac:v1:`). `reqSem` caps total in-flight handlers but exempts `/login` and
  static/health routes; `/login` has a per-IP active-read cap
  (`maxLoginPerIP`), the listener caps open connections (`maxConns`),
  unsafe API/MCP/v1 bodies always require JSON `Content-Type` (even empty),
  and write deadlines/upstream stream idle timeouts are bounded. A downstream
  client disconnect or write timeout is wrapped as `clientStreamError` and not
  counted as a provider failure; upstream read failures/SSE error events are
  logged and marked error. Duplicate `Origin`/`Sec-Fetch-Site`/`Referer`/
  `Content-Type`/`Authorization`/`x-api-key` headers and invalid/conflicting
  `Referer` values are rejected, `/favicon.ico` and `/license`/`/third-party-notices`
  are GET/HEAD only (405 + `Allow`), `HEAD /login` mirrors GET, static HEAD
  responses set `Content-Length`, CSP hashes are deduplicated, COOP/CORP
  headers are set, `/` redirects carry `no-store`, and wrong `/v1` methods
  return 405 in the endpoint's error shape (`/v1/systemone/*` keeps SystemOne).
- Upstream SSRF: `validBaseURL` rejects credentials/query/fragment; upstream
  dialer blocks loopback/private/link-local/metadata/CGNAT/benchmarking/
  documentation/broadcast IPs plus IPv6 transition/reserved prefixes (NAT64,
  6to4, Teredo, deprecated site-local/compatible, 6bone) unless
  `ALLOW_PRIVATE_UPSTREAMS=1`; redirects
  limited to same host+scheme; dial/TLS/header timeouts and response-header
  size cap. Upstream error bodies are scrubbed of the attempted provider secret
  (including JSON-escaped form) at the `tryOnce`/`tryStream`/probe/test/benchmark
  boundaries before storage or relay; persisted errors are re-scrubbed on
  load/import; short `last4` never returns a whole secret. Error text truncates
  input. Client 400/422 responses are never counted against key health; failed
  or errored streams are not recorded as successful attempts. Request bodies
  over 16 MiB on `/v1/*` return 413; JSON decoders reject trailing data.
- Usage `Event`s never store prompts/responses. Error shapes must match the
  client API (OpenAI / Anthropic / SystemOne) — see `writeErr`,
  `writeAnthropicErr`, `writeSystemOneErr`, `authenticateFmt`.
- Configuration backups (`/api/config/export|import`, admin only, Settings
  page) are password-encrypted JSON (AES-256-GCM with a PBKDF2-HMAC-SHA256 key,
  version 2; legacy v1 SHA-256 backups still decrypt; password min 12 chars).
  Payload includes provider secrets (re-encrypted under the target instance's
  master key on import), router key hashes, account password hashes, hidden
  models and request events/history metadata (payload version 2; legacy
  version 1 backups keep existing target events); excludes sessions. Import
  replaces statistics/events in v2, clears all sessions and rejects invalid
  roles/invalid KDF metadata.
- Writes are throttled: the background flusher runs every `FLUSH_INTERVAL`
  (default 15m) and only writes when dirty; key/account/provider/config CRUD
  and startup migrations call `Flush()` synchronously (REST returns 500/MCP
  returns an error on flush failure), and graceful shutdown flushes with errors
  logged. The store `dirty` flag is cleared under lock in `Flush()` — preserve
  that pattern. Sessions are capped at `maxSessions` (oldest evicted) and
  `SessionByHash` uses an RLock fast path.

## Config (env)

`HOST` (default `127.0.0.1`), `PORT` (default `8471`), `DATA_DIR`/`DATA_FILE`,
`MODELROUTER_MASTER_KEY` (64-hex recommended; non-hex passphrases use
PBKDF2 plus `master.salt`, legacy unsalted data migrates on startup),
`ADMIN_PASSWORD` (unset = generated per run, written
to `<data dir>/bootstrap-password.txt` 0600), `ALLOW_OPEN_V1`,
`ALLOW_PRIVATE_UPSTREAMS`, `ALLOWED_HOSTS`, `TLS_CERT`/`TLS_KEY`,
`PROBE_INTERVAL` (5m), `PROBE_TIMEOUT` (10s),
`UPSTREAM_TIMEOUT` (120s), `FLUSH_INTERVAL` (15m).

## Conventions

- Stdlib only — no new dependencies without a strong reason (small footprint).
- `gofmt` everything; keep handlers thin, put state logic in `store.go`.
- New endpoints: register in `route()`/`handleV1`, respect the API's error
  shape and auth domain, add a fake-upstream test in `main_test.go`.
- Fake upstream behaviors: secret prefix `badchat` ⇒ chat 429; `key3` +
  `quota3` ⇒ probe 429; `/systemone` ⇒ canned noul answer; `stream:true` ⇒ SSE;
  `echokey-secret` ⇒ 400 reflecting the key (for redaction tests);
  `streamerr-secret` ⇒ 200 SSE error event. Compose publishes loopback only by
  default (`ALLOWED_HOSTS` default `127.0.0.1,localhost`); exposing it on LAN
  requires explicit port mapping and `ALLOWED_HOSTS`.
- Known shortcuts (documented in README): chars/4 token estimates when
  providers omit `usage`; Anthropic/Responses translations drop provider-specific
  output thinking/reasoning blocks, documents, and server-tool blocks (input
  thinking modes are mapped where supported).
- Local data and credentials: `data/`, `opencode.json`, `*.key`, `*.tmp`, and
  built binaries are gitignored — never commit provider keys, the master key,
  bootstrap/admin passwords, router keys, or MCP Basic credentials. Rotate
  credentials if a local data file is shared; MCP clients use HTTP Basic against
  `/mcp`.
