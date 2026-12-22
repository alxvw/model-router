# Model Router

> [!WARNING]
> **This entire project is fully vibecoded slop.** It was produced almost
> entirely by AI coding agents with minimal human review. Expect bugs, security
> flaws, and questionable design choices. Audit and test it thoroughly before
> trusting it with real API keys, private data, or production traffic. Use at
> your own risk.

One dependency-free Go binary that pools API keys from many OpenAI-compatible
providers behind a single router key and a single OpenAI-compatible endpoint.
Ask for `model-router` and it picks the best healthy model; ask for a specific
model and it fails over across every key/provider offering it. Includes an
embedded web console, Anthropic/Responses/SystemOne translation, and an MCP
server. Built for low-power devices and small deployments: stdlib-only Go, one
static binary, no database server, no CDN assets, coalesced writes.

## Contents

- [Quick start](#quick-start)
- [System requirements](#system-requirements)
- [API](#api)
- [Routing, benchmarks, thinking](#routing-benchmarks-thinking)
- [Web UI](#web-ui)
- [Limits, probing & verification](#limits-probing--verification)
- [Security](#security)
- [Providers](#providers)
- [Configuration](#configuration)
- [Deployment](#deployment)
- [Development](#development)
- [License](#license)

## Quick start

### Run with Docker Compose

```yaml
services:
  model-router:
    image: ghcr.io/alxvw/model-router:latest
    container_name: model-router
    ports:
      - "8471:8471"
    volumes:
      - modelrouter-data:/data
    environment:
      ADMIN_PASSWORD: ${ADMIN_PASSWORD:-change-this}
      MODELROUTER_MASTER_KEY: ${MODELROUTER_MASTER_KEY:-}
    restart: unless-stopped

volumes:
  modelrouter-data:
```

### Run with Docker

```sh
docker run -d --name model-router -p 8471:8471 \
  -v modelrouter-data:/data \
  -e ADMIN_PASSWORD='change-this' \
  -e MODELROUTER_MASTER_KEY="${MODELROUTER_MASTER_KEY:-}" \
  ghcr.io/alxvw/model-router:latest
```

Both the Compose file and Docker command pass `MODELROUTER_MASTER_KEY` through
when it is set in the environment; leave it unset or empty and a `master.key`
is generated inside the volume. Back up `master.key` if you rely on it, or set
a fixed 64-hex key/passphrase. To build the image locally instead, run
`docker build -t model-router:local .` and use that tag.

### Run the binary

```sh
make build       # or: go build -o modelrouter .
./modelrouter    # prints e.g. http://192.168.x.x:8471 (LAN IP, port 8471)
```

Then:

1. Open the web UI and add provider keys under **Provider keys**. API keys are
   optional for keyless providers; each new key is probed and its models are
   verified automatically.
2. Under **Router keys**, create the key your apps will use (shown once). Set
   optional token/request limits and expiry.
3. Point any OpenAI-compatible client at `http://<host>:8471/v1`:

```sh
curl http://192.168.x.x:8471/v1/chat/completions \
  -H "Authorization: Bearer frk_…" \
  -d '{"model":"model-router","messages":[{"role":"user","content":"Hello"}]}'
```

While no router key exists the API is open to anyone who can reach the host —
create a key before exposing it.

## System requirements

| Resource | Requirement |
|---|---|
| CPU | Linux `amd64`, `arm64` or `armv7`; one core is sufficient (low-power ARM boards work) |
| Memory | ~32 MB typical RSS; 64 MB minimum, 128 MB recommended (soft Go heap limit is 128 MB) |
| Disk | ~10 MB for the static binary or container image; allow ~30 MB free for the data directory (`data.json` request history is capped at 10 MB, plus a temporary snapshot during flush) |
| Network | Outbound HTTPS to provider APIs; inbound TCP `8471` for the UI/API (put behind a TLS reverse proxy before exposing it publicly) |
| Runtime | No database or external runtime required; static binary with Docker or systemd optional; Go 1.23+ only to build; modern JS-capable browser for the web UI |

Runtime state (request history, counters, health/model checks) is written to
disk only every `FLUSH_INTERVAL` (default 15m), and on graceful shutdown;
configuration, key and account edits flush immediately. An unclean shutdown or
power loss can lose up to one flush interval of history/counters, not saved
configuration. Loading and saving `data.json` stream through small buffers to
keep memory low.

## API

Use the same router key everywhere (`Authorization: Bearer …`, or `x-api-key`
for Anthropic clients).

| Endpoint | Purpose |
|---|---|
| `GET /v1/models`, `GET /v1/models/{id}` | Canonical model list/detail (Anthropic shape with `anthropic-version`) |
| `POST /v1/chat/completions`, `POST /v1/completions` | OpenAI chat/completions, including SSE streaming |
| `POST /v1/messages`, `POST /v1/messages/count_tokens` | Anthropic Messages translation, streaming, token estimate |
| `POST /v1/responses` | OpenAI Responses API translation and streaming |
| `POST /v1/embeddings` | Embeddings routed by model with failover |
| `POST /v1/systemone` | System One proxy for Kilo Code / System-One custom providers |
| `POST /mcp` | MCP server (HTTP Basic or session auth) |
| `GET /license`, `GET /third-party-notices` | WTFPL v2 license and trademark notice |
| `GET /healthz` | Liveness |

- Responses carry `X-Model-Router-Actual-Model`, `-Provider` and `-Upstream-Key`.
- Canonical model ids are accepted with or without the UI's `(available/total)`
  suffix; `/v1/models` always returns plain canonical ids.
- **MCP tools:** `list_models`, `get_stats`, `list_providers`,
  `list_provider_keys`, `list_router_keys`; operator/admin tools:
  `chat_completion`, `probe_all_keys`, `probe_provider_key`,
  `verify_provider_key_models`, `add_provider_key`, `add_router_key`,
  `rename_provider_key`, `delete_provider_key`, `delete_router_key`,
  `set_model_hidden`.
- `POST /api/playground/chat` runs as the signed-in console user (no router key
  needed); `/api/*` and `/mcp` use UI accounts.

## Routing, benchmarks, thinking

- **Virtual auto models:** `model-router`, `model-router-free` (free-named
  models only), `model-router-uncensored` (`uncensored`/`heretic` names only).
  Aliases: `Model Router`, `auto`, `model-router-free`/`auto-free`,
  `model-router-uncensored`/`auto-uncensored`.
- **Failover:** keys/models are ranked by availability, in-flight load,
  measured tokens/sec, failures, usage and latency. Retryable failures
  (401/403, 429, quota, 5xx, network, model-scoped errors) fail over across keys
  and models; auto mode replans in batches of 6 up to 128 attempts, named
  models try up to 8 candidates. Once a stream starts (HTTP 200), it is
  committed — no mid-stream failover.
- **Rate limits:** `Retry-After` headers and body hints (e.g. “next request in
  57 min”) pause keys until the cooldown; model-level “please retry” messages
  keep the key healthy and deprioritize that model.
- **Counts:** the UI shows `(available/total)` per model — available enabled
  keys vs keys with a successful recent check (30-day window). Never-verified,
  rejected and stale models are excluded from routing and `/v1/models`.
- **Benchmarks:** Models page **Benchmark** / **Benchmark all models** sends
  one identical short streaming prompt (`max_tokens=48`) **once per provider**
  per model, using an available key (cooling key fallback) and retrying the
  provider's next key on failure. Measures TTFT + generation Tok/s, stores a
  provider-level result shared by that provider's keys, and feeds routing
  (`GET /api/models/benchmark` status).
- **Thinking modes:** Playground has `Off / Low / High / Max`, sent as
  `thinking_mode` (also supported on `/v1/chat/completions`; stripped before
  upstream). For recognized reasoning families the router injects
  `reasoning_effort` (`Low`→`low`, `High`/`Max`→`high`); unsupported models
  ignore it (no-op). If upstream rejects it with `400`/`422`, the request
  retries once without it. Anthropic `thinking` budgets and Responses
  `reasoning.effort` map to the same hint; explicit client `reasoning_effort`
  passes through.

## Web UI

Everything is embedded in the binary — `ui.html`, `login.html`, `favicon.svg`,
`LICENSE`, `THIRD_PARTY_NOTICES.md` — and works offline.

- **Dashboard:** usage counters, success rate, 14-day token chart, top models,
  provider tokens, recent requests, **Reset stats**.
- **Provider keys:** add/search custom provider (83 built-ins + custom),
  probe/verify/rename/enable/limits/delete; custom provider definitions.
- **Router keys:** create/revoke/limits/expiry and endpoint URLs.
- **Accounts:** admin/operator accounts (admin only); sessions persist across
  restarts until expiry/sign-out.
- **Models:** searchable table, availability checks, hide/unhide, per-provider
  speed benchmarks (expand a row).
- **Requests:** full stored history (metadata only) with text/status/provider
  filters and sorting; capped at 10 MB (oldest dropped).
- **Playground:** searchable model dropdown + Thinking mode; sends as the
  signed-in user.
- **Appearance & Theme:** separate **Auto / Light / Dark** setting and themes
  **Classic, Gruvbox, Glass, Material 3**, plus browser-local **custom
  themes** (base style + light/dark color overrides). Glass uses plain
  CSS `backdrop-filter: blur(...)`; all dropdowns are custom searchable HTML
  comboboxes, not native browser selects. Applied before first paint; subtle
  motion disabled under `prefers-reduced-motion`.
- **Settings:** admin-only **Export configuration** / **Import configuration**.
  Export asks for a password, encrypts providers, provider keys (with API
  keys), router keys, accounts and hidden models into a downloadable file
  (password-derived AES-256-GCM; excludes request history and sessions).
  Import asks for the same password and replaces this instance's
  configuration; browser appearance/theme settings are per-browser.

## Limits, probing & verification

- **Router keys:** per-key token limit, request limit, expiry, enable/disable.
- **Provider keys:** optional token/request limits (local accounting), base-URL
  override, keyless support (no `Authorization` header when blank).
- **Statuses:** `ok`, `invalid` (401/403), `rate_limited` (429), `exhausted`
  (402/quota), `error`, `limit_exceeded`, `disabled`, with cooldowns.
- **Probing:** keys are probed on add and periodically (`PROBE_INTERVAL`,
  default 5m); unavailable keys follow an expanding backoff schedule
  (30s→1m→30m→1h→6h→1d→3d→7d cap, with a 30-day check) via `next_probe`.
- **Verification:** each probed model gets one tiny `max_tokens: 1` request
  (`ok` / `unavailable` / `error`), paced and bounded to avoid 429 bursts.
  Only `ok` checks within 30 days make a model routable; successful real
  requests refresh checks. Short outages (<10m) recover immediately without
  automatically re-verifying every model.
- **Concurrency:** in-flight attempts are tracked per key/model and spread
  bursts across idle keys/models; transports allow 256 idle / 64 per-host
  connections with HTTP/2; memory stays low through a 128 MB soft heap limit
  and streamed store loading/saving.

## Security

- Provider secrets are **AES-256-GCM encrypted** (`enc:v1:`) in `data.json`
  (mode `0600`) and never returned (masked `••••last4` only). Master key comes
  from `MODELROUTER_MASTER_KEY` (64 hex chars or passphrase hashed with SHA-256)
  or generated into `master.key` (0600) beside `data.json`. Back up master key
  + data together.
- Router keys are stored as SHA-256 hashes only; full key shown once. Browser
  session tokens are stored as SHA-256 hashes (`sessions` in `data.json`).
- Account passwords use salted iterated SHA-256 (100k rounds), never stored or
  returned in plaintext.
- UI always requires login; `/` redirects to `/login` with HttpOnly
  SameSite=Lax session cookie (7 days). HTML routes trust only the session
  cookie; API/MCP clients may use HTTP Basic.
- Usage events store metadata only — never prompts or responses.
- Bind `HOST=127.0.0.1` to keep local-only; put behind TLS/reverse proxy before
  exposing the UI beyond your LAN.

## Providers

83 built-in OpenAI-compatible providers (alphabetical; custom providers appear
last). Built-ins are public non-local providers with concrete base URLs;
several require account verification/card checks and OVHcloud/LLM7.io also work
keyless. **API keys are optional**; since catalogs/free tiers change,
probe/verify decides what works. Per-key base URL overrides are supported (e.g.
TokenRouter.io `https://api.tokenrouter.io/v1`, Zhipu international
`https://api.z.ai/api/paas/v4`, Kilo newer `https://api.kilo.ai/api/gateway`).

| Provider | ID | Base URL |
|---|---|---|
| AetherComputee | `aethercomputee` | `https://api.aethercomputee.com/v1` |
| Agnes AI | `agnesai` | `https://apihub.agnes-ai.com/v1` |
| AI Horde | `aihorde` | `https://oai.aihorde.net/v1` |
| AIHubMix | `aihubmix` | `https://aihubmix.com/v1` |
| Aion Labs | `aionlabs` | `https://api.aionlabs.ai/v1` |
| AMD Radeon Cloud | `amdradeoncloud` | `https://developer.amd.com.cn/radeon/api/v1` |
| AMD Token Lab | `amdtokenlab` | `https://api.tokenlab.amd.com/v1` |
| Architect Inference | `architectinference` | `https://router.inference.ai.exchange/v1` |
| AxForge | `axforge` | `https://api.axforge.ai/v1` |
| Baichuan AI | `baichuan` | `https://api.baichuan-ai.com/v1` |
| Baseten | `baseten` | `https://inference.baseten.co/v1` |
| BazaarLink | `bazaarlink` | `https://api.bazaarlink.ai/v1` |
| BF16 | `bf16` | `https://api.bf16.ai/v1` |
| Bytez | `bytez` | `https://api.bytez.com/models/v2/openai/v1` |
| Cerebras | `cerebras` | `https://api.cerebras.ai/v1` |
| CheapLLM | `cheapllm` | `https://cheapllm.shop/v1` |
| CLōD | `clod` | `https://api.clod.io/v1` |
| Cohere | `cohere` | `https://api.cohere.ai/compatibility/v1` |
| CrowLLM | `crowllm` | `https://crowllm.com/v1` |
| Dahl Inference | `dahlinference` | `https://inference.dahl.global/v1` |
| Fireworks AI | `fireworksai` | `https://api.fireworks.ai/inference/v1` |
| FreeInference | `freeinference` | `https://freeinference.org/v1` |
| Friendli AI | `friendliai` | `https://inference.friendli.ai/v1` |
| Gonka Broker | `gonkabroker` | `https://proxy.gonkabroker.com/v1` |
| Google Gemini | `gemini` | `https://generativelanguage.googleapis.com/v1beta/openai` |
| GrexLabs | `grexlabs` | `https://www.grexlabs.in/api/v1` |
| Groq | `groq` | `https://api.groq.com/openai/v1` |
| Hanzo AI | `hanzo` | `https://api.hanzo.ai/v1` |
| HPC-AI Model APIs | `hpcai` | `https://api.hpc-ai.com/inference/v1` |
| Hyperbolic | `hyperbolic` | `https://api.hyperbolic.ai/inference/v1` |
| iFlytek Spark Lite | `iflytekspark` | `https://spark-api-open.xf-yun.com/v1` |
| Inception Labs | `inceptionlabs` | `https://api.inceptionlabs.ai/v1` |
| Inferbase | `inferbase` | `https://api.inferbase.ai/v1` |
| Inola | `inola` | `https://api.inola.ai/v1/infer` |
| Inpherio | `inpherio` | `https://inpherio.co.uk/v1` |
| Jina AI | `jinaai` | `https://api.jina.ai/v1` |
| Kado | `kado` | `https://api.kado.so/v1` |
| Kilo Code | `kilocode` | `https://ai-gateway.kilo.ai/api/v1` |
| Kiosapi.id | `kiosapi` | `https://api.kiosapi.id/v1` |
| LLM.kiwi | `llmkiwi` | `https://api.llm.kiwi/v1` |
| LLM7.io | `llm7` | `https://api.llm7.io/v1` |
| LLMTR | `llmtr` | `https://llmtr.com/v1` |
| MegaNova AI | `meganova` | `https://api.meganova.ai/v1` |
| Mixlayer | `mixlayer` | `https://models.mixlayer.ai/v1` |
| Moark (Gitee AI) | `moark` | `https://api.moark.com/v1` |
| ModelScope | `modelscope` | `https://api-inference.modelscope.cn/v1` |
| NLP Cloud | `nlpcloud` | `https://api.nlpcloud.io/v1` |
| Nous Portal | `nousportal` | `https://inference-api.nousresearch.com/v1` |
| Novita AI | `novitaai` | `https://api.novita.ai/v3/openai` |
| Numes | `numes` | `https://api.numes.ai/api/v1` |
| NVIDIA NIM | `nvidia` | `https://integrate.api.nvidia.com/v1` |
| Ollama Cloud | `ollamacloud` | `https://ollama.com/v1` |
| OpenRouter | `openrouter` | `https://openrouter.ai/api/v1` |
| OpenTyphoon (Typhoon API) | `opentyphoon` | `https://api.opentyphoon.ai/v1` |
| OrcaRouter | `orcarouter` | `https://api.orcarouter.ai/v1` |
| OVHcloud AI Endpoints | `ovhcloud` | `https://oai.endpoints.kepler.ai.cloud.ovh.net/v1` |
| Plugsky | `plugsky` | `https://api.plugsky.com/v1` |
| Pollinations.ai | `pollinations` | `https://gen.pollinations.ai/v1` |
| Qwen (Alibaba) | `qwenalibaba` | `https://dashscope-intl.aliyuncs.com/compatible-mode/v1` |
| Regolo.ai | `regoloai` | `https://api.regolo.ai/v1` |
| Requesty | `requesty` | `https://router.requesty.ai/v1` |
| Routeway | `routeway` | `https://api.routeway.ai/v1` |
| Runcrate | `runcrate` | `https://api.runcrate.ai/v1` |
| Sail Research | `sailresearch` | `https://api.sailresearch.com/v1` |
| Sarvam AI | `sarvamai` | `https://api.sarvam.ai/v1` |
| Scaleway Generative APIs | `scaleway` | `https://api.scaleway.ai/v1` |
| SEA-LION API | `sealion` | `https://api.sea-lion.ai/v1` |
| SenseNova (SenseTime) | `sensenova` | `https://token.sensenova.cn/v1` |
| SiliconFlow | `siliconflow` | `https://api.siliconflow.cn/v1` |
| SimpleLLM | `simplellm` | `https://api.simplellm.eu/v1` |
| Tencent Cloud TokenHub | `tencenttokenhub` | `https://tokenhub-intl.tencentcloudmaas.com/v1` |
| Token Harbor | `tokenharbor` | `https://tokenharbor.ai/v1` |
| TokenRouter | `tokenrouter` | `https://api.tokenrouter.com/v1` |
| UncensoredLabs | `uncensoredlabs` | `https://uncensoredlabs.dev/v1` |
| Upstage | `upstage` | `https://api.upstage.ai/v1` |
| Vaaya | `vaaya` | `https://vaaya.ai/api/llm/v1` |
| Vercel AI Gateway | `vercel` | `https://ai-gateway.vercel.sh/v1` |
| VLM Run Gateway | `vlmrun` | `https://gateway.vlm.run/v1/openai` |
| Volcengine Ark | `volcengineark` | `https://ark.cn-beijing.volces.com/api/v3` |
| Voyage AI | `voyageai` | `https://api.voyageai.com/v1` |
| Z.AI (GLM) | `zai` | `https://api.z.ai/api/paas/v4` |
| Zhipu AI | `zhipu` | `https://open.bigmodel.cn/api/paas/v4` |
| Zro (MoonMath) | `zro` | `https://zro.moonmath.ai/v1` |

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `HOST` / `PORT` | `0.0.0.0` / `8471` | Listen address/port (`LAN IP` shown on startup) |
| `DATA_DIR` / `DATA_FILE` | `./data` / `$DATA_DIR/data.json` | State file location |
| `MODELROUTER_MASTER_KEY` | generated `master.key` | Master key (64 hex chars or passphrase) |
| `ADMIN_PASSWORD` | generated per run (printed) | Bootstrap admin password; set for stable value |
| `PROBE_INTERVAL` | `5m` | Periodic probe interval |
| `PROBE_TIMEOUT` | `10s` | Per-key probe timeout |
| `UPSTREAM_TIMEOUT` | `120s` | Non-streaming upstream timeout |
| `FLUSH_INTERVAL` | `15m` | Runtime state write interval (history/counters/health); config/account edits flush immediately |

## Deployment

```sh
make armv7 arm64  # modelrouter-linux-armv7 / modelrouter-linux-arm64
```

- **Systemd:** use the generic `model-router.service` template (creates/runs as
  user `modelrouter`, data in `/var/lib/model-router`, binary
  `/usr/local/bin/modelrouter`). Point `EnvironmentFile=-/etc/default/model-router`
  at secrets such as `ADMIN_PASSWORD` and optionally `MODELROUTER_MASTER_KEY`.
- **Docker / GHCR:** GitHub Actions (`.github/workflows/ghcr.yml`) publishes
  multi-arch `linux/amd64`, `linux/arm64` and `linux/arm/v7` images to
  `ghcr.io/alxvw/model-router` on pushes to `main` and `v*` tags (or manual
  workflow dispatch); the package is private for now (authenticate with a
  GitHub token that has `read:packages` when pulling). Build locally with
  `docker build -t model-router:local .`; the image is `scratch` + the static
  binary + `/licenses`.
- The UI prints the LAN URL on startup; use `HOST=127.0.0.1` for local-only.

## Development

```sh
make build        # or: make armv7 / arm64 for cross-compiled ARM Linux binaries
go test -race ./... && go vet ./... && gofmt -w .
```

Tests run against an in-process fake upstream keyed by the Bearer secret and
cover probing, routing/failover, limits, crypto, Anthropic/Responses/SystemOne
translation, custom providers, accounts/roles, themes, custom HTML dropdowns,
thinking modes, benchmark fallback, concurrency and license endpoints. See
[`AGENTS.md`](AGENTS.md) for architecture invariants and contributor notes.

**Known limits:** token counts fall back to chars/4 estimates when a provider
omits `usage`; Anthropic/Responses translations drop output reasoning blocks,
documents and server tools; `data.json` is the whole database (don't hand-edit
while running); an unclean shutdown can lose up to `FLUSH_INTERVAL` (default
15m) of runtime history/counters/health state; duplicate provider secrets (same
provider + key) are rejected.

## License

Original source code is released under **WTFPL v2** — see [`LICENSE`](LICENSE).
No third-party source code is bundled (Go stdlib + browser APIs only).
Provider names/marks belong to their owners; this project is not affiliated or
endorsed by them (see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)).
`/license` and `/third-party-notices` serve the same texts.
