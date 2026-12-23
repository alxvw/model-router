package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ---------- Providers (all OpenAI-compatible) ----------

type Provider struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	BaseURL   string `json:"base_url"`
	SystemOne bool   `json:"system_one"`
	Custom    bool   `json:"custom,omitempty"`
}

type CustomProvider struct {
	ID        string `json:"id"`
	Label     string `json:"label"`
	BaseURL   string `json:"base_url"`
	SystemOne bool   `json:"system_one"`
}

// builtinProviders is kept in alphabetical order by Label (providerSortKey).
// All entries are public, non-local OpenAI-compatible providers with concrete
// API base URLs.
var builtinProviders = []Provider{
	{ID: "aethercomputee", Label: "AetherComputee", BaseURL: "https://api.aethercomputee.com/v1"},
	{ID: "agnesai", Label: "Agnes AI", BaseURL: "https://apihub.agnes-ai.com/v1"},
	{ID: "aihorde", Label: "AI Horde", BaseURL: "https://oai.aihorde.net/v1"},
	{ID: "aihubmix", Label: "AIHubMix", BaseURL: "https://aihubmix.com/v1"},
	{ID: "aionlabs", Label: "Aion Labs", BaseURL: "https://api.aionlabs.ai/v1"},
	{ID: "amdradeoncloud", Label: "AMD Radeon Cloud", BaseURL: "https://developer.amd.com.cn/radeon/api/v1"},
	{ID: "amdtokenlab", Label: "AMD Token Lab", BaseURL: "https://api.tokenlab.amd.com/v1"},
	{ID: "architectinference", Label: "Architect Inference", BaseURL: "https://router.inference.ai.exchange/v1"},
	{ID: "axforge", Label: "AxForge", BaseURL: "https://api.axforge.ai/v1"},
	{ID: "baichuan", Label: "Baichuan AI", BaseURL: "https://api.baichuan-ai.com/v1"},
	{ID: "baseten", Label: "Baseten", BaseURL: "https://inference.baseten.co/v1"},
	{ID: "bazaarlink", Label: "BazaarLink", BaseURL: "https://api.bazaarlink.ai/v1"},
	{ID: "bf16", Label: "BF16", BaseURL: "https://api.bf16.ai/v1"},
	{ID: "bytez", Label: "Bytez", BaseURL: "https://api.bytez.com/models/v2/openai/v1"},
	{ID: "cerebras", Label: "Cerebras", BaseURL: "https://api.cerebras.ai/v1"},
	{ID: "cheapllm", Label: "CheapLLM", BaseURL: "https://cheapllm.shop/v1"},
	{ID: "clod", Label: "CLōD", BaseURL: "https://api.clod.io/v1"},
	{ID: "cohere", Label: "Cohere", BaseURL: "https://api.cohere.ai/compatibility/v1"},
	{ID: "crowllm", Label: "CrowLLM", BaseURL: "https://crowllm.com/v1"},
	{ID: "dahlinference", Label: "Dahl Inference", BaseURL: "https://inference.dahl.global/v1"},
	{ID: "fireworksai", Label: "Fireworks AI", BaseURL: "https://api.fireworks.ai/inference/v1"},
	{ID: "freeinference", Label: "FreeInference", BaseURL: "https://freeinference.org/v1"},
	{ID: "friendliai", Label: "Friendli AI", BaseURL: "https://inference.friendli.ai/v1"},
	{ID: "gonkabroker", Label: "Gonka Broker", BaseURL: "https://proxy.gonkabroker.com/v1"},
	{ID: "gemini", Label: "Google Gemini", BaseURL: "https://generativelanguage.googleapis.com/v1beta/openai"},
	{ID: "grexlabs", Label: "GrexLabs", BaseURL: "https://www.grexlabs.in/api/v1"},
	{ID: "groq", Label: "Groq", BaseURL: "https://api.groq.com/openai/v1"},
	{ID: "hanzo", Label: "Hanzo AI", BaseURL: "https://api.hanzo.ai/v1"},
	{ID: "hpcai", Label: "HPC-AI Model APIs", BaseURL: "https://api.hpc-ai.com/inference/v1"},
	{ID: "hyperbolic", Label: "Hyperbolic", BaseURL: "https://api.hyperbolic.ai/inference/v1"},
	{ID: "iflytekspark", Label: "iFlytek Spark Lite", BaseURL: "https://spark-api-open.xf-yun.com/v1"},
	{ID: "inceptionlabs", Label: "Inception Labs", BaseURL: "https://api.inceptionlabs.ai/v1"},
	{ID: "inferbase", Label: "Inferbase", BaseURL: "https://api.inferbase.ai/v1"},
	{ID: "inola", Label: "Inola", BaseURL: "https://api.inola.ai/v1/infer"},
	{ID: "inpherio", Label: "Inpherio", BaseURL: "https://inpherio.co.uk/v1"},
	{ID: "jinaai", Label: "Jina AI", BaseURL: "https://api.jina.ai/v1"},
	{ID: "kado", Label: "Kado", BaseURL: "https://api.kado.so/v1"},
	{ID: "kilocode", Label: "Kilo Code", BaseURL: "https://ai-gateway.kilo.ai/api/v1", SystemOne: true},
	{ID: "kiosapi", Label: "Kiosapi.id", BaseURL: "https://api.kiosapi.id/v1"},
	{ID: "llmkiwi", Label: "LLM.kiwi", BaseURL: "https://api.llm.kiwi/v1"},
	{ID: "llm7", Label: "LLM7.io", BaseURL: "https://api.llm7.io/v1"},
	{ID: "llmtr", Label: "LLMTR", BaseURL: "https://llmtr.com/v1"},
	{ID: "meganova", Label: "MegaNova AI", BaseURL: "https://api.meganova.ai/v1"},
	{ID: "mixlayer", Label: "Mixlayer", BaseURL: "https://models.mixlayer.ai/v1"},
	{ID: "moark", Label: "Moark (Gitee AI)", BaseURL: "https://api.moark.com/v1"},
	{ID: "modelscope", Label: "ModelScope", BaseURL: "https://api-inference.modelscope.cn/v1"},
	{ID: "nlpcloud", Label: "NLP Cloud", BaseURL: "https://api.nlpcloud.io/v1"},
	{ID: "nousportal", Label: "Nous Portal", BaseURL: "https://inference-api.nousresearch.com/v1"},
	{ID: "novitaai", Label: "Novita AI", BaseURL: "https://api.novita.ai/v3/openai"},
	{ID: "numes", Label: "Numes", BaseURL: "https://api.numes.ai/api/v1"},
	{ID: "nvidia", Label: "NVIDIA NIM", BaseURL: "https://integrate.api.nvidia.com/v1"},
	{ID: "ollamacloud", Label: "Ollama Cloud", BaseURL: "https://ollama.com/v1"},
	{ID: "openrouter", Label: "OpenRouter", BaseURL: "https://openrouter.ai/api/v1"},
	{ID: "opentyphoon", Label: "OpenTyphoon (Typhoon API)", BaseURL: "https://api.opentyphoon.ai/v1"},
	{ID: "orcarouter", Label: "OrcaRouter", BaseURL: "https://api.orcarouter.ai/v1"},
	{ID: "ovhcloud", Label: "OVHcloud AI Endpoints", BaseURL: "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1"},
	{ID: "plugsky", Label: "Plugsky", BaseURL: "https://api.plugsky.com/v1"},
	{ID: "pollinations", Label: "Pollinations.ai", BaseURL: "https://gen.pollinations.ai/v1"},
	{ID: "qwenalibaba", Label: "Qwen (Alibaba)", BaseURL: "https://dashscope-intl.aliyuncs.com/compatible-mode/v1"},
	{ID: "regoloai", Label: "Regolo.ai", BaseURL: "https://api.regolo.ai/v1"},
	{ID: "requesty", Label: "Requesty", BaseURL: "https://router.requesty.ai/v1"},
	{ID: "routeway", Label: "Routeway", BaseURL: "https://api.routeway.ai/v1"},
	{ID: "runcrate", Label: "Runcrate", BaseURL: "https://api.runcrate.ai/v1"},
	{ID: "sailresearch", Label: "Sail Research", BaseURL: "https://api.sailresearch.com/v1"},
	{ID: "sarvamai", Label: "Sarvam AI", BaseURL: "https://api.sarvam.ai/v1"},
	{ID: "scaleway", Label: "Scaleway Generative APIs", BaseURL: "https://api.scaleway.ai/v1"},
	{ID: "sealion", Label: "SEA-LION API", BaseURL: "https://api.sea-lion.ai/v1"},
	{ID: "sensenova", Label: "SenseNova (SenseTime)", BaseURL: "https://token.sensenova.cn/v1"},
	{ID: "siliconflow", Label: "SiliconFlow", BaseURL: "https://api.siliconflow.cn/v1"},
	{ID: "simplellm", Label: "SimpleLLM", BaseURL: "https://api.simplellm.eu/v1"},
	{ID: "tencenttokenhub", Label: "Tencent Cloud TokenHub", BaseURL: "https://tokenhub-intl.tencentcloudmaas.com/v1"},
	{ID: "tokenharbor", Label: "Token Harbor", BaseURL: "https://tokenharbor.ai/v1"},
	{ID: "tokenrouter", Label: "TokenRouter", BaseURL: "https://api.tokenrouter.com/v1"},
	{ID: "uncensoredlabs", Label: "UncensoredLabs", BaseURL: "https://uncensoredlabs.dev/v1"},
	{ID: "upstage", Label: "Upstage", BaseURL: "https://api.upstage.ai/v1"},
	{ID: "vaaya", Label: "Vaaya", BaseURL: "https://vaaya.ai/api/llm/v1"},
	{ID: "vercel", Label: "Vercel AI Gateway", BaseURL: "https://ai-gateway.vercel.sh/v1"},
	{ID: "vlmrun", Label: "VLM Run Gateway", BaseURL: "https://gateway.vlm.run/v1/openai"},
	{ID: "volcengineark", Label: "Volcengine Ark", BaseURL: "https://ark.cn-beijing.volces.com/api/v3"},
	{ID: "voyageai", Label: "Voyage AI", BaseURL: "https://api.voyageai.com/v1"},
	{ID: "zai", Label: "Z.AI (GLM)", BaseURL: "https://api.z.ai/api/paas/v4"},
	{ID: "zhipu", Label: "Zhipu AI", BaseURL: "https://open.bigmodel.cn/api/paas/v4"},
	{ID: "zro", Label: "Zro (MoonMath)", BaseURL: "https://zro.moonmath.ai/v1"},
}

// providerSortKey folds a provider label for alphabetical ordering: lower-case
// plus the diacritic in "CLōD" so it sorts naturally between AxForge and Cohere.
func providerSortKey(label string) string {
	return strings.ToLower(strings.NewReplacer("ō", "o", "Ō", "o").Replace(label))
}

func isBuiltinProvider(id string) bool {
	for _, p := range builtinProviders {
		if p.ID == id {
			return true
		}
	}
	return false
}

// providerLocked resolves a provider id to its definition. Unknown ids fall
// back to a label-only stub so stored keys never disappear from listings.
func (s *Store) providerLocked(id string) Provider {
	for _, p := range builtinProviders {
		if p.ID == id {
			return p
		}
	}
	for _, c := range s.data.CustomProviders {
		if c.ID == id {
			return Provider{ID: c.ID, Label: c.Label, BaseURL: c.BaseURL, SystemOne: c.SystemOne, Custom: true}
		}
	}
	return Provider{ID: id, Label: id}
}

func (s *Store) knowsProviderLocked(id string) bool {
	if isBuiltinProvider(id) {
		return true
	}
	for _, c := range s.data.CustomProviders {
		if c.ID == id {
			return true
		}
	}
	return false
}

func (s *Store) ProviderOf(id string) Provider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.providerLocked(id)
}

func (s *Store) KnowsProvider(id string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.knowsProviderLocked(id)
}

// AllProviders returns the built-in providers alphabetically, followed by
// custom providers alphabetically (custom always last).
func (s *Store) AllProviders() []Provider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Provider, 0, len(builtinProviders)+len(s.data.CustomProviders))
	out = append(out, builtinProviders...)
	customs := make([]Provider, 0, len(s.data.CustomProviders))
	for _, c := range s.data.CustomProviders {
		customs = append(customs, Provider{ID: c.ID, Label: c.Label, BaseURL: c.BaseURL, SystemOne: c.SystemOne, Custom: true})
	}
	sort.SliceStable(customs, func(i, j int) bool {
		return providerSortKey(customs[i].Label) < providerSortKey(customs[j].Label)
	})
	return append(out, customs...)
}

// baseForLocked is the per-key override (trailing "/" trimmed) or the
// provider's default base URL.
func (s *Store) baseForLocked(k *UpstreamKey) string {
	if custom := strings.TrimSpace(k.BaseURL); custom != "" {
		return strings.TrimSuffix(custom, "/")
	}
	return strings.TrimSuffix(s.providerLocked(k.Provider).BaseURL, "/")
}

func slugifyProviderID(label string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(label)) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0 && !strings.HasSuffix(b.String(), "-"):
			b.WriteRune('-')
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "custom"
	}
	if len(slug) > 32 {
		slug = strings.Trim(slug[:32], "-")
	}
	return slug
}

func (s *Store) AddCustomProvider(label, baseURL string, systemOne bool) Provider {
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Custom provider"
	}
	cp := &CustomProvider{
		ID:        slugifyProviderID(label),
		Label:     label,
		BaseURL:   strings.TrimSuffix(strings.TrimSpace(baseURL), "/"),
		SystemOne: systemOne,
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.knowsProviderLocked(cp.ID) {
		cp.ID = slugifyProviderID(label) + "-" + newID()[:4]
	}
	s.data.CustomProviders = append(s.data.CustomProviders, cp)
	s.dirty = true
	return Provider{ID: cp.ID, Label: cp.Label, BaseURL: cp.BaseURL, SystemOne: cp.SystemOne, Custom: true}
}

// DeleteCustomProvider returns (deleted, inUse). An in-use provider (any
// upstream key still references it) is never removed.
func (s *Store) DeleteCustomProvider(id string) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.data.CustomProviders {
		if c.ID != id {
			continue
		}
		for _, k := range s.data.Upstream {
			if k.Provider == id {
				return false, true
			}
		}
		s.data.CustomProviders = append(s.data.CustomProviders[:i], s.data.CustomProviders[i+1:]...)
		s.dirty = true
		return true, false
	}
	return false, false
}

// ---------- Stored records ----------

// modelVerifiedWindowSeconds is how long a successful access check keeps a
// model exposed/routed: a model is only added to the catalog when one of its
// key+model pairs was verified "ok" within this window.
const modelVerifiedWindowSeconds = 30 * 24 * 60 * 60

// recentOKCheck reports whether this key's last check of raw was "ok" within
// the verification window. Future timestamps (clock skew) count as recent.
func recentOKCheck(k *UpstreamKey, raw string, now int64) bool {
	c, ok := k.ModelChecks[raw]
	return ok && c.Status == "ok" && c.CheckedAt >= now-modelVerifiedWindowSeconds
}

// ModelCheck is the last observed access outcome for one provider-native model
// id on one key: "ok", "unavailable" (key rejected that model) or "error".
type ModelCheck struct {
	Status    string `json:"status"`
	Error     string `json:"error,omitempty"`
	CheckedAt int64  `json:"checked_at"`
}

// BenchResult is the latest local speed benchmark for one provider-native model
// id on one key: time to first token and generation throughput.
type BenchResult struct {
	TTFTMS int64   `json:"ttft_ms"`
	TPS    float64 `json:"tps"`
	At     int64   `json:"at"`
}

// SecretEnc holds an AES-256-GCM ciphertext (see crypto.go), never plaintext.
type UpstreamKey struct {
	ID              string                 `json:"id"`
	Label           string                 `json:"label"`
	Provider        string                 `json:"provider"`
	SecretEnc       string                 `json:"secret_enc"`
	SecretLegacy    string                 `json:"secret,omitempty"` // plaintext from old data files; migrated+cleared on load
	Last4           string                 `json:"last4"`
	BaseURL         string                 `json:"base_url,omitempty"`
	Enabled         bool                   `json:"enabled"`
	TokenLimit      int64                  `json:"token_limit"` // 0 = unlimited (this app's own accounting)
	RequestLimit    int64                  `json:"request_limit"`
	TokensUsed      int64                  `json:"tokens_used"`
	RequestsUsed    int64                  `json:"requests_used"`
	Status          string                 `json:"status"` // unknown|ok|invalid|rate_limited|exhausted|error
	LastError       string                 `json:"last_error,omitempty"`
	LatencyMS       int64                  `json:"latency_ms"`
	LastChecked     int64                  `json:"last_checked"`
	CooldownUntil   int64                  `json:"cooldown_until"`
	DownSince       int64                  `json:"down_since,omitempty"`        // unix time this key became unavailable (0 = available)
	NextProbe       int64                  `json:"next_probe,omitempty"`        // unix time of the next scheduled availability probe
	SkipVerifyUntil int64                  `json:"skip_verify_until,omitempty"` // don't auto-verify models before this time after a short outage
	Failures        int                    `json:"failures"`
	Successes       int                    `json:"successes"`
	Models          []string               `json:"models,omitempty"`       // raw provider model ids, from last successful probe
	ModelChecks     map[string]ModelCheck  `json:"model_checks,omitempty"` // raw model id -> last access check
	ModelTPS        map[string]float64     `json:"model_tps,omitempty"`    // raw model id -> measured tokens/sec (EWMA)
	ModelBench      map[string]BenchResult `json:"model_bench,omitempty"`  // raw model id -> latest local TTFT/Tok/s benchmark
	CreatedAt       int64                  `json:"created_at"`
}

type RouterKey struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	KeyHash      string `json:"key_hash"` // SHA-256 hex of the key; the key itself is shown once
	KeyPrefix    string `json:"key_prefix"`
	Enabled      bool   `json:"enabled"`
	TokenLimit   int64  `json:"token_limit"`
	RequestLimit int64  `json:"request_limit"`
	ExpiresAt    int64  `json:"expires_at"` // unix seconds, 0 = never
	TokensUsed   int64  `json:"tokens_used"`
	RequestsUsed int64  `json:"requests_used"`
	CreatedAt    int64  `json:"created_at"`
}

type Account struct {
	ID         string `json:"id"`
	Username   string `json:"username"`
	Role       string `json:"role"` // admin|operator
	Salt       string `json:"salt"`
	PassHash   string `json:"pass_hash"`
	Iterations int    `json:"iterations"`
	KDF        string `json:"kdf,omitempty"` // empty/"sha256-iter" = legacy, "pbkdf2-sha256" = current
	Enabled    bool   `json:"enabled"`
	CreatedAt  int64  `json:"created_at"`
}

// Event: one client request's final outcome. Never stores prompts/content.
type Event struct {
	TS           int64  `json:"ts"`
	Model        string `json:"model"` // canonical requested
	ActualModel  string `json:"actual_model,omitempty"`
	Provider     string `json:"provider,omitempty"`
	UpstreamID   string `json:"upstream_id,omitempty"`
	RouterID     string `json:"router_id,omitempty"`
	PromptTokens int64  `json:"prompt_tokens"`
	CompTokens   int64  `json:"completion_tokens"`
	TotalTokens  int64  `json:"total_tokens"`
	Status       string `json:"status"` // ok|error
	LatencyMS    int64  `json:"latency_ms"`
}

// SessionRecord persists a browser login across restarts. Only the SHA-256
// hash of the cookie token is stored, never the token itself.
type SessionRecord struct {
	TokenHash     string `json:"token_hash"`
	ID            string `json:"id,omitempty"`
	Username      string `json:"username"`
	Role          string `json:"role"`
	Bootstrap     bool   `json:"bootstrap,omitempty"`
	BootstrapHash string `json:"bootstrap_hash,omitempty"`
	CreatedAt     int64  `json:"created_at"`
	ExpiresAt     int64  `json:"expires_at"`
}

type storeFile struct {
	Version         int               `json:"version"`
	Upstream        []*UpstreamKey    `json:"upstream_keys"`
	Routers         []*RouterKey      `json:"router_keys"`
	Events          []*Event          `json:"events"`
	CustomProviders []*CustomProvider `json:"custom_providers,omitempty"`
	Accounts        []*Account        `json:"accounts,omitempty"`
	Sessions        []*SessionRecord  `json:"sessions,omitempty"`
	HiddenModels    map[string]bool   `json:"hidden_models,omitempty"` // canonical model -> hidden from API/playground/routing
}

const (
	configBackupFormat        = "model-router-config"
	configBackupVersion       = 2
	configBackupVersionLegacy = 1
)

// backupUpstream carries the decrypted provider secret inside the encrypted
// backup payload; ImportConfig re-encrypts it with the target instance's key.
type backupUpstream struct {
	*UpstreamKey
	Secret string `json:"secret"`
}

type configBackupData struct {
	Format          string            `json:"format"`
	Version         int               `json:"version"`
	ExportedAt      int64             `json:"exported_at"`
	CustomProviders []*CustomProvider `json:"custom_providers,omitempty"`
	UpstreamKeys    []backupUpstream  `json:"upstream_keys,omitempty"`
	RouterKeys      []*RouterKey      `json:"router_keys,omitempty"`
	Accounts        []*Account        `json:"accounts,omitempty"`
	HiddenModels    map[string]bool   `json:"hidden_models,omitempty"`
	Events          []*Event          `json:"events,omitempty"` // request history/usage statistics (metadata only)
}

// ExportConfig returns the portable configuration payload (configuration,
// request history/statistics, and decrypted provider secrets for re-encryption
// under the backup password; sessions are excluded). Callers must encrypt it
// before returning it to a client.
func (s *Store) ExportConfig() ([]byte, error) {
	out := configBackupData{Format: configBackupFormat, Version: configBackupVersion, ExportedAt: time.Now().Unix()}
	s.mu.RLock()
	for _, cp := range s.data.CustomProviders {
		if cp != nil {
			c := *cp
			out.CustomProviders = append(out.CustomProviders, &c)
		}
	}
	var secretsEnc []string
	for _, k := range s.data.Upstream {
		if k == nil {
			continue
		}
		cp := *k
		cp.SecretLegacy, cp.SecretEnc = "", ""
		if len(k.Models) > 0 {
			cp.Models = append([]string(nil), k.Models...)
		}
		if len(k.ModelChecks) > 0 {
			cp.ModelChecks = make(map[string]ModelCheck, len(k.ModelChecks))
			for raw, mc := range k.ModelChecks {
				cp.ModelChecks[raw] = mc
			}
		}
		if len(k.ModelTPS) > 0 {
			cp.ModelTPS = make(map[string]float64, len(k.ModelTPS))
			for raw, v := range k.ModelTPS {
				cp.ModelTPS[raw] = v
			}
		}
		if len(k.ModelBench) > 0 {
			cp.ModelBench = make(map[string]BenchResult, len(k.ModelBench))
			for raw, br := range k.ModelBench {
				cp.ModelBench[raw] = br
			}
		}
		out.UpstreamKeys = append(out.UpstreamKeys, backupUpstream{UpstreamKey: &cp})
		secretsEnc = append(secretsEnc, k.SecretEnc)
	}
	for _, rk := range s.data.Routers {
		if rk != nil {
			cp := *rk
			out.RouterKeys = append(out.RouterKeys, &cp)
		}
	}
	for _, a := range s.data.Accounts {
		if a != nil {
			cp := *a
			out.Accounts = append(out.Accounts, &cp)
		}
	}
	if len(s.data.HiddenModels) > 0 {
		out.HiddenModels = make(map[string]bool, len(s.data.HiddenModels))
		for k, v := range s.data.HiddenModels {
			out.HiddenModels[k] = v
		}
	}
	for _, ev := range s.data.Events {
		if ev == nil {
			continue
		}
		cp := *ev
		out.Events = append(out.Events, &cp)
	}
	s.mu.RUnlock()
	for i, enc := range secretsEnc {
		if enc == "" {
			continue
		}
		plain, err := decryptSecretFor(s.masterKey, enc, out.UpstreamKeys[i].ID)
		if err != nil {
			return nil, fmt.Errorf("decrypt provider key %s: %w", out.UpstreamKeys[i].ID, err)
		}
		out.UpstreamKeys[i].Secret = plain
	}
	return json.Marshal(out)
}

// ImportConfig validates a configuration payload and replaces providers, keys,
// router keys, accounts, hidden models and (in version 2+) request history
// events. Legacy version 1 backups keep the target's existing events. Sessions
// are always cleared.
func (s *Store) ImportConfig(data []byte) error {
	var cb configBackupData
	if err := json.Unmarshal(data, &cb); err != nil {
		return errors.New("invalid configuration backup")
	}
	if cb.Format != configBackupFormat || (cb.Version != configBackupVersion && cb.Version != configBackupVersionLegacy) {
		return errors.New("unsupported configuration backup format or version")
	}
	cps := make([]*CustomProvider, 0, len(cb.CustomProviders))
	customIDs := map[string]bool{}
	for _, in := range cb.CustomProviders {
		if in == nil {
			continue
		}
		id := strings.TrimSpace(in.ID)
		if id == "" || isBuiltinProvider(id) || strings.ContainsAny(id, " \t/\\") {
			return fmt.Errorf("invalid custom provider id %q", in.ID)
		}
		if customIDs[id] {
			return fmt.Errorf("duplicate custom provider id %q", id)
		}
		base := strings.TrimSuffix(strings.TrimSpace(in.BaseURL), "/")
		if !validBaseURL(base) {
			return fmt.Errorf("custom provider %q has an invalid base URL", id)
		}
		label := truncate(strings.TrimSpace(in.Label), 120)
		if label == "" {
			label = id
		}
		cp := &CustomProvider{ID: id, Label: label, BaseURL: base, SystemOne: in.SystemOne}
		cps = append(cps, cp)
		customIDs[id] = true
	}
	knownProvider := func(id string) bool { return isBuiltinProvider(id) || customIDs[id] }
	upstreams := make([]*UpstreamKey, 0, len(cb.UpstreamKeys))
	upstreamSeen := map[string]bool{}
	for i := range cb.UpstreamKeys {
		bu := &cb.UpstreamKeys[i]
		if bu.UpstreamKey == nil {
			return errors.New("invalid configuration backup: provider key entry")
		}
		cp := *bu.UpstreamKey
		cp.ID = strings.TrimSpace(cp.ID)
		if cp.ID == "" || upstreamSeen[cp.ID] {
			return fmt.Errorf("invalid or duplicate provider key id %q", cp.ID)
		}
		if !knownProvider(cp.Provider) {
			return fmt.Errorf("provider key references unknown provider %q", cp.Provider)
		}
		if cp.BaseURL != "" && !validBaseURL(cp.BaseURL) {
			return fmt.Errorf("provider key %q has an invalid base URL", cp.ID)
		}
		if cp.Label == "" {
			cp.Label = cp.Provider
		}
		cp.Label = truncate(cp.Label, 120)
		if cp.TokenLimit < 0 || cp.RequestLimit < 0 || cp.TokensUsed < 0 || cp.RequestsUsed < 0 || cp.Failures < 0 || cp.Successes < 0 {
			return fmt.Errorf("provider key %q has negative limits or counters", cp.ID)
		}
		if cp.Status == "" {
			cp.Status = "unknown"
		}
		cp.Status = truncate(cp.Status, 32)
		enc, err := encryptSecretFor(s.masterKey, bu.Secret, cp.ID)
		if err != nil {
			return err
		}
		cp.SecretEnc, cp.SecretLegacy, cp.Last4 = enc, "", last4(bu.Secret)
		cp.LastError = truncate(redactSecrets(cp.LastError, bu.Secret), 200)
		for raw, chk := range cp.ModelChecks {
			chk.Error = truncate(redactSecrets(chk.Error, bu.Secret), 200)
			cp.ModelChecks[raw] = chk
		}
		upstreams = append(upstreams, &cp)
		upstreamSeen[cp.ID] = true
	}
	routers := make([]*RouterKey, 0, len(cb.RouterKeys))
	routerIDs := map[string]bool{}
	routerHashes := map[string]bool{}
	for _, in := range cb.RouterKeys {
		if in == nil {
			continue
		}
		cp := *in
		cp.ID = strings.TrimSpace(cp.ID)
		cp.KeyHash = strings.TrimSpace(cp.KeyHash)
		hashBytes, hashErr := hex.DecodeString(cp.KeyHash)
		if cp.ID == "" || hashErr != nil || len(hashBytes) != 32 || routerIDs[cp.ID] || routerHashes[cp.KeyHash] {
			return fmt.Errorf("invalid or duplicate router key %q", cp.ID)
		}
		cp.Label = truncate(strings.TrimSpace(cp.Label), 120)
		if cp.Label == "" {
			cp.Label = "router key"
		}
		if cp.TokenLimit < 0 || cp.RequestLimit < 0 || cp.ExpiresAt < 0 || cp.TokensUsed < 0 || cp.RequestsUsed < 0 {
			return fmt.Errorf("router key %q has negative limits, expiry or counters", cp.ID)
		}
		routers = append(routers, &cp)
		routerIDs[cp.ID] = true
		routerHashes[cp.KeyHash] = true
	}
	accounts := make([]*Account, 0, len(cb.Accounts))
	accountIDs, usernames := map[string]bool{}, map[string]bool{}
	for _, in := range cb.Accounts {
		if in == nil {
			continue
		}
		cp := *in
		cp.ID = strings.TrimSpace(cp.ID)
		cp.Username = strings.TrimSpace(cp.Username)
		if cp.ID == "" || cp.Username == "" || len(cp.Username) > 128 || strings.ContainsAny(cp.Username, " \t\r\n") {
			return fmt.Errorf("invalid account %q", cp.Username)
		}
		if accountIDs[cp.ID] || usernames[strings.ToLower(cp.Username)] {
			return fmt.Errorf("duplicate account %q", cp.Username)
		}
		if !validRole(cp.Role) {
			return fmt.Errorf("account %q has an invalid role", cp.Username)
		}
		salt, err := hex.DecodeString(cp.Salt)
		if err != nil || len(salt) == 0 || len(salt) > 64 || cp.Iterations <= 0 || cp.Iterations > accountIterationsMax {
			return fmt.Errorf("account %q has invalid password metadata", cp.Username)
		}
		switch cp.KDF {
		case "":
			if cp.Iterations < passwordIterations {
				return fmt.Errorf("account %q has invalid password metadata", cp.Username)
			}
		case accountKDFLegacy:
			if cp.Iterations < passwordIterations {
				return fmt.Errorf("account %q has invalid password metadata", cp.Username)
			}
		case accountKDFPBKDF2:
			if cp.Iterations < 100000 {
				return fmt.Errorf("account %q has invalid password metadata", cp.Username)
			}
		default:
			return fmt.Errorf("account %q has an unsupported password KDF", cp.Username)
		}
		passHash, err := hex.DecodeString(cp.PassHash)
		if err != nil || len(passHash) != 32 {
			return fmt.Errorf("account %q has an invalid password hash", cp.Username)
		}
		accounts = append(accounts, &cp)
		accountIDs[cp.ID] = true
		usernames[strings.ToLower(cp.Username)] = true
	}
	hidden := map[string]bool{}
	for canon, hide := range cb.HiddenModels {
		if !hide {
			continue
		}
		if nc := CanonicalModel(canon); nc != "" {
			hidden[nc] = true
		}
	}
	if len(hidden) == 0 {
		hidden = nil
	}
	var events []*Event
	if cb.Version >= configBackupVersion {
		events = make([]*Event, 0, len(cb.Events))
		for _, ev := range cb.Events {
			if ev == nil {
				continue
			}
			cp := *ev
			if cp.PromptTokens < 0 || cp.CompTokens < 0 || cp.TotalTokens < 0 || cp.LatencyMS < 0 || cp.TS < 0 {
				return errors.New("configuration backup contains invalid event counters")
			}
			cp.Model = truncate(cp.Model, 256)
			cp.ActualModel = truncate(cp.ActualModel, 256)
			cp.Provider = truncate(cp.Provider, 128)
			cp.UpstreamID = truncate(cp.UpstreamID, 128)
			cp.RouterID = truncate(cp.RouterID, 128)
			cp.Status = truncate(cp.Status, 32)
			events = append(events, &cp)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.CustomProviders = cps
	s.data.Upstream = upstreams
	s.data.Routers = routers
	s.data.Accounts = accounts
	s.data.HiddenModels = hidden
	if cb.Version >= configBackupVersion {
		s.data.Events = events
		s.initEventSizesLocked()
		s.trimEventsLocked()
	}
	s.data.Sessions = nil // invalidate all logins after replacing configuration
	s.dirty = true
	s.indexStale = true
	return nil
}

// maxEventBytes caps the persisted request history (events only — no prompts
// or responses are ever stored) at 10 MB; oldest events are dropped first.
var maxEventBytes = 10 << 20

const recentEventsLimit = 10

type Store struct {
	mu          sync.RWMutex
	path        string
	masterKey   []byte
	data        storeFile
	dirty       bool
	index       map[string][]candidate // canonical -> candidates (rebuilt lazily)
	indexStale  bool
	eventBytes  int   // sum of eventSizes
	eventSizes  []int // aligned with data.Events; not persisted
	flushMu     sync.Mutex
	loadMu      sync.Mutex
	active      map[string]int // transient in-flight upstream attempts per key id
	activeModel map[string]int // transient in-flight attempts per canonical model
	rr          uint64         // fair-share rotation counter
}

// BeginAttempt marks an in-flight upstream attempt for load-aware routing.
func (s *Store) BeginAttempt(keyID, canon string) {
	s.loadMu.Lock()
	if s.active == nil {
		s.active = map[string]int{}
		s.activeModel = map[string]int{}
	}
	s.active[keyID]++
	if canon != "" {
		s.activeModel[canon]++
	}
	s.loadMu.Unlock()
}

// EndAttempt clears an in-flight upstream attempt.
func (s *Store) EndAttempt(keyID, canon string) {
	s.loadMu.Lock()
	if n := s.active[keyID]; n <= 1 {
		delete(s.active, keyID)
	} else {
		s.active[keyID] = n - 1
	}
	if canon != "" {
		if n := s.activeModel[canon]; n <= 1 {
			delete(s.activeModel, canon)
		} else {
			s.activeModel[canon] = n - 1
		}
	}
	s.loadMu.Unlock()
}

func (s *Store) activeCounts() (map[string]int, map[string]int) {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	return copyIntMap(s.active), copyIntMap(s.activeModel)
}

func copyIntMap(in map[string]int) map[string]int {
	out := make(map[string]int, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// ModelActiveCounts returns a copy of in-flight model attempt counts.
func (s *Store) ModelActiveCounts() map[string]int {
	s.loadMu.Lock()
	defer s.loadMu.Unlock()
	return copyIntMap(s.activeModel)
}

// NextSeq returns a monotonic sequence for fair-share rotation across
// concurrent requests.
func (s *Store) NextSeq() uint64 {
	s.loadMu.Lock()
	s.rr++
	n := s.rr
	s.loadMu.Unlock()
	return n
}

type candidate struct {
	ID  string
	Raw string // provider-native model id for this key/canonical pair
}

func newID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

const storeFormatV2 = 2

// storeFileV2 is the compact, gzip-compressed on-disk format. It uses a
// shared string dictionary and positional row arrays so repeated field names
// and model/provider strings are stored once. The logical storeFile schema
// (and all API/backup JSON) is unchanged; legacy plain JSON is still readable.
type storeFileV2 struct {
	V  int      `json:"v"`
	S  []string `json:"s,omitempty"`
	U  [][]any  `json:"u,omitempty"`
	R  [][]any  `json:"r,omitempty"`
	E  [][]any  `json:"e,omitempty"`
	C  [][]any  `json:"c,omitempty"`
	A  [][]any  `json:"a,omitempty"`
	SS [][]any  `json:"ss,omitempty"`
	H  []uint32 `json:"h,omitempty"`
}

type storeV2Encoder struct {
	strs []string
	idx  map[string]uint32
}

func newStoreV2Encoder() *storeV2Encoder {
	return &storeV2Encoder{strs: []string{""}, idx: map[string]uint32{"": 0}}
}

func (e *storeV2Encoder) ref(s string) uint32 {
	if id, ok := e.idx[s]; ok {
		return id
	}
	id := uint32(len(e.strs))
	e.strs = append(e.strs, s)
	e.idx[s] = id
	return id
}

func encodeStoreV2(snap *storeFile) storeFileV2 {
	enc := newStoreV2Encoder()
	out := storeFileV2{V: storeFormatV2}
	for _, k := range snap.Upstream {
		if k == nil {
			continue
		}
		order := make([]string, 0, len(k.Models)+len(k.ModelChecks))
		seen := make(map[string]bool, len(k.Models)+len(k.ModelChecks))
		for _, raw := range k.Models {
			if !seen[raw] {
				seen[raw] = true
				order = append(order, raw)
			}
		}
		var extras []string
		for raw := range k.ModelChecks {
			if !seen[raw] {
				extras = append(extras, raw)
			}
		}
		for raw := range k.ModelTPS {
			if !seen[raw] {
				extras = append(extras, raw)
			}
		}
		for raw := range k.ModelBench {
			if !seen[raw] {
				extras = append(extras, raw)
			}
		}
		sort.Strings(extras)
		for _, raw := range extras {
			if !seen[raw] {
				seen[raw] = true
				order = append(order, raw)
			}
		}
		modelRows := make([]any, 0, len(order))
		inModels := make(map[string]bool, len(k.Models))
		for _, raw := range k.Models {
			inModels[raw] = true
		}
		for _, raw := range order {
			mask := 0
			if inModels[raw] {
				mask |= 1
			}
			var status, errMsg any
			var checkedAt int64
			if mc, ok := k.ModelChecks[raw]; ok {
				mask |= 2
				status = enc.ref(mc.Status)
				errMsg = enc.ref(mc.Error)
				checkedAt = mc.CheckedAt
			} else {
				status = uint32(0)
				errMsg = uint32(0)
			}
			var tps any = 0.0
			if v, ok := k.ModelTPS[raw]; ok {
				mask |= 4
				tps = v
			}
			var ttft int64
			var benchTPS, benchAt any = 0.0, int64(0)
			if br, ok := k.ModelBench[raw]; ok {
				mask |= 8
				ttft = br.TTFTMS
				benchTPS = br.TPS
				benchAt = br.At
			}
			modelRows = append(modelRows, []any{
				enc.ref(raw), mask, status, errMsg, checkedAt, tps, ttft, benchTPS, benchAt,
			})
		}
		b2i := func(b bool) int {
			if b {
				return 1
			}
			return 0
		}
		out.U = append(out.U, []any{
			enc.ref(k.ID), enc.ref(k.Label), enc.ref(k.Provider), enc.ref(k.SecretEnc),
			enc.ref(k.SecretLegacy), enc.ref(k.Last4), enc.ref(k.BaseURL), b2i(k.Enabled),
			k.TokenLimit, k.RequestLimit, k.TokensUsed, k.RequestsUsed,
			enc.ref(k.Status), enc.ref(k.LastError), k.LatencyMS, k.LastChecked,
			k.CooldownUntil, k.DownSince, k.NextProbe, k.SkipVerifyUntil,
			k.Failures, k.Successes, k.CreatedAt, modelRows,
		})
	}
	for _, rk := range snap.Routers {
		if rk == nil {
			continue
		}
		b2i := 0
		if rk.Enabled {
			b2i = 1
		}
		out.R = append(out.R, []any{
			enc.ref(rk.ID), enc.ref(rk.Label), enc.ref(rk.KeyHash), enc.ref(rk.KeyPrefix),
			b2i, rk.TokenLimit, rk.RequestLimit, rk.ExpiresAt,
			rk.TokensUsed, rk.RequestsUsed, rk.CreatedAt,
		})
	}
	for _, ev := range snap.Events {
		if ev == nil {
			continue
		}
		out.E = append(out.E, []any{
			ev.TS, enc.ref(ev.Model), enc.ref(ev.ActualModel), enc.ref(ev.Provider),
			enc.ref(ev.UpstreamID), enc.ref(ev.RouterID), ev.PromptTokens, ev.CompTokens,
			ev.TotalTokens, enc.ref(ev.Status), ev.LatencyMS,
		})
	}
	for _, cp := range snap.CustomProviders {
		if cp == nil {
			continue
		}
		so := 0
		if cp.SystemOne {
			so = 1
		}
		out.C = append(out.C, []any{
			enc.ref(cp.ID), enc.ref(cp.Label), enc.ref(cp.BaseURL), so,
		})
	}
	for _, a := range snap.Accounts {
		if a == nil {
			continue
		}
		en := 0
		if a.Enabled {
			en = 1
		}
		out.A = append(out.A, []any{
			enc.ref(a.ID), enc.ref(a.Username), enc.ref(a.Role), enc.ref(a.Salt),
			enc.ref(a.PassHash), a.Iterations, enc.ref(a.KDF), en, a.CreatedAt,
		})
	}
	for _, sr := range snap.Sessions {
		if sr == nil {
			continue
		}
		bs := 0
		if sr.Bootstrap {
			bs = 1
		}
		out.SS = append(out.SS, []any{
			enc.ref(sr.TokenHash), enc.ref(sr.ID), enc.ref(sr.Username), enc.ref(sr.Role),
			bs, enc.ref(sr.BootstrapHash), sr.CreatedAt, sr.ExpiresAt,
		})
	}
	if len(snap.HiddenModels) > 0 {
		keys := make([]string, 0, len(snap.HiddenModels))
		for k, v := range snap.HiddenModels {
			if v {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			out.H = append(out.H, enc.ref(k))
		}
	}
	out.S = enc.strs
	return out
}

type storeV2Decoder struct {
	strs []string
}

func (d *storeV2Decoder) str(v any) (string, error) {
	if v == nil {
		return "", nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return "", errors.New("invalid string reference")
	}
	i, err := n.Int64()
	if err != nil || i < 0 || i >= int64(len(d.strs)) {
		return "", errors.New("string reference out of range")
	}
	return d.strs[i], nil
}

func v2Int(v any) (int64, error) {
	if v == nil {
		return 0, nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("invalid integer")
	}
	return n.Int64()
}

func v2Float(v any) (float64, error) {
	if v == nil {
		return 0, nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("invalid number")
	}
	return n.Float64()
}

func v2Bool(v any) (bool, error) {
	if v == nil {
		return false, nil
	}
	b, ok := v.(bool)
	if !ok {
		n, err := v2Int(v)
		if err != nil {
			return false, errors.New("invalid bool")
		}
		return n != 0, nil
	}
	return b, nil
}

func rowCell(row []any, i int) any {
	if i < 0 || i >= len(row) {
		return nil
	}
	return row[i]
}

func decodeStoreV2(v2 *storeFileV2) (storeFile, error) {
	if v2.V != storeFormatV2 {
		return storeFile{}, errors.New("unsupported store format version")
	}
	d := &storeV2Decoder{strs: v2.S}
	if len(v2.S) == 0 {
		v2.S = []string{""}
		d.strs = v2.S
	}
	sf := storeFile{Version: 1}
	rowErr := func(what string, err error) (storeFile, error) {
		return storeFile{}, fmt.Errorf("%s: %w", what, err)
	}
	for _, row := range v2.U {
		if len(row) < 24 {
			return rowErr("upstream row", errors.New("invalid row length"))
		}
		id, err := d.str(rowCell(row, 0))
		if err != nil {
			return rowErr("upstream id", err)
		}
		label, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("upstream label", err)
		}
		provider, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("upstream provider", err)
		}
		secretEnc, err := d.str(rowCell(row, 3))
		if err != nil {
			return rowErr("upstream secret", err)
		}
		secretLegacy, err := d.str(rowCell(row, 4))
		if err != nil {
			return rowErr("upstream legacy secret", err)
		}
		last4, err := d.str(rowCell(row, 5))
		if err != nil {
			return rowErr("upstream last4", err)
		}
		baseURL, err := d.str(rowCell(row, 6))
		if err != nil {
			return rowErr("upstream base_url", err)
		}
		enabled, err := v2Bool(rowCell(row, 7))
		if err != nil {
			return rowErr("upstream enabled", err)
		}
		vals := make([]int64, 4)
		for i := range vals {
			vals[i], err = v2Int(rowCell(row, 8+i))
			if err != nil {
				return rowErr("upstream integer", err)
			}
		}
		status, err := d.str(rowCell(row, 12))
		if err != nil {
			return rowErr("upstream status", err)
		}
		lastErr, err := d.str(rowCell(row, 13))
		if err != nil {
			return rowErr("upstream error", err)
		}
		nums := make([]int64, 9)
		for i := range nums {
			nums[i], err = v2Int(rowCell(row, 14+i))
			if err != nil {
				return rowErr("upstream integer", err)
			}
		}
		u := &UpstreamKey{
			ID: id, Label: label, Provider: provider, SecretEnc: secretEnc,
			SecretLegacy: secretLegacy, Last4: last4, BaseURL: baseURL, Enabled: enabled,
			TokenLimit: vals[0], RequestLimit: vals[1], TokensUsed: vals[2], RequestsUsed: vals[3],
			Status: status, LastError: lastErr, LatencyMS: nums[0], LastChecked: nums[1],
			CooldownUntil: nums[2], DownSince: nums[3], NextProbe: nums[4], SkipVerifyUntil: nums[5],
			Failures: int(nums[6]), Successes: int(nums[7]), CreatedAt: nums[8],
		}
		if mr, ok := rowCell(row, 23).([]any); ok {
			for _, rv := range mr {
				mrow, ok := rv.([]any)
				if !ok || len(mrow) < 9 {
					return rowErr("model row", errors.New("invalid model row"))
				}
				raw, err := d.str(rowCell(mrow, 0))
				if err != nil {
					return rowErr("model id", err)
				}
				mask, err := v2Int(rowCell(mrow, 1))
				if err != nil {
					return rowErr("model mask", err)
				}
				status, err := d.str(rowCell(mrow, 2))
				if err != nil {
					return rowErr("check status", err)
				}
				chkErr, err := d.str(rowCell(mrow, 3))
				if err != nil {
					return rowErr("check error", err)
				}
				checkedAt, err := v2Int(rowCell(mrow, 4))
				if err != nil {
					return rowErr("check timestamp", err)
				}
				tps, err := v2Float(rowCell(mrow, 5))
				if err != nil {
					return rowErr("model tps", err)
				}
				ttft, err := v2Int(rowCell(mrow, 6))
				if err != nil {
					return rowErr("bench ttft", err)
				}
				benchTPS, err := v2Float(rowCell(mrow, 7))
				if err != nil {
					return rowErr("bench tps", err)
				}
				benchAt, err := v2Int(rowCell(mrow, 8))
				if err != nil {
					return rowErr("bench at", err)
				}
				if mask&1 != 0 {
					u.Models = append(u.Models, raw)
				}
				if mask&2 != 0 {
					if u.ModelChecks == nil {
						u.ModelChecks = map[string]ModelCheck{}
					}
					u.ModelChecks[raw] = ModelCheck{Status: status, Error: chkErr, CheckedAt: checkedAt}
				}
				if mask&4 != 0 {
					if u.ModelTPS == nil {
						u.ModelTPS = map[string]float64{}
					}
					u.ModelTPS[raw] = tps
				}
				if mask&8 != 0 {
					if u.ModelBench == nil {
						u.ModelBench = map[string]BenchResult{}
					}
					u.ModelBench[raw] = BenchResult{TTFTMS: ttft, TPS: benchTPS, At: benchAt}
				}
			}
		}
		if cell, present := rowCell(row, 23), len(row) > 23 && row[23] != nil; present && cell != nil {
			if _, ok := cell.([]any); !ok {
				return rowErr("models cell", errors.New("invalid model list"))
			}
		}
		sf.Upstream = append(sf.Upstream, u)
	}
	for _, row := range v2.R {
		if len(row) < 11 {
			return rowErr("router row", errors.New("invalid row length"))
		}
		id, err := d.str(rowCell(row, 0))
		if err != nil {
			return rowErr("router id", err)
		}
		label, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("router label", err)
		}
		keyHash, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("router hash", err)
		}
		keyPrefix, err := d.str(rowCell(row, 3))
		if err != nil {
			return rowErr("router prefix", err)
		}
		enabled, err := v2Bool(rowCell(row, 4))
		if err != nil {
			return rowErr("router enabled", err)
		}
		vals := make([]int64, 6)
		for i := range vals {
			vals[i], err = v2Int(rowCell(row, 5+i))
			if err != nil {
				return rowErr("router integer", err)
			}
		}
		sf.Routers = append(sf.Routers, &RouterKey{
			ID: id, Label: label, KeyHash: keyHash, KeyPrefix: keyPrefix, Enabled: enabled,
			TokenLimit: vals[0], RequestLimit: vals[1], ExpiresAt: vals[2],
			TokensUsed: vals[3], RequestsUsed: vals[4], CreatedAt: vals[5],
		})
	}
	for _, row := range v2.E {
		if len(row) < 11 {
			return rowErr("event row", errors.New("invalid row length"))
		}
		ts, err := v2Int(rowCell(row, 0))
		if err != nil {
			return rowErr("event ts", err)
		}
		model, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("event model", err)
		}
		actual, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("event actual model", err)
		}
		provider, err := d.str(rowCell(row, 3))
		if err != nil {
			return rowErr("event provider", err)
		}
		up, err := d.str(rowCell(row, 4))
		if err != nil {
			return rowErr("event upstream", err)
		}
		router, err := d.str(rowCell(row, 5))
		if err != nil {
			return rowErr("event router", err)
		}
		prompt, err := v2Int(rowCell(row, 6))
		if err != nil {
			return rowErr("event prompt tokens", err)
		}
		comp, err := v2Int(rowCell(row, 7))
		if err != nil {
			return rowErr("event completion tokens", err)
		}
		total, err := v2Int(rowCell(row, 8))
		if err != nil {
			return rowErr("event total tokens", err)
		}
		status, err := d.str(rowCell(row, 9))
		if err != nil {
			return rowErr("event status", err)
		}
		lat, err := v2Int(rowCell(row, 10))
		if err != nil {
			return rowErr("event latency", err)
		}
		sf.Events = append(sf.Events, &Event{
			TS: ts, Model: model, ActualModel: actual, Provider: provider, UpstreamID: up,
			RouterID: router, PromptTokens: prompt, CompTokens: comp, TotalTokens: total,
			Status: status, LatencyMS: lat,
		})
	}
	for _, row := range v2.C {
		if len(row) < 4 {
			return rowErr("provider row", errors.New("invalid row length"))
		}
		id, err := d.str(rowCell(row, 0))
		if err != nil {
			return rowErr("provider id", err)
		}
		label, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("provider label", err)
		}
		url, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("provider url", err)
		}
		so, err := v2Bool(rowCell(row, 3))
		if err != nil {
			return rowErr("provider flag", err)
		}
		sf.CustomProviders = append(sf.CustomProviders, &CustomProvider{ID: id, Label: label, BaseURL: url, SystemOne: so})
	}
	for _, row := range v2.A {
		if len(row) < 9 {
			return rowErr("account row", errors.New("invalid row length"))
		}
		id, err := d.str(rowCell(row, 0))
		if err != nil {
			return rowErr("account id", err)
		}
		username, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("account username", err)
		}
		role, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("account role", err)
		}
		salt, err := d.str(rowCell(row, 3))
		if err != nil {
			return rowErr("account salt", err)
		}
		passHash, err := d.str(rowCell(row, 4))
		if err != nil {
			return rowErr("account hash", err)
		}
		iterations, err := v2Int(rowCell(row, 5))
		if err != nil {
			return rowErr("account iterations", err)
		}
		kdf, err := d.str(rowCell(row, 6))
		if err != nil {
			return rowErr("account kdf", err)
		}
		enabled, err := v2Bool(rowCell(row, 7))
		if err != nil {
			return rowErr("account enabled", err)
		}
		created, err := v2Int(rowCell(row, 8))
		if err != nil {
			return rowErr("account created", err)
		}
		sf.Accounts = append(sf.Accounts, &Account{ID: id, Username: username, Role: role, Salt: salt, PassHash: passHash, Iterations: int(iterations), KDF: kdf, Enabled: enabled, CreatedAt: created})
	}
	for _, row := range v2.SS {
		if len(row) < 8 {
			return rowErr("session row", errors.New("invalid row length"))
		}
		tokenHash, err := d.str(rowCell(row, 0))
		if err != nil {
			return rowErr("session token", err)
		}
		id, err := d.str(rowCell(row, 1))
		if err != nil {
			return rowErr("session id", err)
		}
		username, err := d.str(rowCell(row, 2))
		if err != nil {
			return rowErr("session username", err)
		}
		role, err := d.str(rowCell(row, 3))
		if err != nil {
			return rowErr("session role", err)
		}
		bootstrap, err := v2Bool(rowCell(row, 4))
		if err != nil {
			return rowErr("session bootstrap", err)
		}
		bootstrapHash, err := d.str(rowCell(row, 5))
		if err != nil {
			return rowErr("session bootstrap hash", err)
		}
		created, err := v2Int(rowCell(row, 6))
		if err != nil {
			return rowErr("session created", err)
		}
		expires, err := v2Int(rowCell(row, 7))
		if err != nil {
			return rowErr("session expires", err)
		}
		sf.Sessions = append(sf.Sessions, &SessionRecord{TokenHash: tokenHash, ID: id, Username: username, Role: role, Bootstrap: bootstrap, BootstrapHash: bootstrapHash, CreatedAt: created, ExpiresAt: expires})
	}
	if len(v2.H) > 0 {
		sf.HiddenModels = make(map[string]bool, len(v2.H))
		for _, ref := range v2.H {
			if uint64(ref) >= uint64(len(d.strs)) {
				return rowErr("hidden model", errors.New("string reference out of range"))
			}
			if name := d.strs[ref]; name != "" {
				sf.HiddenModels[name] = true
			}
		}
	}
	return sf, nil
}

func decodeStoreReader(r io.Reader, label string) (storeFile, bool, error) {
	br := bufio.NewReaderSize(r, 32<<10)
	sig, _ := br.Peek(2)
	if len(sig) == 0 {
		return storeFile{Version: 1}, false, nil
	}
	if len(sig) == 2 && sig[0] == 0x1f && sig[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return storeFile{}, false, fmt.Errorf("corrupt data file %s: %w", label, err)
		}
		defer gz.Close()
		dec := json.NewDecoder(bufio.NewReaderSize(gz, 32<<10))
		dec.UseNumber()
		var v2 storeFileV2
		if err := dec.Decode(&v2); err != nil {
			return storeFile{}, false, fmt.Errorf("corrupt data file %s: %w", label, err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return storeFile{}, false, fmt.Errorf("corrupt data file %s: trailing data", label)
		}
		sf, err := decodeStoreV2(&v2)
		if err != nil {
			return storeFile{}, false, fmt.Errorf("corrupt data file %s: %w", label, err)
		}
		return sf, false, nil
	}
	var sf storeFile
	dec := json.NewDecoder(br)
	if err := dec.Decode(&sf); err != nil {
		if errors.Is(err, io.EOF) {
			return storeFile{Version: 1}, false, nil
		}
		return storeFile{}, false, fmt.Errorf("corrupt data file %s: %w", label, err)
	}
	var trailing json.RawMessage
	if err := dec.Decode(&trailing); err != io.EOF {
		return storeFile{}, false, fmt.Errorf("corrupt data file %s: trailing data", label)
	}
	return sf, true, nil
}

func LoadStore(path string, masterKey []byte) (*Store, error) {
	s := &Store{path: path, masterKey: masterKey, indexStale: true}
	// Stream-decode from a small buffer so loading a large data.json does not
	// hold both the raw bytes and the decoded store in memory at once.
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.data.Version = 1
			return s, nil
		}
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("data file %s is not a regular file", path)
	} else if fi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(path, 0o600); err != nil {
			return nil, fmt.Errorf("secure data file %s: %w", path, err)
		}
	}
	data, legacy, err := decodeStoreReader(f, path)
	if err != nil {
		return nil, err
	}
	changed := dropNilPointers(&data.Upstream)
	if dropNilPointers(&data.Routers) {
		changed = true
	}
	if dropNilPointers(&data.Accounts) {
		changed = true
	}
	if dropNilPointers(&data.Events) {
		changed = true
	}
	if dropNilPointers(&data.Sessions) {
		changed = true
	}
	if dropNilPointers(&data.CustomProviders) {
		changed = true
	}
	if changed {
		legacy = true
	}
	s.data = data
	if legacy {
		s.dirty = true // repair/drop null entries and migrate plain JSON on next flush
	}
	// Migrate any legacy plaintext secrets to ciphertext, then drop them.
	for _, k := range s.data.Upstream {
		if k.SecretLegacy != "" {
			enc, err := encryptSecretFor(masterKey, k.SecretLegacy, k.ID)
			if err != nil {
				return nil, err
			}
			k.SecretEnc = enc
			k.SecretLegacy = ""
			s.dirty = true
		}
		if k.Label == "" {
			k.Label = k.Provider
			s.dirty = true
		}
		if k.Status == "" {
			k.Status = "unknown"
			s.dirty = true
		}
	}
	// The viewer role was removed: legacy accounts with role "viewer" or any
	// invalid role fail closed (disabled) instead of silently gaining operator
	// write access; their old sessions are dropped below.
	for _, a := range s.data.Accounts {
		if a == nil {
			continue
		}
		if a.Role == "viewer" || !validRole(a.Role) {
			a.Role = "operator"
			a.Enabled = false
			s.dirty = true
		}
	}
	// Fail loudly if a stored secret cannot be decrypted with the current key
	// instead of silently treating the key as keyless.
	for _, k := range s.data.Upstream {
		if k == nil || k.SecretEnc == "" {
			continue
		}
		plain, err := decryptSecretFor(masterKey, k.SecretEnc, k.ID)
		if err != nil {
			return nil, fmt.Errorf("cannot decrypt provider key %s: check MODELROUTER_MASTER_KEY/master.key: %w", k.ID, err)
		}
		if strings.HasPrefix(k.SecretEnc, secretPrefix) {
			enc, err := encryptSecretFor(masterKey, plain, k.ID)
			if err != nil {
				return nil, err
			}
			k.SecretEnc = enc
			s.dirty = true // migrate legacy v1 ciphertext to AAD-bound v2
		}
		if want := last4(plain); k.Last4 != want {
			k.Last4 = want // clear old full-short-secret masks on load
			s.dirty = true
		}
		if nr := redactSecrets(k.LastError, plain); nr != k.LastError {
			k.LastError = nr
			s.dirty = true
		}
		for raw, chk := range k.ModelChecks {
			if nr := redactSecrets(chk.Error, plain); nr != chk.Error {
				chk.Error = nr
				k.ModelChecks[raw] = chk
				s.dirty = true
			}
		}
	}
	now := time.Now().Unix()
	for _, k := range s.data.Upstream {
		if !k.Enabled {
			continue
		}
		unavailable := k.Status == "rate_limited" || k.Status == "exhausted" || k.Status == "invalid" || k.Status == "error" || k.CooldownUntil > now
		if unavailable {
			if k.DownSince == 0 {
				k.DownSince = k.LastChecked
				if k.DownSince <= 0 || k.DownSince > now {
					k.DownSince = now
				}
			}
			k.NextProbe = nextUnavailableProbe(k.DownSince, now)
			if k.NextProbe < now {
				k.NextProbe = now
			}
			s.dirty = true
		} else if k.DownSince != 0 || k.NextProbe != 0 {
			k.DownSince = 0
			k.NextProbe = 0
			s.dirty = true
		}
	}
	kept := s.data.Sessions[:0]
	for _, sess := range s.data.Sessions {
		if sess == nil {
			s.dirty = true
			continue
		}
		if sess.Bootstrap && !strings.HasPrefix(sess.BootstrapHash, bootstrapHashPrefix) {
			s.dirty = true // purge pre-upgrade unsalted bootstrap-session fingerprints
			continue
		}
		if sess.ExpiresAt > now && (sess.Bootstrap || sess.Role == "admin" || sess.Role == "operator") {
			if sess.Role != "admin" && sess.Role != "operator" {
				sess.Role = "operator"
				s.dirty = true
			}
			kept = append(kept, sess)
		} else {
			s.dirty = true
		}
	}
	s.data.Sessions = kept
	// Canonical model names changed (dots folded to dashes, prefixes/variant
	// suffixes dropped): re-key hidden models so old hidden flags keep applying.
	if len(s.data.HiddenModels) > 0 {
		migrated := make(map[string]bool, len(s.data.HiddenModels))
		for canon, hidden := range s.data.HiddenModels {
			if !hidden {
				continue
			}
			nc := CanonicalModel(canon)
			if nc == "" {
				continue
			}
			if nc != canon {
				s.dirty = true
			}
			migrated[nc] = true
		}
		s.data.HiddenModels = migrated
	}
	// Old events recorded gateway router aliases under the key's gateway
	// provider (e.g. openrouter-free from kilocode). Re-attribute them to the
	// alias namespace owner so provider stats/request history agree with routing.
	for _, ev := range s.data.Events {
		if ev == nil || ev.Provider == "" {
			continue
		}
		name := ev.ActualModel
		if name == "" {
			name = ev.Model
		}
		if owner, ok := routerAliasOwnerForCanonical(name); ok && ev.Provider != owner {
			ev.Provider = owner
			s.dirty = true
		}
	}
	s.initEventSizesLocked()
	s.trimEventsLocked()
	return s, nil
}

// eventJSONSize counts one event's JSON bytes including its separator comma.
func eventJSONSize(ev *Event) int {
	if ev == nil {
		return 0
	}
	b, err := json.Marshal(ev)
	if err != nil {
		return 0
	}
	return len(b) + 1
}

func (s *Store) initEventSizesLocked() {
	s.eventSizes = make([]int, len(s.data.Events))
	s.eventBytes = 0
	for i, ev := range s.data.Events {
		sz := eventJSONSize(ev)
		s.eventSizes[i] = sz
		s.eventBytes += sz
	}
}

// trimEventsLocked drops the oldest events until the history fits maxEventBytes.
func (s *Store) trimEventsLocked() {
	if len(s.eventSizes) != len(s.data.Events) {
		s.initEventSizesLocked()
	}
	n := len(s.data.Events)
	drop := 0
	for s.eventBytes > maxEventBytes && drop < n {
		s.eventBytes -= s.eventSizes[drop]
		s.data.Events[drop] = nil
		drop++
	}
	if drop == 0 {
		return
	}
	if drop == n {
		s.data.Events = nil
		s.eventSizes = nil
	} else if drop*2 >= n {
		s.data.Events = append([]*Event(nil), s.data.Events[drop:]...)
		s.eventSizes = append([]int(nil), s.eventSizes[drop:]...)
	} else {
		s.data.Events = s.data.Events[drop:]
		s.eventSizes = s.eventSizes[drop:]
	}
	s.dirty = true
}

// Flush writes data.json atomically (tmp + rename, 0600). The dirty flag is
// cleared under the lock after snapshotting so mutations during the write
// re-set it; failures restore dirty so the next flush retries. The snapshot is
// streamed through a small buffer instead of marshaling a second full copy.
func (s *Store) Flush() error {
	s.flushMu.Lock()
	defer s.flushMu.Unlock()
	s.mu.Lock()
	if !s.dirty {
		s.mu.Unlock()
		return nil
	}
	s.data.Version = 1
	s.trimEventsLocked()
	snap := snapshotStoreFileLocked(&s.data)
	s.dirty = false
	s.mu.Unlock()
	if err := writeStoreSnapshot(s.path, &snap); err != nil {
		s.flushFailed()
		return err
	}
	return nil
}

func writeStoreSnapshot(path string, snap *storeFile) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".data.json-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmp)
	}
	if err := f.Chmod(0o600); err != nil {
		cleanup()
		return err
	}
	bw := bufio.NewWriterSize(f, 32<<10)
	gz, err := gzip.NewWriterLevel(bw, gzip.BestSpeed)
	if err != nil {
		cleanup()
		return err
	}
	v2 := encodeStoreV2(snap)
	if err := json.NewEncoder(gz).Encode(&v2); err != nil {
		_ = gz.Close()
		cleanup()
		return err
	}
	if err := gz.Close(); err != nil {
		cleanup()
		return err
	}
	if err := bw.Flush(); err != nil {
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

func (s *Store) flushFailed() {
	s.mu.Lock()
	s.dirty = true
	s.mu.Unlock()
}

// snapshotStoreFileLocked deep-copies mutable state while holding s.mu so JSON
// marshalling and disk I/O can happen without blocking routing/recording.
func snapshotStoreFileLocked(d *storeFile) storeFile {
	out := storeFile{Version: d.Version}
	out.Upstream = make([]*UpstreamKey, len(d.Upstream))
	for i, k := range d.Upstream {
		if k == nil {
			continue
		}
		cp := *k
		if k.Models != nil {
			cp.Models = append([]string(nil), k.Models...)
		}
		if len(k.ModelChecks) > 0 {
			cp.ModelChecks = make(map[string]ModelCheck, len(k.ModelChecks))
			for raw, mc := range k.ModelChecks {
				cp.ModelChecks[raw] = mc
			}
		}
		if len(k.ModelTPS) > 0 {
			cp.ModelTPS = make(map[string]float64, len(k.ModelTPS))
			for raw, v := range k.ModelTPS {
				cp.ModelTPS[raw] = v
			}
		}
		if len(k.ModelBench) > 0 {
			cp.ModelBench = make(map[string]BenchResult, len(k.ModelBench))
			for raw, br := range k.ModelBench {
				cp.ModelBench[raw] = br
			}
		}
		out.Upstream[i] = &cp
	}
	out.Routers = make([]*RouterKey, len(d.Routers))
	for i, r := range d.Routers {
		if r != nil {
			cp := *r
			out.Routers[i] = &cp
		}
	}
	out.Events = append([]*Event(nil), d.Events...)
	out.CustomProviders = make([]*CustomProvider, len(d.CustomProviders))
	for i, cp := range d.CustomProviders {
		if cp != nil {
			c := *cp
			out.CustomProviders[i] = &c
		}
	}
	out.Accounts = make([]*Account, len(d.Accounts))
	for i, a := range d.Accounts {
		if a != nil {
			cp := *a
			out.Accounts[i] = &cp
		}
	}
	out.Sessions = make([]*SessionRecord, len(d.Sessions))
	for i, sr := range d.Sessions {
		if sr != nil {
			cp := *sr
			out.Sessions[i] = &cp
		}
	}
	if len(d.HiddenModels) > 0 {
		out.HiddenModels = make(map[string]bool, len(d.HiddenModels))
		for k, v := range d.HiddenModels {
			out.HiddenModels[k] = v
		}
	}
	return out
}

func (s *Store) decrypt(k *UpstreamKey) string {
	pt, err := decryptSecretFor(s.masterKey, k.SecretEnc, k.ID)
	if err != nil {
		return ""
	}
	return pt
}

// MigrateMasterKey re-encrypts provider secrets under newKey (startup migration
// for passphrase-derived master keys, without changing the data format).
func (s *Store) MigrateMasterKey(newKey []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k == nil || k.SecretEnc == "" {
			continue
		}
		plain, err := decryptSecretFor(s.masterKey, k.SecretEnc, k.ID)
		if err != nil {
			return fmt.Errorf("decrypt provider key %s during master-key migration: %w", k.ID, err)
		}
		enc, err := encryptSecretFor(newKey, plain, k.ID)
		if err != nil {
			return err
		}
		k.SecretEnc = enc
	}
	s.masterKey = newKey
	s.dirty = true
	return nil
}

// ---------- Snapshots (safe to use outside the lock) ----------

type UpstreamSnap struct {
	ID            string
	Label         string
	Provider      string
	Secret        string
	BaseURL       string
	Enabled       bool
	TokenLimit    int64
	RequestLimit  int64
	TokensUsed    int64
	RequestsUsed  int64
	Status        string
	Failures      int
	LatencyMS     int64
	LastChecked   int64
	CooldownUntil int64
	DownSince     int64
	Models        []string // probed raw model ids (copied: safe outside the lock)
}

func (s *Store) snapLocked(k *UpstreamKey) UpstreamSnap {
	var models []string
	if len(k.Models) > 0 {
		models = append([]string(nil), k.Models...)
	}
	return UpstreamSnap{
		ID: k.ID, Label: k.Label, Provider: k.Provider, Secret: s.decrypt(k),
		BaseURL: s.baseForLocked(k), Enabled: k.Enabled,
		TokenLimit: k.TokenLimit, RequestLimit: k.RequestLimit,
		TokensUsed: k.TokensUsed, RequestsUsed: k.RequestsUsed,
		Status: k.Status, Failures: k.Failures, LatencyMS: k.LatencyMS,
		LastChecked: k.LastChecked, CooldownUntil: k.CooldownUntil, DownSince: k.DownSince,
		Models: models,
	}
}

func (s *Store) upstreamByID(id string) (UpstreamSnap, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.data.Upstream {
		if k.ID == id {
			return s.snapLocked(k), true
		}
	}
	return UpstreamSnap{}, false
}

func (s *Store) allUpstreamSnaps() []UpstreamSnap {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]UpstreamSnap, 0, len(s.data.Upstream))
	for _, k := range s.data.Upstream {
		out = append(out, s.snapLocked(k))
	}
	return out
}

func localLimitExceeded(k *UpstreamKey) bool {
	if k.RequestLimit > 0 && k.RequestsUsed >= k.RequestLimit {
		return true
	}
	if k.TokenLimit > 0 && k.TokensUsed >= k.TokenLimit {
		return true
	}
	return false
}

// effectiveStatus is what the UI shows; keyAvailable drives routing counts.
func effectiveStatus(k *UpstreamKey) string {
	if !k.Enabled {
		return "disabled"
	}
	if localLimitExceeded(k) {
		return "limit_exceeded"
	}
	return k.Status
}

func keyAvailable(k *UpstreamKey, now int64) bool {
	return k.Enabled && !localLimitExceeded(k) && k.Status != "invalid" && k.CooldownUntil <= now && k.DownSince == 0
}

// ---------- Upstream key CRUD ----------

var (
	errDuplicateProviderKey = errors.New("duplicate: this provider already has this exact key")
	errInvalidBaseURL       = errors.New("base_url must be an http(s) URL without credentials, query, or fragment")
)

func (s *Store) AddUpstream(label, provider, secret, baseURL string, tokenLimit, requestLimit int64) (*UpstreamKey, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL != "" && !validBaseURL(baseURL) {
		return nil, errInvalidBaseURL
	}
	if len(label) > 120 || tokenLimit < 0 || requestLimit < 0 {
		return nil, errors.New("invalid label or negative limit")
	}
	id := newID()
	enc, err := encryptSecretFor(s.masterKey, secret, id)
	if err != nil {
		return nil, err
	}
	k := &UpstreamKey{
		ID: id, Label: label, Provider: provider, SecretEnc: enc,
		Last4: last4(secret), BaseURL: baseURL, Enabled: true,
		TokenLimit: tokenLimit, RequestLimit: requestLimit, Status: "unknown",
		CreatedAt: time.Now().Unix(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, other := range s.data.Upstream {
		if other.Provider != provider {
			continue
		}
		if plain := s.decrypt(other); plain != "" &&
			subtle.ConstantTimeCompare([]byte(plain), []byte(secret)) == 1 {
			return nil, errDuplicateProviderKey
		}
	}
	s.data.Upstream = append(s.data.Upstream, k)
	s.dirty = true
	s.indexStale = true
	cp := *k
	return &cp, nil
}

func (s *Store) DeleteUpstream(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, k := range s.data.Upstream {
		if k.ID == id {
			s.data.Upstream = append(s.data.Upstream[:i], s.data.Upstream[i+1:]...)
			s.dirty = true
			s.indexStale = true
			return true
		}
	}
	return false
}

// RenameUpstream changes a provider key's label (secret, provider and counters
// are untouched).
func (s *Store) RenameUpstream(id, label string) bool {
	label = strings.TrimSpace(label)
	if label == "" || len(label) > 120 {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID == id {
			k.Label = label
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) SetUpstreamEnabled(id string, enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID == id {
			k.Enabled = enabled
			if enabled {
				k.Status = "unknown"
				k.DownSince = 0
				k.NextProbe = 0
				k.CooldownUntil = 0
			}
			s.dirty = true
			s.indexStale = true
			return true
		}
	}
	return false
}

func (s *Store) ResetUpstreamCounters(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID == id {
			k.TokensUsed, k.RequestsUsed, k.Failures, k.Successes = 0, 0, 0, 0
			s.dirty = true
			return true
		}
	}
	return false
}

// ---------- Router key CRUD ----------

func (s *Store) AddRouter(label string, tokenLimit, requestLimit, expiresAt int64) (*RouterKey, string, error) {
	if len(label) > 120 || tokenLimit < 0 || requestLimit < 0 || expiresAt < 0 {
		return nil, "", errors.New("invalid label or negative limit/expiry")
	}
	full, err := randomToken("frk_", 32)
	if err != nil {
		return nil, "", err
	}
	rk := &RouterKey{
		ID: newID(), Label: label, KeyHash: hashKey(full),
		KeyPrefix: full[:12], Enabled: true,
		TokenLimit: tokenLimit, RequestLimit: requestLimit, ExpiresAt: expiresAt,
		CreatedAt: time.Now().Unix(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Routers = append(s.data.Routers, rk)
	s.dirty = true
	cp := *rk
	return &cp, full, nil
}

func (s *Store) DeleteRouter(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, rk := range s.data.Routers {
		if rk.ID == id {
			s.data.Routers = append(s.data.Routers[:i], s.data.Routers[i+1:]...)
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) SetRouterEnabled(id string, enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rk := range s.data.Routers {
		if rk.ID == id {
			rk.Enabled = enabled
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) ResetRouterCounters(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rk := range s.data.Routers {
		if rk.ID == id {
			rk.TokensUsed, rk.RequestsUsed = 0, 0
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) routerByHash(hash string) (*RouterKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rk := range s.data.Routers {
		if rk.KeyHash == hash {
			cp := *rk
			return &cp, true
		}
	}
	return nil, false
}

// ReserveRouter atomically authenticates a router key and reserves one
// request against its limits (prevents concurrent requests bypassing limits).
func (s *Store) ReserveRouter(hash string, now int64) (*RouterKey, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, rk := range s.data.Routers {
		if rk.KeyHash != hash {
			continue
		}
		if !rk.Enabled {
			return nil, "router key disabled"
		}
		if exceeded, msg := routerLimitExceeded(rk, now); exceeded {
			return nil, msg
		}
		rk.RequestsUsed++
		s.dirty = true
		cp := *rk
		return &cp, ""
	}
	return nil, "invalid API key"
}

func (s *Store) routerCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.data.Routers)
}

func routerLimitExceeded(k *RouterKey, now int64) (bool, string) {
	if k.ExpiresAt > 0 && now > k.ExpiresAt {
		return true, "router key expired"
	}
	if k.RequestLimit > 0 && k.RequestsUsed >= k.RequestLimit {
		return true, "router key request limit reached"
	}
	if k.TokenLimit > 0 && k.TokensUsed >= k.TokenLimit {
		return true, "router key token limit reached"
	}
	return false, ""
}

// ---------- Accounts ----------

func validRole(role string) bool {
	return role == "admin" || role == "operator"
}

func (s *Store) AddAccount(username, password, role string) (*Account, error) {
	username = strings.TrimSpace(username)
	if username == "" || strings.ContainsAny(username, " \t\r\n") {
		return nil, errors.New("username is required (no spaces)")
	}
	if len(username) > 128 {
		return nil, errors.New("username must be at most 128 characters")
	}
	if len(password) < 8 {
		return nil, errors.New("password must be at least 8 characters")
	}
	if len(password) > 1024 {
		return nil, errors.New("password must be at most 1024 characters")
	}
	if role == "" {
		role = "operator"
	}
	if !validRole(role) {
		return nil, errors.New("role must be admin or operator")
	}
	salt, err := randomToken("", 16)
	if err != nil {
		return nil, err
	}
	saltBytes, err := hex.DecodeString(salt)
	if err != nil {
		return nil, err
	}
	acct := &Account{
		ID: newID(), Username: username, Role: role,
		Salt: salt, PassHash: hex.EncodeToString(pbkdf2SHA256([]byte(password), saltBytes, pbkdf2Iterations, 32)),
		Iterations: pbkdf2Iterations, KDF: accountKDFPBKDF2, Enabled: true, CreatedAt: time.Now().Unix(),
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.data.Accounts {
		if strings.EqualFold(a.Username, username) {
			return nil, errors.New("username already exists")
		}
	}
	s.data.Accounts = append(s.data.Accounts, acct)
	s.dirty = true
	cp := *acct
	return &cp, nil
}

func (s *Store) AccountByUsername(username string) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Accounts {
		if strings.EqualFold(a.Username, username) {
			cp := *a
			return &cp, true
		}
	}
	return nil, false
}

func (s *Store) AccountByID(id string) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.data.Accounts {
		if a.ID == id {
			cp := *a
			return &cp, true
		}
	}
	return nil, false
}

func (s *Store) HasAccount(id string) bool {
	_, ok := s.AccountByID(id)
	return ok
}

// ---------- Browser sessions (persisted, hashed tokens) ----------

const maxSessions = 512

func (s *Store) AddSession(tokenHash string, p *principal, expiresAt int64) {
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	pruned := make([]*SessionRecord, 0, len(s.data.Sessions)+1)
	for _, sess := range s.data.Sessions {
		if sess != nil && sess.ExpiresAt > now {
			pruned = append(pruned, sess)
		}
	}
	if len(pruned) >= maxSessions {
		pruned = append([]*SessionRecord(nil), pruned[len(pruned)-maxSessions+1:]...)
	}
	s.data.Sessions = append(pruned, &SessionRecord{
		TokenHash: tokenHash, ID: p.ID, Username: p.Username, Role: p.Role, Bootstrap: p.Bootstrap,
		BootstrapHash: p.BootstrapHash, CreatedAt: now, ExpiresAt: expiresAt,
	})
	s.dirty = true
}

// SessionByHash returns the stored session for a cookie token hash, deleting it
// when expired.
func (s *Store) SessionByHash(hash string, now int64) (*SessionRecord, bool) {
	s.mu.RLock()
	for _, sess := range s.data.Sessions {
		if sess == nil || sess.TokenHash != hash {
			continue
		}
		if sess.ExpiresAt > now {
			cp := *sess
			s.mu.RUnlock()
			return &cp, true
		}
		break
	}
	s.mu.RUnlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sess := range s.data.Sessions {
		if sess == nil || sess.TokenHash != hash {
			continue
		}
		if sess.ExpiresAt <= now {
			s.data.Sessions = append(s.data.Sessions[:i], s.data.Sessions[i+1:]...)
			s.dirty = true
			return nil, false
		}
		cp := *sess
		return &cp, true
	}
	return nil, false
}

func (s *Store) DeleteSessionByHash(hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sess := range s.data.Sessions {
		if sess != nil && sess.TokenHash == hash {
			s.data.Sessions = append(s.data.Sessions[:i], s.data.Sessions[i+1:]...)
			s.dirty = true
			return true
		}
	}
	return false
}

// removeAccountSessionsLocked drops every persisted session belonging to one
// stored account. Caller must hold s.mu.
func (s *Store) removeAccountSessionsLocked(accountID string) {
	if accountID == "" || len(s.data.Sessions) == 0 {
		return
	}
	kept := s.data.Sessions[:0]
	for _, sess := range s.data.Sessions {
		if sess == nil {
			continue
		}
		if sess.ID == accountID && !sess.Bootstrap {
			continue
		}
		kept = append(kept, sess)
	}
	if len(kept) != len(s.data.Sessions) {
		s.dirty = true
	}
	s.data.Sessions = kept
}

// AccountsList copies for API serialization, without secrets.
func (s *Store) AccountsList() []*Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Account, 0, len(s.data.Accounts))
	for _, a := range s.data.Accounts {
		if a == nil {
			continue
		}
		cp := *a
		cp.Salt, cp.PassHash = "", ""
		out = append(out, &cp)
	}
	return out
}

func (s *Store) DeleteAccount(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.data.Accounts {
		if a.ID == id {
			s.data.Accounts = append(s.data.Accounts[:i], s.data.Accounts[i+1:]...)
			s.removeAccountSessionsLocked(id)
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) SetAccountEnabled(id string, enabled bool) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.data.Accounts {
		if a.ID == id {
			a.Enabled = enabled
			if !enabled {
				s.removeAccountSessionsLocked(id)
			}
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) SetAccountRole(id, role string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.data.Accounts {
		if a.ID == id && validRole(role) {
			a.Role = role
			s.dirty = true
			return true
		}
	}
	return false
}

// UpgradeAccountPassword rehashes a legacy/weak account password after a
// successful login without revoking existing sessions.
func (s *Store) UpgradeAccountPassword(id, password string) bool {
	if len(password) < 8 || len(password) > 1024 {
		return false
	}
	salt, err := randomToken("", 16)
	if err != nil {
		return false
	}
	saltBytes, err := hex.DecodeString(salt)
	if err != nil {
		return false
	}
	passHash := hex.EncodeToString(pbkdf2SHA256([]byte(password), saltBytes, pbkdf2Iterations, 32))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.data.Accounts {
		if a.ID == id {
			if a.KDF == accountKDFPBKDF2 && a.Iterations >= pbkdf2Iterations {
				return false
			}
			a.Salt, a.PassHash = salt, passHash
			a.Iterations, a.KDF = pbkdf2Iterations, accountKDFPBKDF2
			s.dirty = true
			return true
		}
	}
	return false
}

func (s *Store) SetAccountPassword(id, password string) bool {
	if len(password) < 8 || len(password) > 1024 {
		return false
	}
	salt, err := randomToken("", 16)
	if err != nil {
		return false
	}
	saltBytes, err := hex.DecodeString(salt)
	if err != nil {
		return false
	}
	passHash := hex.EncodeToString(pbkdf2SHA256([]byte(password), saltBytes, pbkdf2Iterations, 32))
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.data.Accounts {
		if a.ID == id {
			a.Salt = salt
			a.PassHash = passHash
			a.Iterations = pbkdf2Iterations
			a.KDF = accountKDFPBKDF2
			s.removeAccountSessionsLocked(id)
			s.dirty = true
			return true
		}
	}
	return false
}

// ---------- Outcome recording ----------

const maxCooldownSec = 24 * 60 * 60 // never pause a key longer than a day

// nextUnavailableProbe computes the next availability-probe time for a key
// that has been unavailable since downSince (unix seconds). The backoff
// expands over time:
//
//	0-2m: every 30s
//	2-17m: every 1m
//	17m-2h17m: every 30m
//	2h17m-6h17m: every 1h
//	6h17m-1d: every 6h
//	1d-3d: daily
//	3d-7d: wait until the one-week mark
//	7d-7d+1h: every 10m
//	>=7d+1h: every 3 days, plus an exact check at 30 days + 5 minutes
func nextUnavailableProbe(downSince, now int64) int64 {
	if downSince <= 0 {
		return 0
	}
	if now < downSince {
		now = downSince
	}
	const (
		m = int64(60)
		h = 60 * m
		d = 24 * h
	)
	elapsed := now - downSince
	var interval, phaseEnd int64
	switch {
	case elapsed < 2*m:
		interval, phaseEnd = 30, downSince+2*m
	case elapsed < 17*m:
		interval, phaseEnd = m, downSince+17*m
	case elapsed < 2*h+17*m:
		interval, phaseEnd = 30*m, downSince+2*h+17*m
	case elapsed < 6*h+17*m:
		interval, phaseEnd = h, downSince+6*h+17*m
	case elapsed < d:
		interval, phaseEnd = 6*h, downSince+d
	case elapsed < 3*d:
		interval, phaseEnd = d, downSince+3*d
	case elapsed < 7*d:
		return downSince + 7*d
	case elapsed < 7*d+h:
		interval, phaseEnd = 10*m, downSince+7*d+h
	default:
		interval = 3 * d
	}
	next := now + interval
	if phaseEnd > 0 && next > phaseEnd {
		next = phaseEnd
	}
	if special := downSince + 30*d + 5*m; special > now && special < next {
		next = special
	}
	return next
}

func (s *Store) DeferProbe(id string, until int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID == id {
			if k.NextProbe < until {
				k.NextProbe = until
				s.dirty = true
			}
			return
		}
	}
}

// classify maps an upstream failure to a stored status + cooldown seconds.
// retryAfterSec should come from Retry-After or a body hint (rateLimitWaitSec).
func classify(status int, bodySnippet string, retryAfterSec int64) (string, int64, bool) {
	lb := strings.ToLower(bodySnippet)
	rateCooldown := func() int64 {
		cd := retryAfterSec
		if cd <= 0 {
			cd = 60
		}
		if cd > maxCooldownSec {
			cd = maxCooldownSec
		}
		return cd
	}
	switch {
	case status == 401 || status == 403:
		return "invalid", 0, true
	case status == 429:
		return "rate_limited", rateCooldown(), true
	case status == 402:
		return "exhausted", 300, true
	case status == 404:
		return "error", 0, true
	case status >= 500:
		return "error", 30, true
	case strings.Contains(lb, "quota") || strings.Contains(lb, "insufficient") ||
		strings.Contains(lb, "exhausted") || strings.Contains(lb, "billing"):
		return "exhausted", 180, true
	case strings.Contains(lb, "rate limit") || strings.Contains(lb, "too many requests"):
		return "rate_limited", rateCooldown(), true
	}
	return "error", 0, status >= 500
}

// NoteRateLimit pauses a key after a rate-limit response seen outside the
// normal routing path (e.g. model verification): status rate_limited with a
// cooldown so routing skips it until the limit expires.
func (s *Store) NoteRateLimit(id string, cooldownSec int64, errMsg string) {
	if cooldownSec <= 0 {
		cooldownSec = 60
	}
	if cooldownSec > maxCooldownSec {
		cooldownSec = maxCooldownSec
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		now := time.Now().Unix()
		k.Status = "rate_limited"
		k.CooldownUntil = now + cooldownSec
		if k.DownSince == 0 {
			k.DownSince = now
		}
		k.NextProbe = nextUnavailableProbe(k.DownSince, now)
		if k.CooldownUntil > k.NextProbe {
			k.NextProbe = k.CooldownUntil
		}
		if errMsg != "" {
			k.LastError = truncate(s.redactKeyErrorLocked(k, errMsg), 200)
		}
		s.dirty = true
		return
	}
}

// NoteVerifyOK marks a key healthy again after a successful verification
// request (clears rate-limit cooldown/error left by an earlier 429).
func (s *Store) NoteVerifyOK(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		if k.Status != "ok" || k.CooldownUntil != 0 || k.DownSince != 0 || k.NextProbe != 0 || k.LastError != "" || k.Failures != 0 {
			markShortRecovery(k, time.Now().Unix())
			k.Status = "ok"
			k.CooldownUntil = 0
			k.DownSince = 0
			k.NextProbe = 0
			k.LastError = ""
			k.Failures = 0
			s.dirty = true
		}
		return
	}
}

// retrySlowTPS is the throughput sentinel for a key+model that answered with
// a "please retry" hint (e.g. "every provider is rate limiting this model.
// please retry"). It sorts below every measured value and below unknown (0),
// so the model is picked only when no other provider offers it, until a real
// completion records a measured throughput again.
const retrySlowTPS = -1.0

// RecordModelRetry handles a model-level retry-later response: the model stays
// "ok" (exposed and routable — it exists, it's just busy upstream) while its
// throughput is pinned to retrySlowTPS so other providers are preferred.
func (s *Store) RecordModelRetry(id, rawModel string) {
	s.RecordModelCheck(id, rawModel, "ok", "")
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		if k.ModelTPS == nil {
			k.ModelTPS = map[string]float64{}
		}
		k.ModelTPS[rawModel] = retrySlowTPS
		s.dirty = true
		return
	}
}

// RecordBenchmark stores a successful local speed benchmark for one provider
// + model and feeds its throughput into provider ranking (clearing retry
// sentinels). The result is propagated to every key of that provider serving
// the model so speed is tracked per provider, not per key.
func (s *Store) RecordBenchmark(id, rawModel string, ttftMS int64, tps float64) {
	if rawModel == "" || tps <= 0 {
		return
	}
	tps = math.Round(tps*10) / 10
	canon := CanonicalModel(rawModel)
	br := BenchResult{TTFTMS: ttftMS, TPS: tps, At: time.Now().Unix()}
	s.mu.Lock()
	defer s.mu.Unlock()
	provider := ""
	for _, k := range s.data.Upstream {
		if k.ID == id {
			provider = k.Provider
			break
		}
	}
	if provider == "" {
		return
	}
	for _, k := range s.data.Upstream {
		if k.Provider != provider {
			continue
		}
		var matched []string
		for _, raw := range k.Models {
			if raw == rawModel || (canon != "" && CanonicalModel(raw) == canon) {
				matched = append(matched, raw)
			}
		}
		if len(matched) == 0 && k.ID == id {
			matched = append(matched, rawModel)
		}
		if len(matched) == 0 {
			continue
		}
		if k.ModelBench == nil {
			k.ModelBench = map[string]BenchResult{}
		}
		if k.ModelTPS == nil {
			k.ModelTPS = map[string]float64{}
		}
		for _, raw := range matched {
			k.ModelBench[raw] = br
			k.ModelTPS[raw] = tps
		}
		s.dirty = true
	}
}

// RecordThroughput updates the measured tokens/sec (EWMA) for one key+raw
// model from a successful completion. Tiny completions or near-instant
// responses are ignored so probes and cached replies don't skew the estimate.
func (s *Store) RecordThroughput(id, rawModel string, compTokens, latencyMS int64) {
	if rawModel == "" || compTokens < 3 || latencyMS < 20 {
		return
	}
	tps := float64(compTokens) * 1000 / float64(latencyMS)
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		if k.ModelTPS == nil {
			k.ModelTPS = map[string]float64{}
		}
		if prev := k.ModelTPS[rawModel]; prev > 0 {
			tps = 0.3*tps + 0.7*prev // EWMA smooths noisy single measurements
		}
		k.ModelTPS[rawModel] = math.Round(tps*10) / 10
		s.dirty = true
		return
	}
}

// resolvedModels returns raw model ids of one key that already have a current
// resolution: a recent "ok" check or an "unavailable" (per-model rejection).
// Used to resume interrupted verification without re-testing handled models.
func (s *Store) resolvedModels(id string, now int64) map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := map[string]bool{}
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		for raw, c := range k.ModelChecks {
			if c.Status == "unavailable" || (c.Status == "ok" && c.CheckedAt >= now-modelVerifiedWindowSeconds) {
				out[raw] = true
			}
		}
		return out
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) > 4096 {
		s = s[:4096]
	}
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// redactSecrets scrubs a provider secret (and its common JSON-escaped form)
// from text before it is stored or returned to a client.
func redactSecrets(s, secret string) string {
	if s == "" || secret == "" {
		return s
	}
	s = strings.ReplaceAll(s, secret, "[redacted]")
	if b, err := json.Marshal(secret); err == nil {
		if esc := strings.Trim(string(b), "\""); esc != secret && esc != "" {
			s = strings.ReplaceAll(s, esc, "[redacted]")
		}
	}
	return s
}

func redactSecretBytes(b []byte, secret string) []byte {
	if len(b) == 0 || secret == "" || !bytes.Contains(b, []byte(secret)) {
		return b
	}
	return []byte(redactSecrets(string(b), secret))
}

func dropNilPointers[T any](items *[]*T) bool {
	in := *items
	kept := in[:0]
	for _, it := range in {
		if it != nil {
			kept = append(kept, it)
		}
	}
	if len(kept) == len(in) {
		return false
	}
	if len(kept) == 0 {
		*items = nil
	} else {
		*items = kept
	}
	return true
}

// markShortRecovery records a short (<10m) outage so resumeUnverified does not
// restart full model verification right after the key recovers.
func markShortRecovery(k *UpstreamKey, now int64) {
	if k.DownSince <= 0 {
		return
	}
	if now-k.DownSince < 10*60 {
		k.SkipVerifyUntil = now + 10*60
	} else if k.SkipVerifyUntil <= now {
		k.SkipVerifyUntil = 0
	}
}

// redactKeyErrorLocked removes a provider secret if an upstream error echoes
// it, before storing or exposing LastError/ModelCheck errors.
func (s *Store) redactKeyErrorLocked(k *UpstreamKey, msg string) string {
	if k == nil || msg == "" {
		return msg
	}
	return redactSecrets(msg, s.decrypt(k))
}

// RecordProbe stores the outcome of a GET /models probe for one key.
func (s *Store) RecordProbe(id string, models []string, latencyMS int64, failStatus string, cooldownSec int64, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		now := time.Now().Unix()
		k.LastChecked = now
		k.LatencyMS = latencyMS
		if failStatus == "" {
			markShortRecovery(k, now)
			k.Status = "ok"
			k.Failures = 0
			k.CooldownUntil = 0
			k.DownSince = 0
			k.NextProbe = 0
			k.LastError = ""
			if models != nil {
				k.Models = models
				keep := make(map[string]bool, len(models))
				for _, m := range models {
					keep[m] = true
				}
				for raw := range k.ModelChecks {
					if !keep[raw] {
						delete(k.ModelChecks, raw)
					}
				}
				for raw := range k.ModelTPS {
					if !keep[raw] {
						delete(k.ModelTPS, raw)
					}
				}
				for raw := range k.ModelBench {
					if !keep[raw] {
						delete(k.ModelBench, raw)
					}
				}
			}
			s.indexStale = true
		} else {
			k.Status = failStatus
			k.LastError = truncate(s.redactKeyErrorLocked(k, errMsg), 200)
			if cooldownSec > 0 {
				k.CooldownUntil = now + cooldownSec
			}
			if k.DownSince == 0 {
				k.DownSince = now
			}
			k.NextProbe = nextUnavailableProbe(k.DownSince, now)
			if k.CooldownUntil > k.NextProbe {
				k.NextProbe = k.CooldownUntil
			}
		}
		s.dirty = true
		return
	}
}

// RecordAttempt updates a key after one upstream try. Tokens are added only on success.
func (s *Store) RecordAttempt(id string, ok bool, failStatus string, cooldownSec int64, latencyMS, tokens int64, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		k.RequestsUsed++
		k.LatencyMS = latencyMS
		now := time.Now().Unix()
		if ok {
			markShortRecovery(k, now)
			k.Successes++
			k.Failures = 0
			k.TokensUsed += tokens
			if k.Status != "ok" {
				k.Status = "ok"
			}
			k.CooldownUntil = 0
			k.DownSince = 0
			k.NextProbe = 0
			k.LastError = ""
		} else {
			k.Failures++
			k.Status = failStatus
			if cooldownSec > 0 {
				k.CooldownUntil = now + cooldownSec
				if k.Failures >= 3 && cooldownSec < 60 {
					k.CooldownUntil = now + 60
				}
			}
			if k.DownSince == 0 {
				k.DownSince = now
			}
			k.NextProbe = nextUnavailableProbe(k.DownSince, now)
			if k.CooldownUntil > k.NextProbe {
				k.NextProbe = k.CooldownUntil
			}
			if errMsg != "" {
				k.LastError = truncate(s.redactKeyErrorLocked(k, errMsg), 200)
			}
		}
		s.dirty = true
		return
	}
}

// RecordModelCheck stores the access outcome for one raw model id on one key.
// Repeated identical non-ok outcomes are ignored so polling does not dirty
// the store; ok outcomes always refresh CheckedAt (see window rule above).
func (s *Store) RecordModelCheck(id, rawModel, status, errMsg string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, k := range s.data.Upstream {
		if k.ID != id {
			continue
		}
		if k.ModelChecks == nil {
			k.ModelChecks = map[string]ModelCheck{}
		}
		now := time.Now().Unix()
		errStr := truncate(s.redactKeyErrorLocked(k, errMsg), 200)
		prev, existed := k.ModelChecks[rawModel]
		// Identical non-ok outcomes are deduped; ok outcomes always refresh
		// CheckedAt so repeated successes keep the model inside the window.
		if existed && prev.Status == status && prev.Error == errStr && status != "ok" {
			return true
		}
		wasRecentOK := existed && prev.Status == "ok" && prev.CheckedAt >= now-modelVerifiedWindowSeconds
		entry := ModelCheck{Status: status, CheckedAt: now}
		if errStr != "" {
			entry.Error = errStr
		}
		k.ModelChecks[rawModel] = entry
		s.dirty = true
		if status != "ok" || !wasRecentOK {
			s.indexStale = true // eligibility or best raw variant may have changed
		}
		return true
	}
	return false
}

func (s *Store) RecordEvent(ev *Event, routerID string, totalTokens int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ev.TotalTokens = totalTokens
	ev.Model = truncate(ev.Model, 256)
	ev.ActualModel = truncate(ev.ActualModel, 256)
	ev.Provider = truncate(ev.Provider, 128)
	ev.UpstreamID = truncate(ev.UpstreamID, 128)
	ev.RouterID = truncate(ev.RouterID, 128)
	ev.Status = truncate(ev.Status, 32)
	s.data.Events = append(s.data.Events, ev)
	sz := eventJSONSize(ev)
	s.eventSizes = append(s.eventSizes, sz)
	s.eventBytes += sz
	s.trimEventsLocked()
	if routerID != "" {
		for _, rk := range s.data.Routers {
			if rk.ID == routerID {
				// RequestsUsed is reserved atomically during authentication.
				rk.TokensUsed += totalTokens
				break
			}
		}
	}
	s.dirty = true
}

// EventsList returns stored request events newest-first (metadata only).
func (s *Store) EventsList() []*Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Event, 0, len(s.data.Events))
	for i := len(s.data.Events) - 1; i >= 0; i-- {
		if s.data.Events[i] == nil {
			continue
		}
		cp := *s.data.Events[i]
		out = append(out, &cp)
	}
	return out
}

// ---------- Canonical model handling ----------

// routerAliasBases are generic meta-router names some gateways expose
// ("openrouter/free" = OpenRouter's free-models router, "kilo-auto/free" =
// Kilo's free pool, "vaaya/free" = Vaaya's free fallback, "openrouter/auto",
// "openrouter/fusion", …). They are provider-specific routing aliases, not a
// model: the namespace is kept so they don't all collapse into one fake model.
var routerAliasBases = map[string]bool{
	"free": true, "auto": true, "auto-beta": true, "auto-code": true,
	"fusion": true, "pareto-code": true, "balanced": true,
}

// routerAliasOwners maps a gateway router-alias namespace to the provider that
// owns it. Gateways mirror each other's aliases (e.g. Kilo Code also lists
// OpenRouter's "openrouter/free"), but those pseudo-models belong to their
// namespace owner, so only the owner's keys may serve them.
var routerAliasOwners = map[string]string{
	"openrouter": "openrouter",
	"kilo-auto":  "kilocode",
	"vaaya":      "vaaya",
}

// routerAliasOwnerForCanonical returns the owning provider ID when canon is a
// gateway router-alias canonical name ("openrouter-free", "kilo-auto-free",
// "vaaya-free" etc.).
func routerAliasOwnerForCanonical(canon string) (string, bool) {
	for ns, owner := range routerAliasOwners {
		if base, ok := strings.CutPrefix(canon, ns+"-"); ok && routerAliasBases[base] {
			return owner, true
		}
	}
	return "", false
}

// modelVendorPrefixes are vendor/brand names prepended with a hyphen by
// gateways that mirror provider/namespace ids (e.g. Inferbase's
// "zai-glm-5-3-flash", "openai-gpt-oss-20b", "google-gemma-4-31b-it").
// Stripping these folds them onto the same canonical name as slash-prefixed or
// unprefixed ids. Model families that start with their own brand (deepseek-,
// qwen-, minimax-, mistral-) are intentionally absent.
var modelVendorPrefixes = []string{
	"openai-", "anthropic-", "google-", "meta-", "microsoft-", "nvidia-",
	"zai-", "z-ai-", "zhipu-", "zhipuai-", "xai-", "x-ai-", "moonshotai-",
	"moonshot-", "xiaomi-", "stepfun-", "liquid-", "particle-ai-",
	"prime-intellect-", "thinkingmachines-", "inclusionai-", "nex-agi-",
	"bytedance-", "baidu-", "tencent-", "alibaba-", "mistralai-",
	"deepseek-ai-", "cohere-", "perplexity-", "amazon-",
}

// CanonicalModel folds provider-native ids onto one name so the same model
// offered by several providers groups together. Rules, in order:
//   - lower-case; drop our "(2/3)" suffix and any ":variant" suffix (:free, :nitro, …)
//   - drop any leading provider namespace (base name after the last "/"):
//     "stepfun/step-5", "particle-ai/particle-1", "crowllm/solar-mini4",
//     "models/gemini-…", "~anthropic/claude-…", "deepseek/deepseek-v4.1-flash"
//     — except for gateway router aliases (routerAliasBases), whose namespace
//     is kept folded into the name: "kilo-auto/free" -> "kilo-auto-free"
//   - strip a leading hyphenated vendor namespace ("zai-glm-5-3-flash" ->
//     "glm-5-3-flash", "openai-gpt-oss-20b" -> "gpt-oss-20b")
//   - fold separators: "_", "." and spaces become "-", runs collapse
//   - drop trailing "-free" / "-preview" variant markers (not for router aliases)
//
// e.g. "step-5-preview:free" ≡ "stepfun/step-5" -> "step-5";
// "muse-ember-1.1" ≡ "muse-ember-1-1" -> "muse-ember-1-1";
// "glm-5.3-flash-free" ≡ "z-ai/glm-5.3-flash:free" -> "glm-5-3-flash".
func CanonicalModel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	// Strip our own " (2/3)" availability suffix, not arbitrary parentheticals.
	if i := strings.LastIndex(s, " ("); i > 0 && strings.HasSuffix(s, ")") {
		inner := s[i+2 : len(s)-1]
		if slash := strings.IndexByte(inner, '/'); slash > 0 && allDigits(inner[:slash]) && allDigits(inner[slash+1:]) {
			s = s[:i]
		}
	}
	if i := strings.Index(s, ":"); i > 0 { // ":free", ":nitro", ...
		s = s[:i]
	}
	keepNamespace := false
	if i := strings.LastIndex(s, "/"); i >= 0 && i+1 < len(s) {
		base := s[i+1:]
		if routerAliasBases[base] {
			s = s[:i] + "-" + base // "openrouter/free" -> "openrouter-free"
			keepNamespace = true
		} else {
			s = base // any provider namespace prefix
		}
	}
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if r == '_' || r == '.' || r == ' ' || r == '\t' || r == '-' {
			if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
			continue
		}
		b.WriteRune(r)
		lastDash = false
	}
	s = strings.TrimRight(b.String(), "-")
	if !keepNamespace {
		for _, p := range modelVendorPrefixes {
			if strings.HasPrefix(s, p) && len(s) > len(p) {
				s = s[len(p):]
				break
			}
		}
		for {
			trimmed := false
			for _, suf := range []string{"-preview", "-free"} {
				if strings.HasSuffix(s, suf) && len(s) > len(suf) {
					s = strings.TrimRight(strings.TrimSuffix(s, suf), "-")
					trimmed = true
				}
			}
			if !trimmed {
				break
			}
		}
	}
	if s == "" {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return s
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isAutoModel(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "model-router" || s == "model router" || s == "auto"
}

// isFreeAutoModel matches requests for the virtual model-router-free model:
// like model-router, but it only considers free models (free-named canonical
// models such as openrouter-free, kilo-auto-free, vaaya-free).
func isFreeAutoModel(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "model-router-free" || s == "model router free" || s == "auto-free"
}

// isUncensoredAutoModel matches requests for the virtual model-router-uncensored
// model: like model-router, but it only considers models whose canonical name
// contains "uncensored" or "heretic".
func isUncensoredAutoModel(raw string) bool {
	s := strings.ToLower(strings.TrimSpace(raw))
	return s == "model-router-uncensored" || s == "model router uncensored" || s == "auto-uncensored"
}

// autoModelName maps an auto-model request to the virtual name echoed in
// responses and recorded events; "" for ordinary named models.
func autoModelName(raw string) string {
	if isFreeAutoModel(raw) {
		return "model-router-free"
	}
	if isUncensoredAutoModel(raw) {
		return "model-router-uncensored"
	}
	if isAutoModel(raw) {
		return "model-router"
	}
	return ""
}

// isAutoAliasModel reports whether canon is a provider's raw generic "auto"
// router (e.g. Inferbase's model id "auto"). It is kept in the internal index
// for the virtual model-router auto pool but hidden from the catalog/Models UI
// so it never appears as a separate named model.
func isAutoAliasModel(canon string) bool { return canon == "auto" }

// isFreeModel reports whether a canonical model name contains "free". Such
// entries are gateway free-tier routers/aliases, not ordinary models: they are
// hidden from the catalog and reached through the virtual model-router-free.
func isFreeModel(canon string) bool { return strings.Contains(canon, "free") }

// isUncensoredModel reports whether a canonical model name contains
// "uncensored" or "heretic"; those models back model-router-uncensored.
func isUncensoredModel(canon string) bool {
	return strings.Contains(canon, "uncensored") || strings.Contains(canon, "heretic")
}

// scoreModel is a name-based quality heuristic used for auto-routing order.
func scoreModel(canon string) int {
	m := canon
	base := 50
	switch {
	case strings.Contains(m, "opus"):
		base = 100
	case strings.Contains(m, "sonnet"):
		base = 95
	case strings.Contains(m, "gpt-5"):
		base = 95
	case strings.Contains(m, "gemini-3"):
		base = 92
	case strings.Contains(m, "gemini-2-5-pro"), strings.Contains(m, "gemini-2-pro"):
		base = 92
	case strings.Contains(m, "o3"), strings.Contains(m, "o4"):
		base = 90
	case strings.Contains(m, "gpt-4-1"):
		base = 90
	case strings.Contains(m, "glm-5"):
		base = 85
	case strings.Contains(m, "gpt-4o"):
		base = 85
	case strings.Contains(m, "grok"):
		base = 82
	case strings.Contains(m, "glm-4-6"), strings.Contains(m, "glm-4-5"):
		base = 80
	case strings.Contains(m, "gemini-2-5-flash"):
		base = 80
	case strings.Contains(m, "deepseek-r1"):
		base = 78
	case strings.Contains(m, "gemini"):
		base = 72
	case strings.Contains(m, "deepseek-v3"), strings.Contains(m, "deepseek-chat"):
		base = 75
	case strings.Contains(m, "qwen3"):
		base = 75
	case strings.Contains(m, "mistral-large"):
		base = 75
	case strings.Contains(m, "llama-4"):
		base = 72
	case strings.Contains(m, "coder"):
		base = 70
	case strings.Contains(m, "llama-3-3-70b"):
		base = 70
	case strings.Contains(m, "-pro"):
		base = 70
	case strings.Contains(m, "haiku"):
		base = 65
	case strings.Contains(m, "qwen2-5"):
		base = 65
	case strings.Contains(m, "llama"):
		base = 55
	case strings.Contains(m, "mistral"):
		base = 55
	}
	if strings.Contains(m, "mini") || strings.Contains(m, "small") || strings.Contains(m, "lite") || strings.Contains(m, "nano") {
		base -= 12
	}
	if strings.Contains(m, "flash") && base < 90 {
		base += 3
	}
	return base
}

// ---------- Model index / availability ----------

// ProviderBench is one provider's local speed benchmark for a model (measured
// once per provider with one available key, not separately for every key).
type ProviderBench struct {
	Provider     string  `json:"provider"`
	ProviderName string  `json:"provider_name"`
	Available    bool    `json:"available"`
	TTFTMS       int64   `json:"ttft_ms,omitempty"`
	TPS          float64 `json:"tps,omitempty"`
	At           int64   `json:"at,omitempty"`
}

type ModelDetail struct {
	Canonical   string          `json:"canonical"`
	DisplayID   string          `json:"display_id"` // "gpt-4o-mini (2/3)"
	Available   int             `json:"available"`
	Total       int             `json:"total"`
	Verified    int             `json:"verified"` // keys whose last access check for this model was ok
	Blocked     int             `json:"blocked"`  // keys whose last access check said unavailable
	Score       int             `json:"score"`
	Providers   []string        `json:"providers"`
	Hidden      bool            `json:"hidden,omitempty"`        // hidden models stay listed (grayed) in the UI only
	BenchTTFTMS int64           `json:"bench_ttft_ms,omitempty"` // fastest measured time to first token (ms)
	BenchTPS    float64         `json:"bench_tps,omitempty"`     // best measured generation tokens/sec
	BenchAt     int64           `json:"bench_at,omitempty"`      // unix time of the benchmark
	Benchmarks  []ProviderBench `json:"benchmarks,omitempty"`    // per provider, fastest first
}

// SetModelHidden hides/unhides a canonical model. Hidden models are removed
// from /v1 models, auto routing, embeddings/responses/playground and stats,
// but still appear (flagged hidden) in ModelsDetailAll for the UI.
func (s *Store) SetModelHidden(canon string, hidden bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if hidden {
		if s.data.HiddenModels == nil {
			s.data.HiddenModels = map[string]bool{}
		}
		s.data.HiddenModels[canon] = true
	} else if s.data.HiddenModels != nil {
		delete(s.data.HiddenModels, canon)
	}
	s.dirty = true
}

func (s *Store) IsModelHidden(canon string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.data.HiddenModels[canon]
}

func (s *Store) rebuildIndexLocked() {
	// Only models successfully verified within the last month are indexed
	// (exposed in the catalog and routable); never-worked or stale pairs are
	// excluded entirely. Several raw ids can share one canonical model on the
	// same key (e.g. "deepseek-v4-flash" and "deepseek-v4-flash:free"): keep
	// one, preferring a :free variant, then the provider's order.
	type pick struct {
		raw  string
		rank int
	}
	now := time.Now().Unix()
	best := map[string]map[string]pick{} // canonical -> keyID -> chosen raw
	for _, k := range s.data.Upstream {
		if !k.Enabled {
			continue
		}
		for _, raw := range k.Models {
			if !recentOKCheck(k, raw, now) {
				continue
			}
			c := CanonicalModel(raw)
			if c == "" {
				continue
			}
			if owner, ok := routerAliasOwnerForCanonical(c); ok && owner != k.Provider {
				continue // mirrored alias from a non-owning gateway
			}
			rank := 0
			if best[c] == nil {
				best[c] = map[string]pick{}
			}
			prev, exists := best[c][k.ID]
			if !exists {
				best[c][k.ID] = pick{raw: raw, rank: rank}
				continue
			}
			if rank < prev.rank {
				best[c][k.ID] = pick{raw: raw, rank: rank}
			} else if rank == prev.rank && !strings.Contains(prev.raw, ":free") && strings.Contains(raw, ":free") {
				best[c][k.ID] = pick{raw: raw, rank: rank}
			}
		}
	}
	idx := map[string][]candidate{}
	for canon, byKey := range best {
		cands := make([]candidate, 0, len(byKey))
		for _, k := range s.data.Upstream { // insertion order for tie-breaking
			if p, ok := byKey[k.ID]; ok && k.Enabled {
				cands = append(cands, candidate{ID: k.ID, Raw: p.raw})
			}
		}
		idx[canon] = cands
	}
	s.index = idx
	s.indexStale = false
}

// ModelsDetail lists every exposed (non-hidden, non-free) canonical model with
// its (available/total) key counts. Used by /v1/models, routing and stats.
func (s *Store) ModelsDetail() []ModelDetail {
	return s.modelsDetail(false, false, false, false)
}

// ModelsDetailAll also includes user-hidden models flagged Hidden (for the
// Models page, which grays them out and offers unhide).
func (s *Store) ModelsDetailAll() []ModelDetail {
	return s.modelsDetail(true, false, false, false)
}

// FreeModelsDetail lists the free-named canonical models (hidden from the
// ordinary catalog) that back the virtual model-router-free auto model.
func (s *Store) FreeModelsDetail() []ModelDetail {
	return s.modelsDetail(false, true, false, false)
}

// UncensoredModelsDetail lists canonical models whose name contains
// "uncensored" or "heretic" for the virtual model-router-uncensored auto model.
func (s *Store) UncensoredModelsDetail() []ModelDetail {
	return s.modelsDetail(false, false, true, false)
}

// AutoAliasModelsDetail returns the hidden provider "auto" router model for
// the ordinary model-router auto pool only (never listed as a model).
func (s *Store) AutoAliasModelsDetail() []ModelDetail {
	return s.modelsDetail(false, false, false, true)
}

func (s *Store) modelsDetail(includeHidden, freeOnly, uncensoredOnly, autoOnly bool) []ModelDetail {
	s.mu.RLock()
	if s.indexStale {
		s.mu.RUnlock()
		s.mu.Lock()
		if s.indexStale {
			s.rebuildIndexLocked()
		}
		s.mu.Unlock()
		s.mu.RLock()
	}
	defer s.mu.RUnlock()
	now := time.Now().Unix()
	byID := map[string]*UpstreamKey{}
	for _, k := range s.data.Upstream {
		byID[k.ID] = k
	}
	out := make([]ModelDetail, 0, len(s.index))
	for canon, cands := range s.index {
		switch {
		case autoOnly:
			if !isAutoAliasModel(canon) {
				continue
			}
		case freeOnly:
			if !isFreeModel(canon) {
				continue
			}
		case uncensoredOnly:
			if !isUncensoredModel(canon) {
				continue
			}
		default:
			if isFreeModel(canon) || isAutoAliasModel(canon) {
				continue
			}
		}
		hidden := s.data.HiddenModels[canon]
		if hidden && !includeHidden {
			continue
		}
		avail, verified, blocked := 0, 0, 0
		provSet := map[string]bool{}
		type provBenchAgg struct {
			entry ProviderBench
			bench BenchResult
		}
		byProvider := map[string]*provBenchAgg{}
		for _, c := range cands {
			k := byID[c.ID]
			if k == nil {
				continue
			}
			if !recentOKCheck(k, c.Raw, now) {
				continue // index is rebuilt lazily; never expose stale/unverified pairs
			}
			provSet[k.Provider] = true
			check := k.ModelChecks[c.Raw]
			switch check.Status {
			case "ok":
				verified++
			case "unavailable":
				blocked++
				continue // confirmed rejected by this key: not available and not routable
			}
			available := keyAvailable(k, now)
			agg := byProvider[k.Provider]
			if agg == nil {
				agg = &provBenchAgg{entry: ProviderBench{Provider: k.Provider, ProviderName: s.providerLocked(k.Provider).Label}}
				byProvider[k.Provider] = agg
			}
			if available {
				avail++
				agg.entry.Available = true
			}
			if br, ok := k.ModelBench[c.Raw]; ok && br.TPS > 0 {
				if agg.bench.At == 0 || br.At > agg.bench.At ||
					(br.At == agg.bench.At && (br.TPS > agg.bench.TPS || (br.TPS == agg.bench.TPS && br.TTFTMS < agg.bench.TTFTMS))) {
					agg.bench = br
				}
			}
		}
		benchList := make([]ProviderBench, 0, len(byProvider))
		var bestBench BenchResult
		for _, agg := range byProvider {
			e := agg.entry
			if agg.bench.At > 0 {
				e.TTFTMS, e.TPS, e.At = agg.bench.TTFTMS, agg.bench.TPS, agg.bench.At
				if bestBench.At == 0 || e.TPS > bestBench.TPS ||
					(e.TPS == bestBench.TPS && (e.TTFTMS < bestBench.TTFTMS || (e.TTFTMS == bestBench.TTFTMS && e.At > bestBench.At))) {
					bestBench = agg.bench
				}
			}
			benchList = append(benchList, e)
		}
		// Fastest benchmarked providers first (Tok/s desc, TTFT asc), then unbenchmarked.
		sort.SliceStable(benchList, func(i, j int) bool {
			bi, bj := benchList[i].At > 0, benchList[j].At > 0
			if bi != bj {
				return bi
			}
			if bi {
				if benchList[i].TPS != benchList[j].TPS {
					return benchList[i].TPS > benchList[j].TPS
				}
				if benchList[i].TTFTMS != benchList[j].TTFTMS {
					return benchList[i].TTFTMS < benchList[j].TTFTMS
				}
			}
			if benchList[i].ProviderName != benchList[j].ProviderName {
				return benchList[i].ProviderName < benchList[j].ProviderName
			}
			return benchList[i].Provider < benchList[j].Provider
		})
		if len(provSet) == 0 {
			continue // all candidates expired or became unverified
		}
		provs := make([]string, 0, len(provSet))
		for p := range provSet {
			provs = append(provs, p)
		}
		sort.Strings(provs)
		bonus := avail * 2 // small robustness bonus, capped so tiers still win
		if bonus > 10 {
			bonus = 10
		}
		out = append(out, ModelDetail{
			Canonical: canon,
			DisplayID: fmt.Sprintf("%s (%d/%d)", canon, avail, len(cands)),
			Available: avail, Total: len(cands), Verified: verified, Blocked: blocked,
			Score: scoreModel(canon) + bonus, Providers: provs, Hidden: hidden,
			BenchTTFTMS: bestBench.TTFTMS, BenchTPS: bestBench.TPS, BenchAt: bestBench.At,
			Benchmarks: benchList,
		})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Available != out[j].Available {
			return out[i].Available > out[j].Available
		}
		return out[i].Canonical < out[j].Canonical
	})
	return out
}

// keyTryable is like keyAvailable but keeps unknown/error keys optimistic so a
// real request can still teach us their state.
func keyTryable(k *UpstreamKey, now int64) bool {
	return k.Enabled && !localLimitExceeded(k) && k.Status != "invalid" && k.CooldownUntil <= now
}

func snapAvailable(snap UpstreamSnap, now int64) bool {
	if !snap.Enabled || snap.DownSince != 0 {
		return false
	}
	if snap.RequestLimit > 0 && snap.RequestsUsed >= snap.RequestLimit {
		return false
	}
	if snap.TokenLimit > 0 && snap.TokensUsed >= snap.TokenLimit {
		return false
	}
	return snap.Status != "invalid" && snap.CooldownUntil <= now
}

type Attempt struct {
	Snap      UpstreamSnap
	RawModel  string
	Canonical string
	TPS       float64 // measured completion tokens/sec for this key+model (0 = unknown)
}

// CandidatesFor returns ranked snapshots for an ordinary canonical model.
// Hidden and free-named models are not routable by name (free ones only via
// the virtual model-router-free, see FreeCandidatesFor). Tier 0 = available
// now, tier 1 = optimistic (unknown/error). Within a tier the highest measured
// tokens/sec wins when known (unknown = 0 sorts last), then fewest failures,
// least used, lowest latency, then insertion order.
func (s *Store) CandidatesFor(canon string) []Attempt {
	return s.candidatesFor(canon, false, false, false)
}

// FreeCandidatesFor is CandidatesFor for the free-named canonical models used
// by model-router-free.
func (s *Store) FreeCandidatesFor(canon string) []Attempt {
	return s.candidatesFor(canon, true, false, false)
}

// UncensoredCandidatesFor is CandidatesFor for models containing "uncensored"
// or "heretic", used by model-router-uncensored.
func (s *Store) UncensoredCandidatesFor(canon string) []Attempt {
	if !isUncensoredModel(canon) {
		return nil
	}
	return s.candidatesFor(canon, isFreeModel(canon), false, false)
}

// BenchProviderCandidatesFor returns benchmark candidates grouped by
// provider: every provider with a recently verified enabled key for the model
// is measured once, trying its keys in preference order (available/idle first,
// cooling keys as fallback) until one succeeds.
func (s *Store) BenchProviderCandidatesFor(canon string) [][]Attempt {
	all := s.candidatesFor(canon, isFreeModel(canon), true, true)
	order := make([]string, 0, len(all))
	groups := make(map[string][]Attempt, len(all))
	for _, a := range all {
		p := a.Snap.Provider
		if _, ok := groups[p]; !ok {
			order = append(order, p)
		}
		groups[p] = append(groups[p], a)
	}
	out := make([][]Attempt, 0, len(order))
	for _, p := range order {
		out = append(out, groups[p])
	}
	return out
}

func (s *Store) candidatesFor(canon string, free, allowHidden bool, includeCooling bool) []Attempt {
	s.mu.RLock()
	if s.indexStale {
		s.mu.RUnlock()
		s.mu.Lock()
		if s.indexStale {
			s.rebuildIndexLocked()
		}
		s.mu.Unlock()
		s.mu.RLock()
	}
	defer s.mu.RUnlock()
	if (!allowHidden && s.data.HiddenModels[canon]) || isFreeModel(canon) != free {
		return nil
	}
	now := time.Now().Unix()
	cands := s.index[canon]
	byID := map[string]*UpstreamKey{}
	for _, k := range s.data.Upstream {
		byID[k.ID] = k
	}
	var out []Attempt
	var tiers []int
	keyActive, _ := s.activeCounts()
	for _, c := range cands {
		k := byID[c.ID]
		if k == nil || !k.Enabled || localLimitExceeded(k) || k.Status == "invalid" {
			continue
		}
		if !includeCooling && k.CooldownUntil > now {
			continue
		}
		if !recentOKCheck(k, c.Raw, now) {
			continue // only recently verified models are routable
		}
		snap := s.snapLocked(k)
		tier := 1
		if snapAvailable(snap, now) {
			tier = 0
		}
		out = append(out, Attempt{Snap: snap, RawModel: c.Raw, Canonical: canon, TPS: k.ModelTPS[c.Raw]})
		tiers = append(tiers, tier)
	}
	idx := make([]int, len(out))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(i, j int) bool {
		a, b := out[idx[i]], out[idx[j]]
		if tiers[idx[i]] != tiers[idx[j]] {
			return tiers[idx[i]] < tiers[idx[j]]
		}
		ai, bi := keyActive[a.Snap.ID], keyActive[b.Snap.ID]
		if ai != bi {
			return ai < bi // spread concurrent traffic across idle keys first
		}
		if a.TPS != b.TPS {
			return a.TPS > b.TPS // fastest measured provider first; unknown (0) last
		}
		if a.Snap.Failures != b.Snap.Failures {
			return a.Snap.Failures < b.Snap.Failures
		}
		if a.Snap.RequestsUsed != b.Snap.RequestsUsed {
			return a.Snap.RequestsUsed < b.Snap.RequestsUsed
		}
		la, lb := a.Snap.LatencyMS, b.Snap.LatencyMS
		if la == 0 {
			la = 1 << 30
		}
		if lb == 0 {
			lb = 1 << 30
		}
		if la != lb {
			return la < lb
		}
		return idx[i] < idx[j]
	})
	ranked := make([]Attempt, len(out))
	for i, j := range idx {
		ranked[i] = out[j]
	}
	return ranked
}

// SystemOneCandidates lists tryable keys whose provider serves System One,
// preferring idle keys so concurrent requests spread across provider keys.
func (s *Store) SystemOneCandidates(requestModel string) []Attempt {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now().Unix()
	keyActive, _ := s.activeCounts()
	var out []Attempt
	for _, k := range s.data.Upstream {
		if !keyTryable(k, now) || !s.providerLocked(k.Provider).SystemOne {
			continue
		}
		out = append(out, Attempt{Snap: s.snapLocked(k), RawModel: requestModel, Canonical: requestModel})
	}
	sort.SliceStable(out, func(i, j int) bool {
		ai, aj := snapAvailable(out[i].Snap, now), snapAvailable(out[j].Snap, now)
		if ai != aj {
			return ai
		}
		li, lj := keyActive[out[i].Snap.ID], keyActive[out[j].Snap.ID]
		if li != lj {
			return li < lj
		}
		if out[i].Snap.Failures != out[j].Snap.Failures {
			return out[i].Snap.Failures < out[j].Snap.Failures
		}
		return out[i].Snap.RequestsUsed < out[j].Snap.RequestsUsed
	})
	if len(out) > 6 {
		out = out[:6]
	}
	return out
}

// ---------- Stats for the dashboard ----------

type DayStat struct {
	Date     string `json:"date"`
	Tokens   int64  `json:"tokens"`
	Requests int64  `json:"requests"`
}

type NameStat struct {
	Name     string `json:"name"`
	Tokens   int64  `json:"tokens"`
	Requests int64  `json:"requests"`
}

type Stats struct {
	TotalTokens      int64      `json:"total_tokens"`
	TotalRequests    int64      `json:"total_requests"`
	PromptTokens     int64      `json:"prompt_tokens"`
	CompletionTokens int64      `json:"completion_tokens"`
	TodayTokens      int64      `json:"today_tokens"`
	TodayRequests    int64      `json:"today_requests"`
	TotalKeys        int        `json:"total_keys"`
	ActiveKeys       int        `json:"active_keys"`
	Errors           int64      `json:"errors"`
	SuccessRate      float64    `json:"success_rate"`
	ModelsExposed    int        `json:"models_exposed"`
	DisplayHost      string     `json:"display_host"`
	Port             string     `json:"port"`
	ByDay            []DayStat  `json:"by_day"`
	ByModel          []NameStat `json:"by_model"`
	ByProvider       []NameStat `json:"by_provider"`
	Recent           []*Event   `json:"recent"`
}

// ResetStats clears request history and resets token/request counters on all
// provider keys and router keys while keeping keys, models, checks and settings.
func (s *Store) ResetStats() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.Events = nil
	s.eventSizes = nil
	s.eventBytes = 0
	for _, k := range s.data.Upstream {
		k.TokensUsed = 0
		k.RequestsUsed = 0
	}
	for _, r := range s.data.Routers {
		r.TokensUsed = 0
		r.RequestsUsed = 0
	}
	s.dirty = true
}

func (s *Store) Stats() Stats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := time.Now()
	todayStart := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, now.Location()).Unix()
	st := Stats{ByDay: []DayStat{}, ByModel: []NameStat{}, ByProvider: []NameStat{}, Recent: []*Event{}}
	dayIdx := map[string]int{}
	for i := 13; i >= 0; i-- {
		key := now.AddDate(0, 0, -i).Format("2006-01-02")
		dayIdx[key] = len(st.ByDay)
		st.ByDay = append(st.ByDay, DayStat{Date: key})
	}
	models := map[string]*NameStat{}
	providers := map[string]*NameStat{}
	seenModels := map[string]bool{}
	for _, k := range s.data.Upstream {
		st.TotalKeys++
		if keyAvailable(k, now.Unix()) {
			st.ActiveKeys++
		}
		if !k.Enabled {
			continue
		}
		for _, raw := range k.Models {
			if !recentOKCheck(k, raw, now.Unix()) {
				continue
			}
			canon := CanonicalModel(raw)
			if owner, ok := routerAliasOwnerForCanonical(canon); ok && owner != k.Provider {
				continue
			}
			if !s.data.HiddenModels[canon] && !isFreeModel(canon) && !isAutoAliasModel(canon) {
				seenModels[canon] = true
			}
		}
	}
	st.ModelsExposed = len(seenModels)
	for _, ev := range s.data.Events {
		if ev == nil {
			continue
		}
		st.TotalRequests++
		if ev.Status != "ok" {
			st.Errors++
		}
		st.TotalTokens += ev.TotalTokens
		st.PromptTokens += ev.PromptTokens
		st.CompletionTokens += ev.CompTokens
		if ev.TS >= todayStart && ev.TS < todayStart+86400 {
			st.TodayRequests++
			st.TodayTokens += ev.TotalTokens
		}
		if di, ok := dayIdx[time.Unix(ev.TS, 0).Format("2006-01-02")]; ok {
			st.ByDay[di].Tokens += ev.TotalTokens
			st.ByDay[di].Requests++
		}
		name := ev.ActualModel
		if name == "" {
			name = ev.Model
		}
		if name == "" {
			name = "?"
		}
		ms := models[name]
		if ms == nil {
			ms = &NameStat{Name: name}
			models[name] = ms
		}
		ms.Tokens += ev.TotalTokens
		ms.Requests++
		if ev.Provider != "" {
			ps := providers[ev.Provider]
			if ps == nil {
				ps = &NameStat{Name: ev.Provider}
				providers[ev.Provider] = ps
			}
			ps.Tokens += ev.TotalTokens
			ps.Requests++
		}
	}
	if st.TotalRequests > 0 {
		st.SuccessRate = float64(st.TotalRequests-st.Errors) * 100 / float64(st.TotalRequests)
	}
	for _, v := range models {
		st.ByModel = append(st.ByModel, *v)
	}
	sort.Slice(st.ByModel, func(i, j int) bool { return st.ByModel[i].Tokens > st.ByModel[j].Tokens })
	if len(st.ByModel) > 10 {
		st.ByModel = st.ByModel[:10]
	}
	for _, v := range providers {
		st.ByProvider = append(st.ByProvider, *v)
	}
	sort.Slice(st.ByProvider, func(i, j int) bool { return st.ByProvider[i].Tokens > st.ByProvider[j].Tokens })
	for i := len(s.data.Events) - 1; i >= 0 && len(st.Recent) < recentEventsLimit; i-- {
		if s.data.Events[i] == nil {
			continue
		}
		cp := *s.data.Events[i]
		st.Recent = append(st.Recent, &cp)
	}
	return st
}

// ---------- List copies for API serialization ----------

func (s *Store) UpstreamList() []*UpstreamKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*UpstreamKey, 0, len(s.data.Upstream))
	for _, k := range s.data.Upstream {
		if k == nil {
			continue
		}
		cp := *k
		cp.SecretLegacy = ""
		cp.SecretEnc = "" // never serialize ciphertext either; UI gets masked only
		cp.Models = append([]string(nil), k.Models...)
		if len(k.ModelChecks) > 0 {
			cp.ModelChecks = make(map[string]ModelCheck, len(k.ModelChecks))
			for raw, mc := range k.ModelChecks {
				cp.ModelChecks[raw] = mc
			}
		}
		if len(k.ModelTPS) > 0 {
			cp.ModelTPS = make(map[string]float64, len(k.ModelTPS))
			for raw, tps := range k.ModelTPS {
				cp.ModelTPS[raw] = tps
			}
		}
		if len(k.ModelBench) > 0 {
			cp.ModelBench = make(map[string]BenchResult, len(k.ModelBench))
			for raw, br := range k.ModelBench {
				cp.ModelBench[raw] = br
			}
		}
		out = append(out, &cp)
	}
	return out
}

func (s *Store) RouterList() []*RouterKey {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*RouterKey, len(s.data.Routers))
	for i, k := range s.data.Routers {
		cp := *k
		cp.KeyHash = ""
		out[i] = &cp
	}
	return out
}
