package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var quota3 atomic.Bool
var rl429 atomic.Int64     // "rl-secret": remaining 429 responses before succeeding
var rlLong429 atomic.Int64 // "rl-long-secret": remaining long-wait 429 responses

func tempStore(t *testing.T) (*Store, string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data.json")
	master := make([]byte, 32)
	for i := range master {
		master[i] = byte(i + 1)
	}
	store, err := LoadStore(path, master)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	return store, path, master
}

// newApp starts the router handler in-process. An empty adminPassword is the
// documented fully-open fallback used only by tests/embedders.
func newApp(t *testing.T, adminPassword string) (*Server, *Store, *httptest.Server) {
	t.Helper()
	store, _, _ := tempStore(t)
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: adminPassword, OpenAdmin: adminPassword == "", AllowOpenV1: true, AllowPrivateUpstreams: true, ProbeTimeout: 5 * time.Second, UpstreamTimeout: 5 * time.Second}, store)
	ts := httptest.NewServer(http.HandlerFunc(srv.route))
	t.Cleanup(ts.Close)
	return srv, store, ts
}

// setup returns a server with an open admin (no bootstrap secret) for tests
// that drive /api/* directly.
func setup(t *testing.T) (*Server, *Store, *httptest.Server) {
	t.Helper()
	return newApp(t, "")
}

func decodeDataFile(t *testing.T, path string) (storeFile, []byte) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open data file: %v", err)
	}
	defer f.Close()
	sf, legacy, err := decodeStoreReader(f, path)
	if err != nil {
		t.Fatalf("decode data file: %v", err)
	}
	if legacy {
		t.Fatalf("data file %s was not rewritten in compressed v2 format", path)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read data file: %v", err)
	}
	return sf, b
}

func doReq(t *testing.T, method, url, body string, headers map[string]string, basicUser, basicPass string) (int, http.Header, string) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if body != "" || isUnsafeMethod(method) {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if basicPass != "" {
		req.SetBasicAuth(basicUser, basicPass)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, resp.Header, string(b)
}

// fakeUpstream is the shared fake provider: behavior is keyed off the Bearer
// secret so tests can exercise failover/invalid/exhausted states without any
// real network. Chat/embeddings/systemone behaviors are added as slices land.
func fakeUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			if strings.HasPrefix(key, "badmodels") || (key == "key3-secret" && quota3.Load()) {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"quota exhausted"}}`))
				return
			}
			if key == "badhint-secret" {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached. You can send your next request in 120 s."}}`))
				return
			}
			models := []string{"gpt-4o-mini"}
			switch key {
			case "badchat-secret":
				models = []string{"gpt-4o-mini", "claude-opus-4"}
			case "key2-secret":
				models = []string{"openai/gpt-4o-mini"}
			case "badreq-secret":
				models = []string{"weird-model"}
			case "fail500-secret":
				models = []string{"err-model"}
			case "trial-secret":
				models = []string{"gpt-4o-mini", "claude-opus-4", "gemini-3.5-flash", "qwen3.8-max"}
			case "scoped-secret":
				models = []string{"mystery-model"}
			case "trial402-secret":
				models = []string{"claude-opus-4.8", "claude-opus-5", "gpt-4o-mini", "qwen3.8-max"}
			case "longtrial-secret":
				models = []string{"claude-opus-4", "claude-opus-4.8", "claude-opus-5", "claude-opus-5-fast", "claude-opus-5.5", "claude-sonnet-4.6", "claude-sonnet-5", "claude-sonnet-5.5", "gpt-4.1", "gpt-4o-mini"}
			case "collide-secret":
				models = []string{"deepseek-v4-flash", "deepseek-v4-flash:free"}
			case "rl-secret":
				models = []string{"paid-a", "free-b:free"}
			case "rl-long-secret":
				models = []string{"paid-x", "free-y:free"}
			case "wow-secret":
				models = []string{"gpt-4o-mini", "claude-opus-4"}
			case "echokey-secret":
				models = []string{"echo-model"}
			case "streamerr-secret":
				models = []string{"gpt-4o-mini"}
			}
			data := make([]map[string]any, 0, len(models))
			for _, m := range models {
				data = append(data, map[string]any{"id": m, "object": "model"})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
		case "/chat/completions", "/completions":
			if strings.HasPrefix(key, "badchat") {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
				return
			}
			if key == "rlh-secret" {
				// 429 with a body-only wait hint (no Retry-After header).
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached. You can send your next request in 30 s."}}`))
				return
			}
			if key == "wow-secret" {
				// Gateway-level busy model message: "please retry", no wait hint.
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"every provider is rate limiting this model. please retry"}}`))
				return
			}
			if key == "badreq-secret" {
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":{"message":"bad request"}}`))
				return
			}
			if key == "echokey-secret" {
				w.WriteHeader(400)
				_, _ = fmt.Fprintf(w, `{"error":{"message":"bad auth for %s"}}`, key)
				return
			}
			if key == "fail500-secret" {
				w.WriteHeader(500)
				_, _ = w.Write([]byte(`{"error":{"message":"upstream boom"}}`))
				return
			}
			if !(strings.HasPrefix(key, "good") || key == "key2-secret" || key == "key3-secret" || key == "nousage-secret" || key == "trial-secret" || key == "scoped-secret" || key == "trial402-secret" || key == "longtrial-secret" || key == "collide-secret" || key == "rl-secret" || key == "rl-long-secret" || key == "streamerr-secret") {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":{"message":"bad key"}}`))
				return
			}
			if key == "rl-secret" && rl429.Add(-1) >= 0 {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached. You can send your next request in 2 s."}}`))
				return
			}
			if key == "rl-long-secret" && rlLong429.Add(-1) >= 0 {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"Rate limit reached. You can send your next request in 57 min 4 s."}}`))
				return
			}
			var req struct {
				Model  string            `json:"model"`
				Stream bool              `json:"stream"`
				Tools  []json.RawMessage `json:"tools"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			// A trial key that only enables a subset of the catalog, and a key
			// that rejects its single model as not permitted on the plan.
			if key == "trial-secret" && req.Model != "gpt-4o-mini" && req.Model != "claude-opus-4" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":{"message":"model not available on your plan"}}`))
				return
			}
			if key == "scoped-secret" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":{"message":"model not permitted for this plan"}}`))
				return
			}
			if key == "trial402-secret" && (req.Model == "claude-opus-4.8" || req.Model == "claude-opus-5") {
				w.WriteHeader(402)
				_, _ = w.Write([]byte(`{"error":{"message":"No active plan was found on this account and the wallet balance can't cover this model"}}`))
				return
			}
			if key == "longtrial-secret" && req.Model != "gpt-4o-mini" {
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":{"message":"model not available on your plan"}}`))
				return
			}
			if key == "collide-secret" && req.Model == "deepseek-v4-flash" {
				w.WriteHeader(402)
				_, _ = w.Write([]byte(`{"error":{"message":"No active plan was found on this account and the wallet balance can't cover this model"}}`))
				return
			}
			hasTools := len(req.Tools) > 0
			if req.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				if key == "streamerr-secret" {
					_, _ = w.Write([]byte("data: {\"error\":{\"message\":\"mid-stream boom\"}}\n\n"))
					return
				}
				chunk := func(delta map[string]any, finish any, usage map[string]any) {
					c := map[string]any{"id": "chatcmpl-test", "object": "chat.completion.chunk", "model": req.Model,
						"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": finish}}}
					if usage != nil {
						c["usage"] = usage
					}
					b, _ := json.Marshal(c)
					_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
				}
				if hasTools {
					chunk(map[string]any{"role": "assistant", "tool_calls": []map[string]any{{"index": 0, "id": "call_fake_1", "type": "function", "function": map[string]any{"name": "get_weather", "arguments": ""}}}}, nil, nil)
					chunk(map[string]any{"tool_calls": []map[string]any{{"index": 0, "function": map[string]any{"arguments": `{"city":"Paris"}`}}}}, nil, nil)
					chunk(map[string]any{}, "tool_calls", map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15})
				} else {
					chunk(map[string]any{"content": "hel"}, nil, nil)
					chunk(map[string]any{"content": "lo"}, nil, nil)
					var usage map[string]any
					if key != "nousage-secret" {
						usage = map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
					}
					chunk(map[string]any{}, "stop", usage)
				}
				_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
				return
			}
			if hasTools {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "chatcmpl-test", "object": "chat.completion", "model": req.Model,
					"choices": []map[string]any{{
						"message": map[string]any{"role": "assistant", "content": nil,
							"tool_calls": []map[string]any{{"id": "call_fake_1", "type": "function",
								"function": map[string]any{"name": "get_weather", "arguments": `{"city":"Paris"}`}}}},
						"finish_reason": "tool_calls"}},
					"usage": map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "chatcmpl-test", "object": "chat.completion", "model": req.Model,
				"choices": []map[string]any{{"message": map[string]any{"role": "assistant", "content": "hello from fake"}}},
				"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
			})
		case "/systemone":
			if strings.Contains(key, "bad") {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"rate limited","code":429}}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": "sys_fake_1", "model": "typesafe/jev-1.13",
				"answers": map[string]any{"refund": map[string]any{"type": "noul", "noul": 0.9}},
				"usage":   map[string]any{"input_tokens": 42, "output_tokens": 0},
			})
		case "/embeddings":
			if strings.HasPrefix(key, "badchat") {
				w.WriteHeader(429)
				_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
				return
			}
			var ereq struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&ereq)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"object": "list", "model": ereq.Model,
				"data":  []map[string]any{{"object": "embedding", "index": 0, "embedding": []float64{0.1, 0.2}}},
				"usage": map[string]any{"prompt_tokens": 3, "total_tokens": 3},
			})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func addKey(t *testing.T, srv *Server, store *Store, label, secret, base string) *UpstreamKey {
	t.Helper()
	k, err := store.AddUpstream(label, "openrouter", secret, base, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID)
	// Fixtures represent verified keys: mark every probed model ok so it is
	// exposed/routable (models now require a recent successful check).
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID {
			for _, raw := range uk.Models {
				store.RecordModelCheck(k.ID, raw, "ok", "")
			}
		}
	}
	return k
}

// ---------- slice 0: config, crypto, shell ----------

func TestConfigDefaults(t *testing.T) {
	for _, k := range []string{"HOST", "PORT", "DATA_DIR", "DATA_FILE", "ADMIN_PASSWORD", "PROBE_INTERVAL", "PROBE_TIMEOUT", "UPSTREAM_TIMEOUT", "FLUSH_INTERVAL", "ALLOW_OPEN_V1", "ALLOW_PRIVATE_UPSTREAMS", "ALLOWED_HOSTS", "TLS_CERT", "TLS_KEY"} {
		t.Setenv(k, "")
	}
	cfg := loadConfig()
	if cfg.Host != "127.0.0.1" || cfg.Port != "8471" {
		t.Fatalf("host/port = %q/%q, want 127.0.0.1/8471", cfg.Host, cfg.Port)
	}
	if cfg.AllowOpenV1 || cfg.OpenAdmin || cfg.AllowPrivateUpstreams || cfg.TLSCert != "" || cfg.TLSKey != "" || len(cfg.AllowedHosts) != 0 {
		t.Fatalf("secure defaults = %+v", cfg)
	}
	t.Setenv("ALLOW_OPEN_V1", "1")
	t.Setenv("ALLOW_PRIVATE_UPSTREAMS", "true")
	t.Setenv("ALLOWED_HOSTS", "Router.Example.com, localhost ")
	t.Setenv("TLS_CERT", "/tmp/cert.pem")
	t.Setenv("TLS_KEY", "/tmp/key.pem")
	cfg = loadConfig()
	if !cfg.AllowOpenV1 || !cfg.AllowPrivateUpstreams || cfg.TLSCert != "/tmp/cert.pem" || cfg.TLSKey != "/tmp/key.pem" || len(cfg.AllowedHosts) != 2 || cfg.AllowedHosts[0] != "router.example.com" || cfg.AllowedHosts[1] != "localhost" {
		t.Fatalf("env overrides = %+v", cfg)
	}
	for _, k := range []string{"ALLOW_OPEN_V1", "ALLOW_PRIVATE_UPSTREAMS", "ALLOWED_HOSTS", "TLS_CERT", "TLS_KEY"} {
		t.Setenv(k, "")
	}
	if cfg.DataFile != "data/data.json" {
		t.Fatalf("DataFile = %q", cfg.DataFile)
	}
	if cfg.ProbeInterval != 5*time.Minute || cfg.ProbeTimeout != 10*time.Second || cfg.UpstreamTimeout != 120*time.Second || cfg.FlushInterval != 15*time.Minute {
		t.Fatalf("durations = %v/%v/%v/%v", cfg.ProbeInterval, cfg.ProbeTimeout, cfg.UpstreamTimeout, cfg.FlushInterval)
	}
	t.Setenv("FLUSH_INTERVAL", "2m")
	if got := loadConfig().FlushInterval; got != 2*time.Minute {
		t.Fatalf("FLUSH_INTERVAL = %v", got)
	}
	t.Setenv("FLUSH_INTERVAL", "-1s")
	if got := loadConfig().FlushInterval; got != 15*time.Minute {
		t.Fatalf("invalid FLUSH_INTERVAL fallback = %v", got)
	}
	t.Setenv("FLUSH_INTERVAL", "")
	if cfg.AdminPassword == "" || !cfg.AdminPasswordGenerated || !strings.HasPrefix(cfg.AdminPassword, "fradm-") {
		t.Fatalf("generated admin password = %q (generated=%v)", cfg.AdminPassword, cfg.AdminPasswordGenerated)
	}

	t.Setenv("ADMIN_PASSWORD", "stable-secret-pw")
	cfg = loadConfig()
	if cfg.AdminPassword != "stable-secret-pw" || cfg.AdminPasswordGenerated {
		t.Fatalf("env admin password = %q (generated=%v)", cfg.AdminPassword, cfg.AdminPasswordGenerated)
	}

	t.Setenv("DATA_DIR", "/tmp/data-x")
	t.Setenv("DATA_FILE", "/tmp/other.json")
	if got := loadConfig().DataFile; got != "/tmp/other.json" {
		t.Fatalf("DATA_FILE precedence = %q", got)
	}
	t.Setenv("DATA_FILE", "")
	if got := loadConfig().DataFile; got != "/tmp/data-x/data.json" {
		t.Fatalf("DATA_DIR = %q", got)
	}
}

func TestDisplayHost(t *testing.T) {
	if got := displayHost(Config{Host: "127.0.0.1"}); got != "127.0.0.1" {
		t.Fatalf("loopback host = %q", got)
	}
	if got := displayHost(Config{Host: "192.168.1.50"}); got != "192.168.1.50" {
		t.Fatalf("explicit host = %q", got)
	}
	for _, h := range []string{"", "0.0.0.0", "::"} {
		got := displayHost(Config{Host: h})
		if got == "" || got == "0.0.0.0" || got == "::" {
			t.Fatalf("displayHost(%q) = %q, want a reachable address", h, got)
		}
	}
}

func TestHealthz(t *testing.T) {
	_, _, ts := setup(t)
	code, hdr, body := doReq(t, http.MethodGet, ts.URL+"/healthz", "", nil, "", "")
	if code != 200 {
		t.Fatalf("status = %d", code)
	}
	if ct := hdr.Get("Content-Type"); ct != "application/json" {
		t.Fatalf("content-type = %q", ct)
	}
	var got struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatalf("body %q: %v", body, err)
	}
	if got.Status != "ok" || strings.Contains(body, `"time"`) {
		t.Fatalf("healthz = %+v", got)
	}
}

func TestBearerTokenCaseInsensitive(t *testing.T) {
	for _, h := range []string{"Bearer tok123", "bearer tok123", "BEARER  tok123"} {
		r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		r.Header.Set("Authorization", h)
		if got := bearerToken(r); got != "tok123" {
			t.Fatalf("bearerToken(%q) = %q, want tok123", h, got)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	r.Header.Set("x-api-key", " xkey ")
	if got := bearerToken(r); got != "xkey" {
		t.Fatalf("x-api-key token = %q", got)
	}
}

func TestLoginPageAndSessions(t *testing.T) {
	_, store, ts := newApp(t, "bootstrap-secret-1")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	read := func(resp *http.Response) string {
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}

	// Unauthenticated / redirects to the HTML login page (no Basic challenge).
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatalf("get /: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/login" {
		t.Fatalf("unauth / = %d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if wa := resp.Header.Get("WWW-Authenticate"); wa != "" {
		t.Fatalf("unexpected Basic challenge on /: %q", wa)
	}

	// GET /login: self-contained HTML login page with the UI security headers.
	resp, err = client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatalf("get /login: %v", err)
	}
	loginBody := read(resp)
	if resp.StatusCode != 200 {
		t.Fatalf("GET /login = %d", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Fatalf("login content-type = %q", ct)
	}
	for k, v := range map[string]string{
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "strict-origin-when-cross-origin",
	} {
		if got := resp.Header.Get(k); got != v {
			t.Fatalf("login header %s = %q, want %q", k, got, v)
		}
	}
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "frame-ancestors 'none'") || !strings.Contains(csp, "script-src 'self' 'sha256-") ||
		!strings.Contains(csp, "style-src 'self' 'sha256-") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("login CSP = %q", csp)
	}
	for _, needle := range []string{`method="post"`, `action="/login"`, `name="username"`, `name="password"`, `type="password"`, "Sign in"} {
		if !strings.Contains(loginBody, needle) {
			t.Fatalf("login page missing %q", needle)
		}
	}
	if strings.Contains(loginBody, `class="login-error"`) {
		t.Fatal("login page shows an error before any attempt")
	}
	for _, needle := range []string{`src="http`, `href="http`, "<script src", "@import", "url(http"} {
		if strings.Contains(loginBody, needle) {
			t.Fatalf("login page references external resource: %q", needle)
		}
	}
	// The only <link> allowed is the locally served favicon.
	if strings.Count(loginBody, "<link ") != 1 || !strings.Contains(loginBody, `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`) {
		t.Fatalf("login page link tags unexpected")
	}

	// Wrong password and empty fields -> 401 HTML with an error, no cookie.
	resp, err = client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"nope"}})
	if err != nil {
		t.Fatalf("post login: %v", err)
	}
	badBody := read(resp)
	if resp.StatusCode != 401 || !strings.Contains(badBody, `class="login-error"`) || !strings.Contains(badBody, "Incorrect username or password.") {
		t.Fatalf("wrong password = %d %q", resp.StatusCode, badBody)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatalf("wrong password set cookies: %v", resp.Cookies())
	}
	resp, err = client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {""}})
	if err != nil {
		t.Fatalf("post empty: %v", err)
	}
	emptyBody := read(resp)
	if resp.StatusCode != 401 || !strings.Contains(emptyBody, "Enter your username and password.") {
		t.Fatalf("empty login = %d %q", resp.StatusCode, emptyBody)
	}

	// Bootstrap login: any username works with the bootstrap password (legacy behavior).
	resp, err = client.PostForm(ts.URL+"/login", url.Values{"username": {"anyone"}, "password": {"bootstrap-secret-1"}})
	if err != nil {
		t.Fatalf("post login ok: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/" {
		t.Fatalf("successful login = %d location=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	var session *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			session = c
		}
	}
	if session == nil || session.Value == "" || !session.HttpOnly || session.SameSite != http.SameSiteStrictMode || session.Path != "/" {
		t.Fatalf("session cookie = %+v", session)
	}

	getWith := func(path string, c *http.Cookie) (int, http.Header, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("get %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header, string(b)
	}
	postWith := func(path string, c *http.Cookie, body string) (int, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", ts.URL)
		if c != nil {
			req.AddCookie(c)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("post %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	// Cookie authenticates the UI and the admin API.
	code, hdr, uiBody := getWith("/", session)
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/html") {
		t.Fatalf("authed / = %d %q", code, hdr.Get("Content-Type"))
	}
	if hdr.Get("Content-Security-Policy") == "" || !strings.Contains(uiBody, "Model Router") {
		t.Fatalf("authed / headers/body missing: %v", hdr)
	}
	for _, needle := range []string{`src="http`, `href="http`, "<script src", "@import", "url(http"} {
		if strings.Contains(uiBody, needle) {
			t.Fatalf("UI references external resource: %q", needle)
		}
	}
	if strings.Count(uiBody, "<link ") != 1 || !strings.Contains(uiBody, `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`) {
		t.Fatalf("UI link tags unexpected")
	}
	code, _, meBody := getWith("/api/me", session)
	if code != 200 || !strings.Contains(meBody, `"username":"anyone"`) || !strings.Contains(meBody, `"role":"admin"`) || !strings.Contains(meBody, `"bootstrap":true`) {
		t.Fatalf("/api/me with session = %d %q", code, meBody)
	}
	if code, body := postWith("/api/router-keys", session, `{"label":"via-cookie"}`); code != 201 || !strings.Contains(body, "frk_") {
		t.Fatalf("cookie API write = %d %q", code, body)
	}
	// Logged-in GET /login redirects to /.
	code, hdr, _ = getWith("/login", session)
	if code != 303 || hdr.Get("Location") != "/" {
		t.Fatalf("logged-in GET /login = %d %q", code, hdr.Get("Location"))
	}

	// /api without a session: 401 JSON, no Basic challenge (so browsers show no native dialog).
	code, hdr, body := getWith("/api/stats", nil)
	if code != 401 || strings.Contains(body, "login required") == false || hdr.Get("WWW-Authenticate") != "" || !strings.Contains(body, `"code":"unauthorized"`) {
		t.Fatalf("unauth /api = %d %v %q", code, hdr.Get("WWW-Authenticate"), body)
	}

	// /mcp keeps Basic auth for API clients but sends no browser prompt challenge.
	code, hdr, _ = getWith("/mcp", nil)
	if code != 401 || hdr.Get("WWW-Authenticate") != "" {
		t.Fatalf("unauth /mcp = %d %q", code, hdr.Get("WWW-Authenticate"))
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/mcp", `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, nil, "admin", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, "list_models") {
		t.Fatalf("basic-auth /mcp = %d %q", code, body)
	}
	// API and MCP clients keep working with HTTP Basic.
	if code, _, body := doReq(t, http.MethodGet, ts.URL+"/api/me", "", nil, "whoever", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, `"bootstrap":true`) {
		t.Fatalf("basic auth /api/me = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/api/me", "", nil, "whoever", "wrong"); code != 401 {
		t.Fatalf("wrong basic password /api/me = %d, want 401", code)
	}

	// Cached Basic credentials must not bypass the login page or bounce a
	// signed-out browser back into the app: browser HTML routes use only the
	// session cookie.
	basicGet := func(path string, c *http.Cookie, user, pass string) (int, http.Header, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		if c != nil {
			req.AddCookie(c)
		}
		req.SetBasicAuth(user, pass)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("basic get %s: %v", path, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header, string(b)
	}
	code, hdr, _ = basicGet("/", nil, "admin", "bootstrap-secret-1")
	if code != 303 || hdr.Get("Location") != "/login" {
		t.Fatalf("cached Basic on / = %d loc=%q, want 303 /login", code, hdr.Get("Location"))
	}
	code, hdr, body = basicGet("/login", nil, "admin", "bootstrap-secret-1")
	if code != 200 || hdr.Get("Location") != "" || !strings.Contains(body, `class="login-form"`) {
		t.Fatalf("cached Basic on /login = %d loc=%q (want the login page, not a redirect)", code, hdr.Get("Location"))
	}

	// Sign out destroys the session and clears the cookie — even when the
	// browser still sends cached Basic credentials with the request.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/logout", nil)
	req.Header.Set("Origin", ts.URL)
	req.AddCookie(session)
	req.SetBasicAuth("admin", "bootstrap-secret-1")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout = %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	cleared := false
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatal("logout did not clear the session cookie")
	}
	if code, _, _ := getWith("/api/me", session); code != 401 {
		t.Fatalf("old session after logout = %d, want 401", code)
	}
	// The browser's follow-up GET /login (cookie gone, cached Basic still sent)
	// lands on the login page, not back in the app.
	code, hdr, body = basicGet("/login", nil, "admin", "bootstrap-secret-1")
	if code != 200 || hdr.Get("Location") != "" || !strings.Contains(body, `class="login-form"`) {
		t.Fatalf("post-logout /login with cached Basic = %d loc=%q", code, hdr.Get("Location"))
	}

	// Stored operator account can sign in to the login page and carries its role.
	if _, err := store.AddAccount("soperator", "operator-pass-9", "operator"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	resp, err = client.PostForm(ts.URL+"/login", url.Values{"username": {"soperator"}, "password": {"operator-pass-9"}})
	if err != nil {
		t.Fatalf("operator login: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 {
		t.Fatalf("operator login = %d", resp.StatusCode)
	}
	var operatorCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			operatorCookie = c
		}
	}
	if operatorCookie == nil {
		t.Fatal("operator login set no cookie")
	}
	code, _, meBody = getWith("/api/me", operatorCookie)
	if code != 200 || !strings.Contains(meBody, `"username":"soperator"`) || !strings.Contains(meBody, `"role":"operator"`) || !strings.Contains(meBody, `"bootstrap":false`) {
		t.Fatalf("operator /api/me = %d %q", code, meBody)
	}
	if code, _ := postWith("/api/router-keys", operatorCookie, `{}`); code != 201 {
		t.Fatalf("operator write = %d, want 201", code)
	}
	if code, _, _ := getWith("/api/accounts", operatorCookie); code != 403 {
		t.Fatalf("operator accounts = %d, want 403", code)
	}
}

func TestOpenAdminFallback(t *testing.T) {
	_, _, ts := setup(t)
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/", "", nil, "", ""); code != 200 {
		t.Fatalf("open fallback status = %d, want 200", code)
	}
}

func TestUnknownPaths(t *testing.T) {
	_, _, ts := setup(t)
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/nope", "", nil, "", "")
	if code != 404 || !strings.Contains(body, `"code":"not_found"`) {
		t.Fatalf("unknown path = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/nope", "", nil, "", "")
	if code != 404 || !strings.Contains(body, "not found: /v1/nope") {
		t.Fatalf("unknown /v1 path = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/nope", "", nil, "", "")
	if code != 404 || !strings.Contains(body, `"code":"not_found"`) {
		t.Fatalf("unknown /api path = %d %q", code, body)
	}
}

func TestCryptoRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	enc, err := encryptSecret(key, "sk-secret-value")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(enc, "enc:v1:") || strings.Contains(enc, "sk-secret-value") {
		t.Fatalf("ciphertext = %q", enc)
	}
	got, err := decryptSecret(key, enc)
	if err != nil || got != "sk-secret-value" {
		t.Fatalf("decrypt = %q, %v", got, err)
	}
	other := make([]byte, 32)
	if _, err := decryptSecret(other, enc); err == nil {
		t.Fatal("decrypt with wrong key succeeded")
	}

	salt := []byte("0123456789abcdef")
	hash := hashPassword("correct horse", salt, 1000)
	if !verifyPassword(hash, salt, 1000, "correct horse") {
		t.Fatal("verify of correct password failed")
	}
	if verifyPassword(hash, salt, 1000, "wrong") || verifyPassword(hash, salt, 0, "correct horse") {
		t.Fatal("verify accepted a wrong password")
	}

	if last4("abcdefghijkl") != "ijkl" || last4("short") != "" {
		t.Fatal("last4")
	}
	encAAD, err := encryptSecretFor(key, "sk-context-secret", "record-1")
	if err != nil || !strings.HasPrefix(encAAD, "enc:v2:") {
		t.Fatalf("aad encrypt = %q, %v", encAAD, err)
	}
	if got, err := decryptSecretFor(key, encAAD, "record-1"); err != nil || got != "sk-context-secret" {
		t.Fatalf("aad decrypt = %q, %v", got, err)
	}
	if _, err := decryptSecretFor(key, encAAD, "record-2"); err == nil {
		t.Fatal("aad ciphertext decrypted under wrong context")
	}
	if h1, h2 := hashKey("k"), hashKey("k"); h1 != h2 || len(h1) != 64 {
		t.Fatal("hashKey")
	}

	// Master key: env hex beats file; file is created 0600 when missing.
	dir := t.TempDir()
	t.Setenv("MODELROUTER_MASTER_KEY", "")
	k1, err := loadMasterKey(dir)
	if err != nil || len(k1) != 32 {
		t.Fatalf("loadMasterKey generated = %d, %v", len(k1), err)
	}
	fi, err := os.Stat(filepath.Join(dir, "master.key"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("master.key mode = %v, %v", fi, err)
	}
	k2, err := loadMasterKey(dir)
	if err != nil || string(k1) != string(k2) {
		t.Fatal("master key not stable across loads")
	}
	t.Setenv("MODELROUTER_MASTER_KEY", strings.Repeat("ab", 32))
	k3, err := loadMasterKey(dir)
	if err != nil || len(k3) != 32 || k3[0] != 0xab {
		t.Fatalf("env hex master key = %x, %v", k3, err)
	}
	t.Setenv("MODELROUTER_MASTER_KEY", "passphrase")
	if k4, err := loadMasterKey(dir); err != nil || len(k4) != 32 {
		t.Fatalf("passphrase master key = %d, %v", len(k4), err)
	}
}

// ---------- slice 1: state, keys, accounts, stats ----------

func TestUpstreamKeysProbeAndModels(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	path := store.path

	// Add via API: encrypted at rest, probed in the background.
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		`{"provider":"openrouter","label":"main","api_key":"good-secret-1","base_url":"`+fake.URL+`","token_limit":1000,"request_limit":50}`, nil, "", "")
	if code != 201 {
		t.Fatalf("add key status = %d %q", code, body)
	}
	var added upstreamJSON
	if err := json.Unmarshal([]byte(body), &added); err != nil {
		t.Fatalf("add body %q: %v", body, err)
	}
	if added.Provider != "openrouter" || added.ProviderName != "OpenRouter" || added.Label != "main" ||
		added.Masked != "••••et-1" || !added.Enabled || added.CooldownUntil != 0 ||
		added.TokenLimit != 1000 || added.RequestLimit != 50 {
		t.Fatalf("added DTO = %+v", added)
	}
	if strings.Contains(body, "good-secret-1") || strings.Contains(body, "enc:v") {
		t.Fatalf("secret leaked in response: %q", body)
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	sf, raw := decodeDataFile(t, path)
	if strings.Contains(string(raw), "good-secret-1") {
		t.Fatal("plaintext secret found in data.json")
	}
	if len(sf.Upstream) == 0 || !strings.HasPrefix(sf.Upstream[0].SecretEnc, "enc:v2:") {
		t.Fatal("encrypted secret missing from data.json")
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("data.json mode = %v", fi.Mode().Perm())
	}

	// Background probe marks the key ok and exposes its models.
	waitFor(t, "probe ok", func() bool {
		for _, k := range store.UpstreamList() {
			if k.ID == added.ID && k.Status == "ok" {
				return true
			}
		}
		return false
	})
	// Models only appear after a successful verification within the last month.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/verify-models", "", nil, "", "")
	if code != 202 {
		t.Fatalf("verify start = %d %q", code, body)
	}
	waitFor(t, "verify ok", func() bool {
		for _, k := range store.UpstreamList() {
			if k.ID == added.ID {
				return k.ModelChecks["gpt-4o-mini"].Status == "ok"
			}
		}
		return false
	})
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/upstream-keys", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"status":"ok"`) || !strings.Contains(body, `"models_count":1`) || !strings.Contains(body, `"available":true`) {
		t.Fatalf("list keys = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/models", "", nil, "", "")
	var models []ModelDetail
	if code != 200 || json.Unmarshal([]byte(body), &models) != nil {
		t.Fatalf("models = %d %q", code, body)
	}
	if len(models) != 1 || models[0].Canonical != "gpt-4o-mini" || models[0].DisplayID != "gpt-4o-mini (1/1)" ||
		models[0].Score != 75 || len(models[0].Providers) != 1 || models[0].Providers[0] != "openrouter" {
		t.Fatalf("models = %+v", models)
	}

	// Validation errors. (An empty API key is allowed: keyless providers.)
	for _, tc := range []struct{ body, want string }{
		{`{"provider":"nope","api_key":"x"}`, "unknown provider"},
		{`{"provider":"openrouter","api_key":"good-secret-1"}`, "duplicate: this provider already has this exact key"},
	} {
		code, _, b := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys", tc.body, nil, "", "")
		if code != 400 || !strings.Contains(b, tc.want) {
			t.Fatalf("validation %q = %d %q, want 400 with %q", tc.body, code, b, tc.want)
		}
	}

	// Synchronous per-key probe, toggle (default off then explicit on), reset, delete.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/probe", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"status":"ok"`) {
		t.Fatalf("probe action = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/toggle", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("toggle off = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/toggle", `{"enabled":true}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"enabled":true`) {
		t.Fatalf("toggle on = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/reset", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"reset":true`) {
		t.Fatalf("reset = %d %q", code, body)
	}
	code, _, _ = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/doesnotexist/probe", "", nil, "", "")
	if code != 404 {
		t.Fatalf("probe unknown = %d, want 404", code)
	}
	// A bad key gets classified invalid/rate_limited by probing.
	bad, _ := store.AddUpstream("bad", "openrouter", "badmodels-1", fake.URL, 0, 0)
	srv.probeOne(bad.ID)
	if snap, _ := store.upstreamByID(bad.ID); snap.Status != "rate_limited" {
		t.Fatalf("bad probe status = %q", snap.Status)
	}
	code, _, body = doReq(t, http.MethodDelete, ts.URL+"/api/upstream-keys/"+added.ID, "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"deleted":true`) {
		t.Fatalf("delete = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+added.ID+"/toggle", "", nil, "", ""); code != 404 {
		t.Fatalf("toggle deleted = %d, want 404", code)
	}
}

func TestCustomProviders(t *testing.T) {
	fake := fakeUpstream(t)
	_, store, ts := setup(t)

	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/providers",
		`{"label":"Fake Cloud","base_url":"`+fake.URL+`/v1","system_one":true}`, nil, "", "")
	if code != 201 {
		t.Fatalf("add provider = %d %q", code, body)
	}
	var p Provider
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		t.Fatalf("provider body: %v", err)
	}
	if p.ID != "fake-cloud" || p.Label != "Fake Cloud" || !p.Custom || !p.SystemOne {
		t.Fatalf("provider = %+v", p)
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/providers", `{"label":"Bad","base_url":"ftp://x"}`, nil, "", ""); code != 400 || !strings.Contains(body, "base_url must be an http(s) URL") {
		t.Fatalf("invalid base_url = %d %q", code, body)
	}
	// A second provider with the same label gets a suffixed slug.
	_, _, body2 := doReq(t, http.MethodPost, ts.URL+"/api/providers", `{"label":"Fake Cloud","base_url":"http://127.0.0.1:1/v1"}`, nil, "", "")
	var p2 Provider
	_ = json.Unmarshal([]byte(body2), &p2)
	if !strings.HasPrefix(p2.ID, "fake-cloud-") || len(p2.ID) != len("fake-cloud-")+4 {
		t.Fatalf("collision slug = %+v", p2)
	}

	// Providers listing includes built-ins + customs, with custom flag.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/providers", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"id":"kilocode"`) || !strings.Contains(body, `"system_one":true`) || !strings.Contains(body, `"id":"fake-cloud"`) {
		t.Fatalf("providers list = %d %q", code, body)
	}

	// Add a key on the custom provider, then refuse to delete the provider while in use.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		`{"provider":"fake-cloud","api_key":"good-fc-secret"}`, nil, "", "")
	if code != 201 {
		t.Fatalf("custom key = %d %q", code, body)
	}
	var k upstreamJSON
	_ = json.Unmarshal([]byte(body), &k)
	if k.ProviderName != "Fake Cloud" {
		t.Fatalf("custom key provider_name = %q", k.ProviderName)
	}
	if code, _, body := doReq(t, http.MethodDelete, ts.URL+"/api/providers/fake-cloud", "", nil, "", ""); code != 409 || !strings.Contains(body, `"code":"conflict"`) {
		t.Fatalf("delete in-use provider = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodDelete, ts.URL+"/api/providers/openrouter", "", nil, "", ""); code != 400 || !strings.Contains(body, "built-in providers cannot be deleted") {
		t.Fatalf("delete built-in = %d %q", code, body)
	}
	doReq(t, http.MethodDelete, ts.URL+"/api/upstream-keys/"+k.ID, "", nil, "", "")
	code, _, body = doReq(t, http.MethodDelete, ts.URL+"/api/providers/fake-cloud", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"deleted":true`) {
		t.Fatalf("delete provider = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodDelete, ts.URL+"/api/providers/fake-cloud", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"deleted":false`) {
		t.Fatalf("delete missing provider = %d %q", code, body)
	}
	if store.KnowsProvider("fake-cloud") {
		t.Fatal("deleted provider still known")
	}
}

func TestRouterKeysCRUD(t *testing.T) {
	_, store, ts := setup(t)
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/router-keys",
		`{"label":"laptop","token_limit":100,"request_limit":5,"expires_at":4102444800}`, nil, "", "")
	if code != 201 {
		t.Fatalf("create router key = %d %q", code, body)
	}
	var created struct {
		Key       string     `json:"key"`
		RouterKey routerJSON `json:"router_key"`
	}
	if err := json.Unmarshal([]byte(body), &created); err != nil {
		t.Fatalf("create body: %v", err)
	}
	if !strings.HasPrefix(created.Key, "frk_") || len(created.Key) != 4+64 || created.RouterKey.KeyPrefix != created.Key[:12] ||
		created.RouterKey.Label != "laptop" || created.RouterKey.TokenLimit != 100 || created.RouterKey.RequestLimit != 5 ||
		created.RouterKey.ExpiresAt != 4102444800 || created.RouterKey.Expired {
		t.Fatalf("created = %+v", created)
	}
	if strings.Contains(body, "key_hash") {
		t.Fatalf("key_hash leaked in response: %q", body)
	}
	// Label defaults.
	_, _, body = doReq(t, http.MethodPost, ts.URL+"/api/router-keys", `{}`, nil, "", "")
	if !strings.Contains(body, `"label":"router key"`) {
		t.Fatalf("default label body = %q", body)
	}
	// Listing never exposes the hash or the full key.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/router-keys", "", nil, "", "")
	if code != 200 || strings.Contains(body, "key_hash") || strings.Contains(body, created.Key) || !strings.Contains(body, `"key_prefix":"`+created.RouterKey.KeyPrefix+`"`) {
		t.Fatalf("router list = %d %q", code, body)
	}
	// Store flush keeps only the hash.
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	sf, raw := decodeDataFile(t, store.path)
	if strings.Contains(string(raw), created.Key) {
		t.Fatal("full router key stored in data.json")
	}
	if len(sf.Routers) == 0 || sf.Routers[0].KeyHash != hashKey(created.Key) {
		t.Fatal("router key hash missing from data.json")
	}
	id := created.RouterKey.ID
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/router-keys/"+id+"/toggle", "", nil, "", ""); code != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("router toggle = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/router-keys/"+id+"/toggle", `{"enabled":true}`, nil, "", ""); code != 200 || !strings.Contains(body, `"enabled":true`) {
		t.Fatalf("router toggle explicit = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/router-keys/"+id+"/reset", "", nil, "", ""); code != 200 || !strings.Contains(body, `"reset":true`) {
		t.Fatalf("router reset = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/router-keys/nope/reset", "", nil, "", ""); code != 200 || !strings.Contains(body, `"reset":true`) {
		t.Fatalf("reset unknown router = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/router-keys/nope/toggle", "", nil, "", ""); code != 404 {
		t.Fatalf("toggle unknown router = %d, want 404", code)
	}
	if code, _, body := doReq(t, http.MethodDelete, ts.URL+"/api/router-keys/"+id, "", nil, "", ""); code != 200 || !strings.Contains(body, `"deleted":true`) {
		t.Fatalf("router delete = %d %q", code, body)
	}
	if n := store.routerCount(); n != 1 {
		t.Fatalf("router count after delete = %d, want 1", n)
	}
}

func TestAccountsRolesAndPermissions(t *testing.T) {
	_, _, ts := setup(t)

	// Create operator while the admin fallback is open.
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/accounts", `{"username":"operator1","password":"operator-pass-1","role":"operator"}`, nil, "", "")
	if code != 201 || strings.Contains(body, "pass_hash") || strings.Contains(body, "salt") {
		t.Fatalf("create operator = %d %q", code, body)
	}
	var op accountJSON
	_ = json.Unmarshal([]byte(body), &op)
	// The viewer role was removed; validation rejects it, unknown roles and bad input.
	for _, tc := range []struct{ body, want string }{
		{`{"username":"operator1","password":"another-pass-1","role":"operator"}`, "username already exists"},
		{`{"username":"x2","password":"short","role":"operator"}`, "password must be at least 8 characters"},
		{`{"username":"x3","password":"long-enough-1","role":"root"}`, "role must be admin or operator"},
		{`{"username":"x4","password":"long-enough-1","role":"viewer"}`, "role must be admin or operator"},
		{`{"username":"has space","password":"long-enough-1","role":"operator"}`, "username is required (no spaces)"},
	} {
		if code, _, b := doReq(t, http.MethodPost, ts.URL+"/api/accounts", tc.body, nil, "", ""); code != 400 || !strings.Contains(b, tc.want) {
			t.Fatalf("account validation %q = %d %q, want %q", tc.body, code, b, tc.want)
		}
	}

	// Same account store, now gated by the bootstrap password (unauthenticated = 401).
	_, st2, tsBoot := newApp(t, "bootstrap-secret-1")
	acct, err := st2.AddAccount("operator1", "operator-pass-1", "operator")
	if err != nil {
		t.Fatalf("seed account: %v", err)
	}
	op = toAccountJSON(acct)

	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/accounts", "", nil, "", ""); code != 401 {
		t.Fatalf("unauth accounts = %d, want 401", code)
	}
	// Operator: reads + writes allowed, account management forbidden.
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/upstream-keys", "", nil, "operator1", "operator-pass-1"); code != 200 {
		t.Fatalf("operator read = %d, want 200", code)
	}
	if code, _, b := doReq(t, http.MethodPost, tsBoot.URL+"/api/router-keys", `{}`, nil, "operator1", "operator-pass-1"); code != 201 {
		t.Fatalf("operator write = %d %q", code, b)
	}
	if code, _, b := doReq(t, http.MethodGet, tsBoot.URL+"/api/accounts", "", nil, "operator1", "operator-pass-1"); code != 403 || !strings.Contains(b, "admin account required") {
		t.Fatalf("operator accounts = %d %q", code, b)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/role", `{"role":"admin"}`, nil, "operator1", "operator-pass-1"); code != 403 {
		t.Fatalf("operator role change = %d, want 403", code)
	}
	// Bootstrap: any username works; /api/me reflects the principal.
	code, _, body = doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "whoever", "bootstrap-secret-1")
	if code != 200 || !strings.Contains(body, `"role":"admin"`) || !strings.Contains(body, `"bootstrap":true`) || !strings.Contains(body, `"username":"whoever"`) {
		t.Fatalf("me bootstrap = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "operator1", "operator-pass-1"); code != 200 || !strings.Contains(body, `"role":"operator"`) || !strings.Contains(body, `"bootstrap":false`) {
		t.Fatalf("me operator = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, tsBoot.URL+"/api/accounts", "", nil, "whoever", "bootstrap-secret-1")
	if code != 200 || strings.Contains(body, "pass_hash") || strings.Contains(body, `"salt"`) {
		t.Fatalf("bootstrap accounts list = %d %q", code, body)
	}

	// Role change: operator becomes admin and can manage accounts with its existing password.
	if code, _, body := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/role", `{"role":"admin"}`, nil, "admin", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("role change = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/accounts", "", nil, "operator1", "operator-pass-1"); code != 200 {
		t.Fatalf("promoted operator accounts list = %d, want 200", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/router-keys", `{}`, nil, "operator1", "operator-pass-1"); code != 201 {
		t.Fatalf("promoted operator write = %d, want 201", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/role", `{"role":"root"}`, nil, "admin", "bootstrap-secret-1"); code != 400 {
		t.Fatalf("invalid role = %d, want 400", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/role", `{"role":"viewer"}`, nil, "admin", "bootstrap-secret-1"); code != 400 {
		t.Fatalf("removed viewer role = %d, want 400", code)
	}
	// Password change invalidates the old password.
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/password", `{"password":"short"}`, nil, "admin", "bootstrap-secret-1"); code != 400 {
		t.Fatalf("short password = %d, want 400", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/nope/password", `{"password":"new-pass-9999"}`, nil, "admin", "bootstrap-secret-1"); code != 404 {
		t.Fatalf("password unknown account = %d, want 404", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/password", `{"password":"new-pass-9999"}`, nil, "admin", "bootstrap-secret-1"); code != 200 {
		t.Fatalf("password change = %d, want 200", code)
	}
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "operator1", "operator-pass-1"); code != 401 {
		t.Fatalf("old password = %d, want 401", code)
	}
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "operator1", "new-pass-9999"); code != 200 {
		t.Fatalf("new password = %d, want 200", code)
	}
	// Toggle disables login; explicit body as well.
	if code, _, body := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/toggle", "", nil, "admin", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, `"enabled":false`) {
		t.Fatalf("account toggle = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "operator1", "new-pass-9999"); code != 401 {
		t.Fatalf("disabled account login = %d, want 401", code)
	}
	if code, _, body := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/"+op.ID+"/toggle", `{"enabled":true}`, nil, "admin", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, `"enabled":true`) {
		t.Fatalf("account toggle on = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodPost, tsBoot.URL+"/api/accounts/missing/toggle", "", nil, "admin", "bootstrap-secret-1"); code != 404 {
		t.Fatalf("toggle missing = %d, want 404", code)
	}
	// Delete.
	if code, _, body := doReq(t, http.MethodDelete, tsBoot.URL+"/api/accounts/"+op.ID, "", nil, "admin", "bootstrap-secret-1"); code != 200 || !strings.Contains(body, `"deleted":true`) {
		t.Fatalf("account delete = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodGet, tsBoot.URL+"/api/me", "", nil, "operator1", "new-pass-9999"); code != 401 {
		t.Fatalf("deleted account login = %d, want 401", code)
	}
}

func TestStatsAndProbeAll(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k, _ := store.AddUpstream("k1", "openrouter", "good-secret-1", fake.URL, 0, 0)
	srv.probeOne(k.ID)
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "ok", "")
	now := time.Now().Unix()
	store.RecordEvent(&Event{TS: now, Model: "gpt-4o-mini", ActualModel: "gpt-4o-mini", Provider: "openrouter",
		PromptTokens: 10, CompTokens: 5, Status: "ok", LatencyMS: 20}, "", 15)
	store.RecordEvent(&Event{TS: now - 86400, Model: "model-router", ActualModel: "gpt-4o-mini", Provider: "openrouter",
		Status: "error", LatencyMS: 5}, "", 0)
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	if code != 200 {
		t.Fatalf("stats = %d %q", code, body)
	}
	var st Stats
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("stats json: %v", err)
	}
	if st.TotalRequests != 2 || st.Errors != 1 || st.TotalTokens != 15 || st.TodayTokens != 15 ||
		st.ActiveKeys != 1 || st.TotalKeys != 1 || st.ModelsExposed != 1 || st.SuccessRate != 50 ||
		len(st.ByDay) != 14 || len(st.Recent) != 2 || len(st.ByModel) != 1 || st.ByModel[0].Tokens != 15 ||
		st.ByModel[0].Requests != 2 || len(st.ByProvider) != 1 || st.ByProvider[0].Name != "openrouter" ||
		st.Port != "8471" {
		t.Fatalf("stats = %+v", st)
	}
	if st.DisplayHost == "" || st.DisplayHost == "0.0.0.0" {
		t.Fatalf("display_host = %q", st.DisplayHost)
	}
	if st.Recent[0].Model != "model-router" || st.Recent[1].Model != "gpt-4o-mini" {
		t.Fatalf("recent order = %+v", st.Recent)
	}

	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/probe-all", "", nil, "", ""); code != 202 || !strings.Contains(body, `"started":true`) {
		t.Fatalf("probe-all = %d %q", code, body)
	}
}

func TestPersistenceAndLegacyMigration(t *testing.T) {
	fake := fakeUpstream(t)
	store, path, master := tempStore(t)
	k, err := store.AddUpstream("persisted", "openrouter", "good-secret-1", fake.URL, 10, 20)
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, _, err := store.AddRouter("rt", 0, 0, 0); err != nil {
		t.Fatalf("router: %v", err)
	}
	if _, err := store.AddAccount("u1", "user-pass-1", "operator"); err != nil {
		t.Fatalf("account: %v", err)
	}
	if p := store.AddCustomProvider("Persisted CP", "http://127.0.0.1:9/v1", true); p.ID != "persisted-cp" {
		t.Fatalf("provider = %+v", p)
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	reloaded, err := LoadStore(path, master)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(reloaded.data.Upstream) != 1 || reloaded.data.Upstream[0].ID != k.ID ||
		len(reloaded.data.Routers) != 1 || len(reloaded.data.Accounts) != 1 ||
		len(reloaded.data.CustomProviders) != 1 || reloaded.data.Version != 1 {
		t.Fatalf("reloaded data = %+v", reloaded.data)
	}
	if snap, ok := reloaded.upstreamByID(k.ID); !ok || snap.Secret != "good-secret-1" || snap.BaseURL != fake.URL {
		t.Fatalf("reloaded snap = %+v", snap)
	}
	if _, ok := reloaded.AccountByUsername("u1"); !ok {
		t.Fatal("reloaded account missing")
	}

	// Legacy plaintext secret is migrated+cleared on load.
	legacyPath := filepath.Join(t.TempDir(), "data.json")
	legacy := `{"version":1,"upstream_keys":[{"id":"old1","provider":"openrouter","secret":"legacy-plain-secret","enabled":true}],"router_keys":[],"events":[]}`
	if err := os.WriteFile(legacyPath, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	ls, err := LoadStore(legacyPath, master)
	if err != nil {
		t.Fatalf("legacy load: %v", err)
	}
	if ls.data.Upstream[0].SecretLegacy != "" || !strings.HasPrefix(ls.data.Upstream[0].SecretEnc, "enc:v2:") ||
		ls.data.Upstream[0].Label != "openrouter" || ls.data.Upstream[0].Status != "unknown" {
		t.Fatalf("legacy migration = %+v", ls.data.Upstream[0])
	}
	if err := ls.Flush(); err != nil {
		t.Fatalf("legacy flush: %v", err)
	}
	raw, _ := os.ReadFile(legacyPath)
	if strings.Contains(string(raw), "legacy-plain-secret") {
		t.Fatal("legacy plaintext secret survived migration")
	}
	if snap, _ := ls.upstreamByID("old1"); snap.Secret != "legacy-plain-secret" {
		t.Fatalf("migrated snap secret = %q", snap.Secret)
	}

	// Corrupt data file fails loudly.
	badPath := filepath.Join(t.TempDir(), "data.json")
	_ = os.WriteFile(badPath, []byte("{not json"), 0o600)
	if _, err := LoadStore(badPath, master); err == nil || !strings.Contains(err.Error(), "corrupt data file") {
		t.Fatalf("corrupt load err = %v", err)
	}
	trailingPath := filepath.Join(t.TempDir(), "data.json")
	_ = os.WriteFile(trailingPath, []byte(`{"version":1} {"extra":true}`), 0o600)
	if _, err := LoadStore(trailingPath, master); err == nil || !strings.Contains(err.Error(), "corrupt data file") {
		t.Fatalf("trailing data load err = %v", err)
	}
	emptyPath := filepath.Join(t.TempDir(), "data.json")
	_ = os.WriteFile(emptyPath, nil, 0o600)
	if st, err := LoadStore(emptyPath, master); err != nil || st == nil {
		t.Fatalf("empty data file load = %v, %v", st, err)
	}
}

// ---------- slice 2: models, chat routing, failover, router-key auth ----------

func TestModelsAndChatRouting(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	addKey(t, srv, store, "key2", "key2-secret", fake.URL)
	k3 := addKey(t, srv, store, "key3", "key3-secret", fake.URL)
	addKey(t, srv, store, "badchat", "badchat-secret", fake.URL)
	addKey(t, srv, store, "badreq", "badreq-secret", fake.URL)
	addKey(t, srv, store, "fail500", "fail500-secret", fake.URL)
	// key3 probed ok once, then starts failing (exhausted): its models stay in the
	// index so counts read (available/total) = (3/4).
	quota3.Store(true)
	srv.probeOne(k3.ID)
	quota3.Store(false)
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	byCanon := map[string]ModelDetail{}
	for _, m := range store.ModelsDetail() {
		byCanon[m.Canonical] = m
	}
	if m, ok := byCanon["gpt-4o-mini"]; !ok || m.DisplayID != "gpt-4o-mini (3/4)" || m.Available != 3 || m.Total != 4 {
		t.Fatalf("gpt-4o-mini detail = %+v (present=%v)", m, ok)
	}
	if m := byCanon["claude-opus-4"]; m.DisplayID != "claude-opus-4 (1/1)" || m.Score != 102 {
		t.Fatalf("claude-opus-4 detail = %+v", m)
	}

	// GET /v1/models (OpenAI shape): pseudo models first, then canonical ids
	// (the "(available/total)" counter is web-UI-only).
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", "")
	if code != 200 {
		t.Fatalf("/v1/models = %d %q", code, body)
	}
	var ml struct {
		Object string `json:"object"`
		Data   []struct {
			ID      string `json:"id"`
			Object  string `json:"object"`
			OwnedBy string `json:"owned_by"`
		} `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &ml); err != nil || ml.Object != "list" || len(ml.Data) < 3 {
		t.Fatalf("/v1/models body = %q (%v)", body, err)
	}
	if ml.Data[0].ID != "model-router" || ml.Data[1].ID != "Model Router" || ml.Data[0].OwnedBy != "model-router" {
		t.Fatalf("pseudo models = %+v", ml.Data[:2])
	}
	found := map[string]bool{}
	for _, m := range ml.Data {
		found[m.ID] = true
	}
	if !found["gpt-4o-mini"] || !found["claude-opus-4"] || strings.Contains(body, "(3/4)") {
		t.Fatalf("model ids = %q", body)
	}

	// Anthropic shape when anthropic-version is present: canonical ids, no counts.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models", "", map[string]string{"anthropic-version": "2023-06-01"}, "", "")
	if code != 200 || !strings.Contains(body, `"type":"model"`) || !strings.Contains(body, `"first_id":"model-router"`) ||
		!strings.Contains(body, `"has_more":false`) || !strings.Contains(body, `"id":"gpt-4o-mini"`) || strings.Contains(body, "(3/4)") {
		t.Fatalf("anthropic /v1/models = %d %q", code, body)
	}

	// GET /v1/models/{id}: accepts the (x/y) suffix; auto ids work; misses are 404.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models/gpt-4o-mini%20(3/4)", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"id":"gpt-4o-mini"`) || strings.Contains(body, "(3/4)") {
		t.Fatalf("getModel suffixed = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models/auto", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"owned_by":"model-router"`) {
		t.Fatalf("getModel auto = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models/nope", "", nil, "", "")
	if code != 404 || !strings.Contains(body, `"code":"model_not_found"`) {
		t.Fatalf("getModel missing = %d %q", code, body)
	}

	chat := func(model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":`+strconvQuote(model)+`,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	}

	// Auto: claude-opus-4 (best score) is only on badchat (429) -> fail over to gpt-4o-mini.
	var hdr http.Header
	code, hdr, body = chat("model-router")
	if code != 200 {
		t.Fatalf("auto chat = %d %q", code, body)
	}
	var cr struct {
		Model   string `json:"model"`
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal([]byte(body), &cr); err != nil || cr.Model != "model-router" ||
		len(cr.Choices) != 1 || cr.Choices[0].Message.Content != "hello from fake" {
		t.Fatalf("auto chat body = %q (%v)", body, err)
	}
	if got := hdr.Get("X-Model-Router-Actual-Model"); got != "gpt-4o-mini" {
		t.Fatalf("actual model header = %q", got)
	}
	if got := hdr.Get("X-Model-Router-Provider"); got != "openrouter" {
		t.Fatalf("provider header = %q", got)
	}
	if got := hdr.Get("X-Model-Router-Upstream-Key"); got != "good1" && got != "key2" {
		t.Fatalf("upstream key header = %q", got)
	}

	// Named model + suffixed id: response model is rewritten to the canonical request.
	code, _, body = chat("gpt-4o-mini (3/4)")
	if code != 200 || !strings.Contains(body, `"model":"gpt-4o-mini"`) || !strings.Contains(body, "hello from fake") {
		t.Fatalf("suffixed chat = %d %q", code, body)
	}
	// Legacy completions path uses the same routing.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/completions",
		`{"model":"gpt-4o-mini","prompt":"hi"}`, nil, "", "")
	if code != 200 || !strings.Contains(body, "hello from fake") {
		t.Fatalf("completions = %d %q", code, body)
	}

	// Validation and not-available errors.
	if code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", `{bad`, nil, "", ""); code != 400 || !strings.Contains(b, "invalid JSON body") {
		t.Fatalf("bad json = %d %q", code, b)
	}
	if code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", `{"messages":[]}`, nil, "", ""); code != 400 || !strings.Contains(b, "model is required") {
		t.Fatalf("missing model = %d %q", code, b)
	}
	if code, _, b := chat("no-such-model-xyz"); code != 503 || !strings.Contains(b, `"code":"model_not_available"`) {
		t.Fatalf("unknown model = %d %q", code, b)
	}

	// Non-retryable 4xx passes the upstream body through untouched.
	code, _, body = chat("weird-model")
	if code != 400 || !strings.Contains(body, `"message":"bad request"`) {
		t.Fatalf("passthrough = %d %q", code, body)
	}
	// Retryable 5xx exhausts attempts -> 502 all_providers_failed.
	code, _, body = chat("err-model")
	if code != 502 || !strings.Contains(body, `"code":"all_providers_failed"`) || !strings.Contains(body, "last: 500") {
		t.Fatalf("exhausted = %d %q", code, body)
	}

	// Events + stats reflect the chat traffic (errors counted, models listed).
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	var st Stats
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("stats = %d %q", code, body)
	}
	if st.TotalRequests != 6 || st.Errors != 3 || st.TotalTokens != 45 || len(st.ByModel) == 0 || st.ByModel[0].Name != "gpt-4o-mini" {
		t.Fatalf("stats = %+v", st)
	}
	// The badchat key picked up a rate_limit cooldown + error text from the auto attempt.
	var bad *UpstreamKey
	for _, k := range store.UpstreamList() {
		if k.ID != "" && k.Label == "badchat" {
			bad = k
		}
	}
	if bad == nil || bad.Failures != 1 || bad.Status != "rate_limited" || !strings.Contains(bad.LastError, "rate limited") || bad.CooldownUntil <= time.Now().Unix() {
		t.Fatalf("badchat key after 429 = %+v", bad)
	}
}

func strconvQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func TestRouterKeyAuthAndLimits(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	chat := func(tok string, header string) (int, string) {
		headers := map[string]string{}
		if tok != "" {
			if header == "x-api-key" {
				headers["x-api-key"] = tok
			} else {
				headers["Authorization"] = "Bearer " + tok
			}
		}
		code, _, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, headers, "", "")
		return code, body
	}

	// Local mode: no router keys yet -> open.
	if code, body := chat("", ""); code != 200 {
		t.Fatalf("open mode = %d %q", code, body)
	}

	// Request-limited key: wrong key 401, valid key 200 then 429; x-api-key works.
	rk, full, err := store.AddRouter("test", 100, 1, 0)
	if err != nil {
		t.Fatalf("AddRouter: %v", err)
	}
	if code, body := chat("frk_wrong", ""); code != 401 || !strings.Contains(body, `"code":"invalid_api_key"`) || !strings.Contains(body, "invalid API key") {
		t.Fatalf("wrong key = %d %q", code, body)
	}
	if code, body := chat(full, ""); code != 200 {
		t.Fatalf("valid key = %d %q", code, body)
	}
	if code, body := chat(full, ""); code != 429 || !strings.Contains(body, `"code":"rate_limit_exceeded"`) || !strings.Contains(body, "router key request limit reached") {
		t.Fatalf("limit = %d %q", code, body)
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	sf, raw := decodeDataFile(t, store.path)
	if strings.Contains(string(raw), full) {
		t.Fatal("full router key stored in data.json")
	}
	foundHash := false
	for _, rk := range sf.Routers {
		if rk.KeyHash == hashKey(full) {
			foundHash = true
		}
	}
	if !foundHash {
		t.Fatal("router key hash missing from data.json")
	}
	// Counters recorded on the router key.
	if _, ok := store.routerByHash(hashKey(full)); !ok {
		t.Fatal("router key lookup by hash failed")
	}
	if rks := store.RouterList(); len(rks) == 0 || rks[0].ID != rk.ID || rks[0].RequestsUsed != 1 || rks[0].TokensUsed != 15 {
		t.Fatalf("router counters = %+v", rks)
	}

	// x-api-key header + disabled key.
	rk2, full2, _ := store.AddRouter("second", 0, 0, 0)
	if code, body := chat(full2, "x-api-key"); code != 200 {
		t.Fatalf("x-api-key = %d %q", code, body)
	}
	store.SetRouterEnabled(rk2.ID, false)
	if code, body := chat(full2, ""); code != 403 || !strings.Contains(body, "router key disabled") {
		t.Fatalf("disabled = %d %q", code, body)
	}

	// Expired key and token-limited key.
	_, fullExp, _ := store.AddRouter("expired", 0, 0, time.Now().Unix()-10)
	if code, body := chat(fullExp, ""); code != 429 || !strings.Contains(body, "router key expired") {
		t.Fatalf("expired = %d %q", code, body)
	}
	_, fullTok, _ := store.AddRouter("tok", 10, 0, 0)
	if code, body := chat(fullTok, ""); code != 200 {
		t.Fatalf("token key first = %d %q", code, body)
	}
	if code, body := chat(fullTok, ""); code != 429 || !strings.Contains(body, "router key token limit reached") {
		t.Fatalf("token limit = %d %q", code, body)
	}

	// /v1/models auth errors use the Anthropic shape when anthropic-version is set.
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", map[string]string{"anthropic-version": "2023-06-01", "Authorization": "Bearer frk_wrong"}, "", "")
	if code != 401 || !strings.Contains(body, `"type":"error"`) || !strings.Contains(body, `"authentication_error"`) {
		t.Fatalf("anthropic models auth error = %d %q", code, body)
	}
	// Same wrong key on chat keeps OpenAI shape.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[]}`, map[string]string{"Authorization": "Bearer frk_wrong"}, "", "")
	if code != 401 || !strings.Contains(body, `"code":"invalid_api_key"`) {
		t.Fatalf("openai auth error = %d %q", code, body)
	}
}

// ---------- slice 3: streaming + auto failover before first byte ----------

func TestStreamingPassThroughAndFailover(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	// Insertion order matters for tie-breaking: nousage is the first key offering gpt-4o-mini.
	addKey(t, srv, store, "nousage", "nousage-secret", fake.URL)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	addKey(t, srv, store, "badchat", "badchat-secret", fake.URL)
	addKey(t, srv, store, "fail500", "fail500-secret", fake.URL)

	streamReq := func(model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":`+strconvQuote(model)+`,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	}

	// All attempts fail before any byte is committed -> 502 in the OpenAI error shape.
	code, _, body := streamReq("claude-opus-4")
	if code != 502 || !strings.Contains(body, `"code":"all_providers_failed"`) {
		t.Fatalf("stream all-fail = %d %q", code, body)
	}

	// Named streaming request: raw SSE pass-through with commit headers.
	code, hdr, body := streamReq("gpt-4o-mini")
	if code != 200 {
		t.Fatalf("stream named = %d %q", code, body)
	}
	if ct := hdr.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("stream content-type = %q", ct)
	}
	if cc := hdr.Get("Cache-Control"); cc != "no-cache" {
		t.Fatalf("stream cache-control = %q", cc)
	}
	if hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || hdr.Get("X-Model-Router-Provider") != "openrouter" ||
		hdr.Get("X-Model-Router-Upstream-Key") != "nousage" {
		t.Fatalf("stream headers = %v", hdr)
	}
	if !strings.Contains(body, `"content":"hel"`) || !strings.Contains(body, `"content":"lo"`) || !strings.Contains(body, "data: [DONE]") {
		t.Fatalf("stream body = %q", body)
	}

	// Auto stream: claude-opus-4 on badchat fails (429) before commit -> fail over
	// to gpt-4o-mini (good1 is least-used now) and stream from there.
	code, hdr, body = streamReq("model-router")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || hdr.Get("X-Model-Router-Upstream-Key") != "good1" {
		t.Fatalf("auto stream = %d %v %q", code, hdr, body)
	}
	if !strings.Contains(body, "data: [DONE]") {
		t.Fatalf("auto stream body = %q", body)
	}

	// Events: 3 requests (claude stream error, gpt stream ok with estimated tokens
	// from content bytes since upstream omitted usage, auto stream ok with usage 15).
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	var st Stats
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("stats = %d %q", code, body)
	}
	if st.TotalRequests != 3 || len(st.Recent) != 3 {
		t.Fatalf("stats requests = %+v", st)
	}
	est := st.Recent[1]
	if est.Status != "ok" || est.PromptTokens != 2 || est.CompTokens != 2 || est.TotalTokens != est.PromptTokens+est.CompTokens ||
		est.ActualModel != "gpt-4o-mini" {
		t.Fatalf("estimated stream event = %+v", est)
	}
	auto := st.Recent[0]
	if auto.Status != "ok" || auto.Model != "model-router" || auto.TotalTokens != 15 || auto.ActualModel != "gpt-4o-mini" || auto.Provider != "openrouter" {
		t.Fatalf("auto stream event = %+v", auto)
	}
	if st.TotalTokens != 15+est.TotalTokens {
		t.Fatalf("total tokens = %d, want %d", st.TotalTokens, 15+est.TotalTokens)
	}

	// Upstream non-200 during a stream attempt is not committed: retryable 5xx
	// exhausts attempts -> 502 all_providers_failed.
	code, _, body = streamReq("err-model")
	if code != 502 || !strings.Contains(body, `"code":"all_providers_failed"`) || !strings.Contains(body, "last: 500") {
		t.Fatalf("stream exhausted = %d %q", code, body)
	}
}

// ---------- slice 4: Anthropic Messages + SystemOne ----------

func TestAnthropicSystemOneCustomProvider(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	badKilo, _ := store.AddUpstream("bad-kilo", "kilocode", "good-bad-kilo-secret", fake.URL, 0, 0)
	srv.probeOne(badKilo.ID)
	goodKilo, _ := store.AddUpstream("good-kilo", "kilocode", "good-kilo-secret", fake.URL, 0, 0)
	srv.probeOne(goodKilo.ID)

	anth := map[string]string{"anthropic-version": "2023-06-01"}

	// Non-stream messages: Anthropic shape, translated content, usage, headers.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"gpt-4o-mini","system":"be nice","max_tokens":100,"messages":[{"role":"user","content":"hi"}]}`, anth, "", "")
	if code != 200 {
		t.Fatalf("messages = %d %q", code, body)
	}
	var msg struct {
		ID      string `json:"id"`
		Type    string `json:"type"`
		Role    string `json:"role"`
		Model   string `json:"model"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
		Usage      struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(body), &msg); err != nil {
		t.Fatalf("messages body %q: %v", body, err)
	}
	if msg.Type != "message" || msg.Role != "assistant" || !strings.HasPrefix(msg.ID, "msg_") || msg.Model != "gpt-4o-mini" ||
		len(msg.Content) != 1 || msg.Content[0].Type != "text" || msg.Content[0].Text != "hello from fake" ||
		msg.StopReason != "end_turn" || msg.Usage.InputTokens != 10 || msg.Usage.OutputTokens != 5 {
		t.Fatalf("messages body = %s", body)
	}
	if hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || hdr.Get("X-Model-Router-Provider") != "openrouter" {
		t.Fatalf("messages headers = %v", hdr)
	}

	// Stream: generated Anthropic SSE events.
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"gpt-4o-mini","max_tokens":100,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, anth, "", "")
	if code != 200 || hdr.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("messages stream = %d %v %q", code, hdr, body)
	}
	for _, needle := range []string{"event: message_start", `"type":"message_start"`, "event: content_block_start", `"type":"text_delta"`, "hel", "lo",
		"event: content_block_stop", "event: message_delta", `"stop_reason":"end_turn"`, `"output_tokens":5`, "event: message_stop"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("messages stream missing %q in %q", needle, body)
		}
	}

	// count_tokens: local estimate, no provider call.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages/count_tokens",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hello there, how are you?"}]}`, anth, "", "")
	var ct struct {
		InputTokens int64 `json:"input_tokens"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &ct) != nil || ct.InputTokens <= 0 {
		t.Fatalf("count_tokens = %d %q", code, body)
	}

	// Tool use (non-stream): tool_use content block + stop_reason tool_use.
	toolPayload := `{"model":"gpt-4o-mini","max_tokens":200,"messages":[{"role":"user","content":"weather in Paris?"}],` +
		`"tools":[{"name":"get_weather","description":"Weather lookup","input_schema":{"type":"object","properties":{"city":{"type":"string"}}}}]}`
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages", toolPayload, anth, "", "")
	if code != 200 {
		t.Fatalf("messages tools = %d %q", code, body)
	}
	var toolMsg struct {
		Content []struct {
			Type  string `json:"type"`
			Name  string `json:"name"`
			Input struct {
				City string `json:"city"`
			} `json:"input"`
		} `json:"content"`
		StopReason string `json:"stop_reason"`
	}
	if err := json.Unmarshal([]byte(body), &toolMsg); err != nil {
		t.Fatalf("tools body: %v", err)
	}
	last := toolMsg.Content[len(toolMsg.Content)-1]
	if last.Type != "tool_use" || last.Name != "get_weather" || last.Input.City != "Paris" || toolMsg.StopReason != "tool_use" {
		t.Fatalf("tool_use message = %s", body)
	}

	// Tool use (stream): content_block_start tool_use + input_json_delta.
	streamTool := `{"model":"gpt-4o-mini","max_tokens":200,"stream":true,"messages":[{"role":"user","content":"weather in Paris?"}],` +
		`"tools":[{"name":"get_weather","input_schema":{"type":"object","properties":{"city":{"type":"string"}}}}]}`
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages", streamTool, anth, "", "")
	if code != 200 {
		t.Fatalf("messages tool stream = %d %q", code, body)
	}
	for _, needle := range []string{`"type":"tool_use"`, `"name":"get_weather"`, `"type":"input_json_delta"`, `"partial_json":"{\"city\":\"Paris\"}"`, `"stop_reason":"tool_use"`, "event: message_stop"} {
		if !strings.Contains(body, needle) {
			t.Fatalf("messages tool stream missing %q in %q", needle, body)
		}
	}

	// Validation errors keep the Anthropic shape.
	for _, tc := range []struct{ body, want string }{
		{`{bad`, "invalid JSON body"},
		{`{"model":"gpt-4o-mini","messages":[]}`, "messages is required and must not be empty"},
		{`{"messages":[{"role":"user","content":"hi"}]}`, "model is required"},
	} {
		code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/messages", tc.body, anth, "", "")
		if code != 400 || !strings.Contains(b, `"type":"error"`) || !strings.Contains(b, `"invalid_request_error"`) || !strings.Contains(b, tc.want) {
			t.Fatalf("messages validation %q = %d %q", tc.body, code, b)
		}
	}

	// SystemOne: failover from the bad Kilo key (429) to the good one; body forwarded verbatim.
	soPayload := `{"state":{"account":1},"questions":{"refund":{"type":"noul"}}}`
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/systemone", soPayload, nil, "", "")
	if code != 200 {
		t.Fatalf("systemone = %d %q", code, body)
	}
	var so struct {
		Model   string `json:"model"`
		Answers struct {
			Refund struct {
				Noul float64 `json:"noul"`
			} `json:"refund"`
		} `json:"answers"`
	}
	if err := json.Unmarshal([]byte(body), &so); err != nil || so.Model != "typesafe/jev-1.13" || so.Answers.Refund.Noul != 0.9 {
		t.Fatalf("systemone body = %q (%v)", body, err)
	}
	if hdr.Get("X-Model-Router-Upstream-Key") != "good-kilo" || hdr.Get("X-Model-Router-Actual-Model") != "typesafe/jev-1.13" {
		t.Fatalf("systemone headers = %v", hdr)
	}
	if snap, _ := store.upstreamByID(badKilo.ID); snap.Status != "rate_limited" || snap.Failures != 1 {
		t.Fatalf("bad kilo after failover = %+v", snap)
	}
	// SystemOne validation errors keep the SystemOne shape.
	for _, tc := range []struct{ body, want string }{
		{`{bad`, "invalid JSON body"},
		{`{"state":"x"}`, "questions with at least one question is required"},
		{`{"questions":{"a":{}}}`, "state is required"},
	} {
		code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/systemone", tc.body, nil, "", "")
		if code != 400 || !strings.Contains(b, `"code":400`) || !strings.Contains(b, tc.want) {
			t.Fatalf("systemone validation %q = %d %q", tc.body, code, b)
		}
	}

	// Custom provider flagged System One: lifecycle + in-use protection.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/providers",
		`{"label":"Fake Cloud","base_url":"`+fake.URL+`/v1","system_one":true}`, nil, "", "")
	if code != 201 || !strings.Contains(body, `"id":"fake-cloud"`) {
		t.Fatalf("add custom provider = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		`{"provider":"fake-cloud","api_key":"good-fc-secret"}`, nil, "", "")
	if code != 201 {
		t.Fatalf("custom provider key = %d %q", code, body)
	}
	var fcKey upstreamJSON
	_ = json.Unmarshal([]byte(body), &fcKey)
	if code, _, body := doReq(t, http.MethodDelete, ts.URL+"/api/providers/fake-cloud", "", nil, "", ""); code != 409 {
		t.Fatalf("delete in-use provider = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodDelete, ts.URL+"/api/upstream-keys/"+fcKey.ID, "", nil, "", ""); code != 200 {
		t.Fatal("delete custom key failed")
	}
	if code, _, body := doReq(t, http.MethodDelete, ts.URL+"/api/providers/fake-cloud", "", nil, "", ""); code != 200 || !strings.Contains(body, `"deleted":true`) {
		t.Fatalf("delete custom provider = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodDelete, ts.URL+"/api/providers/openrouter", "", nil, "", ""); code != 400 {
		t.Fatalf("delete built-in = %d, want 400", code)
	}

	// Anthropic auth with router keys: Anthropic error shape, x-api-key accepted.
	_, fullKey, _ := store.AddRouter("app", 0, 0, 0)
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"gpt-4o-mini","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`, anth, "", "")
	if code != 401 || !strings.Contains(body, `"type":"error"`) || !strings.Contains(body, `"authentication_error"`) {
		t.Fatalf("messages no auth = %d %q", code, body)
	}
	code, _, _ = doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"gpt-4o-mini","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`,
		map[string]string{"anthropic-version": "2023-06-01", "x-api-key": fullKey}, "", "")
	if code != 200 {
		t.Fatalf("messages x-api-key = %d", code)
	}
	// SystemOne auth error keeps the SystemOne shape.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/systemone", soPayload, nil, "", "")
	if code != 401 || !strings.Contains(body, `"code":401`) {
		t.Fatalf("systemone no auth = %d %q", code, body)
	}

	// Stats recorded the systemone event under model "systemone".
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"model":"systemone"`) || !strings.Contains(body, `"model":"gpt-4o-mini"`) {
		t.Fatalf("stats = %d %q", code, body)
	}
}

// ---------- slice 5: Responses + embeddings ----------

func TestResponsesEmbeddings(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	addKey(t, srv, store, "badchat", "badchat-secret", fake.URL)
	// Duplicate provider secrets are rejected (keeps (x/y) counts honest).
	if _, err := store.AddUpstream("dup", "openrouter", "good-secret-1", fake.URL, 0, 0); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("duplicate secret err = %v", err)
	}

	// Responses non-stream: response object, output text, usage.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/responses",
		`{"model":"gpt-4o-mini","input":"hi"}`, nil, "", "")
	if code != 200 {
		t.Fatalf("responses = %d %q", code, body)
	}
	var resp struct {
		ID     string `json:"id"`
		Object string `json:"object"`
		Model  string `json:"model"`
		Status string `json:"status"`
		Output []struct {
			Type    string `json:"type"`
			Role    string `json:"role"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
		Usage struct {
			InputTokens  int64 `json:"input_tokens"`
			OutputTokens int64 `json:"output_tokens"`
			TotalTokens  int64 `json:"total_tokens"`
		} `json:"usage"`
		Store             bool   `json:"store"`
		ParallelToolCalls bool   `json:"parallel_tool_calls"`
		IncompleteDetails any    `json:"incomplete_details"`
		Truncation        string `json:"truncation"`
	}
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatalf("responses body %q: %v", body, err)
	}
	if !strings.HasPrefix(resp.ID, "resp_") || resp.Object != "response" || resp.Model != "gpt-4o-mini" || resp.Status != "completed" ||
		len(resp.Output) != 1 || resp.Output[0].Type != "message" || resp.Output[0].Role != "assistant" ||
		len(resp.Output[0].Content) != 1 || resp.Output[0].Content[0].Type != "output_text" || resp.Output[0].Content[0].Text != "hello from fake" ||
		resp.Usage.InputTokens != 10 || resp.Usage.OutputTokens != 5 || resp.Usage.TotalTokens != 15 ||
		!resp.Store || !resp.ParallelToolCalls || resp.IncompleteDetails != nil || resp.Truncation != "disabled" {
		t.Fatalf("responses body = %s", body)
	}
	if hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || hdr.Get("X-Model-Router-Provider") != "openrouter" {
		t.Fatalf("responses headers = %v", hdr)
	}

	// Responses with a function tool -> function_call output item.
	toolReq := `{"model":"gpt-4o-mini","input":"weather?","max_output_tokens":120,` +
		`"tools":[{"type":"function","name":"get_weather","description":"Weather lookup","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}]}`
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/responses", toolReq, nil, "", "")
	if code != 200 {
		t.Fatalf("responses tools = %d %q", code, body)
	}
	var toolResp struct {
		Output []struct {
			Type      string `json:"type"`
			Name      string `json:"name"`
			Arguments string `json:"arguments"`
			CallID    string `json:"call_id"`
		} `json:"output"`
	}
	if err := json.Unmarshal([]byte(body), &toolResp); err != nil || len(toolResp.Output) == 0 {
		t.Fatalf("responses tools body = %q (%v)", body, err)
	}
	tool := toolResp.Output[len(toolResp.Output)-1]
	if tool.Type != "function_call" || tool.Name != "get_weather" || !strings.Contains(tool.Arguments, "Paris") || tool.CallID == "" {
		t.Fatalf("function_call item = %s", body)
	}

	// Responses stream: response.created / output_text.delta / completed.
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/responses",
		`{"model":"gpt-4o-mini","input":"hi","stream":true}`, nil, "", "")
	if code != 200 || hdr.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("responses stream = %d %v %q", code, hdr, body)
	}
	for _, needle := range []string{"event: response.created", "event: response.in_progress", "event: response.output_item.added",
		"event: response.output_text.delta", `"delta":"hel"`, `"delta":"lo"`, "event: response.output_text.done",
		"event: response.completed", `"status":"completed"`, `"input_tokens":10`, `"output_tokens":5`} {
		if !strings.Contains(body, needle) {
			t.Fatalf("responses stream missing %q in %q", needle, body)
		}
	}

	// Responses tool stream: function_call_arguments.delta + name.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/responses",
		`{"model":"gpt-4o-mini","input":"weather?","stream":true,"tools":[{"type":"function","name":"get_weather","parameters":{"type":"object","properties":{"city":{"type":"string"}}}}]}`, nil, "", "")
	if code != 200 {
		t.Fatalf("responses tool stream = %d %q", code, body)
	}
	if !strings.Contains(body, "event: response.function_call_arguments.delta") || !strings.Contains(body, `"name":"get_weather"`) ||
		!strings.Contains(body, `"type":"function_call"`) || !strings.Contains(body, "event: response.completed") {
		t.Fatalf("responses tool stream body = %q", body)
	}

	// Responses validation + passthrough/exhausted error behavior.
	for _, tc := range []struct{ body, want string }{
		{`{bad`, "invalid JSON body"},
		{`{"input":"hi"}`, "model is required"},
		{`{"model":"gpt-4o-mini"}`, "input is required"},
	} {
		code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/responses", tc.body, nil, "", "")
		if code != 400 || !strings.Contains(b, tc.want) {
			t.Fatalf("responses validation %q = %d %q", tc.body, code, b)
		}
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/responses", `{"model":"no-such-model","input":"hi"}`, nil, "", "")
	if code != 503 || !strings.Contains(body, `"code":"model_not_available"`) {
		t.Fatalf("responses unknown model = %d %q", code, body)
	}

	// Embeddings: routed, model rewritten, usage recorded.
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/embeddings",
		`{"model":"gpt-4o-mini","input":"hello world"}`, nil, "", "")
	if code != 200 {
		t.Fatalf("embeddings = %d %q", code, body)
	}
	var emb struct {
		Object string `json:"object"`
		Model  string `json:"model"`
		Data   []struct {
			Embedding []float64 `json:"embedding"`
		} `json:"data"`
		Usage struct {
			PromptTokens int64 `json:"prompt_tokens"`
			TotalTokens  int64 `json:"total_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(body), &emb); err != nil || emb.Model != "gpt-4o-mini" || emb.Object != "list" ||
		len(emb.Data) != 1 || len(emb.Data[0].Embedding) != 2 || emb.Data[0].Embedding[0] != 0.1 || emb.Usage.TotalTokens != 3 {
		t.Fatalf("embeddings body = %q (%v)", body, err)
	}
	if hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" {
		t.Fatalf("embeddings headers = %v", hdr)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/embeddings", `{"model":"unknown-emb","input":"x"}`, nil, "", "")
	if code != 503 || !strings.Contains(body, `"code":"model_not_available"`) {
		t.Fatalf("embeddings unknown = %d %q", code, body)
	}
	for _, tc := range []struct{ body, want string }{
		{`{bad`, "invalid JSON body"},
		{`{"input":"x"}`, "model is required"},
		{`{"model":"gpt-4o-mini"}`, "input is required"},
	} {
		code, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/embeddings", tc.body, nil, "", "")
		if code != 400 || !strings.Contains(b, tc.want) {
			t.Fatalf("embeddings validation %q = %d %q", tc.body, code, b)
		}
	}

	// Stats cover the new traffic: errors counted, success rate sane.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	var st Stats
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("stats = %d %q", code, body)
	}
	if st.Errors < 1 || st.SuccessRate <= 0 || st.SuccessRate > 100 {
		t.Fatalf("stats = %+v", st)
	}
}

// ---------- slice 6: MCP server ----------

func TestMCP(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := newApp(t, "bootstrap-secret-1")
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	if _, err := store.AddAccount("mcpoperator", "operator-pass-123", "operator"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	if err := store.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}

	type rpcEnvelopeOut struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	call := func(user, pass, body string) (int, rpcEnvelopeOut, string) {
		code, _, raw := doReq(t, http.MethodPost, ts.URL+"/mcp", body, nil, user, pass)
		var out rpcEnvelopeOut
		_ = json.Unmarshal([]byte(raw), &out)
		return code, out, raw
	}
	toolCall := func(user, pass, name, args string) (map[string]any, bool, string) {
		payload := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":` + strconvQuote(name) + `,"arguments":` + args + `}}`
		_, out, raw := call(user, pass, payload)
		if out.Error != nil {
			t.Fatalf("tools/call %s RPC error: %+v (%s)", name, out.Error, raw)
		}
		var res struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StructuredContent map[string]any `json:"structuredContent"`
			IsError           bool           `json:"isError"`
		}
		if err := json.Unmarshal(out.Result, &res); err != nil {
			t.Fatalf("tools/call %s result %s: %v", name, out.Result, err)
		}
		return res.StructuredContent, res.IsError, raw
	}

	// Unauthenticated -> 401 Basic; GET -> 405.
	if code, _, _ := call("", "", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`); code != 401 {
		t.Fatalf("mcp no auth = %d, want 401", code)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/mcp", "", nil, "admin", "bootstrap-secret-1"); code != 405 {
		t.Fatalf("mcp GET = %d, want 405", code)
	}

	// initialize echoes protocolVersion + serverInfo; notifications -> 202; ping ok.
	code, hdr, raw := doReq(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`, nil, "admin", "bootstrap-secret-1")
	if code != 200 || !strings.Contains(raw, `"protocolVersion":"2025-03-26"`) || !strings.Contains(raw, `"name":"model-router"`) {
		t.Fatalf("initialize = %d %q", code, raw)
	}
	if hdr.Get("Mcp-Session-Id") == "" {
		t.Fatal("initialize missing Mcp-Session-Id header")
	}
	if code, _, raw := call("admin", "bootstrap-secret-1", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 || raw != "" {
		t.Fatalf("notifications/initialized = %d %q", code, raw)
	}
	if _, out, raw := call("admin", "bootstrap-secret-1", `{"jsonrpc":"2.0","id":9,"method":"ping"}`); out.Error != nil || string(out.Result) != "{}" {
		t.Fatalf("ping = %s", raw)
	}

	// tools/list exposes all tools.
	_, out, raw := call("admin", "bootstrap-secret-1", `{"jsonrpc":"2.0","id":3,"method":"tools/list"}`)
	var tl struct {
		Tools []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(out.Result, &tl); err != nil {
		t.Fatalf("tools/list = %s (%v)", raw, err)
	}
	wantTools := []string{"list_models", "get_stats", "list_providers", "list_provider_keys", "list_router_keys",
		"add_provider_key", "add_router_key", "chat_completion", "rename_provider_key", "delete_provider_key", "delete_router_key", "set_model_hidden", "probe_all_keys", "probe_provider_key", "verify_provider_key_models"}
	gotTools := map[string]bool{}
	for _, tool := range tl.Tools {
		gotTools[tool.Name] = true
		if len(tool.InputSchema) == 0 {
			t.Fatalf("tool %s has no inputSchema", tool.Name)
		}
	}
	for _, n := range wantTools {
		if !gotTools[n] {
			t.Fatalf("tools/list missing %q (%v)", n, gotTools)
		}
	}
	if len(tl.Tools) != len(wantTools) {
		t.Fatalf("tools/list count = %d, want %d", len(tl.Tools), len(wantTools))
	}

	// Read tools work for operator and admin accounts.
	if sc, isErr, raw := toolCall("mcpoperator", "operator-pass-123", "list_models", `{}`); isErr || !strings.Contains(raw, "gpt-4o-mini") || sc["models"] == nil {
		t.Fatalf("operator list_models = %s %v", raw, isErr)
	}
	if sc, isErr, _ := toolCall("admin", "bootstrap-secret-1", "list_models", `{}`); isErr || sc["models"] == nil {
		t.Fatal("admin list_models failed")
	}
	if _, isErr, raw := toolCall("mcpoperator", "operator-pass-123", "list_providers", `{}`); isErr || !strings.Contains(raw, `"id":"openrouter"`) {
		t.Fatalf("list_providers = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("mcpoperator", "operator-pass-123", "get_stats", `{}`); isErr || !strings.Contains(raw, `"by_day"`) {
		t.Fatalf("get_stats = %s %v", raw, isErr)
	}

	// chat_completion works for operator and admin; returns text + actual model/provider/usage.
	sc, isErr, raw := toolCall("mcpoperator", "operator-pass-123", "chat_completion", `{"messages":[{"role":"user","content":"hi"}]}`)
	if isErr || sc["text"] != "hello from fake" || sc["actual_model"] == "" || sc["provider"] != "openrouter" {
		t.Fatalf("operator chat_completion = %s %v", raw, isErr)
	}
	sc, isErr, raw = toolCall("admin", "bootstrap-secret-1", "chat_completion", `{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`)
	if isErr || sc["text"] != "hello from fake" || sc["actual_model"] == "" || sc["provider"] != "openrouter" {
		t.Fatalf("admin chat_completion = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "chat_completion", `{"messages":[]}`); !isErr || !strings.Contains(raw, "messages is required") {
		t.Fatalf("empty messages = %s %v", raw, isErr)
	}

	// add_provider_key: validation, masked result, encrypted at rest, no secret echoed.
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "add_provider_key", `{"provider":"nope","api_key":"x"}`); !isErr || !strings.Contains(raw, "unknown provider") {
		t.Fatalf("add_provider_key unknown = %s %v", raw, isErr)
	}
	// add_provider_key accepts an empty api_key (keyless provider).
	sc, isErr, raw = toolCall("admin", "bootstrap-secret-1", "add_provider_key", `{"provider":"ovhcloud","label":"mcp-keyless","api_key":"  ","base_url":"`+fake.URL+`"}`)
	if isErr || sc["label"] != "mcp-keyless" || fmt.Sprint(sc["masked_key"]) != "no API key" {
		t.Fatalf("add_provider_key keyless = %s %v", raw, isErr)
	}
	keylessID := fmt.Sprint(sc["id"])
	if keylessID == "" || keylessID == "<nil>" {
		t.Fatalf("keyless add returned no id: %s", raw)
	}
	// rename_provider_key changes the label; validation and missing ids error.
	sc, isErr, raw = toolCall("admin", "bootstrap-secret-1", "rename_provider_key", `{"id":"`+keylessID+`","label":"  mcp-keyless-renamed  "}`)
	if isErr || sc["label"] != "mcp-keyless-renamed" || fmt.Sprint(sc["id"]) != keylessID {
		t.Fatalf("rename_provider_key = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "rename_provider_key", `{"id":"`+keylessID+`","label":"   "}`); !isErr || !strings.Contains(raw, "label is required") {
		t.Fatalf("rename blank label = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "rename_provider_key", `{"id":"missing","label":"x"}`); !isErr || !strings.Contains(raw, "key not found: missing") {
		t.Fatalf("rename missing key = %s %v", raw, isErr)
	}
	_, _, raw = toolCall("admin", "bootstrap-secret-1", "list_provider_keys", `{}`)
	if !strings.Contains(raw, "mcp-keyless-renamed") || strings.Contains(raw, `"mcp-keyless"`) {
		t.Fatalf("list after rename = %s", raw)
	}
	// probe_provider_key probes one key synchronously and returns the updated key.
	sc, isErr, raw = toolCall("mcpoperator", "operator-pass-123", "probe_provider_key", `{"id":"`+keylessID+`"}`)
	if isErr || fmt.Sprint(sc["id"]) != keylessID || fmt.Sprint(sc["masked_key"]) != "no API key" {
		t.Fatalf("probe_provider_key = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "probe_provider_key", `{}`); !isErr || !strings.Contains(raw, "id is required") {
		t.Fatalf("probe_provider_key missing id = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "probe_provider_key", `{"id":"missing"}`); !isErr || !strings.Contains(raw, "key not found: missing") {
		t.Fatalf("probe_provider_key missing key = %s %v", raw, isErr)
	}
	// verify_provider_key_models starts verifying all probed models of one key.
	sc, isErr, raw = toolCall("mcpoperator", "operator-pass-123", "verify_provider_key_models", `{"id":"`+keylessID+`"}`)
	if isErr || sc["started"] != true || fmt.Sprint(sc["models"]) != "1" || fmt.Sprint(sc["id"]) != keylessID {
		t.Fatalf("verify_provider_key_models = %s %v", raw, isErr)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "verify_provider_key_models", `{"id":"missing"}`); !isErr || !strings.Contains(raw, "key not found: missing") {
		t.Fatalf("verify_provider_key_models missing key = %s %v", raw, isErr)
	}
	sc, isErr, raw = toolCall("admin", "bootstrap-secret-1", "add_provider_key", `{"provider":"openrouter","label":"mcp-added","api_key":"good-mcp-secret","base_url":"`+fake.URL+`"}`)
	if isErr || sc["label"] != "mcp-added" || sc["provider"] != "openrouter" || sc["enabled"] != true {
		t.Fatalf("add_provider_key = %s %v", raw, isErr)
	}
	if !strings.Contains(fmt.Sprint(sc["masked_key"]), "cret") {
		t.Fatalf("masked_key = %v", sc["masked_key"])
	}
	if strings.Contains(raw, "good-mcp-secret") {
		t.Fatalf("add_provider_key leaked secret: %s", raw)
	}
	sf, rawData := decodeDataFile(t, store.path)
	foundEnc := false
	for _, uk := range sf.Upstream {
		if strings.HasPrefix(uk.SecretEnc, "enc:v") {
			foundEnc = true
		}
	}
	if !foundEnc || strings.Contains(string(rawData), "good-mcp-secret") {
		t.Fatal("mcp-added secret not encrypted in data.json")
	}
	_, _, raw = toolCall("admin", "bootstrap-secret-1", "list_provider_keys", `{}`)
	if !strings.Contains(raw, "mcp-added") || strings.Contains(raw, "good-mcp-secret") {
		t.Fatalf("list_provider_keys = %s", raw)
	}
	// New keys are verified automatically: without any explicit verify call,
	// the background probe+verify records an ok check for the probed model.
	waitFor(t, "mcp-added auto-verified", func() bool {
		for _, uk := range store.UpstreamList() {
			if uk.Label == "mcp-added" {
				return uk.ModelChecks["gpt-4o-mini"].Status == "ok"
			}
		}
		return false
	})

	// add_router_key returns the full key once; it gates /v1/models until deleted.
	sc, isErr, raw = toolCall("admin", "bootstrap-secret-1", "add_router_key", `{"label":"mcp-router"}`)
	if isErr || !strings.HasPrefix(fmt.Sprint(sc["key"]), "frk_") {
		t.Fatalf("add_router_key = %s %v", raw, isErr)
	}
	mcpKey := fmt.Sprint(sc["key"])
	rkObj, _ := sc["router_key"].(map[string]any)
	if rkObj["label"] != "mcp-router" || rkObj["key_hash"] != nil {
		t.Fatalf("router_key result = %v", sc["router_key"])
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", ""); code != 401 {
		t.Fatalf("models without router key = %d, want 401", code)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer " + mcpKey}, "", ""); code != 200 {
		t.Fatalf("models with created router key = %d, want 200", code)
	}
	// delete_router_key: admin ok, then /v1/models is open again.
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "delete_router_key", `{"id":"`+rkObj["id"].(string)+`"}`); isErr {
		t.Fatalf("delete_router_key = %s %v", raw, isErr)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", ""); code != 200 {
		t.Fatalf("models after router key delete = %d, want 200", code)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "delete_router_key", `{"id":"missing"}`); !isErr || !strings.Contains(raw, "key not found: missing") {
		t.Fatalf("delete missing router key = %s %v", raw, isErr)
	}

	// delete_provider_key: removes the mcp-added key; unknown id errors.
	sc, _, raw = toolCall("admin", "bootstrap-secret-1", "list_provider_keys", `{}`)
	if keysList, _ := sc["provider_keys"].([]any); len(keysList) == 0 {
		t.Fatalf("no provider keys listed: %s", raw)
	}
	// find the mcp-added key id by label
	var mcpID string
	for _, k := range store.UpstreamList() {
		if k.Label == "mcp-added" {
			mcpID = k.ID
		}
	}
	if mcpID == "" {
		t.Fatal("mcp-added key not in store")
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "delete_provider_key", `{"id":"`+mcpID+`"}`); isErr {
		t.Fatalf("delete_provider_key = %s %v", raw, isErr)
	}
	_, _, raw = toolCall("admin", "bootstrap-secret-1", "list_provider_keys", `{}`)
	if strings.Contains(raw, "mcp-added") {
		t.Fatalf("deleted provider key still listed: %s", raw)
	}
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "delete_provider_key", `{"id":"missing"}`); !isErr || !strings.Contains(raw, "key not found: missing") {
		t.Fatalf("delete missing provider key = %s %v", raw, isErr)
	}

	// Unknown tool and unknown method.
	if _, isErr, raw := toolCall("admin", "bootstrap-secret-1", "no_such_tool", `{}`); !isErr || !strings.Contains(raw, "unknown tool: no_such_tool") {
		t.Fatalf("unknown tool = %s %v", raw, isErr)
	}
	if _, out, raw := call("admin", "bootstrap-secret-1", `{"jsonrpc":"2.0","id":7,"method":"bogus/method"}`); out.Error == nil || out.Error.Code != -32601 || !strings.Contains(out.Error.Message, "method not found") {
		t.Fatalf("unknown method = %s", raw)
	}
	// Malformed JSON -> -32700 parse error, HTTP 200.
	code, out, raw = call("admin", "bootstrap-secret-1", `{bad`)
	if code != 200 || out.Error == nil || out.Error.Code != -32700 {
		t.Fatalf("parse error = %d %s", code, raw)
	}
	// Bad tools/call params -> -32602.
	if _, out, raw := call("admin", "bootstrap-secret-1", `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":"oops"}`); out.Error == nil || out.Error.Code != -32602 {
		t.Fatalf("invalid params = %s", raw)
	}
}

// ---------- per-model access verification ----------

func TestVerifyModelsAndModelScopedFailures(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	// Manual add+probe WITHOUT seeding checks: nothing is exposed until verified.
	k, err := store.AddUpstream("trial", "openrouter", "trial-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID)

	modelMap := func() map[string]ModelDetail {
		m := map[string]ModelDetail{}
		for _, d := range store.ModelsDetail() {
			m[d.Canonical] = d
		}
		return m
	}
	// Before verification no probed model is exposed (recent-ok rule).
	if m, present := modelMap()["gemini-3.5-flash"]; present {
		t.Fatalf("before verify gemini-3.5-flash should be hidden = %+v", m)
	}
	if _, present := modelMap()["gpt-4o-mini"]; present {
		t.Fatalf("before verify gpt-4o-mini should be hidden")
	}

	// Async verification: 202 with model count, then each model is checked.
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+k.ID+"/verify-models", "", nil, "", "")
	if code != 202 || !strings.Contains(body, `"started":true`) || !strings.Contains(body, `"models":4`) {
		t.Fatalf("verify start = %d %q", code, body)
	}
	waitFor(t, "trial verification", func() bool {
		if srv.verifyingKey(k.ID) {
			return false
		}
		for _, uk := range store.UpstreamList() {
			if uk.ID != k.ID {
				continue
			}
			for _, raw := range []string{"gpt-4o-mini", "claude-opus-4", "gemini-3.5-flash", "qwen3.8-max"} {
				if _, ok := uk.ModelChecks[raw]; !ok {
					return false
				}
			}
			return true
		}
		return false
	})
	var checks map[string]ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID {
			checks = uk.ModelChecks
		}
	}
	if checks["gpt-4o-mini"].Status != "ok" || checks["claude-opus-4"].Status != "ok" ||
		checks["gemini-3.5-flash"].Status != "unavailable" || checks["qwen3.8-max"].Status != "unavailable" ||
		!strings.Contains(checks["gemini-3.5-flash"].Error, "not available on your plan") {
		t.Fatalf("checks = %+v", checks)
	}
	// DTO exposes verified/blocked counts and verifying=false.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/upstream-keys", "", nil, "", "")
	var list []upstreamJSON
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list) != 1 {
		t.Fatalf("keys list = %d %q", code, body)
	}
	if list[0].ModelsVerified != 2 || list[0].ModelsBlocked != 2 || list[0].Verifying || list[0].ModelsCount != 4 {
		t.Fatalf("keys DTO = %+v", list[0])
	}

	// Models table: verified allowed models appear; blocked ones are removed entirely.
	mm := modelMap()
	if m := mm["gpt-4o-mini"]; m.Available != 1 || m.Total != 1 || m.Verified != 1 || m.Blocked != 0 || m.DisplayID != "gpt-4o-mini (1/1)" {
		t.Fatalf("gpt-4o-mini after verify = %+v", m)
	}
	if m, present := mm["gemini-3.5-flash"]; present {
		t.Fatalf("gemini-3.5-flash after verify should be removed = %+v", m)
	}

	chat := func(model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":`+strconvQuote(model)+`,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	}
	// Blocked model is skipped by routing: named request answers 503, not a 403 from upstream.
	if code, _, body := chat("gemini-3.5-flash"); code != 503 || !strings.Contains(body, `"code":"model_not_available"`) {
		t.Fatalf("blocked model chat = %d %q", code, body)
	}
	if code, _, body := chat("gpt-4o-mini"); code != 200 || !strings.Contains(body, "hello from fake") {
		t.Fatalf("allowed model chat = %d %q", code, body)
	}
	// Auto routing only picks accessible models (and works).
	if code, hdr, body := chat("model-router"); code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "claude-opus-4" {
		t.Fatalf("auto chat = %d %v %q", code, hdr, body)
	}

	// Endpoint validation: unknown key -> 404, key without probed models -> 400.
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/missing/verify-models", "", nil, "", ""); code != 404 {
		t.Fatalf("verify missing key = %d, want 404", code)
	}
	if _, err := store.AddUpstream("no-models", "openrouter", "badmodels-1", fake.URL, 0, 0); err != nil {
		t.Fatalf("add no-models key: %v", err)
	}
	var noModelsID string
	for _, uk := range store.UpstreamList() {
		if uk.Label == "no-models" {
			noModelsID = uk.ID
		}
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+noModelsID+"/verify-models", "", nil, "", "")
	if code != 400 || !strings.Contains(body, "no probed models") {
		t.Fatalf("verify without models = %d %q", code, body)
	}
	// Verify all enabled keys with models.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/verify-models", "", nil, "", "")
	if code != 202 || !strings.Contains(body, `"started":true`) {
		t.Fatalf("verify all = %d %q", code, body)
	}
	waitFor(t, "verify all done", func() bool { return !srv.verifyingKey(k.ID) })

	// A model-scoped 403 during a real request must not mark the whole key
	// invalid; it marks that model unavailable and routing skips it next time.
	scoped, err := store.AddUpstream("scoped", "openrouter", "scoped-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("add scoped key: %v", err)
	}
	srv.probeOne(scoped.ID)
	store.RecordModelCheck(scoped.ID, "mystery-model", "ok", "") // previously verified; upstream now rejects it
	code, _, body = chat("mystery-model")
	if code != 502 || !strings.Contains(body, `"code":"all_providers_failed"`) {
		t.Fatalf("scoped 403 chat = %d %q", code, body)
	}
	snap, _ := store.upstreamByID(scoped.ID)
	if snap.Status != "ok" || snap.Failures != 0 {
		t.Fatalf("scoped key after model-scoped 403 = %+v", snap)
	}
	var scopedCheck ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == scoped.ID {
			scopedCheck = uk.ModelChecks["mystery-model"]
		}
	}
	if scopedCheck.Status != "unavailable" || !strings.Contains(scopedCheck.Error, "not permitted") {
		t.Fatalf("scoped model check = %+v", scopedCheck)
	}
	// Second request is skipped (503) without touching the upstream again.
	code, _, body = chat("mystery-model")
	if code != 503 || !strings.Contains(body, `"code":"model_not_available"`) {
		t.Fatalf("scoped second chat = %d %q", code, body)
	}
	// modelScopedFailure unit checks.
	for _, tc := range []struct {
		status int
		body   string
		want   bool
	}{
		{403, `{"error":{"message":"model not available on your plan"}}`, true},
		{403, `{"error":{"message":"model not permitted for this plan"}}`, true},
		{403, `{"error":{"message":"account suspended"}}`, false},
		{400, `{"error":{"message":"bad request"}}`, false},
		{400, `{"error":{"message":"invalid model: foo"}}`, true},
		{404, `{"error":{"message":"model not found"}}`, true},
		{429, `{"error":{"message":"model rate limit"}}`, false},
	} {
		if got := modelScopedFailure(tc.status, tc.body); got != tc.want {
			t.Fatalf("modelScopedFailure(%d, %s) = %v, want %v", tc.status, tc.body, got, tc.want)
		}
	}
}

// ---------- playground: signed-in session instead of mandatory router key ----------

func TestPlaygroundChatSession(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := newApp(t, "bootstrap-secret-1")
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	if _, _, err := store.AddRouter("app", 0, 0, 0); err != nil {
		t.Fatalf("AddRouter: %v", err)
	}
	if _, err := store.AddAccount("poperator", "operator-pass-1", "operator"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(user, pass string) *http.Cookie {
		resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {user}, "password": {pass}})
		if err != nil {
			t.Fatalf("login %s: %v", user, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 303 {
			t.Fatalf("login %s = %d", user, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookie {
				return c
			}
		}
		t.Fatalf("login %s set no session cookie", user)
		return nil
	}
	postChat := func(c *http.Cookie, body string) (int, http.Header, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/playground/chat", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Origin", ts.URL)
		if c != nil {
			req.AddCookie(c)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("playground chat: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, resp.Header, string(b)
	}

	cookie := login("admin", "bootstrap-secret-1")
	// Named model via the signed-in session (no router key): works even though
	// /v1/chat/completions itself is gated by router keys.
	code, hdr, body := postChat(cookie, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || !strings.Contains(body, "hello from fake") || !strings.Contains(body, `"model":"gpt-4o-mini"`) {
		t.Fatalf("playground named = %d %q", code, body)
	}
	if hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || hdr.Get("X-Model-Router-Provider") != "openrouter" {
		t.Fatalf("playground headers = %v", hdr)
	}
	// Auto model via the session.
	code, hdr, body = postChat(cookie, `{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || !strings.Contains(body, `"model":"model-router"`) {
		t.Fatalf("playground auto = %d %v %q", code, hdr, body)
	}
	// /v1 still requires a router key.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 401 || !strings.Contains(body, "missing API key") {
		t.Fatalf("/v1 without router key = %d %q", code, body)
	}
	// No session: 401 JSON, no provider call.
	if code, _, body := postChat(nil, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`); code != 401 || !strings.Contains(body, `"code":"unauthorized"`) {
		t.Fatalf("playground no session = %d %q", code, body)
	}
	// Basic auth works for scripted/admin clients on the API too.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/playground/chat", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "admin", "bootstrap-secret-1")
	if code != 200 || !strings.Contains(body, "hello from fake") {
		t.Fatalf("playground basic auth = %d %q", code, body)
	}
	// A stored operator session can use the playground too.
	opCookie := login("poperator", "operator-pass-1")
	code, _, body = postChat(opCookie, `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || !strings.Contains(body, "hello from fake") {
		t.Fatalf("playground operator = %d %q", code, body)
	}
	// Validation errors keep the OpenAI error shape.
	if code, _, body := postChat(cookie, `{bad`); code != 400 || !strings.Contains(body, "invalid JSON body") {
		t.Fatalf("playground bad json = %d %q", code, body)
	}
	if code, _, body := postChat(cookie, `{"messages":[]}`); code != 400 || !strings.Contains(body, "model is required") {
		t.Fatalf("playground missing model = %d %q", code, body)
	}

	// Events record the playground traffic, but router-key counters stay untouched
	// (playground and MCP chat run as the console user, not as a router key).
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "admin", "bootstrap-secret-1")
	var st Stats
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("stats = %d %q", code, body)
	}
	if st.TotalRequests < 3 || len(st.ByModel) == 0 {
		t.Fatalf("stats after playground = %+v", st)
	}
	if rks := store.RouterList(); len(rks) != 1 || rks[0].RequestsUsed != 0 || rks[0].TokensUsed != 0 {
		t.Fatalf("router key counters after playground = %+v", rks)
	}
}

// ---------- sessions survive restarts (persisted as hashed tokens) ----------

func TestSessionsPersistAcrossRestart(t *testing.T) {
	store, path, master := tempStore(t)
	cfg := Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-stable", ProbeTimeout: 5 * time.Second, UpstreamTimeout: 5 * time.Second}
	newTS := func(st *Store) *httptest.Server {
		srv := NewServer(cfg, st)
		ts := httptest.NewServer(http.HandlerFunc(srv.route))
		t.Cleanup(ts.Close)
		return ts
	}
	reload := func() *Store {
		t.Helper()
		st, err := LoadStore(path, master)
		if err != nil {
			t.Fatalf("LoadStore: %v", err)
		}
		return st
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	login := func(ts *httptest.Server, user, pass string) *http.Cookie {
		t.Helper()
		resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {user}, "password": {pass}})
		if err != nil {
			t.Fatalf("login %s: %v", user, err)
		}
		resp.Body.Close()
		if resp.StatusCode != 303 {
			t.Fatalf("login %s = %d", user, resp.StatusCode)
		}
		for _, c := range resp.Cookies() {
			if c.Name == sessionCookie {
				return c
			}
		}
		t.Fatalf("login %s set no cookie", user)
		return nil
	}
	getMe := func(ts *httptest.Server, c *http.Cookie) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/me", nil)
		req.AddCookie(c)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("GET /api/me: %v", err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp.StatusCode, string(b)
	}

	ts1 := newTS(store)
	boot := login(ts1, "admin", "pw-stable")
	if code, body := getMe(ts1, boot); code != 200 || !strings.Contains(body, `"bootstrap":true`) {
		t.Fatalf("bootstrap login = %d %q", code, body)
	}
	acct, err := store.AddAccount("sess-operator", "operator-pass-1", "operator")
	if err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	view := login(ts1, "sess-operator", "operator-pass-1")
	if code, body := getMe(ts1, view); code != 200 || !strings.Contains(body, `"role":"operator"`) {
		t.Fatalf("operator login = %d %q", code, body)
	}

	// data.json holds SHA-256 hashes of session tokens, never the cookie values.
	sf, raw := decodeDataFile(t, path)
	if strings.Contains(string(raw), boot.Value) || strings.Contains(string(raw), view.Value) {
		t.Fatal("raw session token stored in data.json")
	}
	hashes := map[string]bool{}
	for _, sess := range sf.Sessions {
		hashes[sess.TokenHash] = true
	}
	if !hashes[hashKey(boot.Value)] || !hashes[hashKey(view.Value)] {
		t.Fatal("session token hashes missing from data.json")
	}

	// Restart: reload store from disk with a fresh Server; old cookies still work.
	store2 := reload()
	ts2 := newTS(store2)
	if code, body := getMe(ts2, boot); code != 200 || !strings.Contains(body, `"bootstrap":true`) || !strings.Contains(body, `"username":"admin"`) {
		t.Fatalf("bootstrap session after restart = %d %q", code, body)
	}
	if code, body := getMe(ts2, view); code != 200 || !strings.Contains(body, `"username":"sess-operator"`) || !strings.Contains(body, `"role":"operator"`) {
		t.Fatalf("operator session after restart = %d %q", code, body)
	}
	req, _ := http.NewRequest(http.MethodGet, ts2.URL+"/", nil)
	req.AddCookie(view)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET / after restart: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("UI with persisted session = %d, want 200", resp.StatusCode)
	}

	// Role changes apply live to existing sessions, across restarts too.
	store2.SetAccountRole(acct.ID, "admin")
	if err := store2.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	store3 := reload()
	ts3 := newTS(store3)
	if code, body := getMe(ts3, view); code != 200 || !strings.Contains(body, `"role":"admin"`) {
		t.Fatalf("role change reflected = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts3.URL+"/api/router-keys", `{}`, map[string]string{"Cookie": view.Name + "=" + view.Value, "Origin": ts3.URL}, "", ""); code != 201 {
		t.Fatalf("promoted operator write with persisted session = %d, want 201", code)
	}

	// Password reset invalidates that account's persisted sessions.
	store3.SetAccountPassword(acct.ID, "new-pass-9999")
	if err := store3.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	store4 := reload()
	ts4 := newTS(store4)
	if code, _ := getMe(ts4, view); code != 401 {
		t.Fatalf("old session after password reset = %d, want 401", code)
	}
	if _, ok := store4.SessionByHash(hashKey(view.Value), time.Now().Unix()); ok {
		t.Fatal("password reset did not delete the session record")
	}
	// Log out deletes the persisted session too.
	v2 := login(ts4, "sess-operator", "new-pass-9999")
	if code, _ := getMe(ts4, v2); code != 200 {
		t.Fatalf("relogin after password reset = %d", code)
	}
	req, _ = http.NewRequest(http.MethodPost, ts4.URL+"/logout", nil)
	req.Header.Set("Origin", ts4.URL)
	req.AddCookie(v2)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 303 {
		t.Fatalf("logout = %d", resp.StatusCode)
	}
	store4 = reload()
	ts5 := newTS(store4)
	if code, _ := getMe(ts5, v2); code != 401 {
		t.Fatalf("logged-out session after restart = %d, want 401", code)
	}

	// Expired sessions are rejected and pruned on load.
	store4.AddSession(hashKey("expired-token"), &principal{Username: "admin", Role: "admin", Bootstrap: true}, time.Now().Add(-time.Hour).Unix())
	if err := store4.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	store5 := reload()
	if _, ok := store5.SessionByHash(hashKey("expired-token"), time.Now().Unix()); ok {
		t.Fatal("expired session survived load pruning")
	}
	ts6 := newTS(store5)
	if code, _ := getMe(ts6, &http.Cookie{Name: sessionCookie, Value: "expired-token"}); code != 401 {
		t.Fatalf("expired session request = %d, want 401", code)
	}
	// Disabling an account invalidates its live session.
	if code, _ := getMe(ts6, boot); code != 200 {
		t.Fatalf("bootstrap session on final instance = %d", code)
	}
	if _, err := store5.AddAccount("disabled-s", "disabled-pass-1", "operator"); err != nil {
		t.Fatalf("AddAccount: %v", err)
	}
	dis := login(ts6, "disabled-s", "disabled-pass-1")
	if code, _ := getMe(ts6, dis); code != 200 {
		t.Fatalf("disabled-s login = %d", code)
	}
	var disID string
	for _, a := range store5.AccountsList() {
		if a.Username == "disabled-s" {
			disID = a.ID
		}
	}
	store5.SetAccountEnabled(disID, false)
	if code, _ := getMe(ts6, dis); code != 401 {
		t.Fatalf("disabled account session = %d, want 401", code)
	}
}

// The viewer role was removed: legacy viewer accounts are disabled (fail
// closed) and their sessions dropped instead of gaining operator access.
func TestLegacyViewerRoleFailsClosed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "data.json")
	master := make([]byte, 32)
	legacy := `{"version":1,"accounts":[{"id":"a1","username":"oldviewer","role":"viewer","salt":"00","pass_hash":"00","iterations":1,"enabled":true,"created_at":1}],"sessions":[{"token_hash":"abc","username":"oldviewer","role":"viewer","created_at":1,"expires_at":9999999999}]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadStore(path, master)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	acct, ok := store.AccountByUsername("oldviewer")
	if !ok || acct.Enabled || acct.Role != "operator" {
		t.Fatalf("legacy account = %+v ok=%v, want disabled", acct, ok)
	}
	if _, ok := store.SessionByHash("abc", 1000); ok {
		t.Fatal("legacy viewer session survived")
	}
	if _, err := store.AddAccount("newviewer", "some-pass-123", "viewer"); err == nil || !strings.Contains(err.Error(), "admin or operator") {
		t.Fatalf("AddAccount(viewer) err = %v, want role rejection", err)
	}
	for _, r := range []string{"viewer", "root", ""} {
		if validRole(r) {
			t.Errorf("validRole(%q) = true", r)
		}
	}
	if !validRole("admin") || !validRole("operator") {
		t.Error("admin/operator must be valid roles")
	}
}

// CanonicalModel groups the same model across providers even when ids differ
// by provider namespace, separators (dots vs dashes), variants (:free / -free /
// -preview) or trailing availability suffixes.
func TestCanonicalModelCases(t *testing.T) {
	cases := map[string]string{
		"openai/gpt-4o-mini":                     "gpt-4o-mini",
		"gpt-4o-mini":                            "gpt-4o-mini",
		"GPT-4O-Mini (2/3)":                      "gpt-4o-mini",
		"google/gemini-2.0-flash":                "gemini-2-0-flash",
		"models/gemini-2.0-flash":                "gemini-2-0-flash",
		"anthropic/claude-sonnet-4.5":            "claude-sonnet-4-5",
		"meta-llama/llama-3.3-70b-instruct:free": "llama-3-3-70b-instruct",
		"z-ai/glm-4.5":                           "glm-4-5",
		"deepseek/v3":                            "v3",
		"step-5-preview:free":                    "step-5",
		"stepfun/step-5":                         "step-5",
		"particle-1":                             "particle-1",
		"particle-ai/particle-1":                 "particle-1",
		"crowllm/solarmini4":                     "solarmini4",
		"solarmini4":                             "solarmini4",
		"muse-ember-1-1":                         "muse-ember-1-1",
		"muse-ember-1.1":                         "muse-ember-1-1",
		"glm-5-3-flash-free":                     "glm-5-3-flash",
		"glm-5.3-flash-free":                     "glm-5-3-flash",
		"z-ai/glm-5.3-flash:free":                "glm-5-3-flash",
		"crowllm/solar-mini4:free":               "solar-mini4",
		"solar-mini4:free":                       "solar-mini4",
		"crowllm/laguna-xs-2-1:free":             "laguna-xs-2-1",
		"laguna-xs-2.1:free":                     "laguna-xs-2-1",
		"~anthropic/claude-opus-latest":          "claude-opus-latest",
		"openrouter/openai-gpt-sol-latest":       "gpt-sol-latest",
		"some_org/Model__With..Odd--Separators ": "model-with-odd-separators",
		// Hyphenated vendor prefixes used by gateways such as Inferbase fold
		// onto the same base model as slash-prefixed/unprefixed ids.
		"zai-glm-5-3-flash":                 "glm-5-3-flash",
		"zai-glm-5-3-flash:fp4":             "glm-5-3-flash",
		"openai-gpt-oss-20b":                "gpt-oss-20b",
		"google-gemma-4-31b-it":             "gemma-4-31b-it",
		"meta-llama-3-3-70b-instruct":       "llama-3-3-70b-instruct",
		"microsoft-phi-4":                   "phi-4",
		"nvidia-nemotron-3-ultra-550b-a55b": "nemotron-3-ultra-550b-a55b",
		// Gateway router aliases keep their namespace instead of collapsing
		// into one fake "free" / "auto" model.
		"openrouter/free":        "openrouter-free",
		"kilo-auto/free":         "kilo-auto-free",
		"vaaya/free":             "vaaya-free",
		"openrouter/auto":        "openrouter-auto",
		"openrouter/auto-code":   "openrouter-auto-code",
		"openrouter/auto-beta":   "openrouter-auto-beta",
		"openrouter/fusion":      "openrouter-fusion",
		"openrouter/pareto-code": "openrouter-pareto-code",
		"kilo-auto/balanced":     "kilo-auto-balanced",
	}
	for in, want := range cases {
		if got := CanonicalModel(in); got != want {
			t.Errorf("CanonicalModel(%q) = %q, want %q", in, got, want)
		}
	}
	// Same canonical id from different raw ids groups into one model with
	// provider counts from both keys.
	store, _, _ := tempStore(t)
	k1, _ := store.AddUpstream("k1", "openrouter", "sk1", "", 0, 0)
	k2, _ := store.AddUpstream("k2", "tokenrouter", "sk2", "", 0, 0)
	store.mu.Lock()
	store.data.Upstream[0].Models = []string{"step-5-preview:free", "particle-1", "muse-ember-1-1", "crowllm/solarmini4"}
	store.data.Upstream[1].Models = []string{"stepfun/step-5", "particle-ai/particle-1", "muse-ember-1.1", "solarmini4"}
	store.indexStale = true
	store.mu.Unlock()
	for _, raw := range []string{"step-5-preview:free", "particle-1", "muse-ember-1-1", "crowllm/solarmini4"} {
		store.RecordModelCheck(k1.ID, raw, "ok", "")
	}
	for _, raw := range []string{"stepfun/step-5", "particle-ai/particle-1", "muse-ember-1.1", "solarmini4"} {
		store.RecordModelCheck(k2.ID, raw, "ok", "")
	}
	got := map[string]string{}
	for _, m := range store.ModelsDetail() {
		got[m.Canonical] = m.DisplayID
	}
	for _, want := range [][2]string{
		{"step-5", "step-5 (2/2)"},
		{"particle-1", "particle-1 (2/2)"},
		{"muse-ember-1-1", "muse-ember-1-1 (2/2)"},
		{"solarmini4", "solarmini4 (2/2)"},
	} {
		if got[want[0]] != want[1] {
			t.Errorf("grouped model %q = %q, want %q (all: %v)", want[0], got[want[0]], want[1], got)
		}
	}
	if len(got) != 4 {
		t.Errorf("model count = %d, want 4: %v", len(got), got)
	}
}

// Hidden-model keys stored under old canonical names (with dots / prefixes)
// keep hiding the model after canonicalization rules change.
func TestHiddenModelsMigrateOnLoad(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data.json")
	raw := `{"version":1,"hidden_models":{"deepseek-v4.1-flash":true,"openai/gpt-4o":true}}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	store, err := LoadStore(path, make([]byte, 32))
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if !store.IsModelHidden("deepseek-v4-1-flash") || !store.IsModelHidden("gpt-4o") {
		t.Fatalf("hidden models not migrated: %+v", store.data.HiddenModels)
	}
	if store.IsModelHidden("deepseek-v4.1-flash") {
		t.Fatalf("old canonical hidden key kept: %+v", store.data.HiddenModels)
	}
}

// Keyless providers (IPv4 example from the request: OVHcloud AI Endpoints
// anonymous free tier) can be added with an empty API key: no Authorization
// header is sent upstream, the key is labeled "no API key", and empty keys for
// the same provider are not treated as duplicates.
func TestKeylessProviderNoAuthHeader(t *testing.T) {
	var mu sync.Mutex
	var authHeaders, paths []string
	anon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		authHeaders = append(authHeaders, r.Header.Get("Authorization"))
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			fmt.Fprint(w, `{"object":"list","data":[{"id":"Qwen3.5-397B-A17B"}]}`)
		case "/chat/completions":
			fmt.Fprint(w, `{"id":"x","object":"chat.completion","model":"Qwen3.5-397B-A17B","choices":[{"message":{"role":"assistant","content":"hi from anon"}}],"usage":{"prompt_tokens":2,"completion_tokens":2,"total_tokens":4}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer anon.Close()

	srv, store, ts := setup(t)
	// Blank/whitespace-only api_key is accepted and reported as "no API key".
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		fmt.Sprintf(`{"provider":"ovhcloud","label":"anon ovh","api_key":"   ","base_url":%q}`, anon.URL), nil, "", "")
	if code != 201 || !strings.Contains(body, `"masked_key":"no API key"`) {
		t.Fatalf("keyless add = %d %q", code, body)
	}
	var added upstreamJSON
	_ = json.Unmarshal([]byte(body), &added)
	waitFor(t, "keyless probe ok", func() bool {
		snap, ok := store.upstreamByID(added.ID)
		return ok && snap.Status == "ok" && len(snap.Models) == 1
	})
	mu.Lock()
	sawProbe := false
	for i, h := range authHeaders {
		if h != "" {
			mu.Unlock()
			t.Fatalf("keyless upstream request %s carried Authorization %q", paths[i], h)
		}
		if paths[i] == "/models" {
			sawProbe = true
		}
	}
	mu.Unlock()
	if !sawProbe {
		t.Fatal("no keyless probe request recorded")
	}

	// Named model and model-router auto both route using the anonymous key.
	store.RecordModelCheck(added.ID, "Qwen3.5-397B-A17B", "ok", "")
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"qwen3-5-397b-a17b","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || !strings.Contains(body, "hi from anon") || hdr.Get("X-Model-Router-Upstream-Key") != "anon ovh" {
		t.Fatalf("keyless named chat = %d key=%q %q", code, hdr.Get("X-Model-Router-Upstream-Key"), body)
	}
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "qwen3-5-397b-a17b" {
		t.Fatalf("keyless auto chat = %d %q", code, body)
	}

	// A second empty key for the same provider is not a "duplicate".
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		fmt.Sprintf(`{"provider":"ovhcloud","label":"anon ovh 2","api_key":"","base_url":%q}`, anon.URL), nil, "", "")
	if code != 201 {
		t.Fatalf("second keyless key = %d %q", code, body)
	}
	_ = srv

	// Every upstream call (probe + chat) went out without Authorization.
	mu.Lock()
	defer mu.Unlock()
	for i, h := range authHeaders {
		if h != "" {
			t.Fatalf("keyless upstream request %s carried Authorization %q", paths[i], h)
		}
	}
}

func TestRenameProviderKey(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k := addKey(t, srv, store, "old label", "good-rename-secret", fake.URL)

	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+k.ID+"/rename",
		`{"label":"  new label  "}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"label":"new label"`) || !strings.Contains(body, `"id":"`+k.ID+`"`) {
		t.Fatalf("rename = %d %q", code, body)
	}
	// Only the label changes: secret, provider, status and counters stay intact.
	snap, _ := store.upstreamByID(k.ID)
	if snap.Label != "new label" || snap.Secret != "good-rename-secret" || snap.Provider != "openrouter" || snap.Status != "ok" {
		t.Fatalf("renamed key changed more than label: %+v", snap)
	}
	// Chat still routes and reports the new label in the response header.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Upstream-Key") != "new label" {
		t.Fatalf("chat after rename = %d key=%q %q", code, hdr.Get("X-Model-Router-Upstream-Key"), body)
	}
	// Validation errors and unknown key.
	long := strings.Repeat("a", 121)
	for _, tc := range []struct {
		path, body, want string
		status           int
	}{
		{"/api/upstream-keys/" + k.ID + "/rename", `{"label":"   "}`, "label is required", 400},
		{"/api/upstream-keys/" + k.ID + "/rename", `{}`, "label is required", 400},
		{"/api/upstream-keys/" + k.ID + "/rename", `{"label":` + strconvQuote(long) + `}`, "label is required", 400},
		{"/api/upstream-keys/" + k.ID + "/rename", `{bad`, "bad JSON", 400},
		{"/api/upstream-keys/missing/rename", `{"label":"x"}`, "key not found", 404},
	} {
		if c, _, b := doReq(t, http.MethodPost, ts.URL+tc.path, tc.body, nil, "", ""); c != tc.status || !strings.Contains(b, tc.want) {
			t.Fatalf("rename validation %s %s = %d %q, want %d %q", tc.path, tc.body, c, b, tc.status, tc.want)
		}
	}
	// New label persists across reload.
	reloaded, err := LoadStore(store.path, store.masterKey)
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if got, ok := reloaded.upstreamByID(k.ID); !ok || got.Label != "new label" {
		t.Fatalf("reloaded key = %+v ok=%v", got, ok)
	}
}

func TestVerifyContinuesAfter402AndAutoFailover(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k := addKey(t, srv, store, "trial402", "trial402-secret", fake.URL)

	chat := func(ts *httptest.Server, model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":`+strconvQuote(model)+`,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	}

	// Previously-verified (seeded by addKey) models later rejected with a
	// model-scoped 402 fail over past the two opus models to the allowed
	// qwen3.8-max, and must not mark the whole key exhausted.
	code, hdr, body := chat(ts, "model-router")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "qwen3-8-max" {
		t.Fatalf("auto before verify = %d %v %q", code, hdr, body)
	}
	snap, _ := store.upstreamByID(k.ID)
	if snap.Status != "ok" || snap.Failures != 0 || snap.CooldownUntil != 0 {
		t.Fatalf("key after model-scoped 402 failover = %+v", snap)
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID != k.ID {
			continue
		}
		if c := uk.ModelChecks["claude-opus-4.8"]; c.Status != "unavailable" || !strings.Contains(c.Error, "wallet balance") {
			t.Fatalf("402 model check = %+v", c)
		}
		if c := uk.ModelChecks["qwen3.8-max"]; c.Status != "ok" {
			t.Fatalf("qwen3.8-max check = %+v", c)
		}
	}

	// Verify continues past 402 and checks the whole catalog: 2 ok, 2 unavailable.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+k.ID+"/verify-models", "", nil, "", "")
	if code != 202 {
		t.Fatalf("verify start = %d %q", code, body)
	}
	waitFor(t, "verify trial402", func() bool {
		if srv.verifyingKey(k.ID) {
			return false
		}
		for _, uk := range store.UpstreamList() {
			if uk.ID == k.ID {
				for _, raw := range []string{"claude-opus-4.8", "claude-opus-5", "gpt-4o-mini", "qwen3.8-max"} {
					if _, ok := uk.ModelChecks[raw]; !ok {
						return false
					}
				}
				return true
			}
		}
		return false
	})
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/upstream-keys", "", nil, "", "")
	var list []upstreamJSON
	if code != 200 || json.Unmarshal([]byte(body), &list) != nil || len(list) != 1 {
		t.Fatalf("keys list = %d %q", code, body)
	}
	if list[0].ModelsVerified != 2 || list[0].ModelsBlocked != 2 || list[0].Verifying || list[0].ModelsCount != 4 {
		t.Fatalf("DTO after 402 verification = %+v", list[0])
	}
	mm := map[string]ModelDetail{}
	for _, m := range store.ModelsDetail() {
		mm[m.Canonical] = m
	}
	if m, present := mm["claude-opus-4-8"]; present {
		t.Fatalf("claude-opus-4-8 should be removed after unavailable verification = %+v", m)
	}
	if m := mm["qwen3-8-max"]; m.Available != 1 || m.Verified != 1 || m.DisplayID != "qwen3-8-max (1/1)" {
		t.Fatalf("qwen3-8-max = %+v", m)
	}
	if m := mm["gpt-4o-mini"]; m.Available != 1 || m.Verified != 1 {
		t.Fatalf("gpt-4o-mini = %+v", m)
	}
	// 402 model-scoped classification unit check.
	if !modelScopedFailure(402, `{"error":{"message":"No active plan was found on this account and the wallet balance can't cover this model"}}`) {
		t.Fatal("model-scoped 402 not detected")
	}
	if modelScopedFailure(402, `{"error":{"message":"insufficient credits"}}`) {
		t.Fatal("account-wide 402 should stay key-level")
	}

	// Part 2: auto keeps failing over past the first 6 models on model-scoped
	// rejections until it reaches the allowed 10th model.
	fake2 := fakeUpstream(t)
	srv2, store2, ts2 := setup(t)
	long := addKey(t, srv2, store2, "longtrial", "longtrial-secret", fake2.URL)
	code, hdr, body = chat(ts2, "model-router")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" {
		t.Fatalf("auto dynamic failover = %d %v %q", code, hdr, body)
	}
	snap2, _ := store2.upstreamByID(long.ID)
	if snap2.Status != "ok" || snap2.Failures != 0 || snap2.CooldownUntil != 0 {
		t.Fatalf("longtrial key = %+v", snap2)
	}
	checksCount, unavailable := 0, 0
	for _, uk := range store2.UpstreamList() {
		if uk.ID != long.ID {
			continue
		}
		for _, c := range uk.ModelChecks {
			checksCount++
			if c.Status == "unavailable" {
				unavailable++
			}
		}
		if c := uk.ModelChecks["gpt-4o-mini"]; c.Status != "ok" {
			t.Fatalf("gpt-4o-mini check = %+v", c)
		}
	}
	if checksCount != 10 || unavailable != 9 {
		t.Fatalf("checks = %d (unavailable %d), want 10 (9 unavailable)", checksCount, unavailable)
	}
	// Verification now finishes with 1 ok, 9 unavailable; auto routes to the
	// verified-accessible model immediately.
	code, _, _ = doReq(t, http.MethodPost, ts2.URL+"/api/upstream-keys/"+long.ID+"/verify-models", "", nil, "", "")
	if code != 202 {
		t.Fatalf("longtrial verify start = %d", code)
	}
	waitFor(t, "longtrial verify done", func() bool {
		if srv2.verifyingKey(long.ID) {
			return false
		}
		for _, uk := range store2.UpstreamList() {
			if uk.ID == long.ID {
				for _, m := range uk.Models {
					if uk.ModelChecks[m].Status == "" {
						return false
					}
				}
				return true
			}
		}
		return false
	})
	code, _, body = doReq(t, http.MethodGet, ts2.URL+"/api/upstream-keys", "", nil, "", "")
	var list2 []upstreamJSON
	if code != 200 || json.Unmarshal([]byte(body), &list2) != nil || len(list2) != 1 {
		t.Fatalf("longtrial DTO = %d %q", code, body)
	}
	if list2[0].ModelsVerified != 1 || list2[0].ModelsBlocked != 9 {
		t.Fatalf("longtrial DTO = %+v", list2[0])
	}
}

func TestCanonicalCollisionPrefersAccessibleFreeVariant(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k := addKey(t, srv, store, "collide", "collide-secret", fake.URL)
	// The key lists a blocked paid raw model first and its accessible :free
	// sibling second, both canonicalizing to "deepseek-v4-flash". The index must
	// pick the accessible raw variant, not blindly keep the first one.
	code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys/"+k.ID+"/verify-models", "", nil, "", "")
	if code != 202 {
		t.Fatalf("verify start = %d", code)
	}
	waitFor(t, "collide verify done", func() bool {
		if srv.verifyingKey(k.ID) {
			return false
		}
		for _, uk := range store.UpstreamList() {
			if uk.ID == k.ID {
				for _, raw := range []string{"deepseek-v4-flash", "deepseek-v4-flash:free"} {
					if _, ok := uk.ModelChecks[raw]; !ok {
						return false
					}
				}
				return true
			}
		}
		return false
	})
	var mm ModelDetail
	found := false
	for _, m := range store.ModelsDetail() {
		if m.Canonical == "deepseek-v4-flash" {
			mm, found = m, true
		}
	}
	if !found {
		t.Fatalf("canonical deepseek-v4-flash missing from ModelsDetail")
	}
	if mm.Available != 1 || mm.Verified != 1 || mm.Blocked != 0 || mm.DisplayID != "deepseek-v4-flash (1/1)" {
		t.Fatalf("canonical collision detail = %+v", mm)
	}
	// Routing a named request now uses the accessible :free raw variant.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"deepseek-v4-flash","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "deepseek-v4-flash" || !strings.Contains(body, "hello from fake") {
		t.Fatalf("collision chat = %d %v %q", code, hdr, body)
	}
	// The raw model actually sent upstream was the :free one.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", "")
	if code != 200 || !strings.Contains(body, `"id":"deepseek-v4-flash"`) || strings.Contains(body, "(1/1)") {
		t.Fatalf("/v1/models after collision fix = %d %q", code, body)
	}
}

// Models are only exposed/routed when verified ok within the last 30 days:
// never-checked, stale-ok, and unavailable pairs are all excluded, and a
// repeated ok check refreshes the timestamp so successes don't expire.
func TestVerifiedWithinWindowOnly(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k, err := store.AddUpstream("window", "openrouter", "good-window-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID) // probed models: [gpt-4o-mini]

	has := func() bool {
		for _, m := range store.ModelsDetail() {
			if m.Canonical == "gpt-4o-mini" {
				return true
			}
		}
		return false
	}
	chatCode := func() int {
		code, _, _ := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
		return code
	}
	// Never verified: hidden from catalog and not routable.
	if has() {
		t.Fatal("unverified model exposed")
	}
	if code := chatCode(); code != 503 {
		t.Fatalf("unverified chat = %d, want 503", code)
	}
	// Stale ok (31 days old): still hidden.
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "ok", "")
	store.mu.Lock()
	store.data.Upstream[0].ModelChecks["gpt-4o-mini"] = ModelCheck{Status: "ok", CheckedAt: time.Now().Unix() - 31*24*60*60}
	store.indexStale = true
	store.mu.Unlock()
	if has() {
		t.Fatal("stale-ok model exposed")
	}
	// Fresh ok via a repeated check refreshes the timestamp (dedupe must not
	// keep the stale CheckedAt for ok outcomes).
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "ok", "")
	if !has() {
		t.Fatal("fresh-ok model not exposed after refresh")
	}
	if code := chatCode(); code != 200 {
		t.Fatalf("fresh-ok chat = %d, want 200", code)
	}
	// Aged past the window again (simulate by backdating): hidden + unroutable.
	store.mu.Lock()
	store.data.Upstream[0].ModelChecks["gpt-4o-mini"] = ModelCheck{Status: "ok", CheckedAt: time.Now().Unix() - 31*24*60*60}
	store.indexStale = true
	store.mu.Unlock()
	if has() {
		t.Fatal("aged-out model still exposed")
	}
	if code := chatCode(); code != 503 {
		t.Fatalf("aged-out chat = %d, want 503", code)
	}
	// Stats models_exposed follows the same rule.
	if st := store.Stats(); st.ModelsExposed != 0 {
		t.Fatalf("ModelsExposed = %d, want 0 for aged-out model", st.ModelsExposed)
	}
}

// A key added via the REST API is probed and then verified automatically:
// working models become exposed without any manual verify-models call, and
// rejected models stay hidden.
func TestNewKeyAutoVerifiesOnCreate(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys",
		fmt.Sprintf(`{"provider":"openrouter","label":"auto-trial","api_key":"trial-secret","base_url":%q}`, fake.URL), nil, "", "")
	if code != 201 {
		t.Fatalf("create key = %d %q", code, body)
	}
	var created struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	waitFor(t, "auto-verification of all 4 models", func() bool {
		if srv.verifyingKey(created.ID) {
			return false
		}
		for _, uk := range store.UpstreamList() {
			if uk.ID == created.ID {
				if len(uk.Models) == 0 {
					return false
				}
				for _, raw := range uk.Models {
					if _, ok := uk.ModelChecks[raw]; !ok {
						return false
					}
				}
				return true
			}
		}
		return false
	})
	var checks map[string]ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == created.ID {
			checks = uk.ModelChecks
		}
	}
	if checks["gpt-4o-mini"].Status != "ok" || checks["claude-opus-4"].Status != "ok" ||
		checks["gemini-3.5-flash"].Status != "unavailable" || checks["qwen3.8-max"].Status != "unavailable" {
		t.Fatalf("auto checks = %+v", checks)
	}
	present := map[string]bool{}
	for _, m := range store.ModelsDetail() {
		present[m.Canonical] = true
	}
	if !present["gpt-4o-mini"] || present["gemini-3.5-flash"] || present["qwen3.8-max"] {
		t.Fatalf("catalog after auto-verify = %v", present)
	}
}

// Verification must treat 429 as transient: never record the rate-limited
// model as unavailable/error, pause for the hinted Retry-After, and resume
// with the remaining models (cheap :free models checked first).
func TestVerifyRateLimitPausesAndResumes(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, _ := setup(t)
	origSleep := verifySleep
	var slept []time.Duration
	verifySleep = func(d time.Duration) { slept = append(slept, d) }
	t.Cleanup(func() { verifySleep = origSleep })

	rl429.Store(1) // first chat completion (free-b:free, checked first) -> 429 "in 2 s"
	t.Cleanup(func() { rl429.Store(0) })

	k, err := store.AddUpstream("rl", "openrouter", "rl-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID)
	if started := srv.startVerify(k.ID); !started {
		t.Fatal("startVerify returned false")
	}
	waitFor(t, "rate-limited verification resume", func() bool { return !srv.verifyingKey(k.ID) })

	var checks map[string]ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID {
			checks = uk.ModelChecks
		}
	}
	if checks["free-b:free"].Status != "ok" || checks["paid-a"].Status != "ok" {
		t.Fatalf("checks after resume = %+v", checks)
	}
	if len(checks) != 2 {
		t.Fatalf("transient 429 must not leave extra check entries: %+v", checks)
	}
	sawPause := false
	for _, d := range slept {
		if d == 2*time.Second {
			sawPause = true
		}
	}
	if !sawPause {
		t.Fatalf("expected a 2s pause from the 'in 2 s' hint, slept=%v", slept)
	}

	// An hourly-style 429 ("in 57 min 4 s") is not slept on inline: the run
	// schedules a deferred resume, keeps the verifying flag, records nothing
	// for the rate-limited models, and finishes cleanly once the resume runs.
	type deferred struct {
		wait time.Duration
		fire func()
	}
	afterCh := make(chan deferred, 4)
	origAfter := verifyAfter
	verifyAfter = func(d time.Duration, f func()) { afterCh <- deferred{d, f} }
	t.Cleanup(func() { verifyAfter = origAfter })

	rlLong429.Store(1) // first request 429 (57m), then succeeding
	t.Cleanup(func() { rlLong429.Store(0) })
	long, err := store.AddUpstream("rl-long", "openrouter", "rl-long-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(long.ID)
	slept = nil
	verifySleep = func(d time.Duration) { slept = append(slept, d) }
	srv.startVerify(long.ID)

	var d deferred
	select {
	case d = <-afterCh:
	case <-time.After(3 * time.Second):
		t.Fatal("deferred resume was not scheduled")
	}
	if d.wait != 57*time.Minute+4*time.Second {
		t.Fatalf("deferred wait = %v, want 57m4s", d.wait)
	}
	if !srv.verifyingKey(long.ID) {
		t.Fatal("verifying flag should stay set while a resume is scheduled")
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID == long.ID && len(uk.ModelChecks) != 0 {
			t.Fatalf("rate-limited model was recorded: %+v", uk.ModelChecks)
		}
	}
	for _, sd := range slept {
		if sd > 0 {
			t.Fatalf("57m wait must not sleep inline, slept=%v", slept)
		}
	}
	// Firing the deferred resume verifies the remaining models.
	d.fire()
	waitFor(t, "deferred resume complete", func() bool { return !srv.verifyingKey(long.ID) })
	var longChecks map[string]ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == long.ID {
			longChecks = uk.ModelChecks
		}
	}
	if longChecks["free-y:free"].Status != "ok" || longChecks["paid-x"].Status != "ok" {
		t.Fatalf("checks after deferred resume = %+v", longChecks)
	}
}

func TestOrderVerifyModelsAndRetryHint(t *testing.T) {
	got := orderVerifyModels([]string{"paid-1", "paid-2:free", "paid-3"})
	want := []string{"paid-2:free", "paid-1", "paid-3"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("orderVerifyModels = %v, want %v", got, want)
		}
	}
	cases := map[string]time.Duration{
		"Rate limit reached. You can send your next request in 26 s.":          26 * time.Second,
		"Rate limit reached. You can send your next request in 57 min 4 s.":    57*time.Minute + 4*time.Second,
		"You can send your next request in 2 min.":                             2 * time.Minute,
		"Rate limit reached. You can send your next request in 1 hour 30 min.": 90 * time.Minute,
		"no hint here": 0,
	}
	for body, want := range cases {
		if got := parseRetryHint(body); got != want {
			t.Errorf("parseRetryHint(%q) = %v, want %v", body, got, want)
		}
	}
}

// Rate limits with only a body hint ("next request in 30 s", no Retry-After)
// must pause the key for routing and probing, not just 60 s / retry blindly.
func TestRateLimitHintPausesKey(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	// Probe error path: GET /models 429 with "in 120 s" hint.
	bh, err := store.AddUpstream("badhint", "openrouter", "badhint-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(bh.ID)
	snap, _ := store.upstreamByID(bh.ID)
	if snap.Status != "rate_limited" || snap.CooldownUntil < time.Now().Unix()+100 {
		t.Fatalf("probe hint cooldown = status %q until %d", snap.Status, snap.CooldownUntil)
	}

	// Chat error path: key with a verified model that 429s with "in 30 s".
	k, err := store.AddUpstream("rlh", "openrouter", "rlh-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID)
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "ok", "")
	chat := func(model string) (int, string) {
		code, _, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			`{"model":`+strconvQuote(model)+`,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
		return code, body
	}
	if code, _ := chat("gpt-4o-mini"); code != 502 {
		t.Fatalf("first chat with rate-limited key = %d, want 502", code)
	}
	snap, _ = store.upstreamByID(k.ID)
	if snap.Status != "rate_limited" || snap.CooldownUntil < time.Now().Unix()+25 {
		t.Fatalf("chat hint cooldown = status %q until %d (want ~30s)", snap.Status, snap.CooldownUntil)
	}
	// While paused, routing skips the key entirely (no upstream call).
	if code, body := chat("gpt-4o-mini"); code != 503 || !strings.Contains(body, "model_not_available") {
		t.Fatalf("chat while paused = %d %q, want 503 model_not_available", code, body)
	}

	// Periodic automatic probes skip paused keys; manual passes force them.
	store.mu.Lock()
	before := int64(42)
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			uk.LastChecked = before
			uk.CooldownUntil = time.Now().Unix() + 3600
		}
	}
	store.mu.Unlock()
	srv.probeAll(true)
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID && uk.LastChecked != before {
			t.Fatalf("automatic probe touched paused key (last_checked %d)", uk.LastChecked)
		}
	}
	srv.probeAll(false)
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID && uk.LastChecked == before {
			t.Fatal("manual probeAll(false) did not probe paused key")
		}
	}
}

// Verification must not spend requests on a key that is already cooling down
// from a rate limit: it schedules a resume at cooldown expiry instead, then
// verifies and clears the pause once the key answers OK again.
func TestVerifyDefersWhileKeyInCooldown(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, _ := setup(t)

	type deferred struct {
		wait time.Duration
		fire func()
	}
	afterCh := make(chan deferred, 4)
	origAfter := verifyAfter
	verifyAfter = func(d time.Duration, f func()) { afterCh <- deferred{d, f} }
	t.Cleanup(func() { verifyAfter = origAfter })
	origSleep := verifySleep
	verifySleep = func(time.Duration) {}
	t.Cleanup(func() { verifySleep = origSleep })

	k, err := store.AddUpstream("cool", "openrouter", "good-cool-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID) // models: [gpt-4o-mini], no checks yet
	store.NoteRateLimit(k.ID, 3600, "rate limited earlier")

	if !srv.startVerify(k.ID) {
		t.Fatal("startVerify returned false")
	}
	var d deferred
	select {
	case d = <-afterCh:
	case <-time.After(3 * time.Second):
		t.Fatal("verification did not defer for key cooldown")
	}
	if d.wait < 55*time.Minute || d.wait > time.Hour {
		t.Fatalf("deferred wait = %v, want ~1h", d.wait)
	}
	if !srv.verifyingKey(k.ID) {
		t.Fatal("verifying flag should stay set while deferred")
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID && len(uk.ModelChecks) != 0 {
			t.Fatalf("checks recorded while key was paused: %+v", uk.ModelChecks)
		}
	}
	// Simulate cooldown expiry + deferred timer firing: verification runs,
	// records ok and clears the rate_limited pause.
	store.mu.Lock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			uk.CooldownUntil = 0
		}
	}
	store.mu.Unlock()
	d.fire()
	waitFor(t, "deferred verification complete", func() bool { return !srv.verifyingKey(k.ID) })
	snap, _ := store.upstreamByID(k.ID)
	if snap.Status != "ok" || snap.CooldownUntil != 0 {
		t.Fatalf("key after verified resume = status %q cooldown %d", snap.Status, snap.CooldownUntil)
	}
	var check ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID {
			check = uk.ModelChecks["gpt-4o-mini"]
		}
	}
	if check.Status != "ok" {
		t.Fatalf("gpt-4o-mini check after resume = %+v", check)
	}
}

// When several providers offer the same selected model, the one with the
// highest measured tokens/sec wins; unknown throughput ranks behind known.
func TestRoutingPrefersHighestThroughput(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k1 := addKey(t, srv, store, "slow", "good-slow-secret", fake.URL)
	k2 := addKey(t, srv, store, "fast", "good-fast-secret", fake.URL)
	k3 := addKey(t, srv, store, "unknown", "good-unknown-secret", fake.URL)

	// Ignore tiny/fast samples (probes etc.).
	store.RecordThroughput(k1.ID, "gpt-4o-mini", 1, 5000)
	store.RecordThroughput(k1.ID, "gpt-4o-mini", 50, 0)
	if len(store.UpstreamList()[0].ModelTPS) != 0 && store.UpstreamList()[0].ModelTPS["gpt-4o-mini"] != 0 {
		t.Fatalf("tiny/fast sample recorded: %+v", store.UpstreamList()[0].ModelTPS)
	}
	store.RecordThroughput(k1.ID, "gpt-4o-mini", 50, 1000)  // 50 t/s
	store.RecordThroughput(k2.ID, "gpt-4o-mini", 200, 1000) // 200 t/s
	// EWMA smoothing: 0.3*new + 0.7*old = 0.3*100 + 0.7*50 = 65 t/s.
	store.RecordThroughput(k1.ID, "gpt-4o-mini", 100, 1000)

	cands := store.CandidatesFor("gpt-4o-mini")
	if len(cands) != 3 {
		t.Fatalf("candidates = %d, want 3", len(cands))
	}
	if cands[0].Snap.ID != k2.ID || cands[1].Snap.ID != k1.ID || cands[2].Snap.ID != k3.ID {
		t.Fatalf("candidate order = %s/%s/%s, want fast/slow/unknown", cands[0].Snap.Label, cands[1].Snap.Label, cands[2].Snap.Label)
	}
	if cands[0].TPS != 200 || cands[1].TPS < 64.9 || cands[1].TPS > 65.1 || cands[2].TPS != 0 {
		t.Fatalf("candidate tps = %v/%v/%v, want 200/65/0", cands[0].TPS, cands[1].TPS, cands[2].TPS)
	}
	// Named-model request goes to the fastest provider.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Upstream-Key") != "fast" {
		t.Fatalf("chat routed to %q (code %d) body=%q, want fast", hdr.Get("X-Model-Router-Upstream-Key"), code, body)
	}

	// A successful slow-but-real completion updates throughput on its own.
	// (RecordAttempt path: 40 completion tokens over 500 ms => 80 t/s; EWMA
	// with previous 65 => 0.3*80 + 0.7*65 = 69.5, fast stays 200.)
	store.RecordThroughput(k1.ID, "gpt-4o-mini", 40, 500)
	for _, uk := range store.UpstreamList() {
		if uk.ID == k1.ID {
			if got := uk.ModelTPS["gpt-4o-mini"]; got < 69.4 || got > 69.6 {
				t.Fatalf("EWMA tps = %v, want ~69.5", got)
			}
		}
	}
}

// Hidden models stay on the Models page (flagged + grayed in the UI) but are
// removed from /v1/models, /v1/models/{id}, routing, auto mode, embeddings,
// playground and stats until unhidden.
func TestHiddenModels(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)

	// Hide by canonical id.
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/models/hide",
		`{"model":"gpt-4o-mini","hidden":true}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"hidden":true`) {
		t.Fatalf("hide = %d %q", code, body)
	}
	// Admin list still shows it with hidden flag; viewer-safe read too.
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/models", "", nil, "", "")
	var all []ModelDetail
	if code != 200 || json.Unmarshal([]byte(body), &all) != nil {
		t.Fatalf("/api/models = %d %q", code, body)
	}
	foundHidden := false
	for _, m := range all {
		if m.Canonical == "gpt-4o-mini" {
			foundHidden = m.Hidden
		}
	}
	if !foundHidden {
		t.Fatalf("/api/models missing hidden model or flag: %+v", all)
	}
	// Public catalog, single-model lookup and stats exclude it.
	if _, _, b := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", ""); strings.Contains(b, "gpt-4o-mini") || !strings.Contains(b, "model-router") {
		t.Fatalf("/v1/models leaked hidden model: %s", b)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models/gpt-4o-mini", "", nil, "", ""); code != 404 {
		t.Fatalf("/v1/models/gpt-4o-mini code=%d, want 404", code)
	}
	// Chat, auto mode, playground and embeddings all refuse it.
	for _, tc := range []struct{ path, body, wantCode string }{
		{"/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, `"model_not_available"`},
		{"/v1/chat/completions", `{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`, `"no_available_provider"`},
		{"/api/playground/chat", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, `"model_not_available"`},
		{"/v1/embeddings", `{"model":"gpt-4o-mini","input":"hi"}`, `"model_not_available"`},
	} {
		if c, _, b := doReq(t, http.MethodPost, ts.URL+tc.path, tc.body, nil, "", ""); c != 503 || !strings.Contains(b, tc.wantCode) {
			t.Fatalf("%s hidden model = %d %q, want 503 %s", tc.path, c, b, tc.wantCode)
		}
	}
	if st := store.Stats(); st.ModelsExposed != 0 {
		t.Fatalf("ModelsExposed = %d, want 0 while only model is hidden", st.ModelsExposed)
	}
	// MCP list_models excludes hidden too; set_model_hidden unhides it.
	if code, _, b := doReq(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_models","arguments":{}}}`, nil, "", ""); code != 200 || strings.Contains(b, "gpt-4o-mini") {
		t.Fatalf("MCP list_models leaked hidden model: %d %s", code, b)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/mcp",
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"set_model_hidden","arguments":{"model":"gpt-4o-mini","hidden":false}}}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"hidden":false`) || strings.Contains(body, `"isError":true`) {
		t.Fatalf("MCP set_model_hidden unhide = %d %s", code, body)
	}
	if _, _, b := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", ""); !strings.Contains(b, `"id":"gpt-4o-mini"`) || strings.Contains(b, "(1/1)") {
		t.Fatalf("/v1/models after unhide = %s", b)
	}
	if c, _, b := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", ""); c != 200 || !strings.Contains(b, "hello from fake") {
		t.Fatalf("chat after unhide = %d %q", c, b)
	}
	// Hidden models cannot slip back in through an alternate raw id or suffix.
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/models/hide",
		`{"model":"gpt-4o-mini (1/1)","hidden":true}`, nil, "", ""); code != 200 {
		t.Fatalf("hide via suffixed id = %d, want 200", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/models/hide",
		`{"model":"no-such-model","hidden":true}`, nil, "", ""); code != 404 {
		t.Fatalf("hide unknown model = %d, want 404", code)
	}
}

// "every provider is rate limiting this model. please retry" (and similar
// retry hints) must not be treated as a key-level rate limit: the model is
// marked ok, the key stays healthy, routing fails over to another provider,
// and the busy provider's throughput is pinned to the slowest value so it is
// chosen only when no other provider offers the model.
func TestRetryHintMarksModelOkAndSlowest(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)

	wow := addKey(t, srv, store, "wow", "wow-secret", fake.URL)
	good := addKey(t, srv, store, "good", "good-secret-1", fake.URL)
	unknown := addKey(t, srv, store, "unknown", "good-secret-2", fake.URL)
	_ = unknown
	// Make the busy "wow" provider the preferred one first (500 t/s) so the
	// request actually hits it, then it must drop to the slowest rank.
	store.RecordThroughput(wow.ID, "gpt-4o-mini", 500, 1000)
	store.RecordThroughput(good.ID, "gpt-4o-mini", 100, 1000)
	if c := store.CandidatesFor("gpt-4o-mini"); len(c) != 3 || c[0].Snap.ID != wow.ID {
		t.Fatalf("pre-chat candidate order wrong: %+v", c)
	}

	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Upstream-Key") != "good" || !strings.Contains(body, "hello from fake") {
		t.Fatalf("chat failover = %d key=%q body=%q", code, hdr.Get("X-Model-Router-Upstream-Key"), body)
	}
	// wow: model marked ok, key not paused, throughput pinned to the slowest.
	var wowTPS float64
	var wowCheck ModelCheck
	for _, uk := range store.UpstreamList() {
		if uk.ID == wow.ID {
			wowTPS = uk.ModelTPS["gpt-4o-mini"]
			wowCheck = uk.ModelChecks["gpt-4o-mini"]
			if uk.Status != "ok" || uk.CooldownUntil != 0 || uk.Failures != 0 {
				t.Fatalf("retry-hint paused/invalidated the key: %+v", uk)
			}
		}
	}
	if wowCheck.Status != "ok" || wowTPS != retrySlowTPS {
		t.Fatalf("wow after retry hint: check=%+v tps=%v (want ok, %v)", wowCheck, wowTPS, retrySlowTPS)
	}
	// Order now: measured good (100), unknown (0), retry-slow wow (-1).
	cands := store.CandidatesFor("gpt-4o-mini")
	if len(cands) != 3 || cands[0].Snap.ID != good.ID || cands[1].TPS != 0 || cands[2].Snap.ID != wow.ID || cands[2].TPS != retrySlowTPS {
		t.Fatalf("post-retry order = %+v", cands)
	}
	// If no other provider offers the model, wow is still tried (last resort).
	store.SetUpstreamEnabled(good.ID, false)
	store.SetUpstreamEnabled(unknown.ID, false)
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", ""); code != 502 || !strings.Contains(body, "all_providers_failed") {
		t.Fatalf("last-resort chat = %d %q, want 502 all_providers_failed", code, body)
	}
	// Model stays exposed via wow's ok check.
	exposed := false
	for _, m := range store.ModelsDetail() {
		if m.Canonical == "gpt-4o-mini" {
			exposed = true
		}
	}
	if !exposed {
		t.Fatal("gpt-4o-mini should stay exposed despite retry hint")
	}

	// Streaming failover: wow preferred again -> retry hint -> next provider streams.
	store.SetUpstreamEnabled(good.ID, true)
	store.SetUpstreamEnabled(unknown.ID, true)
	store.RecordThroughput(wow.ID, "gpt-4o-mini", 900, 1000)
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Upstream-Key") != "good" || !strings.Contains(body, "hel") {
		t.Fatalf("stream failover = %d key=%q body=%q", code, hdr.Get("X-Model-Router-Upstream-Key"), body)
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID == wow.ID {
			if uk.Status != "ok" || uk.CooldownUntil != 0 || uk.ModelTPS["gpt-4o-mini"] != retrySlowTPS {
				t.Fatalf("wow after stream retry hint: status=%q cd=%d tps=%v", uk.Status, uk.CooldownUntil, uk.ModelTPS["gpt-4o-mini"])
			}
		}
	}
}

// Verification treats retry-hint responses as "ok + slowest": models stay
// exposed, no key-level rate-limit pause is recorded and checking continues.
func TestVerifyRetryHintMarksOkSlowest(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, _ := setup(t)
	k, err := store.AddUpstream("wow", "openrouter", "wow-secret", fake.URL, 0, 0)
	if err != nil {
		t.Fatalf("AddUpstream: %v", err)
	}
	srv.probeOne(k.ID) // models: gpt-4o-mini, claude-opus-4
	if !srv.startVerify(k.ID) {
		t.Fatal("startVerify returned false")
	}
	waitFor(t, "wow verification", func() bool { return !srv.verifyingKey(k.ID) })
	snap, _ := store.upstreamByID(k.ID)
	if snap.Status != "ok" || snap.CooldownUntil != 0 {
		t.Fatalf("key paused by retry hint: status=%q cooldown=%d", snap.Status, snap.CooldownUntil)
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID != k.ID {
			continue
		}
		for _, raw := range []string{"gpt-4o-mini", "claude-opus-4"} {
			if uk.ModelChecks[raw].Status != "ok" {
				t.Fatalf("%s check = %+v, want ok", raw, uk.ModelChecks[raw])
			}
			if uk.ModelTPS[raw] != retrySlowTPS {
				t.Fatalf("%s tps = %v, want %v", raw, uk.ModelTPS[raw], retrySlowTPS)
			}
		}
	}
	seen := map[string]bool{}
	for _, m := range store.ModelsDetail() {
		seen[m.Canonical] = true
	}
	if !seen["gpt-4o-mini"] || !seen["claude-opus-4"] {
		t.Fatalf("retry-hint models not exposed: %v", seen)
	}
}

func TestRetryHintDetection(t *testing.T) {
	cases := []struct {
		status int
		body   string
		want   bool
	}{
		{429, `{"error":{"message":"every provider is rate limiting this model. please retry"}}`, true},
		{503, `{"error":{"message":"upstream busy, please try again"}}`, true},
		{500, `{"error":{"message":"RETRY later"}}`, true},
		{401, `{"error":{"message":"invalid key, please retry"}}`, false}, // auth stays authoritative
		{402, `{"error":{"message":"insufficient credits, retry"}}`, false},
		{429, `{"error":{"message":"Rate limit reached. next request in 26 s."}}`, false},
		{200, `retry`, false},
		{0, `retry`, false},
	}
	for _, tc := range cases {
		if got := retryHintApplies(tc.status, tc.body); got != tc.want {
			t.Errorf("retryHintApplies(%d, %q) = %v, want %v", tc.status, tc.body, got, tc.want)
		}
	}
}

// Built-in providers include the OpenAI-compatible APIs from
// Built-in provider catalog with expected base URLs.
func TestBuiltinProvidersCatalog(t *testing.T) {
	want := map[string]string{
		"aethercomputee":     "https://api.aethercomputee.com/v1",
		"agnesai":            "https://apihub.agnes-ai.com/v1",
		"aihorde":            "https://oai.aihorde.net/v1",
		"aihubmix":           "https://aihubmix.com/v1",
		"aionlabs":           "https://api.aionlabs.ai/v1",
		"amdradeoncloud":     "https://developer.amd.com.cn/radeon/api/v1",
		"amdtokenlab":        "https://api.tokenlab.amd.com/v1",
		"architectinference": "https://router.inference.ai.exchange/v1",
		"axforge":            "https://api.axforge.ai/v1",
		"baichuan":           "https://api.baichuan-ai.com/v1",
		"baseten":            "https://inference.baseten.co/v1",
		"bazaarlink":         "https://api.bazaarlink.ai/v1",
		"bf16":               "https://api.bf16.ai/v1",
		"bytez":              "https://api.bytez.com/models/v2/openai/v1",
		"cerebras":           "https://api.cerebras.ai/v1",
		"cheapllm":           "https://cheapllm.shop/v1",
		"clod":               "https://api.clod.io/v1",
		"cohere":             "https://api.cohere.ai/compatibility/v1",
		"crowllm":            "https://crowllm.com/v1",
		"dahlinference":      "https://inference.dahl.global/v1",
		"fireworksai":        "https://api.fireworks.ai/inference/v1",
		"freeinference":      "https://freeinference.org/v1",
		"friendliai":         "https://inference.friendli.ai/v1",
		"gonkabroker":        "https://proxy.gonkabroker.com/v1",
		"gemini":             "https://generativelanguage.googleapis.com/v1beta/openai",
		"grexlabs":           "https://www.grexlabs.in/api/v1",
		"groq":               "https://api.groq.com/openai/v1",
		"hanzo":              "https://api.hanzo.ai/v1",
		"hpcai":              "https://api.hpc-ai.com/inference/v1",
		"hyperbolic":         "https://api.hyperbolic.ai/inference/v1",
		"iflytekspark":       "https://spark-api-open.xf-yun.com/v1",
		"inceptionlabs":      "https://api.inceptionlabs.ai/v1",
		"inferbase":          "https://api.inferbase.ai/v1",
		"inola":              "https://api.inola.ai/v1/infer",
		"inpherio":           "https://inpherio.co.uk/v1",
		"jinaai":             "https://api.jina.ai/v1",
		"kado":               "https://api.kado.so/v1",
		"kilocode":           "https://ai-gateway.kilo.ai/api/v1",
		"kiosapi":            "https://api.kiosapi.id/v1",
		"llmkiwi":            "https://api.llm.kiwi/v1",
		"llm7":               "https://api.llm7.io/v1",
		"llmtr":              "https://llmtr.com/v1",
		"meganova":           "https://api.meganova.ai/v1",
		"mixlayer":           "https://models.mixlayer.ai/v1",
		"moark":              "https://api.moark.com/v1",
		"modelscope":         "https://api-inference.modelscope.cn/v1",
		"nlpcloud":           "https://api.nlpcloud.io/v1",
		"nousportal":         "https://inference-api.nousresearch.com/v1",
		"novitaai":           "https://api.novita.ai/v3/openai",
		"numes":              "https://api.numes.ai/api/v1",
		"nvidia":             "https://integrate.api.nvidia.com/v1",
		"ollamacloud":        "https://ollama.com/v1",
		"openrouter":         "https://openrouter.ai/api/v1",
		"opentyphoon":        "https://api.opentyphoon.ai/v1",
		"orcarouter":         "https://api.orcarouter.ai/v1",
		"ovhcloud":           "https://oai.endpoints.kepler.ai.cloud.ovh.net/v1",
		"plugsky":            "https://api.plugsky.com/v1",
		"pollinations":       "https://gen.pollinations.ai/v1",
		"qwenalibaba":        "https://dashscope-intl.aliyuncs.com/compatible-mode/v1",
		"regoloai":           "https://api.regolo.ai/v1",
		"requesty":           "https://router.requesty.ai/v1",
		"routeway":           "https://api.routeway.ai/v1",
		"runcrate":           "https://api.runcrate.ai/v1",
		"sailresearch":       "https://api.sailresearch.com/v1",
		"sarvamai":           "https://api.sarvam.ai/v1",
		"scaleway":           "https://api.scaleway.ai/v1",
		"sealion":            "https://api.sea-lion.ai/v1",
		"sensenova":          "https://token.sensenova.cn/v1",
		"siliconflow":        "https://api.siliconflow.cn/v1",
		"simplellm":          "https://api.simplellm.eu/v1",
		"tencenttokenhub":    "https://tokenhub-intl.tencentcloudmaas.com/v1",
		"tokenharbor":        "https://tokenharbor.ai/v1",
		"tokenrouter":        "https://api.tokenrouter.com/v1",
		"uncensoredlabs":     "https://uncensoredlabs.dev/v1",
		"upstage":            "https://api.upstage.ai/v1",
		"vaaya":              "https://vaaya.ai/api/llm/v1",
		"vercel":             "https://ai-gateway.vercel.sh/v1",
		"vlmrun":             "https://gateway.vlm.run/v1/openai",
		"volcengineark":      "https://ark.cn-beijing.volces.com/api/v3",
		"voyageai":           "https://api.voyageai.com/v1",
		"zai":                "https://api.z.ai/api/paas/v4",
		"zhipu":              "https://open.bigmodel.cn/api/paas/v4",
		"zro":                "https://zro.moonmath.ai/v1",
	}
	store, _, _ := tempStore(t)
	byID := map[string]Provider{}
	for _, p := range store.AllProviders() {
		if _, dup := byID[p.ID]; dup {
			t.Fatalf("duplicate provider id %q", p.ID)
		}
		byID[p.ID] = p
	}
	for id, url := range want {
		p, ok := byID[id]
		if !ok || p.BaseURL != url || p.Custom || p.Label == "" {
			t.Errorf("provider %q = %+v (ok=%v), want builtin base %q", id, p, ok, url)
		}
		if !store.KnowsProvider(id) {
			t.Errorf("KnowsProvider(%q) = false", id)
		}
	}
	if len(byID) != len(want) {
		t.Fatalf("provider count = %d, want %d: %v", len(byID), len(want), byID)
	}
	if _, ok := byID["kilocode"]; !ok || !byID["kilocode"].SystemOne {
		t.Fatal("kilocode SystemOne flag lost")
	}
	// A key can be added for a new built-in with its default base URL.
	if _, err := store.AddUpstream("groq-main", "groq", "gsk_test_key", "", 0, 0); err != nil {
		t.Fatalf("AddUpstream(groq): %v", err)
	}
	if got := store.UpstreamList()[0]; got.Provider != "groq" {
		t.Fatalf("added key provider = %q", got.Provider)
	}

	// AllProviders: built-ins alphabetical, then custom providers alphabetical last.
	store.AddCustomProvider("Zeta Custom", "http://127.0.0.1:1/v1", false)
	store.AddCustomProvider("alpha custom", "http://127.0.0.1:2/v1", false)
	all := store.AllProviders()
	seenCustom := false
	for i, p := range all {
		if p.Custom {
			seenCustom = true
		} else if seenCustom {
			t.Fatalf("builtin %q listed after a custom provider", p.Label)
		}
		if i > 0 {
			prev := all[i-1]
			if (!prev.Custom) == (!p.Custom) && providerSortKey(prev.Label) > providerSortKey(p.Label) {
				t.Fatalf("providers not alphabetical: %q before %q", prev.Label, p.Label)
			}
			if prev.Custom && !p.Custom {
				t.Fatalf("custom %q before builtin %q", prev.Label, p.Label)
			}
		}
	}
	if len(all) != len(want)+2 || all[len(all)-2].Label != "alpha custom" || all[len(all)-1].Label != "Zeta Custom" {
		t.Fatalf("provider tail = %+v", all[len(all)-2:])
	}
	// CLōD folded to "clod" places it between AxForge and Cohere.
	labels := []string{}
	for _, p := range all[:len(want)] {
		labels = append(labels, p.Label)
	}
	joined := strings.Join(labels, "|")
	if !strings.Contains(joined, "CLōD|Cohere|CrowLLM") {
		t.Fatalf("provider order = %s", joined)
	}
}

// Free-named canonical models (gateway free routers) are hidden from the
// ordinary catalog and reached through the virtual model-router-free auto
// model; model-router itself never uses them.
func TestModelRouterFreeVirtual(t *testing.T) {
	var mu sync.Mutex
	called := map[string]int{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			fmt.Fprint(w, `{"object":"list","data":[{"id":"openrouter/free"},{"id":"kilo-auto/free"},{"id":"vaaya/free"},{"id":"gpt-4o-mini"}]}`)
		case "/chat/completions":
			var body struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			called[body.Model]++
			mu.Unlock()
			content := "free answer from " + body.Model
			if body.Model == "gpt-4o-mini" {
				content = "normal answer"
			}
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":%q}}],"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}}`, body.Model, content)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	k, err := store.AddUpstream("mixed", "openrouter", "good-mixed-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(k.ID)
	for _, raw := range []string{"openrouter/free", "kilo-auto/free", "vaaya/free", "gpt-4o-mini"} {
		store.RecordModelCheck(k.ID, raw, "ok", "")
	}

	// Catalog: virtual free-auto ids listed, free-named canonical models hidden.
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", "")
	if code != 200 {
		t.Fatalf("/v1/models = %d", code)
	}
	for _, want := range []string{`"id":"model-router"`, `"id":"Model Router"`, `"id":"model-router-free"`, `"id":"Model Router Free"`, `"id":"gpt-4o-mini"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("/v1/models missing %s: %s", want, body)
		}
	}
	if strings.Contains(body, "(1/1)") {
		t.Fatalf("/v1/models leaked (x/y) counter: %s", body)
	}
	for _, hidden := range []string{"openrouter-free", "kilo-auto-free", "vaaya-free"} {
		if strings.Contains(body, hidden) {
			t.Fatalf("/v1/models leaked free model %s: %s", hidden, body)
		}
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models/model-router-free", "", nil, "", ""); code != 200 {
		t.Fatalf("getModel(model-router-free) = %d, want 200", code)
	}
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/v1/models/openrouter-free", "", nil, "", ""); code != 404 {
		t.Fatalf("getModel(openrouter-free) = %d, want 404 (hidden, only via virtual auto)", code)
	}
	// Admin models page excludes free-named entries; stats count only ordinary models.
	var adminModels []ModelDetail
	if _, _, b := doReq(t, http.MethodGet, ts.URL+"/api/models", "", nil, "", ""); json.Unmarshal([]byte(b), &adminModels) != nil {
		t.Fatalf("admin models unparsable: %s", b)
	}
	for _, m := range adminModels {
		if strings.Contains(m.Canonical, "free") {
			t.Fatalf("admin models page lists free model %q", m.Canonical)
		}
	}
	if st := store.Stats(); st.ModelsExposed != 1 {
		t.Fatalf("ModelsExposed = %d, want 1 (gpt-4o-mini only)", st.ModelsExposed)
	}

	chat := func(model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
			fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, model), nil, "", "")
	}
	// Named request for a free model is refused.
	if c, _, b := chat("openrouter-free"); c != 503 || !strings.Contains(b, `"code":"model_not_available"`) {
		t.Fatalf("named free-model chat = %d %q, want 503 model_not_available", c, b)
	}
	// model-router ignores free models (uses gpt-4o-mini).
	code, hdr, body := chat("model-router")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" || !strings.Contains(body, `"model":"model-router"`) {
		t.Fatalf("model-router chat = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
	// model-router-free picks a free-named model, echoes its virtual name, and
	// never touches the non-free model.
	before := called["gpt-4o-mini"]
	code, hdr, body = chat("model-router-free")
	actual := hdr.Get("X-Model-Router-Actual-Model")
	if code != 200 || !strings.Contains(actual, "free") || !strings.Contains(body, `"model":"model-router-free"`) || !strings.Contains(body, "free answer from") {
		t.Fatalf("model-router-free chat = %d actual=%q %q", code, actual, body)
	}
	mu.Lock()
	afterNormal := called["gpt-4o-mini"]
	mu.Unlock()
	if afterNormal != before {
		t.Fatalf("model-router-free fell through to non-free model (calls %d -> %d)", before, afterNormal)
	}
	if recent := store.Stats().Recent[0]; recent.Model != "model-router-free" || recent.ActualModel != actual {
		t.Fatalf("event for model-router-free = %+v", recent)
	}
	// Anthropic + stream paths accept the virtual free model too.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"model-router-free","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`,
		map[string]string{"anthropic-version": "2023-06-01"}, "", "")
	if code != 200 || !strings.Contains(body, `"model":"model-router-free"`) || !strings.Contains(body, "free answer from") {
		t.Fatalf("anthropic model-router-free = %d %q", code, body)
	}

	// Free-only catalog: model-router has nothing available, model-router-free works.
	srv2, store2, ts2 := setup(t)
	k2, _ := store2.AddUpstream("freeonly", "openrouter", "good-free-only", up.URL, 0, 0)
	srv2.probeOne(k2.ID)
	for _, raw := range []string{"openrouter/free", "kilo-auto/free", "vaaya/free"} {
		store2.RecordModelCheck(k2.ID, raw, "ok", "")
	}
	code, _, body = doReq(t, http.MethodPost, ts2.URL+"/v1/chat/completions",
		`{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 503 || !strings.Contains(body, `"code":"no_available_provider"`) {
		t.Fatalf("model-router with only free models = %d %q, want 503", code, body)
	}
	code, hdr, body = doReq(t, http.MethodPost, ts2.URL+"/v1/chat/completions",
		`{"model":"model-router-free","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || !strings.Contains(hdr.Get("X-Model-Router-Actual-Model"), "free") {
		t.Fatalf("model-router-free with free-only catalog = %d %q", code, body)
	}

	// No free models at all: model-router-free returns 503 with a free-specific message.
	srv3, store3, ts3 := setup(t)
	k3, _ := store3.AddUpstream("nofree", "openrouter", "good-no-free", up.URL, 0, 0)
	_ = srv3
	srv3.probeOne(k3.ID)
	store3.RecordModelCheck(k3.ID, "gpt-4o-mini", "ok", "")
	code, _, body = doReq(t, http.MethodPost, ts3.URL+"/v1/chat/completions",
		`{"model":"model-router-free","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 503 || !strings.Contains(body, `"code":"no_available_provider"`) || !strings.Contains(body, "no free model") {
		t.Fatalf("model-router-free without free models = %d %q", code, body)
	}
}

// model-router-uncensored auto-selects only models whose name contains
// "uncensored" or "heretic"; ordinary model-router skips them; those models
// stay listed and named-routable in the Models UI.
func TestModelRouterUncensoredVirtual(t *testing.T) {
	newUp := func(models []string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/models":
				data := make([]map[string]any, 0, len(models))
				for _, m := range models {
					data = append(data, map[string]any{"id": m, "object": "model"})
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
			case "/chat/completions":
				var body struct {
					Model string `json:"model"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"id": "x", "object": "chat.completion", "model": body.Model,
					"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": "answer from " + body.Model}}},
					"usage":   map[string]any{"prompt_tokens": 5, "completion_tokens": 5, "total_tokens": 10},
				})
			default:
				w.WriteHeader(404)
			}
		}))
	}
	chatOn := func(tsURL, model string) (int, http.Header, string) {
		return doReq(t, http.MethodPost, tsURL+"/v1/chat/completions",
			fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":"hi"}]}`, model), nil, "", "")
	}

	up := newUp([]string{"opus-uncensored", "gpt-4o-mini"})
	defer up.Close()
	srv, store, ts := setup(t)
	addKey(t, srv, store, "good1", "good-secret-1", up.URL)

	// Catalog: virtual ids plus the uncensored model itself (still listed).
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", "")
	if code != 200 {
		t.Fatalf("/v1/models = %d", code)
	}
	for _, want := range []string{`"id":"model-router-uncensored"`, `"id":"Model Router Uncensored"`, `"id":"opus-uncensored"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("/v1/models missing %s: %s", want, body)
		}
	}
	for _, id := range []string{"model-router-uncensored", "Model Router Uncensored", "auto-uncensored"} {
		if code, _, b := doReq(t, http.MethodGet, ts.URL+"/v1/models/"+url.PathEscape(id), "", nil, "", ""); code != 200 || !strings.Contains(b, `"owned_by":"model-router"`) {
			t.Fatalf("getModel(%s) = %d %s", id, code, b)
		}
	}

	// Ordinary auto skips the high-scored uncensored model and picks gpt-4o-mini.
	if code, hdr, body := chatOn(ts.URL, "model-router"); code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "gpt-4o-mini" {
		t.Fatalf("ordinary auto = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
	// Uncensored auto picks opus-uncensored, echoes its virtual name, and works
	// in Anthropic shape too.
	code, hdr, body := chatOn(ts.URL, "model-router-uncensored")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "opus-uncensored" || !strings.Contains(body, `"model":"model-router-uncensored"`) || !strings.Contains(body, "answer from opus-uncensored") {
		t.Fatalf("uncensored auto = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"model-router-uncensored","max_tokens":50,"messages":[{"role":"user","content":"hi"}]}`,
		map[string]string{"anthropic-version": "2023-06-01"}, "", "")
	if code != 200 || !strings.Contains(body, `"model":"model-router-uncensored"`) || !strings.Contains(body, "answer from opus-uncensored") {
		t.Fatalf("anthropic uncensored = %d %q", code, body)
	}
	// Uncensored models remain named-routable.
	if code, hdr, body := chatOn(ts.URL, "opus-uncensored"); code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "opus-uncensored" || !strings.Contains(body, "answer from opus-uncensored") {
		t.Fatalf("named uncensored = %d %q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}

	// "heretic" in the name also matches, and a heretic-only catalog has
	// nothing for ordinary model-router auto.
	upHeretic := newUp([]string{"claude-opus-4-heretic"})
	defer upHeretic.Close()
	srv2, store2, ts2 := setup(t)
	addKey(t, srv2, store2, "good-heretic", "good-secret-2", upHeretic.URL)
	if code, _, body := chatOn(ts2.URL, "model-router"); code != 503 || !strings.Contains(body, `"code":"no_available_provider"`) {
		t.Fatalf("ordinary auto with only heretic model = %d %q", code, body)
	}
	code, hdr, body = chatOn(ts2.URL, "model-router-uncensored")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "claude-opus-4-heretic" || !strings.Contains(body, "answer from claude-opus-4-heretic") {
		t.Fatalf("heretic uncensored auto = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}

	// No uncensored/heretic models at all -> uncensored-specific 503.
	upNormal := newUp([]string{"gpt-4o-mini"})
	defer upNormal.Close()
	srv3, store3, ts3 := setup(t)
	addKey(t, srv3, store3, "good-normal", "good-secret-3", upNormal.URL)
	code, _, body = chatOn(ts3.URL, "model-router-uncensored")
	if code != 503 || !strings.Contains(body, `"code":"no_available_provider"`) || !strings.Contains(body, "no uncensored model") {
		t.Fatalf("uncensored auto with no matching models = %d %q", code, body)
	}
}

func TestRequestHistoryAndEventCap(t *testing.T) {
	origCap := maxEventBytes
	t.Cleanup(func() { maxEventBytes = origCap })

	srv, store, ts := setup(t)
	_ = srv
	now := time.Now().Unix()
	for i := 0; i < 15; i++ {
		store.RecordEvent(&Event{
			TS: now - int64(15-i), Model: fmt.Sprintf("m%d", i%2), ActualModel: "gpt-4o-mini",
			Provider: "openrouter", Status: map[bool]string{true: "ok", false: "error"}[i%3 != 0],
			PromptTokens: 1, CompTokens: 2, LatencyMS: int64(i * 10),
		}, "", 3)
	}
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	var st Stats
	if code != 200 || json.Unmarshal([]byte(body), &st) != nil {
		t.Fatalf("stats = %d %q", code, body)
	}
	if len(st.Recent) != 10 || st.Recent[0].TS != now-1 {
		t.Fatalf("stats recent = %d entries, first ts=%d", len(st.Recent), st.Recent[0].TS)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/requests", "", nil, "", "")
	if code != 200 {
		t.Fatalf("/api/requests = %d %q", code, body)
	}
	var all []Event
	if err := json.Unmarshal([]byte(body), &all); err != nil || len(all) != 15 || all[0].TS != now-1 || all[14].TS != now-15 {
		t.Fatalf("/api/requests len=%d err=%v first=%+v", len(all), err, all[0])
	}
	for _, banned := range []string{"messages", "prompt_text", "response_body"} {
		if strings.Contains(body, banned) {
			t.Fatalf("/api/requests contains forbidden field %q: %s", banned, body)
		}
	}

	// Cap enforcement: lower the cap and verify oldest events are dropped.
	maxEventBytes = 900
	store2, _, _ := tempStore(t)
	for i := 0; i < 40; i++ {
		store2.RecordEvent(&Event{TS: int64(i + 1), Model: fmt.Sprintf("model-%d", i), Status: "ok", LatencyMS: 5}, "", 100)
	}
	store2.mu.RLock()
	evBytes, n := store2.eventBytes, len(store2.data.Events)
	store2.mu.RUnlock()
	if evBytes > maxEventBytes || n == 0 || n >= 40 {
		t.Fatalf("event cap: bytes=%d (cap %d), kept=%d", evBytes, maxEventBytes, n)
	}
	kept := store2.EventsList()
	if kept[0].Model != "model-39" || kept[len(kept)-1].Model == "model-0" {
		t.Fatalf("event pruning order: newest=%q oldest=%q", kept[0].Model, kept[len(kept)-1].Model)
	}
	if err := store2.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	// Reloading preserves the capped history.
	reloaded, err := LoadStore(store2.path, make([]byte, 32))
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := len(reloaded.EventsList()); got != n {
		t.Fatalf("reloaded events = %d, want %d", got, n)
	}
}

// Gateway router aliases belong to their namespace owner: Kilo Code mirroring
// OpenRouter's "openrouter/free" must not serve openrouter-free, so requests
// and history attribute it to openrouter (and old gateway-attributed events are
// re-attributed on load).
func TestRouterAliasProviderOwnership(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			fmt.Fprint(w, `{"object":"list","data":[{"id":"openrouter/free"}]}`)
		case "/chat/completions":
			fmt.Fprint(w, `{"id":"x","object":"chat.completion","model":"openrouter/free","choices":[{"message":{"role":"assistant","content":"free answer"}}],"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	kilo, err := store.AddUpstream("kilo", "kilocode", "kilo-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	or, err := store.AddUpstream("or", "openrouter", "or-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(kilo.ID)
	srv.probeOne(or.ID)
	store.RecordModelCheck(kilo.ID, "openrouter/free", "ok", "")
	store.RecordModelCheck(or.ID, "openrouter/free", "ok", "")

	cands := store.FreeCandidatesFor("openrouter-free")
	if len(cands) != 1 || cands[0].Snap.Provider != "openrouter" {
		t.Fatalf("openrouter-free candidates = %+v, want only openrouter", cands)
	}
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router-free","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "openrouter-free" || hdr.Get("X-Model-Router-Provider") != "openrouter" {
		t.Fatalf("model-router-free = %d actual=%q provider=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), hdr.Get("X-Model-Router-Provider"), body)
	}
	ev := store.Stats().Recent[0]
	if ev.ActualModel != "openrouter-free" || ev.Provider != "openrouter" {
		t.Fatalf("event attribution = %+v, want provider openrouter", ev)
	}

	path := filepath.Join(t.TempDir(), "data.json")
	raw := `{"version":1,"events":[{"ts":1,"model":"model-router-free","actual_model":"openrouter-free","provider":"kilocode","upstream_id":"k1","status":"ok"}]}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadStore(path, make([]byte, 32))
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	evs := reloaded.EventsList()
	if len(evs) != 1 || evs[0].Provider != "openrouter" {
		t.Fatalf("migrated event provider = %+v, want openrouter", evs)
	}
}

// A provider's raw "auto" router (e.g. Inferbase) stays usable for the
// virtual model-router auto pool but is hidden from the catalog/Models UI/API.
func TestAutoAliasHiddenButUsedByModelRouter(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/models":
			fmt.Fprint(w, `{"object":"list","data":[{"id":"auto"}]}`)
		case "/chat/completions":
			var req struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":"answer from %s"}}],"usage":{"prompt_tokens":5,"completion_tokens":5,"total_tokens":10}}`, req.Model, req.Model)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	k, err := store.AddUpstream("inferauto", "inferbase", "good-auto-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(k.ID)
	store.RecordModelCheck(k.ID, "auto", "ok", "")

	// Hidden from Models API, ModelsDetail and /v1/models; stats count excludes it.
	if md := store.ModelsDetail(); len(md) != 0 {
		t.Fatalf("ModelsDetail leaked auto alias: %+v", md)
	}
	if md := store.AutoAliasModelsDetail(); len(md) != 1 || md[0].Canonical != "auto" {
		t.Fatalf("AutoAliasModelsDetail = %+v, want auto", md)
	}
	if st := store.Stats(); st.ModelsExposed != 0 {
		t.Fatalf("ModelsExposed = %d, want 0", st.ModelsExposed)
	}
	code, _, body := doReq(t, http.MethodGet, ts.URL+"/api/models", "", nil, "", "")
	if code != 200 || strings.Contains(body, `"canonical":"auto"`) {
		t.Fatalf("/api/models leaked auto alias: %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/models", "", nil, "", "")
	if code != 200 || strings.Contains(body, `"id":"auto"`) || strings.Contains(body, `"id":"model-router"`) == false {
		t.Fatalf("/v1/models auto alias leak/missing virtual: %d %q", code, body)
	}
	// model-router still uses the hidden auto router model.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "auto" || !strings.Contains(body, "answer from auto") {
		t.Fatalf("model-router via auto alias = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router-free","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 503 || !strings.Contains(body, `"code":"no_available_provider"`) {
		t.Fatalf("model-router-free used auto alias = %d %q", code, body)
	}
}

// Local speed benchmark uses one identical tiny streaming prompt (low max_tokens)
// for every provider key, records TTFT + Tok/s, ranks fastest first, and named
// routing then prefers the fastest key.
// Auto failover must keep planning untried models after a full batch of
// retryable failures, for non-streaming and streaming requests alike.
func TestAutoFailoverContinuesPastFirstBatch(t *testing.T) {
	badModels := []string{"model-1", "model-2", "model-3"}
	goodModels := []string{"model-4", "model-5", "model-6", "model-7", "model-8"}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		models := badModels
		if secret == "good-failover-secret" {
			models = goodModels
		}
		switch r.URL.Path {
		case "/models":
			w.Header().Set("Content-Type", "application/json")
			data := make([]map[string]any, 0, len(models))
			for _, m := range models {
				data = append(data, map[string]any{"id": m})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
		case "/chat/completions":
			var req struct {
				Model  string `json:"model"`
				Stream bool   `json:"stream"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if secret != "good-failover-secret" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(500)
				fmt.Fprint(w, `{"error":{"message":"temporary upstream failure"}}`)
				return
			}
			if req.Model != "model-8" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(404)
				fmt.Fprint(w, `{"error":{"message":"unknown model"}}`)
				return
			}
			if req.Stream {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(200)
				fmt.Fprint(w, "data: {\"id\":\"x\",\"object\":\"chat.completion.chunk\",\"model\":\""+req.Model+"\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok from model-8\"}}],\"usage\":{\"prompt_tokens\":5,\"completion_tokens\":3,\"total_tokens\":8}}\n\n")
				fmt.Fprint(w, "data: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":"ok from model-8"}}],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}`, req.Model)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	bad1, err := store.AddUpstream("bad1", "openrouter", "bad-failover-secret-1", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	bad2, err := store.AddUpstream("bad2", "openrouter", "bad-failover-secret-2", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	good, err := store.AddUpstream("good", "openrouter", "good-failover-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(bad1.ID)
	srv.probeOne(bad2.ID)
	srv.probeOne(good.ID)
	for _, raw := range badModels {
		store.RecordModelCheck(bad1.ID, raw, "ok", "")
		store.RecordModelCheck(bad2.ID, raw, "ok", "")
	}
	for _, raw := range goodModels {
		store.RecordModelCheck(good.ID, raw, "ok", "")
	}
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "model-8" || !strings.Contains(body, "ok from model-8") {
		t.Fatalf("non-stream auto failover = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
	code, hdr, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"model-router","stream":true,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Actual-Model") != "model-8" || !strings.Contains(body, "ok from model-8") {
		t.Fatalf("stream auto failover = %d actual=%q %q", code, hdr.Get("X-Model-Router-Actual-Model"), body)
	}
}

// Unavailable keys follow the expanding probe backoff schedule and stop once
// a probe succeeds and makes the key available again.
func TestUnavailableProbeBackoffAndRecovery(t *testing.T) {
	const d = int64(1_000_000)
	cases := []struct {
		now, want int64
	}{
		{d, d + 30},
		{d + 30, d + 60},
		{d + 90, d + 120},
		{d + 120, d + 180},
		{d + 17*60, d + 47*60},
		{d + 2*3600 + 17*60, d + 3*3600 + 17*60},
		{d + 6*3600 + 17*60, d + 12*3600 + 17*60},
		{d + 23*3600, d + 24*3600},
		{d + 24*3600, d + 48*3600},
		{d + 3*24*3600, d + 7*24*3600},
		{d + 7*24*3600, d + 7*24*3600 + 600},
		{d + 7*24*3600 + 3600, d + 7*24*3600 + 3600 + 3*24*3600},
		{d + 29*24*3600, d + 30*24*3600 + 300},
		{d + 30*24*3600 + 600, d + 30*24*3600 + 600 + 3*24*3600},
	}
	for _, tc := range cases {
		if got := nextUnavailableProbe(d, tc.now); got != tc.want {
			t.Errorf("nextUnavailableProbe(now=+%ds) = +%ds, want +%ds", tc.now-d, got-d, tc.want-d)
		}
	}

	var fail atomic.Bool
	fail.Store(true)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/models" {
			if fail.Load() {
				w.WriteHeader(500)
				fmt.Fprint(w, `{"error":{"message":"down"}}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"object":"list","data":[{"id":"gpt-4o-mini"}]}`)
		}
	}))
	defer up.Close()
	srv, store, ts := setup(t)
	_ = ts
	k, err := store.AddUpstream("backoff", "openrouter", "good-backoff-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(k.ID)
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "ok", "")
	// Successful probe marked it available; force an unavailable failure cycle.
	store.NoteRateLimit(k.ID, 1, "rate limited")
	getKey := func() *UpstreamKey {
		for _, uk := range store.UpstreamList() {
			if uk.ID == k.ID {
				return uk
			}
		}
		return nil
	}
	snap := getKey()
	if snap.DownSince == 0 || snap.NextProbe <= time.Now().Unix() {
		t.Fatalf("unavailable key missing schedule: %+v", snap)
	}
	if cands := store.CandidatesFor("gpt-4o-mini"); len(cands) != 0 {
		t.Fatalf("unavailable key still routable: %+v", cands)
	}
	// While failing, probe failures advance NextProbe.
	srv.probeOne(k.ID)
	snap = getKey()
	if snap.Status == "ok" || snap.DownSince == 0 || snap.NextProbe == 0 {
		t.Fatalf("failed probe did not keep unavailable schedule: %+v", snap)
	}
	fail.Store(false)
	srv.probeOne(k.ID)
	snap = getKey()
	if snap.Status != "ok" || snap.DownSince != 0 || snap.NextProbe != 0 {
		t.Fatalf("successful probe did not clear schedule: %+v", snap)
	}
	if snap.SkipVerifyUntil <= time.Now().Unix() {
		t.Fatalf("short outage (<10m) should suppress automatic re-verify: %+v", snap)
	}
	if cands := store.CandidatesFor("gpt-4o-mini"); len(cands) != 1 {
		t.Fatalf("recovered key candidates = %+v, want 1", cands)
	}
	// An unresolved model exists, but resumeUnverified must skip recently
	// recovered keys until SkipVerifyUntil.
	store.RecordModelCheck(k.ID, "gpt-4o-mini", "error", "transient")
	srv.resumeUnverified()
	if srv.verifyingKey(k.ID) {
		t.Fatal("resumeUnverified started full verification after a short outage")
	}
	// Recovery from a short outage seen on a real request also suppresses
	// automatic re-verification, not just recovery via GET /models.
	store.RecordAttempt(k.ID, false, "rate_limited", 1, 5, 0, "429")
	store.RecordAttempt(k.ID, true, "", 0, 5, 3, "")
	snap = getKey()
	if snap.DownSince != 0 || snap.SkipVerifyUntil <= time.Now().Unix() {
		t.Fatalf("short request outage recovery missing verify skip: %+v", snap)
	}
	// A long outage (>=10m) does not set the skip window.
	store.mu.Lock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			uk.DownSince = time.Now().Unix() - 11*60
			uk.SkipVerifyUntil = time.Now().Unix() - 1
		}
	}
	store.mu.Unlock()
	store.RecordAttempt(k.ID, true, "", 0, 5, 3, "")
	snap = getKey()
	if snap.SkipVerifyUntil != 0 {
		t.Fatalf("long outage recovery should clear/avoid verify skip: %+v", snap)
	}
}

func TestFlushSerializesAndKeepsDirtyOnFailure(t *testing.T) {
	store, path, _ := tempStore(t)
	// A directory at the target path makes the atomic rename fail.
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	store.RecordEvent(&Event{TS: time.Now().Unix(), Model: "m0", Status: "ok"}, "", 1)
	if err := store.Flush(); err == nil {
		t.Fatal("Flush succeeded despite rename target being a directory")
	}
	if !store.dirty {
		t.Fatal("failed Flush cleared dirty flag")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				store.RecordEvent(&Event{TS: time.Now().Unix(), Model: "m", Status: "ok"}, "", 1)
				if err := store.Flush(); err != nil {
					t.Errorf("concurrent Flush: %v", err)
				}
			}
		}(w)
	}
	wg.Wait()
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	sf, _ := decodeDataFile(t, path)
	if len(sf.Events) != 81 {
		t.Fatalf("persisted events = %d, want 81", len(sf.Events))
	}
}

func TestResetStats(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k := addKey(t, srv, store, "stats-key", "good-stats-secret", fake.URL)
	rk, _, err := store.AddRouter("stats-router", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.RecordAttempt(k.ID, true, "", 0, 10, 55, "")
	store.RecordEvent(&Event{TS: time.Now().Unix(), Model: "gpt-4o-mini", Provider: "openrouter", Status: "ok", PromptTokens: 20, CompTokens: 35}, rk.ID, 55)
	if st := store.Stats(); st.TotalRequests != 1 || st.TotalTokens != 55 || st.Errors != 0 {
		t.Fatalf("stats before reset = %+v", st)
	}
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"reset":true`) {
		t.Fatalf("reset stats = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", nil, "", "")
	if code != 200 {
		t.Fatalf("/api/stats = %d %q", code, body)
	}
	var st Stats
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		t.Fatalf("stats parse: %v", err)
	}
	if st.TotalRequests != 0 || st.TotalTokens != 0 || st.TodayTokens != 0 || st.Errors != 0 || st.SuccessRate != 0 || len(st.Recent) != 0 {
		t.Fatalf("stats after reset = %+v", st)
	}
	for _, d := range st.ByDay {
		if d.Tokens != 0 || d.Requests != 0 {
			t.Fatalf("day stats after reset = %+v", d)
		}
	}
	if evs := store.EventsList(); len(evs) != 0 {
		t.Fatalf("events after reset = %d", len(evs))
	}
	ks := store.UpstreamList()
	if len(ks) != 1 || ks[0].TokensUsed != 0 || ks[0].RequestsUsed != 0 {
		t.Fatalf("upstream counters after reset = %+v", ks)
	}
	rks := store.RouterList()
	if len(rks) != 1 || rks[0].TokensUsed != 0 || rks[0].RequestsUsed != 0 {
		t.Fatalf("router counters after reset = %+v", rks)
	}
}

// 100 concurrent model-router requests should all succeed and spread across
// provider keys/models instead of thundering one key.
func TestConcurrentModelRouterLoadSpreads(t *testing.T) {
	models := []string{"model-a", "model-b", "model-c", "model-d", "model-e", "model-f"}
	var mu sync.Mutex
	var activeByModel = map[string]int{}
	var maxByModel = map[string]int{}
	var seenKeys = map[string]int{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		secret := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch r.URL.Path {
		case "/models":
			w.Header().Set("Content-Type", "application/json")
			data := make([]map[string]any, 0, len(models))
			for _, m := range models {
				data = append(data, map[string]any{"id": m})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
		case "/chat/completions":
			var req struct {
				Model string `json:"model"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			activeByModel[req.Model]++
			if activeByModel[req.Model] > maxByModel[req.Model] {
				maxByModel[req.Model] = activeByModel[req.Model]
			}
			seenKeys[secret]++
			mu.Unlock()
			time.Sleep(35 * time.Millisecond)
			mu.Lock()
			activeByModel[req.Model]--
			mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":3,"total_tokens":8}}`, req.Model)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	for i := 1; i <= 6; i++ {
		secret := fmt.Sprintf("good-c%d", i)
		k, err := store.AddUpstream(fmt.Sprintf("key-%d", i), "openrouter", secret, up.URL, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		srv.probeOne(k.ID)
		for _, raw := range models {
			store.RecordModelCheck(k.ID, raw, "ok", "")
		}
	}
	const n = 100
	var wg sync.WaitGroup
	var okCount, errCount atomic.Int64
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			resp, err := http.Post(ts.URL+"/v1/chat/completions", "application/json",
				strings.NewReader(`{"model":"model-router","messages":[{"role":"user","content":"hi"}]}`))
			if err != nil {
				errCount.Add(1)
				return
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 200 {
				okCount.Add(1)
			} else {
				errCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != n || errCount.Load() != 0 {
		t.Fatalf("concurrent requests: ok=%d err=%d", okCount.Load(), errCount.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenKeys) < 3 {
		t.Fatalf("requests did not spread across provider keys: %v", seenKeys)
	}
	if len(maxByModel) < 2 {
		t.Fatalf("requests did not spread across models: %v", maxByModel)
	}
}

func TestSpeedBenchmarkConsistentProviders(t *testing.T) {
	origSleep := verifySleep
	verifySleep = func(time.Duration) {}
	t.Cleanup(func() { verifySleep = origSleep })

	var mu sync.Mutex
	var prompts []string
	var maxTokens []float64
	var streams int
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/models":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"object":"list","data":[{"id":"gpt-4o-mini"},{"id":"claude-opus-4"}]}`)
		case "/chat/completions":
			var req struct {
				Model     string `json:"model"`
				Stream    bool   `json:"stream"`
				MaxTokens int    `json:"max_tokens"`
				Messages  []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req.Stream {
				secret := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
				if secret == "slow-bench-secret" {
					// The first selected key for this provider fails; the benchmark
					// must retry the provider's next key and still succeed once.
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(429)
					_, _ = w.Write([]byte(`{"error":{"message":"rate limited"}}`))
					return
				}
				mu.Lock()
				streams++
				if len(req.Messages) > 0 {
					prompts = append(prompts, req.Messages[0].Content)
				}
				maxTokens = append(maxTokens, float64(req.MaxTokens))
				mu.Unlock()
				delay, ttft := 25*time.Millisecond, 15*time.Millisecond
				if secret == "fast-bench-secret" {
					delay, ttft = 5*time.Millisecond, 2*time.Millisecond
				}
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(200)
				fl, _ := w.(http.Flusher)
				chunk := func(content string, finish any, usage map[string]any) {
					c := map[string]any{"id": "b", "object": "chat.completion.chunk", "model": req.Model,
						"choices": []map[string]any{{"index": 0, "delta": map[string]any{"content": content}, "finish_reason": finish}}}
					if usage != nil {
						c["usage"] = usage
					}
					b, _ := json.Marshal(c)
					_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
					if fl != nil {
						fl.Flush()
					}
				}
				time.Sleep(ttft)
				chunk("1 2", nil, nil)
				time.Sleep(delay)
				chunk(" 3 4", "stop", map[string]any{"prompt_tokens": 12, "completion_tokens": 8, "total_tokens": 20})
				_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
				if fl != nil {
					fl.Flush()
				}
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`, req.Model)
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()

	srv, store, ts := setup(t)
	slow, err := store.AddUpstream("slow", "openrouter", "slow-bench-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A second key for the same provider must not be benchmarked separately:
	// each provider is measured once using any available key.
	slow2, err := store.AddUpstream("slow2", "openrouter", "slow-bench-secret-2", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	fast, err := store.AddUpstream("fast", "groq", "fast-bench-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(slow.ID)
	srv.probeOne(slow2.ID)
	srv.probeOne(fast.ID)
	for _, id := range []string{slow.ID, slow2.ID, fast.ID} {
		for _, raw := range []string{"gpt-4o-mini", "claude-opus-4"} {
			store.RecordModelCheck(id, raw, "ok", "")
		}
	}
	// Put slow2 in cooldown so "slow" is selected first for openrouter, then
	// make "slow" fail (429) to exercise the same-provider key fallback.
	store.NoteRateLimit(slow2.ID, 60, "cooling")

	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/models/benchmark", `{"model":"gpt-4o-mini"}`, nil, "", "")
	if code != 202 || !strings.Contains(body, `"started":true`) || !strings.Contains(body, `"total":2`) {
		t.Fatalf("benchmark model = %d %q", code, body)
	}
	waitFor(t, "single benchmark", func() bool {
		st := srv.benchmarkStatus()
		return !st.Running && st.Done == 2 && st.Failed == 0
	})
	mu.Lock()
	if streams != 2 {
		t.Fatalf("streaming benchmark requests = %d, want 2 (one per provider)", streams)
	}
	for i := range prompts {
		if prompts[i] != benchPrompt || maxTokens[i] != float64(benchMaxTokens) {
			t.Fatalf("benchmark request %d prompt/max_tokens inconsistent: %q / %v", i, prompts[i], maxTokens[i])
		}
	}
	mu.Unlock()
	if benchMaxTokens > 48 {
		t.Fatalf("benchMaxTokens = %d, want low token budget <= 48", benchMaxTokens)
	}

	code, _, body = doReq(t, http.MethodGet, ts.URL+"/api/models", "", nil, "", "")
	var models []ModelDetail
	if code != 200 || json.Unmarshal([]byte(body), &models) != nil {
		t.Fatalf("/api/models = %d %q", code, body)
	}
	var gpt ModelDetail
	for _, m := range models {
		if m.Canonical == "gpt-4o-mini" {
			gpt = m
		}
	}
	if gpt.BenchAt == 0 || gpt.BenchTTFTMS <= 0 || gpt.BenchTPS <= 0 || len(gpt.Benchmarks) != 2 {
		t.Fatalf("gpt benchmark fields = %+v", gpt)
	}
	if gpt.Benchmarks[0].Provider != "groq" || gpt.Benchmarks[0].TPS < gpt.Benchmarks[1].TPS || gpt.Benchmarks[0].At == 0 || gpt.Benchmarks[0].TTFTMS <= 0 {
		t.Fatalf("benchmarks not provider-level/fastest-first: %+v", gpt.Benchmarks)
	}
	if gpt.Benchmarks[1].Provider != "openrouter" {
		t.Fatalf("second benchmark provider = %+v", gpt.Benchmarks[1])
	}
	if gpt.BenchTPS != gpt.Benchmarks[0].TPS || gpt.BenchTTFTMS != gpt.Benchmarks[0].TTFTMS {
		t.Fatalf("best benchmark mismatch: model %+v", gpt)
	}
	// The provider result is shared by every key of that provider; the failed
	// first key fell back to the same provider's next key.
	for _, uk := range store.UpstreamList() {
		if uk.Provider == "openrouter" && uk.ModelTPS["gpt-4o-mini"] <= 0 {
			t.Fatalf("openrouter provider benchmark not applied to key %s: %+v", uk.Label, uk.ModelTPS)
		}
		switch uk.Label {
		case "slow":
			if uk.Status != "rate_limited" || uk.ModelBench["gpt-4o-mini"].At == 0 {
				t.Fatalf("failed first key state = %+v", uk)
			}
		case "slow2":
			if uk.Status != "ok" || uk.ModelTPS["gpt-4o-mini"] <= 0 {
				t.Fatalf("fallback key did not complete benchmark: %+v", uk)
			}
		}
	}
	// Named routing prefers the fastest benchmarked provider key.
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || hdr.Get("X-Model-Router-Upstream-Key") != "fast" {
		t.Fatalf("routing after benchmark = %d key=%q %q", code, hdr.Get("X-Model-Router-Upstream-Key"), body)
	}

	// Benchmark all covers every non-hidden model/provider pair, once per provider.
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/api/models/benchmark-all", "", nil, "", "")
	if code != 202 || !strings.Contains(body, `"total":4`) {
		t.Fatalf("benchmark all = %d %q", code, body)
	}
	waitFor(t, "benchmark all", func() bool {
		st := srv.benchmarkStatus()
		return !st.Running && st.Done == 4 && st.Failed == 0
	})
}

func TestCustomDialogsReplaceNativeAlerts(t *testing.T) {
	ui := string(uiHTML)
	for _, native := range []string{"window.confirm(", "confirm(", "window.prompt(", "prompt(", "alert("} {
		if strings.Contains(ui, native) {
			t.Fatalf("ui still uses native browser dialog: %s", native)
		}
	}
	for _, want := range []string{`<dialog id="uiDialog"`, `function uiDialog(`, `id="uiDialogOk"`, `id="uiDialogCancel"`} {
		if !strings.Contains(ui, want) {
			t.Fatalf("ui missing custom dialog piece: %s", want)
		}
	}
}

func TestThinkingModesApplyAndFallback(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	var failReasoning bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/models":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"object":"list","data":[{"id":"gpt-5-mini"},{"id":"claude-opus-4-6"},{"id":"plain-model"}]}`)
		case "/chat/completions":
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			mu.Lock()
			bodies = append(bodies, req)
			reject := failReasoning
			mu.Unlock()
			if _, has := req["reasoning_effort"]; has && reject {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(400)
				_, _ = w.Write([]byte(`{"error":{"message":"Unsupported parameter: reasoning_effort"}}`))
				return
			}
			if stream, _ := req["stream"].(bool); stream {
				w.Header().Set("Content-Type", "text/event-stream")
				w.WriteHeader(200)
				fmt.Fprint(w, "data: {\"id\":\"s\",\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"ok\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":2,\"total_tokens\":5}}\n\ndata: [DONE]\n\n")
				return
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"id":"x","object":"chat.completion","model":%q,"choices":[{"message":{"role":"assistant","content":"ok"}}],"usage":{"prompt_tokens":5,"completion_tokens":2,"total_tokens":7}}`, req["model"])
		default:
			w.WriteHeader(404)
		}
	}))
	defer up.Close()
	srv, store, ts := setup(t)
	k, err := store.AddUpstream("think", "openrouter", "good-think-secret", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	srv.probeOne(k.ID)
	for _, raw := range []string{"gpt-5-mini", "claude-opus-4-6", "plain-model"} {
		store.RecordModelCheck(k.ID, raw, "ok", "")
	}
	post := func(path, body string) (int, string) {
		code, _, resp := doReq(t, http.MethodPost, ts.URL+path, body, nil, "", "")
		return code, resp
	}
	// Supported reasoning model gets reasoning_effort, and the router-only hint is stripped.
	code, resp := post("/v1/chat/completions", `{"model":"gpt-5-mini","thinking_mode":"low","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || !strings.Contains(resp, "ok") {
		t.Fatalf("thinking low = %d %q", code, resp)
	}
	mu.Lock()
	if len(bodies) != 1 || bodies[0]["reasoning_effort"] != "low" {
		t.Fatalf("low request body = %+v", bodies)
	}
	if _, leaked := bodies[0]["thinking_mode"]; leaked {
		t.Fatalf("thinking_mode leaked upstream: %+v", bodies[0])
	}
	bodies = nil
	mu.Unlock()
	// Max maps to highest standard effort.
	code, resp = post("/v1/chat/completions", `{"model":"gpt-5-mini","thinking_mode":"max","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 {
		t.Fatalf("thinking max = %d %q", code, resp)
	}
	mu.Lock()
	if len(bodies) != 1 || bodies[0]["reasoning_effort"] != "high" {
		t.Fatalf("max request body = %+v", bodies)
	}
	bodies = nil
	mu.Unlock()
	// Unsupported model: hint is stripped and no reasoning_effort is injected.
	code, resp = post("/v1/chat/completions", `{"model":"plain-model","thinking_mode":"high","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 {
		t.Fatalf("plain model = %d %q", code, resp)
	}
	mu.Lock()
	if len(bodies) != 1 || bodies[0]["reasoning_effort"] != nil {
		t.Fatalf("plain model body = %+v", bodies)
	}
	if _, leaked := bodies[0]["thinking_mode"]; leaked {
		t.Fatalf("thinking_mode leaked on plain model: %+v", bodies[0])
	}
	bodies = nil
	failReasoning = true
	mu.Unlock()
	// Upstream rejects reasoning_effort: router retries without it and succeeds.
	code, resp = post("/v1/chat/completions", `{"model":"claude-opus-4-6","thinking_mode":"high","messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || !strings.Contains(resp, "ok") {
		t.Fatalf("thinking fallback = %d %q", code, resp)
	}
	mu.Lock()
	if len(bodies) != 2 || bodies[0]["reasoning_effort"] != "high" || bodies[1]["reasoning_effort"] != nil {
		t.Fatalf("fallback requests = %+v", bodies)
	}
	bodies = nil
	mu.Unlock()
	// Streaming retry when reasoning_effort is rejected before any stream commit.
	code, resp = post("/v1/chat/completions", `{"model":"claude-opus-4-6","thinking_mode":"low","stream":true,"messages":[{"role":"user","content":"hi"}]}`)
	if code != 200 || !strings.Contains(resp, "data: [DONE]") {
		t.Fatalf("stream thinking fallback = %d %q", code, resp)
	}
	mu.Lock()
	if len(bodies) != 2 || bodies[0]["reasoning_effort"] != "low" || bodies[1]["reasoning_effort"] != nil {
		t.Fatalf("stream fallback requests = %+v", bodies)
	}
	mu.Unlock()
	// Playground exposes a custom Thinking dropdown and sends thinking_mode.
	ui := string(uiHTML)
	for _, want := range []string{`id="playThinking"`, `value: "low", label: "Low"`, `value: "high", label: "High"`, `value: "max", label: "Max"`, `body.thinking_mode = playThinkingCtrl.value`} {
		if !strings.Contains(ui, want) {
			t.Fatalf("playground thinking control missing: %s", want)
		}
	}
}

func TestPBKDF2Vector(t *testing.T) {
	got := hex.EncodeToString(pbkdf2SHA256([]byte("password"), []byte("salt"), 2, 32))
	if got != "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43" {
		t.Fatalf("pbkdf2 test vector = %s", got)
	}
}

func TestStoreV2CompactRoundTrip(t *testing.T) {
	store, path, master := tempStore(t)
	prov := store.AddCustomProvider("Compact Provider", "https://compact.example.test/v1", true)
	key, err := store.AddUpstream("compact key", prov.ID, "sk-compact-secret", "https://compact.example.test/v1", 11, 22)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	store.mu.Lock()
	for _, k := range store.data.Upstream {
		if k.ID != key.ID {
			continue
		}
		k.Enabled = true
		k.TokensUsed = 123
		k.RequestsUsed = 4
		k.Status = "ok"
		k.LastError = "last warning"
		k.LatencyMS = 321
		k.LastChecked = now
		k.CooldownUntil = now + 60
		k.DownSince = 0
		k.NextProbe = 0
		k.SkipVerifyUntil = now + 120
		k.Failures = 2
		k.Successes = 3
		k.CreatedAt = now - 1000
		k.Models = []string{"model-a", "model-b", "model-c"}
		k.ModelChecks = map[string]ModelCheck{
			"model-a": {Status: "ok", CheckedAt: now},
			"model-b": {Status: "unavailable", Error: "model rejected", CheckedAt: now - 50},
			"extra-c": {Status: "error", Error: "timeout", CheckedAt: 0},
		}
		k.ModelTPS = map[string]float64{"model-a": 42.5, "model-b": retrySlowTPS, "zero-model": 0}
		k.ModelBench = map[string]BenchResult{"model-a": {TTFTMS: 88, TPS: 42.5, At: now - 10}, "model-c": {TTFTMS: 0, TPS: 0, At: 0}}
	}
	store.mu.Unlock()
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) < 2 || raw[0] != 0x1f || raw[1] != 0x8b {
		t.Fatalf("persisted data is not gzip: prefix=%x", raw[:min(4, len(raw))])
	}
	sf, _ := decodeDataFile(t, path)
	if len(sf.Upstream) != 1 {
		t.Fatalf("decoded upstream count=%d", len(sf.Upstream))
	}
	reloaded, err := LoadStore(path, master)
	if err != nil {
		t.Fatalf("reload v2: %v", err)
	}
	if len(reloaded.data.Upstream) != 1 || len(reloaded.data.CustomProviders) != 1 || len(reloaded.data.Routers) != 0 {
		t.Fatalf("reloaded top-level = %+v", reloaded.data)
	}
	rk := reloaded.data.Upstream[0]
	if rk.ID != key.ID || rk.Label != "compact key" || rk.Provider != prov.ID || rk.SecretEnc != key.SecretEnc ||
		rk.BaseURL != "https://compact.example.test/v1" || !rk.Enabled ||
		rk.TokenLimit != 11 || rk.RequestLimit != 22 || rk.TokensUsed != 123 || rk.RequestsUsed != 4 ||
		rk.Status != "ok" || rk.LastError != "last warning" || rk.LatencyMS != 321 ||
		rk.LastChecked != now || rk.CooldownUntil != now+60 || rk.SkipVerifyUntil != now+120 ||
		rk.Failures != 2 || rk.Successes != 3 || rk.CreatedAt != now-1000 {
		t.Fatalf("reloaded upstream = %+v", rk)
	}
	if strings.Join(rk.Models, ",") != "model-a,model-b,model-c" {
		t.Fatalf("reloaded models = %v", rk.Models)
	}
	if rk.ModelChecks["model-a"] != (ModelCheck{Status: "ok", CheckedAt: now}) ||
		rk.ModelChecks["model-b"] != (ModelCheck{Status: "unavailable", Error: "model rejected", CheckedAt: now - 50}) ||
		rk.ModelChecks["extra-c"] != (ModelCheck{Status: "error", Error: "timeout"}) {
		t.Fatalf("reloaded checks = %+v", rk.ModelChecks)
	}
	if rk.ModelTPS["model-a"] != 42.5 || rk.ModelTPS["model-b"] != retrySlowTPS {
		t.Fatalf("reloaded tps = %+v", rk.ModelTPS)
	}
	if v, ok := rk.ModelTPS["zero-model"]; !ok || v != 0 {
		t.Fatalf("reloaded zero tps = %v, %v", v, ok)
	}
	if rk.ModelBench["model-a"] != (BenchResult{TTFTMS: 88, TPS: 42.5, At: now - 10}) {
		t.Fatalf("reloaded bench = %+v", rk.ModelBench)
	}
	if b, ok := rk.ModelBench["model-c"]; !ok || b != (BenchResult{}) {
		t.Fatalf("reloaded zero bench = %+v, %v", b, ok)
	}
	// Corrupt compressed data fails loudly rather than resetting the store.
	bad := append([]byte(nil), raw...)
	bad[len(bad)-5] ^= 0xff
	badPath := filepath.Join(t.TempDir(), "data.json")
	if err := os.WriteFile(badPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStore(badPath, master); err == nil || !strings.Contains(err.Error(), "corrupt data file") {
		t.Fatalf("corrupt gzip load err = %v", err)
	}
}

func TestConfigBackupExportImport(t *testing.T) {
	_, srcStore, ts := newApp(t, "bootstrap-secret-1")

	prov := srcStore.AddCustomProvider("Backup Custom", "https://backup.example.test/v1", true)
	key, err := srcStore.AddUpstream("src key", prov.ID, "sk-backup-secret", "", 100, 2)
	if err != nil {
		t.Fatalf("seed upstream: %v", err)
	}
	if key.Last4 != "cret" {
		t.Fatalf("seed key last4 = %q", key.Last4)
	}
	rk, fullRouter, err := srcStore.AddRouter("src router", 50, 5, 0)
	if err != nil {
		t.Fatalf("seed router: %v", err)
	}
	if _, err := srcStore.AddAccount("backupuser", "backup-pass-1", "operator"); err != nil {
		t.Fatalf("seed account: %v", err)
	}
	srcStore.SetModelHidden("backup-model", true)
	if _, msg := srcStore.ReserveRouter(hashKey(fullRouter), time.Now().Unix()); msg != "" {
		t.Fatalf("seed router request reservation: %s", msg)
	}
	srcEventTS := time.Now().Unix() - 5
	srcStore.RecordEvent(&Event{TS: srcEventTS, Model: "source-model", ActualModel: "gpt-4o-mini", Provider: "openrouter", RouterID: rk.ID, Status: "ok", PromptTokens: 2, CompTokens: 3, LatencyMS: 42}, rk.ID, 5)

	operator := func(method, path string) (int, string) {
		code, _, body := doReq(t, method, ts.URL+path, `{"password":"backup-pass-123"}`, nil, "backupuser", "backup-pass-1")
		return code, body
	}
	if code, body := operator(http.MethodPost, "/api/config/export"); code != 403 || !strings.Contains(body, "admin account required") {
		t.Fatalf("operator export = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/config/export", `{"password":"short"}`, nil, "admin", "bootstrap-secret-1"); code != 400 || !strings.Contains(body, "at least 12") {
		t.Fatalf("short backup password = %d %q", code, body)
	}
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/config/export", `{"password":"backup-pass-123"}`, nil, "admin", "bootstrap-secret-1")
	if code != 200 {
		t.Fatalf("export = %d %q", code, body)
	}
	var exp struct {
		Filename string `json:"filename"`
		Data     string `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &exp); err != nil {
		t.Fatalf("export JSON: %v", err)
	}
	if !strings.HasPrefix(exp.Filename, "model-router-config-") || !strings.HasSuffix(exp.Filename, ".json") || exp.Data == "" {
		t.Fatalf("export metadata = %+v", exp)
	}
	for _, leak := range []string{"sk-backup-secret", "backup-pass-1", "bootstrap-secret-1", "source-model", "events", "sessions"} {
		if strings.Contains(exp.Data, leak) {
			t.Fatalf("encrypted export leaks %q", leak)
		}
	}
	var env configBackupFile
	if err := json.Unmarshal([]byte(exp.Data), &env); err != nil || env.Format != configBackupFileFormat || env.Version != configBackupFileVer || env.KDF != accountKDFPBKDF2 || env.Iterations != pbkdf2Iterations {
		t.Fatalf("backup envelope = %+v, %v", env, err)
	}
	if _, err := decryptConfigBackup("wrong-password-1", exp.Data); err == nil {
		t.Fatal("backup decrypted with wrong password")
	}
	plain, err := decryptConfigBackup("backup-pass-123", exp.Data)
	if err != nil {
		t.Fatalf("decrypt export: %v", err)
	}
	var decrypted map[string]json.RawMessage
	if err := json.Unmarshal(plain, &decrypted); err != nil {
		t.Fatalf("decrypted payload JSON: %v", err)
	}
	if _, ok := decrypted["sessions"]; ok {
		t.Fatal("backup payload includes sessions")
	}
	if _, ok := decrypted["events"]; !ok {
		t.Fatal("backup payload missing request events/statistics")
	}
	// Target instance has a different master key and existing runtime state.
	dstPath := filepath.Join(t.TempDir(), "data.json")
	dstMaster := make([]byte, 32)
	for i := range dstMaster {
		dstMaster[i] = byte(250 - i)
	}
	dstStore, err := LoadStore(dstPath, dstMaster)
	if err != nil {
		t.Fatalf("target LoadStore: %v", err)
	}
	dstSrv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "bootstrap-secret-2", ProbeTimeout: 5 * time.Second, UpstreamTimeout: 5 * time.Second}, dstStore)
	tsDst := httptest.NewServer(http.HandlerFunc(dstSrv.route))
	defer tsDst.Close()
	oldKey, err := dstStore.AddUpstream("old key", "openrouter", "old-secret", "", 0, 0)
	if err != nil {
		t.Fatalf("seed target key: %v", err)
	}
	dstStore.RecordEvent(&Event{TS: time.Now().Unix(), Model: "old-model", Status: "ok"}, "", 9)

	importBody := func(pw, data string) string {
		b, _ := json.Marshal(map[string]string{"password": pw, "data": data})
		return string(b)
	}
	code, _, body = doReq(t, http.MethodPost, tsDst.URL+"/api/config/import", importBody("wrong-password-1", exp.Data), nil, "admin", "bootstrap-secret-2")
	if code != 400 || !strings.Contains(body, "wrong password") {
		t.Fatalf("wrong password import = %d %q", code, body)
	}
	if up := dstStore.UpstreamList(); len(up) != 1 || up[0].ID != oldKey.ID {
		t.Fatalf("failed import changed target keys: %+v", up)
	}
	code, _, body = doReq(t, http.MethodPost, tsDst.URL+"/api/config/import", importBody("backup-pass-123", "not a backup"), nil, "admin", "bootstrap-secret-2")
	if code != 400 {
		t.Fatalf("invalid file import = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, tsDst.URL+"/api/config/import", importBody("backup-pass-123", exp.Data), nil, "admin", "bootstrap-secret-2")
	if code != 200 || !strings.Contains(body, `"imported":true`) {
		t.Fatalf("import = %d %q", code, body)
	}

	ups := dstStore.UpstreamList()
	if len(ups) != 1 || ups[0].Label != "src key" || ups[0].Provider != prov.ID || ups[0].TokenLimit != 100 || ups[0].RequestLimit != 2 {
		t.Fatalf("imported keys = %+v", ups)
	}
	if ups[0].ID == oldKey.ID {
		t.Fatal("old target key survived import")
	}
	snap, ok := dstStore.upstreamByID(ups[0].ID)
	if !ok || snap.Secret != "sk-backup-secret" {
		t.Fatalf("imported secret = %q, %v", snap.Secret, ok)
	}
	if importedRK, found := dstStore.routerByHash(hashKey(fullRouter)); !found || importedRK.Label != "src router" || importedRK.TokenLimit != 50 || importedRK.RequestLimit != 5 || importedRK.RequestsUsed != 1 || importedRK.TokensUsed != 5 {
		t.Fatalf("imported router key = %+v, %v", importedRK, found)
	}
	accts := dstStore.AccountsList()
	if len(accts) != 1 || accts[0].Username != "backupuser" {
		t.Fatalf("imported accounts = %+v", accts)
	}
	if !dstStore.IsModelHidden("backup-model") {
		t.Fatal("imported hidden model missing")
	}
	if all := dstStore.AllProviders(); len(all) != len(builtinProviders)+1 {
		t.Fatalf("imported providers = %d", len(all))
	}
	evs := dstStore.EventsList()
	if len(evs) != 1 || evs[0].Model != "source-model" || evs[0].TS != srcEventTS || evs[0].RouterID != rk.ID {
		t.Fatalf("imported events = %+v (backup request history should replace target history)", evs)
	}
	st := dstStore.Stats()
	if st.TotalRequests != 1 || st.TotalTokens != 5 || len(st.Recent) != 1 || st.Recent[0].Model != "source-model" || len(st.ByModel) != 1 || st.ByModel[0].Name != "gpt-4o-mini" {
		t.Fatalf("imported statistics = %+v", st)
	}
	if code, _, body := doReq(t, http.MethodGet, tsDst.URL+"/api/requests", "", nil, "admin", "bootstrap-secret-2"); code != 200 || !strings.Contains(body, "source-model") {
		t.Fatalf("imported /api/requests = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodGet, tsDst.URL+"/api/me", "", nil, "backupuser", "backup-pass-1"); code != 200 || !strings.Contains(body, `"username":"backupuser"`) {
		t.Fatalf("imported account login = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodPost, tsDst.URL+"/api/config/export", `{"password":"backup-pass-999"}`, nil, "backupuser", "backup-pass-1"); code != 403 {
		t.Fatalf("imported operator export = %d %q", code, body)
	}
	sf, raw := decodeDataFile(t, dstPath)
	foundEnc := false
	for _, uk := range sf.Upstream {
		if strings.HasPrefix(uk.SecretEnc, "enc:v") {
			foundEnc = true
		}
	}
	if strings.Contains(string(raw), "sk-backup-secret") || !foundEnc {
		t.Fatal("imported secret not encrypted in target data.json")
	}
	if fi, err := os.Stat(dstPath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("target data.json mode = %v, %v", fi, err)
	}
}

func TestOpenV1FailsClosedByDefault(t *testing.T) {
	fake := fakeUpstream(t)
	store, _, _ := tempStore(t)
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-open-test", AllowPrivateUpstreams: true, ProbeTimeout: 5 * time.Second, UpstreamTimeout: 5 * time.Second}, store)
	ts := httptest.NewServer(http.HandlerFunc(srv.route))
	defer ts.Close()
	addKey(t, srv, store, "good1", "good-secret-1", fake.URL)
	body := `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`
	code, _, resp := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", body, nil, "", "")
	if code != 401 || !strings.Contains(resp, "missing API key") {
		t.Fatalf("zero-router-key /v1 = %d %q, want 401 fail-closed", code, resp)
	}
	_, full, err := store.AddRouter("rt", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	code, _, resp = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", body, map[string]string{"Authorization": "Bearer " + full}, "", "")
	if code != 200 {
		t.Fatalf("chat with router key = %d %q", code, resp)
	}
}

func TestBootstrapSessionBoundToAdminPassword(t *testing.T) {
	store, _, _ := tempStore(t)
	cfg1 := Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-one", AllowPrivateUpstreams: true, ProbeTimeout: 5 * time.Second, UpstreamTimeout: 5 * time.Second}
	ts1 := httptest.NewServer(http.HandlerFunc(NewServer(cfg1, store).route))
	defer ts1.Close()
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.PostForm(ts1.URL+"/login", url.Values{"username": {"admin"}, "password": {"pw-one"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	var cookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookie {
			cookie = c
		}
	}
	if cookie == nil || cookie.SameSite != http.SameSiteStrictMode {
		t.Fatalf("login cookie = %+v", cookie)
	}
	getMe := func(ts *httptest.Server) int {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/me", nil)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := getMe(ts1); code != 200 {
		t.Fatalf("bootstrap session with same password = %d", code)
	}
	cfg2 := cfg1
	cfg2.AdminPassword = "pw-two"
	ts2 := httptest.NewServer(http.HandlerFunc(NewServer(cfg2, store).route))
	defer ts2.Close()
	if code := getMe(ts2); code != 401 {
		t.Fatalf("bootstrap session after ADMIN_PASSWORD rotation = %d, want 401", code)
	}
}

func TestSecurityOriginCSRFHeadersAndHost(t *testing.T) {
	_, _, ts := newApp(t, "pw-security")
	code, hdr, _ := doReq(t, http.MethodGet, ts.URL+"/login", "", nil, "", "")
	if code != 200 || hdr.Get("X-Frame-Options") != "DENY" || !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") || !strings.Contains(hdr.Get("Permissions-Policy"), "camera=()") {
		t.Fatalf("login security headers = %d %v", code, hdr)
	}
	auth := map[string]string{}
	code, hdr, _ = doReq(t, http.MethodGet, ts.URL+"/api/stats", "", auth, "admin", "pw-security")
	if code != 200 || hdr.Get("Cache-Control") != "no-store" || hdr.Get("X-Content-Type-Options") != "nosniff" || hdr.Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("json security headers = %d %v", code, hdr)
	}
	// Cross-origin / same-site mutations are rejected.
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Origin": "http://evil.test"}, "admin", "pw-security"); code != 403 {
		t.Fatalf("cross-origin API post = %d, want 403", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Sec-Fetch-Site": "same-site"}, "admin", "pw-security"); code != 403 {
		t.Fatalf("same-site API post = %d, want 403", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Content-Type": "text/plain"}, "admin", "pw-security"); code != 415 {
		t.Fatalf("text/plain API post = %d, want 415", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Origin": ts.URL}, "admin", "pw-security"); code != 200 {
		t.Fatalf("same-origin API post = %d, want 200", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Origin": "null", "Sec-Fetch-Site": "same-origin"}, "admin", "pw-security"); code != 403 {
		t.Fatalf("same-origin POST with null Origin = %d, want 403", code)
	}
	for _, badOrigin := range []string{"http://evil.test", "null", "http://" + strings.TrimPrefix(ts.URL, "http://") + "/path", "http://user@" + strings.TrimPrefix(ts.URL, "http://"), "ftp://" + strings.TrimPrefix(ts.URL, "http://")} {
		if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Origin": badOrigin, "Sec-Fetch-Site": "same-origin"}, "admin", "pw-security"); code != 403 {
			t.Fatalf("bad Origin %q = %d, want 403", badOrigin, code)
		}
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Sec-Fetch-Site": "none"}, "admin", "pw-security"); code != 403 {
		t.Fatalf("Sec-Fetch-Site none POST = %d, want 403", code)
	}
	dupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/stats/reset", strings.NewReader(`{}`))
	dupReq.Header.Set("Content-Type", "application/json")
	dupReq.Header.Add("Origin", ts.URL)
	dupReq.Header.Add("Origin", ts.URL)
	respDup, err := http.DefaultClient.Do(dupReq)
	if err != nil {
		t.Fatal(err)
	}
	respDup.Body.Close()
	if respDup.StatusCode != 400 {
		t.Fatalf("duplicate Origin = %d, want 400", respDup.StatusCode)
	}
	// Cross-site form login CSRF is rejected.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader("username=admin&password=pw-security"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://evil.test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("cross-origin login = %d, want 403", resp.StatusCode)
	}
	// DNS-rebinding Host header rejected on a loopback-bound instance.
	hreq, _ := http.NewRequest(http.MethodGet, ts.URL+"/healthz", nil)
	hreq.Host = "evil.test"
	hresp, err := http.DefaultClient.Do(hreq)
	if err != nil {
		t.Fatal(err)
	}
	hresp.Body.Close()
	if hresp.StatusCode != 400 {
		t.Fatalf("spoofed Host = %d, want 400", hresp.StatusCode)
	}
}

func TestAllowedHostsWildcard(t *testing.T) {
	store, _, _ := tempStore(t)
	for _, allowed := range []string{"0.0.0.0", "*", "::"} {
		srv := NewServer(Config{Host: "127.0.0.1", AllowedHosts: []string{allowed}}, store)
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8470/healthz", nil)
		req.Host = "192.168.1.50:8470"
		if !srv.hostAllowed(req) {
			t.Fatalf("ALLOWED_HOSTS=%q rejected LAN Host", allowed)
		}
	}
	srv := NewServer(Config{Host: "127.0.0.1", AllowedHosts: []string{"router.example.com"}}, store)
	req := httptest.NewRequest(http.MethodGet, "http://router.example.com/healthz", nil)
	req.Host = "router.example.com"
	if !srv.hostAllowed(req) {
		t.Fatal("exact allowed host rejected")
	}
	req.Host = "evil.example"
	if srv.hostAllowed(req) {
		t.Fatal("unlisted host accepted")
	}
}

func TestUpstreamSSRFAndBaseURLValidation(t *testing.T) {
	for _, bad := range []string{"", "ftp://example.test/v1", "http://user:pass@example.test/v1", "https://example.test/v1?x=1", "https://example.test/v1#frag"} {
		if validBaseURL(bad) {
			t.Fatalf("validBaseURL(%q) = true", bad)
		}
	}
	if !validBaseURL("https://api.example.test/v1") {
		t.Fatal("valid https base URL rejected")
	}
	_, _, ts := setup(t)
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/api/upstream-keys", `{"provider":"openrouter","label":"bad","api_key":"k","base_url":"http://127.0.0.1:9/v1?x=1"}`, nil, "", "")
	if code != 400 || !strings.Contains(body, "base_url") {
		t.Fatalf("bad base_url create = %d %q", code, body)
	}

	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, `{"object":"list","data":[{"id":"gpt-4o-mini"}]}`)
	}))
	defer up.Close()
	blockedStore, _, _ := tempStore(t)
	blocked := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-ssrf", ProbeTimeout: 2 * time.Second, UpstreamTimeout: 2 * time.Second}, blockedStore)
	k, err := blockedStore.AddUpstream("local", "openrouter", "sk-local", up.URL, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	blocked.probeOne(k.ID)
	status, lastErr := "", ""
	for _, uk := range blockedStore.UpstreamList() {
		if uk.ID == k.ID {
			status, lastErr = uk.Status, uk.LastError
		}
	}
	if hits.Load() != 0 || status == "ok" || !strings.Contains(lastErr, "blocked upstream destination") {
		t.Fatalf("private upstream not blocked: hits=%d status=%q err=%q", hits.Load(), status, lastErr)
	}
}

func TestLoginRateLimitAndPasswordFile(t *testing.T) {
	_, _, ts := newApp(t, "pw-rate")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := 0; i < 8; i++ {
		resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong-password"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("wrong login %d = %d, want 401", i+1, resp.StatusCode)
		}
	}
	resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"pw-rate"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 {
		t.Fatalf("rate-limited login = %d, want 429", resp.StatusCode)
	}

	dir := t.TempDir()
	path, err := writeBootstrapPasswordFile(dir, "generated-pw")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(path) != "bootstrap-password.txt" {
		t.Fatalf("password file path = %q", path)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("password file mode = %v, %v", fi, err)
	}
	b, _ := os.ReadFile(path)
	if string(b) != "generated-pw\n" {
		t.Fatalf("password file = %q", b)
	}
}

func TestLicenseAndThirdPartyNotices(t *testing.T) {
	_, _, ts := setup(t)
	code, hdr, body := doReq(t, http.MethodGet, ts.URL+"/license", "", nil, "", "")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") ||
		!strings.Contains(body, "DO WHAT THE FUCK YOU WANT TO PUBLIC LICENSE") ||
		!strings.Contains(body, "alxvw") {
		t.Fatalf("/license = %d %q %q", code, hdr.Get("Content-Type"), body)
	}
	code, hdr, body = doReq(t, http.MethodGet, ts.URL+"/third-party-notices", "", nil, "", "")
	if code != 200 || !strings.HasPrefix(hdr.Get("Content-Type"), "text/plain") ||
		!strings.Contains(body, "no vendored or bundled third-party source code") ||
		!strings.Contains(body, "affiliated with or endorsed") {
		t.Fatalf("/third-party-notices = %d %q %q", code, hdr.Get("Content-Type"), body)
	}
}

func TestCustomHTMLSelects(t *testing.T) {
	if strings.Contains(string(uiHTML), "<select") || strings.Contains(string(loginHTML), "<select") {
		t.Fatal("pages still contain native browser select elements")
	}
	ui := string(uiHTML)
	for _, want := range []string{
		`function createHSelect(`, `class="hselect"`, `id="upProvider"`,
		`searchable: true`, `searchLabel: "Search providers"`,
		`class="hselect-opt"`, `hselect-panel`, `aria-activedescendant`,
	} {
		if !strings.Contains(ui, want) {
			t.Fatalf("ui missing custom HTML select piece: %s", want)
		}
	}
}

func TestThemeSystemAndGlassBlur(t *testing.T) {
	ui := string(uiHTML)
	for _, want := range []string{
		`data-theme="gruvbox"`, `data-theme="material"`, `data-theme="glass"`,
		`[data-mode="dark"]`, `id="modeControl"`, `data-mode-pick="auto"`, `data-mode-pick="light"`, `data-mode-pick="dark"`,
		`id="themeDialog"`, `id="themeEditor"`, `id="customThemeGrid"`, `id="newThemeBtn"`,
		`id="teModeControl"`, `data-te-token="paper"`, `mr-custom-themes`, `mr-mode`,
		`id="masthead"`, `id="mastGlass"`, `backdrop-filter:blur(18px)`,
	} {
		if !strings.Contains(ui, want) {
			t.Fatalf("ui missing theme support piece: %s", want)
		}
	}
	login := string(loginHTML)
	for _, want := range []string{
		`data-theme="gruvbox"`, `data-theme="material"`, `data-theme="glass"`,
		`[data-mode="dark"]`, `id="modeBtn"`, `id="themeBtn"`,
		`mr-custom-themes`, `mr-mode`, `class="login-glass"`, `backdrop-filter:blur(20px)`,
	} {
		if !strings.Contains(login, want) {
			t.Fatalf("login missing theme support piece: %s", want)
		}
	}
}

func TestSettingsConfigBackupUI(t *testing.T) {
	ui := string(uiHTML)
	for _, want := range []string{
		`data-view="settings"`, `id="navSettings"`, `id="view-settings"`, `id="hSettings"`,
		`id="settingsConfigBlock"`, `id="exportConfigBtn"`, `id="importConfigBtn"`, `id="importConfigFile"`,
		`"/api/config/export"`, `"/api/config/import"`, `inputType: "password"`, `promptBackupPassword`, `minLen: 12`,
	} {
		if !strings.Contains(ui, want) {
			t.Fatalf("ui missing settings/config backup piece: %s", want)
		}
	}
}

func TestFavicon(t *testing.T) {
	_, _, ts := setup(t)
	code, hdr, body := doReq(t, http.MethodGet, ts.URL+"/favicon.svg", "", nil, "", "")
	if code != 200 || hdr.Get("Content-Type") != "image/svg+xml" || !strings.Contains(body, "<svg") || !strings.Contains(body, "MR") {
		t.Fatalf("favicon.svg = %d %q %q", code, hdr.Get("Content-Type"), body)
	}
	if !strings.Contains(string(uiHTML), `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`) ||
		!strings.Contains(string(loginHTML), `<link rel="icon" type="image/svg+xml" href="/favicon.svg">`) {
		t.Fatal("pages missing favicon link")
	}
}

func TestRequestHelpers(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader("12345"))
	if _, err := readBody(req, 4); err == nil {
		t.Fatal("readBody accepted oversized body")
	}
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader("1234"))
	if b, err := readBody(req, 4); err != nil || string(b) != "1234" {
		t.Fatalf("readBody exact limit = %q, %v", b, err)
	}
	var v map[string]int
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}{"b":2}`))
	if err := decodeBody(req, &v); err == nil {
		t.Fatal("decodeBody accepted trailing JSON")
	}
	req = httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":2}`))
	if err := decodeBody(req, &v); err != nil || v["a"] != 2 {
		t.Fatalf("decodeBody valid = %v, %v", v, err)
	}
}

func TestProviderErrorRedactionAndNoKeyPenalty(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	k := addKey(t, srv, store, "echokey", "echokey-secret", fake.URL)
	payload := `{"model":"echo-model","messages":[{"role":"user","content":"hi"}]}`
	code, hdr, body := doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions", payload, nil, "", "")
	if code != 400 || !strings.Contains(body, "[redacted]") || strings.Contains(body, "echokey-secret") {
		t.Fatalf("non-stream redaction = %d %v %q", code, hdr, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"echo-model","stream":true,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 400 || !strings.Contains(body, "[redacted]") || strings.Contains(body, "echokey-secret") {
		t.Fatalf("stream 400 passthrough = %d %q", code, body)
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID && (uk.Status != "ok" || uk.Failures != 0) {
			t.Fatalf("client 400 poisoned key: status=%q failures=%d", uk.Status, uk.Failures)
		}
	}
}

func TestUpstreamStreamErrorNotRecordedOK(t *testing.T) {
	fake := fakeUpstream(t)
	srv, store, ts := setup(t)
	addKey(t, srv, store, "streamerr", "streamerr-secret", fake.URL)
	anth := map[string]string{"anthropic-version": "2023-06-01"}
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/v1/messages",
		`{"model":"gpt-4o-mini","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}`, anth, "", "")
	if code != 200 || !strings.Contains(body, "event: error") || strings.Contains(body, "event: message_stop") {
		t.Fatalf("anthropic stream error = %d %q", code, body)
	}
	st := store.Stats()
	if len(st.Recent) != 1 || st.Recent[0].Status != "error" || st.Errors != 1 {
		t.Fatalf("stream error stats = %+v", st)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/chat/completions",
		`{"model":"gpt-4o-mini","stream":true,"messages":[{"role":"user","content":"hi"}]}`, nil, "", "")
	if code != 200 || !strings.Contains(body, `"error"`) {
		t.Fatalf("raw stream error = %d %q", code, body)
	}
	st = store.Stats()
	if len(st.Recent) != 2 || st.Recent[0].Status != "error" || st.Errors != 2 {
		t.Fatalf("raw stream error stats = %+v", st)
	}
}

func TestProbeCooldownAndAvailability(t *testing.T) {
	store, _, _ := tempStore(t)
	k, err := store.AddUpstream("cool", "openrouter", "cool-secret", "https://example.invalid/v1", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	store.NoteRateLimit(k.ID, 3600, "rate limited")
	now := time.Now().Unix()
	store.mu.RLock()
	var np, cd int64
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			np, cd = uk.NextProbe, uk.CooldownUntil
		}
	}
	store.mu.RUnlock()
	if cd <= now || np < cd {
		t.Fatalf("rate-limit schedule next=%d cooldown=%d", np, cd)
	}
	store.mu.Lock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			uk.CooldownUntil = now + 3600
			uk.NextProbe = now - 10
		}
	}
	store.mu.Unlock()
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", UpstreamTimeout: time.Second, ProbeTimeout: time.Second}, store)
	srv.probeDueUnavailable()
	store.mu.RLock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID && uk.NextProbe >= now {
			t.Fatalf("probeDueUnavailable claimed an actively cooling key: next=%d", uk.NextProbe)
		}
	}
	store.mu.RUnlock()
	store.mu.Lock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID {
			uk.CooldownUntil = 0
		}
	}
	store.mu.Unlock()
	snap, _ := store.upstreamByID(k.ID)
	if snapAvailable(snap, now) {
		t.Fatal("down key reported available")
	}
	for _, uk := range store.UpstreamList() {
		if uk.ID == k.ID && (keyAvailable(uk, now) || !keyTryable(uk, now)) {
			t.Fatalf("availability mismatch: available=%v tryable=%v", keyAvailable(uk, now), keyTryable(uk, now))
		}
	}
	store.RecordAttempt(k.ID, false, "error", 120, 0, 0, "boom")
	store.mu.RLock()
	for _, uk := range store.data.Upstream {
		if uk.ID == k.ID && uk.NextProbe < uk.CooldownUntil {
			t.Fatalf("failure schedule next=%d before cooldown=%d", uk.NextProbe, uk.CooldownUntil)
		}
	}
	store.mu.RUnlock()
}

func TestStoreLegacyNullsAndCorruptV2Rows(t *testing.T) {
	master := make([]byte, 32)
	path := filepath.Join(t.TempDir(), "data.json")
	legacy := `{"version":1,"upstream_keys":[null,{"id":"k1","provider":"openrouter","secret":"k1-secret","enabled":true}],"router_keys":[null],"accounts":[null],"custom_providers":[null],"events":[null],"sessions":[null]}`
	if err := os.WriteFile(path, []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := LoadStore(path, master)
	if err != nil {
		t.Fatalf("load null legacy: %v", err)
	}
	if len(st.data.Upstream) != 1 || len(st.data.Routers) != 0 || len(st.data.Accounts) != 0 || len(st.data.Events) != 0 {
		t.Fatalf("null cleanup = %+v", st.data)
	}
	if list := st.UpstreamList(); len(list) != 1 || list[0].ID != "k1" {
		t.Fatalf("null cleanup list = %+v", list)
	}
	if _, err := decodeStoreV2(&storeFileV2{V: 2, U: [][]any{{json.Number("0")}}}); err == nil {
		t.Fatal("short v2 row accepted")
	}
	if _, err := decodeStoreV2(&storeFileV2{V: 2, S: []string{""}, H: []uint32{^uint32(0)}}); err == nil {
		t.Fatal("out-of-range hidden ref accepted")
	}
	// UpstreamList snapshots must not alias live model maps.
	store, _, _ := tempStore(t)
	k, _ := store.AddUpstream("copy", "openrouter", "copy-secret", "", 0, 0)
	store.RecordThroughput(k.ID, "m1", 10, 100)
	list := store.UpstreamList()
	list[0].ModelTPS["m1"] = 999
	store.mu.RLock()
	got := store.data.Upstream[0].ModelTPS["m1"]
	store.mu.RUnlock()
	if got == 999 {
		t.Fatal("UpstreamList aliased ModelTPS map")
	}
}

func TestSSRFBlockedRanges(t *testing.T) {
	blocked := []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "100.64.0.1", "240.0.0.1", "255.255.255.255",
		"192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "::1", "fc00::1", "fe80::1"}
	for _, raw := range blocked {
		if !blockedPublicIP(net.ParseIP(raw)) {
			t.Errorf("blockedPublicIP(%s) = false", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"} {
		if blockedPublicIP(net.ParseIP(raw)) {
			t.Errorf("blockedPublicIP(%s) = true", raw)
		}
	}
}

func TestUsageAndRetryHints(t *testing.T) {
	if u := normalizeUsage(usage{PromptTokens: 10, CompletionTokens: 5, TotalTokens: 15}, 99, 99); u.TotalTokens != 15 || u.PromptTokens != 10 || u.CompletionTokens != 5 {
		t.Fatalf("full usage changed: %+v", u)
	}
	if u := normalizeUsage(usage{TotalTokens: 20}, 5, 99); u.PromptTokens != 5 || u.CompletionTokens != 15 || u.TotalTokens != 20 {
		t.Fatalf("total-only usage = %+v", u)
	}
	if u := normalizeUsage(usage{PromptTokens: 7, CompletionTokens: -2}, 5, 4); u.PromptTokens != 7 || u.CompletionTokens != 4 || u.TotalTokens != 11 {
		t.Fatalf("partial usage = %+v", u)
	}
	if d := parseRetryHint("Rate limit reached, please retry in 1 min, 30 s."); d != 90*time.Second {
		t.Fatalf("comma retry hint = %v", d)
	}
	if d := parseRetryHint("Please try in organization; next request in 30 s."); d != 30*time.Second {
		t.Fatalf("second retry hint = %v", d)
	}
	if CanonicalModel("model (2/3)") != "model" || CanonicalModel("model (beta)") == "model" {
		t.Fatalf("availability suffix handling = %q / %q", CanonicalModel("model (2/3)"), CanonicalModel("model (beta)"))
	}
}

func TestSessionCapAndEviction(t *testing.T) {
	store, _, _ := tempStore(t)
	p := &principal{Username: "cap", Role: "operator"}
	exp := time.Now().Add(time.Hour).Unix()
	for i := 0; i < maxSessions+5; i++ {
		store.AddSession(fmt.Sprintf("hash-%03d", i), p, exp)
	}
	if _, ok := store.SessionByHash("hash-000", time.Now().Unix()); ok {
		t.Fatal("oldest session was not evicted")
	}
	if _, ok := store.SessionByHash(fmt.Sprintf("hash-%03d", maxSessions+4), time.Now().Unix()); !ok {
		t.Fatal("newest session missing")
	}
	store.mu.RLock()
	n := len(store.data.Sessions)
	store.mu.RUnlock()
	if n != maxSessions {
		t.Fatalf("session count = %d, want %d", n, maxSessions)
	}
}

func TestAuthThrottleLimitsAndV1RateLimit(t *testing.T) {
	_, _, ts := newApp(t, "pw-rate")
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for i := 0; i < 8; i++ {
		resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"wrong"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatalf("wrong login %d = %d", i+1, resp.StatusCode)
		}
	}
	resp, err := client.PostForm(ts.URL+"/login", url.Values{"username": {"admin"}, "password": {"pw-rate"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("rate-limited login = %d Retry-After=%q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	// Oversized form and invalid control characters are rejected cheaply.
	big := "username=admin&password=" + strings.Repeat("x", maxLoginForm)
	resp, err = client.Post(ts.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 413 {
		t.Fatalf("oversized login form = %d, want 413", resp.StatusCode)
	}
	_, _, tsCtrl := newApp(t, "pw-ctrl")
	resp, err = client.Post(tsCtrl.URL+"/login", "application/x-www-form-urlencoded", strings.NewReader("username=admin%0a&password=x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Fatalf("control-char login = %d, want 401", resp.StatusCode)
	}

	// Basic auth uses the same throttling response (429 + Retry-After).
	_, _, tsBasic := newApp(t, "pw-basic")
	for i := 0; i < 8; i++ {
		if code, _, _ := doReq(t, http.MethodGet, tsBasic.URL+"/api/me", "", nil, "admin", "wrong"); code != 401 {
			t.Fatalf("wrong basic %d = %d", i+1, code)
		}
	}
	code, hdr, body := doReq(t, http.MethodGet, tsBasic.URL+"/api/me", "", nil, "admin", "pw-basic")
	if code != 429 || hdr.Get("Retry-After") == "" || !strings.Contains(body, "rate_limit_exceeded") {
		t.Fatalf("throttled basic = %d %q Retry-After=%q", code, body, hdr.Get("Retry-After"))
	}

	// Invalid /v1 router-key attempts get a per-IP rate limit.
	store, _, _ := tempStore(t)
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-v1", ProbeTimeout: time.Second, UpstreamTimeout: time.Second}, store)
	if _, _, err := store.AddRouter("rt", 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	tsV1 := httptest.NewServer(http.HandlerFunc(srv.route))
	defer tsV1.Close()
	for i := 0; i < authV1IPLimit; i++ {
		code, hdr, _ := doReq(t, http.MethodGet, tsV1.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer invalid"}, "", "")
		if code != 401 || hdr.Get("Retry-After") != "" {
			t.Fatalf("invalid v1 attempt %d = %d Retry-After=%q", i+1, code, hdr.Get("Retry-After"))
		}
	}
	code, hdr, body = doReq(t, http.MethodGet, tsV1.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer invalid"}, "", "")
	if code != 429 || hdr.Get("Retry-After") == "" || !strings.Contains(body, "rate_limit_exceeded") {
		t.Fatalf("throttled /v1 = %d %q Retry-After=%q", code, body, hdr.Get("Retry-After"))
	}
}

func TestPassphraseMasterKeySaltMigration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("MODELROUTER_MASTER_KEY", "legacy-passphrase")
	path := filepath.Join(dir, "data.json")
	legacy := sha256.Sum256([]byte("legacy-passphrase"))
	store, err := LoadStore(path, legacy[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.AddUpstream("migrated", "openrouter", "secret-migrated-key", "https://example.test/v1", 0, 0); err != nil {
		t.Fatal(err)
	}
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	key, legacyKey, err := loadMasterKeyWithLegacy(dir)
	if err != nil {
		t.Fatal(err)
	}
	if string(key) == string(legacyKey) {
		t.Fatal("passphrase master key still uses unsalted SHA-256")
	}
	if fi, err := os.Stat(filepath.Join(dir, "master.salt")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("master.salt = %v, %v", fi, err)
	}
	if _, err := LoadStore(path, key); err == nil {
		t.Fatal("new key unexpectedly decrypted pre-migration store")
	}
	old, err := LoadStore(path, legacyKey)
	if err != nil {
		t.Fatalf("legacy fallback load: %v", err)
	}
	if err := old.MigrateMasterKey(key); err != nil {
		t.Fatalf("MigrateMasterKey: %v", err)
	}
	if err := old.Flush(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadStore(path, key)
	if err != nil {
		t.Fatalf("load with salted key: %v", err)
	}
	snap, ok := reloaded.upstreamByID(store.UpstreamList()[0].ID)
	if !ok || snap.Secret != "secret-migrated-key" {
		t.Fatalf("migrated secret = %q, %v", snap.Secret, ok)
	}
}

func TestLegacyAccountRehashedOnLogin(t *testing.T) {
	store, _, _ := tempStore(t)
	acct, err := store.AddAccount("legacyuser", "legacy-pass-1", "operator")
	if err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef")
	store.mu.Lock()
	for _, a := range store.data.Accounts {
		if a.ID == acct.ID {
			a.Salt = hex.EncodeToString(salt)
			a.PassHash = hashPassword("legacy-pass-1", salt, passwordIterations)
			a.Iterations = passwordIterations
			a.KDF = ""
		}
	}
	store.mu.Unlock()
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-admin", ProbeTimeout: time.Second, UpstreamTimeout: time.Second}, store)
	ts := httptest.NewServer(http.HandlerFunc(srv.route))
	defer ts.Close()
	if code, _, _ := doReq(t, http.MethodGet, ts.URL+"/api/me", "", nil, "legacyuser", "legacy-pass-1"); code != 200 {
		t.Fatalf("legacy login = %d", code)
	}
	a, ok := store.AccountByUsername("legacyuser")
	if !ok || a.KDF != accountKDFPBKDF2 || a.Iterations != pbkdf2Iterations || !verifyAccountPassword(a, "legacy-pass-1") {
		t.Fatalf("legacy account not rehashed: %+v", a)
	}
}

func TestRouteErrorShapesAndStaticMethods(t *testing.T) {
	srv, store, ts := setup(t)
	code, _, body := doReq(t, http.MethodPost, ts.URL+"/v1/messages", `{}`, map[string]string{"Content-Type": "text/plain"}, "", "")
	if code != 415 || !strings.Contains(body, `"type":"error"`) || !strings.Contains(body, `"type":"invalid_request_error"`) {
		t.Fatalf("anthropic route error = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodPost, ts.URL+"/v1/systemone", `{}`, map[string]string{"Content-Type": "text/plain"}, "", "")
	if code != 415 || !strings.Contains(body, `"code":415`) {
		t.Fatalf("systemone route error = %d %q", code, body)
	}
	code, _, body = doReq(t, http.MethodGet, ts.URL+"/v1/messages", "", map[string]string{"anthropic-version": "2023-06-01"}, "", "")
	if code != 405 || !strings.Contains(body, `"type":"error"`) {
		t.Fatalf("anthropic wrong-method = %d %q", code, body)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/favicon.svg", "", nil, "", ""); code != 405 {
		t.Fatalf("POST favicon = %d, want 405", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/favicon.ico", "", nil, "", ""); code != 405 {
		t.Fatalf("POST favicon.ico = %d, want 405", code)
	}
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/healthz", "", nil, "", ""); code != 405 {
		t.Fatalf("POST healthz = %d, want 405", code)
	}
	logoutClient := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	respLogout, err := logoutClient.Post(ts.URL+"/logout", "application/x-www-form-urlencoded", strings.NewReader(""))
	if err == nil {
		respLogout.Body.Close()
	}
	if err != nil || respLogout.StatusCode != 303 {
		t.Fatalf("anonymous logout = %v, %v", respLogout, err)
	}
	code, hdr, _ := doReq(t, http.MethodHead, ts.URL+"/license", "", nil, "", "")
	if code != 200 || hdr.Get("Content-Length") == "" {
		t.Fatalf("HEAD /license = %d Content-Length=%q", code, hdr.Get("Content-Length"))
	}
	code, hdr, _ = doReq(t, http.MethodGet, ts.URL+"/license", "", nil, "", "")
	if code != 200 {
		t.Fatalf("GET /license = %d", code)
	}
	if code, hdr, _ := doReq(t, http.MethodPost, ts.URL+"/license", "", nil, "", ""); code != 405 || hdr.Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /license = %d Allow=%q", code, hdr.Get("Allow"))
	}
	if code, _, _ := doReq(t, http.MethodHead, ts.URL+"/login", "", nil, "", ""); code != 200 {
		t.Fatalf("HEAD /login = %d", code)
	}
	if code, hdr, _ := doReq(t, http.MethodOptions, ts.URL+"/login", "", nil, "", ""); code != 405 || hdr.Get("Allow") == "" {
		t.Fatalf("OPTIONS /login = %d Allow=%q", code, hdr.Get("Allow"))
	}
	_, _, tsNoAuth := newApp(t, "pw-cache")
	noRedir := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	rootReq, _ := http.NewRequest(http.MethodGet, tsNoAuth.URL+"/", nil)
	rootResp, err := noRedir.Do(rootReq)
	if err != nil {
		t.Fatal(err)
	}
	rootResp.Body.Close()
	if rootResp.StatusCode != 303 || rootResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unauth / = %d Cache-Control=%q", rootResp.StatusCode, rootResp.Header.Get("Cache-Control"))
	}
	// Unknown /v1 paths keep the endpoint family's error shape.
	if code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/systemone/unknown", "", nil, "", ""); code != 404 || !strings.Contains(body, `"code":404`) {
		t.Fatalf("/v1/systemone/unknown = %d %q", code, body)
	}
	if code, _, body := doReq(t, http.MethodGet, ts.URL+"/v1/messages/unknown", "", map[string]string{"anthropic-version": "2023-06-01"}, "", ""); code != 404 || !strings.Contains(body, `"type":"error"`) {
		t.Fatalf("/v1/messages/unknown = %d %q", code, body)
	}
	// Empty unsafe API requests still require JSON Content-Type.
	noCT, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/stats/reset", nil)
	respNoCT, err := http.DefaultClient.Do(noCT)
	if err != nil {
		t.Fatal(err)
	}
	respNoCT.Body.Close()
	if respNoCT.StatusCode != 415 {
		t.Fatalf("empty no-CT API POST = %d, want 415", respNoCT.StatusCode)
	}
	// Invalid/duplicate Referer headers are rejected.
	if code, _, _ := doReq(t, http.MethodPost, ts.URL+"/api/stats/reset", `{}`, map[string]string{"Origin": ts.URL, "Referer": "http://evil.test/x"}, "", ""); code != 403 {
		t.Fatalf("bad Referer = %d, want 403", code)
	}
	dupRef, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/stats/reset", strings.NewReader(`{}`))
	dupRef.Header.Set("Content-Type", "application/json")
	dupRef.Header.Add("Referer", ts.URL+"/")
	dupRef.Header.Add("Referer", ts.URL+"/")
	respDupRef, err := http.DefaultClient.Do(dupRef)
	if err != nil {
		t.Fatal(err)
	}
	respDupRef.Body.Close()
	if respDupRef.StatusCode != 400 {
		t.Fatalf("duplicate Referer = %d, want 400", respDupRef.StatusCode)
	}
	// Exempt endpoints stay available even when the global handler semaphore is full.
	for i := 0; i < cap(srv.reqSem); i++ {
		srv.reqSem <- struct{}{}
	}
	code, _, _ = doReq(t, http.MethodGet, ts.URL+"/healthz", "", nil, "", "")
	if code != 200 {
		t.Fatalf("healthz with full reqSem = %d", code)
	}
	code, _, _ = doReq(t, http.MethodGet, ts.URL+"/api/me", "", nil, "admin", "pw")
	if code != 503 {
		t.Fatalf("api with full reqSem = %d, want 503", code)
	}
	for i := 0; i < cap(srv.reqSem); i++ {
		<-srv.reqSem
	}
	// Duplicate x-api-key headers are rejected like Authorization.
	dupKey, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/models", nil)
	dupKey.Header.Add("x-api-key", "one")
	dupKey.Header.Add("x-api-key", "two")
	respDup, err := http.DefaultClient.Do(dupKey)
	if err != nil {
		t.Fatal(err)
	}
	respDup.Body.Close()
	if respDup.StatusCode != 400 {
		t.Fatalf("duplicate x-api-key = %d, want 400", respDup.StatusCode)
	}

	// A per-IP invalid-key block must not reject a valid key from the same IP.
	store2, _, _ := tempStore(t)
	srv2 := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-v1", ProbeTimeout: time.Second, UpstreamTimeout: time.Second}, store2)
	_, validKey, err := store2.AddRouter("rt", 0, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	ts2 := httptest.NewServer(http.HandlerFunc(srv2.route))
	defer ts2.Close()
	for i := 0; i < authV1IPLimit+1; i++ {
		doReq(t, http.MethodGet, ts2.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer invalid"}, "", "")
	}
	if code, hdr, _ := doReq(t, http.MethodGet, ts2.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer invalid"}, "", ""); code != 429 || hdr.Get("Retry-After") == "" {
		t.Fatalf("invalid key not throttled = %d Retry-After=%q", code, hdr.Get("Retry-After"))
	}
	if code, _, body := doReq(t, http.MethodGet, ts2.URL+"/v1/models", "", map[string]string{"Authorization": "Bearer " + validKey}, "", ""); code != 200 {
		t.Fatalf("valid key blocked by invalid-key throttle = %d %q", code, body)
	}

	// Existing and unknown usernames get identical per-username buckets (no
	// oracle), and failures on other usernames do not lock stored accounts.
	store3, _, _ := tempStore(t)
	if _, err := store3.AddAccount("realuser", "real-pass-1", "operator"); err != nil {
		t.Fatal(err)
	}
	srv3 := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw-admin", ProbeTimeout: time.Second, UpstreamTimeout: time.Second}, store3)
	ts3 := httptest.NewServer(http.HandlerFunc(srv3.route))
	defer ts3.Close()
	for i := 0; i < authUserLimit; i++ {
		if code, _, _ := doReq(t, http.MethodGet, ts3.URL+"/api/me", "", nil, "ghost-a", "wrong"); code != 401 {
			t.Fatalf("ghost-a failure %d = %d", i+1, code)
		}
	}
	if code, _, _ := doReq(t, http.MethodGet, ts3.URL+"/api/me", "", nil, "realuser", "real-pass-1"); code != 200 {
		t.Fatalf("stored account locked by other username failures = %d", code)
	}
	for _, u := range []string{"realuser", "ghost-b"} {
		for i := 0; i < authUserLimit; i++ {
			if code, _, _ := doReq(t, http.MethodGet, ts3.URL+"/api/me", "", nil, u, "wrong"); code != 401 {
				t.Fatalf("%s failure %d = %d", u, i+1, code)
			}
		}
	}
	codeKnown, hdrKnown, _ := doReq(t, http.MethodGet, ts3.URL+"/api/me", "", nil, "realuser", "real-pass-1")
	codeUnknown, hdrUnknown, _ := doReq(t, http.MethodGet, ts3.URL+"/api/me", "", nil, "ghost-b", "pw-admin")
	if codeKnown != 429 || codeUnknown != 429 || hdrKnown.Get("Retry-After") == "" || hdrUnknown.Get("Retry-After") == "" {
		t.Fatalf("account oracle: known=%d/%q unknown=%d/%q", codeKnown, hdrKnown.Get("Retry-After"), codeUnknown, hdrUnknown.Get("Retry-After"))
	}
	if store == nil {
		t.Fatal("store unused")
	}
}

func TestAuthFailureBurstAndClearSemantics(t *testing.T) {
	now := time.Now()
	f := &authFailure{}
	for i := 0; i < 100; i++ {
		f.record(now, authUserLimit)
	}
	if f.blocks != 1 || f.blockedUntil.Sub(now) != 30*time.Second {
		t.Fatalf("burst escalated: blocks=%d until=%v", f.blocks, f.blockedUntil.Sub(now))
	}

	store, _, _ := tempStore(t)
	srv := NewServer(Config{Host: "127.0.0.1", Port: "8471", AdminPassword: "pw", ProbeTimeout: time.Second, UpstreamTimeout: time.Second}, store)
	req := httptest.NewRequest(http.MethodGet, "/api/me", nil)
	req.RemoteAddr = "203.0.113.9:1234"
	for i := 0; i < authIPLimit-1; i++ {
		srv.noteAuthFailure(req, "x")
	}
	srv.clearAuthFailures(req, "x")
	srv.noteAuthFailure(req, "y")
	if allowed, _ := srv.authAllowed(req, "z"); allowed {
		t.Fatal("successful username clear reset shared IP failure budget")
	}
}

func TestBlockedPublicIPIPv6AndConnLimiter(t *testing.T) {
	for _, raw := range []string{"64:ff9b::a00:1", "2002:c000:0201::1", "2001::1", "2001:db8::1", "fec0::1", "::192.0.2.1"} {
		if !blockedPublicIP(net.ParseIP(raw)) {
			t.Fatalf("SSRF transition prefix allowed: %s", raw)
		}
	}
	if blockedPublicIP(net.ParseIP("2606:4700:4700::1111")) {
		t.Fatal("public IPv6 address blocked")
	}
	l := &connLimiter{limit: 2}
	a, b, c := &fakeConn{}, &fakeConn{}, &fakeConn{}
	l.state(a, http.StateNew)
	l.state(b, http.StateNew)
	l.state(c, http.StateNew)
	if l.count() != 2 || !c.closed || a.closed || b.closed {
		t.Fatalf("conn cap: count=%d a=%v b=%v c=%v", l.count(), a.closed, b.closed, c.closed)
	}
	l.state(a, http.StateClosed)
	d := &fakeConn{}
	l.state(d, http.StateNew)
	if l.count() != 2 || d.closed {
		t.Fatalf("conn slot not reused: count=%d d.closed=%v", l.count(), d.closed)
	}
}

type fakeConn struct{ closed bool }

func (c *fakeConn) Read([]byte) (int, error)    { return 0, io.EOF }
func (c *fakeConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *fakeConn) Close() error                { c.closed = true; return nil }
func (c *fakeConn) LocalAddr() net.Addr         { return fakeAddr("local") }
func (c *fakeConn) RemoteAddr() net.Addr        { return fakeAddr("remote") }
func (c *fakeConn) SetDeadline(time.Time) error { return nil }
func (c *fakeConn) SetReadDeadline(time.Time) error {
	return nil
}
func (c *fakeConn) SetWriteDeadline(time.Time) error {
	return nil
}

type fakeAddr string

func (a fakeAddr) Network() string { return "tcp" }
func (a fakeAddr) String() string  { return string(a) }

func TestClientStreamErrorAndLegacyBootstrapPurge(t *testing.T) {
	c := newStreamCapture(&failingResponseWriter{}, nil, 1)
	if _, err := c.Write([]byte("data: hello\n\n")); err == nil {
		t.Fatal("failing client write returned nil")
	} else if _, ok := err.(*clientStreamError); !ok {
		t.Fatalf("stream error type = %T", err)
	}

	store, _, master := tempStore(t)
	store.AddSession("old-token", &principal{Username: "admin", Role: "admin", Bootstrap: true}, time.Now().Add(time.Hour).Unix())
	store.mu.Lock()
	store.data.Sessions[0].BootstrapHash = hashKey("bootstrap-password:old")
	store.mu.Unlock()
	if err := store.Flush(); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadStore(store.path, master)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.data.Sessions) != 0 {
		t.Fatalf("legacy bootstrap session not purged: %+v", reloaded.data.Sessions)
	}
}

type failingResponseWriter struct{ h http.Header }

func (f *failingResponseWriter) Header() http.Header {
	if f.h == nil {
		f.h = http.Header{}
	}
	return f.h
}
func (f *failingResponseWriter) WriteHeader(int)           {}
func (f *failingResponseWriter) Write([]byte) (int, error) { return 0, errors.New("client gone") }
