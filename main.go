package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"
)

//go:embed ui.html
var uiHTML []byte

//go:embed login.html
var loginHTML []byte

//go:embed favicon.svg
var faviconSVG []byte

//go:embed LICENSE
var licenseFile []byte

//go:embed THIRD_PARTY_NOTICES.md
var thirdPartyNotices []byte

var htmlCSP = buildHTMLCSP(uiHTML, loginHTML)

func buildHTMLCSP(pages ...[]byte) string {
	var scripts, styles []string
	seenScripts := map[string]bool{}
	seenStyles := map[string]bool{}
	for _, page := range pages {
		for _, tag := range []string{"script", "style"} {
			open := []byte("<" + tag + ">")
			closeTag := []byte("</" + tag + ">")
			rest := page
			seen := seenScripts
			if tag == "style" {
				seen = seenStyles
			}
			for {
				i := bytes.Index(rest, open)
				if i < 0 {
					break
				}
				rest = rest[i+len(open):]
				j := bytes.Index(rest, closeTag)
				if j < 0 {
					break
				}
				sum := sha256.Sum256(rest[:j])
				h := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
				if !seen[h] {
					seen[h] = true
					if tag == "script" {
						scripts = append(scripts, h)
					} else {
						styles = append(styles, h)
					}
				}
				rest = rest[j+len(closeTag):]
			}
		}
	}
	return "default-src 'self'; script-src 'self' " + strings.Join(scripts, " ") +
		"; style-src 'self' " + strings.Join(styles, " ") +
		"; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"
}

type Config struct {
	Host                   string
	Port                   string
	DataFile               string
	ProbeInterval          time.Duration
	ProbeTimeout           time.Duration
	UpstreamTimeout        time.Duration
	FlushInterval          time.Duration
	AdminPassword          string
	AdminPasswordGenerated bool
	AllowOpenV1            bool   // explicit opt-in (ALLOW_OPEN_V1=1) when zero router keys exist
	OpenAdmin              bool   // explicit test/embedder-only no-password mode
	AllowPrivateUpstreams  bool   // ALLOW_PRIVATE_UPSTREAMS=1: allow loopback/private base URLs
	TLSCert                string // TLS_CERT / TLS_KEY: optional built-in HTTPS listener
	TLSKey                 string
	AllowedHosts           []string // ALLOWED_HOSTS: comma-separated Host allowlist (required behind a proxy)
}

func envBool(name string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func envHosts(name string) []string {
	var out []string
	for _, part := range strings.Split(os.Getenv(name), ",") {
		if h := strings.ToLower(strings.TrimSpace(part)); h != "" {
			out = append(out, h)
		}
	}
	return out
}

func envDuration(name string, def time.Duration) time.Duration {
	if v := os.Getenv(name); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			if d < time.Second {
				d = time.Second
			}
			return d
		}
	}
	return def
}

func loadConfig() Config {
	host := os.Getenv("HOST")
	if host == "" {
		host = "127.0.0.1" // loopback by default; set HOST=0.0.0.0 behind a TLS proxy/container
	}
	port := os.Getenv("PORT")
	if port == "" {
		port = "8471"
	}
	dataFile := os.Getenv("DATA_FILE")
	if dataFile == "" {
		dir := os.Getenv("DATA_DIR")
		if dir == "" {
			dir = "./data"
		}
		dataFile = filepath.Join(dir, "data.json")
	}
	// Bootstrap admin ("admin" account): stable from env, else generated
	// fresh on every run and written to a 0600 file by main().
	pw := os.Getenv("ADMIN_PASSWORD")
	generated := false
	if pw == "" {
		if t, err := randomToken("fradm-", 16); err == nil {
			pw, generated = t, true
		}
	}
	return Config{
		Host: host, Port: port, DataFile: dataFile,
		ProbeInterval:          envDuration("PROBE_INTERVAL", 5*time.Minute),
		ProbeTimeout:           envDuration("PROBE_TIMEOUT", 10*time.Second),
		UpstreamTimeout:        envDuration("UPSTREAM_TIMEOUT", 120*time.Second),
		FlushInterval:          envDuration("FLUSH_INTERVAL", 15*time.Minute),
		AdminPassword:          pw,
		AdminPasswordGenerated: generated,
		AllowOpenV1:            envBool("ALLOW_OPEN_V1"),
		AllowPrivateUpstreams:  envBool("ALLOW_PRIVATE_UPSTREAMS"),
		TLSCert:                strings.TrimSpace(os.Getenv("TLS_CERT")),
		TLSKey:                 strings.TrimSpace(os.Getenv("TLS_KEY")),
		AllowedHosts:           envHosts("ALLOWED_HOSTS"),
	}
}

// lanIP picks the most likely LAN IPv4 so the startup log and the UI can show
// a reachable address when bound to all interfaces.
func lanIP() string {
	type cand struct {
		ip   string
		rank int
	}
	var cands []cand
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipnet.IP.To4()
			if ip == nil || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
				continue
			}
			rank := 3
			switch {
			case strings.HasPrefix(ip.String(), "192.168."):
				rank = 0
			case strings.HasPrefix(ip.String(), "10."):
				rank = 1
			case ip[0] == 172 && ip[1] >= 16 && ip[1] <= 31:
				rank = 2
			}
			cands = append(cands, cand{ip.String(), rank})
		}
	}
	best := cand{rank: 9}
	for _, c := range cands {
		if c.rank < best.rank {
			best = c
		}
	}
	return best.ip
}

func displayHost(cfg Config) string {
	if cfg.Host == "" || cfg.Host == "0.0.0.0" || cfg.Host == "::" {
		if ip := lanIP(); ip != "" {
			return ip
		}
		return "127.0.0.1"
	}
	return cfg.Host
}

type Server struct {
	cfg       Config
	store     *Store
	probe     *http.Client // GET /models probes: short whole-request timeout
	chat      *http.Client // non-streaming upstream calls: whole-response timeout
	stream    *http.Client // streaming: 60s header timeout, no total timeout
	probeSem  chan struct{}
	verifySem chan struct{} // bounds concurrent per-key verification runs
	verifyMu  sync.Mutex
	verifying map[string]bool
	verifyGen map[string]uint64 // run generation per key (cancels superseded runs)
	benchMu   sync.Mutex
	bench     benchStatus // current/last local speed benchmark job
	authMu    sync.Mutex
	authFails map[string]*authFailure
	v1Fails   map[string]*authFailure // per-IP invalid /v1 router-key attempts
	authSem   chan struct{}           // bounds concurrent expensive password checks
	reqSem    chan struct{}           // bounds total in-flight HTTP handlers
	loginMu   sync.Mutex
	loginAct  map[string]int // in-flight /login form reads per remote IP
}

const (
	authWindow     = 5 * time.Minute
	authBlockCap   = 15 * time.Minute
	authIPLimit    = 40
	authUserLimit  = 8
	authV1IPLimit  = 20
	maxLoginForm   = 8 << 10
	maxLoginFields = 8
	maxLoginPerIP  = 8
	maxConns       = 2048
)

type authFailure struct {
	failures     int
	windowStart  time.Time
	blockedUntil time.Time
	blocks       int
	lastBlock    time.Time
}

type authBucket struct {
	key   string
	limit int
}

// benchStatus is the live state of the background speed benchmark job.
type benchStatus struct {
	Running         bool   `json:"running"`
	Total           int    `json:"total"`
	Done            int    `json:"done"`
	Failed          int    `json:"failed"`
	Current         string `json:"current,omitempty"`
	CurrentProvider string `json:"current_provider,omitempty"`
}

var errBlockedUpstream = errors.New("blocked upstream destination")

// blockedV6Prefixes covers IPv4-transition, benchmarking, documentation,
// discard, deprecated site-local, and reserved IPv6 ranges that must not be
// reached from user-supplied provider URLs.
var blockedV6Prefixes = []netip.Prefix{
	netip.MustParsePrefix("::/96"),        // IPv4-compatible (deprecated)
	netip.MustParsePrefix("64:ff9b::/96"), // NAT64
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),    // discard
	netip.MustParsePrefix("2001::/32"),   // Teredo
	netip.MustParsePrefix("2001:2::/48"), // benchmarking
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2001:db8::/32"), // documentation
	netip.MustParsePrefix("2002::/16"),     // 6to4
	netip.MustParsePrefix("3ffe::/16"),     // 6bone
	netip.MustParsePrefix("fec0::/10"),     // site-local (deprecated)
}

func blockedPublicIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() || ip.IsMulticast() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		switch {
		case v4[0] == 0, v4[0] >= 240: // "this" and reserved/broadcast
			return true
		case v4[0] == 100 && v4[1]&0xc0 == 64: // CGNAT
			return true
		case v4[0] == 192 && v4[1] == 0 && (v4[2] == 0 || v4[2] == 2): // IETF protocol / TEST-NET-1
			return true
		case v4[0] == 198 && (v4[1] == 18 || v4[1] == 19): // benchmarking
			return true
		case v4[0] == 198 && v4[1] == 51 && v4[2] == 100: // TEST-NET-2
			return true
		case v4[0] == 203 && v4[1] == 0 && v4[2] == 113: // TEST-NET-3
			return true
		}
	} else if addr, ok := netip.AddrFromSlice(ip); ok {
		for _, p := range blockedV6Prefixes {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}

func upstreamCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 {
		return errors.New("too many upstream redirects")
	}
	prev := via[len(via)-1]
	if !strings.EqualFold(req.URL.Host, prev.URL.Host) || !strings.EqualFold(req.URL.Scheme, prev.URL.Scheme) {
		return errors.New("blocked upstream redirect (host or scheme changed)")
	}
	return nil
}

func newTransport(headerTimeout time.Duration, allowPrivate bool) *http.Transport {
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	if !allowPrivate {
		dialer.Control = func(network, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if blockedPublicIP(net.ParseIP(host)) {
				return errBlockedUpstream
			}
			return nil
		}
	}
	return &http.Transport{
		DialContext:            dialer.DialContext,
		MaxIdleConns:           64,
		MaxIdleConnsPerHost:    16,
		MaxConnsPerHost:        32,
		IdleConnTimeout:        90 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  headerTimeout,
		MaxResponseHeaderBytes: 256 << 10,
		ForceAttemptHTTP2:      true, // multiplex concurrent TLS requests where supported
		DisableCompression:     true, // CPU on low-power hardware > bandwidth saving locally
	}
}

func NewServer(cfg Config, store *Store) *Server {
	return &Server{
		cfg:       cfg,
		store:     store,
		probe:     &http.Client{Timeout: cfg.ProbeTimeout, Transport: newTransport(cfg.ProbeTimeout, cfg.AllowPrivateUpstreams), CheckRedirect: upstreamCheckRedirect},
		chat:      &http.Client{Timeout: cfg.UpstreamTimeout, Transport: newTransport(cfg.UpstreamTimeout, cfg.AllowPrivateUpstreams), CheckRedirect: upstreamCheckRedirect},
		stream:    &http.Client{Transport: newTransport(60*time.Second, cfg.AllowPrivateUpstreams), CheckRedirect: upstreamCheckRedirect},
		probeSem:  make(chan struct{}, 3),
		verifySem: make(chan struct{}, 2),
		verifying: map[string]bool{},
		verifyGen: map[string]uint64{},
		authFails: map[string]*authFailure{},
		v1Fails:   map[string]*authFailure{},
		authSem:   make(chan struct{}, 4),
		reqSem:    make(chan struct{}, 256),
		loginAct:  map[string]int{},
	}
}

// ---------- auth ----------

// principal is the authenticated UI user. Bootstrap = the ADMIN_PASSWORD
// (env or generated-on-run) credential, always role admin.
type principal struct {
	ID            string
	Username      string
	Role          string // admin|operator
	Bootstrap     bool
	BootstrapHash string // fingerprint of ADMIN_PASSWORD; bootstrap sessions bind to it
}

func canManageAccounts(p *principal) bool { return p != nil && p.Role == "admin" }

func canWrite(p *principal) bool {
	return p != nil && (p.Role == "admin" || p.Role == "operator")
}

// Browser sessions (HTML login page). Non-browser clients (MCP, curl) may
// keep using HTTP Basic; /v1 uses router keys.
const (
	sessionCookie = "mr_session"
	sessionTTL    = 7 * 24 * time.Hour
)

var (
	dummyAuthSalt = []byte("model-router-dummy-salt")
	dummyAuthHash = hex.EncodeToString(pbkdf2SHA256([]byte("model-router-dummy-password"), dummyAuthSalt, pbkdf2Iterations, 32))
)

func verifyDummyPassword(pass string) bool {
	got := hex.EncodeToString(pbkdf2SHA256([]byte(pass), dummyAuthSalt, pbkdf2Iterations, 32))
	return subtle.ConstantTimeCompare([]byte(got), []byte(dummyAuthHash)) == 1
}

const bootstrapHashPrefix = "hmac:v1:"

func (s *Server) bootstrapFingerprint(password string) string {
	mac := hmac.New(sha256.New, s.store.masterKey)
	_, _ = mac.Write([]byte("bootstrap-password:"))
	_, _ = mac.Write([]byte(password))
	return bootstrapHashPrefix + hex.EncodeToString(mac.Sum(nil))
}

// checkCredentials validates a username/password pair and returns the
// principal, or a user-facing error message. Bootstrap admin: any username
// with the ADMIN_PASSWORD (legacy behavior); stored accounts use their hash.
func (s *Server) checkCredentials(user, pass string) (*principal, string) {
	fail := "Incorrect username or password."
	if s.cfg.AdminPassword != "" {
		want := s.bootstrapFingerprint(s.cfg.AdminPassword)
		got := s.bootstrapFingerprint(pass)
		if subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1 {
			if user == "" {
				user = "admin"
			}
			return &principal{Username: user, Role: "admin", Bootstrap: true, BootstrapHash: want}, ""
		}
	}
	if acct, found := s.store.AccountByUsername(user); found && acct.Enabled {
		ok := verifyAccountPassword(acct, pass)
		if acct.KDF == "" || acct.KDF == accountKDFLegacy {
			_ = verifyDummyPassword(pass)
		} else {
			padLegacyHash(pass)
		}
		if ok {
			if acct.KDF != accountKDFPBKDF2 || acct.Iterations < pbkdf2Iterations {
				s.store.UpgradeAccountPassword(acct.ID, pass)
			}
			return &principal{ID: acct.ID, Username: acct.Username, Role: acct.Role}, ""
		}
		return nil, fail
	}
	// Unknown/disabled accounts still pay for both derivations so response
	// timing does not reveal valid usernames or their legacy KDF.
	_ = verifyDummyPassword(pass)
	padLegacyHash(pass)
	return nil, fail
}

func (s *Server) authRemoteIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

func (f *authFailure) blocked(now time.Time) (bool, time.Duration) {
	if f == nil {
		return false, 0
	}
	if now.Before(f.blockedUntil) {
		return true, time.Until(f.blockedUntil)
	}
	if !f.blockedUntil.IsZero() {
		f.blockedUntil = time.Time{}
		f.failures = 0
		f.windowStart = time.Time{}
	}
	if !f.windowStart.IsZero() && now.Sub(f.windowStart) > authWindow {
		f.failures = 0
		f.windowStart = time.Time{}
	}
	if !f.lastBlock.IsZero() && now.Sub(f.lastBlock) > 30*time.Minute {
		f.blocks = 0
		f.lastBlock = time.Time{}
	}
	return false, 0
}

func (f *authFailure) record(now time.Time, limit int) {
	if f.windowStart.IsZero() || now.Sub(f.windowStart) > authWindow {
		f.windowStart = now
		f.failures = 0
	}
	f.failures++
	if f.failures < limit {
		return
	}
	// Concurrent failures can all pass authAllowed before the first record;
	// only the first one opens a block so a burst cannot jump straight to 15m.
	if now.Before(f.blockedUntil) {
		return
	}
	f.blocks++
	exp := f.blocks - 1
	if exp > 5 {
		exp = 5
	}
	until := now.Add(30 * time.Second * time.Duration(1<<exp))
	if d := until.Sub(now); d > authBlockCap {
		until = now.Add(authBlockCap)
	}
	f.blockedUntil = until
	f.lastBlock = now
}

func setRetryAfter(w http.ResponseWriter, wait time.Duration) {
	sec := int64(math.Ceil(wait.Seconds()))
	if sec < 1 {
		sec = 1
	}
	w.Header().Set("Retry-After", strconv.FormatInt(sec, 10))
}

func closeAfterResponse(w http.ResponseWriter) {
	w.Header().Set("Connection", "close")
}

func (s *Server) enterLogin(r *http.Request) bool {
	ip := s.authRemoteIP(r)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if s.loginAct[ip] >= maxLoginPerIP {
		return false
	}
	if s.loginAct == nil {
		s.loginAct = map[string]int{}
	}
	s.loginAct[ip]++
	return true
}

func (s *Server) leaveLogin(r *http.Request) {
	ip := s.authRemoteIP(r)
	s.loginMu.Lock()
	defer s.loginMu.Unlock()
	if n := s.loginAct[ip]; n <= 1 {
		delete(s.loginAct, ip)
	} else {
		s.loginAct[ip] = n - 1
	}
}

// authKeys returns the sliding-window buckets for a submitted username:
// per-IP and per-(IP, submitted username), applied identically whether or not
// the account exists so throttling cannot be used as an account oracle.
func (s *Server) authKeys(r *http.Request, user string) []authBucket {
	ip := s.authRemoteIP(r)
	keys := []authBucket{{ip, authIPLimit}}
	if user != "" {
		u := strings.ToLower(strings.TrimSpace(user))
		keys = append(keys, authBucket{ip + "|" + u, authUserLimit})
	}
	return keys
}

func (s *Server) authAllowed(r *http.Request, user string) (bool, time.Duration) {
	now := time.Now()
	keys := s.authKeys(r, user)
	s.authMu.Lock()
	defer s.authMu.Unlock()
	if len(s.authFails) > 2048 {
		for k, f := range s.authFails {
			blocked, _ := f.blocked(now)
			if !blocked && f.failures == 0 {
				delete(s.authFails, k)
			}
		}
	}
	var wait time.Duration
	for _, item := range keys {
		if f := s.authFails[item.key]; f != nil {
			if blocked, d := f.blocked(now); blocked && d > wait {
				wait = d
			}
		}
	}
	if wait > 0 {
		return false, wait
	}
	return true, 0
}

func (s *Server) noteAuthFailure(r *http.Request, user string) {
	now := time.Now()
	keys := s.authKeys(r, user)
	s.authMu.Lock()
	defer s.authMu.Unlock()
	for _, item := range keys {
		f := s.authFails[item.key]
		if f == nil {
			f = &authFailure{}
			s.authFails[item.key] = f
		}
		f.record(now, item.limit)
	}
}

// clearAuthFailures clears only the submitted username bucket; shared IP
// counters are left to decay so one valid account cannot reset the IP-wide
// brute-force budget.
func (s *Server) clearAuthFailures(r *http.Request, user string) {
	if user == "" {
		return
	}
	ip := s.authRemoteIP(r)
	key := ip + "|" + strings.ToLower(strings.TrimSpace(user))
	s.authMu.Lock()
	delete(s.authFails, key)
	s.authMu.Unlock()
}

func (s *Server) authSlot(ctx context.Context) bool {
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	select {
	case s.authSem <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-timer.C:
		return false
	}
}

func (s *Server) releaseAuthSlot() { <-s.authSem }

func (s *Server) noteV1InvalidAttempt(r *http.Request) (bool, time.Duration) {
	now := time.Now()
	ip := s.authRemoteIP(r)
	s.authMu.Lock()
	defer s.authMu.Unlock()
	f := s.v1Fails[ip]
	if f != nil {
		if blocked, wait := f.blocked(now); blocked {
			return true, wait
		}
	}
	if len(s.v1Fails) > 2048 {
		for k, b := range s.v1Fails {
			blocked, _ := b.blocked(now)
			if !blocked && b.failures == 0 {
				delete(s.v1Fails, k)
			}
		}
	}
	if f == nil {
		f = &authFailure{}
		s.v1Fails[ip] = f
	}
	f.record(now, authV1IPLimit)
	return false, 0
}

func (s *Server) clearV1AuthFailures(r *http.Request) {
	ip := s.authRemoteIP(r)
	s.authMu.Lock()
	delete(s.v1Fails, ip)
	s.authMu.Unlock()
}

// Sessions are persisted in data.json as SHA-256 hashes of the cookie token,
// so signing in survives restarts until the 7-day expiry or sign-out.
func (s *Server) createSession(p *principal) (string, error) {
	tok, err := randomToken("", 32)
	if err != nil {
		return "", err
	}
	s.store.AddSession(hashKey(tok), p, time.Now().Add(sessionTTL).Unix())
	return tok, nil
}

func (s *Server) sessionPrincipal(r *http.Request) *principal {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil
	}
	sess, ok := s.store.SessionByHash(hashKey(c.Value), time.Now().Unix())
	if !ok {
		return nil
	}
	if sess.Bootstrap {
		if s.cfg.AdminPassword == "" || sess.BootstrapHash == "" ||
			subtle.ConstantTimeCompare([]byte(sess.BootstrapHash), []byte(s.bootstrapFingerprint(s.cfg.AdminPassword))) != 1 {
			s.store.DeleteSessionByHash(sess.TokenHash)
			return nil
		}
		return &principal{ID: sess.ID, Username: sess.Username, Role: "admin", Bootstrap: true, BootstrapHash: sess.BootstrapHash}
	}
	// Stored accounts are revalidated on every use so disable, delete and role
	// changes apply to existing sessions immediately.
	acct, found := s.store.AccountByID(sess.ID)
	if !found || !acct.Enabled {
		s.store.DeleteSessionByHash(sess.TokenHash)
		return nil
	}
	return &principal{ID: acct.ID, Username: acct.Username, Role: acct.Role}
}

func (s *Server) destroySession(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return false
	}
	return s.store.DeleteSessionByHash(hashKey(c.Value))
}

// uiPrincipal is for browser HTML routes (/ and /login). It trusts only the
// session cookie, never a cached HTTP Basic header: a browser that remembered
// Basic credentials from a previous session would otherwise bypass the login
// page and bounce straight back into the app after signing out.
func (s *Server) uiPrincipal(r *http.Request) *principal {
	if s.cfg.OpenAdmin && s.cfg.AdminPassword == "" {
		return &principal{Username: "admin", Role: "admin", Bootstrap: true}
	}
	return s.sessionPrincipal(r)
}

// principalFromRequest resolves the UI user from HTTP Basic (API/MCP clients)
// or the session cookie (browser). nil means unauthenticated; handled reports
// that a throttle/busy response was already written.
func (s *Server) principalFromRequest(w http.ResponseWriter, r *http.Request) (*principal, bool) {
	// Explicit test/embedder-only no-password mode; loadConfig never sets it.
	if s.cfg.OpenAdmin && s.cfg.AdminPassword == "" {
		return &principal{Username: "admin", Role: "admin", Bootstrap: true}, false
	}
	if p := s.sessionPrincipal(r); p != nil {
		return p, false // session wins over cached HTTP Basic credentials
	}
	if user, pass, ok := r.BasicAuth(); ok && pass != "" {
		if len(user) > 128 || len(pass) > 1024 || !utf8.ValidString(user) || !utf8.ValidString(pass) || strings.ContainsAny(user, " \t\r\n") {
			return nil, false
		}
		if allowed, wait := s.authAllowed(r, user); !allowed {
			setRetryAfter(w, wait)
			closeAfterResponse(w)
			writeErr(w, 429, "too many failed authentication attempts", "rate_limit_exceeded")
			return nil, true
		}
		if !s.authSlot(r.Context()) {
			if r.Context().Err() == nil {
				setRetryAfter(w, time.Second)
				closeAfterResponse(w)
				writeErr(w, 503, "authentication service busy; try again", "overloaded")
			}
			return nil, true
		}
		p, fail := s.checkCredentials(user, pass)
		s.releaseAuthSlot()
		if fail == "" {
			s.clearAuthFailures(r, user)
			return p, false
		}
		s.noteAuthFailure(r, user)
		return nil, false
	}
	return nil, false
}

// ---------- HTTP helpers ----------

const responseWriteTimeout = 30 * time.Second

func setResponseWriteDeadline(w http.ResponseWriter, timeout time.Duration) {
	if w == nil {
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout))
}

// idleReadCloser closes an upstream body if no bytes arrive within timeout,
// bounding stalled streams without imposing a total duration on long output.
type idleReadCloser struct {
	rc      io.ReadCloser
	timeout time.Duration
	mu      sync.Mutex
	closed  bool
	timer   *time.Timer
}

func newIdleReadCloser(rc io.ReadCloser, timeout time.Duration) *idleReadCloser {
	if timeout <= 0 {
		timeout = 2 * time.Minute
	}
	b := &idleReadCloser{rc: rc, timeout: timeout}
	b.timer = time.AfterFunc(timeout, func() {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return
		}
		b.closed = true
		b.mu.Unlock()
		_ = rc.Close()
	})
	return b
}

func (b *idleReadCloser) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	if n > 0 {
		b.mu.Lock()
		if !b.closed {
			b.timer.Reset(b.timeout)
		}
		b.mu.Unlock()
	}
	return n, err
}

func (b *idleReadCloser) Close() error {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil
	}
	b.closed = true
	b.timer.Stop()
	b.mu.Unlock()
	return b.rc.Close()
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		writeErr(w, 500, "internal error", "server_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	setResponseWriteDeadline(w, responseWriteTimeout)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) flushAPI(w http.ResponseWriter) bool {
	if err := s.store.Flush(); err != nil {
		log.Printf("flush configuration: %v", err)
		writeErr(w, 500, "could not save configuration", "server_error")
		return false
	}
	return true
}

// writeRawJSON relays an already-sanitized upstream JSON body with no-store.
func writeRawJSON(w http.ResponseWriter, status int, b []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	setResponseWriteDeadline(w, responseWriteTimeout)
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// writeErr is the OpenAI-shaped error used for /v1 and /api/*.
func writeErr(w http.ResponseWriter, status int, msg, code string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"message": msg, "type": "error", "code": code},
	})
}

func anthropicErrType(status int) string {
	switch status {
	case 400, 415, 422:
		return "invalid_request_error"
	case 401:
		return "authentication_error"
	case 402:
		return "billing_error"
	case 403:
		return "permission_error"
	case 404:
		return "not_found_error"
	case 413:
		return "request_too_large"
	case 429:
		return "rate_limit_error"
	case 503, 529:
		return "overloaded_error"
	}
	if status >= 500 {
		return "api_error"
	}
	return "api_error"
}

// writeAnthropicErr is the Anthropic-shaped error used for /v1/messages.
func writeAnthropicErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"type":  "error",
		"error": map[string]any{"type": anthropicErrType(status), "message": msg},
	})
}

// writeSystemOneErr is the SystemOne-shaped error used for /v1/systemone.
func writeSystemOneErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{
		"error": map[string]any{"message": msg, "code": status},
	})
}

type errFormat int

const (
	fmtOpenAI errFormat = iota
	fmtAnthropic
	fmtSystemOne
)

func writeFmtErr(w http.ResponseWriter, f errFormat, status int, msg, code string) {
	switch f {
	case fmtAnthropic:
		writeAnthropicErr(w, status, msg)
	case fmtSystemOne:
		writeSystemOneErr(w, status, msg)
	default:
		writeErr(w, status, msg, code)
	}
}

func bearerToken(r *http.Request) string {
	if h := strings.TrimSpace(r.Header.Get("Authorization")); h != "" {
		if scheme, tok, ok := strings.Cut(h, " "); ok && strings.EqualFold(scheme, "Bearer") {
			return strings.TrimSpace(tok)
		}
	}
	if h := r.Header.Get("x-api-key"); h != "" {
		return strings.TrimSpace(h)
	}
	return ""
}

// authenticateFmt resolves the router key for /v1 calls. While no router key
// exists the API is open (local mode) and nil is returned. Failures use the
// error shape of the calling API format.
func (s *Server) authenticateFmt(w http.ResponseWriter, r *http.Request, f errFormat) (*RouterKey, bool) {
	if s.store.routerCount() == 0 && s.cfg.AllowOpenV1 {
		return nil, true
	}
	tok := bearerToken(r)
	if tok == "" {
		writeFmtErr(w, f, 401, "missing API key: create a router key in the web UI and send Authorization: Bearer <key> (or x-api-key)", "invalid_api_key")
		return nil, false
	}
	rk, msg := s.store.ReserveRouter(hashKey(tok), time.Now().Unix())
	if rk == nil {
		if msg == "invalid API key" {
			if blocked, wait := s.noteV1InvalidAttempt(r); blocked {
				setRetryAfter(w, wait)
				writeFmtErr(w, f, 429, "too many invalid API key attempts", "rate_limit_exceeded")
				return nil, false
			}
			writeFmtErr(w, f, 401, msg, "invalid_api_key")
			return nil, false
		}
		switch msg {
		case "router key disabled":
			writeFmtErr(w, f, 403, msg, "invalid_api_key")
		case "router key expired", "router key request limit reached", "router key token limit reached":
			writeFmtErr(w, f, 429, msg, "rate_limit_exceeded")
		default:
			writeFmtErr(w, f, 401, msg, "invalid_api_key")
		}
		return nil, false
	}
	s.clearV1AuthFailures(r)
	return rk, true
}

var errBodyTooLarge = errors.New("request body too large")

const maxV1BodyBytes = 16 << 20

func readBody(r *http.Request, max int64) ([]byte, error) {
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, errBodyTooLarge
	}
	return b, nil
}

func decodeBody(r *http.Request, v any) error {
	b, err := readBody(r, 1<<20)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func validBaseURL(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.ContainsAny(raw, "?#") {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}

// rateLimitWaitSec extracts how long an upstream wants us to wait after a
// rate-limit response: the Retry-After header, or a body hint such as
// "You can send your next request in 57 min 4 s." (many gateways omit the
// header). Returns 0 when no hint is present.
func rateLimitWaitSec(h http.Header, body string) int64 {
	if d := parseRetryAfterDuration(h); d > 0 {
		return int64(math.Ceil(d.Seconds()))
	}
	if d := parseRetryHint(body); d > 0 {
		return int64(math.Ceil(d.Seconds()))
	}
	return 0
}

// retryHint reports whether an upstream error body asks the caller to retry
// later (e.g. "every provider is rate limiting this model. please retry").
// Such responses describe a busy model behind a gateway — not a missing model
// and not a key-level rate limit: the model is recorded ok but pinned to the
// slowest throughput so other providers of that model are preferred.
func retryHint(body string) bool {
	lb := strings.ToLower(body)
	return strings.Contains(lb, "retry") || strings.Contains(lb, "try again")
}

// retryHintApplies keeps auth (401) and billing (402) errors authoritative even
// if their text happens to mention retrying; everything else with a retry hint
// is treated as a soft, model-level "busy, try again later" response.
func retryHintApplies(status int, body string) bool {
	if status == 0 || status == 200 || status == 401 || status == 402 {
		return false
	}
	return retryHint(body)
}

// ---------- Probing ----------

func (s *Server) probeOne(id string) {
	s.probeSem <- struct{}{}
	defer func() { <-s.probeSem }()
	s.probeOneWithSlot(id)
}

func (s *Server) probeOneWithSlot(id string) {
	snap, ok := s.store.upstreamByID(id)
	if !ok || !snap.Enabled {
		return
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.ProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, snap.BaseURL+"/models", nil)
	if err != nil {
		s.store.RecordProbe(id, nil, 0, "error", 0, redactSecrets(err.Error(), snap.Secret))
		return
	}
	if snap.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+snap.Secret)
	}
	resp, err := s.probe.Do(req)
	latency := time.Since(start).Milliseconds()
	if err != nil {
		s.store.RecordProbe(id, nil, latency, "error", 0, redactSecrets(err.Error(), snap.Secret))
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode != 200 {
		safe := redactSecrets(string(body), snap.Secret)
		st, cd, _ := classify(resp.StatusCode, safe, rateLimitWaitSec(resp.Header, safe))
		s.store.RecordProbe(id, nil, latency, st, cd, fmt.Sprintf("GET /models -> %d %s", resp.StatusCode, truncate(safe, 120)))
		return
	}
	var parsed struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		s.store.RecordProbe(id, nil, latency, "error", 0, "bad /models response")
		return
	}
	models := make([]string, 0, len(parsed.Data))
	seen := map[string]bool{}
	for _, m := range parsed.Data {
		if m.ID != "" && len(m.ID) <= 256 && !seen[m.ID] {
			seen[m.ID] = true
			models = append(models, m.ID)
		}
	}
	s.store.RecordProbe(id, models, latency, "", 0, "")
}

// probeAll probes every enabled key. skipPaused (automatic periodic passes)
// skips keys that are cooling down from a rate limit or upstream error so a
// paused key is not hammered; manual Probe actions pass false to force a check.
func (s *Server) probeAll(skipPaused bool) {
	var wg sync.WaitGroup
	now := time.Now().Unix()
	for _, k := range s.store.UpstreamList() {
		if !k.Enabled {
			continue
		}
		// Automatic passes only refresh healthy keys; unavailable keys are
		// probed on their dedicated backoff schedule (probeDueUnavailable).
		if skipPaused && (k.CooldownUntil > now || k.DownSince > 0) {
			continue
		}
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			s.probeOne(id)
		}(k.ID)
	}
	wg.Wait()
}

// probeDueUnavailable probes enabled keys whose backoff NextProbe time is due.
// Successful probes clear DownSince/NextProbe so the schedule stops; failures
// advance NextProbe according to nextUnavailableProbe.
func (s *Server) probeDueUnavailable() {
	now := time.Now().Unix()
	claim := now + int64(s.cfg.ProbeTimeout.Seconds()) + 5
	for _, k := range s.store.UpstreamList() {
		if !k.Enabled || k.DownSince == 0 || k.CooldownUntil > now {
			continue
		}
		if k.NextProbe > 0 && k.NextProbe > now {
			continue
		}
		select {
		case s.probeSem <- struct{}{}:
		default:
			return // slots busy: retry on the next tick without duplicate claims
		}
		s.store.DeferProbe(k.ID, claim)
		go func(id string) {
			defer func() { <-s.probeSem }()
			s.probeOneWithSlot(id)
		}(k.ID)
	}
}

// resumeUnverified runs verification for enabled keys that still have probed
// models without a current resolution (recent ok or unavailable) — e.g. runs
// paused by a rate limit, interrupted by an app restart, or hit by transient
// errors. startVerify defers while the key is cooling down.
func (s *Server) resumeUnverified() {
	now := time.Now().Unix()
	for _, k := range s.store.UpstreamList() {
		if !k.Enabled || len(k.Models) == 0 || k.Status == "invalid" || k.SkipVerifyUntil > now {
			continue
		}
		resolved := s.store.resolvedModels(k.ID, now)
		for _, raw := range k.Models {
			if !resolved[raw] {
				s.startVerify(k.ID)
				break
			}
		}
	}
}

// ---------- per-model access verification ----------

func (s *Server) verifyingKey(id string) bool {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	return s.verifying[id]
}

// probeAndVerify probes a key and then automatically verifies its models, so
// a newly added (or re-enabled) key's working models become exposed/routed
// without a manual Verify step. Disabled keys and keys whose probe found no
// models are skipped.
func (s *Server) probeAndVerify(id string) {
	s.probeOne(id)
	snap, ok := s.store.upstreamByID(id)
	if !ok || !snap.Enabled {
		return
	}
	for _, k := range s.store.UpstreamList() {
		if k.ID == id && len(k.Models) > 0 {
			s.startVerify(id)
			return
		}
	}
}

// verifySleep is the verification pacing hook (tests override it to no-op).
var verifySleep = func(d time.Duration) {
	if d > 0 {
		time.Sleep(d)
	}
}

// verifyAfter schedules a deferred verification resume (tests override to capture).
var verifyAfter = func(d time.Duration, f func()) {
	time.AfterFunc(d, f)
}

const (
	verifyPace            = 200 * time.Millisecond // pause between per-model probes of one key
	verifyResumeMaxWait   = 15 * time.Minute       // longest inline pause inside a running pass
	verifyDeferMaxWait    = 3 * time.Hour          // longest rate-limit wait worth auto-scheduling a resume
	verifyMaxPausesPerRun = 3                      // short inline pauses before ending a run
)

// startVerify launches a background per-model access check for one key.
// Returns false when that key is already being verified. Concurrency is
// bounded by verifySem: upstream gateways rate-limit bursts of model probes,
// so verifying dozens of keys at once makes every run fail with 429s.
func (s *Server) startVerify(id string) bool {
	s.verifyMu.Lock()
	if s.verifying[id] {
		s.verifyMu.Unlock()
		return false
	}
	s.verifying[id] = true
	gen := s.verifyGen[id] + 1
	s.verifyGen[id] = gen
	s.verifyMu.Unlock()
	// Already-resolved models (recent ok / unavailable) are skipped; unresolved
	// ones (new models, errors, stale, paused runs) are checked.
	handled := s.store.resolvedModels(id, time.Now().Unix())
	go s.verifyKeyModels(id, gen, handled, false)
	return true
}

// restartVerify cancels any current/paused run for the key and starts a fresh
// one (manual "Verify models": re-checks every model).
func (s *Server) restartVerify(id string) {
	s.verifyMu.Lock()
	s.verifying[id] = true
	gen := s.verifyGen[id] + 1
	s.verifyGen[id] = gen
	s.verifyMu.Unlock()
	go s.verifyKeyModels(id, gen, map[string]bool{}, false)
}

// stillVerifying: verifying flag set AND this is the current run generation.
// verifyGen entries are never deleted, so generations stay monotonic and a
// stale deferred timer can never be confused with a newer run.
func (s *Server) stillVerifying(id string, gen uint64) bool {
	s.verifyMu.Lock()
	defer s.verifyMu.Unlock()
	return s.verifying[id] && s.verifyGen[id] == gen
}

func (s *Server) clearVerifying(id string, gen uint64) {
	s.verifyMu.Lock()
	if s.verifyGen[id] == gen { // a newer run superseded this one
		delete(s.verifying, id)
	}
	s.verifyMu.Unlock()
}

// orderVerifyModels puts :free models first so the cheapest checks run before
// any rate limit can interrupt a long catalog.
func orderVerifyModels(models []string) []string {
	ordered := make([]string, 0, len(models))
	for _, m := range models {
		if strings.HasSuffix(m, ":free") {
			ordered = append(ordered, m)
		}
	}
	for _, m := range models {
		if !strings.HasSuffix(m, ":free") {
			ordered = append(ordered, m)
		}
	}
	return ordered
}

// verifyKeyModels tests every probed model of one key in cheap-first order.
// Rate limits (429) are transient: the rate-limited model is NOT recorded as
// unavailable/error; the run releases verifySem and pauses for Retry-After.
// Short waits resume inline (up to verifyMaxPausesPerRun); hourly-style waits
// (e.g. "next request in 57 min") schedule a deferred resume and keep the
// verifying flag set without holding a worker slot. An invalid key (401) ends
// the run. Already-handled models are skipped on resume.
func (s *Server) verifyKeyModels(id string, gen uint64, handled map[string]bool, resuming bool) {
	scheduled := false // a deferred resume keeps the verifying flag set
	defer func() {
		if !scheduled {
			s.clearVerifying(id, gen)
		}
	}()
	if handled == nil {
		handled = map[string]bool{}
	}
	pauses := 0
	for {
		snap, ok := s.store.upstreamByID(id)
		if !ok || !snap.Enabled || !s.stillVerifying(id, gen) {
			return
		}
		// A paused key (cooling down from a rate limit / error elsewhere) is
		// not probed now: wait until its cooldown ends, then resume. Skipped
		// once this run is resuming (its wait already elapsed).
		if !resuming && snap.CooldownUntil > time.Now().Unix() {
			wait := time.Until(time.Unix(snap.CooldownUntil, 0))
			if wait > 0 && wait <= verifyDeferMaxWait {
				scheduled = true
				verifyAfter(wait, func() {
					if s.stillVerifying(id, gen) {
						go s.verifyKeyModels(id, gen, handled, true)
					}
				})
			}
			return
		}
		resuming = true
		models := orderVerifyModels(snap.Models)
		s.verifySem <- struct{}{}
		var wait time.Duration
		rateLimited, aborted := false, false
		for i, raw := range models {
			if handled[raw] {
				continue
			}
			if !s.stillVerifying(id, gen) {
				break
			}
			snap, ok = s.store.upstreamByID(id)
			if !ok || !snap.Enabled {
				break
			}
			if i > 0 {
				verifySleep(verifyPace)
			}
			status, errMsg, waitNext := s.testModelAccess(snap, raw)
			if status == "rate_limited" {
				// Leave this model (and the rest) for the resume pass and
				// pause the key for routing too, for the same duration.
				wait, rateLimited = waitNext, true
				s.store.NoteRateLimit(id, int64(math.Ceil(waitNext.Seconds())), errMsg)
				break
			}
			handled[raw] = true
			switch status {
			case "ok":
				s.store.RecordModelCheck(id, raw, "ok", "")
				s.store.NoteVerifyOK(id) // clear any rate-limit pause
			case "unavailable":
				s.store.RecordModelCheck(id, raw, "unavailable", errMsg)
			case "retry_slow": // busy upstream ("please retry"): ok, but slowest ranking
				s.store.RecordModelRetry(id, raw)
			case "abort": // 401 invalid key: stop; the next probe refreshes status
				aborted = true
			default: // "error": transient/upstream error for this model only
				s.store.RecordModelCheck(id, raw, "error", errMsg)
			}
			if aborted {
				break
			}
		}
		<-s.verifySem
		if aborted || !rateLimited || !s.stillVerifying(id, gen) {
			return // pass complete, key invalid, or superseded
		}
		if wait <= 0 {
			wait = time.Second
		}
		if wait > verifyResumeMaxWait {
			// Hourly-style limit: don't hold a worker slot sleeping. Schedule
			// an automatic resume; beyond the cap end the run (manual Verify
			// or re-enabling the key restarts it).
			if wait <= verifyDeferMaxWait {
				scheduled = true
				verifyAfter(wait, func() {
					if s.stillVerifying(id, gen) {
						go s.verifyKeyModels(id, gen, handled, true)
					}
				})
			}
			return
		}
		pauses++
		if pauses > verifyMaxPausesPerRun {
			return
		}
		verifySleep(wait)
	}
}

// testModelAccess sends the smallest possible chat request (one user message,
// max_tokens 1) to learn whether this key may use this model. Returns
// (status, error, retryAfter) where status is:
//
//	"ok"           — 200, the key may use this model
//	"unavailable"  — per-model 4xx rejection (plan/trial/credits/unknown model)
//	"rate_limited" — 429; transient, resume after retryAfter
//	"abort"        — 401 invalid key
//	"error"        — network/5xx/other
func (s *Server) testModelAccess(snap UpstreamSnap, rawModel string) (string, string, time.Duration) {
	payload, _ := json.Marshal(map[string]any{
		"model":      rawModel,
		"messages":   []map[string]any{{"role": "user", "content": "a"}},
		"max_tokens": 1,
		"stream":     false,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, snap.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return "error", truncate(err.Error(), 200), 0
	}
	if snap.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+snap.Secret)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.chat.Do(req)
	if err != nil {
		return "error", truncate(err.Error(), 200), 0
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	resp.Body.Close()
	safe := redactSecretBytes(b, snap.Secret)
	bodyText := string(safe)
	waitSec := rateLimitWaitSec(resp.Header, string(b))
	if retryHintApplies(resp.StatusCode, bodyText) && !(resp.StatusCode == 429 && waitSec > 0) {
		// "…please retry": model exists, just busy upstream — mark ok + slowest.
		return "retry_slow", truncate(extractErrorMessage(safe), 160), 0
	}
	switch resp.StatusCode {
	case 200:
		return "ok", "", 0
	case 401:
		return "abort", "invalid key: " + truncate(extractErrorMessage(safe), 160), 0
	case 400, 402, 403, 404, 422:
		// Per-model rejections (plan/trial/credits for this model, unknown
		// model): keep going so the rest of the catalog is still checked.
		return "unavailable", truncate(extractErrorMessage(safe), 200), 0
	case 429:
		wait := time.Duration(waitSec) * time.Second
		if wait <= 0 {
			wait = 30 * time.Second
		}
		return "rate_limited", truncate(extractErrorMessage(safe), 160), wait
	default:
		return "error", fmt.Sprintf("%d %s", resp.StatusCode, truncate(extractErrorMessage(safe), 160)), 0
	}
}

const (
	// One tiny identical prompt for every model/provider key: ~35-50 completion tokens.
	benchPrompt    = "Count from 1 to 20, separated by spaces. Reply with only the numbers."
	benchMaxTokens = 48
)

type benchTask struct {
	Canonical string
	Attempts  []Attempt // keys for one provider, tried in order until one succeeds
}

func (s *Server) benchmarkStatus() benchStatus {
	s.benchMu.Lock()
	defer s.benchMu.Unlock()
	return s.bench
}

// startBenchmark launches the background local speed benchmark job. Only one
// job runs at a time; returns false if a benchmark is already in progress.
func (s *Server) startBenchmark(tasks []benchTask) bool {
	s.benchMu.Lock()
	if s.bench.Running {
		s.benchMu.Unlock()
		return false
	}
	s.bench = benchStatus{Running: true, Total: len(tasks)}
	s.benchMu.Unlock()
	go s.runBenchmark(tasks)
	return true
}

func (s *Server) runBenchmark(tasks []benchTask) {
	sem := make(chan struct{}, 2)
	var wg sync.WaitGroup
	for _, t := range tasks {
		if len(t.Attempts) == 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t benchTask) {
			defer wg.Done()
			defer func() { <-sem }()
			provName := s.store.ProviderOf(t.Attempts[0].Snap.Provider).Label
			s.benchMu.Lock()
			s.bench.Current = t.Canonical
			s.bench.CurrentProvider = provName
			s.benchMu.Unlock()
			_, _, _, err := s.benchmarkProviderAttempt(t.Attempts)
			s.benchMu.Lock()
			s.bench.Done++
			if err != nil {
				s.bench.Failed++
			}
			s.benchMu.Unlock()
		}(t)
	}
	wg.Wait()
	s.benchMu.Lock()
	s.bench.Running = false
	s.bench.Current = ""
	s.bench.CurrentProvider = ""
	s.benchMu.Unlock()
	if err := s.store.Flush(); err != nil {
		log.Printf("flush benchmark results: %v", err)
	}
}

// rawContentLen counts text bytes in a streamed delta content field (string,
// null, or array/other shape).
func rawContentLen(raw json.RawMessage) int {
	trim := strings.TrimSpace(string(raw))
	if trim == "" || trim == "null" {
		return 0
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return len(s)
	}
	return len(trim)
}

// benchmarkProviderAttempt benchmarks one provider, trying its keys in
// preference order until one succeeds.
func (s *Server) benchmarkProviderAttempt(attempts []Attempt) (int64, float64, int64, error) {
	if len(attempts) == 0 {
		return 0, 0, 0, errors.New("no provider key available for benchmark")
	}
	var lastErr error
	for _, a := range attempts {
		verifySleep(verifyPace)
		ttft, tps, comp, err := s.benchmarkAttempt(a)
		if err == nil {
			return ttft, tps, comp, nil
		}
		lastErr = err
	}
	return 0, 0, 0, lastErr
}

// benchmarkAttempt runs one short streaming chat completion on one key and
// records provider-level TTFT/Tok/s.
func (s *Server) benchmarkAttempt(a Attempt) (int64, float64, int64, error) {
	payload, _ := json.Marshal(map[string]any{
		"model":       a.RawModel,
		"messages":    []map[string]any{{"role": "user", "content": benchPrompt}},
		"max_tokens":  benchMaxTokens,
		"stream":      true,
		"temperature": 0,
	})
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.UpstreamTimeout)
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Snap.BaseURL+"/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return 0, 0, 0, err
	}
	if a.Snap.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+a.Snap.Secret)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	resp, err := s.stream.Do(req)
	if err != nil {
		s.store.RecordAttempt(a.Snap.ID, false, "error", 0, time.Since(start).Milliseconds(), 0, err.Error())
		return 0, 0, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		safe := redactSecretBytes(b, a.Snap.Secret)
		body := string(safe)
		errMsg := truncate(extractErrorMessage(safe), 160)
		if errMsg == "" {
			errMsg = fmt.Sprintf("upstream %d", resp.StatusCode)
		}
		waitSec := rateLimitWaitSec(resp.Header, string(b))
		if retryHintApplies(resp.StatusCode, body) && !(resp.StatusCode == 429 && waitSec > 0) {
			s.store.RecordModelRetry(a.Snap.ID, a.RawModel)
			return 0, 0, 0, fmt.Errorf("model busy: %s", errMsg)
		}
		if modelScopedFailure(resp.StatusCode, body) {
			s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "unavailable", extractErrorMessage(safe))
			return 0, 0, 0, fmt.Errorf("unavailable: %s", errMsg)
		}
		st, cd, _ := classify(resp.StatusCode, body, waitSec)
		s.store.RecordAttempt(a.Snap.ID, false, st, cd, time.Since(start).Milliseconds(), 0, errMsg)
		return 0, 0, 0, fmt.Errorf("upstream %d: %s", resp.StatusCode, errMsg)
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)
	var firstAt, lastAt time.Time
	var contentChars int64
	var u usage
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			break
		}
		var chunk struct {
			Usage   *usage `json:"usage"`
			Choices []struct {
				Delta struct {
					Content          json.RawMessage `json:"content"`
					ReasoningContent string          `json:"reasoning_content"`
					Reasoning        string          `json:"reasoning"`
				} `json:"delta"`
				Text string `json:"text"`
			} `json:"choices"`
		}
		if json.Unmarshal([]byte(data), &chunk) != nil {
			continue
		}
		if chunk.Usage != nil && (chunk.Usage.CompletionTokens > 0 || chunk.Usage.TotalTokens > 0) {
			u = *chunk.Usage
		}
		for _, ch := range chunk.Choices {
			n := rawContentLen(ch.Delta.Content) + len(ch.Delta.ReasoningContent) + len(ch.Delta.Reasoning) + len(ch.Text)
			if n > 0 {
				now := time.Now()
				if firstAt.IsZero() {
					firstAt = now
				}
				lastAt = now
				contentChars += int64(n)
			}
		}
	}
	if err := sc.Err(); err != nil {
		s.store.RecordAttempt(a.Snap.ID, false, "error", 0, time.Since(start).Milliseconds(), 0, err.Error())
		return 0, 0, 0, err
	}
	if firstAt.IsZero() {
		return 0, 0, 0, fmt.Errorf("stream ended without tokens")
	}
	compTokens := u.CompletionTokens
	if compTokens <= 0 {
		compTokens = (contentChars + 3) / 4
	}
	if compTokens < 1 {
		compTokens = 1
	}
	genMS := lastAt.Sub(firstAt).Milliseconds()
	if genMS < 1 { // single-chunk/buffered stream: fall back to total duration
		genMS = time.Since(start).Milliseconds()
		if genMS < 1 {
			genMS = 1
		}
	}
	tps := float64(compTokens) * 1000 / float64(genMS)
	if math.IsNaN(tps) || math.IsInf(tps, 0) {
		return 0, 0, 0, fmt.Errorf("invalid throughput measurement")
	}
	ttftMS := firstAt.Sub(start).Milliseconds()
	if ttftMS < 0 {
		ttftMS = 0
	}
	totalMS := time.Since(start).Milliseconds()
	totalTokens := u.TotalTokens
	if totalTokens == 0 {
		totalTokens = compTokens + estimateTokensFromText(benchPrompt)
	}
	s.store.RecordAttempt(a.Snap.ID, true, "", 0, totalMS, totalTokens, "")
	s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "ok", "")
	s.store.RecordBenchmark(a.Snap.ID, a.RawModel, ttftMS, tps)
	return ttftMS, tps, compTokens, nil
}

// parseRetryAfterDuration reads a Retry-After header as seconds or HTTP date.
func parseRetryAfterDuration(h http.Header) time.Duration {
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
		if maxSec := int64(366 * 24 * 3600); n > maxSec {
			n = maxSec
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return d
		}
	}
	return 0
}

// parseRetryHint extracts "in N s" / "in N min M s" / "in N min" from a 429 body
// (e.g. "Rate limit reached. You can send your next request in 26 s.").
func parseRetryHint(body string) time.Duration {
	lb := strings.ToLower(body)
	for off := 0; ; {
		rel := strings.Index(lb[off:], " in ")
		if rel < 0 {
			return 0
		}
		rest := lb[off+rel+4:]
		if end := strings.IndexAny(rest, ".\"\n"); end >= 0 {
			rest = rest[:end]
		}
		fields := strings.Fields(rest)
		var total time.Duration
		found := false
		for j := 0; j+1 < len(fields); j++ {
			n, err := strconv.Atoi(fields[j])
			if err != nil || n <= 0 {
				continue
			}
			if n > 1_000_000 {
				n = 1_000_000
			}
			unit := strings.Trim(fields[j+1], ".,;")
			switch {
			case unit == "s" || strings.HasPrefix(unit, "sec"):
				total += time.Duration(n) * time.Second
				found = true
			case unit == "m" || strings.HasPrefix(unit, "min"):
				total += time.Duration(n) * time.Minute
				found = true
			case unit == "h" || strings.HasPrefix(unit, "hour"):
				total += time.Duration(n) * time.Hour
				found = true
			}
			if total > 366*24*time.Hour {
				total = 366 * 24 * time.Hour
			}
		}
		if found {
			return total
		}
		off += rel + 4
		if off >= len(lb) {
			return 0
		}
	}
}

// modelScopedFailure reports whether an upstream 4xx looks like a rejection of
// this specific model on this key (plan/trial/entitlement/unknown model)
// rather than a broken key or a bad client request.
func modelScopedFailure(status int, body string) bool {
	if status != 400 && status != 402 && status != 403 && status != 404 {
		return false
	}
	lb := strings.ToLower(body)
	planWord := false
	for _, k := range []string{"plan", "tier", "trial", "subscription", "entitle", "not included", "not allowed", "not permitted", "permission"} {
		if strings.Contains(lb, k) {
			planWord = true
			break
		}
	}
	if !strings.Contains(lb, "model") {
		return planWord
	}
	if planWord {
		return true
	}
	for _, k := range []string{"not found", "does not exist", "not available", "unsupported", "unknown", "invalid model", "no such model", "not enabled", "access"} {
		if strings.Contains(lb, k) {
			return true
		}
	}
	return false
}

// ---------- Internal UI API ----------

type upstreamJSON struct {
	ID             string `json:"id"`
	Label          string `json:"label"`
	Provider       string `json:"provider"`
	ProviderName   string `json:"provider_name"`
	Masked         string `json:"masked_key"`
	BaseURL        string `json:"base_url"`
	CustomBase     string `json:"custom_base_url,omitempty"`
	Enabled        bool   `json:"enabled"`
	Status         string `json:"status"`
	Available      bool   `json:"available"`
	LastError      string `json:"last_error,omitempty"`
	LatencyMS      int64  `json:"latency_ms"`
	LastChecked    int64  `json:"last_checked"`
	CooldownUntil  int64  `json:"cooldown_until"`
	TokenLimit     int64  `json:"token_limit"`
	RequestLimit   int64  `json:"request_limit"`
	TokensUsed     int64  `json:"tokens_used"`
	RequestsUsed   int64  `json:"requests_used"`
	ModelsCount    int    `json:"models_count"`
	ModelsVerified int    `json:"models_verified"`
	ModelsBlocked  int    `json:"models_blocked"`
	Verifying      bool   `json:"verifying"`
	Failures       int    `json:"failures"`
}

func (s *Server) toUpstreamJSON(k *UpstreamKey, now int64) upstreamJSON {
	p := s.store.ProviderOf(k.Provider)
	base := strings.TrimSpace(k.BaseURL)
	if base == "" {
		base = p.BaseURL
	}
	verified, blocked := 0, 0
	for _, raw := range k.Models {
		switch k.ModelChecks[raw].Status {
		case "ok":
			if recentOKCheck(k, raw, now) {
				verified++
			}
		case "unavailable":
			blocked++
		}
	}
	masked := "••••" + k.Last4
	if k.Last4 == "" {
		masked = "no API key"
	}
	return upstreamJSON{
		ID: k.ID, Label: k.Label, Provider: k.Provider, ProviderName: p.Label,
		Masked: masked, BaseURL: strings.TrimSuffix(strings.TrimSpace(base), "/"), CustomBase: k.BaseURL,
		Enabled: k.Enabled, Status: effectiveStatus(k), Available: keyAvailable(k, now),
		LastError: k.LastError, LatencyMS: k.LatencyMS, LastChecked: k.LastChecked,
		CooldownUntil: k.CooldownUntil, TokenLimit: k.TokenLimit, RequestLimit: k.RequestLimit,
		TokensUsed: k.TokensUsed, RequestsUsed: k.RequestsUsed,
		ModelsCount: len(k.Models), ModelsVerified: verified, ModelsBlocked: blocked,
		Verifying: s.verifyingKey(k.ID), Failures: k.Failures,
	}
}

type routerJSON struct {
	ID           string `json:"id"`
	Label        string `json:"label"`
	KeyPrefix    string `json:"key_prefix"`
	Enabled      bool   `json:"enabled"`
	TokenLimit   int64  `json:"token_limit"`
	RequestLimit int64  `json:"request_limit"`
	ExpiresAt    int64  `json:"expires_at"`
	TokensUsed   int64  `json:"tokens_used"`
	RequestsUsed int64  `json:"requests_used"`
	CreatedAt    int64  `json:"created_at"`
	Expired      bool   `json:"expired"`
}

func toRouterJSON(k *RouterKey, now int64) routerJSON {
	return routerJSON{
		ID: k.ID, Label: k.Label, KeyPrefix: k.KeyPrefix, Enabled: k.Enabled,
		TokenLimit: k.TokenLimit, RequestLimit: k.RequestLimit, ExpiresAt: k.ExpiresAt,
		TokensUsed: k.TokensUsed, RequestsUsed: k.RequestsUsed, CreatedAt: k.CreatedAt,
		Expired: k.ExpiresAt > 0 && now > k.ExpiresAt,
	}
}

type accountJSON struct {
	ID        string `json:"id"`
	Username  string `json:"username"`
	Role      string `json:"role"`
	Enabled   bool   `json:"enabled"`
	CreatedAt int64  `json:"created_at"`
}

func toAccountJSON(a *Account) accountJSON {
	return accountJSON{ID: a.ID, Username: a.Username, Role: a.Role, Enabled: a.Enabled, CreatedAt: a.CreatedAt}
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request, p *principal) {
	now := time.Now().Unix()
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/") // api, ...
	isAccounts := strings.HasPrefix(r.URL.Path, "/api/accounts")
	isConfig := strings.HasPrefix(r.URL.Path, "/api/config/")
	if (isAccounts || isConfig) && !canManageAccounts(p) {
		writeErr(w, 403, "admin account required", "forbidden")
		return
	}
	if r.Method != http.MethodGet && !isAccounts && !canWrite(p) {
		writeErr(w, 403, "operator or admin role required", "forbidden")
		return
	}

	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/me":
		writeJSON(w, 200, map[string]any{"username": p.Username, "role": p.Role, "bootstrap": p.Bootstrap})
	case r.Method == http.MethodGet && r.URL.Path == "/api/accounts":
		out := []accountJSON{}
		for _, a := range s.store.AccountsList() {
			out = append(out, toAccountJSON(a))
		}
		writeJSON(w, 200, out)
	case r.Method == http.MethodPost && r.URL.Path == "/api/accounts":
		var in struct {
			Username string `json:"username"`
			Password string `json:"password"`
			Role     string `json:"role"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		acct, err := s.store.AddAccount(in.Username, in.Password, in.Role)
		if err != nil {
			writeErr(w, 400, err.Error(), "invalid_request")
			return
		}
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 201, toAccountJSON(acct))
	case r.Method == http.MethodDelete && len(parts) == 3 && parts[1] == "accounts":
		s.store.DeleteAccount(parts[2])
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": true})
	case len(parts) == 4 && parts[1] == "accounts":
		id, action := parts[2], parts[3]
		switch {
		case r.Method == http.MethodPost && action == "toggle":
			cur, ok := s.store.AccountByID(id)
			if !ok {
				writeErr(w, 404, "account not found", "not_found")
				return
			}
			enabled := !cur.Enabled
			var in struct {
				Enabled *bool `json:"enabled"`
			}
			_ = decodeBody(r, &in)
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			s.store.SetAccountEnabled(id, enabled)
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"enabled": enabled})
		case r.Method == http.MethodPost && action == "role":
			var in struct {
				Role string `json:"role"`
			}
			_ = decodeBody(r, &in)
			if !s.store.SetAccountRole(id, in.Role) {
				writeErr(w, 400, "invalid role (admin|operator) or unknown account", "invalid_request")
				return
			}
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"role": in.Role})
		case r.Method == http.MethodPost && action == "password":
			var in struct {
				Password string `json:"password"`
			}
			if err := decodeBody(r, &in); err != nil {
				writeErr(w, 400, "bad JSON", "invalid_request")
				return
			}
			if len(in.Password) < 8 {
				writeErr(w, 400, "password must be at least 8 characters", "invalid_request")
				return
			}
			if !s.store.HasAccount(id) {
				writeErr(w, 404, "account not found", "not_found")
				return
			}
			if !s.store.SetAccountPassword(id, in.Password) {
				writeErr(w, 400, "could not update password", "invalid_request")
				return
			}
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"ok": true})
		default:
			writeErr(w, 404, "not found", "not_found")
		}
	case r.Method == http.MethodGet && r.URL.Path == "/api/providers":
		writeJSON(w, 200, s.store.AllProviders())
	case r.Method == http.MethodPost && r.URL.Path == "/api/providers":
		var in struct {
			Label     string `json:"label"`
			BaseURL   string `json:"base_url"`
			SystemOne bool   `json:"system_one"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		if !validBaseURL(in.BaseURL) {
			writeErr(w, 400, "base_url must be an http(s) URL", "invalid_request")
			return
		}
		prov := s.store.AddCustomProvider(in.Label, in.BaseURL, in.SystemOne)
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 201, prov)
	case r.Method == http.MethodDelete && len(parts) == 3 && parts[1] == "providers":
		id := parts[2]
		if isBuiltinProvider(id) {
			writeErr(w, 400, "built-in providers cannot be deleted", "invalid_request")
			return
		}
		deleted, inUse := s.store.DeleteCustomProvider(id)
		if inUse {
			writeErr(w, 409, "provider is still used by upstream keys — delete those keys first", "conflict")
			return
		}
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": deleted})
	case r.Method == http.MethodGet && r.URL.Path == "/api/upstream-keys":
		out := []upstreamJSON{}
		for _, k := range s.store.UpstreamList() {
			out = append(out, s.toUpstreamJSON(k, now))
		}
		writeJSON(w, 200, out)
	case r.Method == http.MethodPost && r.URL.Path == "/api/upstream-keys":
		var in struct {
			Provider     string `json:"provider"`
			Label        string `json:"label"`
			APIKey       string `json:"api_key"`
			BaseURL      string `json:"base_url"`
			TokenLimit   int64  `json:"token_limit"`
			RequestLimit int64  `json:"request_limit"`
			Enabled      *bool  `json:"enabled"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		if !s.store.KnowsProvider(in.Provider) {
			writeErr(w, 400, "unknown provider", "invalid_request")
			return
		}
		// API key optional: keyless providers (e.g. OVHcloud AI Endpoints free
		// models, LLM7.io, Kilo Code free pool) answer anonymously; an empty key
		// simply means no Authorization header is sent upstream.
		in.APIKey = strings.TrimSpace(in.APIKey)
		if in.Label == "" {
			in.Label = in.Provider
		}
		if len(in.Label) > 120 || in.TokenLimit < 0 || in.RequestLimit < 0 {
			writeErr(w, 400, "label too long or negative limit", "invalid_request")
			return
		}
		if in.BaseURL != "" && !validBaseURL(in.BaseURL) {
			writeErr(w, 400, "base_url must be an http(s) URL without credentials, query, or fragment", "invalid_request")
			return
		}
		k, err := s.store.AddUpstream(in.Label, in.Provider, in.APIKey, in.BaseURL, in.TokenLimit, in.RequestLimit)
		if err != nil {
			if errors.Is(err, errDuplicateProviderKey) || errors.Is(err, errInvalidBaseURL) {
				writeErr(w, 400, err.Error(), "invalid_request")
			} else {
				writeErr(w, 500, err.Error(), "server_error")
			}
			return
		}
		if in.Enabled != nil && !*in.Enabled {
			s.store.SetUpstreamEnabled(k.ID, false)
			k.Enabled = false
		}
		if !s.flushAPI(w) {
			return
		}
		go s.probeAndVerify(k.ID)
		writeJSON(w, 201, s.toUpstreamJSON(k, now))
	case r.Method == http.MethodGet && r.URL.Path == "/api/router-keys":
		out := []routerJSON{}
		for _, k := range s.store.RouterList() {
			out = append(out, toRouterJSON(k, now))
		}
		writeJSON(w, 200, out)
	case r.Method == http.MethodPost && r.URL.Path == "/api/router-keys":
		var in struct {
			Label        string `json:"label"`
			TokenLimit   int64  `json:"token_limit"`
			RequestLimit int64  `json:"request_limit"`
			ExpiresAt    int64  `json:"expires_at"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		if in.Label == "" {
			in.Label = "router key"
		}
		if len(in.Label) > 120 || in.TokenLimit < 0 || in.RequestLimit < 0 || in.ExpiresAt < 0 {
			writeErr(w, 400, "label too long or negative limit/expiry", "invalid_request")
			return
		}
		k, full, err := s.store.AddRouter(in.Label, in.TokenLimit, in.RequestLimit, in.ExpiresAt)
		if err != nil {
			writeErr(w, 500, err.Error(), "server_error")
			return
		}
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 201, map[string]any{"key": full, "router_key": toRouterJSON(k, now)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/probe-all":
		go s.probeAll(false)
		writeJSON(w, 202, map[string]any{"started": true})
	case r.Method == http.MethodPost && r.URL.Path == "/api/playground/chat":
		// Playground runs as the signed-in console user (no router key needed);
		// it shares the exact chat pipeline and error shapes with /v1, recording
		// events with RouterID "" just like the MCP chat_completion tool.
		s.chatCompletions(w, r, nil, "/chat/completions")
	case r.Method == http.MethodPost && r.URL.Path == "/api/verify-models":
		started := 0
		for _, k := range s.store.UpstreamList() {
			if !k.Enabled || len(k.Models) == 0 {
				continue
			}
			if s.startVerify(k.ID) {
				started++
			}
		}
		writeJSON(w, 202, map[string]any{"started": started > 0, "keys": started})
	case r.Method == http.MethodGet && r.URL.Path == "/api/models":
		// Includes user-hidden models (flagged "hidden") so the Models page can
		// gray them out and offer unhide; /v1/models and routing exclude them.
		writeJSON(w, 200, s.store.ModelsDetailAll())
	case r.Method == http.MethodGet && r.URL.Path == "/api/models/benchmark":
		writeJSON(w, 200, s.benchmarkStatus())
	case r.Method == http.MethodPost && r.URL.Path == "/api/models/benchmark":
		var in struct {
			Model string `json:"model"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		canon := CanonicalModel(in.Model)
		found := false
		for _, m := range s.store.ModelsDetailAll() {
			if m.Canonical == canon {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 404, "model not found: "+in.Model, "model_not_found")
			return
		}
		groups := s.store.BenchProviderCandidatesFor(canon)
		if len(groups) == 0 {
			writeErr(w, 400, "no available provider for model "+canon, "model_not_available")
			return
		}
		targets := make([]benchTask, 0, len(groups))
		for _, attempts := range groups {
			if len(attempts) == 0 {
				continue
			}
			targets = append(targets, benchTask{Canonical: canon, Attempts: attempts})
		}
		if !s.startBenchmark(targets) {
			writeErr(w, 409, "a benchmark is already running", "conflict")
			return
		}
		writeJSON(w, 202, map[string]any{"started": true, "models": 1, "total": len(targets)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/models/benchmark-all":
		// One identical short streaming request per provider of every
		// non-hidden model, trying that provider's keys until one succeeds;
		// low token budget, same prompt for all.
		if s.benchmarkStatus().Running {
			writeErr(w, 409, "a benchmark is already running", "conflict")
			return
		}
		models := 0
		var targets []benchTask
		for _, m := range s.store.ModelsDetailAll() {
			if m.Hidden {
				continue
			}
			groups := s.store.BenchProviderCandidatesFor(m.Canonical)
			if len(groups) == 0 {
				continue
			}
			models++
			for _, attempts := range groups {
				if len(attempts) == 0 {
					continue
				}
				targets = append(targets, benchTask{Canonical: m.Canonical, Attempts: attempts})
			}
		}
		if len(targets) == 0 {
			writeErr(w, 400, "no available models to benchmark", "model_not_available")
			return
		}
		if !s.startBenchmark(targets) {
			writeErr(w, 409, "a benchmark is already running", "conflict")
			return
		}
		writeJSON(w, 202, map[string]any{"started": true, "models": models, "total": len(targets)})
	case r.Method == http.MethodPost && r.URL.Path == "/api/models/hide":
		var in struct {
			Model  string `json:"model"`
			Hidden bool   `json:"hidden"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		canon := CanonicalModel(in.Model)
		found := false
		for _, m := range s.store.ModelsDetailAll() {
			if m.Canonical == canon {
				found = true
				break
			}
		}
		if !found {
			writeErr(w, 404, "model not found: "+in.Model, "model_not_found")
			return
		}
		s.store.SetModelHidden(canon, in.Hidden)
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"model": canon, "hidden": in.Hidden})
	case r.Method == http.MethodGet && r.URL.Path == "/api/stats":
		st := s.store.Stats()
		st.DisplayHost = displayHost(s.cfg)
		st.Port = s.cfg.Port
		writeJSON(w, 200, st)
	case r.Method == http.MethodPost && r.URL.Path == "/api/config/export":
		var in struct {
			Password string `json:"password"`
		}
		if err := decodeBody(r, &in); err != nil {
			writeErr(w, 400, "bad JSON", "invalid_request")
			return
		}
		if len(in.Password) < 12 {
			writeErr(w, 400, "password must be at least 12 characters", "invalid_request")
			return
		}
		payload, err := s.store.ExportConfig()
		if err != nil {
			writeErr(w, 500, err.Error(), "server_error")
			return
		}
		blob, err := encryptConfigBackup(in.Password, payload)
		if err != nil {
			writeErr(w, 500, "could not encrypt configuration backup", "server_error")
			return
		}
		filename := "model-router-config-" + time.Now().Format("20060102-150405") + ".json"
		writeJSON(w, 200, map[string]any{"filename": filename, "data": blob})
	case r.Method == http.MethodPost && r.URL.Path == "/api/config/import":
		var in struct {
			Password string `json:"password"`
			Data     string `json:"data"`
		}
		body, err := readBody(r, 32<<20)
		if err != nil {
			if errors.Is(err, errBodyTooLarge) {
				writeErr(w, 413, "backup file too large (max 32 MB)", "request_too_large")
			} else {
				writeErr(w, 400, "bad JSON or backup too large", "invalid_request")
			}
			return
		}
		if err := json.Unmarshal(body, &in); err != nil {
			writeErr(w, 400, "bad JSON or backup too large", "invalid_request")
			return
		}
		if in.Password == "" || strings.TrimSpace(in.Data) == "" {
			writeErr(w, 400, "password and backup file data are required", "invalid_request")
			return
		}
		plain, err := decryptConfigBackup(in.Password, in.Data)
		if err != nil {
			writeErr(w, 400, err.Error(), "invalid_request")
			return
		}
		if err := s.store.ImportConfig(plain); err != nil {
			writeErr(w, 400, err.Error(), "invalid_request")
			return
		}
		if err := s.store.Flush(); err != nil {
			writeErr(w, 500, "could not save imported configuration", "server_error")
			return
		}
		writeJSON(w, 200, map[string]any{"imported": true})
	case r.Method == http.MethodPost && r.URL.Path == "/api/stats/reset":
		s.store.ResetStats()
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"reset": true})
	case r.Method == http.MethodGet && r.URL.Path == "/api/requests":
		// Full stored request history, newest first (events only — prompts and
		// responses are never recorded). Capped at 10 MB in Store.
		writeJSON(w, 200, s.store.EventsList())
	case r.Method == http.MethodDelete && len(parts) == 3 && parts[1] == "upstream-keys":
		s.store.DeleteUpstream(parts[2])
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": true})
	case r.Method == http.MethodDelete && len(parts) == 3 && parts[1] == "router-keys":
		s.store.DeleteRouter(parts[2])
		if !s.flushAPI(w) {
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": true})
	// actions: /api/upstream-keys/{id}/probe|toggle|reset , /api/router-keys/{id}/toggle|reset
	case len(parts) == 4 && parts[1] == "upstream-keys":
		id, action := parts[2], parts[3]
		switch {
		case r.Method == http.MethodPost && action == "probe":
			s.probeOne(id)
			for _, k := range s.store.UpstreamList() {
				if k.ID == id {
					writeJSON(w, 200, s.toUpstreamJSON(k, time.Now().Unix()))
					return
				}
			}
			writeErr(w, 404, "key not found", "not_found")
		case r.Method == http.MethodPost && action == "toggle":
			var in struct {
				Enabled *bool `json:"enabled"`
			}
			_ = decodeBody(r, &in)
			found, current := false, false
			for _, k := range s.store.UpstreamList() {
				if k.ID == id {
					found, current = true, k.Enabled
				}
			}
			if !found {
				writeErr(w, 404, "key not found", "not_found")
				return
			}
			enabled := !current
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			s.store.SetUpstreamEnabled(id, enabled)
			if !s.flushAPI(w) {
				return
			}
			if enabled {
				go s.probeAndVerify(id)
			}
			writeJSON(w, 200, map[string]any{"enabled": enabled})
		case r.Method == http.MethodPost && action == "reset":
			s.store.ResetUpstreamCounters(id)
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"reset": true})
		case r.Method == http.MethodPost && action == "rename":
			var in struct {
				Label string `json:"label"`
			}
			if err := decodeBody(r, &in); err != nil {
				writeErr(w, 400, "bad JSON", "invalid_request")
				return
			}
			label := strings.TrimSpace(in.Label)
			if label == "" || len(label) > 120 {
				writeErr(w, 400, "label is required (1–120 characters)", "invalid_request")
				return
			}
			if !s.store.RenameUpstream(id, label) {
				writeErr(w, 404, "key not found", "not_found")
				return
			}
			if !s.flushAPI(w) {
				return
			}
			for _, k := range s.store.UpstreamList() {
				if k.ID == id {
					writeJSON(w, 200, s.toUpstreamJSON(k, time.Now().Unix()))
					return
				}
			}
			writeJSON(w, 200, map[string]any{"id": id, "label": label})
		case r.Method == http.MethodPost && action == "verify-models":
			var target *UpstreamKey
			for _, k := range s.store.UpstreamList() {
				if k.ID == id {
					target = k
				}
			}
			if target == nil {
				writeErr(w, 404, "key not found", "not_found")
				return
			}
			if len(target.Models) == 0 {
				writeErr(w, 400, "key has no probed models yet — probe it first", "invalid_request")
				return
			}
			// Manual verify re-checks the whole catalog even if a run for this
			// key is paused/running (it is superseded).
			s.restartVerify(id)
			writeJSON(w, 202, map[string]any{"started": true, "models": len(target.Models)})
		default:
			writeErr(w, 404, "not found", "not_found")
		}
	case len(parts) == 4 && parts[1] == "router-keys":
		id, action := parts[2], parts[3]
		switch {
		case r.Method == http.MethodPost && action == "toggle":
			var in struct {
				Enabled *bool `json:"enabled"`
			}
			_ = decodeBody(r, &in)
			found, current := false, false
			for _, k := range s.store.RouterList() {
				if k.ID == id {
					found, current = true, k.Enabled
				}
			}
			if !found {
				writeErr(w, 404, "key not found", "not_found")
				return
			}
			enabled := !current
			if in.Enabled != nil {
				enabled = *in.Enabled
			}
			s.store.SetRouterEnabled(id, enabled)
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"enabled": enabled})
		case r.Method == http.MethodPost && action == "reset":
			s.store.ResetRouterCounters(id)
			if !s.flushAPI(w) {
				return
			}
			writeJSON(w, 200, map[string]any{"reset": true})
		default:
			writeErr(w, 404, "not found", "not_found")
		}
	default:
		writeErr(w, 404, "not found", "not_found")
	}
}

// ---------- routing ----------

func writeHTML(w http.ResponseWriter, status int, page []byte) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Keep the Origin header on same-origin form POSTs (no-referrer makes
	// browsers send Origin: null, which would fail the CSRF origin check).
	w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
	w.Header().Set("Content-Security-Policy", htmlCSP)
	setResponseWriteDeadline(w, responseWriteTimeout)
	w.WriteHeader(status)
	_, _ = w.Write(page)
}

func renderLoginPage(errMsg, username string) []byte {
	page := string(loginHTML)
	errHTML := ""
	if errMsg != "" {
		errHTML = `<p class="login-error" role="alert">` + html.EscapeString(errMsg) + `</p>`
	}
	page = strings.Replace(page, "<!--LOGIN_ERROR-->", errHTML, 1)
	page = strings.Replace(page, "<!--LOGIN_USER-->", html.EscapeString(username), 1)
	return []byte(page)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, val string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: val, Path: "/", HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: maxAge,
	})
}

func cleanLoginUsername(raw string) (string, bool) {
	user := strings.TrimSpace(raw)
	if user == "" || len(user) > 128 || !utf8.ValidString(user) || strings.ContainsAny(user, " \t\r\n") {
		return "", false
	}
	for _, r := range user {
		if unicode.IsControl(r) {
			return "", false
		}
	}
	return user, true
}

// parseLoginForm extracts only username/password from a bounded urlencoded
// form, ignoring other fields and rejecting excessive field counts.
func parseLoginForm(body []byte) (user, pass string, ok bool) {
	if !utf8.Valid(body) {
		return "", "", false
	}
	parts := strings.Split(string(body), "&")
	if len(parts) > maxLoginFields {
		return "", "", false
	}
	var sawUser, sawPass bool
	for _, part := range parts {
		if part == "" {
			continue
		}
		k, v, has := strings.Cut(part, "=")
		if !has {
			v = ""
		}
		key, err := url.QueryUnescape(k)
		if err != nil {
			return "", "", false
		}
		val, err := url.QueryUnescape(v)
		if err != nil {
			return "", "", false
		}
		switch key {
		case "username":
			if !sawUser {
				user, sawUser = val, true
			}
		case "password":
			if !sawPass {
				pass, sawPass = val, true
			}
		}
	}
	return user, pass, true
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		if s.uiPrincipal(r) != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		writeHTML(w, 200, renderLoginPage("", ""))
	case http.MethodPost:
		if r.ContentLength > maxLoginForm {
			closeAfterResponse(w)
			writeHTML(w, 413, renderLoginPage("Login form is too large.", ""))
			return
		}
		if allowed, wait := s.authAllowed(r, ""); !allowed {
			setRetryAfter(w, wait)
			closeAfterResponse(w)
			writeHTML(w, 429, renderLoginPage("Too many failed attempts. Try again later.", ""))
			return
		}
		if !s.enterLogin(r) {
			setRetryAfter(w, time.Second)
			closeAfterResponse(w)
			writeHTML(w, 429, renderLoginPage("Too many concurrent login attempts. Try again shortly.", ""))
			return
		}
		defer s.leaveLogin(r)
		rc := http.NewResponseController(w)
		_ = rc.SetReadDeadline(time.Now().Add(5 * time.Second))
		body, err := readBody(r, maxLoginForm)
		_ = rc.SetReadDeadline(time.Time{})
		if err != nil {
			closeAfterResponse(w)
			if errors.Is(err, errBodyTooLarge) {
				writeHTML(w, 413, renderLoginPage("Login form is too large.", ""))
			} else {
				writeHTML(w, 400, renderLoginPage("Could not read the form. Try again.", ""))
			}
			return
		}
		rawUser, pass, ok := parseLoginForm(body)
		user, okUser := cleanLoginUsername(rawUser)
		if !ok || !okUser || pass == "" || len(pass) > 1024 || !utf8.ValidString(pass) {
			writeHTML(w, 401, renderLoginPage("Enter your username and password.", user))
			return
		}
		if allowed, wait := s.authAllowed(r, user); !allowed {
			setRetryAfter(w, wait)
			writeHTML(w, 429, renderLoginPage("Too many failed attempts. Try again later.", user))
			return
		}
		if !s.authSlot(r.Context()) {
			if r.Context().Err() != nil {
				return
			}
			setRetryAfter(w, time.Second)
			writeHTML(w, 503, renderLoginPage("Authentication is busy. Try again shortly.", user))
			return
		}
		p, fail := s.checkCredentials(user, pass)
		s.releaseAuthSlot()
		if p == nil {
			s.noteAuthFailure(r, user)
			writeHTML(w, 401, renderLoginPage(fail, user))
			return
		}
		s.clearAuthFailures(r, user)
		tok, err := s.createSession(p)
		if err != nil {
			writeHTML(w, 500, renderLoginPage("Could not start a session. Try again.", user))
			return
		}
		if err := s.store.Flush(); err != nil {
			log.Printf("flush login session: %v", err)
			s.store.DeleteSessionByHash(hashKey(tok))
			writeHTML(w, 500, renderLoginPage("Could not save the session. Try again.", user))
			return
		}
		s.setSessionCookie(w, r, tok, int(sessionTTL/time.Second))
		http.Redirect(w, r, "/", http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeHTML(w, http.StatusMethodNotAllowed, renderLoginPage("Method not allowed.", ""))
	}
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		writeHTML(w, http.StatusMethodNotAllowed, renderLoginPage("Method not allowed.", ""))
		return
	}
	if s.destroySession(r) {
		if err := s.store.Flush(); err != nil {
			log.Printf("flush logout session: %v", err)
			writeHTML(w, 500, renderLoginPage("Could not sign out safely. Try again.", ""))
			return
		}
	}
	s.setSessionCookie(w, r, "", -1)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func isUnsafeMethod(method string) bool {
	return method == http.MethodPost || method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete
}

func errorFormatForRequest(r *http.Request) errFormat {
	path := r.URL.Path
	if path == "/v1/systemone" || strings.HasPrefix(path, "/v1/systemone/") {
		return fmtSystemOne
	}
	if path == "/v1/messages" || strings.HasPrefix(path, "/v1/messages/") {
		return fmtAnthropic
	}
	if strings.HasPrefix(path, "/v1/") && isAnthropicClient(r) {
		return fmtAnthropic
	}
	return fmtOpenAI
}

func hasSessionCookie(r *http.Request) bool {
	c, err := r.Cookie(sessionCookie)
	return err == nil && c.Value != ""
}

func validOriginFor(raw string, r *http.Request) bool {
	if raw == "" || raw == "null" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	if r.TLS != nil && u.Scheme != "https" {
		return false
	}
	return true
}

func validRefererFor(raw string, r *http.Request) bool {
	if raw == "" || raw == "null" {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return false
	}
	if r.TLS != nil && u.Scheme != "https" {
		return false
	}
	return true
}

func sameOriginRequest(r *http.Request) bool {
	ref := strings.TrimSpace(r.Header.Get("Referer"))
	if ref != "" && !validRefererFor(ref, r) {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if origin != "" {
		if !validOriginFor(origin, r) {
			return false
		}
		if site != "" && site != "same-origin" {
			return false
		}
		return true
	}
	if site != "" {
		return site == "same-origin"
	}
	if ref != "" {
		return true
	}
	// Non-browser clients (Basic/router-key) may omit Origin metadata; cookie
	// authenticated browser mutations must carry a positive same-origin signal.
	return !hasSessionCookie(r)
}

func validJSONContentType(r *http.Request) bool {
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		return false
	}
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		ct = ct[:i]
	}
	return strings.EqualFold(strings.TrimSpace(ct), "application/json")
}

func hostnameOnly(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.Trim(strings.ToLower(host), "[]")
}

func (s *Server) hostAllowed(r *http.Request) bool {
	host := strings.ToLower(strings.TrimSpace(r.Host))
	if host == "" {
		return false
	}
	hostname := hostnameOnly(host)
	if len(s.cfg.AllowedHosts) > 0 {
		for _, allowed := range s.cfg.AllowedHosts {
			a := strings.ToLower(strings.TrimSpace(allowed))
			an := hostnameOnly(a)
			if a == "*" || an == "*" || an == "0.0.0.0" || an == "::" {
				return true // wildcard: allow any Host (LAN / reverse proxy use)
			}
			if host == a || hostname == an {
				return true
			}
		}
		return false
	}
	bind := strings.ToLower(strings.Trim(strings.TrimSpace(s.cfg.Host), "[]"))
	if bind == "" || bind == "0.0.0.0" || bind == "::" {
		return true
	}
	if ip := net.ParseIP(bind); ip != nil {
		if ip.IsLoopback() || ip.Equal(net.IPv4zero) || ip.Equal(net.IPv6unspecified) {
			if hip := net.ParseIP(hostname); hip != nil {
				return hip.IsLoopback() || hip.Equal(ip)
			}
			return hostname == "localhost" || hostname == bind
		}
		return hostname == bind || hostname == "localhost"
	}
	return hostname == bind || hostname == "localhost"
}

// connLimiter closes accepted connections beyond a fixed cap so slow-header
// floods cannot exhaust file descriptors; idle connections are also closed by
// the HTTP server's IdleTimeout.
type connLimiter struct {
	mu    sync.Mutex
	limit int
	open  map[net.Conn]struct{}
}

func (l *connLimiter) state(c net.Conn, st http.ConnState) {
	switch st {
	case http.StateNew:
		l.mu.Lock()
		if l.open == nil {
			l.open = map[net.Conn]struct{}{}
		}
		if len(l.open) >= l.limit {
			l.mu.Unlock()
			_ = c.Close()
			return
		}
		l.open[c] = struct{}{}
		l.mu.Unlock()
	case http.StateClosed, http.StateHijacked:
		l.mu.Lock()
		delete(l.open, c)
		l.mu.Unlock()
	}
}

func (l *connLimiter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.open)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	fmtErr := errorFormatForRequest(r)
	// Login has its own bounded body, read deadline, and per-IP concurrency
	// limiter; health/static endpoints must stay available even under load.
	exemptSem := path == "/login" || path == "/healthz" || path == "/favicon.svg" ||
		path == "/favicon.ico" || path == "/license" || path == "/third-party-notices"
	if !exemptSem {
		select {
		case s.reqSem <- struct{}{}:
			defer func() { <-s.reqSem }()
		default:
			setRetryAfter(w, time.Second)
			writeFmtErr(w, fmtErr, 503, "server busy; try again", "overloaded")
			return
		}
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	if r.TLS != nil {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	}
	for _, name := range []string{"Origin", "Sec-Fetch-Site", "Referer", "Content-Type", "Authorization", "X-Api-Key"} {
		if len(r.Header.Values(name)) > 1 {
			writeFmtErr(w, fmtErr, 400, "duplicate "+name+" header", "invalid_request")
			return
		}
	}
	if r.URL.IsAbs() {
		writeFmtErr(w, fmtErr, 400, "absolute-form request target not allowed", "invalid_request")
		return
	}
	if !s.hostAllowed(r) {
		writeFmtErr(w, fmtErr, 400, "host not allowed; set ALLOWED_HOSTS for a reverse proxy", "invalid_request")
		return
	}
	if isUnsafeMethod(r.Method) {
		if !sameOriginRequest(r) {
			writeFmtErr(w, fmtErr, 403, "cross-origin request rejected", "forbidden")
			return
		}
		if (strings.HasPrefix(path, "/api/") || path == "/mcp" || strings.HasPrefix(path, "/v1/")) && !validJSONContentType(r) {
			writeFmtErr(w, fmtErr, 415, "Content-Type must be application/json", "invalid_request")
			return
		}
	}
	switch {
	case path == "/login":
		s.handleLogin(w, r)
	case path == "/logout":
		s.handleLogout(w, r)
	case path == "/favicon.svg":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "image/svg+xml")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Length", strconv.Itoa(len(faviconSVG)))
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			_, _ = w.Write(faviconSVG)
		}
	case path == "/favicon.ico":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		http.Redirect(w, r, "/favicon.svg", http.StatusMovedPermanently)
	case path == "/license" || path == "/third-party-notices":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeFmtErr(w, fmtErr, http.StatusMethodNotAllowed, "method not allowed", "method_not_allowed")
			return
		}
		body := licenseFile
		if path == "/third-party-notices" {
			body = thirdPartyNotices
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(200)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	case path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		if s.uiPrincipal(r) == nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
		writeHTML(w, 200, uiHTML)
	case path == "/healthz":
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		writeJSON(w, 200, map[string]any{"status": "ok"})
	case path == "/mcp":
		p, handled := s.principalFromRequest(w, r)
		if handled {
			return
		}
		if p == nil {
			closeAfterResponse(w)
			writeErr(w, 401, "login required", "unauthorized")
			return
		}
		s.handleMCP(w, r, p)
	case strings.HasPrefix(path, "/api/"):
		p, handled := s.principalFromRequest(w, r)
		if handled {
			return
		}
		if p == nil {
			closeAfterResponse(w)
			writeErr(w, 401, "login required", "unauthorized")
			return
		}
		s.handleAPI(w, r, p)
	case strings.HasPrefix(path, "/v1/"):
		s.handleV1(w, r)
	default:
		writeFmtErr(w, fmtErr, 404, "not found", "not_found")
	}
}

func writeBootstrapPasswordFile(dataDir, password string) (string, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dataDir, "bootstrap-password.txt")
	f, err := os.CreateTemp(dataDir, ".bootstrap-*.tmp")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		os.Remove(tmp)
		return "", err
	}
	_, werr := f.WriteString(password + "\n")
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil || cerr != nil {
		os.Remove(tmp)
		if werr != nil {
			return "", werr
		}
		return "", cerr
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	return path, nil
}

func main() {
	debug.SetGCPercent(100)
	debug.SetMemoryLimit(128 << 20) // soft heap cap keeps RSS low without blocking bursts
	cfg := loadConfig()
	if cfg.AdminPassword == "" {
		log.Fatal("could not generate ADMIN_PASSWORD; set ADMIN_PASSWORD explicitly")
	}
	if len(cfg.AdminPassword) < 12 && !cfg.AdminPasswordGenerated {
		log.Printf("WARNING: ADMIN_PASSWORD is shorter than 12 characters; use a strong password.")
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		log.Fatal("TLS_CERT and TLS_KEY must both be set")
	}
	if p, err := strconv.Atoi(cfg.Port); err != nil || p < 1 || p > 65535 {
		log.Fatalf("invalid PORT %q (must be 1-65535)", cfg.Port)
	}
	dataDir := filepath.Dir(cfg.DataFile)
	masterKey, legacyKey, err := loadMasterKeyWithLegacy(dataDir)
	if err != nil {
		log.Fatalf("master key: %v", err)
	}
	store, err := LoadStore(cfg.DataFile, masterKey)
	if err != nil && len(legacyKey) > 0 {
		// Older passphrase-derived data used unsalted SHA-256; migrate it to
		// the salted KDF key now that master.salt exists.
		if oldStore, oldErr := LoadStore(cfg.DataFile, legacyKey); oldErr == nil {
			if migErr := oldStore.MigrateMasterKey(masterKey); migErr != nil {
				log.Fatalf("master key migration: %v", migErr)
			}
			store, err = oldStore, nil
		}
	}
	if err != nil {
		log.Fatalf("load store: %v", err)
	}
	if err := store.Flush(); err != nil { // persist migrations before traffic starts
		log.Fatalf("initial store flush: %v", err)
	}
	srv := NewServer(cfg, store)
	if cfg.AdminPasswordGenerated {
		path, err := writeBootstrapPasswordFile(dataDir, cfg.AdminPassword)
		if err != nil {
			log.Fatalf("write bootstrap password: %v", err)
		}
		log.Printf("generated admin password written to %s (mode 0600)", path)
	} else {
		// Remove a stale generated-password file once a stable password is configured.
		_ = os.Remove(filepath.Join(dataDir, "bootstrap-password.txt"))
	}

	// Background: low-frequency coalesced flush (minimizes SD/SSD wear; config
	// CRUD endpoints still flush synchronously) and periodic probing.
	go func() {
		t := time.NewTicker(cfg.FlushInterval)
		defer t.Stop()
		for range t.C {
			if err := store.Flush(); err != nil {
				log.Printf("periodic store flush: %v", err)
			}
		}
	}()
	go func() {
		// Automatic passes refresh healthy keys every PROBE_INTERVAL and resume
		// interrupted verification; unavailable keys are probed on their own
		// expanding backoff schedule (checked every 5s for due NextProbe times).
		srv.probeAll(true)
		srv.resumeUnverified()
		probeTick := time.NewTicker(cfg.ProbeInterval)
		dueTick := time.NewTicker(5 * time.Second)
		defer probeTick.Stop()
		defer dueTick.Stop()
		for {
			select {
			case <-probeTick.C:
				srv.probeAll(true)
				srv.resumeUnverified()
			case <-dueTick.C:
				srv.probeDueUnavailable()
			}
		}
	}()

	https := cfg.TLSCert != "" && cfg.TLSKey != ""
	scheme := "http"
	if https {
		scheme = "https"
	}
	conns := &connLimiter{limit: maxConns}
	httpSrv := &http.Server{
		Addr:              net.JoinHostPort(strings.Trim(cfg.Host, "[]"), cfg.Port),
		Handler:           http.HandlerFunc(srv.route),
		ConnState:         conns.state,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	go func() {
		log.Printf("Model Router listening on %s://%s  (data: %s)", scheme, net.JoinHostPort(displayHost(cfg), cfg.Port), cfg.DataFile)
		if store.routerCount() == 0 && cfg.AllowOpenV1 {
			log.Printf("WARNING: ALLOW_OPEN_V1=1 and no router keys exist — /v1 is OPEN to anyone who can reach this host.")
		}
		if !https && !strings.HasPrefix(cfg.Host, "127.") && cfg.Host != "localhost" && cfg.Host != "::1" {
			log.Printf("WARNING: binding a non-loopback address over plain HTTP; terminate TLS at a reverse proxy and set ALLOWED_HOSTS=<your-domain>.")
		}
		var serveErr error
		if https {
			serveErr = httpSrv.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			serveErr = httpSrv.ListenAndServe()
		}
		if serveErr != nil && serveErr != http.ErrServerClosed {
			log.Fatalf("serve: %v", serveErr)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(ctx)
	if err := store.Flush(); err != nil {
		log.Printf("final store flush: %v", err)
	}
	log.Println("shutdown complete")
}

// ---------- /v1 API ----------

func isAnthropicClient(r *http.Request) bool {
	return r.Header.Get("anthropic-version") != ""
}

func (s *Server) handleV1(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	authFmt := fmtOpenAI
	if isAnthropicClient(r) {
		authFmt = fmtAnthropic
	}
	if path == "/v1/models" && r.Method == http.MethodGet {
		if _, ok := s.authenticateFmt(w, r, authFmt); !ok {
			return
		}
		s.listModels(w, r)
		return
	}
	if strings.HasPrefix(path, "/v1/models/") && r.Method == http.MethodGet {
		if _, ok := s.authenticateFmt(w, r, authFmt); !ok {
			return
		}
		s.getModel(w, r, strings.TrimPrefix(path, "/v1/models/"))
		return
	}
	if (path == "/v1/chat/completions" || path == "/v1/completions") && r.Method == http.MethodPost {
		rk, ok := s.authenticateFmt(w, r, fmtOpenAI)
		if !ok {
			return
		}
		suffix := "/chat/completions"
		if path == "/v1/completions" {
			suffix = "/completions"
		}
		s.chatCompletions(w, r, rk, suffix)
		return
	}
	if path == "/v1/messages" && r.Method == http.MethodPost {
		rk, ok := s.authenticateFmt(w, r, fmtAnthropic)
		if !ok {
			return
		}
		s.anthropicMessages(w, r, rk)
		return
	}
	if path == "/v1/messages/count_tokens" && r.Method == http.MethodPost {
		if _, ok := s.authenticateFmt(w, r, fmtAnthropic); !ok {
			return
		}
		s.anthropicCountTokens(w, r)
		return
	}
	if path == "/v1/systemone" && r.Method == http.MethodPost {
		rk, ok := s.authenticateFmt(w, r, fmtSystemOne)
		if !ok {
			return
		}
		s.systemOne(w, r, rk)
		return
	}
	if path == "/v1/responses" && r.Method == http.MethodPost {
		rk, ok := s.authenticateFmt(w, r, fmtOpenAI)
		if !ok {
			return
		}
		s.responsesAPI(w, r, rk)
		return
	}
	if path == "/v1/embeddings" && r.Method == http.MethodPost {
		rk, ok := s.authenticateFmt(w, r, fmtOpenAI)
		if !ok {
			return
		}
		s.embeddingsAPI(w, r, rk)
		return
	}
	fmtErr := errorFormatForRequest(r)
	if allow, known := v1AllowedMethods(path); known {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeFmtErr(w, fmtErr, http.StatusMethodNotAllowed, "method not allowed", "method_not_allowed")
		return
	}
	writeFmtErr(w, fmtErr, 404, "not found: "+path, "not_found")
}

func v1AllowedMethods(path string) ([]string, bool) {
	switch {
	case path == "/v1/models" || strings.HasPrefix(path, "/v1/models/"):
		return []string{"GET"}, true
	case path == "/v1/chat/completions" || path == "/v1/completions" || path == "/v1/messages" ||
		path == "/v1/messages/count_tokens" || path == "/v1/systemone" ||
		path == "/v1/responses" || path == "/v1/embeddings":
		return []string{"POST"}, true
	}
	return nil, false
}

func (s *Server) listModels(w http.ResponseWriter, r *http.Request) {
	now := time.Now().Unix()
	if isAnthropicClient(r) {
		created := time.Unix(now, 0).UTC().Format(time.RFC3339)
		mk := func(id string) map[string]any {
			return map[string]any{"id": id, "type": "model", "display_name": id, "created_at": created}
		}
		data := []any{mk("model-router"), mk("Model Router"), mk("model-router-free"), mk("Model Router Free"), mk("model-router-uncensored"), mk("Model Router Uncensored")}
		for _, m := range s.store.ModelsDetail() {
			data = append(data, mk(m.Canonical))
		}
		writeJSON(w, 200, map[string]any{
			"data": data, "first_id": "model-router",
			"last_id": data[len(data)-1].(map[string]any)["id"], "has_more": false,
		})
		return
	}
	data := []any{
		map[string]any{"id": "model-router", "object": "model", "created": now, "owned_by": "model-router"},
		map[string]any{"id": "Model Router", "object": "model", "created": now, "owned_by": "model-router"},
		map[string]any{"id": "model-router-free", "object": "model", "created": now, "owned_by": "model-router"},
		map[string]any{"id": "Model Router Free", "object": "model", "created": now, "owned_by": "model-router"},
		map[string]any{"id": "model-router-uncensored", "object": "model", "created": now, "owned_by": "model-router"},
		map[string]any{"id": "Model Router Uncensored", "object": "model", "created": now, "owned_by": "model-router"},
	}
	for _, m := range s.store.ModelsDetail() {
		// API model lists use canonical ids only; the "(available/total)"
		// counter lives in the web UI's /api/models table.
		data = append(data, map[string]any{
			"id": m.Canonical, "object": "model", "created": now, "owned_by": "model-router",
		})
	}
	writeJSON(w, 200, map[string]any{"object": "list", "data": data})
}

func (s *Server) getModel(w http.ResponseWriter, r *http.Request, id string) {
	now := time.Now().Unix()
	anthropic := isAnthropicClient(r)
	created := time.Unix(now, 0).UTC().Format(time.RFC3339)
	if autoModelName(id) != "" {
		if anthropic {
			writeJSON(w, 200, map[string]any{"id": id, "type": "model", "display_name": id, "created_at": created})
			return
		}
		writeJSON(w, 200, map[string]any{"id": id, "object": "model", "created": now, "owned_by": "model-router"})
		return
	}
	canon := CanonicalModel(id)
	for _, m := range s.store.ModelsDetail() {
		if m.Canonical == canon {
			if anthropic {
				writeJSON(w, 200, map[string]any{"id": m.Canonical, "type": "model", "display_name": m.Canonical, "created_at": created})
				return
			}
			writeJSON(w, 200, map[string]any{"id": m.Canonical, "object": "model", "created": now, "owned_by": "model-router"})
			return
		}
	}
	writeErr(w, 404, "model not found: "+id, "model_not_found")
}

// ---------- token estimation ----------

type usage struct {
	PromptTokens     int64 `json:"prompt_tokens"`
	CompletionTokens int64 `json:"completion_tokens"`
	TotalTokens      int64 `json:"total_tokens"`
}

// mergeUsage copies any positive fields from a streamed usage chunk into dst.
func mergeUsage(dst *usage, src *usage) {
	if dst == nil || src == nil {
		return
	}
	if src.PromptTokens > 0 {
		dst.PromptTokens = src.PromptTokens
	}
	if src.CompletionTokens > 0 {
		dst.CompletionTokens = src.CompletionTokens
	}
	if src.TotalTokens > 0 {
		dst.TotalTokens = src.TotalTokens
	}
}

// normalizeUsage keeps every positive provider-reported count, fills missing
// fields from local estimates, and derives missing totals.
func normalizeUsage(u usage, promptEst, compEst int64) usage {
	if u.PromptTokens < 0 {
		u.PromptTokens = 0
	}
	if u.CompletionTokens < 0 {
		u.CompletionTokens = 0
	}
	if u.TotalTokens < 0 {
		u.TotalTokens = 0
	}
	if promptEst < 0 {
		promptEst = 0
	}
	if compEst < 0 {
		compEst = 0
	}
	if u.TotalTokens == 0 {
		if u.PromptTokens == 0 {
			u.PromptTokens = promptEst
		}
		if u.CompletionTokens == 0 {
			u.CompletionTokens = compEst
		}
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
		return u
	}
	if u.PromptTokens == 0 && u.CompletionTokens == 0 {
		if promptEst > 0 && promptEst < u.TotalTokens {
			u.PromptTokens = promptEst
			u.CompletionTokens = u.TotalTokens - promptEst
		} else {
			u.PromptTokens = u.TotalTokens
		}
		return u
	}
	if u.PromptTokens == 0 {
		if u.TotalTokens > u.CompletionTokens {
			u.PromptTokens = u.TotalTokens - u.CompletionTokens
		}
	}
	if u.CompletionTokens == 0 && u.TotalTokens > u.PromptTokens {
		u.CompletionTokens = u.TotalTokens - u.PromptTokens
	}
	if sum := u.PromptTokens + u.CompletionTokens; sum > u.TotalTokens {
		u.TotalTokens = sum
	}
	return u
}

func estimateTokensFromText(s string) int64 {
	if s == "" {
		return 0
	}
	n := (int64(len(s)) + 3) / 4
	if n < 1 {
		n = 1
	}
	return n
}

func collectStrings(v any, b *strings.Builder) {
	switch t := v.(type) {
	case string:
		b.WriteString(t)
		b.WriteByte('\n')
	case []any:
		for _, e := range t {
			collectStrings(e, b)
		}
	case map[string]any:
		for _, e := range t {
			collectStrings(e, b)
		}
	}
}

func estimatePrompt(body map[string]json.RawMessage) int64 {
	var text strings.Builder
	for _, key := range []string{"messages", "prompt"} {
		raw, ok := body[key]
		if !ok {
			continue
		}
		if len(raw) > 256<<10 {
			// Avoid a huge any-tree allocation from a deep/nested bounded body.
			text.Write(raw)
			continue
		}
		var v any
		if json.Unmarshal(raw, &v) == nil {
			collectStrings(v, &text)
		}
	}
	return estimateTokensFromText(text.String())
}

func estimateCompletionFromJSON(body []byte) int64 {
	var v struct {
		Choices []struct {
			Message struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls json.RawMessage `json:"tool_calls"`
			} `json:"message"`
			Text string `json:"text"`
		} `json:"choices"`
	}
	if json.Unmarshal(body, &v) != nil {
		return 0
	}
	var total int64
	for _, c := range v.Choices {
		total += int64(rawContentLen(c.Message.Content))
		if tc := strings.TrimSpace(string(c.Message.ToolCalls)); tc != "" && tc != "null" {
			total += int64(len(tc))
		}
		total += int64(len(c.Text))
	}
	if total <= 0 {
		return 0
	}
	return (total + 3) / 4
}

func usageFromJSON(body []byte) usage {
	var v struct {
		Usage usage `json:"usage"`
	}
	_ = json.Unmarshal(body, &v)
	return v.Usage
}

// ---------- chat routing core ----------

// planAttempts returns (attempts, autoName, canonical). autoName is
// "model-router" for auto, "model-router-free" for auto restricted to
// free-named models, "model-router-uncensored" for auto restricted to
// uncensored/heretic models, or "" for a named model request.
func (s *Server) planAttempts(requested string) (attempts []Attempt, auto string, canon string) {
	if auto = autoModelName(requested); auto != "" {
		return s.planAutoAttempts(nil, 6, auto), auto, ""
	}
	canon = CanonicalModel(requested)
	cands := s.store.CandidatesFor(canon)
	if len(cands) > 8 {
		cands = cands[:8]
	}
	return cands, "", canon
}

// modelAutoRank adds a local benchmark speed bonus (up to +40 from effective
// speed tok/s / (1 + TTFT seconds)) to the heuristic quality score; unbenchmarked
// models keep their plain score.
func modelAutoRank(m ModelDetail) float64 {
	rank := float64(m.Score)
	if m.BenchTPS <= 0 {
		return rank
	}
	eff := m.BenchTPS / (1 + float64(m.BenchTTFTMS)/1000)
	bonus := eff * 0.5
	if bonus > 40 {
		bonus = 40
	}
	return rank + bonus
}

const maxAutoAttempts = 128

// planAutoAttempts orders automatic routing: models with a verified-accessible
// key come first (so auto never prefers a model we know is blocked), then by
// speed-benchmark-informed rank (modelAutoRank). Up to 2 keys per model; exclude skips
// already-tried key/model pairs so auto failover can continue in batches past
// model-scoped rejections. mode selects the model pool: "model-router-free"
// = free-named only, "model-router-uncensored" = names containing uncensored/
// heretic, default = ordinary models (excludes uncensored/heretic).
func (s *Server) planAutoAttempts(exclude map[string]bool, limit int, mode string) []Attempt {
	var models []ModelDetail
	switch mode {
	case "model-router-free":
		models = s.store.FreeModelsDetail()
	case "model-router-uncensored":
		models = s.store.UncensoredModelsDetail()
	default:
		for _, m := range s.store.ModelsDetail() {
			if isUncensoredModel(m.Canonical) {
				continue
			}
			models = append(models, m)
		}
		if mode == "model-router" {
			// Keep provider raw "auto" routers in the model-router pool only;
			// they are hidden from the catalog, API and Models page.
			models = append(models, s.store.AutoAliasModelsDetail()...)
		}
	}
	ordered := make([]ModelDetail, 0, len(models))
	for _, m := range models {
		if m.Verified > 0 {
			ordered = append(ordered, m)
		}
	}
	for _, m := range models {
		if m.Verified == 0 {
			ordered = append(ordered, m)
		}
	}
	activeModels := s.store.ModelActiveCounts()
	sort.SliceStable(ordered, func(i, j int) bool {
		vi, vj := ordered[i].Verified > 0, ordered[j].Verified > 0
		if vi != vj {
			return vi
		}
		ri := modelAutoRank(ordered[i]) - float64(activeModels[ordered[i].Canonical])*8
		rj := modelAutoRank(ordered[j]) - float64(activeModels[ordered[j].Canonical])*8
		if ri != rj {
			return ri > rj
		}
		return ordered[i].Score > ordered[j].Score
	})
	seen := map[string]bool{}
	var attempts []Attempt
	for _, m := range ordered {
		var cands []Attempt
		switch mode {
		case "model-router-free":
			cands = s.store.FreeCandidatesFor(m.Canonical)
		case "model-router-uncensored":
			cands = s.store.UncensoredCandidatesFor(m.Canonical)
		default:
			cands = s.store.CandidatesFor(m.Canonical)
		}
		for i, a := range cands {
			if i >= 2 {
				break
			}
			k := a.Snap.ID + "/" + a.RawModel
			if seen[k] || exclude[k] {
				continue
			}
			seen[k] = true
			attempts = append(attempts, a)
			if len(attempts) >= limit {
				return attempts
			}
		}
	}
	return attempts
}

type chatFailure struct {
	status      int
	body        []byte
	errMsg      string
	passthrough bool
	attempt     Attempt
}

// thinkingModeNormalize accepts the low/medium/high/max aliases used by the
// Playground/API and maps them to a canonical mode ("" = off/unknown).
func thinkingModeNormalize(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "low", "minimal":
		return "low"
	case "medium":
		return "medium"
	case "high":
		return "high"
	case "max", "xhigh":
		return "max"
	}
	return ""
}

// thinkingEffortValue maps a thinking mode onto the OpenAI-compatible
// reasoning_effort enum. High and Max both use the highest standard effort
// (providers that accept xhigh may treat it as max when sent explicitly by a
// client); Low uses the lightest effort.
func thinkingEffortValue(mode string) string {
	switch mode {
	case "low":
		return "low"
	case "medium":
		return "medium"
	case "high", "max":
		return "high"
	}
	return ""
}

// thinkingModelSupported reports whether a model's name/family is known to
// accept OpenAI-compatible reasoning_effort (or is a reasoning model that
// usually understands it). Other models are left untouched (mode is a no-op).
func thinkingModelSupported(rawModel string) bool {
	s := strings.ToLower(CanonicalModel(rawModel))
	if s == "" {
		s = strings.ToLower(rawModel)
	}
	for _, p := range []string{"o1", "o3", "o4", "gpt-5", "gpt5", "codex"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	for _, p := range []string{
		"gpt-oss", "reasoner", "reasoning", "thinking", "qwq",
		"gemini-3", "gemini-2-5", "deepseek-r", "deepseek-v4",
		"qwen3", "qwen-3", "claude-3-7", "claude-4",
		"claude-opus-4", "claude-sonnet-4", "claude-haiku-4",
		"glm-4-5", "glm-4-6", "glm-5", "kimi-k2", "grok-4",
	} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// hasThinkingInjection reports whether rebuildBody will add reasoning_effort
// for this request/attempt (used to retry without it if an upstream rejects
// the parameter).
func hasThinkingInjection(bodyMap map[string]json.RawMessage, rawModel string) bool {
	if _, explicit := bodyMap["reasoning_effort"]; explicit {
		return false
	}
	raw, ok := bodyMap["thinking_mode"]
	if !ok || len(raw) == 0 {
		return false
	}
	var mode string
	if json.Unmarshal(raw, &mode) != nil {
		return false
	}
	return thinkingModeNormalize(mode) != "" && thinkingModelSupported(rawModel)
}

func buildBody(bodyMap map[string]json.RawMessage, rawModel string, withThinking bool) []byte {
	up := make(map[string]json.RawMessage, len(bodyMap)+1)
	for k, v := range bodyMap {
		if k == "thinking_mode" {
			continue // router-side hint; never forwarded upstream
		}
		up[k] = v
	}
	mb, _ := json.Marshal(rawModel)
	up["model"] = mb
	if withThinking && hasThinkingInjection(bodyMap, rawModel) {
		raw := bodyMap["thinking_mode"]
		var mode string
		_ = json.Unmarshal(raw, &mode)
		if eff := thinkingEffortValue(thinkingModeNormalize(mode)); eff != "" {
			if eb, err := json.Marshal(eff); err == nil {
				up["reasoning_effort"] = eb
			}
		}
	}
	b, _ := json.Marshal(up)
	return b
}

// rebuildBody copies the request body map, substitutes the provider-native
// model id for this attempt, and applies a requested thinking mode when the
// model supports it. Unsupported models simply ignore the hint.
func rebuildBody(bodyMap map[string]json.RawMessage, rawModel string) []byte {
	return buildBody(bodyMap, rawModel, true)
}

// rebuildBodyPlain is the same body without reasoning_effort, used to retry
// once if an upstream rejects the thinking parameter.
func rebuildBodyPlain(bodyMap map[string]json.RawMessage, rawModel string) []byte {
	return buildBody(bodyMap, rawModel, false)
}

// executeChat runs one upstream call per attempt, failing over on retryable
// errors. It returns the winning attempt/usage/body, or a chatFailure:
// passthrough=true means the upstream status+body should be relayed untouched.
func (s *Server) executeChat(ctx context.Context, start time.Time, bodyMap map[string]json.RawMessage, suffix string, promptEst int64, attempts []Attempt, auto string) (Attempt, usage, []byte, *chatFailure) {
	var lastErr string
	var lastStatus int
	tried := map[string]bool{}
	total := 0
	for {
		if ctx.Err() != nil {
			return Attempt{}, usage{}, nil, &chatFailure{status: 0, errMsg: "request canceled"}
		}
		batch := attempts
		attempts = nil
		for i := range batch {
			a := &batch[i]
			tk := a.Snap.ID + "/" + a.RawModel
			if tried[tk] {
				continue
			}
			tried[tk] = true
			total++
			upBytes := rebuildBody(bodyMap, a.RawModel)

			attemptStart := time.Now()
			u, status, respBytes, retryAfter, errMsg := s.tryOnce(ctx, a, suffix, upBytes)
			if (status == 400 || status == 422) && hasThinkingInjection(bodyMap, a.RawModel) {
				// The upstream rejected reasoning_effort: retry once without it
				// so the thinking mode is a no-op rather than breaking requests.
				upBytes = rebuildBodyPlain(bodyMap, a.RawModel)
				attemptStart = time.Now()
				u, status, respBytes, retryAfter, errMsg = s.tryOnce(ctx, a, suffix, upBytes)
			}
			if ctx.Err() != nil {
				return Attempt{}, usage{}, nil, &chatFailure{status: 0, errMsg: "request canceled"}
			}
			lat := time.Since(attemptStart).Milliseconds()
			if status == 200 {
				u = normalizeUsage(u, promptEst, estimateCompletionFromJSON(respBytes))
				s.store.RecordAttempt(a.Snap.ID, true, "", 0, lat, u.TotalTokens, "")
				s.store.RecordThroughput(a.Snap.ID, a.RawModel, u.CompletionTokens, lat)
				s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "ok", "")
				return *a, u, respBytes, nil
			}
			if retryHintApplies(status, errMsg) && !(status == 429 && retryAfter > 0) {
				// Model-level "please retry" (e.g. "every provider is rate
				// limiting this model. please retry"): keep the model ok but
				// pinned to the slowest throughput, keep the key healthy, and
				// fail over to other providers/models.
				s.store.RecordModelRetry(a.Snap.ID, a.RawModel)
				lastErr, lastStatus = errMsg, status
				continue
			}
			if modelScopedFailure(status, errMsg) {
				// Model rejected on this key (plan/trial/credits for this model,
				// unknown model): remember it unavailable, keep the key healthy
				// and fail over to the next model/key.
				s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "unavailable", extractErrorMessage(respBytes))
				lastErr, lastStatus = errMsg, status
				continue
			}
			failStatus, cooldown, retryable := classify(status, errMsg, retryAfter)
			if status == 0 {
				failStatus, cooldown, retryable = "error", 0, true
			}
			// A 400 caused by this provider's model/params may succeed elsewhere; in
			// auto mode a different model may accept the params.
			if auto != "" && status == 400 {
				retryable = true
			}
			// Client request errors (400/422) are not the key's fault: fail over in
			// auto mode without poisoning healthy keys and relay the error otherwise.
			if retryable && status != 400 && status != 422 {
				s.store.RecordAttempt(a.Snap.ID, false, failStatus, cooldown, lat, 0, errMsg)
			}
			lastErr, lastStatus = errMsg, status
			if !retryable {
				return *a, usage{}, respBytes, &chatFailure{status: status, body: respBytes, errMsg: errMsg, passthrough: true, attempt: *a}
			}
		}
		// Auto keeps going past model-scoped rejections: plan the next untried
		// models instead of stopping after the first batch of 6.
		if auto == "" || total >= maxAutoAttempts {
			break
		}
		if ctx.Err() != nil {
			return Attempt{}, usage{}, nil, &chatFailure{status: 0, errMsg: "request canceled"}
		}
		// Replan on any failure, not just model-scoped ones, so auto keeps
		// failing over to other models/providers until one succeeds.
		attempts = s.planAutoAttempts(tried, 6, auto)
		if len(attempts) == 0 {
			break
		}
	}
	return Attempt{}, usage{}, nil, &chatFailure{status: lastStatus, errMsg: lastErr}
}

// tryOnce: one non-streaming upstream call. status 0 = network error.
func (s *Server) tryOnce(ctx context.Context, a *Attempt, suffix string, body []byte) (usage, int, []byte, int64, string) {
	s.store.BeginAttempt(a.Snap.ID, a.Canonical)
	defer s.store.EndAttempt(a.Snap.ID, a.Canonical)
	ctx, cancel := context.WithTimeout(ctx, s.cfg.UpstreamTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Snap.BaseURL+suffix, bytes.NewReader(body))
	if err != nil {
		return usage{}, 0, nil, 0, redactSecrets(err.Error(), a.Snap.Secret)
	}
	if a.Snap.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+a.Snap.Secret)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.chat.Do(req)
	if err != nil {
		return usage{}, 0, nil, 0, redactSecrets(err.Error(), a.Snap.Secret)
	}
	defer resp.Body.Close()
	respBytes, rerr := io.ReadAll(io.LimitReader(resp.Body, (16<<20)+1))
	if rerr != nil {
		return usage{}, 0, nil, 0, "upstream read error: " + truncate(redactSecrets(rerr.Error(), a.Snap.Secret), 160)
	}
	if len(respBytes) > 16<<20 {
		return usage{}, 0, nil, 0, "upstream response too large"
	}
	if resp.StatusCode != 200 {
		safe := redactSecretBytes(respBytes, a.Snap.Secret)
		return usage{}, resp.StatusCode, safe, rateLimitWaitSec(resp.Header, string(respBytes)), string(safe)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(respBytes, &obj); err != nil || obj == nil {
		return usage{}, 502, nil, 0, "upstream returned invalid JSON"
	}
	return usageFromJSON(respBytes), 200, respBytes, 0, ""
}

// auto is "" for named-model requests, or the virtual model name
// ("model-router" / "model-router-free" / "model-router-uncensored") for
// automatic routing.
func (s *Server) recordChatEvent(start time.Time, canon string, auto string, status string, a *Attempt, u usage, routerID string) {
	model := canon
	if auto != "" {
		model = auto
	}
	ev := &Event{
		TS: time.Now().Unix(), Model: model, ActualModel: "", Status: status,
		PromptTokens: u.PromptTokens, CompTokens: u.CompletionTokens,
		LatencyMS: time.Since(start).Milliseconds(), RouterID: routerID,
	}
	if a != nil {
		ev.ActualModel = a.Canonical
		ev.Provider = a.Snap.Provider
		ev.UpstreamID = a.Snap.ID
		if model == "" {
			ev.Model = a.Canonical
		}
	}
	s.store.RecordEvent(ev, routerID, u.TotalTokens)
}

func (s *Server) chatCompletions(w http.ResponseWriter, r *http.Request, rk *RouterKey, suffix string) {
	start := time.Now()
	bodyBytes, err := readBody(r, maxV1BodyBytes)
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			writeErr(w, 413, "request body too large", "request_too_large")
		} else {
			writeErr(w, 400, "could not read request body", "invalid_request")
		}
		return
	}
	var bodyMap map[string]json.RawMessage
	if err := json.Unmarshal(bodyBytes, &bodyMap); err != nil {
		writeErr(w, 400, "invalid JSON body", "invalid_request")
		return
	}
	var meta struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	_ = json.Unmarshal(bodyBytes, &meta)
	if strings.TrimSpace(meta.Model) == "" {
		writeErr(w, 400, "model is required", "invalid_request")
		return
	}
	routerID := ""
	if rk != nil {
		routerID = rk.ID
	}
	promptEst := estimatePrompt(bodyMap)

	attempts, auto, canon := s.planAttempts(meta.Model)
	if len(attempts) == 0 {
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		switch auto {
		case "model-router-free":
			writeErr(w, 503, "no free model available: add a provider key offering a free model or verify its models", "no_available_provider")
		case "model-router-uncensored":
			writeErr(w, 503, "no uncensored model available: add a provider key offering an uncensored or heretic model or verify its models", "no_available_provider")
		case "model-router":
			writeErr(w, 503, "no model available: add a provider key in the web UI and wait for its probe to finish", "no_available_provider")
		default:
			writeErr(w, 503, fmt.Sprintf("no available provider key for model %q (add/probe a key that offers it)", canon), "model_not_available")
		}
		return
	}

	if meta.Stream {
		var lastErr string
		var lastStatus int
		tried := map[string]bool{}
		total := 0
		batch := attempts
		for {
			for i := range batch {
				a := &batch[i]
				tk := a.Snap.ID + "/" + a.RawModel
				if tried[tk] {
					continue
				}
				tried[tk] = true
				total++
				upBytes := rebuildBody(bodyMap, a.RawModel)
				attemptStart := time.Now()
				done, u, failStatus, cooldown, errMsg, status, retryable := s.tryStream(w, r, a, suffix, upBytes, promptEst, start, nil)
				if !done && (status == 400 || status == 422) && hasThinkingInjection(bodyMap, a.RawModel) {
					upBytes = rebuildBodyPlain(bodyMap, a.RawModel)
					attemptStart = time.Now()
					done, u, failStatus, cooldown, errMsg, status, retryable = s.tryStream(w, r, a, suffix, upBytes, promptEst, start, nil)
				}
				lat := time.Since(attemptStart).Milliseconds()
				if done {
					if failStatus != "" {
						s.recordChatEvent(start, canon, auto, "error", a, u, routerID)
						return
					}
					s.store.RecordAttempt(a.Snap.ID, true, "", 0, lat, u.TotalTokens, "")
					s.store.RecordThroughput(a.Snap.ID, a.RawModel, u.CompletionTokens, lat)
					s.recordChatEvent(start, canon, auto, "ok", a, u, routerID)
					return
				}
				if r.Context().Err() != nil {
					return // client canceled: never punish healthy keys
				}
				if auto != "" && status == 400 {
					retryable = true
				}
				if retryable && failStatus != "" {
					s.store.RecordAttempt(a.Snap.ID, false, failStatus, cooldown, lat, 0, errMsg)
				}
				lastErr, lastStatus = errMsg, status
				if !retryable {
					cur := *a
					s.recordChatEvent(start, canon, auto, "error", &cur, usage{}, routerID)
					writeRawJSON(w, status, []byte(errMsg))
					return
				}
			}
			if auto == "" || total >= maxAutoAttempts {
				break
			}
			batch = s.planAutoAttempts(tried, 6, auto)
			if len(batch) == 0 {
				break
			}
		}
		s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
		code := lastStatus
		if code == 0 {
			code = 502
		}
		writeErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(lastErr, 200)), "all_providers_failed")
		return
	}

	winA, u, respBytes, fail := s.executeChat(r.Context(), start, bodyMap, suffix, promptEst, attempts, auto)
	if fail == nil {
		// Rewrite model to what the client asked for; the real model goes in the header.
		out := respBytes
		var respMap map[string]json.RawMessage
		if json.Unmarshal(respBytes, &respMap) == nil {
			if respMap == nil {
				s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
				writeErr(w, 502, "upstream returned an invalid JSON object", "all_providers_failed")
				return
			}
			display := canon
			if auto != "" {
				display = auto
			}
			mb, _ := json.Marshal(display)
			respMap["model"] = mb
			if b2, err := json.Marshal(respMap); err == nil {
				out = b2
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Model-Router-Actual-Model", winA.Canonical)
		w.Header().Set("X-Model-Router-Provider", winA.Snap.Provider)
		w.Header().Set("X-Model-Router-Upstream-Key", winA.Snap.Label)
		w.WriteHeader(200)
		_, _ = w.Write(out)
		s.recordChatEvent(start, canon, auto, "ok", &winA, u, routerID)
		return
	}
	if fail.passthrough {
		a := fail.attempt
		s.recordChatEvent(start, canon, auto, "error", &a, usage{}, routerID)
		// Pass the sanitized upstream error through untouched.
		writeRawJSON(w, fail.status, fail.body)
		return
	}
	s.recordChatEvent(start, canon, auto, "error", nil, usage{}, routerID)
	code := fail.status
	if code == 0 {
		code = 502
	}
	writeErr(w, 502, fmt.Sprintf("all providers failed (last: %d %s)", code, truncate(fail.errMsg, 200)), "all_providers_failed")
}

// ---------- streaming ----------

// streamSink consumes an upstream SSE byte stream and writes the client
// format's SSE to w. finish is called once the upstream stream ends.
type streamSink interface {
	io.Writer
	finish()
	failed() bool
	Usage() usage
}

// streamWriterFactory lets Anthropic/Responses translate upstream SSE chunks;
// nil means raw pass-through (chat/completions).
type streamWriterFactory func(w http.ResponseWriter, fl http.Flusher, att Attempt, promptEst int64) streamSink

// streamCapture forwards SSE to the client while harvesting usage/content size.
// clientStreamError marks a failed write to the downstream client (or its write
// deadline); it must not be counted as a provider failure.
type clientStreamError struct{ err error }

func (e *clientStreamError) Error() string { return e.err.Error() }

type streamCapture struct {
	w          http.ResponseWriter
	flusher    http.Flusher
	promptEst  int64
	pending    []byte
	usage      usage
	contentLen int64
	failedFlag bool
}

func newStreamCapture(w http.ResponseWriter, fl http.Flusher, promptEst int64) *streamCapture {
	return &streamCapture{w: w, flusher: fl, promptEst: promptEst}
}

func (c *streamCapture) Write(p []byte) (int, error) {
	setResponseWriteDeadline(c.w, responseWriteTimeout)
	n, err := c.w.Write(p)
	if err != nil {
		err = &clientStreamError{err: err}
	}
	if c.flusher != nil {
		c.flusher.Flush()
	}
	if err != nil {
		return n, err
	}
	c.pending = append(c.pending, p...)
	for {
		i := bytes.IndexByte(c.pending, '\n')
		if i < 0 {
			break
		}
		line := c.pending[:i]
		c.pending = c.pending[i+1:]
		c.processLine(line)
	}
	if len(c.pending) > 1<<20 { // pathological line; already forwarded
		c.pending = nil
	}
	return n, nil
}

func (c *streamCapture) processLine(line []byte) {
	s := strings.TrimSpace(string(line))
	if !strings.HasPrefix(s, "data:") {
		return
	}
	s = strings.TrimSpace(strings.TrimPrefix(s, "data:"))
	if s == "" || s == "[DONE]" {
		return
	}
	var chunk struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
		Usage   *usage `json:"usage"`
		Choices []struct {
			Delta struct {
				Content          json.RawMessage `json:"content"`
				ReasoningContent string          `json:"reasoning_content"`
				Reasoning        string          `json:"reasoning"`
				ToolCalls        []struct {
					Function struct {
						Arguments string `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"delta"`
			Text string `json:"text"`
		} `json:"choices"`
	}
	if json.Unmarshal([]byte(s), &chunk) != nil {
		return
	}
	if chunk.Error != nil {
		c.failedFlag = true
		return
	}
	mergeUsage(&c.usage, chunk.Usage)
	for _, ch := range chunk.Choices {
		c.contentLen += int64(rawContentLen(ch.Delta.Content) + len(ch.Delta.ReasoningContent) + len(ch.Delta.Reasoning) + len(ch.Text))
		for _, tc := range ch.Delta.ToolCalls {
			c.contentLen += int64(len(tc.Function.Arguments))
		}
	}
}

func (c *streamCapture) finish()      {}
func (c *streamCapture) failed() bool { return c.failedFlag }

func (c *streamCapture) Usage() usage {
	return normalizeUsage(c.usage, c.promptEst, (c.contentLen+3)/4)
}

// tryStream returns done=true only once a 200 response has been committed and
// streamed to the client; there is no failover after that point.
func (s *Server) tryStream(w http.ResponseWriter, r *http.Request, a *Attempt, suffix string, body []byte, promptEst int64, start time.Time, factory streamWriterFactory) (bool, usage, string, int64, string, int, bool) {
	s.store.BeginAttempt(a.Snap.ID, a.Canonical)
	defer s.store.EndAttempt(a.Snap.ID, a.Canonical)
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, a.Snap.BaseURL+suffix, bytes.NewReader(body))
	if err != nil {
		return false, usage{}, "error", 0, redactSecrets(err.Error(), a.Snap.Secret), 0, true
	}
	if a.Snap.Secret != "" {
		req.Header.Set("Authorization", "Bearer "+a.Snap.Secret)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	resp, err := s.stream.Do(req)
	if err != nil {
		return false, usage{}, "error", 0, redactSecrets(err.Error(), a.Snap.Secret), 0, true
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		safe := redactSecretBytes(b, a.Snap.Secret)
		waitSec := rateLimitWaitSec(resp.Header, string(b))
		if retryHintApplies(resp.StatusCode, string(safe)) && !(resp.StatusCode == 429 && waitSec > 0) {
			// Busy model ("please retry"): mark ok + slowest; empty failStatus
			// tells callers to skip RecordAttempt so the key stays healthy, and
			// the caller fails over to the next provider/model.
			s.store.RecordModelRetry(a.Snap.ID, a.RawModel)
			return false, usage{}, "", 0, string(safe), resp.StatusCode, true
		}
		if modelScopedFailure(resp.StatusCode, string(safe)) {
			// Model rejected on this key: mark unavailable, keep the key
			// healthy (empty failStatus skips RecordAttempt) and fail over.
			s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "unavailable", extractErrorMessage(safe))
			return false, usage{}, "", 0, string(safe), resp.StatusCode, true
		}
		st, cd, retryable := classify(resp.StatusCode, string(safe), waitSec)
		if resp.StatusCode == 400 || resp.StatusCode == 422 {
			st = "" // client errors must not poison a healthy key
		}
		return false, usage{}, st, cd, string(safe), resp.StatusCode, retryable
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Model-Router-Actual-Model", a.Canonical)
	w.Header().Set("X-Model-Router-Provider", a.Snap.Provider)
	w.Header().Set("X-Model-Router-Upstream-Key", a.Snap.Label)
	w.WriteHeader(200)
	fl, _ := w.(http.Flusher)
	var sink streamSink
	if factory != nil {
		sink = factory(w, fl, *a, promptEst)
	} else {
		sink = newStreamCapture(w, fl, promptEst)
	}
	idleBody := newIdleReadCloser(resp.Body, s.cfg.UpstreamTimeout)
	defer idleBody.Close()
	if _, copyErr := io.CopyBuffer(sink, idleBody, make([]byte, 8192)); copyErr != nil {
		if _, clientGone := copyErr.(*clientStreamError); clientGone || r.Context().Err() != nil || errors.Is(copyErr, context.Canceled) {
			return true, sink.Usage(), "", 0, "", 200, true
		}
		safeErr := redactSecrets(copyErr.Error(), a.Snap.Secret)
		log.Printf("upstream stream read failed (%s/%s): %s", a.Snap.Provider, a.RawModel, truncate(safeErr, 160))
		return true, sink.Usage(), "error", 0, "stream interrupted: " + truncate(safeErr, 160), 200, false
	}
	sink.finish()
	if sink.failed() {
		log.Printf("upstream stream error event (%s/%s)", a.Snap.Provider, a.RawModel)
		return true, sink.Usage(), "error", 0, "upstream stream error", 200, false
	}
	s.store.RecordModelCheck(a.Snap.ID, a.RawModel, "ok", "")
	return true, sink.Usage(), "", 0, "", 200, true
}
