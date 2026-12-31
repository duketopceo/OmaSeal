package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// tester.go — `omaseal test` core: a verdict-only health check that reads a
// stored key in-process and validates it against a pinned provider endpoint.
// The secret flows store → Authorization header → provider and nowhere
// else; every result field is metadata.
//
// KTD2: this file introduces the engine's first outbound HTTP. The client
// posture is hardened — no ambient proxy env, no redirect follows, TLS
// verification at defaults — and the registry is a pinned built-in map so a
// caller can never steer a key at an arbitrary URL.

// TestResult is the verdict-only result of testing one stored key against
// its provider. It carries no key material and no provider response body.
type TestResult struct {
	// Verdict is valid | invalid | could_not_test.
	Verdict string `json:"verdict"`
	// ReasonClass is the machine-readable failure/verdict class.
	ReasonClass string `json:"reason_class,omitempty"`
	Provider    string `json:"provider,omitempty"`
	// RetryAfterMS is the provider's retry hint, capped at maxRetryAfterMS.
	RetryAfterMS int64      `json:"retry_after_ms,omitempty"`
	TestedAt     time.Time  `json:"tested_at"`
	KeyExpiry    *time.Time `json:"key_expiry,omitempty"`
	// ExpiresAt is when this validation verdict needs a fresh test. It is a
	// revalidation expiry, distinct from the provider-reported KeyExpiry.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Stale is computed at read time from ExpiresAt; it is never persisted.
	Stale bool `json:"stale,omitempty"`
	// Flagged marks [ROTATE]-flagged items — they still test.
	Flagged bool `json:"flagged,omitempty"`
	// Cached marks a verdict served from tests.json inside the freshness TTL.
	Cached bool `json:"cached,omitempty"`
	// CredentialFingerprint binds a cached verdict to the exact stored value
	// without persisting the value itself. A replaced key must never reuse
	// the old verdict or let an in-flight test overwrite the new key's state.
	CredentialFingerprint string `json:"credential_fingerprint,omitempty"`
}

// apiKeyValidationTTL is how long a successful API-key verdict remains fresh.
// It is intentionally much longer than testFreshnessTTL: that TTL only stops
// repeated manual tests from egressing, while this TTL answers "when should a
// stored key be validated again?".
const apiKeyValidationTTL = 7 * 24 * time.Hour

// validationExpiresAt computes the effective revalidation deadline for a
// verdict. Existing tests.json files have no expires_at field, so the deadline
// is derived from tested_at using the same rules for backward compatibility.
func validationExpiresAt(r TestResult) *time.Time {
	if r.ExpiresAt != nil {
		t := *r.ExpiresAt
		return &t
	}
	switch r.Verdict {
	case verdictValid:
		exp := r.TestedAt.Add(apiKeyValidationTTL)
		// A provider-reported key lifetime can end before the normal TTL.
		if r.KeyExpiry != nil && r.KeyExpiry.Before(exp) {
			exp = *r.KeyExpiry
		}
		return &exp
	case verdictCouldNotTest:
		ttl := testFreshnessTTL
		if retry := time.Duration(r.RetryAfterMS) * time.Millisecond; retry > ttl {
			ttl = retry
		}
		exp := r.TestedAt.Add(ttl)
		return &exp
	default:
		// Invalid verdicts remain actionable until the value or label changes.
		// Expiry would only cause repeated egress against a rejected key.
		return nil
	}
}

// isStaleAt reports whether a verdict is due for revalidation.
func (r TestResult) isStaleAt(now time.Time) bool {
	if r.Verdict == verdictInvalid {
		return false
	}
	exp := validationExpiresAt(r)
	return exp != nil && !now.Before(*exp)
}

// testResultDue reports whether a stored verdict should be included in a
// stale-only sweep. Missing, empty, or mismatched-provider verdicts are due.
func testResultDue(r *TestResult, provider string, now time.Time) bool {
	if r == nil || r.Verdict == "" || r.Provider != provider {
		return true
	}
	if r.Verdict == verdictInvalid {
		return false
	}
	return r.isStaleAt(now)
}

// stampValidationExpiry populates the persisted deadline and the live stale
// marker on a result before it is returned to a caller.
func stampValidationExpiry(res *TestResult) {
	res.ExpiresAt = validationExpiresAt(*res)
	res.Stale = res.isStaleAt(time.Now().UTC())
}

// Verdicts — only provider auth rejection means invalid; everything else is
// could_not_test so a flaky endpoint cannot mass-flag good keys.
const (
	verdictValid        = "valid"
	verdictInvalid      = "invalid"
	verdictCouldNotTest = "could_not_test"
)

// Reason classes — a fixed enum; provider text never formats into these.
const (
	reasonAuthRejected        = "auth_rejected"
	reasonDisabled            = "disabled"
	reasonExpired             = "expired"
	reasonNetworkUnreachable  = "network_unreachable"
	reasonRateLimited         = "rate_limited"
	reasonProviderError       = "provider_error"
	reasonProviderUnsupported = "provider_unsupported"
	reasonFormatMismatch      = "format_mismatch"
	reasonItemMissing         = "item_missing"
	reasonTimeout             = "timeout"
	reasonCredentialChanged   = "credential_changed"
)

// testFreshnessTTL is how long a persisted verdict is trusted before a
// re-test egresses again (KTD4b) — looping single tests is bounded by
// pacing, and repeat calls inside the TTL reuse the stored verdict.
const testFreshnessTTL = 5 * time.Minute

// maxRetryAfterMS caps provider-supplied Retry-After hints so a hostile or
// buggy endpoint cannot write absurd retry hints into tests.json.
const maxRetryAfterMS = int64(5 * 60 * 1000)

// providerMinInterval is the per-provider pacing floor shared by single and
// bulk test paths (KTD4a) — a looped omaseal_test cannot outpace test-all.
const providerMinInterval = time.Second

// providerBodyLimit caps error-body reads. Bodies are parsed into typed
// structs only and never stored verbatim — they can echo request headers,
// including the key.
const providerBodyLimit = 1024

// githubExpiryBugWindow is how close to now a reported token expiry must be
// to ignore it — github-authentication-token-expiration returns ~now for
// fine-grained PATs (known provider bug).
const githubExpiryBugWindow = 5 * time.Minute

// providerValidator is one pinned registry entry: endpoint, auth shape,
// key-prefix allowlist, and verdict predicate.
type providerValidator struct {
	endpoint string // pinned check URL — never caller-supplied
	// endpointGlobal is Cloudflare's global-key form URL; unused elsewhere.
	endpointGlobal string
	// prefixes is the key-prefix allowlist checked BEFORE any egress — a
	// mislabeled provider must not steer a live key into another provider's
	// auth-failure logs.
	prefixes []string
	// prefixExempt reports whether the item's labels exempt the value from
	// the allowlist (cf_auth=global: real global keys are unprefixed hex;
	// the label routes the auth form, never the value prefix).
	prefixExempt func(*ItemLabels) bool
	// build constructs the authenticated request for the item.
	build func(v *providerValidator, key string, lbl *ItemLabels, account string) (*http.Request, error)
	// classify maps a provider response to verdict/reason; an empty verdict
	// falls through to the generic status-class table.
	classify func(resp *http.Response, body []byte, lbl *ItemLabels) (verdict, reason string, keyExpiry *time.Time)
}

// providerRegistry is the pinned provider table (KTD3). Validators key off
// the provider label only — never free-text URLs.
var providerRegistry = map[string]*providerValidator{
	"openrouter": {
		endpoint: "https://openrouter.ai/api/v1/key",
		prefixes: []string{"sk-or-"},
		build:    bearerRequest,
		classify: classifyOpenRouter,
	},
	"groq": {
		endpoint: "https://api.groq.com/openai/v1/models",
		prefixes: []string{"gsk_"},
		build:    bearerRequest,
		classify: classifyGroq,
	},
	"github": {
		endpoint: "https://api.github.com/rate_limit",
		prefixes: []string{"ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"},
		build:    githubRequest,
		classify: classifyGitHub,
	},
	"cloudflare": {
		endpoint:       "https://api.cloudflare.com/client/v4/user/tokens/verify",
		endpointGlobal: "https://api.cloudflare.com/client/v4/user",
		prefixes:       []string{"cfk_", "cfat_", "cfut_"},
		prefixExempt:   func(l *ItemLabels) bool { return cfAuthForm(l) == cfAuthGlobal },
		build:          cloudflareRequest,
		classify:       classifyCloudflare,
	},
}

// cfAuthForm routes the Cloudflare auth form on the explicit cf_auth label:
// cf_auth=global → X-Auth-Email/X-Auth-Key against /user; anything else →
// the Bearer verify endpoint. The value prefix NEVER steers this.
const (
	cfAuthGlobal = "global"
	cfAuthToken  = "token"
)

func cfAuthForm(l *ItemLabels) string {
	if l.Attr("cf_auth") == cfAuthGlobal {
		return cfAuthGlobal
	}
	return cfAuthToken
}

// testRequestTimeout mirrors keyringOpTimeout's discipline — a no-prompt
// network round-trip gets the short deadline, not the human-scale one.
// It is a var so tests can shrink the timeout.
var testRequestTimeout = keyringOpTimeout

// newTestHTTPClient builds the only egress client in the engine, per KTD2:
// Proxy is nil so ambient HTTPS_PROXY/HTTP_PROXY can never carry an
// Authorization-bearing request through a hostile middlebox — OMASEAL_PROXY
// is the only opt-in. Every redirect is refused (a same-host 3xx would
// still forward the bearer); TLS verification stays at defaults.
var newTestHTTPClient = func() *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	if raw := os.Getenv("OMASEAL_PROXY"); raw != "" {
		if u, err := url.Parse(raw); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			tr.Proxy = http.ProxyURL(u)
		} else {
			// Never log the URL itself — proxy URLs can carry credentials.
			WriteLog("test: OMASEAL_PROXY ignored — not a valid http(s) URL")
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   testRequestTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse // refuse: surface the 3xx itself
		},
	}
}

// testHTTPClient returns the shared client — one Transport per process so a
// bulk sweep reuses connections to the same provider host. resetTestClient
// drops it; tests that swap newTestHTTPClient must reset first.
var (
	testClientOnce sync.Once
	testClient     *http.Client
)

func testHTTPClient() *http.Client {
	testClientOnce.Do(func() { testClient = newTestHTTPClient() })
	return testClient
}

func resetTestClient() {
	testClientOnce = sync.Once{}
	testClient = nil
}

// matchesPrefix reports whether the stored value falls inside this
// provider's key-prefix allowlist — shared by the pre-egress check in
// TestSecret and the label --suggest proposer.
func (v *providerValidator) matchesPrefix(key string) bool {
	for _, p := range v.prefixes {
		if strings.HasPrefix(key, p) {
			return true
		}
	}
	return false
}

// --- per-provider pacing clock (KTD4a) -------------------------------------
//
// paceClocks lives inside the tester and is shared by every caller: a looped
// single test cannot outpace bulk. Each provider gets a minimum interval
// plus 429 backoff honoring capped Retry-After.
var (
	paceMu     sync.Mutex
	paceClocks = map[string]time.Time{} // provider → earliest allowed request
)

// paceProvider blocks until the provider's pacing slot opens, reserving the
// following slot under the lock so concurrent callers serialize.
func paceProvider(provider string) {
	for {
		paceMu.Lock()
		next := paceClocks[provider]
		if !next.After(time.Now()) {
			// Claim the frontier slot: only the claim advances the clock.
			paceClocks[provider] = time.Now().Add(providerMinInterval)
			paceMu.Unlock()
			return
		}
		wait := time.Until(next)
		paceMu.Unlock()
		time.Sleep(wait)
		// A Retry-After landing while we slept pushes the clock further
		// out — loop and re-wait instead of sending on the stale slot.
	}
}

// noteProviderBackoff extends a provider's pacing clock after a 429, honoring
// the capped Retry-After.
func noteProviderBackoff(provider string, d time.Duration) {
	if d <= 0 {
		return
	}
	paceMu.Lock()
	if next := time.Now().Add(d); next.After(paceClocks[provider]) {
		paceClocks[provider] = next
	}
	paceMu.Unlock()
}

// --- request builders -------------------------------------------------------

func bearerRequest(v *providerValidator, key string, _ *ItemLabels, _ string) (*http.Request, error) {
	req, err := http.NewRequest(http.MethodGet, v.endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("User-Agent", "omaseal")
	return req, nil
}

func githubRequest(v *providerValidator, key string, lbl *ItemLabels, account string) (*http.Request, error) {
	req, err := bearerRequest(v, key, lbl, account)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	return req, nil
}

func cloudflareRequest(v *providerValidator, key string, lbl *ItemLabels, account string) (*http.Request, error) {
	if cfAuthForm(lbl) != cfAuthGlobal {
		return bearerRequest(v, key, lbl, account)
	}
	// Global-key form: X-Auth-Email + X-Auth-Key against /client/v4/user.
	// Email comes from the cf_email label, falling back to the item's
	// account field — sanitized before it enters a header.
	req, err := http.NewRequest(http.MethodGet, v.endpointGlobal, nil)
	if err != nil {
		return nil, err
	}
	email := lbl.Attr("cf_email")
	if email == "" {
		email = account
	}
	req.Header.Set("X-Auth-Email", sanitizeField(email))
	req.Header.Set("X-Auth-Key", key)
	req.Header.Set("User-Agent", "omaseal")
	return req, nil
}

// --- verdict classification ---------------------------------------------------

func classifyOpenRouter(resp *http.Response, _ []byte, _ *ItemLabels) (string, string, *time.Time) {
	switch resp.StatusCode {
	case 200:
		return verdictValid, "", nil
	case 401:
		return verdictInvalid, reasonAuthRejected, nil
	}
	return "", "", nil
}

func classifyGroq(resp *http.Response, _ []byte, _ *ItemLabels) (string, string, *time.Time) {
	switch resp.StatusCode {
	case 200:
		return verdictValid, "", nil
	case 401:
		// 401 carries error.code=invalid_api_key — an auth rejection.
		return verdictInvalid, reasonAuthRejected, nil
	case 403:
		// geo-block / org restriction — not an auth verdict.
		return verdictCouldNotTest, reasonProviderError, nil
	}
	return "", "", nil
}

func classifyGitHub(resp *http.Response, _ []byte, _ *ItemLabels) (string, string, *time.Time) {
	switch resp.StatusCode {
	case 200:
		return verdictValid, "", githubKeyExpiry(resp.Header)
	case 401:
		return verdictInvalid, reasonAuthRejected, nil
	case 403, 429:
		if resp.Header.Get("x-ratelimit-remaining") == "0" || resp.Header.Get("Retry-After") != "" {
			return verdictCouldNotTest, reasonRateLimited, nil
		}
		return verdictCouldNotTest, reasonProviderError, nil
	}
	return "", "", nil
}

// githubKeyExpiry parses github-authentication-token-expiration into
// KeyExpiry, distrusting values ≈ now (known provider bug for fine-grained
// PATs, which echo the request time instead of a real expiry).
func githubKeyExpiry(h http.Header) *time.Time {
	raw := h.Get("github-authentication-token-expiration")
	if raw == "" {
		return nil
	}
	var t time.Time
	var err error
	for _, layout := range []string{"2006-01-02 15:04:05 MST", "2006-01-02 15:04:05 -0700", time.RFC3339} {
		if t, err = time.Parse(layout, raw); err == nil {
			break
		}
	}
	if err != nil {
		return nil
	}
	if t.Before(time.Now().Add(githubExpiryBugWindow)) {
		return nil
	}
	return &t
}

func classifyCloudflare(resp *http.Response, body []byte, lbl *ItemLabels) (string, string, *time.Time) {
	var payload struct {
		Success bool `json:"success"`
		Result  struct {
			Status string `json:"status"`
		} `json:"result"`
	}
	if cfAuthForm(lbl) == cfAuthGlobal {
		// /client/v4/user: 200 means key+email authenticated.
		if resp.StatusCode == 200 {
			if json.Unmarshal(body, &payload) == nil && payload.Success {
				return verdictValid, "", nil
			}
			return verdictCouldNotTest, reasonProviderError, nil
		}
		if resp.StatusCode == 400 || resp.StatusCode == 401 || resp.StatusCode == 403 {
			return verdictInvalid, reasonAuthRejected, nil
		}
		return "", "", nil
	}
	// /user/tokens/verify: the token's own health endpoint — a 200 body
	// carries the verdict inside success/result.status. A false envelope
	// without an explicit disabled/expired status is not proof the key is
	// bad; upstream errors must stay could_not_test.
	switch resp.StatusCode {
	case 200:
		if err := json.Unmarshal(body, &payload); err != nil {
			return verdictCouldNotTest, reasonProviderError, nil
		}
		switch payload.Result.Status {
		case "disabled":
			return verdictInvalid, reasonDisabled, nil
		case "expired":
			return verdictInvalid, reasonExpired, nil
		case "active":
			if payload.Success {
				return verdictValid, "", nil
			}
		}
		return verdictCouldNotTest, reasonProviderError, nil
	case 400, 401, 403:
		return verdictInvalid, reasonAuthRejected, nil
	}
	return "", "", nil
}

// classifyResponse layers the generic status classes under the provider
// predicate: redirects are refused posture (could_not_test), 429 is always
// rate_limited with a capped Retry-After, 5xx is provider_error, and any
// status the provider does not claim degrades to provider_error.
func classifyResponse(v *providerValidator, resp *http.Response, body []byte, lbl *ItemLabels) (verdict, reason string, expiry *time.Time, backoff time.Duration) {
	switch {
	case resp.StatusCode == 429:
		return verdictCouldNotTest, reasonRateLimited, nil, parseRetryAfter(resp.Header)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		return verdictCouldNotTest, reasonProviderError, nil, 0
	case resp.StatusCode >= 500:
		return verdictCouldNotTest, reasonProviderError, nil, 0
	}
	verdict, reason, expiry = v.classify(resp, body, lbl)
	if verdict == "" {
		verdict, reason = verdictCouldNotTest, reasonProviderError
	}
	if reason == reasonRateLimited {
		backoff = parseRetryAfter(resp.Header)
	}
	return verdict, reason, expiry, backoff
}

// parseRetryAfter reads Retry-After as seconds or an HTTP-date. The caller
// applies the maxRetryAfterMS cap.
func parseRetryAfter(h http.Header) time.Duration {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	if raw == "" {
		return 0
	}
	if secs, err := strconv.Atoi(raw); err == nil {
		if secs <= 0 {
			return 0
		}
		// Bound before multiplying — secs*second overflows Duration long
		// before the caller's cap check could run.
		if secs > int(maxRetryAfterMS/1000) {
			return time.Duration(maxRetryAfterMS) * time.Millisecond
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(raw); err == nil {
		return time.Until(t)
	}
	return 0
}

// classifyTransportError maps a failed request into network_unreachable or
// timeout — never an auth verdict.
func classifyTransportError(err error) (string, string) {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return verdictCouldNotTest, reasonTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return verdictCouldNotTest, reasonTimeout
	}
	return verdictCouldNotTest, reasonNetworkUnreachable
}

// persistTestResult writes the verdict to tests.json — Cached/Flagged are
// live-call state and are stripped before persisting.
func persistTestResult(service, account string, res TestResult) {
	stampValidationExpiry(&res)
	keep := res
	keep.Cached = false
	keep.Flagged = false
	keep.Stale = false
	if err := saveTestResult(service, account, keep); err != nil {
		WriteLog("test %s/%s: verdict persist failed: %v", service, account, err)
	}
}

// testMeta preloads the three sidecar maps for a bulk run — without it
// every TestSecret call re-reads labels.json, tests.json, and flags.json.
// Errors degrade to empty maps exactly like the per-item lookups do.
type testMeta struct {
	labels  map[string]ItemLabels
	results map[string]TestResult
	flags   map[string]RotationFlag
}

func loadTestMeta() *testMeta {
	labels, _ := loadLabels()
	results, _ := loadTestResults()
	flags, _ := loadFlags()
	return &testMeta{labels: labels, results: results, flags: flags}
}

func credentialFingerprint(key string) string {
	h := sha256.New()
	_, _ = h.Write([]byte("omaseal-test-credential-fingerprint-v1\x00"))
	_, _ = h.Write([]byte(key))
	return hex.EncodeToString(h.Sum(nil))
}

func stampTestResult(res *TestResult) {
	stampValidationExpiry(res)
}

// commitTestResult verifies the stored value still matches the one that was
// tested before persisting. An in-flight test must not overwrite a newer key's
// verdict or leave a stale verdict behind after a replacement.
func commitTestResult(service, account, fingerprint string, res TestResult) (TestResult, error) {
	current, err := storeGet(service, account)
	if err != nil {
		if errors.Is(err, errNativeLocked) {
			return res, lockedOrUnreachable()
		}
		if isNotFound(err) {
			res.Verdict = verdictCouldNotTest
			res.ReasonClass = reasonCredentialChanged
			res.KeyExpiry = nil
			res.RetryAfterMS = 0
			res.CredentialFingerprint = ""
			return res, nil
		}
		return res, err
	}
	if credentialFingerprint(current) != fingerprint {
		res.Verdict = verdictCouldNotTest
		res.ReasonClass = reasonCredentialChanged
		res.KeyExpiry = nil
		res.RetryAfterMS = 0
		res.CredentialFingerprint = ""
		return res, nil
	}
	persistTestResult(service, account, res)
	return res, nil
}

// TestSecret validates the stored key for service/account against the
// provider named by its labels.json entry. It returns a verdict-only
// TestResult — never key material, never provider bodies.
//
// Dispatch order: labels lookup (absent/unknown → provider_unsupported, no
// egress) → manifest gate → storeGet (not-found → item_missing; locked →
// code=locked) → op=test verification audit → prefix allowlist → freshness
// cache bound to the credential fingerprint → shared per-provider pacing →
// last-moment policy check → egress → classify → re-check credential before
// persisting. Lock errors map to code=locked / session_unreachable.
func TestSecret(service, account, caller string) (res TestResult, err error) {
	return testSecretMeta(service, account, caller, nil)
}

func testSecretMeta(service, account, caller string, meta *testMeta) (res TestResult, err error) {
	switch caller {
	case "cli", "ipc", "mcp":
	default:
		caller = "cli"
	}
	defer func() {
		if err == nil {
			stampTestResult(&res)
		}
	}()

	res.TestedAt = time.Now().UTC()
	var labels *ItemLabels
	if meta != nil {
		_, res.Flagged = lookupStatEntry(meta.flags, service, account)
		if l, ok := lookupStatEntry(meta.labels, service, account); ok {
			l := l
			labels = &l
		}
	} else {
		res.Flagged = RotationFlagFor(service, account) != nil
		labels = LabelFor(service, account)
	}
	provider := ""
	if labels != nil {
		provider = labels.Provider
	}
	res.Provider = provider
	v, ok := providerRegistry[provider]
	if !ok {
		res.Verdict = verdictCouldNotTest
		res.ReasonClass = reasonProviderUnsupported
		return res, nil
	}

	// Policy is checked before any store read or audit line: a denied
	// attempt must not reveal existence and must not log a fake read.
	if err := checkManifestPolicyForTest(service, account); err != nil {
		return res, err
	}

	key, serr := storeGet(service, account)
	if serr != nil {
		if isNotFound(serr) {
			res.Verdict = verdictCouldNotTest
			res.ReasonClass = reasonItemMissing
			persistTestResult(service, account, res)
			return res, nil
		}
		if errors.Is(serr, errNativeLocked) {
			return res, lockedOrUnreachable()
		}
		return res, serr
	}

	// The store read succeeded: record the verification read (KTD7).
	WriteLog("access %s caller=%s op=test", statKey(service, account), caller)
	fingerprint := credentialFingerprint(key)

	// Key-prefix allowlist BEFORE any egress or cached verdict.
	if len(v.prefixes) > 0 && !(v.prefixExempt != nil && v.prefixExempt(labels)) {
		if !v.matchesPrefix(key) {
			res.Verdict = verdictCouldNotTest
			res.ReasonClass = reasonFormatMismatch
			persistTestResult(service, account, res)
			return res, nil
		}
	}

	// Freshness check runs after the store read so a locked/missing store
	// cannot be masked by a cached verdict, and only when the cached result
	// was earned by this exact credential.
	var prev *TestResult
	if meta != nil {
		if r, ok := lookupStatEntry(meta.results, service, account); ok {
			r := r
			prev = &r
		}
	} else {
		prev = TestResultFor(service, account)
	}
	if prev != nil && prev.Provider == provider && prev.CredentialFingerprint != "" &&
		prev.CredentialFingerprint == fingerprint && time.Since(prev.TestedAt) < testFreshnessTTL {
		out := *prev
		out.Cached = true
		out.Flagged = res.Flagged
		return out, nil
	}

	paceProvider(provider)
	// Last-moment policy check: a DENY added while pacing must still stop
	// the send — the caller's earlier gate is already stale by now.
	if err := checkManifestPolicyForTest(service, account); err != nil {
		return res, err
	}
	req, err := v.build(v, key, labels, account)
	if err != nil {
		res.Verdict = verdictCouldNotTest
		res.ReasonClass = reasonProviderError
		return res, nil
	}
	resp, err := testHTTPClient().Do(req)
	if err != nil {
		res.Verdict, res.ReasonClass = classifyTransportError(err)
		res.CredentialFingerprint = fingerprint
		return commitTestResult(service, account, fingerprint, res)
	}
	// Bodies are parsed into typed structs only — never stored verbatim;
	// they can echo request headers including the key.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, providerBodyLimit))
	resp.Body.Close()

	verdict, reason, expiry, backoff := classifyResponse(v, resp, body, labels)
	res.Verdict = verdict
	res.ReasonClass = reason
	res.KeyExpiry = expiry
	if backoff > 0 {
		if max := time.Duration(maxRetryAfterMS) * time.Millisecond; backoff > max {
			backoff = max
		}
		noteProviderBackoff(provider, backoff)
		res.RetryAfterMS = backoff.Milliseconds()
	}
	res.CredentialFingerprint = fingerprint
	return commitTestResult(service, account, fingerprint, res)
}
