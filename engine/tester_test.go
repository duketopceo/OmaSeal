package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// --- tester fixtures ------------------------------------------------------

// roundTripperFunc adapts a function to http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// resetTestPace clears the per-provider pacing clock so each subtest starts
// with no minimum-interval or backoff debt.
func resetTestPace(t *testing.T) {
	t.Helper()
	paceMu.Lock()
	paceClocks = map[string]time.Time{}
	paceMu.Unlock()
	t.Cleanup(func() {
		paceMu.Lock()
		paceClocks = map[string]time.Time{}
		paceMu.Unlock()
	})
}

// labelItem writes a labels.json entry for the item.
func labelItem(t *testing.T, service, account string, l ItemLabels) {
	t.Helper()
	err := updateLabels(func(m map[string]ItemLabels) {
		m[statKey(service, account)] = l
	})
	if err != nil {
		t.Fatalf("labelItem: %v", err)
	}
}

// pointProvider redirects a registry endpoint at the test server.
func pointProvider(t *testing.T, provider, url string) {
	t.Helper()
	old := providerRegistry[provider].endpoint
	providerRegistry[provider].endpoint = url
	t.Cleanup(func() { providerRegistry[provider].endpoint = old })
}

// pointProviderGlobal redirects Cloudflare's global-key endpoint too.
func pointProviderGlobal(t *testing.T, provider, url string) {
	t.Helper()
	old := providerRegistry[provider].endpointGlobal
	providerRegistry[provider].endpointGlobal = url
	t.Cleanup(func() { providerRegistry[provider].endpointGlobal = old })
}

// countEgress wraps the shared client seam so every outbound request is
// counted; callers assert n==0 on paths that must never reach the wire.
func countEgress(t *testing.T) *int64 {
	t.Helper()
	var n int64
	old := newTestHTTPClient
	newTestHTTPClient = func() *http.Client {
		c := old()
		inner := c.Transport
		c.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
			atomic.AddInt64(&n, 1)
			return inner.RoundTrip(r)
		})
		return c
	}
	resetTestClient() // the swap must reach the memoized client
	t.Cleanup(func() { newTestHTTPClient = old; resetTestClient() })
	return &n
}

// apiKeyServer is a counting httptest server returning the given status and body.
func apiKeyServer(t *testing.T, status int, body string) (*httptest.Server, *int64, *http.Request) {
	t.Helper()
	var hits int64
	last := &http.Request{Header: http.Header{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		*last = *r
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits, last
}

// --- happy path -----------------------------------------------------------

func TestTestSecretHappyPath(t *testing.T) {
	cases := []struct {
		provider string
		key      string
		status   int
		body     string
		wantAuth func(r *http.Request, key string) bool
	}{
		{
			provider: "openrouter",
			key:      "sk-or-v1-abc123",
			status:   200,
			body:     `{"data":{"usage":0}}`,
			wantAuth: func(r *http.Request, key string) bool {
				return r.Header.Get("Authorization") == "Bearer "+key
			},
		},
		{
			provider: "groq",
			key:      "gsk_abc123",
			status:   200,
			body:     `{"object":"list","data":[]}`,
			wantAuth: func(r *http.Request, key string) bool {
				return r.Header.Get("Authorization") == "Bearer "+key
			},
		},
		{
			provider: "github",
			key:      "ghp_abc123",
			status:   200,
			body:     `{"rate":{"limit":60}}`,
			wantAuth: func(r *http.Request, key string) bool {
				return r.Header.Get("Authorization") == "Bearer "+key
			},
		},
		{
			provider: "cloudflare",
			key:      "cfk_abc123",
			status:   200,
			body:     `{"success":true,"result":{"status":"active"}}`,
			wantAuth: func(r *http.Request, key string) bool {
				return r.Header.Get("Authorization") == "Bearer "+key
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.provider, func(t *testing.T) {
			ms := mockKeyring(t)
			resetTestPace(t)
			srv, hits, last := apiKeyServer(t, tc.status, tc.body)
			pointProvider(t, tc.provider, srv.URL)
			if err := ms.set("svc", "acct", tc.key); err != nil {
				t.Fatal(err)
			}
			labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: tc.provider})

			res, err := TestSecret("svc", "acct", "cli")
			if err != nil {
				t.Fatalf("TestSecret: %v", err)
			}
			if res.Verdict != verdictValid {
				t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
			}
			if res.Provider != tc.provider {
				t.Fatalf("provider=%q", res.Provider)
			}
			if res.Cached || res.Flagged {
				t.Fatalf("unexpected flags: %+v", res)
			}
			if res.TestedAt.IsZero() {
				t.Fatal("TestedAt unset")
			}
			if atomic.LoadInt64(hits) != 1 {
				t.Fatalf("egress hits=%d", atomic.LoadInt64(hits))
			}
			if !tc.wantAuth(last, tc.key) {
				t.Fatal("auth header shape wrong")
			}
		})
	}
}

// --- auth rejection --------------------------------------------------------

func TestTestSecretAuthRejected(t *testing.T) {
	cases := []struct {
		name     string
		provider string
		key      string
		status   int
		body     string
		reason   string
		verdict  string
	}{
		{"openrouter-401", "openrouter", "sk-or-v1-x", 401, `{"error":{"message":"invalid"}}`, reasonAuthRejected, ""},
		{"github-401", "github", "ghp_x", 401, `{"message":"Bad credentials"}`, reasonAuthRejected, ""},
		{"groq-401", "groq", "gsk_x", 401, `{"error":{"code":"invalid_api_key","message":"Invalid API Key"}}`, reasonAuthRejected, ""},
		{"cloudflare-disabled", "cloudflare", "cfk_x", 200, `{"success":false,"result":{"status":"disabled"}}`, reasonDisabled, ""},
		{"cloudflare-expired", "cloudflare", "cfk_x", 200, `{"success":false,"result":{"status":"expired"}}`, reasonExpired, ""},
		{"cloudflare-rejected", "cloudflare", "cfk_x", 200, `{"success":false,"errors":[{"code":9109}]}`, reasonProviderError, verdictCouldNotTest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ms := mockKeyring(t)
			resetTestPace(t)
			srv, _, _ := apiKeyServer(t, tc.status, tc.body)
			pointProvider(t, tc.provider, srv.URL)
			if err := ms.set("svc", "acct", tc.key); err != nil {
				t.Fatal(err)
			}
			labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: tc.provider})

			res, err := TestSecret("svc", "acct", "cli")
			if err != nil {
				t.Fatalf("TestSecret: %v", err)
			}
			wantVerdict := tc.verdict
			if wantVerdict == "" {
				wantVerdict = verdictInvalid
			}
			if res.Verdict != wantVerdict || res.ReasonClass != tc.reason {
				t.Fatalf("verdict=%q reason=%q want %s/%s", res.Verdict, res.ReasonClass, wantVerdict, tc.reason)
			}
		})
	}
}

func TestClassifyResponseSadPaths(t *testing.T) {
	globalLabels := &ItemLabels{Attrs: map[string]string{"cf_auth": cfAuthGlobal}}
	tokenLabels := &ItemLabels{Attrs: map[string]string{"cf_auth": cfAuthToken}}
	rateLimitRemaining := http.Header{"X-Ratelimit-Remaining": []string{"0"}}
	retryAfter := http.Header{"Retry-After": []string{"5"}}
	cases := []struct {
		name        string
		provider    string
		labels      *ItemLabels
		status      int
		header      http.Header
		body        string
		wantVerdict string
		wantReason  string
	}{
		{"github-403-ratelimit-header", "github", nil, 403, rateLimitRemaining, `{}`, verdictCouldNotTest, reasonRateLimited},
		{"github-403-retry-after", "github", nil, 403, retryAfter, `{}`, verdictCouldNotTest, reasonRateLimited},
		{"github-403-provider-error", "github", nil, 403, http.Header{}, `{}`, verdictCouldNotTest, reasonProviderError},
		{"groq-403-geoblock", "groq", nil, 403, http.Header{}, `{}`, verdictCouldNotTest, reasonProviderError},
		{"cloudflare-token-401", "cloudflare", tokenLabels, 401, http.Header{}, `{}`, verdictInvalid, reasonAuthRejected},
		{"cloudflare-global-401", "cloudflare", globalLabels, 401, http.Header{}, `{}`, verdictInvalid, reasonAuthRejected},
		{"cloudflare-malformed-200", "cloudflare", tokenLabels, 200, http.Header{}, `{not-json`, verdictCouldNotTest, reasonProviderError},
		{"cloudflare-false-no-evidence", "cloudflare", tokenLabels, 200, http.Header{}, `{"success":false}`, verdictCouldNotTest, reasonProviderError},
		{"cloudflare-unknown-status", "cloudflare", tokenLabels, 200, http.Header{}, `{"success":true,"result":{"status":"pending"}}`, verdictCouldNotTest, reasonProviderError},
		{"cloudflare-active-without-success", "cloudflare", tokenLabels, 200, http.Header{}, `{"success":false,"result":{"status":"active"}}`, verdictCouldNotTest, reasonProviderError},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := providerRegistry[tc.provider]
			resp := &http.Response{StatusCode: tc.status, Header: tc.header}
			verdict, reason, _, _ := classifyResponse(v, resp, []byte(tc.body), tc.labels)
			if verdict != tc.wantVerdict || reason != tc.wantReason {
				t.Fatalf("got %s/%s, want %s/%s", verdict, reason, tc.wantVerdict, tc.wantReason)
			}
		})
	}
}

// --- could_not_test classification ------------------------------------------

func TestTestSecretRateLimited(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	var hits int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Retry-After", "3")
		w.WriteHeader(429)
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonRateLimited {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
	if res.RetryAfterMS <= 0 {
		t.Fatalf("retry_after_ms=%d", res.RetryAfterMS)
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("hits=%d", atomic.LoadInt64(&hits))
	}
}

func TestTestSecretProviderError5xx(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 503, `{"error":"down"}`)
	pointProvider(t, "groq", srv.URL)
	if err := ms.set("svc", "acct", "gsk_x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "groq"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonProviderError {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
}

func TestTestSecretNetworkUnreachable(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	// Port 1 is never listening — guaranteed connection refused.
	pointProvider(t, "openrouter", "http://127.0.0.1:1")
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonNetworkUnreachable {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
}

func TestTestSecretTimeout(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	old := testRequestTimeout
	testRequestTimeout = 100 * time.Millisecond
	resetTestClient() // the memoized client bakes the timeout at build
	t.Cleanup(func() { testRequestTimeout = old; resetTestClient() })

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second)
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "groq", srv.URL)
	if err := ms.set("svc", "acct", "gsk_x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "groq"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonTimeout {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
}

// --- provider_unsupported: zero egress ---------------------------------------

func TestTestSecretProviderUnsupported(t *testing.T) {
	for _, tc := range []struct {
		name  string
		label ItemLabels
		write bool
	}{
		{"no-label", ItemLabels{}, false},
		{"no-provider", ItemLabels{Type: "api-key"}, true},
		{"unknown-provider", ItemLabels{Type: "api-key", Provider: "madeup"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := mockKeyring(t)
			resetTestPace(t)
			n := countEgress(t)
			if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
				t.Fatal(err)
			}
			if tc.write {
				labelItem(t, "svc", "acct", tc.label)
			}
			res, err := TestSecret("svc", "acct", "cli")
			if err != nil {
				t.Fatalf("TestSecret: %v", err)
			}
			if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonProviderUnsupported {
				t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
			}
			if atomic.LoadInt64(n) != 0 {
				t.Fatalf("provider_unsupported made %d requests", atomic.LoadInt64(n))
			}
		})
	}
}

// --- format_mismatch: zero egress --------------------------------------------

func TestTestSecretFormatMismatch(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	n := countEgress(t)
	if err := ms.set("svc", "acct", "sk-or-v1-mislabeled"); err != nil {
		t.Fatal(err)
	}
	// Labeled github but the value is an OpenRouter key — must not egress.
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "github"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonFormatMismatch {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("format_mismatch made %d requests", atomic.LoadInt64(n))
	}
}

// --- Cloudflare auth-form routing -------------------------------------------

func TestTestSecretCloudflareAuthForms(t *testing.T) {
	type captured struct {
		path  string
		auth  string
		email string
		key   string
	}
	newServer := func(t *testing.T, got *captured) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got.path = r.URL.Path
			got.auth = r.Header.Get("Authorization")
			got.email = r.Header.Get("X-Auth-Email")
			got.key = r.Header.Get("X-Auth-Key")
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	pointBoth := func(t *testing.T, srv *httptest.Server) {
		pointProvider(t, "cloudflare", srv.URL+"/client/v4/user/tokens/verify")
		pointProviderGlobal(t, "cloudflare", srv.URL+"/client/v4/user")
	}

	t.Run("token-default", func(t *testing.T) {
		ms := mockKeyring(t)
		resetTestPace(t)
		var got captured
		srv := newServer(t, &got)
		pointBoth(t, srv)
		if err := ms.set("svc", "acct", "cfk_tok"); err != nil {
			t.Fatal(err)
		}
		labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "cloudflare"})
		res, err := TestSecret("svc", "acct", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictValid {
			t.Fatalf("verdict=%q", res.Verdict)
		}
		if got.path != "/client/v4/user/tokens/verify" || got.auth != "Bearer cfk_tok" {
			t.Fatalf("token form: path=%s auth=%q", got.path, got.auth)
		}
	})

	t.Run("global-via-label", func(t *testing.T) {
		ms := mockKeyring(t)
		resetTestPace(t)
		var got captured
		srv := newServer(t, &got)
		pointBoth(t, srv)
		// Global keys are unprefixed hex — the value never steers the form.
		if err := ms.set("svc", "acct", "0123456789abcdef0123456789abcdef01234"); err != nil {
			t.Fatal(err)
		}
		labelItem(t, "svc", "acct", ItemLabels{
			Type:     "api-key",
			Provider: "cloudflare",
			Attrs:    map[string]string{"cf_auth": "global", "cf_email": "ops@example.com"},
		})
		res, err := TestSecret("svc", "acct", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictValid {
			t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
		}
		if got.path != "/client/v4/user" {
			t.Fatalf("global form hit %s", got.path)
		}
		if got.email != "ops@example.com" || got.key != "0123456789abcdef0123456789abcdef01234" {
			t.Fatalf("global headers email=%q key=%q", got.email, got.key)
		}
		if got.auth != "" {
			t.Fatal("global form must not send Authorization")
		}
	})

	t.Run("global-email-fallback-account", func(t *testing.T) {
		ms := mockKeyring(t)
		resetTestPace(t)
		var got captured
		srv := newServer(t, &got)
		pointBoth(t, srv)
		if err := ms.set("svc", "user@example.com", "0123456789abcdef0123456789abcdef01234"); err != nil {
			t.Fatal(err)
		}
		labelItem(t, "svc", "user@example.com", ItemLabels{
			Type:     "api-key",
			Provider: "cloudflare",
			Attrs:    map[string]string{"cf_auth": "global"},
		})
		res, err := TestSecret("svc", "user@example.com", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictValid || got.email != "user@example.com" {
			t.Fatalf("verdict=%q email=%q", res.Verdict, got.email)
		}
	})

	t.Run("unprefixed-value-never-routes-global", func(t *testing.T) {
		ms := mockKeyring(t)
		resetTestPace(t)
		n := countEgress(t)
		if err := ms.set("svc", "acct", "0123456789abcdef0123456789abcdef01234"); err != nil {
			t.Fatal(err)
		}
		// cf_auth absent → token form → prefix allowlist rejects the hex value.
		labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "cloudflare"})
		res, err := TestSecret("svc", "acct", "cli")
		if err != nil {
			t.Fatal(err)
		}
		if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonFormatMismatch {
			t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
		}
		if atomic.LoadInt64(n) != 0 {
			t.Fatalf("unprefixed value egressed %d times", atomic.LoadInt64(n))
		}
	})
}

// --- freshness / cached -----------------------------------------------------

func TestTestSecretFreshnessCache(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil || res.Verdict != verdictValid {
		t.Fatalf("first: %+v %v", res, err)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("first hits=%d", atomic.LoadInt64(hits))
	}

	res, err = TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdictValid || !res.Cached {
		t.Fatalf("cached verdict=%q cached=%v", res.Verdict, res.Cached)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("cached test egressed: hits=%d", atomic.LoadInt64(hits))
	}

	// Age the persisted verdict past the TTL — the next test must egress.
	err = updateTestResults(func(m map[string]TestResult) {
		r := m[statKey("svc", "acct")]
		r.TestedAt = time.Now().Add(-testFreshnessTTL - time.Minute)
		m[statKey("svc", "acct")] = r
	})
	if err != nil {
		t.Fatal(err)
	}
	res, err = TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdictValid || res.Cached {
		t.Fatalf("stale verdict=%q cached=%v", res.Verdict, res.Cached)
	}
	if atomic.LoadInt64(hits) != 2 {
		t.Fatalf("stale verdict did not egress: hits=%d", atomic.LoadInt64(hits))
	}
}

func TestTestSecretLockedBeatsCachedVerdict(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	if res, err := TestSecret("svc", "acct", "cli"); err != nil || res.Verdict != verdictValid {
		t.Fatalf("prime verdict: %+v %v", res, err)
	}
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })

	_, err := TestSecret("svc", "acct", "cli")
	if code := codeFromError(err); code != "locked" {
		t.Fatalf("locked store returned code=%q err=%v, want locked", code, err)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("locked cache path egressed: hits=%d", atomic.LoadInt64(hits))
	}
}

func TestTestSecretCredentialChangeDuringTestIsNotPersisted(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-old"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	old := storeGet
	calls := 0
	storeGet = func(service, account string) (string, error) {
		calls++
		if calls == 1 {
			return old(service, account)
		}
		return "sk-or-v1-new", nil
	}
	t.Cleanup(func() { storeGet = old })

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonCredentialChanged {
		t.Fatalf("got %s/%s, want could_not_test/credential_changed", res.Verdict, res.ReasonClass)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("egress hits=%d", atomic.LoadInt64(hits))
	}
	if TestResultFor("svc", "acct") != nil {
		t.Fatal("stale verdict persisted after credential changed mid-test")
	}
	if res.CredentialFingerprint != "" {
		t.Fatal("changed-credential result leaked old fingerprint")
	}
}

func TestTestSecretAuditOnlyAfterStoreRead(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	resetLogForTest(t)
	SetLogOutput()
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "unknown"})
	res, err := TestSecret("svc", "acct", "cli")
	if err != nil || res.ReasonClass != reasonProviderUnsupported {
		t.Fatalf("unsupported result=%+v err=%v", res, err)
	}
	if logText := readLogText(t); strings.Contains(logText, "access svc/acct") {
		t.Fatalf("unsupported provider logged a fake access line:\n%s", logText)
	}

	labelItem(t, "svc", "ghost", ItemLabels{Type: "api-key", Provider: "openrouter"})
	resetLogForTest(t)
	SetLogOutput()
	res, err = TestSecret("svc", "ghost", "cli")
	if err != nil || res.ReasonClass != reasonItemMissing {
		t.Fatalf("missing item result=%+v err=%v", res, err)
	}
	if logText := readLogText(t); strings.Contains(logText, "access svc/ghost") {
		t.Fatalf("missing item logged a fake access line:\n%s", logText)
	}
}

// --- item_missing -----------------------------------------------------------

func TestTestSecretItemMissing(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	n := countEgress(t)
	labelItem(t, "svc", "ghost", ItemLabels{Type: "api-key", Provider: "openrouter"})
	res, err := TestSecret("svc", "ghost", "cli")
	if err != nil {
		t.Fatalf("TestSecret: %v", err)
	}
	if res.Verdict != verdictCouldNotTest || res.ReasonClass != reasonItemMissing {
		t.Fatalf("verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
	if atomic.LoadInt64(n) != 0 {
		t.Fatalf("item_missing egressed %d times", atomic.LoadInt64(n))
	}
}

// --- transport posture --------------------------------------------------------

func TestTestSecretIgnoresEnvProxy(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	// The default client must not honor the ambient proxy env vars — a
	// hostile HTTPS_PROXY must never see Authorization headers.
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("https_proxy", "http://127.0.0.1:1")
	// A developer's exported OMASEAL_PROXY is a valid opt-in — it must not
	// break the default-transport assertion.
	t.Setenv("OMASEAL_PROXY", "")
	c := newTestHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type %T", c.Transport)
	}
	if tr.Proxy != nil {
		t.Fatal("Proxy must be nil even with HTTPS_PROXY set")
	}
}

func TestTestSecretOmasealProxyOptIn(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	t.Setenv("OMASEAL_PROXY", "http://proxy.local:3128")
	c := newTestHTTPClient()
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type %T", c.Transport)
	}
	if tr.Proxy == nil {
		t.Fatal("OMASEAL_PROXY opt-in must install a proxy")
	}
}

func TestTestSecretRedirectRefused(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	var hits int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.WriteHeader(200)
	}))
	t.Cleanup(target.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		w.Header().Set("Location", target.URL)
		w.WriteHeader(301)
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdictCouldNotTest {
		t.Fatalf("301 verdict=%q reason=%q", res.Verdict, res.ReasonClass)
	}
	if atomic.LoadInt64(&hits) != 1 {
		t.Fatalf("redirect followed: hits=%d", atomic.LoadInt64(&hits))
	}
}

// --- Retry-After cap ---------------------------------------------------------

func TestTestSecretRetryAfterCapped(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "99999999")
		w.WriteHeader(429)
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.ReasonClass != reasonRateLimited {
		t.Fatalf("reason=%q", res.ReasonClass)
	}
	if res.RetryAfterMS > maxRetryAfterMS {
		t.Fatalf("retry_after_ms=%d exceeds cap %d", res.RetryAfterMS, maxRetryAfterMS)
	}
	// The shared pacing clock takes the same cap — an uncapped Retry-After
	// must not poison the provider's next-allowed slot for days.
	if next := paceClocks["openrouter"]; next.After(time.Now().Add(time.Duration(maxRetryAfterMS)*time.Millisecond + time.Second)) {
		t.Fatalf("pace clock %v exceeds Retry-After cap", next)
	}
}

// A stored new value must invalidate the cached verdict — otherwise `test`
// serves a stale 'valid' for a credential that no longer exists.
func TestSetInvalidatesCachedVerdict(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, hits, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	if _, err := TestSecret("svc", "acct", "cli"); err != nil {
		t.Fatal(err)
	}
	if atomic.LoadInt64(hits) != 1 {
		t.Fatalf("first hits=%d", atomic.LoadInt64(hits))
	}

	resp, code := ipcDispatch("set", `{"service":"svc","account":"acct"}`, strings.NewReader("sk-or-v1-y\n"))
	if code != 0 {
		t.Fatalf("set: code=%d resp=%+v", code, resp)
	}
	if resp.TestResult == nil || resp.TestResult.Verdict != verdictValid {
		t.Fatalf("ipc set did not auto-test the new key: %+v", resp.TestResult)
	}
	if got := TestResultFor("svc", "acct"); got == nil || got.Verdict != verdictValid {
		t.Fatalf("auto-test verdict was not persisted: %+v", got)
	}
	if atomic.LoadInt64(hits) != 2 {
		t.Fatalf("auto-test did not egress once: hits=%d", atomic.LoadInt64(hits))
	}

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Cached {
		t.Fatal("post-set test served an uncached verdict after auto-test")
	}
	if atomic.LoadInt64(hits) != 2 {
		t.Fatalf("post-set test re-egressed inside freshness: hits=%d", atomic.LoadInt64(hits))
	}
}

// A provider label change repoints `test` at a different endpoint — the
// old verdict must not survive it.
func TestProviderRelabelInvalidatesVerdict(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if _, err := TestSecret("svc", "acct", "cli"); err != nil {
		t.Fatal(err)
	}
	if err := applyLabelFlags("svc", "acct", labelFlags{provSet: true, provVal: "groq"}); err != nil {
		t.Fatal(err)
	}
	if TestResultFor("svc", "acct") != nil {
		t.Fatal("provider relabel left a cached verdict")
	}
}

// --- lock / session errors ----------------------------------------------------

func TestTestSecretLocked(t *testing.T) {
	mockKeyring(t)
	resetTestPace(t)
	old := storeGet
	storeGet = func(_, _ string) (string, error) { return "", errNativeLocked }
	t.Cleanup(func() { storeGet = old })
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	_, err := TestSecret("svc", "acct", "cli")
	if err == nil {
		t.Fatal("expected lock error")
	}
	if code := codeFromError(err); code != "locked" {
		t.Fatalf("code=%q want locked", code)
	}

	// An unreachable runtime dir must report session_unreachable instead.
	oldEnv := sessionEnv
	sessionEnv = sessionEnvState{runtimeDir: sessionEnvUnreachable}
	t.Cleanup(func() { sessionEnv = oldEnv })
	_, err = TestSecret("svc", "acct", "cli")
	if code := codeFromError(err); code != "session_unreachable" {
		t.Fatalf("code=%q want session_unreachable", code)
	}
}

// --- non-leak -----------------------------------------------------------------

func TestTestSecretNeverLeaksKey(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	resetLogForTest(t)
	SetLogOutput()
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	key := "sk-or-v1-supersecretvalue"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reflect the auth header — an error body that echoes the key must
		// never reach TestResult fields, error text, or the log.
		w.WriteHeader(500)
		fmt.Fprintf(w, `{"error":"upstream failed for %s"}`, r.Header.Get("Authorization"))
	}))
	t.Cleanup(srv.Close)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", key); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})

	res, err := TestSecret("svc", "acct", "cli")
	if err != nil && strings.Contains(err.Error(), key) {
		t.Fatal("key leaked into error")
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), "supersecretvalue") {
		t.Fatalf("key leaked into TestResult: %s", b)
	}
	// tests.json must not carry the key either.
	raw, rerr := os.ReadFile(mustTestsPath(t))
	if rerr != nil {
		t.Fatal(rerr)
	}
	if strings.Contains(string(raw), "supersecretvalue") {
		t.Fatal("key leaked into tests.json")
	}
	// Log must not carry the key.
	logText := readLogText(t)
	if strings.Contains(logText, "supersecretvalue") {
		t.Fatal("key leaked into log")
	}
	// But an op=test audit line must exist.
	if !strings.Contains(logText, "access svc/acct caller=cli op=test") {
		t.Fatalf("missing audit line\n%s", logText)
	}
}

func mustTestsPath(t *testing.T) string {
	t.Helper()
	p, err := testsFile()
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// --- GitHub expiry header ------------------------------------------------------

func TestTestSecretGitHubExpiry(t *testing.T) {
	future := time.Now().Add(72 * time.Hour).UTC().Format("2006-01-02 15:04:05 MST")
	for _, tc := range []struct {
		name    string
		header  string
		wantExp bool
	}{
		{"future-expiry", future, true},
		{"now-ish-bug", time.Now().Format("2006-01-02 15:04:05 MST"), false},
		{"absent", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ms := mockKeyring(t)
			resetTestPace(t)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("github-authentication-token-expiration", tc.header)
				}
				w.WriteHeader(200)
			}))
			t.Cleanup(srv.Close)
			pointProvider(t, "github", srv.URL)
			if err := ms.set("svc", "acct", "ghp_x"); err != nil {
				t.Fatal(err)
			}
			labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "github"})

			res, err := TestSecret("svc", "acct", "cli")
			if err != nil {
				t.Fatal(err)
			}
			if res.Verdict != verdictValid {
				t.Fatalf("verdict=%q", res.Verdict)
			}
			if tc.wantExp && res.KeyExpiry == nil {
				t.Fatal("expected KeyExpiry")
			}
			if !tc.wantExp && res.KeyExpiry != nil {
				t.Fatalf("unexpected KeyExpiry %v", res.KeyExpiry)
			}
		})
	}
}

// --- ROTATE-flagged still tests -------------------------------------------------

func TestTestSecretFlaggedStillTests(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if err := updateFlags(func(m map[string]RotationFlag) {
		m[statKey("svc", "acct")] = RotationFlag{Reason: "leaked", FlaggedAt: time.Now()}
	}); err != nil {
		t.Fatal(err)
	}
	res, err := TestSecret("svc", "acct", "cli")
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != verdictValid || !res.Flagged {
		t.Fatalf("verdict=%q flagged=%v", res.Verdict, res.Flagged)
	}
}

// --- audit line ---------------------------------------------------------------

func TestTestSecretAuditLine(t *testing.T) {
	ms := mockKeyring(t)
	resetTestPace(t)
	resetLogForTest(t)
	SetLogOutput()
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	srv, _, _ := apiKeyServer(t, 200, `{"data":{}}`)
	pointProvider(t, "openrouter", srv.URL)
	if err := ms.set("svc", "acct", "sk-or-v1-x"); err != nil {
		t.Fatal(err)
	}
	labelItem(t, "svc", "acct", ItemLabels{Type: "api-key", Provider: "openrouter"})
	if _, err := TestSecret("svc", "acct", "mcp"); err != nil {
		t.Fatal(err)
	}
	logText := readLogText(t)
	if !strings.Contains(logText, "access svc/acct caller=mcp op=test") {
		t.Fatalf("missing op=test audit line\n%s", logText)
	}
	// The analytics regex must split the payload cleanly on op= lines too.
	m := accessLogRe.FindStringSubmatch("2026/12/22 10:00:00 access svc/acct caller=mcp op=test chain=" + strings.Repeat("a", 64))
	if m == nil || m[2] != "svc/acct" {
		t.Fatalf("accessLogRe on op=test line: %v", m)
	}
	if m[3] != "test" {
		t.Fatalf("op capture = %q, want test", m[3])
	}
}
