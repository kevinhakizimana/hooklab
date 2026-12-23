package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestSignatureGenerationAndVerification(t *testing.T) {
	stamp := time.Now().Unix()
	sig, err := signature("signing-secret-that-is-long-enough", "{\"ok\":true}", "sha256", stamp)
	if err != nil {
		t.Fatal(err)
	}
	valid, err := verifySignature("signing-secret-that-is-long-enough", "{\"ok\":true}", sig, "sha256", stamp)
	if err != nil || !valid {
		t.Fatalf("expected valid signature, got valid=%v err=%v", valid, err)
	}
	valid, err = verifySignature("signing-secret-that-is-long-enough", "{\"ok\":false}", sig, "sha256", stamp)
	if err != nil || valid {
		t.Fatalf("expected tampered body to fail, got valid=%v err=%v", valid, err)
	}
}

func TestSignatureRejectsExpiredTimestamp(t *testing.T) {
	sig, err := signature("signing-secret-that-is-long-enough", "body", "sha512", time.Now().Add(-10*time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	valid, err := verifySignature("signing-secret-that-is-long-enough", "body", sig, "sha512", time.Now().Add(-10*time.Minute).Unix())
	if err != nil || valid {
		t.Fatalf("expired signature must not validate, got %v %v", valid, err)
	}
}

func TestSignatureRequiresSupportedAlgorithmAndStrongSecret(t *testing.T) {
	if _, err := signature("short", "body", "sha256", 0); err == nil {
		t.Fatal("short secret unexpectedly accepted")
	}
	if _, err := signature(strings.Repeat("x", 20), "body", "md5", 0); err == nil {
		t.Fatal("unsupported algorithm unexpectedly accepted")
	}
}

func TestReplayBlocksPrivateAndLoopbackDestinations(t *testing.T) {
	for _, target := range []string{"http://127.0.0.1:8080/hook", "http://192.168.1.1/hook", "http://169.254.169.254/latest/meta-data"} {
		_, err := safeReplay(context.Background(), "POST", target, "{}", nil, time.Second)
		if err == nil || !strings.Contains(err.Error(), "blocked") {
			t.Errorf("target %s was not blocked: %v", target, err)
		}
	}
}

func TestReplayRejectsEmbeddedCredentialsAndNonHttpSchemes(t *testing.T) {
	for _, target := range []string{"http://user:pass@example.com/hook", "file:///etc/passwd", "ftp://example.com/hook"} {
		_, err := safeReplay(context.Background(), "POST", target, "{}", nil, time.Second)
		if err == nil {
			t.Errorf("target %s was accepted", target)
		}
	}
}

func TestAPIKeyScopesAreMappedToActionAndResource(t *testing.T) {
	cases := []struct{ method, path, want string }{{"GET", "/api/v1/projects/p/endpoints", "endpoints:read"}, {"POST", "/api/v1/projects/p/endpoints", "endpoints:write"}, {"GET", "/api/v1/endpoints/e/events/stream", "events:read"}, {"DELETE", "/api/v1/endpoints/e/events", "events:write"}, {"POST", "/api/v1/events/3/replay", "replay:write"}, {"POST", "/api/v1/request/send", "replay:write"}, {"GET", "/api/v1/workspaces", ""}}
	for _, item := range cases {
		if got := requiredAPIScope(item.method, item.path); got != item.want {
			t.Errorf("%s %s: got scope %q want %q", item.method, item.path, got, item.want)
		}
	}
}

func TestRateLimitRejectsRequestsAboveConfiguredCount(t *testing.T) {
	h := rateLimit(1, time.Minute, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	first := httptest.NewRecorder()
	h.ServeHTTP(first, httptest.NewRequest("GET", "/x", nil))
	second := httptest.NewRecorder()
	h.ServeHTTP(second, httptest.NewRequest("GET", "/x", nil))
	if first.Code != 204 || second.Code != http.StatusTooManyRequests {
		t.Fatalf("unexpected rate-limit statuses: %d %d", first.Code, second.Code)
	}
}

func TestCORSOnlyAllowsConfiguredOrigin(t *testing.T) {
	h := cors("https://allowed.example", http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	bad := httptest.NewRecorder()
	h.ServeHTTP(bad, httptest.NewRequest("OPTIONS", "/api", nil))
	goodRequest := httptest.NewRequest("OPTIONS", "/api", nil)
	goodRequest.Header.Set("Origin", "https://allowed.example")
	good := httptest.NewRecorder()
	h.ServeHTTP(good, goodRequest)
	if good.Header().Get("Access-Control-Allow-Origin") != "https://allowed.example" || bad.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("CORS origin allowlist behaved unexpectedly")
	}
}
