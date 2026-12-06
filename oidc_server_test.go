// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type stubOIDCVerifier struct {
	calls atomic.Int64
	fn    func(ctx context.Context, rawToken, audience string) (GCPPushOIDCClaims, error)
}

func (s *stubOIDCVerifier) Verify(ctx context.Context, rawToken, audience string) (GCPPushOIDCClaims, error) {
	s.calls.Add(1)
	return s.fn(ctx, rawToken, audience)
}

func serveGCPWithOIDC(t *testing.T, mutate func(*Config), verifier GCPPushOIDCVerifier) (*Server, *stubCore, *bytes.Buffer) {
	t.Helper()
	cfg := testConfig()
	cfg.GCPFreshnessOIDCAudience = testOIDCAudience
	cfg.GCPFreshnessOIDCAllowedSA = testOIDCAllowedSA
	if mutate != nil {
		mutate(&cfg)
	}
	srv, stub := serveMux(t, cfg)
	if verifier != nil {
		srv.WithGCPPushOIDCVerifier(verifier)
	}
	logs := &bytes.Buffer{}
	srv.WithLogger(slog.New(slog.NewJSONHandler(logs, nil)))
	return srv, stub, logs
}

func TestServerGCPFreshnessOIDCAcceptsValidToken(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-srv-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, stub, logs := serveGCPWithOIDC(t, nil, verifier)
	mux := srv.Mux()
	tok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-srv-1", "typ": "JWT"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey,
	)

	req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		bytes.NewReader(readGCPFixture(t, "asset_change.push.json")))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (body %s)", rec.Code, rec.Body.String())
	}
	if len(stub.submitted) != 1 || stub.submitted[0].route != IntakeRoutes["gcp"] {
		t.Fatalf("submissions = %+v, want 1 gcp intake submission", stub.submitted)
	}

	var want, got GCPIntakeRequest
	if err := json.Unmarshal(readGCPFixture(t, "asset_change.want.json"), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stub.submitted[0].body, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("submitted = %+v, want %+v", got, want)
	}

	// Welcome message via OIDC acknowledges 202 ignored without calling intake.
	welcomeReq := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		bytes.NewReader(readGCPFixture(t, "welcome.push.json")))
	welcomeReq.Header.Set("Authorization", "Bearer "+tok)
	welcomeRec := httptest.NewRecorder()
	mux.ServeHTTP(welcomeRec, welcomeReq)
	if welcomeRec.Code != http.StatusAccepted {
		t.Fatalf("welcome status = %d, want 202", welcomeRec.Code)
	}
	if len(stub.submitted) != 1 {
		t.Fatalf("submissions after welcome = %d, want 1", len(stub.submitted))
	}

	// Check metrics and closed auth_path log attribute.
	metricsRec := httptest.NewRecorder()
	mux.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	metricsBody := metricsRec.Body.String()
	for _, wantSeries := range []string{
		`eshu_webhook_requests_total{provider="gcp",outcome="accepted",reason="accepted"} 1`,
		`eshu_webhook_requests_total{provider="gcp",outcome="ignored",reason="welcome_message"} 1`,
	} {
		if !strings.Contains(metricsBody, wantSeries+"\n") {
			t.Fatalf("/metrics missing %q:\n%s", wantSeries, metricsBody)
		}
	}
	if !strings.Contains(logs.String(), `"auth_path":"oidc"`) {
		t.Fatalf("logs missing auth_path=oidc:\n%s", logs.String())
	}
}

func TestServerGCPFreshnessOIDCRejectsInvalidTokens(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-srv-1")
	otherKey, _ := generateRSAJWK(t, "kid-other")
	jwks := newTestJWKSFixture(t, jwk)

	cases := []struct {
		name   string
		header string
	}{
		{
			name:   "missing header",
			header: "",
		},
		{
			name:   "wrong audience",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, defaultOIDCClaims(baseNow, "https://wrong.example.test/webhook", testOIDCAllowedSA), rsaKey),
		},
		{
			name: "expired token",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, func() map[string]any {
				c := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
				c["exp"] = baseNow.Add(-1 * time.Second).Unix()
				return c
			}(), rsaKey),
		},
		{
			name: "wrong issuer",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, func() map[string]any {
				c := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
				c["iss"] = "https://attacker.example.test"
				return c
			}(), rsaKey),
		},
		{
			name:   "invalid signature",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA), otherKey),
		},
		{
			name:   "unknown kid",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-unknown"}, defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA), otherKey),
		},
		{
			name:   "wrong service account email",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, defaultOIDCClaims(baseNow, testOIDCAudience, "rogue@other.iam.gserviceaccount.com"), rsaKey),
		},
		{
			name: "unverified email",
			header: "Bearer " + signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-srv-1"}, func() map[string]any {
				c := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
				c["email_verified"] = false
				return c
			}(), rsaKey),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
				JWKSURL:    jwks.server.URL,
				HTTPClient: jwks.server.Client(),
				Now:        newFakeClock(baseNow).Now,
			})
			if err != nil {
				t.Fatal(err)
			}
			srv, stub, logs := serveGCPWithOIDC(t, nil, verifier)
			mux := srv.Mux()
			req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
				bytes.NewReader(readGCPFixture(t, "asset_change.push.json")))
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401 (body %s)", rec.Code, rec.Body.String())
			}
			if len(stub.submitted) != 0 {
				t.Fatalf("submissions = %d, want 0", len(stub.submitted))
			}

			metricsRec := httptest.NewRecorder()
			mux.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if !strings.Contains(metricsRec.Body.String(), `eshu_webhook_requests_total{provider="gcp",outcome="rejected",reason="bad_oidc_token"} 1`) {
				t.Fatalf("metrics missing bad_oidc_token:\n%s", metricsRec.Body.String())
			}
			if !strings.Contains(logs.String(), `"auth_path":"none"`) {
				t.Fatalf("logs missing auth_path=none:\n%s", logs.String())
			}
		})
	}
}

func TestServerGCPFreshnessSharedTokenAndOIDCInteraction(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-dual-1")
	jwks := newTestJWKSFixture(t, jwk)
	realVerifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Shared token matches -> OIDC verifier is never consulted.
	stubVerifier := &stubOIDCVerifier{
		fn: func(context.Context, string, string) (GCPPushOIDCClaims, error) {
			return GCPPushOIDCClaims{}, errors.New("oidc verifier must not be called for valid shared token")
		},
	}
	srv, stub, logs := serveGCPWithOIDC(t, func(cfg *Config) {
		cfg.GCPFreshnessToken = "shared-gcp-secret"
	}, stubVerifier)

	payload := readGCPFixture(t, "asset_change.push.json")
	reqBearer := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
	reqBearer.Header.Set("Authorization", "Bearer shared-gcp-secret")
	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, reqBearer)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("shared bearer status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}

	reqHeader := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
	reqHeader.Header.Set("X-Eshu-GCP-Freshness-Token", "shared-gcp-secret")
	rec = httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, reqHeader)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("shared header status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}
	if stubVerifier.calls.Load() != 0 {
		t.Fatalf("oidc verifier calls = %d, want 0 when shared token matched", stubVerifier.calls.Load())
	}
	if len(stub.submitted) != 2 {
		t.Fatalf("submissions = %d, want 2", len(stub.submitted))
	}
	if !strings.Contains(logs.String(), `"auth_path":"shared_token"`) {
		t.Fatalf("logs missing auth_path=shared_token:\n%s", logs.String())
	}

	// 2. With both configured, valid OIDC token authenticates when shared token does not match.
	srvDual, stubDual, logsDual := serveGCPWithOIDC(t, func(cfg *Config) {
		cfg.GCPFreshnessToken = "shared-gcp-secret"
	}, realVerifier)
	oidcTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-dual-1"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey,
	)
	reqOIDC := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
	reqOIDC.Header.Set("Authorization", "Bearer "+oidcTok)
	rec = httptest.NewRecorder()
	srvDual.Mux().ServeHTTP(rec, reqOIDC)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("dual OIDC status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}
	if len(stubDual.submitted) != 1 {
		t.Fatalf("dual submissions = %d, want 1", len(stubDual.submitted))
	}
	if !strings.Contains(logsDual.String(), `"auth_path":"oidc"`) {
		t.Fatalf("dual logs missing auth_path=oidc:\n%s", logsDual.String())
	}

	// 3. Invalid static token with both configured fails 401 with bad_token; invalid JWT fails 401 with bad_oidc_token.
	reqBadStatic := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
	reqBadStatic.Header.Set("Authorization", "Bearer wrong-static")
	rec = httptest.NewRecorder()
	srvDual.Mux().ServeHTTP(rec, reqBadStatic)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad static status = %d, want 401", rec.Code)
	}
	reqBadJWT := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
	reqBadJWT.Header.Set("Authorization", "Bearer "+oidcTok+"tamper")
	rec = httptest.NewRecorder()
	srvDual.Mux().ServeHTTP(rec, reqBadJWT)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("bad jwt status = %d, want 401", rec.Code)
	}

	metricsRec := httptest.NewRecorder()
	srvDual.Mux().ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	m := metricsRec.Body.String()
	for _, wantSeries := range []string{
		`eshu_webhook_requests_total{provider="gcp",outcome="accepted",reason="accepted"} 1`,
		`eshu_webhook_requests_total{provider="gcp",outcome="rejected",reason="bad_token"} 1`,
		`eshu_webhook_requests_total{provider="gcp",outcome="rejected",reason="bad_oidc_token"} 1`,
	} {
		if !strings.Contains(m, wantSeries+"\n") {
			t.Fatalf("/metrics missing %q:\n%s", wantSeries, m)
		}
	}
}

func TestServerGCPFreshnessRejectsWhenNeitherAuthConfigured(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	srv, stub := serveMux(t, cfg)
	req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		bytes.NewReader(readGCPFixture(t, "asset_change.push.json")))
	req.Header.Set("Authorization", "Bearer anything")
	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
	if len(stub.submitted) != 0 {
		t.Fatalf("submissions = %d, want 0", len(stub.submitted))
	}
}

func TestServerGCPFreshnessOversizeBodySkipsOIDCVerifier(t *testing.T) {
	t.Parallel()

	stubVerifier := &stubOIDCVerifier{
		fn: func(context.Context, string, string) (GCPPushOIDCClaims, error) {
			return GCPPushOIDCClaims{}, errors.New("should not run for oversized body")
		},
	}
	srv, _, logs := serveGCPWithOIDC(t, func(cfg *Config) {
		cfg.MaxRequestBodyBytes = 64
	}, stubVerifier)
	_ = logs

	req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		strings.NewReader(strings.Repeat("x", 65)))
	req.Header.Set("Authorization", "Bearer a.b.c")
	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, req)

	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", rec.Code)
	}
	if stubVerifier.calls.Load() != 0 {
		t.Fatalf("oidc verifier calls = %d, want 0 on oversized body", stubVerifier.calls.Load())
	}
}

func TestTelemetryGCPFreshnessOIDCNeverLogsTokensOrClaims(t *testing.T) {
	t.Parallel()

	const sharedSecret = "SECRET-GCP-SHARED-991a"
	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-leak-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, _, logs := serveGCPWithOIDC(t, func(cfg *Config) {
		cfg.GCPFreshnessToken = sharedSecret
	}, verifier)
	mux := srv.Mux()

	validJWT := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-leak-1"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey,
	)
	expiredClaims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
	expiredClaims["exp"] = baseNow.Add(-5 * time.Second).Unix()
	expiredJWT := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-leak-1"}, expiredClaims, rsaKey)
	wrongSAClaims := defaultOIDCClaims(baseNow, testOIDCAudience, "rogue-sa@other.iam.gserviceaccount.com")
	wrongSAJWT := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-leak-1"}, wrongSAClaims, rsaKey)

	payload := readGCPFixture(t, "asset_change.push.json")
	for _, hdr := range []struct {
		name string
		val  string
	}{
		{"Authorization", "Bearer " + validJWT},
		{"Authorization", "Bearer " + expiredJWT},
		{"Authorization", "Bearer " + wrongSAJWT},
		{"Authorization", "Bearer " + sharedSecret},
		{"X-Eshu-GCP-Freshness-Token", sharedSecret},
		{"Authorization", "Bearer wrong-opaque-token"},
	} {
		req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", bytes.NewReader(payload))
		req.Header.Set(hdr.name, hdr.val)
		mux.ServeHTTP(httptest.NewRecorder(), req)
	}

	metricsRec := httptest.NewRecorder()
	mux.ServeHTTP(metricsRec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	haystack := logs.String() + "\n" + metricsRec.Body.String()

	forbidden := []string{
		validJWT,
		expiredJWT,
		wrongSAJWT,
		strings.Split(validJWT, ".")[1],
		strings.Split(validJWT, ".")[2],
		sharedSecret,
		"wrong-opaque-token",
		testOIDCAllowedSA,
		"rogue-sa@other.iam.gserviceaccount.com",
		testOIDCAudience,
		"10.0.0.5",
	}
	for _, item := range forbidden {
		if strings.Contains(haystack, item) {
			t.Fatalf("telemetry leaked %q:\n%s", item, haystack)
		}
	}
}

func TestNewServerWiresGoogleOIDCVerifierFromConfig(t *testing.T) {
	t.Parallel()

	env := map[string]string{
		"ESHU_WEBHOOK_INTAKE_URL":            "http://127.0.0.1:1",
		"ESHU_WEBHOOK_INTAKE_TOKEN":          "test-token",
		"ESHU_GCP_FRESHNESS_OIDC_AUDIENCE":   testOIDCAudience,
		"ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA": testOIDCAllowedSA,
	}
	cfg, err := LoadConfig(func(k string) string { return env[k] })
	if err != nil {
		t.Fatalf("LoadConfig(oidc) error = %v", err)
	}
	srv, err := NewServer(cfg, nil)
	if err != nil {
		t.Fatalf("NewServer(oidc) error = %v", err)
	}
	jwks, ok := srv.oidcVerifier.(*JWKSVerifier)
	if !ok || jwks == nil {
		t.Fatalf("NewServer(oidc) oidcVerifier = %T (%v), want *JWKSVerifier", srv.oidcVerifier, srv.oidcVerifier)
	}
	if jwks.jwksURL != googleJWKSURL || jwks.client == nil || jwks.client.Timeout != defaultJWKSFetchTimeout {
		t.Fatalf("default verifier = (url=%q client=%+v), want (%q timeout=%v)",
			jwks.jwksURL, jwks.client, googleJWKSURL, defaultJWKSFetchTimeout)
	}
	hsTok := signJWTWithHeader(t,
		map[string]any{"alg": "HS256", "kid": "kid-1"},
		defaultOIDCClaims(time.Now().UTC(), testOIDCAudience, testOIDCAllowedSA),
		[]byte("secret"),
	)
	req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness", nil)
	req.Header.Set("Authorization", "Bearer "+hsTok)
	if _, reason, err := srv.authenticateGCPFreshness(req); !errors.Is(err, ErrOIDCUnsupportedAlg) || reason != reasonBadOIDCToken {
		t.Fatalf("authenticateGCPFreshness(default verifier) = (%q, %v), want (%q, ErrOIDCUnsupportedAlg)",
			reason, err, reasonBadOIDCToken)
	}

	srvDisabled, err := NewServerWithClient(testConfig(), nil)
	if err != nil {
		t.Fatalf("NewServerWithClient(disabled) error = %v", err)
	}
	if srvDisabled.oidcVerifier != nil {
		t.Fatalf("NewServerWithClient(disabled) oidcVerifier = %T, want nil", srvDisabled.oidcVerifier)
	}
	reqDisabled := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		bytes.NewReader(readGCPFixture(t, "asset_change.push.json")))
	reqDisabled.Header.Set("Authorization", "Bearer "+hsTok)
	rec := httptest.NewRecorder()
	srvDisabled.Mux().ServeHTTP(rec, reqDisabled)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("disabled OIDC status = %d, want 401", rec.Code)
	}
}
