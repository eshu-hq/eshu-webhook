// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock(t time.Time) *fakeClock {
	return &fakeClock{now: t.UTC()}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type testJWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`
	Alg string `json:"alg,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type testJWKSFixture struct {
	mu           sync.Mutex
	keys         []testJWK
	status       int
	rawBody      string
	cacheControl string
	hits         atomic.Int64
	server       *httptest.Server
}

func newTestJWKSFixture(t *testing.T, keys ...testJWK) *testJWKSFixture {
	t.Helper()
	f := &testJWKSFixture{
		keys:   keys,
		status: http.StatusOK,
	}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		f.hits.Add(1)
		f.mu.Lock()
		status := f.status
		rawBody := f.rawBody
		cc := f.cacheControl
		keysCopy := append([]testJWK(nil), f.keys...)
		f.mu.Unlock()

		if cc != "" {
			w.Header().Set("Cache-Control", cc)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if rawBody != "" {
			_, _ = w.Write([]byte(rawBody))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keysCopy})
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *testJWKSFixture) setKeys(keys ...testJWK) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.keys = keys
}

func (f *testJWKSFixture) setResponse(status int, rawBody string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = status
	f.rawBody = rawBody
}

func generateRSAJWK(t *testing.T, kid string) (*rsa.PrivateKey, testJWK) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	eBytes := big.NewInt(int64(priv.E)).Bytes()
	return priv, testJWK{
		Kty: "RSA",
		Use: "sig",
		Kid: kid,
		Alg: "RS256",
		N:   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
		E:   base64.RawURLEncoding.EncodeToString(eBytes),
	}
}

func generateECP256JWK(t *testing.T, kid string) (*ecdsa.PrivateKey, testJWK) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ec key: %v", err)
	}
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	priv.X.FillBytes(xBytes)
	priv.Y.FillBytes(yBytes)
	return priv, testJWK{
		Kty: "EC",
		Use: "sig",
		Kid: kid,
		Alg: "ES256",
		Crv: "P-256",
		X:   base64.RawURLEncoding.EncodeToString(xBytes),
		Y:   base64.RawURLEncoding.EncodeToString(yBytes),
	}
}

func signJWTWithHeader(t *testing.T, header map[string]any, claims map[string]any, signer any) string {
	t.Helper()
	hdrJSON, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	claimsJSON, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrJSON) + "." +
		base64.RawURLEncoding.EncodeToString(claimsJSON)
	sum := sha256.Sum256([]byte(signingInput))

	var sig []byte
	switch k := signer.(type) {
	case *rsa.PrivateKey:
		sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
	case *ecdsa.PrivateKey:
		r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		sig = make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
	case []byte:
		mac := hmac.New(sha256.New, k)
		_, _ = mac.Write([]byte(signingInput))
		sig = mac.Sum(nil)
	case nil:
		sig = nil
	default:
		t.Fatalf("unsupported signer %T", signer)
	}
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func defaultOIDCClaims(now time.Time, audience, email string) map[string]any {
	return map[string]any{
		"iss":            "https://accounts.google.com",
		"aud":            audience,
		"sub":            "112233445566778899",
		"email":          email,
		"email_verified": true,
		"iat":            now.Add(-1 * time.Minute).Unix(),
		"exp":            now.Add(10 * time.Minute).Unix(),
	}
}

const (
	testOIDCAudience  = "https://eshu.example.test/webhook/gcp-freshness"
	testOIDCAllowedSA = "push-invoker@example-project.iam.gserviceaccount.com"
)

func TestJWKSVerifierAcceptsValidRS256Token(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := newFakeClock(baseNow)
	rsaKey, jwk := generateRSAJWK(t, "kid-rsa-1")
	jwks := newTestJWKSFixture(t, jwk)

	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	for _, issuer := range []string{"https://accounts.google.com", "accounts.google.com"} {
		claims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
		claims["iss"] = issuer
		tok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1", "typ": "JWT"}, claims, rsaKey)

		got, err := verifier.Verify(t.Context(), tok, testOIDCAudience)
		if err != nil {
			t.Fatalf("Verify(%q) error = %v, want nil", issuer, err)
		}
		if got.Issuer != issuer || got.Email != testOIDCAllowedSA || !got.EmailVerified {
			t.Fatalf("claims = %+v", got)
		}
	}

	claims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
	claims["aud"] = []string{"https://other.example.test", testOIDCAudience}
	claims["nbf"] = baseNow.Add(-5 * time.Second).Unix()
	tok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, claims, rsaKey)
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); err != nil {
		t.Fatalf("Verify(array aud) error = %v, want nil", err)
	}
	if hits := jwks.hits.Load(); hits != 1 {
		t.Fatalf("jwks hits = %d, want 1 (cached)", hits)
	}
}

func TestJWKSVerifierAcceptsValidES256Token(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := newFakeClock(baseNow)
	ecKey, jwk := generateECP256JWK(t, "kid-ec-1")
	jwks := newTestJWKSFixture(t, jwk)

	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}
	tok := signJWTWithHeader(t,
		map[string]any{"alg": "ES256", "kid": "kid-ec-1", "typ": "JWT"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		ecKey,
	)
	got, err := verifier.Verify(t.Context(), tok, testOIDCAudience)
	if err != nil {
		t.Fatalf("Verify(ES256) error = %v, want nil", err)
	}
	if got.Email != testOIDCAllowedSA || !got.EmailVerified {
		t.Fatalf("claims = %+v", got)
	}
}

func TestJWKSVerifierRejectsWrongAudience(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-rsa-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, aud := range []any{
		"https://attacker.example.test/webhook/gcp-freshness",
		testOIDCAudience + "/",
		[]string{"https://other.example.test"},
		[]any{123},
		"",
		42,
	} {
		claims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
		claims["aud"] = aud
		tok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, claims, rsaKey)
		_, err := verifier.Verify(t.Context(), tok, testOIDCAudience)
		if !errors.Is(err, ErrOIDCInvalidAudience) {
			t.Fatalf("Verify(aud=%v) error = %v, want ErrOIDCInvalidAudience", aud, err)
		}
	}
}

func TestJWKSVerifierRejectsExpiredAndPrematureTokens(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := newFakeClock(baseNow)
	rsaKey, jwk := generateRSAJWK(t, "kid-rsa-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-rsa-1"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey,
	)
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); err != nil {
		t.Fatalf("Verify(before exp) error = %v", err)
	}
	clock.Advance(10 * time.Minute)
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); !errors.Is(err, ErrOIDCTokenExpired) {
		t.Fatalf("Verify(at exp) error = %v, want ErrOIDCTokenExpired", err)
	}

	noExp := defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA)
	delete(noExp, "exp")
	tokNoExp := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, noExp, rsaKey)
	if _, err := verifier.Verify(t.Context(), tokNoExp, testOIDCAudience); !errors.Is(err, ErrOIDCMalformedToken) {
		t.Fatalf("Verify(missing exp) error = %v, want ErrOIDCMalformedToken", err)
	}

	futureNBF := defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA)
	futureNBF["nbf"] = clock.Now().Add(2 * time.Minute).Unix()
	tokNBF := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, futureNBF, rsaKey)
	if _, err := verifier.Verify(t.Context(), tokNBF, testOIDCAudience); !errors.Is(err, ErrOIDCTokenNotYetValid) {
		t.Fatalf("Verify(future nbf) error = %v, want ErrOIDCTokenNotYetValid", err)
	}

	badNBF := defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA)
	badNBF["nbf"] = "not-a-number"
	tokBadNBF := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, badNBF, rsaKey)
	if _, err := verifier.Verify(t.Context(), tokBadNBF, testOIDCAudience); !errors.Is(err, ErrOIDCMalformedToken) {
		t.Fatalf("Verify(bad nbf) error = %v, want ErrOIDCMalformedToken", err)
	}
}

func TestJWKSVerifierRejectsWrongIssuer(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-rsa-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	for _, issuer := range []string{
		"",
		"https://attacker.example.test",
		"google.com",
		"https://accounts.google.com.attacker.test",
		"http://accounts.google.com",
	} {
		claims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
		claims["iss"] = issuer
		tok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-rsa-1"}, claims, rsaKey)
		if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); !errors.Is(err, ErrOIDCInvalidIssuer) {
			t.Fatalf("Verify(iss=%q) error = %v, want ErrOIDCInvalidIssuer", issuer, err)
		}
	}
}

func TestVerifyGCPPushOIDCEnforcesPrincipalAndVerification(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	claims := defaultOIDCClaims(baseNow, testOIDCAudience, strings.ToUpper(testOIDCAllowedSA))
	validTok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-1"}, claims, rsaKey)
	if err := verifyGCPPushOIDC(t.Context(), validTok, verifier, testOIDCAudience, testOIDCAllowedSA); err != nil {
		t.Fatalf("verifyGCPPushOIDC(valid) error = %v, want nil", err)
	}

	otherClaims := defaultOIDCClaims(baseNow, testOIDCAudience, "attacker@other-project.iam.gserviceaccount.com")
	otherTok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-1"}, otherClaims, rsaKey)
	if err := verifyGCPPushOIDC(t.Context(), otherTok, verifier, testOIDCAudience, testOIDCAllowedSA); !errors.Is(err, ErrOIDCDisallowedEmail) {
		t.Fatalf("verifyGCPPushOIDC(disallowed email) error = %v, want ErrOIDCDisallowedEmail", err)
	}

	unverifiedClaims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
	unverifiedClaims["email_verified"] = false
	unverifiedTok := signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-1"}, unverifiedClaims, rsaKey)
	if err := verifyGCPPushOIDC(t.Context(), unverifiedTok, verifier, testOIDCAudience, testOIDCAllowedSA); !errors.Is(err, ErrOIDCUnverifiedEmail) {
		t.Fatalf("verifyGCPPushOIDC(email_verified=false) error = %v, want ErrOIDCUnverifiedEmail", err)
	}

	if err := verifyGCPPushOIDC(t.Context(), validTok, nil, testOIDCAudience, testOIDCAllowedSA); err == nil {
		t.Fatal("verifyGCPPushOIDC(nil verifier) = nil, want error")
	}
	if err := verifyGCPPushOIDC(t.Context(), validTok, verifier, "", testOIDCAllowedSA); err == nil {
		t.Fatal("verifyGCPPushOIDC(empty audience) = nil, want error")
	}
	if err := verifyGCPPushOIDC(t.Context(), validTok, verifier, testOIDCAudience, ""); err == nil {
		t.Fatal("verifyGCPPushOIDC(empty allowedSA) = nil, want error")
	}
}
