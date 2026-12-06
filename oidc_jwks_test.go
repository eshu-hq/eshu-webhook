// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

func TestJWKSVerifierRejectsInvalidSignatureAndUnknownKeyID(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := newFakeClock(baseNow)
	rsaKey1, jwk1 := generateRSAJWK(t, "kid-1")
	rsaKey2, jwk2 := generateRSAJWK(t, "kid-2")
	ecKey, jwkEC := generateECP256JWK(t, "kid-ec")
	ecOther, _ := generateECP256JWK(t, "kid-ec-other")
	jwks := newTestJWKSFixture(t, jwk1, jwkEC)

	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Signed with rsaKey2, claiming kid-1 -> invalid signature.
	badSigTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		rsaKey2,
	)
	if _, err := verifier.Verify(t.Context(), badSigTok, testOIDCAudience); !errors.Is(err, ErrOIDCInvalidSignature) {
		t.Fatalf("Verify(wrong RSA key) error = %v, want ErrOIDCInvalidSignature", err)
	}

	// Signed with wrong EC key or claiming RS256 against EC key -> rejected.
	badECTok := signJWTWithHeader(t,
		map[string]any{"alg": "ES256", "kid": "kid-ec"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		ecOther,
	)
	if _, err := verifier.Verify(t.Context(), badECTok, testOIDCAudience); !errors.Is(err, ErrOIDCInvalidSignature) {
		t.Fatalf("Verify(wrong EC key) error = %v, want ErrOIDCInvalidSignature", err)
	}
	algMismatchTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-ec"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		rsaKey1,
	)
	if _, err := verifier.Verify(t.Context(), algMismatchTok, testOIDCAudience); !errors.Is(err, ErrOIDCUnsupportedAlg) {
		t.Fatalf("Verify(alg mismatch with JWK) error = %v, want ErrOIDCUnsupportedAlg", err)
	}
	_ = ecKey

	// Tampered payload with valid signature bytes -> invalid signature.
	validTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		rsaKey1,
	)
	parts := strings.Split(validTok, ".")
	tamperedPayload := base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"https://accounts.google.com","aud":"` + testOIDCAudience + `","email":"evil@example.com","email_verified":true,"exp":9999999999}`))
	tamperedTok := parts[0] + "." + tamperedPayload + "." + parts[2]
	if _, err := verifier.Verify(t.Context(), tamperedTok, testOIDCAudience); !errors.Is(err, ErrOIDCInvalidSignature) {
		t.Fatalf("Verify(tampered payload) error = %v, want ErrOIDCInvalidSignature", err)
	}

	// Unknown kid fails closed without extra JWKS fetch within cooldown.
	unknownTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-2"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		rsaKey2,
	)
	if _, err := verifier.Verify(t.Context(), unknownTok, testOIDCAudience); !errors.Is(err, ErrOIDCUnknownKeyID) {
		t.Fatalf("Verify(unknown kid within cooldown) error = %v, want ErrOIDCUnknownKeyID", err)
	}
	if hits := jwks.hits.Load(); hits != 1 {
		t.Fatalf("jwks hits during cooldown = %d, want 1 (throttled)", hits)
	}

	// Rotate key at JWKS, advance past cooldown, and verify rotated kid succeeds.
	jwks.setKeys(jwk1, jwk2)
	clock.Advance(31 * time.Second)
	if _, err := verifier.Verify(t.Context(), unknownTok, testOIDCAudience); err != nil {
		t.Fatalf("Verify(rotated kid after cooldown) error = %v, want nil", err)
	}
	if hits := jwks.hits.Load(); hits != 2 {
		t.Fatalf("jwks hits after rotation = %d, want 2", hits)
	}
}

func TestJWKSVerifierRejectsUnsafeAlgorithmsAndMalformedInputs(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-1")
	jwks := newTestJWKSFixture(t, jwk)
	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:        jwks.server.URL,
		HTTPClient:     jwks.server.Client(),
		Now:            newFakeClock(baseNow).Now,
		AllowedIssuers: map[string]bool{"https://accounts.google.com": true},
	})
	if err != nil {
		t.Fatal(err)
	}

	claims := defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA)
	cases := []struct {
		name  string
		token string
	}{
		{"empty", ""},
		{"two parts", "a.b"},
		{"four parts", "a.b.c.d"},
		{"bad header base64", "!!!.b.c"},
		{"bad header json", base64.RawURLEncoding.EncodeToString([]byte("{")) + ".b.c"},
		{"bad payload base64", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"kid-1"}`)) + ".!!!.c"},
		{"bad sig base64", base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"kid-1"}`)) + "." + base64.RawURLEncoding.EncodeToString([]byte("{}")) + ".!!!"},
		{"alg none", signJWTWithHeader(t, map[string]any{"alg": "none", "kid": "kid-1"}, claims, nil)},
		{"alg HS256", signJWTWithHeader(t, map[string]any{"alg": "HS256", "kid": "kid-1"}, claims, []byte("secret"))},
		{"missing kid", signJWTWithHeader(t, map[string]any{"alg": "RS256"}, claims, rsaKey)},
		{"wrong typ", signJWTWithHeader(t, map[string]any{"alg": "RS256", "kid": "kid-1", "typ": "at+jwt"}, claims, rsaKey)},
		{"oversized", strings.Repeat("a", maxOIDCTokenBytes+1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := verifier.Verify(t.Context(), tc.token, testOIDCAudience); err == nil {
				t.Fatalf("Verify(%s) = nil, want rejection", tc.name)
			}
		})
	}
}

func TestJWKSValidationCacheControlAndConcurrentCalls(t *testing.T) {
	t.Parallel()

	for _, badURL := range []string{
		"http://example.com/certs",
		"ftp://example.com/certs",
		"://bad-url",
	} {
		if _, err := NewJWKSVerifier(JWKSVerifierConfig{JWKSURL: badURL}); err == nil {
			t.Fatalf("NewJWKSVerifier(%q) = nil, want error", badURL)
		}
	}
	if _, err := NewGoogleOIDCVerifier(); err != nil {
		t.Fatalf("NewGoogleOIDCVerifier() error = %v", err)
	}
	if _, err := NewJWKSVerifier(JWKSVerifierConfig{JWKSURL: "https://jwks.example.test/certs"}); err != nil {
		t.Fatalf("NewJWKSVerifier(https) error = %v", err)
	}

	// Verify parseJWKEntry filters invalid/non-signing/weak keys while keeping valid ones.
	weakKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakJWK := testJWK{
		Kty: "RSA", Use: "sig", Kid: "weak-rsa", Alg: "RS256",
		N: base64.RawURLEncoding.EncodeToString(weakKey.N.Bytes()),
		E: base64.RawURLEncoding.EncodeToString(big.NewInt(int64(weakKey.E)).Bytes()),
	}
	rsaKey1, validRSA1 := generateRSAJWK(t, "kid-1")
	jwks := newTestJWKSFixture(t,
		testJWK{Kty: "RSA", Use: "enc", Kid: "enc-key"},
		testJWK{Kty: "RSA", Use: "sig", Kid: ""},
		testJWK{Kty: "RSA", Use: "sig", Kid: "bad-alg", Alg: "RS512"},
		testJWK{Kty: "EC", Use: "sig", Kid: "bad-crv", Crv: "P-384"},
		testJWK{Kty: "EC", Use: "sig", Kid: "off-curve", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(make([]byte, 32)), Y: base64.RawURLEncoding.EncodeToString(make([]byte, 32))},
		testJWK{Kty: "oct", Use: "sig", Kid: "sym"},
		weakJWK,
		validRSA1,
	)

	// Test Cache-Control parsing branches directly.
	if ttl, ok := parseCacheControlMaxAge("no-store"); !ok || ttl != 0 {
		t.Fatalf("parseCacheControlMaxAge(no-store) = (%v, %v)", ttl, ok)
	}
	if ttl, ok := parseCacheControlMaxAge("public, max-age=9999999"); !ok || ttl != maxJWKSCacheTTL {
		t.Fatalf("parseCacheControlMaxAge(clamped) = (%v, %v)", ttl, ok)
	}
	if _, ok := parseCacheControlMaxAge("public, max-age=bad"); ok {
		t.Fatal("parseCacheControlMaxAge(bad) = true, want false")
	}

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	clock := newFakeClock(baseNow)
	jwks.cacheControl = "public, max-age=60"

	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwks.server.URL,
		HTTPClient: jwks.server.Client(),
		Now:        clock.Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	tok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-1"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey1,
	)

	// Failing JWKS status and invalid JSON both fail closed.
	jwks.setResponse(http.StatusServiceUnavailable, "down")
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); !errors.Is(err, ErrOIDCJWKSFetch) {
		t.Fatalf("Verify(jwks 503) error = %v, want ErrOIDCJWKSFetch", err)
	}
	jwks.setResponse(http.StatusOK, "{not-json")
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); !errors.Is(err, ErrOIDCJWKSFetch) {
		t.Fatalf("Verify(jwks bad json) error = %v, want ErrOIDCJWKSFetch", err)
	}
	jwks.setResponse(http.StatusOK, `{"keys":[]}`)
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); !errors.Is(err, ErrOIDCJWKSFetch) {
		t.Fatalf("Verify(jwks empty keys) error = %v, want ErrOIDCJWKSFetch", err)
	}

	// Restore valid JWKS and verify concurrent callers under -race.
	jwks.setResponse(http.StatusOK, "")
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := verifier.Verify(context.Background(), tok, testOIDCAudience)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent Verify error = %v", err)
		}
	}

	// Cache-Control max-age=60 expires cache after 61s and refetches.
	hitsBefore := jwks.hits.Load()
	clock.Advance(61 * time.Second)
	if _, err := verifier.Verify(t.Context(), tok, testOIDCAudience); err != nil {
		t.Fatalf("Verify(after max-age) error = %v", err)
	}
	if jwks.hits.Load() <= hitsBefore {
		t.Fatalf("expected JWKS refetch after max-age expiry: before=%d after=%d", hitsBefore, jwks.hits.Load())
	}

	// Weak/non-signing JWKs must not be admitted to the key cache.
	weakTok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "weak-rsa"},
		defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
		weakKey,
	)
	if _, err := verifier.Verify(t.Context(), weakTok, testOIDCAudience); !errors.Is(err, ErrOIDCUnknownKeyID) {
		t.Fatalf("Verify(weak RSA JWK) error = %v, want ErrOIDCUnknownKeyID", err)
	}
}

func TestJWKSVerifierCanceledCallerDoesNotPoisonCooldown(t *testing.T) {
	t.Parallel()

	t.Run("pre-canceled context fails fast without poisoning cooldown", func(t *testing.T) {
		t.Parallel()

		baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		clock := newFakeClock(baseNow)
		rsaKey1, jwk1 := generateRSAJWK(t, "kid-1")
		rsaKey2, jwk2 := generateRSAJWK(t, "kid-2")
		jwks := newTestJWKSFixture(t, jwk1)

		verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
			JWKSURL:    jwks.server.URL,
			HTTPClient: jwks.server.Client(),
			Now:        clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}

		tok1 := signJWTWithHeader(t,
			map[string]any{"alg": "RS256", "kid": "kid-1"},
			defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
			rsaKey1,
		)
		if _, err := verifier.Verify(t.Context(), tok1, testOIDCAudience); err != nil {
			t.Fatalf("Verify(initial kid-1) error = %v", err)
		}

		// Rotate keys and advance past the 30s cooldown while cache is still warm.
		jwks.setKeys(jwk1, jwk2)
		clock.Advance(31 * time.Second)
		tok2 := signJWTWithHeader(t,
			map[string]any{"alg": "RS256", "kid": "kid-2"},
			defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
			rsaKey2,
		)

		canceledCtx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err = verifier.Verify(canceledCtx, tok2, testOIDCAudience)
		if !errors.Is(err, ErrOIDCJWKSFetch) || !errors.Is(err, context.Canceled) {
			t.Fatalf("Verify(canceled caller) error = %v, want ErrOIDCJWKSFetch wrapping context.Canceled", err)
		}
		if hits := jwks.hits.Load(); hits != 1 {
			t.Fatalf("jwks hits after pre-canceled caller = %d, want 1", hits)
		}

		// A live caller immediately after must still refresh and verify kid-2.
		if _, err := verifier.Verify(t.Context(), tok2, testOIDCAudience); err != nil {
			t.Fatalf("Verify(live caller after canceled caller) error = %v, want nil", err)
		}
		if hits := jwks.hits.Load(); hits != 2 {
			t.Fatalf("jwks hits after live rotation refresh = %d, want 2", hits)
		}
	})

	t.Run("mid-flight caller disconnect does not abort rotation refresh", func(t *testing.T) {
		t.Parallel()

		baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
		clock := newFakeClock(baseNow)
		rsaKey1, jwk1 := generateRSAJWK(t, "kid-1")
		rsaKey2, jwk2 := generateRSAJWK(t, "kid-2")

		var hits atomic.Int64
		inFlight := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := hits.Add(1)
			keys := []testJWK{jwk1}
			if n >= 2 {
				close(inFlight)
				select {
				case <-release:
				case <-r.Context().Done():
					return
				}
				keys = []testJWK{jwk1, jwk2}
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		}))
		t.Cleanup(srv.Close)

		verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
			JWKSURL:    srv.URL,
			HTTPClient: srv.Client(),
			Now:        clock.Now,
		})
		if err != nil {
			t.Fatal(err)
		}

		tok1 := signJWTWithHeader(t,
			map[string]any{"alg": "RS256", "kid": "kid-1"},
			defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
			rsaKey1,
		)
		if _, err := verifier.Verify(t.Context(), tok1, testOIDCAudience); err != nil {
			t.Fatalf("Verify(initial kid-1) error = %v", err)
		}

		clock.Advance(31 * time.Second)
		tok2 := signJWTWithHeader(t,
			map[string]any{"alg": "RS256", "kid": "kid-2"},
			defaultOIDCClaims(clock.Now(), testOIDCAudience, testOIDCAllowedSA),
			rsaKey2,
		)

		callerCtx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() {
			_, verifyErr := verifier.Verify(callerCtx, tok2, testOIDCAudience)
			done <- verifyErr
		}()

		<-inFlight
		cancel()
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("Verify(in-flight refresh detached from caller cancel) error = %v, want nil", err)
		}

		// Subsequent live caller must succeed immediately without cooldown poisoning.
		if _, err := verifier.Verify(t.Context(), tok2, testOIDCAudience); err != nil {
			t.Fatalf("Verify(subsequent live caller) error = %v, want nil", err)
		}
		if got := hits.Load(); got != 2 {
			t.Fatalf("jwks hits = %d, want 2", got)
		}
	})
}

func TestParseCacheControlMaxAgeDirectiveOrderAndOverflow(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		header  string
		wantTTL time.Duration
		wantOK  bool
	}{
		{
			name:    "no-store after max-age overrides max-age",
			header:  "public, max-age=3600, no-store",
			wantTTL: 0,
			wantOK:  true,
		},
		{
			name:    "no-cache after max-age overrides max-age",
			header:  "public, max-age=3600, no-cache",
			wantTTL: 0,
			wantOK:  true,
		},
		{
			name:    "uppercase no-store after invalid max-age",
			header:  "max-age=bad, NO-STORE",
			wantTTL: 0,
			wantOK:  true,
		},
		{
			name:    "max int64 seconds clamped without overflow",
			header:  "public, max-age=9223372036854775807",
			wantTTL: maxJWKSCacheTTL,
			wantOK:  true,
		},
		{
			name:    "seconds overflowing time.Duration clamped without wrap",
			header:  "max-age=9223372037",
			wantTTL: maxJWKSCacheTTL,
			wantOK:  true,
		},
		{
			name:    "exact max TTL boundary",
			header:  "max-age=86400",
			wantTTL: maxJWKSCacheTTL,
			wantOK:  true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gotTTL, gotOK := parseCacheControlMaxAge(tc.header)
			if gotOK != tc.wantOK || gotTTL != tc.wantTTL {
				t.Fatalf("parseCacheControlMaxAge(%q) = (%v, %v), want (%v, %v)",
					tc.header, gotTTL, gotOK, tc.wantTTL, tc.wantOK)
			}
		})
	}
}
