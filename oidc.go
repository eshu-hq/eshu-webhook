// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	// googleJWKSURL is Google's published OAuth2/OIDC JSON Web Key Set used
	// to verify Google-signed Pub/Sub push ID tokens.
	googleJWKSURL = "https://www.googleapis.com/oauth2/v3/certs"

	defaultJWKSFetchTimeout    = 10 * time.Second
	defaultJWKSCacheTTL        = 5 * time.Minute
	maxJWKSCacheTTL            = 24 * time.Hour
	defaultJWKSRefreshCooldown = 30 * time.Second
	maxJWKSBodyBytes           = int64(1 << 20)
	maxOIDCTokenBytes          = 16 << 10
	minRSAModulusBits          = 2048
)

var (
	// ErrOIDCMalformedToken reports a syntactically invalid or missing JWT or required claim.
	ErrOIDCMalformedToken = errors.New("oidc: malformed token")
	// ErrOIDCUnsupportedAlg reports an unsupported or unsafe JWT signing algorithm.
	ErrOIDCUnsupportedAlg = errors.New("oidc: unsupported signing algorithm")
	// ErrOIDCUnknownKeyID reports a JWT whose kid is absent from the JWKS.
	ErrOIDCUnknownKeyID = errors.New("oidc: unknown key id")
	// ErrOIDCInvalidSignature reports a JWT signature that failed cryptographic verification.
	ErrOIDCInvalidSignature = errors.New("oidc: invalid token signature")
	// ErrOIDCInvalidIssuer reports an untrusted JWT issuer claim.
	ErrOIDCInvalidIssuer = errors.New("oidc: invalid token issuer")
	// ErrOIDCInvalidAudience reports a JWT aud claim that does not match the configured audience.
	ErrOIDCInvalidAudience = errors.New("oidc: invalid token audience")
	// ErrOIDCTokenExpired reports an expired JWT.
	ErrOIDCTokenExpired = errors.New("oidc: token expired")
	// ErrOIDCTokenNotYetValid reports a JWT whose nbf claim is in the future.
	ErrOIDCTokenNotYetValid = errors.New("oidc: token not yet valid")
	// ErrOIDCUnverifiedEmail reports a JWT whose email_verified claim is not boolean true.
	ErrOIDCUnverifiedEmail = errors.New("oidc: email claim is not verified")
	// ErrOIDCDisallowedEmail reports a JWT whose email claim does not match the allowlisted service account.
	ErrOIDCDisallowedEmail = errors.New("oidc: service account email is not allowed")
	// ErrOIDCJWKSFetch reports a failure fetching or parsing the JWKS document.
	ErrOIDCJWKSFetch = errors.New("oidc: failed to fetch JWKS")
)

// googleOIDCIssuers is the closed set of issuer values Google mints
// service-account-signed OIDC ID tokens under.
var googleOIDCIssuers = map[string]bool{
	"accounts.google.com":         true,
	"https://accounts.google.com": true,
}

// GCPPushOIDCClaims holds the verified claims extracted from a Google-signed
// Pub/Sub push OIDC ID token.
type GCPPushOIDCClaims struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
}

// GCPPushOIDCVerifier verifies a raw Pub/Sub push OIDC ID token against an
// expected audience and returns the verified claims. Implementations MUST
// verify cryptographic signature, issuer, audience, and expiry before
// returning claims.
type GCPPushOIDCVerifier interface {
	Verify(ctx context.Context, rawToken string, audience string) (GCPPushOIDCClaims, error)
}

// JWKSVerifierConfig configures a stdlib JWKS-backed OIDC ID token verifier.
type JWKSVerifierConfig struct {
	JWKSURL         string
	HTTPClient      *http.Client
	Now             func() time.Time
	CacheTTL        time.Duration
	RefreshCooldown time.Duration
	AllowedIssuers  map[string]bool
}

type jwkPublicKey struct {
	alg   string
	rsa   *rsa.PublicKey
	ecdsa *ecdsa.PublicKey
}

// JWKSVerifier verifies RS256 and ES256 OIDC ID tokens against a cached JWKS
// endpoint using only the Go standard library.
type JWKSVerifier struct {
	jwksURL         string
	client          *http.Client
	now             func() time.Time
	cacheTTL        time.Duration
	refreshCooldown time.Duration
	issuers         map[string]bool

	refreshMu sync.Mutex
	mu        sync.RWMutex
	keys      map[string]jwkPublicKey
	expiresAt time.Time
	lastFetch time.Time
}

// NewGoogleOIDCVerifier builds the production Pub/Sub push OIDC verifier
// backed by Google's published OAuth2/OIDC JWKS endpoint.
func NewGoogleOIDCVerifier() (*JWKSVerifier, error) {
	return NewJWKSVerifier(JWKSVerifierConfig{JWKSURL: googleJWKSURL})
}

// NewJWKSVerifier constructs a JWKS-backed OIDC verifier. An empty JWKSURL
// defaults to Google's published certs endpoint; custom http:// URLs are
// restricted to loopback hosts for hermetic tests.
func NewJWKSVerifier(cfg JWKSVerifierConfig) (*JWKSVerifier, error) {
	jwksURL, err := validateJWKSURL(cfg.JWKSURL)
	if err != nil {
		return nil, err
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultJWKSFetchTimeout}
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultJWKSCacheTTL
	}
	cooldown := cfg.RefreshCooldown
	if cooldown <= 0 {
		cooldown = defaultJWKSRefreshCooldown
	}
	issuers := make(map[string]bool)
	srcIssuers := cfg.AllowedIssuers
	if len(srcIssuers) == 0 {
		srcIssuers = googleOIDCIssuers
	}
	for k, v := range srcIssuers {
		if v {
			issuers[k] = true
		}
	}
	return &JWKSVerifier{
		jwksURL:         jwksURL,
		client:          client,
		now:             nowFn,
		cacheTTL:        cacheTTL,
		refreshCooldown: cooldown,
		issuers:         issuers,
	}, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Typ string `json:"typ"`
}

type rawOIDCClaims struct {
	Iss           string `json:"iss"`
	Aud           any    `json:"aud"`
	Exp           any    `json:"exp"`
	Nbf           any    `json:"nbf"`
	Sub           string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"`
}

// Verify checks rawToken's format, header algorithm/kid, JWKS signature,
// expiry, issuer, and expected audience, returning the verified identity claims.
func (v *JWKSVerifier) Verify(ctx context.Context, rawToken string, audience string) (GCPPushOIDCClaims, error) {
	rawToken = strings.TrimSpace(rawToken)
	audience = strings.TrimSpace(audience)
	if rawToken == "" || len(rawToken) > maxOIDCTokenBytes || audience == "" {
		return GCPPushOIDCClaims{}, ErrOIDCMalformedToken
	}

	parts := strings.Split(rawToken, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return GCPPushOIDCClaims{}, ErrOIDCMalformedToken
	}

	hdr, err := decodeJWTHeader(parts[0])
	if err != nil {
		return GCPPushOIDCClaims{}, err
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return GCPPushOIDCClaims{}, fmt.Errorf("%w: decode payload", ErrOIDCMalformedToken)
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return GCPPushOIDCClaims{}, fmt.Errorf("%w: decode signature", ErrOIDCMalformedToken)
	}

	key, err := v.lookupKey(ctx, hdr.Kid)
	if err != nil {
		return GCPPushOIDCClaims{}, err
	}
	if err := verifyJWSSignature(key, hdr.Alg, parts[0]+"."+parts[1], sigBytes); err != nil {
		return GCPPushOIDCClaims{}, err
	}

	return parseAndValidateOIDCClaims(payloadBytes, audience, v.now().UTC(), v.issuers)
}

func decodeJWTHeader(encoded string) (jwtHeader, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return jwtHeader{}, fmt.Errorf("%w: decode header", ErrOIDCMalformedToken)
	}
	var hdr jwtHeader
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return jwtHeader{}, fmt.Errorf("%w: parse header", ErrOIDCMalformedToken)
	}
	if hdr.Typ != "" && !strings.EqualFold(hdr.Typ, "JWT") {
		return jwtHeader{}, fmt.Errorf("%w: unexpected typ", ErrOIDCMalformedToken)
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" {
		return jwtHeader{}, ErrOIDCUnsupportedAlg
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return jwtHeader{}, fmt.Errorf("%w: missing kid", ErrOIDCMalformedToken)
	}
	return hdr, nil
}

func verifyJWSSignature(key jwkPublicKey, alg string, signingInput string, sig []byte) error {
	if key.alg != "" && key.alg != alg {
		return ErrOIDCUnsupportedAlg
	}
	digest := sha256.Sum256([]byte(signingInput))
	switch alg {
	case "RS256":
		if key.rsa == nil {
			return ErrOIDCInvalidSignature
		}
		if err := rsa.VerifyPKCS1v15(key.rsa, crypto.SHA256, digest[:], sig); err != nil {
			return ErrOIDCInvalidSignature
		}
		return nil
	case "ES256":
		if key.ecdsa == nil || key.ecdsa.Curve != elliptic.P256() || len(sig) != 64 {
			return ErrOIDCInvalidSignature
		}
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if r.Sign() <= 0 || s.Sign() <= 0 || !ecdsa.Verify(key.ecdsa, digest[:], r, s) {
			return ErrOIDCInvalidSignature
		}
		return nil
	default:
		return ErrOIDCUnsupportedAlg
	}
}

func parseAndValidateOIDCClaims(
	payloadBytes []byte,
	audience string,
	now time.Time,
	issuers map[string]bool,
) (GCPPushOIDCClaims, error) {
	dec := json.NewDecoder(bytes.NewReader(payloadBytes))
	dec.UseNumber()
	var raw rawOIDCClaims
	if err := dec.Decode(&raw); err != nil {
		return GCPPushOIDCClaims{}, fmt.Errorf("%w: parse claims", ErrOIDCMalformedToken)
	}
	if !issuers[raw.Iss] {
		return GCPPushOIDCClaims{}, ErrOIDCInvalidIssuer
	}
	if !audienceMatches(raw.Aud, audience) {
		return GCPPushOIDCClaims{}, ErrOIDCInvalidAudience
	}
	expTime, ok := parseNumericDate(raw.Exp)
	if !ok {
		return GCPPushOIDCClaims{}, fmt.Errorf("%w: missing or invalid exp", ErrOIDCMalformedToken)
	}
	if !now.Before(expTime) {
		return GCPPushOIDCClaims{}, ErrOIDCTokenExpired
	}
	if raw.Nbf != nil {
		nbfTime, ok := parseNumericDate(raw.Nbf)
		if !ok {
			return GCPPushOIDCClaims{}, fmt.Errorf("%w: invalid nbf", ErrOIDCMalformedToken)
		}
		if now.Before(nbfTime) {
			return GCPPushOIDCClaims{}, ErrOIDCTokenNotYetValid
		}
	}
	emailVerified, _ := raw.EmailVerified.(bool)
	return GCPPushOIDCClaims{
		Issuer:        raw.Iss,
		Subject:       strings.TrimSpace(raw.Sub),
		Email:         strings.TrimSpace(raw.Email),
		EmailVerified: emailVerified,
	}, nil
}

func audienceMatches(audClaim any, expected string) bool {
	switch v := audClaim.(type) {
	case string:
		return v == expected
	case []any:
		matched := false
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return false
			}
			if s == expected {
				matched = true
			}
		}
		return matched
	default:
		return false
	}
}

func parseNumericDate(value any) (time.Time, bool) {
	num, ok := value.(json.Number)
	if !ok {
		return time.Time{}, false
	}
	f, err := num.Float64()
	if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 || f > 1e13 {
		return time.Time{}, false
	}
	sec := int64(f)
	nsec := int64((f - float64(sec)) * float64(time.Second))
	return time.Unix(sec, nsec).UTC(), true
}

// verifyGCPPushOIDC fails closed unless verifier, audience, allowedSA, and
// token are all non-empty, the token verifies against audience/issuer/expiry/
// signature, email_verified is true, and email matches allowedSA.
func verifyGCPPushOIDC(
	ctx context.Context,
	token string,
	verifier GCPPushOIDCVerifier,
	audience string,
	allowedSA string,
) error {
	audience = strings.TrimSpace(audience)
	allowedSA = strings.TrimSpace(allowedSA)
	token = strings.TrimSpace(token)
	if verifier == nil || audience == "" || allowedSA == "" || token == "" {
		return ErrOIDCMalformedToken
	}
	claims, err := verifier.Verify(ctx, token, audience)
	if err != nil {
		return err
	}
	if !claims.EmailVerified {
		return ErrOIDCUnverifiedEmail
	}
	if !strings.EqualFold(strings.TrimSpace(claims.Email), allowedSA) {
		return ErrOIDCDisallowedEmail
	}
	return nil
}
