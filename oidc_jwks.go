// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func validateJWKSURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return googleJWKSURL, nil
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Host == "" {
		return "", fmt.Errorf("invalid JWKS URL %q", trimmed)
	}
	switch parsed.Scheme {
	case "https":
		return trimmed, nil
	case "http":
		host := parsed.Hostname()
		if host == "localhost" || host == "127.0.0.1" || host == "::1" {
			return trimmed, nil
		}
		return "", fmt.Errorf("non-https JWKS URL requires loopback host: %q", trimmed)
	default:
		return "", fmt.Errorf("JWKS URL must use https: %q", trimmed)
	}
}

func (v *JWKSVerifier) lookupKey(ctx context.Context, kid string) (jwkPublicKey, error) {
	now := v.now().UTC()
	v.mu.RLock()
	keys, expiresAt, lastFetch := v.keys, v.expiresAt, v.lastFetch
	v.mu.RUnlock()

	if keys != nil && now.Before(expiresAt) {
		if key, ok := keys[kid]; ok {
			return key, nil
		}
		if !lastFetch.IsZero() && now.Sub(lastFetch) < v.refreshCooldown {
			return jwkPublicKey{}, ErrOIDCUnknownKeyID
		}
	}

	if err := ctx.Err(); err != nil {
		return jwkPublicKey{}, fmt.Errorf("%w: %w", ErrOIDCJWKSFetch, err)
	}

	v.refreshMu.Lock()
	defer v.refreshMu.Unlock()

	now = v.now().UTC()
	v.mu.RLock()
	keys, expiresAt, lastFetch = v.keys, v.expiresAt, v.lastFetch
	v.mu.RUnlock()
	if keys != nil && now.Before(expiresAt) {
		if key, ok := keys[kid]; ok {
			return key, nil
		}
		if !lastFetch.IsZero() && now.Sub(lastFetch) < v.refreshCooldown {
			return jwkPublicKey{}, ErrOIDCUnknownKeyID
		}
	}

	if err := ctx.Err(); err != nil {
		return jwkPublicKey{}, fmt.Errorf("%w: %w", ErrOIDCJWKSFetch, err)
	}

	// Detach from caller cancellation so a disconnecting client cannot abort
	// an in-flight key-rotation refresh and poison the cooldown window; the
	// fetch remains bounded by v.client.Timeout and refreshCooldown.
	fetchedKeys, ttl, err := v.fetchJWKS(context.WithoutCancel(ctx))
	v.mu.Lock()
	if v.keys != nil || err == nil {
		v.lastFetch = now
	}
	if err == nil {
		v.keys = fetchedKeys
		v.expiresAt = now.Add(ttl)
	}
	v.mu.Unlock()
	if err != nil {
		return jwkPublicKey{}, err
	}
	key, ok := fetchedKeys[kid]
	if !ok {
		return jwkPublicKey{}, ErrOIDCUnknownKeyID
	}
	return key, nil
}

type jwkDocument struct {
	Keys []jwkEntry `json:"keys"`
}

type jwkEntry struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func (v *JWKSVerifier) fetchJWKS(ctx context.Context) (map[string]jwkPublicKey, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: build request", ErrOIDCJWKSFetch)
	}
	// #nosec G107, G704 -- jwksURL is validated at verifier construction (https
	// or loopback http for tests, defaulting to Google's pinned OAuth2 certs
	// URL); no request content reaches the URL.
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrOIDCJWKSFetch, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("%w: unexpected status %d", ErrOIDCJWKSFetch, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil || int64(len(body)) > maxJWKSBodyBytes {
		return nil, 0, fmt.Errorf("%w: read response", ErrOIDCJWKSFetch)
	}
	var doc jwkDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, 0, fmt.Errorf("%w: decode JSON", ErrOIDCJWKSFetch)
	}
	keys := make(map[string]jwkPublicKey, len(doc.Keys))
	for _, entry := range doc.Keys {
		pub, ok := parseJWKEntry(entry)
		if ok {
			keys[entry.Kid] = pub
		}
	}
	if len(keys) == 0 {
		return nil, 0, fmt.Errorf("%w: no usable signing keys", ErrOIDCJWKSFetch)
	}
	ttl := v.cacheTTL
	if ccTTL, ok := parseCacheControlMaxAge(resp.Header.Get("Cache-Control")); ok {
		ttl = ccTTL
	}
	return keys, ttl, nil
}

func parseJWKEntry(entry jwkEntry) (jwkPublicKey, bool) {
	if strings.TrimSpace(entry.Kid) == "" {
		return jwkPublicKey{}, false
	}
	if entry.Use != "" && entry.Use != "sig" {
		return jwkPublicKey{}, false
	}
	switch entry.Kty {
	case "RSA":
		if entry.Alg != "" && entry.Alg != "RS256" {
			return jwkPublicKey{}, false
		}
		nBytes, errN := base64.RawURLEncoding.DecodeString(entry.N)
		eBytes, errE := base64.RawURLEncoding.DecodeString(entry.E)
		if errN != nil || errE != nil || len(nBytes) == 0 || len(eBytes) == 0 || len(eBytes) > 4 {
			return jwkPublicKey{}, false
		}
		var e int
		for _, b := range eBytes {
			e = (e << 8) | int(b)
		}
		n := new(big.Int).SetBytes(nBytes)
		if n.BitLen() < minRSAModulusBits || e < 3 || e%2 == 0 {
			return jwkPublicKey{}, false
		}
		return jwkPublicKey{alg: entry.Alg, rsa: &rsa.PublicKey{N: n, E: e}}, true
	case "EC":
		if (entry.Alg != "" && entry.Alg != "ES256") || entry.Crv != "P-256" {
			return jwkPublicKey{}, false
		}
		xBytes, errX := base64.RawURLEncoding.DecodeString(entry.X)
		yBytes, errY := base64.RawURLEncoding.DecodeString(entry.Y)
		if errX != nil || errY != nil || len(xBytes) != 32 || len(yBytes) != 32 {
			return jwkPublicKey{}, false
		}
		uncompressed := make([]byte, 65)
		uncompressed[0] = 0x04
		copy(uncompressed[1:33], xBytes)
		copy(uncompressed[33:65], yBytes)
		if _, err := ecdh.P256().NewPublicKey(uncompressed); err != nil {
			return jwkPublicKey{}, false
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(xBytes),
			Y:     new(big.Int).SetBytes(yBytes),
		}
		return jwkPublicKey{alg: entry.Alg, ecdsa: pub}, true
	default:
		return jwkPublicKey{}, false
	}
}

func parseCacheControlMaxAge(header string) (time.Duration, bool) {
	const maxTTLSeconds = int64(maxJWKSCacheTTL / time.Second)
	var (
		ttl       time.Duration
		hasMaxAge bool
	)
	for _, part := range strings.Split(header, ",") {
		directive := strings.ToLower(strings.TrimSpace(part))
		if directive == "no-store" || directive == "no-cache" {
			return 0, true
		}
		if raw, ok := strings.CutPrefix(directive, "max-age="); ok && !hasMaxAge {
			secs, err := strconv.ParseInt(strings.Trim(raw, `"`), 10, 64)
			if err != nil || secs < 0 {
				continue
			}
			if secs >= maxTTLSeconds {
				ttl = maxJWKSCacheTTL
			} else {
				ttl = time.Duration(secs) * time.Second
			}
			hasMaxAge = true
		}
	}
	return ttl, hasMaxAge
}
