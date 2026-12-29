// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseTraceparentValidAndInvalid(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name      string
		raw       string
		wantTrace string
		wantSpan  string
		wantFlags string
	}{
		{
			name:      "sampled",
			raw:       "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
			wantTrace: "4bf92f3577b34da6a3ce929d0e0e4736",
			wantSpan:  "00f067aa0ba902b7",
			wantFlags: "01",
		},
		{
			name:      "unsampled with whitespace",
			raw:       "  00-0123456789abcdef0123456789abcdef-fedcba9876543210-00 \t",
			wantTrace: "0123456789abcdef0123456789abcdef",
			wantSpan:  "fedcba9876543210",
			wantFlags: "00",
		},
	}
	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			got, ok := ParseTraceparent(tc.raw)
			if !ok {
				t.Fatalf("ParseTraceparent(%q) = false, want true", tc.raw)
			}
			if got.TraceID != tc.wantTrace || got.SpanID != tc.wantSpan || got.Flags != tc.wantFlags {
				t.Fatalf("ParseTraceparent(%q) = %+v", tc.raw, got)
			}
			wantHeader := "00-" + tc.wantTrace + "-" + tc.wantSpan + "-" + tc.wantFlags
			if got.Traceparent() != wantHeader {
				t.Fatalf("Traceparent() = %q, want %q", got.Traceparent(), wantHeader)
			}
		})
	}

	invalidCases := []struct {
		name string
		raw  string
	}{
		{"empty", ""},
		{"invalid version ff", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{"unsupported version 01", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{"all-zero trace id", "00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
		{"all-zero span id", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"},
		{"uppercase trace id", "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01"},
		{"uppercase span id", "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067AA0BA902B7-01"},
		{"uppercase flags", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0A"},
		{"non-hex trace id", "00-4bf92f3577b34da6a3ce929d0e0e473g-00f067aa0ba902b7-01"},
		{"wrong delimiter", "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{"trailing field on v00", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra"},
		{"short", "00-4bf92f-00f067-01"},
	}
	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			t.Parallel()
			if got, ok := ParseTraceparent(tc.raw); ok {
				t.Fatalf("ParseTraceparent(%q) = %+v, want false", tc.raw, got)
			}
		})
	}

	if got := (TraceContext{}).Traceparent(); got != "" {
		t.Fatalf("invalid TraceContext.Traceparent() = %q, want empty", got)
	}
	//nolint:staticcheck // deliberately verifies nil-context guard
	if _, ok := TraceContextFromContext(nil); ok {
		t.Fatal("TraceContextFromContext(nil) = true, want false")
	}
	if _, ok := TraceContextFromContext(WithTraceContext(context.Background(), TraceContext{TraceID: "bad"})); ok {
		t.Fatal("TraceContextFromContext(invalid) = true, want false")
	}
}

func TestSanitizeTracestate(t *testing.T) {
	t.Parallel()

	if got := sanitizeTracestate(nil); got != "" {
		t.Fatalf("sanitizeTracestate(nil) = %q, want empty", got)
	}
	if got := sanitizeTracestate([]string{"congo=t61rcWkgMzE", " , rojo=00f067aa0ba902b7, 1tenant@eshu=ok_1"}); got != "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7,1tenant@eshu=ok_1" {
		t.Fatalf("sanitizeTracestate(valid) = %q", got)
	}

	invalid := [][]string{
		{"noequals"},
		{"=val"},
		{"key="},
		{"key=a=b"},
		{"Key=upper"},
		{"1bad=starts-with-digit"},
		{"@sys=empty-tenant"},
		{"tenant@1sys=digit-system"},
		{"tenant@=empty-system"},
		{"bad!key=val"},
		{"key=val\r\nX-Injected: 1"},
		{"key=val\t1"},
		{"key=val\x7f"},
		{"key=" + strings.Repeat("a", 257)},
		{strings.Repeat("a=1,", 33)},
		{"key=" + strings.Repeat("a", 200), "key2=" + strings.Repeat("b", 200), "key3=" + strings.Repeat("c", 200)},
		{strings.Repeat("a=1,", 300)},
	}
	for i, vals := range invalid {
		if got := sanitizeTracestate(vals); got != "" {
			t.Fatalf("case %d: sanitizeTracestate(%q) = %q, want empty", i, vals, got)
		}
	}
	if !isAllZero(make([]byte, 8)) {
		t.Fatal("isAllZero(zeros) = false, want true")
	}
}

func TestTracePropagationInboundValidToCoreIntakeAndLog(t *testing.T) {
	t.Parallel()

	const (
		inboundTrace = "4bf92f3577b34da6a3ce929d0e0e4736"
		inboundSpan  = "00f067aa0ba902b7"
		inboundFlags = "00"
		inboundState = "congo=t61rcWkgMzE,rojo=00f067aa0ba902b7"
	)

	o := newObserved(t, nil)
	req := githubRequest("gh-secret", "push", "d-trace-in", githubPushPayload)
	req.Header.Set(HeaderTraceparent, "00-"+inboundTrace+"-"+inboundSpan+"-"+inboundFlags)
	req.Header.Set(HeaderTracestate, inboundState)

	rec := o.do(req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}

	line := o.logLine()
	loggedTrace, _ := line["trace_id"].(string)
	loggedSpan, _ := line["span_id"].(string)
	if loggedTrace != inboundTrace {
		t.Fatalf("log trace_id = %q, want %q", loggedTrace, inboundTrace)
	}
	if !isNonZeroLowerHex(loggedSpan, spanIDHexLen) || loggedSpan == inboundSpan {
		t.Fatalf("log span_id = %q, want fresh non-zero span id != %q", loggedSpan, inboundSpan)
	}

	if len(o.core.submitted) != 1 {
		t.Fatalf("submissions = %d, want 1", len(o.core.submitted))
	}
	sub := o.core.submitted[0]
	outTC, ok := ParseTraceparent(sub.traceparent)
	if !ok {
		t.Fatalf("outbound traceparent %q is invalid", sub.traceparent)
	}
	if outTC.TraceID != inboundTrace {
		t.Fatalf("outbound trace_id = %q, want %q", outTC.TraceID, inboundTrace)
	}
	if outTC.Flags != inboundFlags {
		t.Fatalf("outbound flags = %q, want %q", outTC.Flags, inboundFlags)
	}
	if outTC.SpanID == inboundSpan || outTC.SpanID == loggedSpan {
		t.Fatalf("outbound child span_id = %q must differ from inbound %q and server %q", outTC.SpanID, inboundSpan, loggedSpan)
	}
	if sub.tracestate != inboundState {
		t.Fatalf("outbound tracestate = %q, want %q", sub.tracestate, inboundState)
	}
}

func TestTracePropagationFreshRootOnMissingOrMalformedTraceparent(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name        string
		traceparent string
	}{
		{"missing", ""},
		{"invalid version ff", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"},
		{"all-zero trace id", "00-00000000000000000000000000000000-00f067aa0ba902b7-01"},
		{"all-zero span id", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01"},
		{"malformed", "not-a-traceparent"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			o := newObserved(t, nil)
			req := githubRequest("gh-secret", "push", "d-root", githubPushPayload)
			if tc.traceparent != "" {
				req.Header.Set(HeaderTraceparent, tc.traceparent)
			}
			// Per W3C Trace Context, tracestate must be dropped when traceparent is missing or invalid.
			req.Header.Set(HeaderTracestate, "stale=must-drop")

			rec := o.do(req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
			}

			line := o.logLine()
			loggedTrace, _ := line["trace_id"].(string)
			loggedSpan, _ := line["span_id"].(string)
			if !isNonZeroLowerHex(loggedTrace, traceIDHexLen) {
				t.Fatalf("log trace_id = %q, want 32-hex non-zero", loggedTrace)
			}
			if !isNonZeroLowerHex(loggedSpan, spanIDHexLen) {
				t.Fatalf("log span_id = %q, want 16-hex non-zero", loggedSpan)
			}

			if len(o.core.submitted) != 1 {
				t.Fatalf("submissions = %d, want 1", len(o.core.submitted))
			}
			sub := o.core.submitted[0]
			outTC, ok := ParseTraceparent(sub.traceparent)
			if !ok {
				t.Fatalf("outbound traceparent %q is invalid", sub.traceparent)
			}
			if outTC.TraceID != loggedTrace {
				t.Fatalf("outbound trace_id = %q, want logged root trace_id %q", outTC.TraceID, loggedTrace)
			}
			if outTC.Flags != defaultTraceFlags {
				t.Fatalf("outbound flags = %q, want %q", outTC.Flags, defaultTraceFlags)
			}
			if outTC.SpanID == loggedSpan {
				t.Fatalf("outbound child span_id = %q must differ from server span_id %q", outTC.SpanID, loggedSpan)
			}
			if sub.tracestate != "" {
				t.Fatalf("outbound tracestate = %q, want empty on fresh root trace", sub.tracestate)
			}
		})
	}
}

func TestIntakeClientSubmitForwardsTraceHeadersAndOmitsWhenAbsent(t *testing.T) {
	t.Parallel()

	var (
		mu         sync.Mutex
		gotHeaders []http.Header
	)
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotHeaders = append(gotHeaders, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"api_version":"v1","trigger_id":"t-trace","status":"pending","decision":"accepted","kind":"push"}`))
	}))
	defer core.Close()

	client, err := NewIntakeClient(core.URL, "tok-abc")
	if err != nil {
		t.Fatal(err)
	}

	parent := TraceContext{
		TraceID:    "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:     "00f067aa0ba902b7",
		Flags:      "01",
		TraceState: "eshu=edge",
	}
	if _, err := client.Submit(WithTraceContext(context.Background(), parent), IntakeRoutes["repository"], RepositoryIntakeRequest{
		APIVersion: APIVersionV1, Provider: "github", DeliveryID: "d1",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Submit(context.Background(), IntakeRoutes["repository"], RepositoryIntakeRequest{
		APIVersion: APIVersionV1, Provider: "github", DeliveryID: "d2",
	}); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(gotHeaders) != 2 {
		t.Fatalf("received %d requests, want 2", len(gotHeaders))
	}

	outTC, ok := ParseTraceparent(gotHeaders[0].Get(HeaderTraceparent))
	if !ok {
		t.Fatalf("first traceparent %q invalid", gotHeaders[0].Get(HeaderTraceparent))
	}
	if outTC.TraceID != parent.TraceID || outTC.Flags != parent.Flags || outTC.SpanID == parent.SpanID {
		t.Fatalf("first outbound trace = %+v, parent = %+v", outTC, parent)
	}
	if got := gotHeaders[0].Get(HeaderTracestate); got != parent.TraceState {
		t.Fatalf("first tracestate = %q, want %q", got, parent.TraceState)
	}

	if got := gotHeaders[1].Get(HeaderTraceparent); got != "" {
		t.Fatalf("second traceparent = %q, want empty without trace context", got)
	}
	if got := gotHeaders[1].Get(HeaderTracestate); got != "" {
		t.Fatalf("second tracestate = %q, want empty without trace context", got)
	}
}

func TestTraceHeadersNeverSentToExternalGoogleJWKS(t *testing.T) {
	t.Parallel()

	baseNow := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	rsaKey, jwk := generateRSAJWK(t, "kid-jwks-trace")

	var (
		mu          sync.Mutex
		jwksHeaders []http.Header
	)
	jwksBody, err := json.Marshal(map[string]any{"keys": []any{jwk}})
	if err != nil {
		t.Fatal(err)
	}
	jwksSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		jwksHeaders = append(jwksHeaders, r.Header.Clone())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksBody)
	}))
	defer jwksSrv.Close()

	verifier, err := NewJWKSVerifier(JWKSVerifierConfig{
		JWKSURL:    jwksSrv.URL,
		HTTPClient: jwksSrv.Client(),
		Now:        newFakeClock(baseNow).Now,
	})
	if err != nil {
		t.Fatal(err)
	}

	srv, stub, _ := serveGCPWithOIDC(t, nil, verifier)
	tok := signJWTWithHeader(t,
		map[string]any{"alg": "RS256", "kid": "kid-jwks-trace", "typ": "JWT"},
		defaultOIDCClaims(baseNow, testOIDCAudience, testOIDCAllowedSA),
		rsaKey,
	)

	const (
		inboundTrace = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		inboundSpan  = "bbbbbbbbbbbbbbbb"
		inboundState = "eshu=internal-only"
	)
	req := httptest.NewRequest(http.MethodPost, "/webhook/gcp-freshness",
		bytes.NewReader(readGCPFixture(t, "asset_change.push.json")))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set(HeaderTraceparent, "00-"+inboundTrace+"-"+inboundSpan+"-01")
	req.Header.Set(HeaderTracestate, inboundState)

	rec := httptest.NewRecorder()
	srv.Mux().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
	}

	mu.Lock()
	defer mu.Unlock()
	if len(jwksHeaders) != 1 {
		t.Fatalf("jwks fetches = %d, want 1", len(jwksHeaders))
	}
	if got := jwksHeaders[0].Get(HeaderTraceparent); got != "" {
		t.Fatalf("external JWKS fetch received Traceparent %q, want empty", got)
	}
	if got := jwksHeaders[0].Get(HeaderTracestate); got != "" {
		t.Fatalf("external JWKS fetch received Tracestate %q, want empty", got)
	}

	if len(stub.submitted) != 1 {
		t.Fatalf("core intake submissions = %d, want 1", len(stub.submitted))
	}
	outTC, ok := ParseTraceparent(stub.submitted[0].traceparent)
	if !ok || outTC.TraceID != inboundTrace || outTC.SpanID == inboundSpan {
		t.Fatalf("core intake traceparent = %q, want child of %s/%s", stub.submitted[0].traceparent, inboundTrace, inboundSpan)
	}
	if stub.submitted[0].tracestate != inboundState {
		t.Fatalf("core intake tracestate = %q, want %q", stub.submitted[0].tracestate, inboundState)
	}
}
