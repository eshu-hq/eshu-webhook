// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
)

const (
	// HeaderTraceparent is the W3C Trace Context traceparent header name.
	HeaderTraceparent = "Traceparent"
	// HeaderTracestate is the W3C Trace Context tracestate header name.
	HeaderTracestate = "Tracestate"

	traceparentVersion = "00"
	traceIDHexLen      = 32
	spanIDHexLen       = 16
	traceFlagsHexLen   = 2
	traceparentLen     = 2 + 1 + traceIDHexLen + 1 + spanIDHexLen + 1 + traceFlagsHexLen
	defaultTraceFlags  = "01"

	maxTracestateBytes   = 512
	maxTracestateMembers = 32
)

// TraceContext holds a validated W3C Trace Context carried across a webhook
// request and forwarded on outbound core intake submissions.
type TraceContext struct {
	TraceID    string
	SpanID     string
	Flags      string
	TraceState string
}

// Valid reports whether tc carries well-formed, non-zero W3C traceparent
// identifiers and valid 2-character lowercase hex flags.
func (tc TraceContext) Valid() bool {
	return isNonZeroLowerHex(tc.TraceID, traceIDHexLen) &&
		isNonZeroLowerHex(tc.SpanID, spanIDHexLen) &&
		isLowerHex(tc.Flags, traceFlagsHexLen)
}

// Traceparent formats tc as a W3C version-00 traceparent header value. It
// returns "" if tc is invalid.
func (tc TraceContext) Traceparent() string {
	if !tc.Valid() {
		return ""
	}
	return traceparentVersion + "-" + tc.TraceID + "-" + tc.SpanID + "-" + tc.Flags
}

type traceContextKey struct{}

// WithTraceContext returns a derived context carrying tc.
func WithTraceContext(ctx context.Context, tc TraceContext) context.Context {
	return context.WithValue(ctx, traceContextKey{}, tc)
}

// TraceContextFromContext extracts a valid TraceContext stored in ctx.
func TraceContextFromContext(ctx context.Context) (TraceContext, bool) {
	if ctx == nil {
		return TraceContext{}, false
	}
	tc, ok := ctx.Value(traceContextKey{}).(TraceContext)
	if !ok || !tc.Valid() {
		return TraceContext{}, false
	}
	return tc, true
}

// ParseTraceparent parses and strictly validates a W3C Trace Context version
// 00 traceparent header ("00-<32-hex>-<16-hex>-<2-hex>"). It rejects invalid
// versions (including "ff"), uppercase or non-hex characters, wrong field
// lengths, and all-zero trace or span IDs.
func ParseTraceparent(raw string) (TraceContext, bool) {
	s := strings.TrimSpace(raw)
	if len(s) != traceparentLen {
		return TraceContext{}, false
	}
	if s[2] != '-' || s[35] != '-' || s[52] != '-' {
		return TraceContext{}, false
	}
	version := s[0:2]
	if version != traceparentVersion {
		return TraceContext{}, false
	}
	tc := TraceContext{
		TraceID: s[3:35],
		SpanID:  s[36:52],
		Flags:   s[53:55],
	}
	if !tc.Valid() {
		return TraceContext{}, false
	}
	return tc, true
}

// sanitizeTracestate joins multiple Tracestate header values and keeps only a
// bounded, W3C-safe ASCII list. Invalid or oversized values are dropped rather
// than forwarded.
func sanitizeTracestate(values []string) string {
	if len(values) == 0 {
		return ""
	}
	joined := strings.Join(values, ",")
	if len(joined) > maxTracestateBytes*2 {
		return ""
	}
	parts := strings.Split(joined, ",")
	kept := make([]string, 0, len(parts))
	totalLen := 0
	for _, part := range parts {
		member := strings.TrimSpace(part)
		if member == "" {
			continue
		}
		if len(kept) >= maxTracestateMembers || !validTracestateMember(member) {
			return ""
		}
		add := len(member)
		if len(kept) > 0 {
			add++ // comma separator
		}
		if totalLen+add > maxTracestateBytes {
			return ""
		}
		kept = append(kept, member)
		totalLen += add
	}
	return strings.Join(kept, ",")
}

// validTracestateMember validates a single W3C tracestate list-member
// ("key=value") with strict printable-ASCII bounds and no control characters.
func validTracestateMember(member string) bool {
	key, value, ok := strings.Cut(member, "=")
	if !ok || key == "" || value == "" || strings.Contains(value, "=") {
		return false
	}
	if !validTracestateKey(key) {
		return false
	}
	if len(value) > 256 {
		return false
	}
	for i := range len(value) {
		c := value[i]
		if c < 0x20 || c > 0x7e || c == ',' || c == '=' {
			return false
		}
	}
	return true
}

func validTracestateKey(key string) bool {
	if tenant, system, hasTenant := strings.Cut(key, "@"); hasTenant {
		if len(tenant) == 0 || len(tenant) > 241 || len(system) == 0 || len(system) > 14 {
			return false
		}
		if !isLowerAlphaNum(tenant[0]) || !isLowerAlpha(system[0]) {
			return false
		}
		return isTracestateKeyBody(tenant) && isTracestateKeyBody(system)
	}
	if len(key) == 0 || len(key) > 256 || !isLowerAlpha(key[0]) {
		return false
	}
	return isTracestateKeyBody(key)
}

func isTracestateKeyBody(s string) bool {
	for i := range len(s) {
		c := s[i]
		if !isLowerAlphaNum(c) && c != '_' && c != '-' && c != '*' && c != '/' {
			return false
		}
	}
	return true
}

func isLowerAlpha(c byte) bool {
	return c >= 'a' && c <= 'z'
}

func isLowerAlphaNum(c byte) bool {
	return isLowerAlpha(c) || (c >= '0' && c <= '9')
}

// extractOrNewTraceContext extracts a valid inbound W3C traceparent and
// tracestate from r and mints a fresh server span ID for this webhook hop.
// When traceparent is absent or invalid, it generates a fresh root trace and
// drops any inbound tracestate per the W3C Trace Context specification.
func extractOrNewTraceContext(r *http.Request) TraceContext {
	if r != nil {
		if parent, ok := ParseTraceparent(r.Header.Get(HeaderTraceparent)); ok {
			return TraceContext{
				TraceID:    parent.TraceID,
				SpanID:     newChildSpanID(parent.SpanID),
				Flags:      parent.Flags,
				TraceState: sanitizeTracestate(r.Header.Values(HeaderTracestate)),
			}
		}
	}
	return newRootTraceContext()
}

// newRootTraceContext generates a fresh non-zero W3C root trace context.
func newRootTraceContext() TraceContext {
	return TraceContext{
		TraceID: newTraceID(),
		SpanID:  newSpanID(),
		Flags:   defaultTraceFlags,
	}
}

// injectTraceHeaders writes a child W3C traceparent (preserving trace ID and
// flags with a new span ID) and any tracestate from ctx onto header. It is a
// no-op when ctx carries no valid TraceContext.
func injectTraceHeaders(ctx context.Context, header http.Header) {
	tc, ok := TraceContextFromContext(ctx)
	if !ok {
		return
	}
	child := TraceContext{
		TraceID:    tc.TraceID,
		SpanID:     newChildSpanID(tc.SpanID),
		Flags:      tc.Flags,
		TraceState: tc.TraceState,
	}
	header.Set(HeaderTraceparent, child.Traceparent())
	if child.TraceState != "" {
		header.Set(HeaderTracestate, child.TraceState)
	}
}

func newTraceID() string {
	return randomNonZeroHex(traceIDHexLen / 2)
}

func newSpanID() string {
	return randomNonZeroHex(spanIDHexLen / 2)
}

func newChildSpanID(parent string) string {
	for {
		id := newSpanID()
		if id != parent {
			return id
		}
	}
}

func randomNonZeroHex(numBytes int) string {
	buf := make([]byte, numBytes)
	for {
		_, _ = rand.Read(buf)
		if !isAllZero(buf) {
			return hex.EncodeToString(buf)
		}
	}
}

func isAllZero(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}

func isLowerHex(s string, wantLen int) bool {
	if len(s) != wantLen {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func isNonZeroLowerHex(s string, wantLen int) bool {
	if !isLowerHex(s, wantLen) {
		return false
	}
	for i := range len(s) {
		if s[i] != '0' {
			return true
		}
	}
	return false
}
