// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestNewJSONLoggerCanonicalSchemaAndLevels(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	logger := NewJSONLogger(&buf)

	if logger.Enabled(context.Background(), slog.LevelDebug) {
		t.Fatal("DEBUG should be disabled by default")
	}
	if !logger.Enabled(context.Background(), slog.LevelInfo) {
		t.Fatal("INFO should be enabled by default")
	}
	if got := severityNumber(slog.LevelDebug); got != 5 {
		t.Fatalf("severityNumber(DEBUG) = %d, want 5", got)
	}

	tc := TraceContext{
		TraceID: "4bf92f3577b34da6a3ce929d0e0e4736",
		SpanID:  "00f067aa0ba902b7",
		Flags:   "01",
	}
	tracedCtx := WithTraceContext(context.Background(), tc)

	logger.InfoContext(tracedCtx, "info msg", slog.String("provider", "github"))
	logger.WarnContext(tracedCtx, "warn msg")
	logger.ErrorContext(context.Background(), "error msg")

	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("log lines = %d, want 3:\n%s", len(lines), buf.String())
	}

	want := []struct {
		text      string
		num       float64
		msg       string
		withTrace bool
	}{
		{"INFO", 9, "info msg", true},
		{"WARN", 13, "warn msg", true},
		{"ERROR", 17, "error msg", false},
	}

	for i, w := range want {
		var rec map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &rec); err != nil {
			t.Fatalf("line %d invalid JSON: %v", i, err)
		}
		ts, _ := rec["timestamp"].(string)
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil || !strings.HasSuffix(ts, "Z") {
			t.Fatalf("line %d timestamp = %q, want UTC RFC3339Nano", i, ts)
		}
		for _, oldKey := range []string{"time", "level", "msg"} {
			if _, exists := rec[oldKey]; exists {
				t.Fatalf("line %d unexpectedly contains non-canonical key %q: %v", i, oldKey, rec)
			}
		}
		for k, v := range map[string]any{
			"severity_text":     w.text,
			"severity_number":   w.num,
			"message":           w.msg,
			"service_name":      "eshu-webhook",
			"service_namespace": "eshu",
			"component":         "webhook",
			"runtime_role":      "edge",
		} {
			if rec[k] != v {
				t.Fatalf("line %d %q = %v (%T), want %v", i, k, rec[k], rec[k], v)
			}
		}
		if w.withTrace {
			if rec["trace_id"] != tc.TraceID || rec["span_id"] != tc.SpanID {
				t.Fatalf("line %d trace = (%v, %v), want (%s, %s)", i, rec["trace_id"], rec["span_id"], tc.TraceID, tc.SpanID)
			}
		} else {
			if _, exists := rec["trace_id"]; exists {
				t.Fatalf("line %d unexpectedly emitted trace_id without trace context: %v", i, rec)
			}
			if _, exists := rec["span_id"]; exists {
				t.Fatalf("line %d unexpectedly emitted span_id without trace context: %v", i, rec)
			}
		}
	}
}

func TestNewJSONLoggerWithAttrsAndGroups(t *testing.T) {
	t.Parallel()

	// Nil writer falls back to os.Stderr without panicking.
	if NewJSONLogger(nil) == nil {
		t.Fatal("NewJSONLogger(nil) = nil")
	}

	var buf bytes.Buffer
	base := NewJSONLogger(&buf)
	if base.Handler().WithGroup("") != base.Handler() {
		t.Fatal("Handler().WithGroup(\"\") did not return receiver")
	}
	grouped := base.WithGroup("detail")
	grouped.InfoContext(context.Background(), "grouped", slog.String("level", "inner-level"))

	var rec map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(buf.Bytes()), &rec); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	detail, ok := rec["detail"].(map[string]any)
	if !ok {
		t.Fatalf("missing detail group: %v", rec)
	}
	if detail["level"] != "inner-level" {
		t.Fatalf("grouped key 'level' = %v, want preserved 'inner-level'", detail["level"])
	}
}

func TestCanonicalLogRedactsTracestateAndMalformedTraceparent(t *testing.T) {
	t.Parallel()

	const (
		stateSentinel  = "TRACESTATE-SECRET-9a1b"
		parentSentinel = "TRACEPARENT-SECRET-2c3d"
	)

	o := newObserved(t, nil)
	req := githubRequest("gh-secret", "push", "d-redact-trace", githubPushPayload)
	req.Header.Set(HeaderTraceparent, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")
	req.Header.Set(HeaderTracestate, "vendor="+stateSentinel)
	o.do(req)

	badReq := githubRequest("gh-secret", "push", "d-redact-bad-trace", githubPushPayload)
	badReq.Header.Set(HeaderTraceparent, parentSentinel)
	badReq.Header.Set(HeaderTracestate, "vendor="+stateSentinel)
	o.do(badReq)

	haystack := o.logs.String() + "\n" + o.scrape()
	for _, secret := range []string{stateSentinel, parentSentinel} {
		if strings.Contains(haystack, secret) {
			t.Fatalf("telemetry leaked %q:\n%s", secret, haystack)
		}
	}
}
