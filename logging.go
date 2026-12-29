// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"context"
	"io"
	"log/slog"
	"os"
	"time"
)

// Canonical service identity attributes emitted on every JSON log record.
const (
	logServiceName      = "eshu-webhook"
	logServiceNamespace = "eshu"
	logComponent        = "webhook"
	logRuntimeRole      = "edge"
)

// NewJSONLogger returns a structured JSON logger aligned to Eshu's canonical
// log schema: timestamp (UTC RFC3339Nano), severity_text, severity_number,
// message, service identity fields (service_name, service_namespace,
// component, runtime_role), and trace_id/span_id from context when present.
// A nil writer defaults to os.Stderr.
func NewJSONLogger(w io.Writer) *slog.Logger {
	if w == nil {
		w = os.Stderr
	}
	base := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level:       slog.LevelInfo,
		ReplaceAttr: canonicalReplaceAttr,
	})
	handler := &traceLogHandler{inner: base}
	return slog.New(handler).With(
		slog.String("service_name", logServiceName),
		slog.String("service_namespace", logServiceNamespace),
		slog.String("component", logComponent),
		slog.String("runtime_role", logRuntimeRole),
	)
}

// canonicalReplaceAttr renames Go's built-in top-level slog keys to Eshu's
// canonical JSON log field names and normalizes timestamps to UTC RFC3339Nano.
func canonicalReplaceAttr(groups []string, a slog.Attr) slog.Attr {
	if len(groups) != 0 {
		return a
	}
	switch a.Key {
	case slog.TimeKey:
		a.Key = "timestamp"
		if t, ok := a.Value.Any().(time.Time); ok {
			a.Value = slog.StringValue(t.UTC().Format(time.RFC3339Nano))
		}
	case slog.LevelKey:
		a.Key = "severity_text"
	case slog.MessageKey:
		a.Key = "message"
	}
	return a
}

// severityNumber maps slog levels to OpenTelemetry Logs Data Model severity
// numbers (DEBUG=5, INFO=9, WARN=13, ERROR=17).
func severityNumber(level slog.Level) int {
	switch {
	case level < slog.LevelInfo:
		return 5
	case level < slog.LevelWarn:
		return 9
	case level < slog.LevelError:
		return 13
	default:
		return 17
	}
}

// traceLogHandler wraps an slog.Handler to add severity_number on every record
// and trace_id/span_id whenever ctx carries a valid W3C TraceContext.
type traceLogHandler struct {
	inner slog.Handler
}

func (h *traceLogHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.inner.Enabled(ctx, level)
}

func (h *traceLogHandler) Handle(ctx context.Context, record slog.Record) error {
	rec := record.Clone()
	rec.AddAttrs(slog.Int("severity_number", severityNumber(rec.Level)))
	if tc, ok := TraceContextFromContext(ctx); ok {
		rec.AddAttrs(
			slog.String("trace_id", tc.TraceID),
			slog.String("span_id", tc.SpanID),
		)
	}
	return h.inner.Handle(ctx, rec)
}

func (h *traceLogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &traceLogHandler{inner: h.inner.WithAttrs(attrs)}
}

func (h *traceLogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	return &traceLogHandler{inner: h.inner.WithGroup(name)}
}
