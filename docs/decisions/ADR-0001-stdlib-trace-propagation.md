# ADR-0001: Stdlib-Only W3C Trace Propagation and Canonical Logging

- **Status**: Accepted
- **Date**: 2026-12-29
- **Context**: Cross-repo observability unification (`eshu-webhook#69`)

## Context

`eshu-webhook` is the public-facing stateless edge service in front of Eshu
core. Its repository enforces a strict zero-dependency boundary:

- `go.mod` contains zero external `require` directives (Go standard library
  only).
- `boundary_test.go` (`TestImportBoundaryRejectsStorageAndCoreImports`) fails
  CI if any `.go` file imports a non-stdlib, non-self package or cgo.
- The runtime container is a single static binary on distroless.

Platform observability unification requires `eshu-webhook` to:

1. Extract, validate, and propagate W3C `traceparent`/`tracestate` headers from
   inbound provider requests to Eshu core's `/api/v1/webhook/intake/*` API
   (generating a fresh root trace when inbound headers are absent or invalid).
2. Emit structured JSON logs matching Eshu's canonical `slog` schema
   (`timestamp`, `severity_text`, `severity_number`, `message`,
   `service_name`, `service_namespace`, `component`, `runtime_role`,
   `trace_id`, `span_id`) while preserving strict zero-secret/zero-body
   redaction guarantees.

## Decision

Implement W3C `traceparent`/`tracestate` propagation (`trace.go`) and canonical
Eshu JSON `slog` logging (`logging.go`) directly on Go's standard library
(`crypto/rand`, `encoding/hex`, `log/slog`, `net/http`) instead of importing
`eshu-sdk/otel` (`BootstrapService`) and the OpenTelemetry Go SDK.

- Inbound provider requests are wrapped in `Server.instrument` to extract valid
  W3C `traceparent`/`tracestate` or mint a fresh root trace with `crypto/rand`,
  storing the resulting `TraceContext` in `r.Context()`.
- `IntakeClient.Submit` injects a child `traceparent` (preserving trace ID and
  flags with a fresh child span ID) and validated `tracestate` onto requests to
  Eshu core intake.
- External third-party fetches (such as Google JWKS in `oidc_jwks.go`) never
  receive internal trace headers.
- `NewJSONLogger` wraps `slog.NewJSONHandler` with canonical key mapping,
  OpenTelemetry severity numbers, fixed edge service identity fields, and
  context-derived `trace_id`/`span_id`.

## Alternatives Considered

### Import `eshu-sdk/otel` (`BootstrapService`)

- **Pros**: Shares Go code with other Eshu services and enables direct OTLP
  span export from `eshu-webhook`.
- **Cons**: Pulls OpenTelemetry SDK, gRPC, protobuf, and transitive dependencies
  into the public webhook edge binary; breaks `go.mod` zero-dependency posture
  and requires relaxing `boundary_test.go`; expands CVE/supply-chain surface on
  an internet-facing ingress service.

## Consequences

- **Preserved**: Zero external dependencies in `go.mod`, CI-locked import
  boundary in `boundary_test.go`, minimal distroless attack surface, and fast
  reproducible builds.
- **Gained**: Full wire interoperability with Eshu core's OpenTelemetry trace
  context (`traceparent`/`tracestate`), correlated `trace_id`/`span_id` across
  webhook logs and core intake spans, and Eshu's canonical JSON log schema.
- **Trade-off**: `eshu-webhook` does not export OTLP spans directly; trace
  continuity relies on forwarding W3C `traceparent` to Eshu core intake and
  correlating edge JSON logs by `trace_id`/`span_id`. Direct OTLP span export
  from the webhook edge would require a future ADR explicitly revisiting the
  zero-dependency boundary.
