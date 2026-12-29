# AGENTS.md

Instructions for coding agents working in `eshu-webhook`.

## Purpose and Hard Boundaries

`eshu-webhook` is the standalone, stateless HTTP webhook ingress service in
front of Eshu core. It verifies provider signatures/tokens/OIDC JWTs, normalizes
deliveries into core's `v1` intake JSON shape, and posts them to
`POST /api/v1/webhook/intake/*`.

Non-negotiable invariants enforced by tests and CI:

- **Zero external Go dependencies**: Only the Go standard library and
  `github.com/eshu-hq/eshu-webhook` may be imported (`go.mod` has no `require`
  block; `boundary_test.go` fails on any third-party or cgo import). See
  [docs/decisions/ADR-0001-stdlib-trace-propagation.md](docs/decisions/ADR-0001-stdlib-trace-propagation.md).
- **Zero storage**: No database, no filesystem state, no fact emission.
- **500-line file cap**: Every tracked `.go` file must be `<= 500` lines
  (checked by `make lint` and CI).
- **Request bounds**: 1 MiB default body cap (`DefaultMaxBodyBytes`), 4096-byte
  `WireFieldLimit`, and 100-entry `WireSliceLimit`.
- **SPDX header**: Every `.go` file begins with:
  ```go
  // SPDX-License-Identifier: MIT
  // Copyright (c) 2025-2026 eshu-hq
  ```

## Code Map

| File | Responsibility |
| --- | --- |
| `cmd/webhook/main.go` | Process entrypoint, HTTP server timeouts, canonical JSON logger wiring |
| `server.go` | HTTP `Mux`, `/healthz`, `/readyz`, provider handlers, intake hand-off |
| `config.go` | Environment-only configuration loading and fail-closed validation |
| `instrument.go` | Provider middleware: W3C trace extraction, timing, metrics, request logging, `/metrics` |
| `trace.go` | Stdlib W3C `traceparent`/`tracestate` parsing, generation (`crypto/rand`), context/header propagation |
| `logging.go` | Canonical Eshu JSON `slog` logger (`NewJSONLogger`) with trace correlation |
| `telemetry.go` | In-process Prometheus text 0.0.4 counter/histogram and closed label vocabulary |
| `intake.go` | `IntakeClient` (`POST /api/v1/webhook/intake/*`, bearer auth, W3C trace forwarding) |
| `signature.go` | HMAC-SHA256 / static token verification |
| `oidc.go`, `oidc_jwks.go` | GCP Pub/Sub push OIDC JWT and Google JWKS verification |
| `normalize*.go`, `aws_normalize*.go`, `gcp_normalize.go` | Provider payload normalizers |

## Observability and Redaction Rules

- Provider requests are instrumented in `Server.instrument` (`instrument.go`),
  emitting one canonical JSON log record on `stderr` via `NewJSONLogger`
  (`timestamp`, `severity_text`, `severity_number`, `message`, `service_name`,
  `service_namespace`, `component`, `runtime_role`, `trace_id`, `span_id`).
- Forward W3C `traceparent` (new child span ID, preserving trace ID and flags)
  and validated `tracestate` only to Eshu core intake (`intake.go`). **Never**
  send internal trace headers to external endpoints such as Google's JWKS URL
  (`oidc_jwks.go`).
- **Never** log request bodies, secrets, tokens, HMAC signatures, OIDC JWTs or
  claims, or raw `tracestate` values. Keep `delivery_id` bounded to 200 bytes
  on UTF-8 rune boundaries.
- `/healthz`, `/readyz`, and `/metrics` must stay excluded from request logs
  and `eshu_webhook_requests_total`.
- See [docs/reference/telemetry.md](docs/reference/telemetry.md) for the full
  telemetry contract.

## Verification and Contract Traps

Run local CI parity before pushing:

```bash
make ci        # go vet, golangci-lint run, fmt --diff, go mod tidy -diff, 500-line cap, build, test, race + 90.0% coverage floor
gosec ./...    # must report 0 findings (use documented per-site #nosec only when proven safe)
git diff --check
```

Watch out for contract-pinning tests:

- `boundary_test.go`: pins stdlib-only imports and body/wire bounds.
- `compatibility_test.go`: pins `IntakeRoutes`, `APIVersionV1`, `README.md`
  supported core version lines, and `SECURITY.md` sections.
- `ci_workflow_test.go`: pins `.github/workflows/ci.yml` jobs, reusable SHA,
  tool versions, and `COVERAGE_FLOOR` parity with `Makefile`.
- `testdata/gcp/`: recorded GCP Pub/Sub push fixtures pinned by unit tests.
