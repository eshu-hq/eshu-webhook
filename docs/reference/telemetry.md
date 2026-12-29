# Telemetry Reference

`eshu-webhook` exposes Prometheus metrics, local health and readiness probes,
W3C Trace Context propagation, and canonical Eshu JSON structured logs using
the Go standard library only.

See [ADR-0001: Stdlib-only W3C trace propagation and canonical logging](../decisions/ADR-0001-stdlib-trace-propagation.md)
for why this service implements observability with zero third-party Go module
dependencies instead of importing `eshu-sdk/otel`.

## Endpoints

All operational endpoints share the service's HTTP listener (default `:8080`).
Expose only provider webhook paths through public ingress; keep `/metrics`,
`/healthz`, and `/readyz` reachable only inside the cluster.

| Endpoint | Methods | Purpose | Counted in request metrics/logs |
| --- | --- | --- | --- |
| `/healthz` | `GET` | Local process liveness (`200 {"status":"ok"}`) | No |
| `/readyz` | `GET` | Readiness probe checking core `GET <intake-url>/healthz` (`200` when reachable and healthy, `503` otherwise) | No |
| `/metrics` | `GET`, `HEAD` | Prometheus text exposition (`text/plain; version=0.0.4; charset=utf-8`); other methods return `405` | No |

## Prometheus Metrics

`GET /metrics` renders the exposition into an in-memory buffer while holding
the metrics mutex and writes to the network after releasing the lock, so a
stalled scrape client cannot block webhook request handling. Both metric
families always emit `# HELP` and `# TYPE` headers even before traffic arrives.

Metric names use the `eshu_webhook_` prefix so they never collide with Eshu
core's `eshu_dp_webhook_*` intake series.

### `eshu_webhook_requests_total`

- **Type**: Counter
- **Help**: `Provider webhook requests handled, by provider, outcome, and machine reason.`
- **Labels** (strict closed vocabulary, never populated from untrusted request content):
  - `provider`: `github`, `gitlab`, `bitbucket`, `pagerduty`, `jira`, `aws`, `gcp`
  - `outcome`: `accepted`, `ignored`, `rejected`, `failed`
  - `reason`:
    - `accepted` (`202` submitted to core intake)
    - `ping` (`202` `ignored` verified GitHub ping)
    - `welcome_message` (`202` `ignored` verified GCP Pub/Sub welcome message)
    - `inspector2_severity_filtered` (`202` `ignored` AWS Inspector v2 severity gate)
    - `inspector2_resource_type_filtered` (`202` `ignored` AWS Inspector v2 resource-type gate)
    - `bad_signature` (`401` HMAC signature check failed)
    - `bad_token` (`401` shared token check failed)
    - `bad_oidc_token` (`401` GCP Pub/Sub OIDC token check failed)
    - `oversized_body` (`413` body exceeded `ESHU_WEBHOOK_MAX_BODY_BYTES`)
    - `unreadable_body` (`400` request body read failed)
    - `method_not_allowed` (`405` non-`POST` on a provider route)
    - `unsupported_event` (`422` verified event type not mapped by the normalizer)
    - `invalid_payload` (`422` malformed payload or wire-limit violation)
    - `delivery_conflict` (`409` core reported conflicting delivery identity)
    - `intake_failed` (`502` core intake request failed or returned unexpected status)
    - `panic` (`500` handler panicked; panic is re-raised after recording)
    - `other` (fallback for any unmapped status)

### `eshu_webhook_request_duration_seconds`

- **Type**: Histogram
- **Help**: `Provider webhook request handling time in seconds, by provider.`
- **Labels**: `provider`
- **Buckets** (seconds): `0.005`, `0.01`, `0.025`, `0.05`, `0.1`, `0.25`, `0.5`, `1`, `2.5`, `5`, `10`, `+Inf`

## W3C Trace Context Propagation

Implemented in `trace.go`, wired at provider ingress in `instrument.go`, and
forwarded to core in `intake.go`:

1. **Inbound extraction and validation**: On every provider webhook request,
   `eshu-webhook` reads `traceparent` and validates W3C version `00` strictly
   (`00-<32-lowercase-hex>-<16-lowercase-hex>-<2-lowercase-hex>`). It rejects
   invalid versions (including `ff`), uppercase or non-hex characters, wrong
   lengths, and all-zero `trace-id` or `parent-id` values.
2. **Server span and root trace fallback**:
   - When inbound `traceparent` is valid, the server preserves `trace-id` and
     `trace-flags`, sanitizes `tracestate` (printable ASCII, bounded to at most
     32 members and 512 bytes; invalid values are dropped), and mints a fresh
     non-zero 8-byte server `span-id` via `crypto/rand`.
   - When inbound `traceparent` is absent or invalid, the server generates a
     fresh non-zero 16-byte `trace-id` and 8-byte `span-id` via `crypto/rand`
     with flags `01` (sampled) and drops any inbound `tracestate` per the W3C
     Trace Context specification.
3. **Outbound forwarding to Eshu core intake**: `IntakeClient.Submit` reads the
   request's `TraceContext` from `context.Context`, mints a fresh child
   `span-id` (preserving `trace-id` and `trace-flags`), and sets `Traceparent`
   (plus `Tracestate` when present) on `POST /api/v1/webhook/intake/*`.
4. **External egress isolation**: Internal trace headers are **never** sent to
   external third-party endpoints, including Google's JWKS fetch in
   `oidc_jwks.go` (`https://www.googleapis.com/oauth2/v3/certs`).

## Canonical JSON Logs

`cmd/webhook` configures `webhook.NewJSONLogger(os.Stderr)` (`logging.go`),
emitting one structured JSON log line per provider webhook request on `stderr`
aligned to Eshu's canonical `slog` schema:

### Top-level schema fields

| Field | Type | Value |
| --- | --- | --- |
| `timestamp` | string | UTC RFC3339Nano timestamp |
| `severity_text` | string | `INFO` (accepted/ignored), `WARN` (rejected 4xx), `ERROR` (failed 5xx/panic) |
| `severity_number` | integer | OpenTelemetry severity number: `9` (`INFO`), `13` (`WARN`), `17` (`ERROR`) (`5` for `DEBUG`) |
| `message` | string | `"webhook request"` |
| `service_name` | string | `"eshu-webhook"` |
| `service_namespace` | string | `"eshu"` |
| `component` | string | `"webhook"` |
| `runtime_role` | string | `"edge"` |
| `trace_id` | string | 32-character lowercase hex W3C trace ID from `r.Context()` |
| `span_id` | string | 16-character lowercase hex W3C server span ID from `r.Context()` |

### Per-request fields

| Field | Type | Description |
| --- | --- | --- |
| `route` | string | Matched HTTP path (e.g. `/webhooks/github`) |
| `provider` | string | Closed provider identifier |
| `method` | string | HTTP method |
| `status` | integer | HTTP status code returned to the provider |
| `outcome` | string | Closed outcome (`accepted`, `ignored`, `rejected`, `failed`) |
| `reason` | string | Closed machine reason matching `eshu_webhook_requests_total` |
| `delivery_id` | string | Provider delivery header or `sha256:<hex>` content-hash fallback, truncated to 200 bytes on UTF-8 rune boundaries |
| `duration_ms` | number | Request duration in milliseconds |
| `auth_path` | string | Optional closed GCP auth path (`shared_token`, `oidc`, or `none`) |

## Redaction Guarantees

Verified continuously by `TestTelemetryNeverLogsBodyOrSecrets`,
`TestTelemetryGCPFreshnessOIDCNeverLogsTokensOrClaims`,
`TestCanonicalLogRedactsTracestateAndMalformedTraceparent`, and
`TestTelemetryTruncatesHostileDeliveryID`:

- Request bodies and payload fields never appear in logs or `/metrics`.
- Provider secrets, static bearer tokens, intake tokens, HMAC signatures, and
  GCP OIDC JWTs or decoded claims never appear in logs or `/metrics`.
- Inbound `tracestate` values and malformed `traceparent` headers never appear
  in logs or `/metrics`; only validated hex `trace_id` and `span_id` are logged.
- Attacker-controlled delivery headers are capped at 200 bytes without
  splitting multi-byte UTF-8 runes.

## Zero-Dependency Boundary Rationale

`eshu-webhook` enforces a strict standard-library-only import boundary in
`boundary_test.go` (`TestImportBoundaryRejectsStorageAndCoreImports`) and keeps
`go.mod` free of external `require` entries. Implementing W3C trace propagation,
canonical JSON `slog` formatting, and Prometheus text exposition directly on
Go's standard library preserves that edge security boundary while remaining
wire-compatible with Eshu core's OpenTelemetry trace receiver and platform log
pipeline. See [ADR-0001](../decisions/ADR-0001-stdlib-trace-propagation.md).
