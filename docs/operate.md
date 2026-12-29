# Operate eshu-webhook

## Container image and ingress

Build the image locally with:

```bash
docker build -t eshu-webhook .
```

The image contains one static binary, `/usr/local/bin/webhook`, on a
distroless base running as user `65532`. It requires no volumes and
runs no migrations. Supply environment variables from
[Configuration](configuration.md); the server listens on `:8080` by
default.

Route only provider webhook paths through a public ingress. Scrape
`/metrics` (and probe `/healthz` and `/readyz`) inside the cluster,
because they share the same listener.

## Health, metrics, and logs

```bash
curl http://127.0.0.1:8080/healthz   # this process is up
curl http://127.0.0.1:8080/readyz    # core /healthz also answers
curl http://127.0.0.1:8080/metrics   # request counts and timing
```

`/readyz` reports not-ready whenever core cannot be reached. An
instance that cannot forward work to core should not receive traffic.

Metrics use Prometheus text format `0.0.4`:

- `eshu_webhook_requests_total` (counter; labels `provider`, `outcome`,
  `reason`)
- `eshu_webhook_request_duration_seconds` (histogram; label `provider`)

Health and metrics endpoints are excluded from request counters.

Logs are one canonical Eshu JSON record per provider request on stderr
(`timestamp`, `severity_text`, `severity_number`, `message`,
`service_name`, `service_namespace`, `component`, `runtime_role`,
`trace_id`, `span_id`) plus request fields `route`, `provider`,
`method`, `status`, `outcome`, `reason`, `delivery_id`, `duration_ms`,
and (for authenticated or attempted GCP requests) the bounded
`auth_path` (`shared_token`, `oidc`, or `none`). Inbound W3C
`traceparent`/`tracestate` headers are validated (or minted fresh when
absent/invalid) and forwarded as a child span to core intake, never to
external endpoints such as Google's JWKS URL. Log lines never include
the body, a secret, a token, an OIDC claim, a signature, or raw
`tracestate`.

See [Telemetry reference](reference/telemetry.md) for the complete
metrics, tracing, log schema, and redaction contract (and
[ADR-0001](decisions/ADR-0001-stdlib-trace-propagation.md) for the
stdlib zero-dependency boundary rationale), and
[Architecture diagrams](architecture.md#diagrams) for the full request
flow.

## Troubleshooting

Start with `/readyz`. If providers report failures and `/readyz` fails
too, the fault is core or the network path to core rather than webhook
signatures.

If `/readyz` is healthy, inspect the `reason` field in the JSON logs:

- `bad_signature` or `bad_token`: the secret or token here disagrees
  with the provider. Check which side rotated last.
- `bad_oidc_token`: GCP Pub/Sub push OIDC verification failed. Confirm
  `ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` matches the subscription's
  `--push-auth-token-audience` exactly,
  `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA` matches the push service-account
  email, the token is not expired, and the pod can reach
  `https://www.googleapis.com/oauth2/v3/certs` over HTTPS.
- `oversized_body`: raise `ESHU_WEBHOOK_MAX_BODY_BYTES`, or investigate
  why deliveries exceeded the cap.
- `unsupported_event`: the provider sent an event this service does not
  map. Check the accepted list in [Delivery contract](contracts.md).
- `delivery_conflict` (`409`): core already recorded this delivery,
  typically a provider retry of a delivery that succeeded.
- `intake_failed` (`502`): the hand-off to core failed. GitHub does not
  automatically retry failed deliveries, so a `502` must be redelivered
  manually from GitHub's delivery log.

Other expected or diagnostic `reason` values include `accepted`,
`ping`, `invalid_payload`, `inspector2_severity_filtered`, and
`inspector2_resource_type_filtered`. The last two are `202` `ignored`
responses where the Inspector v2 edge filter intentionally dropped a
valid finding (see
[AWS EventBridge rules](configuration.md#aws-eventbridge-rules-guardduty-security-hub-inspector-v2)).

Startup failures almost always come from configuration: no provider
secret, token, or OIDC pair set, or only one of
`ESHU_WEBHOOK_INTAKE_URL` and `ESHU_WEBHOOK_INTAKE_TOKEN` configured.
The process refuses to start half-configured; verify variable names in
[Configuration](configuration.md).

## Releases

Pushes to `main` publish `:main`, `:latest`, and `:sha-<full-sha>`
images to GHCR, and version-tag pushes publish that tag through
`.github/workflows/image-publish.yml`. Pin images by digest where
reproducibility matters.

If a release changes the intake wire version, update the supported core
range in [Delivery contract](contracts.md#supported-core-versions) in
the same change. `compatibility_test.go` pins the `v1` string.

Run `make ci` before tagging.

## Contributing

See [CONTRIBUTING.md](../CONTRIBUTING.md) for local `make` targets, CI
lanes, recorded `testdata/gcp/` fixtures, and coverage floor rules.
Report vulnerabilities through [SECURITY.md](../SECURITY.md).
