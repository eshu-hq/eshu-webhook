# eshu-webhook

Status: pre-release. It doesn't replace the webhook handling in Eshu
core yet.

Here's the short version: providers like GitHub send webhooks when
something changes. This small HTTP service checks that a delivery
really came from the provider it claims, rewrites it into the shape
Eshu core expects, and hands it over. It stores nothing, and it never
writes facts. Core records a trigger from what it accepts, and
whatever happens after that is core's business.

```mermaid
flowchart LR
  P["Providers<br/>GitHub, GitLab, Bitbucket,<br/>PagerDuty, Jira, AWS, GCP"] -->|"signed delivery"| W["eshu-webhook<br/>this repo"]
  W -->|"POST /api/v1/webhook/intake/*"| C["Eshu core<br/>intake API"]
  C --> T["Core records<br/>the trigger"]
```

In words: a provider sends a signed delivery here, we check and
rewrite it, then post it to core's intake API. There's deliberately
no arrow from webhooks to facts. This service only passes triggers.

## How the five platform services fit together

`eshu-webhook` is the inbound webhook edge in front of Eshu core. The
wider platform splits webhook verification, run coordination,
single-call collector execution, paginated scanner binaries, and
experimental batching across five services around core:

```mermaid
flowchart LR
    PROV["External Providers<br/>(GitHub, GitLab, AWS, GCP,<br/>Jira, PagerDuty, Bitbucket)"] -->|"signed webhooks"| WH["eshu-webhook<br/>(pre-release HTTP service)<br/>verifies & normalizes triggers"]
    WH -->|"POST /api/v1/webhook/intake/*"| CORE["Eshu core<br/>(intake API, reducer,<br/>graph & built-in host)"]
    WF["eshu-workflow<br/>(pre-release: coordinator + claim-plane)<br/>plans runs & leases work claims"] -->|"leased claims"| EH["eshu-extension-host<br/>(pre-release standalone host)<br/>runs single-call collector-sdk/v1alpha1"]
    EH -->|"commit results & complete claim"| WF
    WF -.->|"claim & run coordination"| CORE
    CORE -->|"paginated collector-sdk/v1alpha3<br/>(via core extension host)"| SW["eshu-scanner-worker<br/>(pre-release CLI binaries)<br/>4 short-lived scanner programs"]
    SW -->|"stdout result pages"| CORE
    ING["eshu-ingester<br/>(experimental scaffold)<br/>in-memory batcher prototype"] -.->|"planned intake step,<br/>not wired in production"| CORE
```

## When you'd use it, and when you wouldn't

Reach for it when a deployment wants provider webhooks verified and
normalized before they touch core's intake API. Signature checks and
provider quirks live in one small place, and core only ever sees one
trusted shape.

Skip it if you need stored webhook history (we keep none), if you
want facts read back (core owns that), or if core's intake API isn't
available. Without an intake URL and token it refuses to start,
because it'd have nowhere to hand deliveries.

## Getting it running

Set at least one provider secret, freshness token, or GCP Pub/Sub OIDC
pair (`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` + `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`),
plus the intake URL and token together (full list in [docs/configuration.md](docs/configuration.md)), then:

```bash
go run ./cmd/webhook
curl http://127.0.0.1:8080/healthz   # this process is up
curl http://127.0.0.1:8080/readyz    # core answers too
```

It listens on `:8080` by default and reads environment variables
only. `/readyz` also probes core, so a copy that can't reach core
won't take traffic. That's on purpose.

## Supported core versions

This service and Eshu core ship separately. Core owns the intake API;
this service emits one wire version of it.

- Intake API version: `v1` (`api_version` on every submission; core accepts
  absent or `v1` and rejects anything else with `unsupported_api_version`).
  `compatibility_test.go` asserts this exact string on the wire for every
  intake family, so changing it fails a test before it fails in production.
- Oldest supported core build: Eshu `main` at `50ba1f2a70` (2026-10-30), the
  first commit that carries the `webhook-intake` host serving the v1 API. The
  v1 intake API package itself first appeared at `39289ff019` (2026-10-28),
  which has no standalone host.
- Newest supported core build: Eshu `main` at `d2eca4fb01` (2026-11-01), the
  newest build checked. The v1 wire code in
  `go/internal/webhook/intake/api.go` and the `webhook-intake` host are
  unchanged on the wire since `39289ff019` (the only non-comment change is an
  import path). Raise this line when a newer core build is checked.
- No tagged core release carries the intake host yet (core tags end at
  `v0.0.3-pre-release-18`). Until one does, the pair is stated as core
  commits; replace them with release tags once core publishes one.
- This pair is a read of the wire contract and git history, not an end-to-end
  run against every build in the range. The deployed proof is tracked on
  eshu-hq/eshu#8876.

## GCP Pub/Sub push OIDC and capability tier

Native GCP Pub/Sub push subscriptions can authenticate directly with a
Google-signed OIDC ID token (`Authorization: Bearer <jwt>`) when both
`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` and `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`
are configured, either alone or alongside `ESHU_GCP_FRESHNESS_TOKEN` (see
[configuration](docs/configuration.md)).

- **Capability tier (`partial` / offline-proven)**: RS256/ES256 signature
  verification against JWKS, key caching and rotation handling, issuer
  (`accounts.google.com` and `https://accounts.google.com`), exact audience,
  expiry (`exp`/`nbf`), `email_verified=true` plus allowlisted service account
  match, dual-auth coexistence with `ESHU_GCP_FRESHNESS_TOKEN`, and
  non-leakage telemetry are proven offline in `go test -race ./...` using a
  local JWKS test server and recorded `testdata/gcp/` fixtures.
- **Live gap (`fixture_only` for live GCP Pub/Sub)**: live delivery from
  Google Cloud Pub/Sub against `https://www.googleapis.com/oauth2/v3/certs`
  on a deployed stack is not proven here (the route was not routed on QA
  under `eshu-hq/eshu#8876`). Promoting to `implemented` requires an
  operator-run live GCP Pub/Sub push delivery proof.

## Documentation

| Doc | What's in it |
|---|---|
| [docs/README.md](docs/README.md) | Documentation index |
| [docs/getting-started.md](docs/getting-started.md) | Run locally and verify `/healthz` and `/readyz` |
| [docs/configuration.md](docs/configuration.md) | Every environment variable, signature check, OIDC rule, and AWS EventBridge pattern |
| [docs/contracts.md](docs/contracts.md) | Supported webhook events, normalization rules, and core version compatibility |
| [docs/boundaries.md](docs/boundaries.md) | What this service depends on and what stays in Eshu core |
| [docs/architecture.md](docs/architecture.md) | How the listener, verifiers, and intake client sit in Eshu |
| [docs/diagrams.md](docs/diagrams.md) | Delivery overview and request sequence diagrams with text versions |
| [docs/operate.md](docs/operate.md) | Container image, health endpoints, Prometheus metrics, and JSON logs |
| [docs/troubleshoot.md](docs/troubleshoot.md) | Readiness checks and log `reason` values |
| [docs/release.md](docs/release.md) | GHCR image publishing and intake wire-version checks |
| [docs/contributing.md](docs/contributing.md) | Quick local check commands before opening a pull request |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Local checks, CI lanes, and coverage floor rules |
| [SECURITY.md](SECURITY.md) | How to report a vulnerability |

A few terms, since the docs use them a lot: a delivery is one webhook
HTTP request, intake is core's API that receives checked deliveries,
and a trigger is the record core makes after accepting one.

## Related repos

- [eshu](https://github.com/eshu-hq/eshu): core. It owns the intake
  API, the stored triggers, and everything downstream of them.
- [eshu-collector-aws-cloud](https://github.com/eshu-hq/eshu-collector-aws-cloud)
  and the other collectors: they do the actual reading once core
  decides a refresh is due. Nothing here calls them directly.
- [eshu-deploy](https://github.com/eshu-hq/eshu-deploy): Helm charts and
  Compose files for running the stack.
- [Collector and Reducer Readiness](https://github.com/eshu-hq/eshu/blob/main/docs/public/reference/collector-reducer-readiness.md) and the 31-repo
  [Repository Map](https://github.com/eshu-hq/eshu/blob/main/REPOSITORIES.md).

## Development

Go `1.26.12` (pinned in `go.mod`, standard library only). Run
`make ci` for lint, tests, and the race suite with its coverage
floor. Details sit in [contributing](docs/contributing.md).

## Contributing, security, license

See [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
Report security problems as described in [SECURITY.md](SECURITY.md),
not as a public issue. Source files carry
`SPDX-License-Identifier: MIT`. There's no separate LICENSE file in
this tree.
