# Architecture

## Place in Eshu

`eshu-webhook` is an edge service in front of Eshu core. It does not
replace the webhook handling in core yet (status: pre-release).
Providers (GitHub, GitLab, Bitbucket, PagerDuty, Jira, AWS, and GCP)
send signed deliveries here; this service verifies and normalizes them,
then posts them to core's intake API. Core records the trigger and owns
everything downstream. Collectors read sources once core decides a
refresh is due.

The [top-level README](../README.md) keeps the short overview and the
five-service platform pipeline diagram.

## Shape of the service

- One HTTP listener (default `:8080`) serving provider paths,
  `/healthz`, `/readyz`, and `/metrics`.
- Environment-only configuration (`config.go`); signature and token
  checks in `signature.go`; GCP Pub/Sub OIDC and JWKS verification in
  `oidc.go` and `oidc_jwks.go`; intake posts in `intake.go`.
- Standard library only, Go `1.26.12` pinned in `go.mod` (module
  `github.com/eshu-hq/eshu-webhook`).
- No storage of any kind.

## Boundaries

Splitting webhook verification out of core keeps signature checks and
provider quirks in one small service, gives core one trusted intake
shape, and lets the two services run and release independently.

### What this service depends on

`eshu-webhook` requires core's intake API at `ESHU_WEBHOOK_INTAKE_URL`
with the matching bearer token (`ESHU_WEBHOOK_INTAKE_TOKEN`), plus the
provider secrets, tokens, or GCP OIDC settings for each enabled
provider. It talks to core (`POST /api/v1/webhook/intake/*` and
`GET /healthz` for readiness), receives HTTP deliveries from configured
providers, and fetches Google's JWKS endpoint over HTTPS when GCP
Pub/Sub OIDC is enabled.

### What this service never touches

There is no database, no graph, no queue, and no volume. The service
keeps no storage at all. Durable trigger records stay in core, and
there is deliberately no path from webhooks to facts in this
repository. Collectors perform the actual reads once core decides a
refresh is due; nothing here calls them directly.

## Diagrams

Each diagram includes a caption and a text version so it remains
readable without rendering.

### Overview: providers to core

Caption: a provider sends a signed delivery to `eshu-webhook`; the
service verifies and rewrites it, then posts it to core's intake API.
Core records the trigger. There is no arrow from webhooks to facts by
design.

```mermaid
flowchart LR
  P["Providers<br/>GitHub, GitLab, Bitbucket,<br/>PagerDuty, Jira, AWS, GCP"] -->|"signed delivery"| W["eshu-webhook<br/>this repo"]
  W -->|"POST /api/v1/webhook/intake/*<br/>(intake bearer token)"| C["Eshu core<br/>intake API"]
  C --> T["Core records<br/>the trigger"]
```

Text version: Providers -> (signed delivery) -> eshu-webhook ->
(`POST /api/v1/webhook/intake/*` with the intake bearer token) -> Eshu
core intake API -> core records the trigger.

### One delivery, start to finish

Caption: one `POST` is read within the body size cap, its signature or
token checked, known events rewritten, and core's response mapped to
the final status returned to the provider.

```mermaid
sequenceDiagram
  participant P as Provider
  participant W as eshu-webhook
  participant C as Eshu core intake
  P->>W: POST delivery with signature or token
  W->>W: read body within the cap (POST only)
  alt signature or token fails
    W-->>P: 401, stop here
  else event isn't one we map
    W-->>P: 422
  else verified and mapped
    W->>C: POST intake form with intake bearer token
    alt core accepts the work
      C-->>W: accepted
      W-->>P: 202
    else conflicting delivery
      C-->>W: conflict
      W-->>P: 409
    else hand-off failed
      C-->>W: error or unreachable
      W-->>P: 502
    end
  end
```

Text version: the provider posts a delivery. `eshu-webhook` reads the
body within the cap, checks the signature or token (a failed check
returns `401` and stops), then rewrites known events into the intake
form. Unknown events and verified deliveries that cannot be rewritten
return `422`. The service posts the form to core with the intake bearer
token, and core's answer decides the final status: `202` accepted,
`409` conflicting delivery, or `502` hand-off failed.

## Related repositories

- [eshu](https://github.com/eshu-hq/eshu): core. It owns the intake
  API, stored triggers, and everything downstream.
- [eshu-collector-aws-cloud](https://github.com/eshu-hq/eshu-collector-aws-cloud)
  and the other collectors: they read sources once core decides a
  refresh is due. Nothing here calls them directly.
