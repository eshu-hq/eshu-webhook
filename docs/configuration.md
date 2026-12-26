# Configuration reference

`eshu-webhook` reads environment variables only. There are no CLI flags
and no configuration files. `config.go` reads every variable below,
`signature.go` performs shared-secret and static-token comparisons, and
`oidc.go` and `oidc_jwks.go` handle GCP Pub/Sub push OIDC verification.

Two startup rules fail closed before the listener starts:

1. At least one provider secret, freshness token, or complete GCP
   Pub/Sub OIDC pair (`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` and
   `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`) must be set.
2. `ESHU_WEBHOOK_INTAKE_URL` and `ESHU_WEBHOOK_INTAKE_TOKEN` must be
   set together. Without both, the process refuses to start rather than
   accepting deliveries it cannot forward to core.

## Quick start (run locally)

GitHub only, talking to a core instance on the same network:

```bash
export ESHU_WEBHOOK_GITHUB_SECRET='the secret you set in GitHub'
export ESHU_WEBHOOK_INTAKE_URL='http://eshu-core:8080'
export ESHU_WEBHOOK_INTAKE_TOKEN='the token core expects'
go run ./cmd/webhook
```

Verify liveness and readiness from another shell:

```bash
curl http://127.0.0.1:8080/healthz   # this process is up
curl http://127.0.0.1:8080/readyz    # core answers too
```

The listener defaults to `:8080`. `/readyz` probes core's `/healthz`,
so an instance that cannot reach core reports not-ready and avoids
taking traffic.

To enable another provider, set its secret, token, or OIDC pair and
point that provider at its route below. Unconfigured providers remain
disabled. Read [Delivery contract](contracts.md) for which events
become triggers and [Operate](operate.md) for container image, metrics,
and troubleshooting guidance.

## Secrets and tokens

| Variable | What it checks |
| --- | --- |
| `ESHU_WEBHOOK_GITHUB_SECRET` | GitHub `X-Hub-Signature-256` (HMAC SHA-256) |
| `ESHU_WEBHOOK_GITLAB_TOKEN` | Compared with GitLab `X-Gitlab-Token` |
| `ESHU_WEBHOOK_BITBUCKET_SECRET` | Bitbucket `X-Hub-Signature` (HMAC SHA-256) |
| `ESHU_WEBHOOK_PAGERDUTY_SECRET` | PagerDuty `X-PagerDuty-Signature` (`v1=` HMAC SHA-256) |
| `ESHU_WEBHOOK_JIRA_SECRET` | Jira `X-Hub-Signature` (HMAC SHA-256) |
| `ESHU_AWS_FRESHNESS_TOKEN` | Bearer token on AWS EventBridge deliveries |
| `ESHU_GCP_FRESHNESS_TOKEN` | Shared token on GCP Pub/Sub pushes (`Authorization: Bearer` or `X-Eshu-GCP-Freshness-Token`) |
| `ESHU_WEBHOOK_INTAKE_TOKEN` | Bearer token sent to Eshu core |

HMAC is a keyed hash computed from the request body and a shared secret;
matching digests prove the sender holds the secret. GitLab, AWS, and
GCP's shared-token path compare static tokens instead. Every comparison
is timing-safe in `signature.go`, and GitHub's legacy SHA-1 signature
header is not accepted. When rotating a secret, rotate it at the
provider and here together; the service does not hold old and new
secrets concurrently.

Inject these values from a secret store at runtime. Do not bake them
into an image or log them. The service never logs a request body,
secret, token, OIDC claim, or signature.

## GCP Pub/Sub push OIDC

For native Google Cloud Pub/Sub push subscriptions, you can authenticate
requests with Google-signed OIDC ID tokens (`Authorization: Bearer <jwt>`)
without managing a shared secret. Both variables must be set together;
setting only one fails closed at startup.

| Variable | Default | Notes |
| --- | --- | --- |
| `ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` | unset | Expected `aud` claim (matches `--push-auth-token-audience`) |
| `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA` | unset | Allowlisted push service-account email (`email_verified=true` required) |

When enabled, `oidc.go` and `oidc_jwks.go` fetch and cache Google's
published JWKS (`https://www.googleapis.com/oauth2/v3/certs`) using Go's
standard library only, and fail closed unless:

1. The JWT uses `RS256` or `ES256`, carries a known `kid`, and verifies
   cryptographically against the cached JWKS.
2. `iss` is `accounts.google.com` or `https://accounts.google.com`.
3. `aud` matches `ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` exactly.
4. `exp` is present and in the future (`nbf`, if present, is not in the
   future).
5. `email_verified` is boolean `true` and `email` matches
   `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA` (case-insensitive).

If both `ESHU_GCP_FRESHNESS_TOKEN` and the OIDC pair are set, either
path independently authenticates a request: the constant-time
shared-token check runs first (avoiding JWKS lookups on shared-token
deliveries), and OIDC runs only when the shared token does not match.
If neither is configured, GCP deliveries fail closed with `401`.

### Capability tier

- **Current tier (`partial` / offline-proven; `fixture_only` for live
  GCP Pub/Sub)**: OIDC startup config rules, RS256/ES256 verification
  against JWKS, key caching and rotation cooldowns,
  issuer/audience/expiry/service-account checks, dual-auth coexistence
  with `ESHU_GCP_FRESHNESS_TOKEN`, and bounded closed telemetry
  (`auth_path` logs plus `bad_oidc_token` reason) are proven offline
  under `go test -race ./...` with an in-process JWKS test server and
  recorded `testdata/gcp/` fixtures.
- **What is not yet proven**: live Pub/Sub push delivery from GCP
  against `https://www.googleapis.com/oauth2/v3/certs` on a deployed
  environment (not yet verified against a live GCP deployment). Reaching
  `implemented` requires an operator-run live GCP Pub/Sub push delivery
  proof.

## Listen address, routes, and Inspector v2 filters

| Variable | Default | Notes |
| --- | --- | --- |
| `ESHU_WEBHOOK_INTAKE_URL` | none | Core intake base URL, scheme and host only |
| `ESHU_WEBHOOK_LISTEN_ADDR` | `:8080` | Listen address |
| `ESHU_WEBHOOK_MAX_BODY_BYTES` | `1048576` | Largest accepted delivery body (1 MiB) |
| `ESHU_WEBHOOK_GITHUB_PATH` | `/webhooks/github` | GitHub route |
| `ESHU_WEBHOOK_GITLAB_PATH` | `/webhooks/gitlab` | GitLab route |
| `ESHU_WEBHOOK_BITBUCKET_PATH` | `/webhooks/bitbucket` | Bitbucket route |
| `ESHU_WEBHOOK_PAGERDUTY_PATH` | `/webhooks/pagerduty` | PagerDuty route |
| `ESHU_WEBHOOK_JIRA_PATH` | `/webhooks/jira` | Jira route |
| `ESHU_AWS_FRESHNESS_PATH` | `/webhooks/aws/eventbridge` | AWS route |
| `ESHU_GCP_FRESHNESS_PATH` | `/webhook/gcp-freshness` | GCP route |
| `ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES` | `CRITICAL,HIGH` | Inspector v2 severities forwarded to core; others get `202` `inspector2_severity_filtered`. Values: `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, `UNTRIAGED`. Entries are trimmed, case-insensitive, and deduplicated; a blank entry or invalid value stops startup |
| `ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES` | empty (all) | Inspector v2 resource types forwarded to core; a finding with none of them gets `202` `inspector2_resource_type_filtered`. Empty passes every type, including Azure and GCP resources (forwarded with `id` and `type` unchanged apart from trimmed surrounding whitespace, and the AWS envelope's account and region). A non-empty list accepts only the four AWS types, so it excludes Azure and GCP findings; set all four for AWS-only pushes. Values: `AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`, `AWS_ECR_REPOSITORY`, `AWS_LAMBDA_FUNCTION`. Match the collector's `inspector2.findings.resource_types`. Entries are trimmed, case-insensitive, and deduplicated; a blank entry or invalid value stops startup |

## AWS EventBridge rules (GuardDuty, Security Hub, Inspector v2)

Point an EventBridge API Destination at `/webhooks/aws/eventbridge`
(or `ESHU_AWS_FRESHNESS_PATH`) with an `Authorization: Bearer` header
matching `ESHU_AWS_FRESHNESS_TOKEN`.

GuardDuty findings rule pattern:

```json
{
  "source": ["aws.guardduty"],
  "detail-type": ["GuardDuty Finding"]
}
```

Security Hub imported findings rule pattern:

```json
{
  "source": ["aws.securityhub"],
  "detail-type": ["Security Hub Findings - Imported"]
}
```

Inspector v2 findings rule pattern (filter at the rule too so
low-severity bursts from ECR builds or CVE database refreshes do not
flood the API Destination):

```json
{
  "source": ["aws.inspector2"],
  "detail-type": ["Inspector2 Finding"],
  "detail": {
    "severity": ["CRITICAL", "HIGH"],
    "resources": { "type": ["AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"] }
  }
}
```

Drop or adjust `detail.resources` to match
`ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES` and the AWS cloud
collector's `inspector2.findings.resource_types` (introduced in
[eshu-hq/eshu-collector-aws-cloud#94](https://github.com/eshu-hq/eshu-collector-aws-cloud/issues/94)).
All three rules require a 12-digit AWS account ID and non-wildcard
region, and forward only bounded trigger identity (`kind:
"config_change"`, account, region, event ID, timestamp, `service_kind`,
and up to 100 unique `finding_ids` and 100 unique affected
`resource_ids`) to core's `/api/v1/webhook/intake/aws` endpoint.
Finding payloads are never stored here.

## Incident provider scopes and default branch

PagerDuty and Jira events are stamped with a scope ID before reaching
the incident intake endpoint.

| Variable | Notes |
| --- | --- |
| `ESHU_WEBHOOK_PAGERDUTY_SCOPE_ID` | Scope stamped on PagerDuty events |
| `ESHU_WEBHOOK_JIRA_SCOPE_ID` | Scope stamped on Jira events |
| `ESHU_WEBHOOK_DEFAULT_BRANCH` | Fallback branch name when a payload omits it |
