# Delivery contract

Git hosts and cloud services send webhooks as HTTP callbacks signaling
that state changed. Eshu treats those callbacks as hints to refresh
what it knows. `eshu-webhook` sits at the edge: it proves a delivery
came from the named provider, rewrites it into core's intake form, and
submits it.

See [Architecture diagrams](architecture.md#diagrams) for the provider
overview and one-delivery sequence diagram, with captions and text
versions.

## One delivery, start to finish

Input is one `POST` per delivery on a configured provider path carrying
the provider's signature or token header. Bodies over the configured
size cap are rejected (default `1048576` bytes, 1 MiB).

`eshu-webhook` reads the body within the cap, checks the signature or
token (a failed check returns `401` and stops), and rewrites known
events into the intake form. Unknown events and verified deliveries
that cannot be rewritten return `422`. The service posts the form to
core with the configured intake bearer token, and core's response
decides the final status: `202` for accepted work, `409` for a
conflicting delivery, or `502` when the hand-off fails.

Output consists of those intake posts, one JSON log line per provider
request on stderr, and Prometheus metrics on `GET /metrics`.

## Accepted events and normalization

Only verified, mapped events become triggers. This service never writes
facts, and unmapped events are rejected:

- **GitHub**: `push`; `pull_request` mapped to `pull_request_merged`
  (an unmerged close carries an `ignored` decision); `workflow_run` and
  `workflow_job` route to the actions intake. A signed `ping` answers
  `202` locally with reason `ping` and makes no intake call.
- **GitLab**: `push` and merged merge requests.
- **Bitbucket**: `repo:push` and `pullrequest:fulfilled`.
- **PagerDuty and Jira**: incident-style events sent to the incident
  intake. Each requires its configured scope ID (see
  [Configuration](configuration.md#incident-provider-scopes-and-default-branch)).
- **AWS EventBridge (generic, GuardDuty, Security Hub)**: checked with
  a bearer token (`ESHU_AWS_FRESHNESS_TOKEN`). Generic EventBridge
  events keep their `source` as `service_kind` and extract
  `detail.resourceId` (falling back to `resources[0]`). GuardDuty
  (`source: "aws.guardduty"`, `detail-type: "GuardDuty Finding"`) and
  Security Hub (`source: "aws.securityhub"`, `detail-type: "Security
  Hub Findings - Imported"`) deliveries require a 12-digit ASCII
  `account` and non-wildcard `region`, and normalize to
  `kind: "config_change"` with `service_kind: "guardduty"` or
  `"securityhub"` plus bounded `finding_ids` and affected
  `resource_ids` (at most 100 unique entries per slice, 4096 bytes per
  entry; exceeding bounds returns `422`) and primary `resource_id` /
  `resource_type` for scoped re-collection. Raw finding titles,
  descriptions, and action blobs are dropped. See
  [AWS EventBridge rules](configuration.md#aws-eventbridge-rules-guardduty-security-hub-inspector-v2)
  for rule patterns.
- **AWS Inspector v2**: `source: "aws.inspector2"` and
  `detail-type: "Inspector2 Finding"` (matched exactly) use the same
  envelope rules and normalize to `kind: "config_change"`,
  `service_kind: "inspector2"`. `account_id` and `region` come from the
  EventBridge envelope, never from `detail.awsAccountId`; `observed_at`
  is the envelope `time` (detail timestamps are not parsed).
  `finding_ids` is `[detail.findingArn]`; `resource_ids` are the unique
  non-empty `detail.resources[].id` values followed by the top-level
  `resources`, and the primary `resource_id` / `resource_type` is the
  first `detail.resources` entry that passes the resource-type gate,
  verbatim apart from trimmed surrounding whitespace. Inspector also
  reports Azure and GCP resources (`detail.resources[].provider`
  `AZURE` or `GCP`, with types such as
  `Microsoft.Compute/virtualMachines` or
  `compute.googleapis.com/Instance`); they are forwarded the same way,
  with `id` and `type` unchanged apart from trimmed surrounding
  whitespace, and `account_id` / `region` still taken from the AWS
  envelope rather than the resource's `provider`, `providerAccountId`,
  `providerOrgId`, or `region`. A missing `findingArn`, a `severity`
  outside `INFORMATIONAL`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`,
  `UNTRIAGED`, or no resource with both an `id` and a `type` returns
  `422` `invalid_payload` with no intake call. There is no status gate:
  `CLOSED` and `SUPPRESSED` findings forward like `ACTIVE` ones so core
  can retract them. Two inbound filters run, severity first and then
  resource type; a well-formed delivery dropped by either filter gets
  `202` with `{"status":"ignored","decision":"ignored","reason":"..."}`,
  no intake call, and `outcome="ignored"` in telemetry. Reasons are
  `inspector2_severity_filtered` and
  `inspector2_resource_type_filtered`. An empty resource-type allowlist
  (the default) passes every type, AWS or not. A non-empty allowlist
  accepts only the four AWS types, so setting it drops Azure and GCP
  findings with `inspector2_resource_type_filtered`; operators who want
  AWS-only pushes set all four AWS types (`AWS_EC2_INSTANCE`,
  `AWS_ECR_CONTAINER_IMAGE`, `AWS_ECR_REPOSITORY`,
  `AWS_LAMBDA_FUNCTION`). A finding whose severity is downgraded below
  the allowlist is not pushed and waits for the scheduled reconcile.
  Configure filters with `ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES` and
  `ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES` (see
  [Configuration](configuration.md#listen-address-routes-and-inspector-v2-filters)).
- **GCP Pub/Sub**: push messages for Cloud Asset Inventory changes,
  checked with either a shared token (`Authorization: Bearer` or
  `X-Eshu-GCP-Freshness-Token`) or a Google-signed Pub/Sub push OIDC ID
  token (`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` +
  `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`). The first-subscription welcome
  message is answered locally (`202`, reason `welcome_message`) and is
  not sent to core. OIDC verification is proven offline against a local
  JWKS test server and recorded `testdata/gcp/` fixtures (`partial` /
  `fixture_only` for live GCP Pub/Sub; live deployed proof remains
  unrun).

## Intake routes and wire version

Per `intake.go`, the service posts to five versioned routes:

- `/api/v1/webhook/intake/repository`
- `/api/v1/webhook/intake/actions`
- `/api/v1/webhook/intake/incident`
- `/api/v1/webhook/intake/aws`
- `/api/v1/webhook/intake/gcp`

Every submission carries intake API version `v1`.

## Supported core versions

`eshu-webhook` and Eshu core ship separately over intake API version `v1`
(`api_version` on every submission; core accepts absent or `v1` and
rejects anything else with `unsupported_api_version`).
`compatibility_test.go` pins this exact string on the wire for every
intake family.

- Oldest supported core build: Eshu `main` at `50ba1f2a70` (2026-10-30),
  the first commit carrying the `webhook-intake` host serving the `v1`
  API. The `v1` intake API package itself first appeared at
  `39289ff019` (2026-10-28), which has no standalone host.
- Newest checked core build: Eshu `main` at `d2eca4fb01` (2026-11-01).
  The `v1` wire code in `go/internal/webhook/intake/api.go` and the
  `webhook-intake` host are unchanged on the wire since `39289ff019`.
  Raise this line when a newer core build is checked.
- Deployment packaging: `eshu-webhook` is packaged alongside Eshu core
  in [`eshu-deploy`](https://github.com/eshu-hq/eshu-deploy) over the
  `v1` intake contract.

Update this section whenever the intake wire version or supported core
baseline changes.

For the Go package summary, see `doc.go`.
