# The delivery contract

Git hosts and other tools send webhooks, which are just HTTP
callbacks saying "something changed." Eshu treats those
callbacks as hints to refresh what it knows. This service
sits at the edge: it proves a delivery really came from the
named provider, rewrites it into core's intake form, and
submits it.

See [diagrams](diagrams.md) for the overview and
the one-delivery sequence, with captions and text versions.

## One delivery, start to finish

Data in is one `POST` per delivery, on a provider path,
carrying the provider's signature or token header. Bodies
over the size cap are rejected. The cap defaults to 1 MiB
(1048576 bytes).

In prose: we read the body within the cap, check the
signature or token (a bad check gets `401` and stops), then
rewrite known events into the intake form. Unknown events
get `422`, and so does a verified delivery we can't rewrite.
We post the form to core with the configured intake bearer token and core's
answer decides the final status: `202` for accepted work,
`409` for a conflicting delivery, `502` when the hand-off
itself fails.

Data out is those intake posts, one JSON log line per
provider request on stderr, and metrics on `GET /metrics`.

## Which events we accept

Only verified, mapped events become triggers. We never write
facts, and anything the code doesn't map is turned away:

- GitHub: `push`; `pull_request` mapped to
  `pull_request_merged` (an unmerged close carries an
  `ignored` decision); `workflow_run` and `workflow_job` go
  to the actions intake. A signed `ping` answers `202`
  locally with reason `ping` and makes no intake call.
- GitLab: `push` and merged merge requests.
- Bitbucket: `repo:push` and `pullrequest:fulfilled`.
- PagerDuty and Jira: incident-style events, sent to the
  incident intake. Each needs its configured scope id (see
  [configuration](configuration.md)).
- AWS: EventBridge freshness deliveries, checked with a
  bearer token (`ESHU_AWS_FRESHNESS_TOKEN`). Generic EventBridge events keep their
  `source` as `service_kind` and extract `detail.resourceId`
  (falling back to `resources[0]`). GuardDuty
  (`source: "aws.guardduty"`, `detail-type: "GuardDuty Finding"`)
  and Security Hub (`source: "aws.securityhub"`,
  `detail-type: "Security Hub Findings - Imported"`) deliveries
  require a 12-digit ASCII `account` and non-wildcard `region`,
  and are normalized to `kind: "config_change"` with
  `service_kind: "guardduty"` / `"securityhub"` plus bounded
  `finding_ids` and affected `resource_ids` (at most 100 unique
  entries per slice, 4096 bytes per entry; exceeding bounds
  returns `422`) and primary `resource_id` / `resource_type` for
  scoped re-collection. Raw finding titles, descriptions, and
  action blobs are dropped. See [configuration](configuration.md#aws-eventbridge-rules-guardduty-security-hub-inspector-v2)
  for EventBridge rule patterns.
- AWS Inspector v2 (`source: "aws.inspector2"`, `detail-type:
  "Inspector2 Finding"`, matched exactly) uses the same envelope
  rules and normalizes to `kind: "config_change"`,
  `service_kind: "inspector2"`. `account_id` and `region` come from
  the EventBridge envelope, never from `detail.awsAccountId`;
  `observed_at` is the envelope `time` (the detail timestamps are
  not parsed). `finding_ids` is `[detail.findingArn]`;
  `resource_ids` are the unique non-empty `detail.resources[].id`
  values followed by the top-level `resources`, and the primary
  `resource_id` / `resource_type` is the first `detail.resources`
  entry that passes the resource-type gate, verbatim apart from
  trimmed surrounding whitespace. Inspector also
  reports Azure and GCP resources (`detail.resources[].provider`
  `AZURE` or `GCP`, with types such as
  `Microsoft.Compute/virtualMachines` or
  `compute.googleapis.com/Instance`); they are forwarded the same
  way, with their `id` and `type` unchanged apart from trimmed
  surrounding whitespace, and `account_id` /
  `region` still taken from the AWS envelope, never from the
  resource's `provider`, `providerAccountId`, `providerOrgId`, or
  `region`. A missing
  `findingArn`, a `severity` outside `INFORMATIONAL`, `LOW`,
  `MEDIUM`, `HIGH`, `CRITICAL`, `UNTRIAGED`, or no resource with
  both an `id` and a `type` returns `422` `invalid_payload` and
  nothing is sent to core. There is no status gate: `CLOSED` and
  `SUPPRESSED` findings forward like `ACTIVE` ones, so core can
  retract them.
  Two inbound filters run, severity first and then resource type, and a
  well-formed delivery either filter drops is answered `202` with
  `{"status":"ignored","decision":"ignored","reason":"..."}`, no
  intake call, and `outcome="ignored"` in telemetry. Reasons are
  `inspector2_severity_filtered` and
  `inspector2_resource_type_filtered`. An empty resource-type
  allowlist (the default) passes every type, AWS or not. A non-empty
  allowlist accepts only the four AWS types, so setting it drops
  Azure and GCP findings with `inspector2_resource_type_filtered`;
  operators who want AWS-only pushes set all four AWS types
  (`AWS_EC2_INSTANCE`, `AWS_ECR_CONTAINER_IMAGE`,
  `AWS_ECR_REPOSITORY`, `AWS_LAMBDA_FUNCTION`). A finding whose severity is
  downgraded below the allowlist is not pushed; it waits for the
  scheduled reconcile. Filters are set with
  `ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES` and
  `ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES` (see
  [configuration](configuration.md)).
- GCP: Pub/Sub push messages for Cloud Asset Inventory
  changes, checked with either a shared token (`Authorization:
  Bearer` or `X-Eshu-GCP-Freshness-Token`) or a Google-signed
  Pub/Sub push OIDC ID token (`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE`
  + `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`). The first-subscription
  welcome message is answered locally (`202`, reason
  `welcome_message`) and isn't sent to core. OIDC verification is
  currently proven offline against a local JWKS test server and
  recorded `testdata/gcp/` fixtures (`partial` / `fixture_only`
  for live GCP Pub/Sub; live deployed proof remains unrun).

The intake routes, per `intake.go`, are
`/api/v1/webhook/intake/repository`,
`/api/v1/webhook/intake/actions`,
`/api/v1/webhook/intake/incident`,
`/api/v1/webhook/intake/aws`, and
`/api/v1/webhook/intake/gcp`. Every submission carries
intake API version `v1`.

## Which core versions we speak to

The supported core range matches the wire compatibility check recorded
in the top-level [README](../README.md#supported-core-versions): Eshu
`main` from `50ba1f2a70` (2026-10-30, the first build with the
`webhook-intake` host) through `d2eca4fb01` (2026-11-01, the newest
build checked). No tagged core release carried the host at that check.
Core tags ended at `v0.0.3-pre-release-18`. If you change the wire
version, change this range in the same change. `compatibility_test.go`
pins the `v1` string.

For the package-level summary see `doc.go`.
