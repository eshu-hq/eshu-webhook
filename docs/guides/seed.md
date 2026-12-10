# Provider setup (there is no seed step)

Let's save you a search: this repo has no `seed` command and
no install step. It's a plain HTTP service. "Seeding" here
means pointing each provider at the right path with the right
secret, and the table in
[configuration](../reference/configuration.md) lists every
route and variable.

The short version:

1. Set the provider's secret, freshness token, or GCP OIDC pair
   (`ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` and
   `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA`) here (for example
   `ESHU_WEBHOOK_GITHUB_SECRET`). Providers you don't configure
   stay off.
2. In the provider, create a webhook pointing at this
   service's matching path (for example `/webhooks/github`)
   with the same secret, so signatures line up.
3. Confirm `/readyz` passes, so deliveries have somewhere to
   go. See [operate](operate.md).

PagerDuty and Jira also need their scope ids
(`ESHU_WEBHOOK_PAGERDUTY_SCOPE_ID`,
`ESHU_WEBHOOK_JIRA_SCOPE_ID`) before their events can be
filed at the incident intake. Rotating a secret? Rotate it
at the provider and here together; we don't carry old and new
side by side.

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

Inspector v2 findings rule pattern:

```json
{
  "source": ["aws.inspector2"],
  "detail-type": ["Inspector2 Finding"]
}
```

Filter at the rule too, so low-severity bursts (an ECR image build
or a CVE database refresh can emit thousands of findings) never
reach the API Destination. This pattern keeps the default
severities (`CRITICAL`, `HIGH`) and, as an example, only EC2 and
Lambda resources. Drop or change the `resources` line to match the
resource types you want pushed:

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

The edge applies the same gates again from
`ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES` (default
`CRITICAL,HIGH`) and `ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES`
(default empty, meaning every type), and answers a dropped delivery
`202` with reason `inspector2_severity_filtered` or
`inspector2_resource_type_filtered`. Keep the resource-type list
equal to the collector's `inspector2.findings.resource_types`.
With the default empty list, every resource type is forwarded,
including the Azure and GCP resources Inspector can report
(`Microsoft.Compute/virtualMachines`,
`compute.googleapis.com/Instance`), with their `id` and `type`
unchanged apart from trimmed surrounding whitespace, and the AWS
envelope's account and region. A non-empty list
accepts only the four AWS types, so it excludes Azure and GCP
findings; set all four (`AWS_EC2_INSTANCE`,
`AWS_ECR_CONTAINER_IMAGE`, `AWS_ECR_REPOSITORY`,
`AWS_LAMBDA_FUNCTION`) for AWS-only pushes. The collector setting
only narrows which raw `cloud_security_finding` facts the
collector emits: a re-collection triggered for a type it does not
emit still refreshes `cloud_resource_vulnerability_posture`, so a
wider edge list costs extra scans but loses nothing.
`inspector2.findings.resource_types` requires
`eshu-collector-aws-cloud` with
[eshu-hq/eshu-collector-aws-cloud#94](https://github.com/eshu-hq/eshu-collector-aws-cloud/issues/94).
A finding that is downgraded below the severity allowlist is not
pushed, so it waits for the scheduled reconcile. `CLOSED` and
`SUPPRESSED` findings are not filtered by status and
forward when they pass both gates.

All three rules require a 12-digit AWS account ID and non-wildcard
region, and forward only bounded trigger identity (`kind:
"config_change"`, account, region, event ID, timestamp,
`service_kind`, and up to 100 unique `finding_ids` and 100 unique
affected `resource_ids`) to core's `/api/v1/webhook/intake/aws`
endpoint so collectors can re-collect the affected scope. Finding
payloads are never stored here.
