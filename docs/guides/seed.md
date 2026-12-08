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

## AWS EventBridge rules (GuardDuty and Security Hub)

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

Both rules require a 12-digit AWS account ID and non-wildcard
region, and forward only bounded trigger identity (`kind:
"config_change"`, account, region, event ID, timestamp,
`service_kind`, and up to 100 unique `finding_ids` and 100 unique
affected `resource_ids`) to core's `/api/v1/webhook/intake/aws`
endpoint so collectors can re-collect the affected scope. Finding
payloads are never stored here.
