# Troubleshoot eshu-webhook

Start with `/readyz`. If providers report failures and
`/readyz` fails too, core or the network path to core is your
problem, not the signatures. That's the most common 3 AM
answer.

If `/readyz` is fine, read the `reason` field in the logs:

- `bad_signature` or `bad_token`: the secret here and the
  secret at the provider disagree. Check which one changed
  last.
- `bad_oidc_token`: GCP Pub/Sub push OIDC verification failed.
  Confirm `ESHU_GCP_FRESHNESS_OIDC_AUDIENCE` matches the
  subscription's `--push-auth-token-audience` exactly,
  `ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA` matches the push service
  account email, the token is not expired, and the pod can reach
  `https://www.googleapis.com/oauth2/v3/certs` over HTTPS.
- `oversized_body`: raise `ESHU_WEBHOOK_MAX_BODY_BYTES`, or
  find out why deliveries grew.
- `unsupported_event`: the provider sent an event we don't
  map. See the list in [contracts](contracts.md).
- `delivery_conflict` (`409`): core already has this
  delivery. Usually a retry of one that actually landed.
- `intake_failed` (`502`): the hand-off to core failed. Note
  that GitHub won't retry a failed delivery on its own, so a
  `502` has to be redelivered by hand from GitHub's delivery
  log.

Reasons worth knowing also include `accepted`, `ping`,
`invalid_payload`, `inspector2_severity_filtered`, and
`inspector2_resource_type_filtered`. The last two are `202`
`ignored` answers: the Inspector v2 filter dropped a valid
finding on purpose (see
[configuration](configuration.md#aws-eventbridge-rules-guardduty-security-hub-inspector-v2)).

Startup failures almost always mean configuration: no provider
secret, token, or OIDC pair set, or only one of the intake URL and
token. The process refuses to start rather than run half-configured.
Double-check names in
[configuration](configuration.md).
