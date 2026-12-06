# Reference

Look-it-up material. If you're learning the service, start
with [concepts](../concepts/README.md) instead; come here
when you need an exact name or default.

| Page | What's in it |
|---|---|
| [Configuration](configuration.md) | Every environment variable, signature check, and secret-handling rule |

Every name in the configuration page is read in `config.go`,
shared-secret comparisons live in `signature.go`, and GCP
Pub/Sub push OIDC verification lives in `oidc.go` and
`oidc_jwks.go`.
