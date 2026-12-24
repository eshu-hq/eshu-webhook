# Documentation

This directory holds the operator and contributor documentation for
`eshu-webhook`, the stateless HTTP service that verifies provider
webhook deliveries, normalizes them into Eshu core's intake shape, and
submits them. It stores nothing and never writes facts; core records a
trigger from what it accepts.

If you're running it for the first time, start with
[getting-started.md](getting-started.md) and
[configuration.md](configuration.md). If you're on call, jump straight
to [operate.md](operate.md) and [troubleshoot.md](troubleshoot.md).

| Page | What's in it |
|---|---|
| [Getting started](getting-started.md) | Run locally with environment variables and check `/healthz` and `/readyz` |
| [Configuration](configuration.md) | Every environment variable, signature check, GCP OIDC setting, and AWS EventBridge rule pattern |
| [Delivery contract](contracts.md) | Accepted events per provider, normalization rules, and supported core versions |
| [Boundaries](boundaries.md) | What this service depends on and what stays in Eshu core |
| [Architecture](architecture.md) | Internal file layout and how `eshu-webhook` sits in Eshu |
| [Diagrams](diagrams.md) | Delivery overview and per-request sequence diagrams, with text versions |
| [Operate](operate.md) | Container image, ingress exposure, health endpoints, metrics, and JSON logs |
| [Troubleshoot](troubleshoot.md) | Readiness checks and log `reason` field meanings |
| [Release](release.md) | GHCR image publishing and intake wire-version checks |
| [Contributing](contributing.md) | Local `make` targets before opening a pull request |

A delivery is one webhook HTTP request. Intake is core's API that
receives checked deliveries. A trigger is the record core makes after
accepting one. The [top-level README](../README.md) keeps the short
overview and the five-service platform pipeline diagram.
