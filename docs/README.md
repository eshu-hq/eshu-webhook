# Documentation

This directory holds the operator and contributor documentation for
`eshu-webhook`, the stateless HTTP service that verifies provider
webhook deliveries, normalizes them into Eshu core's intake shape, and
submits them. It stores nothing and never writes facts; core records a
trigger from what it accepts.

If you are setting up the service for the first time, start with
[Configuration](configuration.md). If you are on call, jump to
[Operate](operate.md).

| Page | What is in it |
| --- | --- |
| [Architecture](architecture.md) | Place in Eshu, service shape, boundaries, and delivery/sequence diagrams |
| [Configuration](configuration.md) | Local quick start, every environment variable, signature checks, GCP Pub/Sub OIDC, and AWS EventBridge rules |
| [Delivery contract](contracts.md) | Accepted events per provider, normalization rules, intake routes, and supported core versions |
| [Operate](operate.md) | Container image, ingress exposure, health endpoints, metrics, JSON logs, troubleshooting, and GHCR releases |
| [Telemetry reference](reference/telemetry.md) | Metrics vocabulary, W3C `traceparent`/`tracestate` propagation, canonical JSON log schema, and redaction guarantees |
| [ADR-0001: Stdlib trace propagation](decisions/ADR-0001-stdlib-trace-propagation.md) | Decision record preserving the zero-dependency stdlib boundary for tracing and logging |
| [Contributing](../CONTRIBUTING.md) | Local `make` targets, CI lanes, fixtures, and coverage floor |
| [Security](../SECURITY.md) | Supported versions and private vulnerability reporting |

A delivery is one webhook HTTP request. Intake is core's API that
receives checked deliveries. A trigger is the record core makes after
accepting one. The [top-level README](../README.md) keeps the short
overview and the five-service platform pipeline diagram.
