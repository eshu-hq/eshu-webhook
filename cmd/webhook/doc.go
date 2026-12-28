// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

// Command webhook runs the eshu-webhook satellite: a stateless
// verifier/normalizer that submits provider deliveries to core's versioned
// intake API. It stores nothing; without the intake uplink it refuses to
// start.
package main
