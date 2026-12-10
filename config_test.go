// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"slices"
	"strings"
	"testing"
)

func envOf(pairs map[string]string) func(string) string {
	return func(key string) string {
		return pairs[key]
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITHUB_SECRET": "s",
		"ESHU_WEBHOOK_INTAKE_URL":    "https://core:8443",
		"ESHU_WEBHOOK_INTAKE_TOKEN":  "tok",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GitHubPath != "/webhooks/github" || cfg.ListenAddr != ":8080" {
		t.Fatalf("defaults = %+v", cfg)
	}
	if cfg.MaxRequestBodyBytes != DefaultMaxBodyBytes {
		t.Fatalf("MaxRequestBodyBytes = %d", cfg.MaxRequestBodyBytes)
	}
}

func TestLoadConfigRejectsIncomplete(t *testing.T) {
	t.Parallel()

	if _, err := LoadConfig(nil); err == nil {
		t.Fatal("LoadConfig(nil) = nil, want error")
	}
	if _, err := LoadConfig(envOf(nil)); err == nil {
		t.Fatal("LoadConfig(no secrets) = nil, want error")
	}
	if _, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITHUB_SECRET": "s",
		"ESHU_WEBHOOK_INTAKE_URL":    "https://core:8443",
	})); err == nil {
		t.Fatal("LoadConfig(intake URL without token) = nil, want error")
	}
	if _, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITHUB_SECRET": "s",
		"ESHU_WEBHOOK_INTAKE_TOKEN":  "tok",
	})); err == nil {
		t.Fatal("LoadConfig(intake token without URL) = nil, want error")
	}
	if _, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITHUB_SECRET":  "s",
		"ESHU_WEBHOOK_MAX_BODY_BYTES": "huge",
		"ESHU_WEBHOOK_INTAKE_URL":     "https://core:8443",
		"ESHU_WEBHOOK_INTAKE_TOKEN":   "tok",
	})); err == nil {
		t.Fatal("LoadConfig(bad body cap) = nil, want error")
	}
	if _, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITHUB_SECRET":  "s",
		"ESHU_WEBHOOK_MAX_BODY_BYTES": "-5",
	})); err == nil {
		t.Fatal("LoadConfig(negative body cap) = nil, want error")
	}
}

func TestLoadConfigHonorsOverrides(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(envOf(map[string]string{
		"ESHU_WEBHOOK_GITLAB_TOKEN":   "t",
		"ESHU_WEBHOOK_GITHUB_PATH":    "/g",
		"ESHU_WEBHOOK_DEFAULT_BRANCH": "trunk",
		"ESHU_WEBHOOK_MAX_BODY_BYTES": "65536",
		"ESHU_WEBHOOK_LISTEN_ADDR":    "127.0.0.1:9090",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.GitHubPath != "/g" || cfg.DefaultBranch != "trunk" || cfg.MaxRequestBodyBytes != 65536 {
		t.Fatalf("overrides = %+v", cfg)
	}
}

func TestNewServerRequiresUplink(t *testing.T) {
	t.Parallel()

	cfg := testConfig()
	cfg.IntakeURL = ""
	cfg.IntakeToken = ""
	if _, err := NewServer(cfg, nil); err == nil {
		t.Fatal("NewServer(no uplink) = nil, want error")
	}
	cfg = testConfig()
	cfg.IntakeURL = "://bad"
	if _, err := NewServer(cfg, nil); err == nil {
		t.Fatal("NewServer(bad URL) = nil, want error")
	}
}

func TestLoadConfigAllowsGCPFreshnessOIDCOnly(t *testing.T) {
	t.Parallel()

	const (
		wantAudience  = "https://eshu.example.test/webhook/gcp-freshness"
		wantAllowedSA = "push-invoker@example-project.iam.gserviceaccount.com"
	)
	cfg, err := LoadConfig(envOf(map[string]string{
		"ESHU_GCP_FRESHNESS_OIDC_AUDIENCE":   " " + wantAudience + " ",
		"ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA": " " + wantAllowedSA + " ",
		"ESHU_WEBHOOK_INTAKE_URL":            "https://core:8443",
		"ESHU_WEBHOOK_INTAKE_TOKEN":          "tok",
	}))
	if err != nil {
		t.Fatalf("LoadConfig(OIDC only) error = %v, want nil", err)
	}
	if cfg.GCPFreshnessOIDCAudience != wantAudience {
		t.Fatalf("GCPFreshnessOIDCAudience = %q, want %q", cfg.GCPFreshnessOIDCAudience, wantAudience)
	}
	if cfg.GCPFreshnessOIDCAllowedSA != wantAllowedSA {
		t.Fatalf("GCPFreshnessOIDCAllowedSA = %q, want %q", cfg.GCPFreshnessOIDCAllowedSA, wantAllowedSA)
	}
	if cfg.GCPPath != "/webhook/gcp-freshness" {
		t.Fatalf("GCPPath = %q, want /webhook/gcp-freshness", cfg.GCPPath)
	}
}

func TestLoadConfigRejectsPartialGCPFreshnessOIDCConfig(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		env  map[string]string
	}{
		{
			name: "audience without allowed service account",
			env: map[string]string{
				"ESHU_WEBHOOK_GITHUB_SECRET":       "s",
				"ESHU_GCP_FRESHNESS_OIDC_AUDIENCE": "https://eshu.example.test/webhook/gcp-freshness",
				"ESHU_WEBHOOK_INTAKE_URL":          "https://core:8443",
				"ESHU_WEBHOOK_INTAKE_TOKEN":        "tok",
			},
		},
		{
			name: "allowed service account without audience",
			env: map[string]string{
				"ESHU_WEBHOOK_GITHUB_SECRET":         "s",
				"ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA": "push-invoker@example-project.iam.gserviceaccount.com",
				"ESHU_WEBHOOK_INTAKE_URL":            "https://core:8443",
				"ESHU_WEBHOOK_INTAKE_TOKEN":          "tok",
			},
		},
		{
			name: "whitespace allowed service account",
			env: map[string]string{
				"ESHU_WEBHOOK_GITHUB_SECRET":         "s",
				"ESHU_GCP_FRESHNESS_OIDC_AUDIENCE":   "https://eshu.example.test/webhook/gcp-freshness",
				"ESHU_GCP_FRESHNESS_OIDC_ALLOWED_SA": "   ",
				"ESHU_WEBHOOK_INTAKE_URL":            "https://core:8443",
				"ESHU_WEBHOOK_INTAKE_TOKEN":          "tok",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := LoadConfig(envOf(tc.env)); err == nil {
				t.Fatalf("LoadConfig(%s) = nil, want error", tc.name)
			}
		})
	}
}

func TestLoadConfigInspector2GateDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(envOf(map[string]string{"ESHU_AWS_FRESHNESS_TOKEN": "t"}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AWSInspector2Gate.Severities(); !slices.Equal(got, []string{"CRITICAL", "HIGH"}) {
		t.Fatalf("default severities = %v, want [CRITICAL HIGH]", got)
	}
	if got := cfg.AWSInspector2Gate.ResourceTypes(); len(got) != 0 {
		t.Fatalf("default resource types = %v, want empty (all)", got)
	}
}

func TestLoadConfigInspector2GateOverrides(t *testing.T) {
	t.Parallel()

	cfg, err := LoadConfig(envOf(map[string]string{
		"ESHU_AWS_FRESHNESS_TOKEN":                     "t",
		"ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES":     "CRITICAL, HIGH, MEDIUM",
		"ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES": "AWS_EC2_INSTANCE,AWS_LAMBDA_FUNCTION",
	}))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AWSInspector2Gate.Severities(); !slices.Equal(got, []string{"CRITICAL", "HIGH", "MEDIUM"}) {
		t.Fatalf("severities = %v", got)
	}
	if got := cfg.AWSInspector2Gate.ResourceTypes(); !slices.Equal(got, []string{"AWS_EC2_INSTANCE", "AWS_LAMBDA_FUNCTION"}) {
		t.Fatalf("resource types = %v", got)
	}
}

func TestLoadConfigInspector2GateRejectsInvalidValues(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name, key, value string
	}{
		{"unknown severity", "ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES", "CRITICAL,URGENT"},
		{"blank severity entry", "ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES", "HIGH,,LOW"},
		{"unknown resource type", "ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES", "AWS_RDS_INSTANCE"},
		{"blank resource type entry", "ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES", "AWS_EC2_INSTANCE,"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadConfig(envOf(map[string]string{"ESHU_AWS_FRESHNESS_TOKEN": "t", tc.key: tc.value}))
			if err == nil {
				t.Fatalf("LoadConfig(%s=%q) = nil, want startup error", tc.key, tc.value)
			}
			if !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("error %q does not name %s", err, tc.key)
			}
		})
	}
}
