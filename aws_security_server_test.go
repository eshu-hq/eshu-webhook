// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestServerAWSSecurityEventBridgeHTTPAndTelemetry(t *testing.T) {
	t.Parallel()

	t.Run("guardduty accepted submits deterministic mirror-valid trigger and records telemetry", func(t *testing.T) {
		t.Parallel()
		o := newObserved(t, nil)
		send := func() {
			req := httptest.NewRequest(http.MethodPost, "/webhooks/aws/eventbridge", strings.NewReader(guardDutyEC2Payload))
			req.Header.Set("Authorization", "Bearer aws-tok")
			rec := o.do(req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
			}
		}
		send()
		o.wantLog(map[string]any{"provider": "aws", "status": float64(202), "outcome": "accepted", "reason": "accepted"})
		send()
		if len(o.core.submitted) != 2 || o.core.submitted[0].route != IntakeRoutes["aws"] {
			t.Fatalf("submissions = %+v, want two aws intakes", o.core.submitted)
		}
		if !bytes.Equal(o.core.submitted[0].body, o.core.submitted[1].body) {
			t.Fatalf("repeated delivery produced non-deterministic wire JSON:\nfirst:  %s\nsecond: %s",
				o.core.submitted[0].body, o.core.submitted[1].body)
		}
		got := assertMirroredAWSIntakeShape(t, o.core.submitted[0].body)
		if got.EventID != "gd-evt-ec2-1" || got.Kind != "config_change" || got.AccountID != "123456789012" || got.Region != "us-east-1" {
			t.Fatalf("identity = %+v", got)
		}
		if got.ServiceKind != "guardduty" || got.ResourceType != "Instance" || got.ResourceID != "i-0abc123456789def0" {
			t.Fatalf("resource = %+v", got)
		}
		wantFindings := []string{"arn:aws:guardduty:us-east-1:123456789012:detector/12abc34d/finding/60b8327345201234567890abcdef1234"}
		wantResources := []string{"i-0abc123456789def0", "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123456789def0"}
		if !slices.Equal(got.FindingIDs, wantFindings) || !slices.Equal(got.ResourceIDs, wantResources) || got.ObservedAt != "2026-10-01T00:00:00Z" {
			t.Fatalf("submitted = %+v", got)
		}
		o.wantSeries(`eshu_webhook_requests_total{provider="aws",outcome="accepted",reason="accepted"} 2`)
	})

	t.Run("securityhub accepted submits deterministic mirror-valid trigger and records telemetry", func(t *testing.T) {
		t.Parallel()
		o := newObserved(t, nil)
		send := func() {
			req := httptest.NewRequest(http.MethodPost, "/webhooks/aws/eventbridge", strings.NewReader(securityHubCSPMPayload))
			req.Header.Set("Authorization", "Bearer aws-tok")
			rec := o.do(req)
			if rec.Code != http.StatusAccepted {
				t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
			}
		}
		send()
		o.wantLog(map[string]any{"provider": "aws", "status": float64(202), "outcome": "accepted", "reason": "accepted"})
		send()
		if len(o.core.submitted) != 2 || o.core.submitted[0].route != IntakeRoutes["aws"] {
			t.Fatalf("submissions = %+v, want two aws intakes", o.core.submitted)
		}
		if !bytes.Equal(o.core.submitted[0].body, o.core.submitted[1].body) {
			t.Fatalf("repeated delivery produced non-deterministic wire JSON:\nfirst:  %s\nsecond: %s",
				o.core.submitted[0].body, o.core.submitted[1].body)
		}
		got := assertMirroredAWSIntakeShape(t, o.core.submitted[0].body)
		if got.EventID != "sh-evt-cspm-1" || got.Kind != "config_change" || got.AccountID != "123456789012" || got.Region != "us-west-2" {
			t.Fatalf("identity = %+v", got)
		}
		if got.ServiceKind != "securityhub" || got.ResourceType != "AwsS3Bucket" || got.ResourceID != "arn:aws:s3:::prod-public-bucket" {
			t.Fatalf("resource = %+v", got)
		}
		wantFindings := []string{"arn:aws:securityhub:us-west-2:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.1/finding/f-cspm-1"}
		if !slices.Equal(got.FindingIDs, wantFindings) || !slices.Equal(got.ResourceIDs, []string{"arn:aws:s3:::prod-public-bucket"}) || got.ObservedAt != "2026-10-01T01:00:00Z" {
			t.Fatalf("submitted = %+v", got)
		}
		o.wantSeries(`eshu_webhook_requests_total{provider="aws",outcome="accepted",reason="accepted"} 2`)
	})

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"guardduty missing finding identity", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":{"title":"LEAK-SENTINEL"}}`},
		{"guardduty invalid account id", `{"id":"e2","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"id":"f1"}}`},
		{"guardduty wildcard region", `{"id":"e3","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"*","detail":{"id":"f1"}}`},
		{"securityhub empty findings", `{"id":"e4","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[]}}`},
		{"securityhub invalid account id", `{"id":"e5","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"bad-account!","region":"us-east-1","detail":{"findings":[{"Id":"f1"}]}}`},
		{"securityhub wildcard region", `{"id":"e6","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-*","detail":{"findings":[{"Id":"f1"}]}}`},
		{"securityhub finding_ids over cap", string(buildSecurityHubBatchPayload(t, WireSliceLimit+1, 1, false))},
	} {
		t.Run("rejected "+tc.name, func(t *testing.T) {
			t.Parallel()
			o := newObserved(t, nil)
			req := httptest.NewRequest(http.MethodPost, "/webhooks/aws/eventbridge", strings.NewReader(tc.payload))
			req.Header.Set("Authorization", "Bearer aws-tok")
			rec := o.do(req)

			if rec.Code != http.StatusUnprocessableEntity {
				t.Fatalf("status = %d, want 422 (%s)", rec.Code, rec.Body.String())
			}
			if len(o.core.submitted) != 0 {
				t.Fatalf("intake calls = %d, want 0", len(o.core.submitted))
			}
			o.wantLog(map[string]any{
				"level":    "WARN",
				"provider": "aws",
				"status":   float64(422),
				"outcome":  "rejected",
				"reason":   "invalid_payload",
			})
			o.wantSeries(`eshu_webhook_requests_total{provider="aws",outcome="rejected",reason="invalid_payload"} 1`)
			if strings.Contains(o.logs.String(), "LEAK-SENTINEL") {
				t.Fatalf("log leaked payload content: %s", o.logs.String())
			}
		})
	}
}

// assertMirroredAWSIntakeShape checks the submitted wire JSON against a local
// mirror of Eshu core's POST /api/v1/webhook/intake/aws validation rules
// verified at eshu-hq/eshu@0743c9e7a5 (go/internal/coordinator/aws/freshness/types.go,
// servicekinds.go, and go/internal/webhook/intake/api.go ignoring unknown fields):
// body <= 1 MiB, api_version == v1, kind in {config_change, cloudtrail_api},
// 12-digit ASCII account_id, non-wildcard region, guardduty/securityhub service_kind,
// non-empty event_id, and non-zero RFC3339 observed_at.
func assertMirroredAWSIntakeShape(t *testing.T, body []byte) AWSIntakeRequest {
	t.Helper()
	if int64(len(body)) > DefaultMaxBodyBytes {
		t.Fatalf("intake body length = %d, exceeds core 1 MiB limit %d", len(body), DefaultMaxBodyBytes)
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatalf("unmarshal raw intake body: %v", err)
	}
	if raw["api_version"] != APIVersionV1 {
		t.Fatalf("api_version = %v, want %q", raw["api_version"], APIVersionV1)
	}
	var got AWSIntakeRequest
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal AWSIntakeRequest: %v", err)
	}
	switch got.Kind {
	case "config_change", "cloudtrail_api":
	default:
		t.Fatalf("core rejects kind %q (must be config_change or cloudtrail_api)", got.Kind)
	}
	if len(got.AccountID) != 12 {
		t.Fatalf("core rejects account_id %q (must be 12 ASCII digits)", got.AccountID)
	}
	for i := range len(got.AccountID) {
		if got.AccountID[i] < '0' || got.AccountID[i] > '9' {
			t.Fatalf("core rejects non-digit account_id %q", got.AccountID)
		}
	}
	if strings.TrimSpace(got.Region) == "" || strings.Contains(got.Region, "*") {
		t.Fatalf("core rejects region %q (must be non-empty and non-wildcard)", got.Region)
	}
	switch got.ServiceKind {
	case "guardduty", "securityhub":
	default:
		t.Fatalf("core rejects security service_kind %q", got.ServiceKind)
	}
	if strings.TrimSpace(got.EventID) == "" {
		t.Fatal("core rejects empty event_id")
	}
	observedAt, err := time.Parse(time.RFC3339Nano, got.ObservedAt)
	if err != nil || observedAt.IsZero() {
		t.Fatalf("core rejects observed_at %q (err=%v)", got.ObservedAt, err)
	}
	return got
}
