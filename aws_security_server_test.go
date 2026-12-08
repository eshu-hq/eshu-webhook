// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServerAWSSecurityEventBridgeHTTPAndTelemetry(t *testing.T) {
	t.Parallel()

	t.Run("guardduty accepted submits trigger and records telemetry", func(t *testing.T) {
		t.Parallel()
		o := newObserved(t, nil)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/aws/eventbridge", strings.NewReader(guardDutyEC2Payload))
		req.Header.Set("Authorization", "Bearer aws-tok")
		rec := o.do(req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
		}
		if len(o.core.submitted) != 1 || o.core.submitted[0].route != IntakeRoutes["aws"] {
			t.Fatalf("submissions = %+v, want one aws intake", o.core.submitted)
		}
		var raw map[string]any
		if err := json.Unmarshal(o.core.submitted[0].body, &raw); err != nil {
			t.Fatal(err)
		}
		if raw["api_version"] != APIVersionV1 {
			t.Fatalf("api_version = %v, want %q", raw["api_version"], APIVersionV1)
		}
		var got AWSIntakeRequest
		if err := json.Unmarshal(o.core.submitted[0].body, &got); err != nil {
			t.Fatal(err)
		}
		if got.ServiceKind != "guardduty" || got.ResourceID != "i-0abc123456789def0" || len(got.FindingIDs) != 1 {
			t.Fatalf("submitted = %+v", got)
		}
		o.wantLog(map[string]any{"provider": "aws", "status": float64(202), "outcome": "accepted", "reason": "accepted"})
		o.wantSeries(`eshu_webhook_requests_total{provider="aws",outcome="accepted",reason="accepted"} 1`)
	})

	t.Run("securityhub accepted submits trigger and records telemetry", func(t *testing.T) {
		t.Parallel()
		o := newObserved(t, nil)
		req := httptest.NewRequest(http.MethodPost, "/webhooks/aws/eventbridge", strings.NewReader(securityHubCSPMPayload))
		req.Header.Set("Authorization", "Bearer aws-tok")
		rec := o.do(req)

		if rec.Code != http.StatusAccepted {
			t.Fatalf("status = %d, want 202 (%s)", rec.Code, rec.Body.String())
		}
		if len(o.core.submitted) != 1 || o.core.submitted[0].route != IntakeRoutes["aws"] {
			t.Fatalf("submissions = %+v, want one aws intake", o.core.submitted)
		}
		var got AWSIntakeRequest
		if err := json.Unmarshal(o.core.submitted[0].body, &got); err != nil {
			t.Fatal(err)
		}
		if got.APIVersion != APIVersionV1 || got.ServiceKind != "securityhub" || got.ResourceID != "arn:aws:s3:::prod-public-bucket" || len(got.FindingIDs) != 1 {
			t.Fatalf("submitted = %+v", got)
		}
		o.wantLog(map[string]any{"provider": "aws", "status": float64(202), "outcome": "accepted", "reason": "accepted"})
		o.wantSeries(`eshu_webhook_requests_total{provider="aws",outcome="accepted",reason="accepted"} 1`)
	})

	for _, tc := range []struct {
		name    string
		payload string
	}{
		{"guardduty missing finding identity", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"title":"LEAK-SENTINEL"}}`},
		{"securityhub empty findings", `{"id":"e2","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[]}}`},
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
