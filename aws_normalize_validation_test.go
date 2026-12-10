// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestNormalizeAWSFreshnessSecurityDropsFindingPayload(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		payload string
		leaks   []string
	}{
		{"guardduty", guardDutyEC2Payload, []string{"SSH brute force title sentinel", "Sensitive description sentinel", "198.51.100.7"}},
		{"securityhub", securityHubCSPMPayload, []string{"CSPM title sentinel", "CSPM description sentinel"}},
		{"inspector2", inspector2EC2Payload, []string{"Inspector title sentinel", "Inspector description sentinel", "192.0.2.10", "ami-02ff980600c693b38", "example.invalid/sentinel"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := NormalizeAWSFreshness([]byte(tc.payload))
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			for _, leak := range tc.leaks {
				if bytes.Contains(encoded, []byte(leak)) {
					t.Fatalf("intake request leaked %q: %s", leak, encoded)
				}
			}
		})
	}
}

func TestNormalizeAWSFreshnessGenericRegression(t *testing.T) {
	t.Parallel()

	payload := `{"id":"ev-cfg-1","detail-type":"Config Configuration Item Change","account":"123456789012","region":"us-east-1",` +
		`"source":"aws.config","time":"2026-10-01T00:00:00Z",` +
		`"detail":{"resourceType":"AWS::EC2::SecurityGroup","resourceId":"sg-123"},"resources":["arn:aws:ec2:us-east-1:123456789012:security-group/sg-123"]}`
	req, err := NormalizeAWSFreshness([]byte(payload))
	if err != nil {
		t.Fatal(err)
	}
	if req.EventID != "ev-cfg-1" || req.Kind != "Config Configuration Item Change" || req.AccountID != "123456789012" || req.Region != "us-east-1" {
		t.Fatalf("generic aws identity = %+v", req)
	}
	if req.ServiceKind != "aws.config" || req.ResourceType != "AWS::EC2::SecurityGroup" || req.ResourceID != "sg-123" {
		t.Fatalf("generic aws = %+v", req)
	}
	if len(req.FindingIDs) != 0 || len(req.ResourceIDs) != 0 {
		t.Fatalf("generic aws should not populate security slices: %+v", req)
	}
	encoded, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	for _, absent := range []string{`"finding_ids"`, `"resource_ids"`} {
		if bytes.Contains(encoded, []byte(absent)) {
			t.Fatalf("generic wire JSON must omit %s: %s", absent, encoded)
		}
	}
}

func TestNormalizeAWSFreshnessSecurityRejectsInvalid(t *testing.T) {
	t.Parallel()

	huge := strings.Repeat("a", WireFieldLimit+1)
	cases := []struct {
		name    string
		payload string
		wantErr string
	}{
		{"guardduty missing account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","region":"us-east-1","detail":{"id":"f1"}}`, "missing required fields"},
		{"guardduty missing region", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","detail":{"id":"f1"}}`, "missing required fields"},
		{"guardduty missing id", `{"detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":{"id":"f1"}}`, "missing required fields"},
		{"guardduty short account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"id":"f1"}}`, "12-digit"},
		{"guardduty long account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"1234567890123","region":"us-east-1","detail":{"id":"f1"}}`, "12-digit"},
		{"guardduty non-digit account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"12345678901a","region":"us-east-1","detail":{"id":"f1"}}`, "12-digit"},
		{"guardduty unicode digits account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"１２３４５６７８９０１２","region":"us-east-1","detail":{"id":"f1"}}`, "12-digit"},
		{"guardduty wildcard region star", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"*","detail":{"id":"f1"}}`, "wildcard"},
		{"guardduty wildcard region prefix", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-*","detail":{"id":"f1"}}`, "wildcard"},
		{"guardduty missing detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1"}`, "missing detail"},
		{"guardduty null detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":null}`, "missing detail"},
		{"guardduty malformed detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":"bad"}`, "decode aws guardduty detail"},
		{"guardduty missing finding id and arn", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":{"resource":{"resourceType":"Instance"}}}`, "missing finding id or arn"},
		{"guardduty oversize finding arn", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","detail":{"arn":"` + huge + `"}}`, "exceeds"},
		{"guardduty oversize resource id", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123456789012","region":"us-east-1","resources":["` + huge + `"],"detail":{"id":"f1"}}`, "exceeds"},
		{"securityhub missing account", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","region":"us-east-1","detail":{"findings":[{"Id":"f1"}]}}`, "missing required fields"},
		{"securityhub short account", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[{"Id":"f1"}]}}`, "12-digit"},
		{"securityhub non-digit account", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"12345678901z","region":"us-east-1","detail":{"findings":[{"Id":"f1"}]}}`, "12-digit"},
		{"securityhub wildcard region star", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"*","detail":{"findings":[{"Id":"f1"}]}}`, "wildcard"},
		{"securityhub wildcard region suffix", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-*","detail":{"findings":[{"Id":"f1"}]}}`, "wildcard"},
		{"securityhub missing detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1"}`, "missing detail"},
		{"securityhub null detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":null}`, "missing detail"},
		{"securityhub malformed detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":[]}`, "decode aws securityhub detail"},
		{"securityhub empty findings", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[]}}`, "at least one finding"},
		{"securityhub missing finding id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[{"Resources":[{"Type":"AwsS3Bucket","Id":"arn:aws:s3:::b"}]}]}}`, "missing id"},
		{"securityhub second finding missing id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[{"Id":"f1"},{"Id":"  "}]}}`, "missing id"},
		{"securityhub oversize finding id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[{"Id":"` + huge + `"}]}}`, "exceeds"},
		{"securityhub oversize resource id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123456789012","region":"us-east-1","detail":{"findings":[{"Id":"f1","Resources":[{"Id":"` + huge + `"}]}]}}`, "exceeds"},
		{"generic malformed detail", `{"id":"e1","detail-type":"EC2 State Change","source":"aws.ec2","account":"123","region":"us-east-1","detail":"not-an-object"}`, "decode aws freshness detail"},
		{"generic oversize resource id", `{"id":"e1","detail-type":"EC2 State Change","source":"aws.ec2","account":"123","region":"us-east-1","detail":{"resourceId":"` + huge + `"}}`, "exceeds"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			_, err := NormalizeAWSFreshness([]byte(tc.payload))
			if err == nil {
				t.Fatalf("NormalizeAWSFreshness() = nil, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("NormalizeAWSFreshness() error = %q, want substring %q", err.Error(), tc.wantErr)
			}
		})
	}
}

func TestNormalizeAWSFreshnessSecuritySliceCaps(t *testing.T) {
	t.Parallel()

	const limit = WireSliceLimit

	t.Run("securityhub accepts exact limit findings and resources", func(t *testing.T) {
		t.Parallel()
		payload := buildSecurityHubBatchPayload(t, limit, limit, false)
		req, err := NormalizeAWSFreshness(payload)
		if err != nil {
			t.Fatalf("NormalizeAWSFreshness(limit) error = %v", err)
		}
		if len(req.FindingIDs) != limit || len(req.ResourceIDs) != limit {
			t.Fatalf("counts = %d/%d, want %d/%d", len(req.FindingIDs), len(req.ResourceIDs), limit, limit)
		}
		encoded, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		if int64(len(encoded)) > DefaultMaxBodyBytes {
			t.Fatalf("serialized intake body = %d bytes, exceeds %d", len(encoded), DefaultMaxBodyBytes)
		}
	})

	t.Run("securityhub rejects finding_ids over limit", func(t *testing.T) {
		t.Parallel()
		payload := buildSecurityHubBatchPayload(t, limit+1, 1, false)
		_, err := NormalizeAWSFreshness(payload)
		if err == nil || !strings.Contains(err.Error(), "finding_ids") || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v, want finding_ids slice limit error", err)
		}
	})

	t.Run("securityhub rejects resource_ids over limit", func(t *testing.T) {
		t.Parallel()
		payload := buildSecurityHubBatchPayload(t, 1, limit+1, false)
		_, err := NormalizeAWSFreshness(payload)
		if err == nil || !strings.Contains(err.Error(), "resource_ids") || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v, want resource_ids slice limit error", err)
		}
	})

	t.Run("securityhub deduplicates before enforcing slice cap", func(t *testing.T) {
		t.Parallel()
		payload := buildSecurityHubBatchPayload(t, 1, limit+25, true)
		req, err := NormalizeAWSFreshness(payload)
		if err != nil {
			t.Fatalf("NormalizeAWSFreshness(deduped) error = %v", err)
		}
		if len(req.ResourceIDs) != 1 {
			t.Fatalf("len(ResourceIDs) = %d, want 1", len(req.ResourceIDs))
		}
	})

	t.Run("guardduty rejects resource_ids over limit", func(t *testing.T) {
		t.Parallel()
		resources := make([]string, limit+1)
		for i := range resources {
			resources[i] = fmt.Sprintf("arn:aws:s3:::bucket-%03d", i)
		}
		body, err := json.Marshal(map[string]any{
			"id":          "gd-many-res",
			"detail-type": "GuardDuty Finding",
			"source":      "aws.guardduty",
			"account":     "123456789012",
			"region":      "us-east-1",
			"time":        "2026-10-01T00:00:00Z",
			"resources":   resources,
			"detail":      map[string]any{"id": "f-gd-1"},
		})
		if err != nil {
			t.Fatal(err)
		}
		_, err = NormalizeAWSFreshness(body)
		if err == nil || !strings.Contains(err.Error(), "resource_ids") || !strings.Contains(err.Error(), "exceeds") {
			t.Fatalf("error = %v, want resource_ids slice limit error", err)
		}
	})
}

func buildSecurityHubBatchPayload(t *testing.T, findingCount, resourceCount int, duplicateResources bool) []byte {
	t.Helper()
	findings := make([]map[string]any, findingCount)
	for i := range findingCount {
		var resources []map[string]string
		if i == 0 {
			resources = make([]map[string]string, resourceCount)
			for j := range resourceCount {
				resID := fmt.Sprintf("arn:aws:s3:::bucket-%03d", j)
				if duplicateResources {
					resID = "arn:aws:s3:::bucket-shared"
				}
				resources[j] = map[string]string{"Type": "AwsS3Bucket", "Id": resID}
			}
		}
		findings[i] = map[string]any{
			"Id":        fmt.Sprintf("arn:aws:securityhub:us-east-1:123456789012:finding/f-%03d", i),
			"Resources": resources,
		}
	}
	body, err := json.Marshal(map[string]any{
		"id":          "sh-batch-cap",
		"detail-type": "Security Hub Findings - Imported",
		"source":      "aws.securityhub",
		"account":     "123456789012",
		"region":      "us-east-1",
		"time":        "2026-10-01T00:00:00Z",
		"detail":      map[string]any{"findings": findings},
	})
	if err != nil {
		t.Fatal(err)
	}
	return body
}
