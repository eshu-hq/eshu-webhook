// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

const inspector2EC2Payload = `{
  "version": "0",
  "id": "i2-evt-ec2-1",
  "detail-type": "Inspector2 Finding",
  "source": "aws.inspector2",
  "account": "123456789012",
  "time": "2026-10-02T10:00:00Z",
  "region": "eu-central-1",
  "resources": ["i-0abc123456789def0"],
  "detail": {
    "awsAccountId": "999999999999",
    "description": "Inspector description sentinel snapd symlink",
    "findingArn": "arn:aws:inspector2:eu-central-1:123456789012:finding/ec2f1",
    "firstObservedAt": "Wed Sep 04 16:59:44.356 UTC 2024",
    "lastObservedAt": "Wed Sep 04 16:59:44.476 UTC 2024",
    "updatedAt": "Wed Sep 04 17:00:36.951 UTC 2024",
    "packageVulnerabilityDetails": {"vulnerabilityId": "CVE-2024-29069", "sourceUrl": "https://example.invalid/sentinel"},
    "resources": [
      {
        "details": {"awsEc2Instance": {"imageId": "ami-02ff980600c693b38", "ipV4Addresses": ["192.0.2.10"]}},
        "id": "i-0abc123456789def0",
        "partition": "aws",
        "region": "eu-central-1",
        "type": "AWS_EC2_INSTANCE"
      }
    ],
    "severity": "HIGH",
    "status": "ACTIVE",
    "title": "Inspector title sentinel CVE-2024-29069 - snapd",
    "type": "PACKAGE_VULNERABILITY"
  }
}`

const inspector2LambdaPayload = `{
  "version": "0",
  "id": "i2-evt-lambda-1",
  "detail-type": "Inspector2 Finding",
  "source": "aws.inspector2",
  "account": "123456789012",
  "time": "2026-10-02T11:00:00Z",
  "region": "us-east-1",
  "resources": ["arn:aws:lambda:us-east-1:123456789012:function:ingest"],
  "detail": {
    "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/lamf1",
    "severity": "CRITICAL",
    "status": "ACTIVE",
    "title": "lambda title sentinel",
    "resources": [
      {
        "id": "arn:aws:lambda:us-east-1:123456789012:function:ingest",
        "type": "AWS_LAMBDA_FUNCTION"
      }
    ]
  }
}`

// inspector2Event renders one Inspector2 Finding delivery for gate and
// validation cases. resourcesJSON is the raw detail.resources array and
// topResources the raw envelope resources array.
func inspector2Event(severity, resourcesJSON, topResources string) string {
	return fmt.Sprintf(`{"id":"i2-evt-x","detail-type":"Inspector2 Finding","source":"aws.inspector2",`+
		`"account":"123456789012","region":"us-east-1","time":"2026-10-02T12:00:00Z","resources":%s,`+
		`"detail":{"findingArn":"arn:aws:inspector2:us-east-1:123456789012:finding/f1","severity":%q,"status":"CLOSED",`+
		`"resources":%s}}`, topResources, severity, resourcesJSON)
}

func mustInspector2Gate(t *testing.T, severities, resourceTypes string) AWSInspector2Gate {
	t.Helper()
	gate, err := ParseAWSInspector2Gate(severities, resourceTypes)
	if err != nil {
		t.Fatal(err)
	}
	return gate
}

func TestNormalizeAWSFreshnessInspector2Accepted(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		payload          string
		wantEventID      string
		wantRegion       string
		wantResourceType string
		wantResourceID   string
		wantFindingIDs   []string
		wantResourceIDs  []string
		wantObservedAt   string
	}{
		{
			name:             "ec2 package vulnerability",
			payload:          inspector2EC2Payload,
			wantEventID:      "i2-evt-ec2-1",
			wantRegion:       "eu-central-1",
			wantResourceType: "AWS_EC2_INSTANCE",
			wantResourceID:   "i-0abc123456789def0",
			wantFindingIDs:   []string{"arn:aws:inspector2:eu-central-1:123456789012:finding/ec2f1"},
			wantResourceIDs:  []string{"i-0abc123456789def0"},
			wantObservedAt:   "2026-10-02T10:00:00Z",
		},
		{
			name:             "lambda function",
			payload:          inspector2LambdaPayload,
			wantEventID:      "i2-evt-lambda-1",
			wantRegion:       "us-east-1",
			wantResourceType: "AWS_LAMBDA_FUNCTION",
			wantResourceID:   "arn:aws:lambda:us-east-1:123456789012:function:ingest",
			wantFindingIDs:   []string{"arn:aws:inspector2:us-east-1:123456789012:finding/lamf1"},
			wantResourceIDs:  []string{"arn:aws:lambda:us-east-1:123456789012:function:ingest"},
			wantObservedAt:   "2026-10-02T11:00:00Z",
		},
		{
			name: "closed finding forwards because there is no status gate",
			payload: inspector2Event("CRITICAL",
				`[{"id":"i-1","type":"AWS_EC2_INSTANCE"}]`, `["i-1"]`),
			wantEventID:      "i2-evt-x",
			wantRegion:       "us-east-1",
			wantResourceType: "AWS_EC2_INSTANCE",
			wantResourceID:   "i-1",
			wantFindingIDs:   []string{"arn:aws:inspector2:us-east-1:123456789012:finding/f1"},
			wantResourceIDs:  []string{"i-1"},
			wantObservedAt:   "2026-10-02T12:00:00Z",
		},
		{
			name: "detail resources first then unique top-level resources, blanks and dupes dropped",
			payload: inspector2Event("HIGH",
				`[{"id":" i-2 ","type":"AWS_EC2_INSTANCE"},{"id":"","type":"AWS_EC2_INSTANCE"},{"id":"i-2","type":"AWS_EC2_INSTANCE"},{"id":"i-3","type":"AWS_LAMBDA_FUNCTION"}]`,
				`["i-3","i-9"," ","i-2"]`),
			wantEventID:      "i2-evt-x",
			wantRegion:       "us-east-1",
			wantResourceType: "AWS_EC2_INSTANCE",
			wantResourceID:   "i-2",
			wantFindingIDs:   []string{"arn:aws:inspector2:us-east-1:123456789012:finding/f1"},
			wantResourceIDs:  []string{"i-2", "i-3", "i-9"},
			wantObservedAt:   "2026-10-02T12:00:00Z",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := NormalizeAWSFreshness([]byte(tc.payload))
			if err != nil {
				t.Fatal(err)
			}
			if req.APIVersion != APIVersionV1 || req.EventID != tc.wantEventID || req.Kind != "config_change" ||
				req.AccountID != "123456789012" || req.Region != tc.wantRegion || req.ServiceKind != "inspector2" {
				t.Fatalf("identity = %+v", req)
			}
			if req.ResourceType != tc.wantResourceType || req.ResourceID != tc.wantResourceID || req.ObservedAt != tc.wantObservedAt {
				t.Fatalf("resource/observed = %+v", req)
			}
			if !slices.Equal(req.FindingIDs, tc.wantFindingIDs) || !slices.Equal(req.ResourceIDs, tc.wantResourceIDs) {
				t.Fatalf("finding_ids=%v resource_ids=%v", req.FindingIDs, req.ResourceIDs)
			}
		})
	}
}

func TestNormalizeAWSFreshnessInspector2AccountAndTimeComeFromEnvelope(t *testing.T) {
	t.Parallel()

	// detail.awsAccountId is 999999999999 and detail timestamps are in the
	// unstable "Wed Sep 04" format; neither may influence the trigger.
	req, err := NormalizeAWSFreshness([]byte(inspector2EC2Payload))
	if err != nil {
		t.Fatal(err)
	}
	if req.AccountID != "123456789012" || req.ObservedAt != "2026-10-02T10:00:00Z" {
		t.Fatalf("account/observed_at = %q / %q", req.AccountID, req.ObservedAt)
	}
}

func TestNormalizeAWSFreshnessInspector2Gating(t *testing.T) {
	t.Parallel()

	ec2 := `[{"id":"i-1","type":"AWS_EC2_INSTANCE"}]`
	ecr := `[{"id":"arn:aws:ecr:us-east-1:123456789012:repository/app/sha256:abc","type":"AWS_ECR_CONTAINER_IMAGE"}]`
	mixed := `[{"id":"ecr-1","type":"AWS_ECR_CONTAINER_IMAGE"},{"id":"i-7","type":"AWS_EC2_INSTANCE"}]`
	blankIDAllowedType := `[{"id":"","type":"AWS_EC2_INSTANCE"},{"id":"ecr-1","type":"AWS_ECR_CONTAINER_IMAGE"}]`

	cases := []struct {
		name           string
		severities     string
		resourceTypes  string
		payload        string
		wantReason     string
		wantResourceID string
		wantResType    string
	}{
		{name: "default gate ignores low severity", severities: "", payload: inspector2Event("LOW", ec2, `["i-1"]`), wantReason: "inspector2_severity_filtered"},
		{name: "default gate ignores medium", severities: "", payload: inspector2Event("MEDIUM", ec2, `["i-1"]`), wantReason: "inspector2_severity_filtered"},
		{name: "default gate ignores untriaged", severities: "", payload: inspector2Event("UNTRIAGED", ec2, `["i-1"]`), wantReason: "inspector2_severity_filtered"},
		{name: "default gate forwards critical", severities: "", payload: inspector2Event("CRITICAL", ec2, `["i-1"]`), wantResourceID: "i-1", wantResType: "AWS_EC2_INSTANCE"},
		{name: "default gate forwards high with any resource type", severities: "", payload: inspector2Event("HIGH", ecr, `[]`), wantResourceID: "arn:aws:ecr:us-east-1:123456789012:repository/app/sha256:abc", wantResType: "AWS_ECR_CONTAINER_IMAGE"},
		{name: "widened severity forwards medium", severities: "CRITICAL,HIGH,MEDIUM", payload: inspector2Event("MEDIUM", ec2, `["i-1"]`), wantResourceID: "i-1", wantResType: "AWS_EC2_INSTANCE"},
		{name: "ecr-only ignored when allowlist is ec2 and lambda", severities: "", resourceTypes: "AWS_EC2_INSTANCE,AWS_LAMBDA_FUNCTION", payload: inspector2Event("CRITICAL", ecr, `[]`), wantReason: "inspector2_resource_type_filtered"},
		{name: "severity gate runs before resource type gate", severities: "", resourceTypes: "AWS_EC2_INSTANCE", payload: inspector2Event("LOW", ecr, `[]`), wantReason: "inspector2_severity_filtered"},
		{name: "mixed resources pass when any type allowed and primary is first allowed", severities: "", resourceTypes: "AWS_EC2_INSTANCE", payload: inspector2Event("HIGH", mixed, `[]`), wantResourceID: "i-7", wantResType: "AWS_EC2_INSTANCE"},
		{name: "blank-id resource of an allowed type does not pass the gate", severities: "", resourceTypes: "AWS_EC2_INSTANCE", payload: inspector2Event("HIGH", blankIDAllowedType, `[]`), wantReason: "inspector2_resource_type_filtered"},
		{name: "lowercase config values are accepted", severities: "high", resourceTypes: "aws_ec2_instance", payload: inspector2Event("HIGH", ec2, `[]`), wantResourceID: "i-1", wantResType: "AWS_EC2_INSTANCE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gate := mustInspector2Gate(t, tc.severities, tc.resourceTypes)
			req, err := NormalizeAWSFreshnessGated([]byte(tc.payload), gate)
			if tc.wantReason != "" {
				var ignored *AWSIgnoredError
				if !errors.As(err, &ignored) || ignored.Reason != tc.wantReason {
					t.Fatalf("err = %v, want ignored reason %q", err, tc.wantReason)
				}
				if req.EventID != "" || len(req.FindingIDs) != 0 {
					t.Fatalf("ignored decision carried a request: %+v", req)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if req.ResourceID != tc.wantResourceID || req.ResourceType != tc.wantResType {
				t.Fatalf("primary = %q/%q, want %q/%q", req.ResourceID, req.ResourceType, tc.wantResourceID, tc.wantResType)
			}
		})
	}
}

func TestNormalizeAWSFreshnessInspector2MalformedIsInvalidNotIgnored(t *testing.T) {
	t.Parallel()

	ec2 := `[{"id":"i-1","type":"AWS_EC2_INSTANCE"}]`
	tooMany := make([]string, WireSliceLimit+1)
	for i := range tooMany {
		tooMany[i] = fmt.Sprintf(`{"id":"i-%d","type":"AWS_EC2_INSTANCE"}`, i)
	}
	withFinding := func(finding string) string {
		return `{"id":"e","detail-type":"Inspector2 Finding","source":"aws.inspector2","account":"123456789012","region":"us-east-1","detail":` + finding + `}`
	}
	cases := []struct {
		name    string
		payload string
	}{
		{"missing findingArn", withFinding(`{"severity":"HIGH","resources":` + ec2 + `}`)},
		{"blank findingArn", withFinding(`{"findingArn":"  ","severity":"HIGH","resources":` + ec2 + `}`)},
		{"missing severity", withFinding(`{"findingArn":"a","resources":` + ec2 + `}`)},
		{"unknown severity", withFinding(`{"findingArn":"a","severity":"SEVERE","resources":` + ec2 + `}`)},
		{"lowercase severity is not an AWS value", withFinding(`{"findingArn":"a","severity":"high","resources":` + ec2 + `}`)},
		{"no resources key", withFinding(`{"findingArn":"a","severity":"HIGH"}`)},
		{"empty resources", withFinding(`{"findingArn":"a","severity":"HIGH","resources":[]}`)},
		{"resource without id", withFinding(`{"findingArn":"a","severity":"HIGH","resources":[{"type":"AWS_EC2_INSTANCE"}]}`)},
		{"resource without type", withFinding(`{"findingArn":"a","severity":"HIGH","resources":[{"id":"i-1"}]}`)},
		{"missing detail", `{"id":"e","detail-type":"Inspector2 Finding","source":"aws.inspector2","account":"123456789012","region":"us-east-1"}`},
		{"null detail", `{"id":"e","detail-type":"Inspector2 Finding","source":"aws.inspector2","account":"123456789012","region":"us-east-1","detail":null}`},
		{"undecodable detail", `{"id":"e","detail-type":"Inspector2 Finding","source":"aws.inspector2","account":"123456789012","region":"us-east-1","detail":"x"}`},
		{"short account", strings.Replace(inspector2EC2Payload, `"account": "123456789012"`, `"account": "123"`, 1)},
		{"non-digit account", strings.Replace(inspector2EC2Payload, `"account": "123456789012"`, `"account": "12345678901a"`, 1)},
		{"wildcard region", strings.Replace(inspector2EC2Payload, `"region": "eu-central-1",`+"\n"+`  "resources"`, `"region": "eu-*",`+"\n"+`  "resources"`, 1)},
		{"resource_ids over cap", withFinding(`{"findingArn":"a","severity":"HIGH","resources":[` + strings.Join(tooMany, ",") + `]}`)},
		{"finding arn over field cap", withFinding(`{"findingArn":"` + strings.Repeat("a", WireFieldLimit+1) + `","severity":"HIGH","resources":` + ec2 + `}`)},
		// Bounds hold before gating: a LOW finding the default gate would
		// drop is still a 422 when it is oversized, never a 202 ignore.
		{"resource_ids over cap with gate-filtered severity", withFinding(`{"findingArn":"a","severity":"LOW","resources":[` + strings.Join(tooMany, ",") + `]}`)},
		{"finding arn over field cap with gate-filtered severity", withFinding(`{"findingArn":"` + strings.Repeat("a", WireFieldLimit+1) + `","severity":"LOW","resources":` + ec2 + `}`)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// A permissive gate would admit anything; a malformed payload
			// must still fail validation instead of being ignored.
			// The Lambda-only gate filters every EC2 case by resource type,
			// so it pins validation before the resource-type gate as well.
			gates := []AWSInspector2Gate{
				DefaultAWSInspector2Gate(),
				mustInspector2Gate(t, "INFORMATIONAL,LOW,MEDIUM,HIGH,CRITICAL,UNTRIAGED", ""),
				mustInspector2Gate(t, "INFORMATIONAL,LOW,MEDIUM,HIGH,CRITICAL,UNTRIAGED", "AWS_LAMBDA_FUNCTION"),
			}
			for _, gate := range gates {
				_, err := NormalizeAWSFreshnessGated([]byte(tc.payload), gate)
				if err == nil {
					t.Fatal("malformed inspector2 payload normalized without error")
				}
				var ignored *AWSIgnoredError
				if errors.As(err, &ignored) {
					t.Fatalf("malformed payload was ignored (%q), want invalid", ignored.Reason)
				}
			}
		})
	}
}

func TestNormalizeAWSFreshnessInspector2MatchesSourceAndDetailTypeExactly(t *testing.T) {
	t.Parallel()

	// A near-miss falls through to the generic mapping, never the
	// inspector2 one, so it keeps its source as service_kind.
	for _, payload := range []string{
		strings.Replace(inspector2EC2Payload, `"source": "aws.inspector2"`, `"source": "aws.Inspector2"`, 1),
		strings.Replace(inspector2EC2Payload, `"detail-type": "Inspector2 Finding"`, `"detail-type": "Inspector2 Coverage"`, 1),
	} {
		req, err := NormalizeAWSFreshness([]byte(payload))
		if err != nil {
			t.Fatal(err)
		}
		if req.ServiceKind == "inspector2" || len(req.FindingIDs) != 0 {
			t.Fatalf("near-miss treated as inspector2: %+v", req)
		}
	}
}

func TestParseAWSInspector2Gate(t *testing.T) {
	t.Parallel()

	gate, err := ParseAWSInspector2Gate("", "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gate.Severities(), []string{"CRITICAL", "HIGH"}) || len(gate.ResourceTypes()) != 0 {
		t.Fatalf("defaults = %v / %v", gate.Severities(), gate.ResourceTypes())
	}
	gate, err = ParseAWSInspector2Gate(" high , CRITICAL,high ", " AWS_LAMBDA_FUNCTION,aws_ec2_instance ")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gate.Severities(), []string{"HIGH", "CRITICAL"}) ||
		!slices.Equal(gate.ResourceTypes(), []string{"AWS_LAMBDA_FUNCTION", "AWS_EC2_INSTANCE"}) {
		t.Fatalf("parsed = %v / %v", gate.Severities(), gate.ResourceTypes())
	}
	for _, bad := range [][2]string{
		{"URGENT", ""},
		{"HIGH,,LOW", ""},
		{"", "AWS_RDS_INSTANCE"},
		{"", "AWS_EC2_INSTANCE,,AWS_LAMBDA_FUNCTION"},
	} {
		if _, err := ParseAWSInspector2Gate(bad[0], bad[1]); err == nil {
			t.Fatalf("ParseAWSInspector2Gate(%q, %q) = nil, want error", bad[0], bad[1])
		}
	}
}

func TestAWSIgnoredErrorNamesReason(t *testing.T) {
	t.Parallel()

	err := error(&AWSIgnoredError{Reason: "inspector2_severity_filtered"})
	if !strings.Contains(err.Error(), "inspector2_severity_filtered") {
		t.Fatalf("Error() = %q, want reason", err)
	}
}
