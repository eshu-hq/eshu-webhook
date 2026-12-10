// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"errors"
	"slices"
	"testing"
)

// The multi-cloud payloads below are trimmed from the Azure and GCP samples in
// https://docs.aws.amazon.com/inspector/latest/user/eventbridge-integration.html.
// The envelope account and region are always AWS; the resource carries its own
// provider, providerAccountId, providerOrgId, and region, which must never
// reach the trigger identity.
const (
	inspector2AzureVMPayload = `{
  "version": "0",
  "id": "a1b2c3d4-1111-2222-3333-444455556666",
  "detail-type": "Inspector2 Finding",
  "source": "aws.inspector2",
  "account": "123456789012",
  "time": "2024-09-04T17:00:36Z",
  "region": "us-east-1",
  "resources": [
    "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourcegroups/example-rg/providers/microsoft.compute/virtualmachines/example-vm"
  ],
  "detail": {
    "awsAccountId": "123456789012",
    "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/{{FINDING_ID}}",
    "resources": [
      {
        "details": {"vm": {"type": "Standard_D2s_v3", "vmName": "example-vm"}},
        "id": "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourcegroups/example-rg/providers/microsoft.compute/virtualmachines/example-vm",
        "provider": "AZURE",
        "providerAccountId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "providerOrgId": "11111111-2222-3333-4444-555555555555",
        "region": "eastus",
        "type": "Microsoft.Compute/virtualMachines"
      }
    ],
    "severity": "MEDIUM",
    "status": "ACTIVE",
    "title": "CVE-2024-29069 - snapd",
    "type": "PACKAGE_VULNERABILITY"
  }
}`

	inspector2GCPVMPayload = `{
  "version": "0",
  "id": "d4e5f6a7-4444-5555-6666-777788889999",
  "detail-type": "Inspector2 Finding",
  "source": "aws.inspector2",
  "account": "123456789012",
  "time": "2024-09-04T17:00:36Z",
  "region": "us-east-1",
  "resources": ["projects/my-project/zones/us-central1-a/instances/example-vm"],
  "detail": {
    "awsAccountId": "123456789012",
    "findingArn": "arn:aws:inspector2:us-east-1:123456789012:finding/{{FINDING_ID}}",
    "resources": [
      {
        "details": {"vm": {"type": "e2-medium", "vmName": "example-vm"}},
        "id": "projects/my-project/zones/us-central1-a/instances/example-vm",
        "provider": "GCP",
        "providerAccountId": "my-project",
        "providerOrgId": "987654321098",
        "region": "us-central1-a",
        "tags": {"env": "prod"},
        "type": "compute.googleapis.com/Instance"
      }
    ],
    "severity": "MEDIUM",
    "status": "ACTIVE",
    "title": "CVE-2024-29069 - snapd",
    "type": "PACKAGE_VULNERABILITY"
  }
}`
)

const allAWSInspector2Types = "AWS_EC2_INSTANCE,AWS_ECR_CONTAINER_IMAGE,AWS_ECR_REPOSITORY,AWS_LAMBDA_FUNCTION"

func TestNormalizeAWSFreshnessInspector2NonAWSResourceUsesEnvelopeIdentity(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		payload        string
		wantResourceID string
		wantType       string
	}{
		{
			name:           "azure virtual machine",
			payload:        inspector2AzureVMPayload,
			wantResourceID: "/subscriptions/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/resourcegroups/example-rg/providers/microsoft.compute/virtualmachines/example-vm",
			wantType:       "Microsoft.Compute/virtualMachines",
		},
		{
			name:           "gcp compute engine vm",
			payload:        inspector2GCPVMPayload,
			wantResourceID: "projects/my-project/zones/us-central1-a/instances/example-vm",
			wantType:       "compute.googleapis.com/Instance",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Widen severity so the sample's MEDIUM finding reaches the
			// resource-type gate under test.
			gate := mustInspector2Gate(t, "CRITICAL,HIGH,MEDIUM", "")
			req, err := NormalizeAWSFreshnessGated([]byte(tc.payload), gate)
			if err != nil {
				t.Fatal(err)
			}
			if req.AccountID != "123456789012" || req.Region != "us-east-1" || req.ServiceKind != "inspector2" {
				t.Fatalf("identity must come from the envelope: %+v", req)
			}
			if req.ResourceID != tc.wantResourceID || req.ResourceType != tc.wantType {
				t.Fatalf("resource = %q/%q, want verbatim %q/%q", req.ResourceID, req.ResourceType, tc.wantResourceID, tc.wantType)
			}
			if !slices.Equal(req.ResourceIDs, []string{tc.wantResourceID}) {
				t.Fatalf("resource_ids = %v", req.ResourceIDs)
			}
		})
	}
}

func TestNormalizeAWSFreshnessInspector2NonAWSResourceHonorsResourceTypeAllowlist(t *testing.T) {
	t.Parallel()

	for name, payload := range map[string]string{
		"azure": inspector2AzureVMPayload,
		"gcp":   inspector2GCPVMPayload,
	} {
		t.Run(name+" ignored by an AWS-only allowlist", func(t *testing.T) {
			t.Parallel()
			gate := mustInspector2Gate(t, "CRITICAL,HIGH,MEDIUM", allAWSInspector2Types)
			_, err := NormalizeAWSFreshnessGated([]byte(payload), gate)
			var ignored *AWSIgnoredError
			if !errors.As(err, &ignored) || ignored.Reason != "inspector2_resource_type_filtered" {
				t.Fatalf("err = %v, want ignored inspector2_resource_type_filtered", err)
			}
		})
		t.Run(name+" still severity gated under the default gate", func(t *testing.T) {
			t.Parallel()
			_, err := NormalizeAWSFreshnessGated([]byte(payload), DefaultAWSInspector2Gate())
			var ignored *AWSIgnoredError
			if !errors.As(err, &ignored) || ignored.Reason != "inspector2_severity_filtered" {
				t.Fatalf("err = %v, want ignored inspector2_severity_filtered", err)
			}
		})
	}
}
