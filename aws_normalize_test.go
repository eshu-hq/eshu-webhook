// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

const guardDutyEC2Payload = `{
  "version": "0",
  "id": "gd-evt-ec2-1",
  "detail-type": "GuardDuty Finding",
  "source": "aws.guardduty",
  "account": "123456789012",
  "time": "2026-10-01T00:00:00Z",
  "region": "us-east-1",
  "resources": ["arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123456789def0"],
  "detail": {
    "schemaVersion": "2.0",
    "accountId": "123456789012",
    "region": "us-east-1",
    "partition": "aws",
    "id": "60b8327345201234567890abcdef1234",
    "arn": "arn:aws:guardduty:us-east-1:123456789012:detector/12abc34d/finding/60b8327345201234567890abcdef1234",
    "type": "UnauthorizedAccess:EC2/SSHBruteForce",
    "title": "SSH brute force title sentinel",
    "description": "Sensitive description sentinel 198.51.100.7",
    "severity": 5,
    "createdAt": "2026-10-01T00:00:00.000Z",
    "updatedAt": "2026-10-01T00:00:05.000Z",
    "resource": {
      "resourceType": "Instance",
      "instanceDetails": {
        "instanceId": "i-0abc123456789def0"
      }
    }
  }
}`

const securityHubCSPMPayload = `{
  "version": "0",
  "id": "sh-evt-cspm-1",
  "detail-type": "Security Hub Findings - Imported",
  "source": "aws.securityhub",
  "account": "123456789012",
  "time": "2026-10-01T01:00:00Z",
  "region": "us-west-2",
  "resources": [
    "arn:aws:securityhub:us-west-2:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.1/finding/f-cspm-1"
  ],
  "detail": {
    "findings": [
      {
        "SchemaVersion": "2018-10-08",
        "Id": "arn:aws:securityhub:us-west-2:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.1/finding/f-cspm-1",
        "ProductArn": "arn:aws:securityhub:us-west-2::product/aws/securityhub",
        "GeneratorId": "aws-foundational-security-best-practices/v/1.0.0/S3.1",
        "AwsAccountId": "123456789012",
        "CreatedAt": "2026-10-01T00:55:00.000Z",
        "UpdatedAt": "2026-10-01T00:59:00.000Z",
        "Title": "CSPM title sentinel",
        "Description": "CSPM description sentinel",
        "Resources": [
          {
            "Type": "AwsS3Bucket",
            "Id": "arn:aws:s3:::prod-public-bucket"
          }
        ]
      }
    ]
  }
}`

func TestNormalizeAWSFreshnessGuardDutyResources(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name             string
		payload          string
		wantFindingIDs   []string
		wantResourceType string
		wantResourceID   string
		wantResourceIDs  []string
		wantObservedAt   string
	}{
		{
			name:             "ec2 instance and top-level resource",
			payload:          guardDutyEC2Payload,
			wantFindingIDs:   []string{"arn:aws:guardduty:us-east-1:123456789012:detector/12abc34d/finding/60b8327345201234567890abcdef1234"},
			wantResourceType: "Instance",
			wantResourceID:   "i-0abc123456789def0",
			wantResourceIDs: []string{
				"i-0abc123456789def0",
				"arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123456789def0",
			},
			wantObservedAt: "2026-10-01T00:00:00Z",
		},
		{
			name: "iam assumed role derived arn with id-only finding",
			payload: `{
				"id":"gd-iam-1","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T02:00:00Z",
				"detail":{
					"id":"finding-iam-1","partition":"aws",
					"resource":{
						"resourceType":"AccessKey",
						"accessKeyDetails":{"accessKeyId":"ASIA123","userName":"deploy-role","userType":"AssumedRole"}
					}
				}
			}`,
			wantFindingIDs:   []string{"finding-iam-1"},
			wantResourceType: "AccessKey",
			wantResourceID:   "arn:aws:iam::123456789012:role/deploy-role",
			wantResourceIDs:  []string{"arn:aws:iam::123456789012:role/deploy-role"},
			wantObservedAt:   "2026-10-01T02:00:00Z",
		},
		{
			name: "iam user with updatedAt fallback",
			payload: `{
				"id":"gd-iam-2","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1",
				"detail":{
					"arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f2",
					"updatedAt":"2026-10-01T02:30:00.500Z",
					"resource":{
						"resourceType":"AccessKey",
						"accessKeyDetails":{"userName":"alice","userType":"IAMUser"}
					}
				}
			}`,
			wantFindingIDs:   []string{"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f2"},
			wantResourceType: "AccessKey",
			wantResourceID:   "arn:aws:iam::123456789012:user/alice",
			wantResourceIDs:  []string{"arn:aws:iam::123456789012:user/alice"},
			wantObservedAt:   "2026-10-01T02:30:00Z",
		},
		{
			name: "s3 buckets arn and name plus caller principal",
			payload: `{
				"id":"gd-s3-1","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T03:00:00Z",
				"resources":["arn:aws:s3:::bucket-a","  "],
				"detail":{
					"id":"f-s3","arn":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f-s3",
					"resource":{
						"resourceType":"S3Bucket",
						"s3BucketDetails":[
							{"arn":"arn:aws:s3:::bucket-a","name":"bucket-a"},
							{"name":"bucket-b"}
						],
						"accessKeyDetails":{"userType":"Root"}
					}
				}
			}`,
			wantFindingIDs:   []string{"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/f-s3"},
			wantResourceType: "S3Bucket",
			wantResourceID:   "arn:aws:s3:::bucket-a",
			wantResourceIDs:  []string{"arn:aws:s3:::bucket-a", "bucket-b", "arn:aws:iam::123456789012:root"},
			wantObservedAt:   "2026-10-01T03:00:00Z",
		},
		{
			name: "eks ecs rds lambda ebs resource shapes",
			payload: `{
				"id":"gd-multi-1","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T04:00:00Z",
				"detail":{
					"id":"f-multi",
					"resource":{
						"resourceType":"EKSCluster",
						"eksClusterDetails":{"arn":"arn:aws:eks:us-east-1:123456789012:cluster/prod","name":"prod"},
						"ecsClusterDetails":{"arn":"arn:aws:ecs:us-east-1:123456789012:cluster/app","taskDetails":{"arn":"arn:aws:ecs:us-east-1:123456789012:task/app/t1"}},
						"rdsDbInstanceDetails":{"dbInstanceArn":"arn:aws:rds:us-east-1:123456789012:db:orders"},
						"lambdaDetails":{"functionArn":"arn:aws:lambda:us-east-1:123456789012:function:ingest"},
						"ebsVolumeDetails":{"scannedVolumeDetails":[{"volumeArn":"arn:aws:ec2:us-east-1:123456789012:volume/vol-1"}]}
					}
				}
			}`,
			wantFindingIDs:   []string{"f-multi"},
			wantResourceType: "EKSCluster",
			wantResourceID:   "arn:aws:eks:us-east-1:123456789012:cluster/prod",
			wantResourceIDs: []string{
				"arn:aws:eks:us-east-1:123456789012:cluster/prod",
				"arn:aws:ecs:us-east-1:123456789012:cluster/app",
				"arn:aws:ecs:us-east-1:123456789012:task/app/t1",
				"arn:aws:rds:us-east-1:123456789012:db:orders",
				"arn:aws:lambda:us-east-1:123456789012:function:ingest",
				"arn:aws:ec2:us-east-1:123456789012:volume/vol-1",
			},
			wantObservedAt: "2026-10-01T04:00:00Z",
		},
		{
			name: "access key explicit arn",
			payload: `{
				"id":"gd-iam-3","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T05:00:00Z",
				"detail":{
					"id":"f-ak-arn",
					"resource":{
						"resourceType":"AccessKey",
						"accessKeyDetails":{"arn":"arn:aws:iam::123456789012:user/explicit"}
					}
				}
			}`,
			wantFindingIDs:   []string{"f-ak-arn"},
			wantResourceType: "AccessKey",
			wantResourceID:   "arn:aws:iam::123456789012:user/explicit",
			wantResourceIDs:  []string{"arn:aws:iam::123456789012:user/explicit"},
			wantObservedAt:   "2026-10-01T05:00:00Z",
		},
		{
			name: "access key arn in userName and principal id fallback",
			payload: `{
				"id":"gd-iam-4","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T05:00:00Z",
				"detail":{
					"id":"f-ak-user-arn",
					"resource":{
						"resourceType":"AccessKey",
						"accessKeyDetails":{"userName":"arn:aws:iam::123456789012:role/already-arn","userType":"Role"}
					}
				}
			}`,
			wantFindingIDs:   []string{"f-ak-user-arn"},
			wantResourceType: "AccessKey",
			wantResourceID:   "arn:aws:iam::123456789012:role/already-arn",
			wantResourceIDs:  []string{"arn:aws:iam::123456789012:role/already-arn"},
			wantObservedAt:   "2026-10-01T05:00:00Z",
		},
		{
			name: "access key fallback to principal id",
			payload: `{
				"id":"gd-iam-5","detail-type":"GuardDuty Finding","source":"aws.guardduty",
				"account":"123456789012","region":"us-east-1","time":"2026-10-01T05:00:00Z",
				"detail":{
					"id":"f-ak-fallback",
					"resource":{
						"resourceType":"AccessKey",
						"accessKeyDetails":{"principalId":"AROA123:sess","accessKeyId":"ASIA999"}
					}
				}
			}`,
			wantFindingIDs:   []string{"f-ak-fallback"},
			wantResourceType: "AccessKey",
			wantResourceID:   "AROA123:sess",
			wantResourceIDs:  []string{"AROA123:sess"},
			wantObservedAt:   "2026-10-01T05:00:00Z",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			req, err := NormalizeAWSFreshness([]byte(tc.payload))
			if err != nil {
				t.Fatalf("NormalizeAWSFreshness() error = %v", err)
			}
			if req.APIVersion != APIVersionV1 || req.ServiceKind != "guardduty" || req.Kind != "GuardDuty Finding" {
				t.Fatalf("header fields = %+v", req)
			}
			if req.AccountID != "123456789012" || req.Region != "us-east-1" {
				t.Fatalf("scope = %s/%s", req.AccountID, req.Region)
			}
			if req.ResourceType != tc.wantResourceType || req.ResourceID != tc.wantResourceID {
				t.Fatalf("resource = %q/%q, want %q/%q", req.ResourceType, req.ResourceID, tc.wantResourceType, tc.wantResourceID)
			}
			if !slices.Equal(req.FindingIDs, tc.wantFindingIDs) {
				t.Fatalf("FindingIDs = %v, want %v", req.FindingIDs, tc.wantFindingIDs)
			}
			if !slices.Equal(req.ResourceIDs, tc.wantResourceIDs) {
				t.Fatalf("ResourceIDs = %v, want %v", req.ResourceIDs, tc.wantResourceIDs)
			}
			if req.ObservedAt != tc.wantObservedAt {
				t.Fatalf("ObservedAt = %q, want %q", req.ObservedAt, tc.wantObservedAt)
			}
		})
	}
}

func TestNormalizeAWSFreshnessSecurityHub(t *testing.T) {
	t.Parallel()

	t.Run("single cspm finding", func(t *testing.T) {
		t.Parallel()
		req, err := NormalizeAWSFreshness([]byte(securityHubCSPMPayload))
		if err != nil {
			t.Fatalf("NormalizeAWSFreshness() error = %v", err)
		}
		if req.APIVersion != APIVersionV1 || req.ServiceKind != "securityhub" || req.Kind != "Security Hub Findings - Imported" {
			t.Fatalf("header = %+v", req)
		}
		if req.EventID != "sh-evt-cspm-1" || req.AccountID != "123456789012" || req.Region != "us-west-2" {
			t.Fatalf("identity = %+v", req)
		}
		if req.ResourceType != "AwsS3Bucket" || req.ResourceID != "arn:aws:s3:::prod-public-bucket" {
			t.Fatalf("resource = %q/%q", req.ResourceType, req.ResourceID)
		}
		wantFindings := []string{"arn:aws:securityhub:us-west-2:123456789012:subscription/aws-foundational-security-best-practices/v/1.0.0/S3.1/finding/f-cspm-1"}
		if !slices.Equal(req.FindingIDs, wantFindings) {
			t.Fatalf("FindingIDs = %v, want %v", req.FindingIDs, wantFindings)
		}
		if !slices.Equal(req.ResourceIDs, []string{"arn:aws:s3:::prod-public-bucket"}) {
			t.Fatalf("ResourceIDs = %v", req.ResourceIDs)
		}
		if req.ObservedAt != "2026-10-01T01:00:00Z" {
			t.Fatalf("ObservedAt = %q, want 2026-10-01T01:00:00Z", req.ObservedAt)
		}
	})

	t.Run("multi-finding guardduty-sourced and cspm batch with dedup", func(t *testing.T) {
		t.Parallel()
		payload := `{
			"id":"sh-evt-batch-1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub",
			"account":"123456789012","region":"us-east-1",
			"resources":["arn:aws:securityhub:us-east-1:123456789012:product/aws/guardduty/f1"],
			"detail":{"findings":[
				{
					"Id":"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/gd-1",
					"ProductArn":"arn:aws:securityhub:us-east-1::product/aws/guardduty",
					"UpdatedAt":"2026-10-01T06:00:00.250Z",
					"Resources":[
						{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-111"},
						{"Type":"AwsIamRole","Id":"arn:aws:iam::123456789012:role/app"}
					]
				},
				{
					"Id":"arn:aws:securityhub:us-east-1:123456789012:subscription/cis/v/1.4.0/1.1/finding/cspm-2",
					"ProductArn":"arn:aws:securityhub:us-east-1::product/aws/securityhub",
					"Resources":[
						{"Type":"AwsEc2Instance","Id":"arn:aws:ec2:us-east-1:123456789012:instance/i-111"},
						{"Type":"AwsRdsDbInstance","Id":"arn:aws:rds:us-east-1:123456789012:db:main"}
					]
				}
			]}
		}`
		req, err := NormalizeAWSFreshness([]byte(payload))
		if err != nil {
			t.Fatalf("NormalizeAWSFreshness() error = %v", err)
		}
		if req.ServiceKind != "securityhub" || req.ResourceType != "AwsEc2Instance" || req.ResourceID != "arn:aws:ec2:us-east-1:123456789012:instance/i-111" {
			t.Fatalf("req = %+v", req)
		}
		wantFindings := []string{
			"arn:aws:guardduty:us-east-1:123456789012:detector/d1/finding/gd-1",
			"arn:aws:securityhub:us-east-1:123456789012:subscription/cis/v/1.4.0/1.1/finding/cspm-2",
		}
		wantResources := []string{
			"arn:aws:ec2:us-east-1:123456789012:instance/i-111",
			"arn:aws:iam::123456789012:role/app",
			"arn:aws:rds:us-east-1:123456789012:db:main",
		}
		if !slices.Equal(req.FindingIDs, wantFindings) || !slices.Equal(req.ResourceIDs, wantResources) || req.ObservedAt != "2026-10-01T06:00:00Z" {
			t.Fatalf("req = %+v", req)
		}
	})

	t.Run("finding with no resources leaves resource fields empty", func(t *testing.T) {
		t.Parallel()
		payload := `{"id":"sh-evt-empty-res","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub",` +
			`"account":"123456789012","region":"us-east-1","time":"2026-10-01T07:00:00Z",` +
			`"detail":{"findings":[{"Id":"finding-only-1","Resources":[]}]}}`
		req, err := NormalizeAWSFreshness([]byte(payload))
		if err != nil {
			t.Fatalf("NormalizeAWSFreshness() error = %v", err)
		}
		if req.ResourceID != "" || len(req.ResourceIDs) != 0 || !slices.Equal(req.FindingIDs, []string{"finding-only-1"}) {
			t.Fatalf("req = %+v", req)
		}
	})
}

func TestNormalizeAWSFreshnessSecurityDropsFindingPayload(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		payload string
		leaks   []string
	}{
		{"guardduty", guardDutyEC2Payload, []string{"SSH brute force title sentinel", "Sensitive description sentinel", "198.51.100.7"}},
		{"securityhub", securityHubCSPMPayload, []string{"CSPM title sentinel", "CSPM description sentinel"}},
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
	}{
		{"guardduty missing account", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","region":"us-east-1","detail":{"id":"f1"}}`},
		{"guardduty missing region", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","detail":{"id":"f1"}}`},
		{"guardduty missing id", `{"detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"id":"f1"}}`},
		{"guardduty missing detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1"}`},
		{"guardduty null detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":null}`},
		{"guardduty malformed detail", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":"bad"}`},
		{"guardduty missing finding id and arn", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"resource":{"resourceType":"Instance"}}}`},
		{"guardduty oversize finding arn", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","detail":{"arn":"` + huge + `"}}`},
		{"guardduty oversize resource id", `{"id":"e1","detail-type":"GuardDuty Finding","source":"aws.guardduty","account":"123","region":"us-east-1","resources":["` + huge + `"],"detail":{"id":"f1"}}`},
		{"securityhub missing account", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","region":"us-east-1","detail":{"findings":[{"Id":"f1"}]}}`},
		{"securityhub missing detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1"}`},
		{"securityhub null detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":null}`},
		{"securityhub malformed detail", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":[]}`},
		{"securityhub empty findings", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[]}}`},
		{"securityhub missing finding id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[{"Resources":[{"Type":"AwsS3Bucket","Id":"arn:aws:s3:::b"}]}]}}`},
		{"securityhub second finding missing id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[{"Id":"f1"},{"Id":"  "}]}}`},
		{"securityhub oversize finding id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[{"Id":"` + huge + `"}]}}`},
		{"securityhub oversize resource id", `{"id":"e1","detail-type":"Security Hub Findings - Imported","source":"aws.securityhub","account":"123","region":"us-east-1","detail":{"findings":[{"Id":"f1","Resources":[{"Id":"` + huge + `"}]}]}}`},
		{"generic malformed detail", `{"id":"e1","detail-type":"EC2 State Change","source":"aws.ec2","account":"123","region":"us-east-1","detail":"not-an-object"}`},
		{"generic oversize resource id", `{"id":"e1","detail-type":"EC2 State Change","source":"aws.ec2","account":"123","region":"us-east-1","detail":{"resourceId":"` + huge + `"}}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := NormalizeAWSFreshness([]byte(tc.payload)); err == nil {
				t.Fatal("NormalizeAWSFreshness() = nil, want error")
			}
		})
	}
}
