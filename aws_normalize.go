// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	awsSourceGuardDuty       = "aws.guardduty"
	awsDetailTypeGuardDuty   = "GuardDuty Finding"
	awsSourceSecurityHub     = "aws.securityhub"
	awsDetailTypeSecurityHub = "Security Hub Findings - Imported"

	awsServiceGuardDuty   = "guardduty"
	awsServiceSecurityHub = "securityhub"
)

type awsEventBridgeEnvelope struct {
	ID         string          `json:"id"`
	DetailType string          `json:"detail-type"`
	Account    string          `json:"account"`
	Region     string          `json:"region"`
	Source     string          `json:"source"`
	Time       string          `json:"time"`
	Detail     json.RawMessage `json:"detail"`
	Resources  []string        `json:"resources"`
}

// awsGuardDutyDetail models only the trigger-scoping fields of a GuardDuty
// Finding EventBridge detail object; descriptions, titles, network telemetry,
// and remediation blobs are deliberately excluded.
type awsGuardDutyDetail struct {
	ID        string               `json:"id"`
	ARN       string               `json:"arn"`
	Partition string               `json:"partition"`
	CreatedAt string               `json:"createdAt"`
	UpdatedAt string               `json:"updatedAt"`
	Resource  awsGuardDutyResource `json:"resource"`
}

type awsGuardDutyResource struct {
	ResourceType    string `json:"resourceType"`
	InstanceDetails *struct {
		InstanceID  string `json:"instanceId"`
		InstanceARN string `json:"instanceArn"`
		ARN         string `json:"arn"`
	} `json:"instanceDetails"`
	AccessKeyDetails *awsGuardDutyAccessKey `json:"accessKeyDetails"`
	S3BucketDetails  []struct {
		ARN  string `json:"arn"`
		Name string `json:"name"`
	} `json:"s3BucketDetails"`
	EKSClusterDetails *struct {
		ARN  string `json:"arn"`
		Name string `json:"name"`
	} `json:"eksClusterDetails"`
	ECSClusterDetails *struct {
		ARN         string `json:"arn"`
		Name        string `json:"name"`
		TaskDetails *struct {
			ARN string `json:"arn"`
		} `json:"taskDetails"`
	} `json:"ecsClusterDetails"`
	RDSDBInstanceDetails *struct {
		DBInstanceARN        string `json:"dbInstanceArn"`
		ARN                  string `json:"arn"`
		DBInstanceIdentifier string `json:"dbInstanceIdentifier"`
		DBClusterIdentifier  string `json:"dbClusterIdentifier"`
	} `json:"rdsDbInstanceDetails"`
	LambdaDetails *struct {
		FunctionARN  string `json:"functionArn"`
		FunctionName string `json:"functionName"`
	} `json:"lambdaDetails"`
	EBSVolumeDetails *struct {
		ScannedVolumeDetails []struct {
			VolumeARN string `json:"volumeArn"`
		} `json:"scannedVolumeDetails"`
	} `json:"ebsVolumeDetails"`
}

type awsGuardDutyAccessKey struct {
	AccessKeyID string `json:"accessKeyId"`
	PrincipalID string `json:"principalId"`
	UserName    string `json:"userName"`
	UserType    string `json:"userType"`
	UserARN     string `json:"userArn"`
	ARN         string `json:"arn"`
}

// awsSecurityHubDetail models only the finding IDs, timestamps, and affected
// resource descriptors of a Security Hub Findings - Imported EventBridge event.
type awsSecurityHubDetail struct {
	Findings []awsSecurityHubFinding `json:"findings"`
}

type awsSecurityHubFinding struct {
	ID        string                   `json:"Id"`
	CreatedAt string                   `json:"CreatedAt"`
	UpdatedAt string                   `json:"UpdatedAt"`
	Resources []awsSecurityHubResource `json:"Resources"`
}

type awsSecurityHubResource struct {
	Type string `json:"Type"`
	ID   string `json:"Id"`
}

// NormalizeAWSFreshness converts a verified EventBridge delivery (bearer
// token auth) into an AWS intake request. GuardDuty Finding and Security Hub
// Findings - Imported events extract finding IDs and affected resources for
// scoped re-collection; all other EventBridge events keep the generic mapping.
func NormalizeAWSFreshness(payload []byte) (AWSIntakeRequest, error) {
	var event awsEventBridgeEnvelope
	if err := decodePayload(payload, &event); err != nil {
		return AWSIntakeRequest{}, err
	}
	eventID := strings.TrimSpace(event.ID)
	detailType := strings.TrimSpace(event.DetailType)
	account := strings.TrimSpace(event.Account)
	region := strings.TrimSpace(event.Region)
	source := strings.TrimSpace(event.Source)
	if eventID == "" || detailType == "" || account == "" || region == "" {
		return AWSIntakeRequest{}, errors.New("aws freshness event is missing required fields")
	}
	switch {
	case source == awsSourceGuardDuty && detailType == awsDetailTypeGuardDuty:
		return normalizeAWSGuardDuty(event, eventID, detailType, account, region)
	case source == awsSourceSecurityHub && detailType == awsDetailTypeSecurityHub:
		return normalizeAWSSecurityHub(event, eventID, detailType, account, region)
	default:
		return normalizeAWSGeneric(event, eventID, detailType, account, region, source)
	}
}

func normalizeAWSGeneric(event awsEventBridgeEnvelope, eventID, detailType, account, region, source string) (AWSIntakeRequest, error) {
	var detail struct {
		ResourceType string `json:"resourceType"`
		ResourceID   string `json:"resourceId"`
	}
	rawDetail := bytes.TrimSpace(event.Detail)
	if len(rawDetail) > 0 && !bytes.Equal(rawDetail, []byte("null")) {
		if err := json.Unmarshal(rawDetail, &detail); err != nil {
			return AWSIntakeRequest{}, fmt.Errorf("decode aws freshness detail: %w", err)
		}
	}
	resourceID := strings.TrimSpace(detail.ResourceID)
	if resourceID == "" && len(event.Resources) > 0 {
		resourceID = strings.TrimSpace(event.Resources[0])
	}
	req := AWSIntakeRequest{
		APIVersion:   APIVersionV1,
		EventID:      eventID,
		Kind:         detailType,
		AccountID:    account,
		Region:       region,
		ServiceKind:  source,
		ResourceType: strings.TrimSpace(detail.ResourceType),
		ResourceID:   resourceID,
		ObservedAt:   parseObservedAtWithFallbacks(event.Time),
	}
	if err := validateAWSRequest(req); err != nil {
		return AWSIntakeRequest{}, err
	}
	return req, nil
}

func normalizeAWSGuardDuty(event awsEventBridgeEnvelope, eventID, detailType, account, region string) (AWSIntakeRequest, error) {
	rawDetail := bytes.TrimSpace(event.Detail)
	if len(rawDetail) == 0 || bytes.Equal(rawDetail, []byte("null")) {
		return AWSIntakeRequest{}, errors.New("aws guardduty finding is missing detail")
	}
	var detail awsGuardDutyDetail
	if err := json.Unmarshal(rawDetail, &detail); err != nil {
		return AWSIntakeRequest{}, fmt.Errorf("decode aws guardduty detail: %w", err)
	}
	findingRef := firstNonEmpty(strings.TrimSpace(detail.ARN), strings.TrimSpace(detail.ID))
	if findingRef == "" {
		return AWSIntakeRequest{}, errors.New("aws guardduty finding is missing finding id or arn")
	}
	resourceIDs := extractGuardDutyResources(detail, account, event.Resources)
	primaryResource := ""
	if len(resourceIDs) > 0 {
		primaryResource = resourceIDs[0]
	}
	req := AWSIntakeRequest{
		APIVersion:   APIVersionV1,
		EventID:      eventID,
		Kind:         detailType,
		AccountID:    account,
		Region:       region,
		ServiceKind:  awsServiceGuardDuty,
		ResourceType: strings.TrimSpace(detail.Resource.ResourceType),
		ResourceID:   primaryResource,
		ObservedAt:   parseObservedAtWithFallbacks(event.Time, detail.UpdatedAt, detail.CreatedAt),
		FindingIDs:   []string{findingRef},
		ResourceIDs:  resourceIDs,
	}
	if err := validateAWSRequest(req); err != nil {
		return AWSIntakeRequest{}, err
	}
	return req, nil
}

func normalizeAWSSecurityHub(event awsEventBridgeEnvelope, eventID, detailType, account, region string) (AWSIntakeRequest, error) {
	rawDetail := bytes.TrimSpace(event.Detail)
	if len(rawDetail) == 0 || bytes.Equal(rawDetail, []byte("null")) {
		return AWSIntakeRequest{}, errors.New("aws securityhub event is missing detail")
	}
	var detail awsSecurityHubDetail
	if err := json.Unmarshal(rawDetail, &detail); err != nil {
		return AWSIntakeRequest{}, fmt.Errorf("decode aws securityhub detail: %w", err)
	}
	if len(detail.Findings) == 0 {
		return AWSIntakeRequest{}, errors.New("aws securityhub event requires at least one finding")
	}
	var (
		findingIDs   []string
		resourceIDs  []string
		resourceType string
		timestamps   = []string{event.Time}
		seenFindings = map[string]struct{}{}
		seenRes      = map[string]struct{}{}
	)
	for _, finding := range detail.Findings {
		findingID := strings.TrimSpace(finding.ID)
		if findingID == "" {
			return AWSIntakeRequest{}, errors.New("aws securityhub finding is missing id")
		}
		findingIDs = appendUnique(findingIDs, seenFindings, findingID)
		timestamps = append(timestamps, finding.UpdatedAt, finding.CreatedAt)
		for _, res := range finding.Resources {
			if resourceType == "" {
				resourceType = strings.TrimSpace(res.Type)
			}
			resourceIDs = appendUnique(resourceIDs, seenRes, res.ID)
		}
	}
	primaryResource := ""
	if len(resourceIDs) > 0 {
		primaryResource = resourceIDs[0]
	}
	req := AWSIntakeRequest{
		APIVersion:   APIVersionV1,
		EventID:      eventID,
		Kind:         detailType,
		AccountID:    account,
		Region:       region,
		ServiceKind:  awsServiceSecurityHub,
		ResourceType: resourceType,
		ResourceID:   primaryResource,
		ObservedAt:   parseObservedAtWithFallbacks(timestamps...),
		FindingIDs:   findingIDs,
		ResourceIDs:  resourceIDs,
	}
	if err := validateAWSRequest(req); err != nil {
		return AWSIntakeRequest{}, err
	}
	return req, nil
}

func extractGuardDutyResources(detail awsGuardDutyDetail, accountID string, topResources []string) []string {
	var resources []string
	seen := map[string]struct{}{}
	add := func(value string) {
		resources = appendUnique(resources, seen, value)
	}
	res := detail.Resource
	if res.InstanceDetails != nil {
		add(firstNonEmpty(
			strings.TrimSpace(res.InstanceDetails.InstanceARN),
			strings.TrimSpace(res.InstanceDetails.ARN),
			strings.TrimSpace(res.InstanceDetails.InstanceID),
		))
	}
	for _, bucket := range res.S3BucketDetails {
		add(firstNonEmpty(strings.TrimSpace(bucket.ARN), strings.TrimSpace(bucket.Name)))
	}
	if res.EKSClusterDetails != nil {
		add(firstNonEmpty(strings.TrimSpace(res.EKSClusterDetails.ARN), strings.TrimSpace(res.EKSClusterDetails.Name)))
	}
	if res.ECSClusterDetails != nil {
		add(firstNonEmpty(strings.TrimSpace(res.ECSClusterDetails.ARN), strings.TrimSpace(res.ECSClusterDetails.Name)))
		if res.ECSClusterDetails.TaskDetails != nil {
			add(res.ECSClusterDetails.TaskDetails.ARN)
		}
	}
	if res.RDSDBInstanceDetails != nil {
		add(firstNonEmpty(
			strings.TrimSpace(res.RDSDBInstanceDetails.DBInstanceARN),
			strings.TrimSpace(res.RDSDBInstanceDetails.ARN),
			strings.TrimSpace(res.RDSDBInstanceDetails.DBInstanceIdentifier),
			strings.TrimSpace(res.RDSDBInstanceDetails.DBClusterIdentifier),
		))
	}
	if res.LambdaDetails != nil {
		add(firstNonEmpty(strings.TrimSpace(res.LambdaDetails.FunctionARN), strings.TrimSpace(res.LambdaDetails.FunctionName)))
	}
	if res.EBSVolumeDetails != nil {
		for _, vol := range res.EBSVolumeDetails.ScannedVolumeDetails {
			add(vol.VolumeARN)
		}
	}
	if res.AccessKeyDetails != nil {
		partition := firstNonEmpty(strings.TrimSpace(detail.Partition), "aws")
		add(guardDutyAccessKeyResource(res.AccessKeyDetails, partition, accountID))
	}
	for _, top := range topResources {
		add(top)
	}
	return resources
}

func guardDutyAccessKeyResource(ak *awsGuardDutyAccessKey, partition, accountID string) string {
	if arn := firstNonEmpty(strings.TrimSpace(ak.ARN), strings.TrimSpace(ak.UserARN)); arn != "" {
		return arn
	}
	userName := strings.TrimSpace(ak.UserName)
	if strings.HasPrefix(userName, "arn:") {
		return userName
	}
	switch strings.TrimSpace(ak.UserType) {
	case "IAMUser":
		if userName != "" {
			return fmt.Sprintf("arn:%s:iam::%s:user/%s", partition, accountID, userName)
		}
	case "Role", "AssumedRole":
		if userName != "" {
			return fmt.Sprintf("arn:%s:iam::%s:role/%s", partition, accountID, userName)
		}
	case "Root":
		return fmt.Sprintf("arn:%s:iam::%s:root", partition, accountID)
	}
	return firstNonEmpty(strings.TrimSpace(ak.PrincipalID), userName, strings.TrimSpace(ak.AccessKeyID))
}

func appendUnique(items []string, seen map[string]struct{}, raw string) []string {
	value := strings.TrimSpace(raw)
	if value == "" {
		return items
	}
	if _, exists := seen[value]; exists {
		return items
	}
	seen[value] = struct{}{}
	return append(items, value)
}

func validateAWSRequest(req AWSIntakeRequest) error {
	if err := CheckWireLengths(map[string]string{
		"event_id": req.EventID, "kind": req.Kind, "account_id": req.AccountID,
		"region": req.Region, "service_kind": req.ServiceKind,
		"resource_type": req.ResourceType, "resource_id": req.ResourceID,
	}); err != nil {
		return err
	}
	if err := checkWireSliceLengths("finding_ids", req.FindingIDs); err != nil {
		return err
	}
	return checkWireSliceLengths("resource_ids", req.ResourceIDs)
}

func checkWireSliceLengths(field string, values []string) error {
	for _, value := range values {
		if len(value) > WireFieldLimit {
			return fmt.Errorf("intake field %q exceeds %d bytes", field, WireFieldLimit)
		}
	}
	return nil
}

func parseObservedAtWithFallbacks(candidates ...string) string {
	for _, raw := range candidates {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if parsed, err := time.Parse(time.RFC3339Nano, raw); err == nil {
			return parsed.UTC().Format(time.RFC3339)
		}
	}
	return time.Now().UTC().Format(time.RFC3339)
}
