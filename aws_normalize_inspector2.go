// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	awsSourceInspector2     = "aws.inspector2"
	awsDetailTypeInspector2 = "Inspector2 Finding"
	awsServiceInspector2    = "inspector2"

	envInspector2Severities    = "ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES"
	envInspector2ResourceTypes = "ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES"
)

// inspector2Severities is every severity Amazon Inspector can emit. A finding
// outside this set is malformed, never merely filtered.
var inspector2Severities = []string{"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL", "UNTRIAGED"}

// inspector2ResourceTypes is the resource-type allowlist vocabulary, matching
// the collector's inspector2.findings.resource_types.
var inspector2ResourceTypes = []string{
	"AWS_EC2_INSTANCE", "AWS_ECR_CONTAINER_IMAGE", "AWS_ECR_REPOSITORY", "AWS_LAMBDA_FUNCTION",
}

// defaultInspector2Severities keeps edge traffic to findings worth an
// event-driven re-collection; lower severities wait for the scheduled
// reconcile.
var defaultInspector2Severities = []string{"CRITICAL", "HIGH"}

// AWSIgnoredError reports a verified, well-formed AWS delivery the edge
// dropped on purpose. The HTTP layer answers it with 202 and never submits it
// to core intake; it is a decision, not a failure.
type AWSIgnoredError struct {
	// Reason is the closed machine reason recorded in telemetry.
	Reason string
}

// Error implements error.
func (e *AWSIgnoredError) Error() string {
	return "aws freshness delivery ignored: " + e.Reason
}

// AWSInspector2Gate is the edge severity and resource-type allowlist for
// Inspector v2 findings. The zero value behaves as the default gate
// (CRITICAL and HIGH, every resource type).
type AWSInspector2Gate struct {
	severities    []string
	resourceTypes []string
}

// DefaultAWSInspector2Gate returns the gate used when nothing is configured.
func DefaultAWSInspector2Gate() AWSInspector2Gate {
	return AWSInspector2Gate{severities: slices.Clone(defaultInspector2Severities)}
}

// ParseAWSInspector2Gate builds a gate from the comma-separated operator
// values of ESHU_AWS_FRESHNESS_INSPECTOR2_SEVERITIES and
// ESHU_AWS_FRESHNESS_INSPECTOR2_RESOURCE_TYPES. Entries are trimmed,
// upper-cased, and de-duplicated in order. An empty severities value selects
// CRITICAL,HIGH; an empty resource-types value allows every type. A blank
// entry or a value outside the closed vocabulary is an error.
func ParseAWSInspector2Gate(severities, resourceTypes string) (AWSInspector2Gate, error) {
	sev, err := parseInspector2List(envInspector2Severities, severities, inspector2Severities)
	if err != nil {
		return AWSInspector2Gate{}, err
	}
	if len(sev) == 0 {
		sev = slices.Clone(defaultInspector2Severities)
	}
	types, err := parseInspector2List(envInspector2ResourceTypes, resourceTypes, inspector2ResourceTypes)
	if err != nil {
		return AWSInspector2Gate{}, err
	}
	return AWSInspector2Gate{severities: sev, resourceTypes: types}, nil
}

func parseInspector2List(name, raw string, allowed []string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		value := strings.ToUpper(strings.TrimSpace(part))
		if value == "" {
			return nil, fmt.Errorf("invalid %s %q: blank entry", name, raw)
		}
		if !slices.Contains(allowed, value) {
			return nil, fmt.Errorf("invalid %s value %q: must be one of %s", name, value, strings.Join(allowed, ","))
		}
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out, nil
}

// Severities returns the effective severity allowlist.
func (g AWSInspector2Gate) Severities() []string {
	if len(g.severities) == 0 {
		return slices.Clone(defaultInspector2Severities)
	}
	return slices.Clone(g.severities)
}

// ResourceTypes returns the resource-type allowlist; empty means every type.
func (g AWSInspector2Gate) ResourceTypes() []string {
	return slices.Clone(g.resourceTypes)
}

func (g AWSInspector2Gate) allowsSeverity(severity string) bool {
	return slices.Contains(g.Severities(), severity)
}

func (g AWSInspector2Gate) allowsResourceType(resourceType string) bool {
	return len(g.resourceTypes) == 0 || slices.Contains(g.resourceTypes, resourceType)
}

// awsInspector2Detail models only the trigger-scoping fields of an Inspector2
// Finding EventBridge detail. Titles, descriptions, package and network
// details, remediation text, scores, and the unstable detail timestamps are
// deliberately excluded.
type awsInspector2Detail struct {
	FindingARN string                  `json:"findingArn"`
	Severity   string                  `json:"severity"`
	Resources  []awsInspector2Resource `json:"resources"`
}

type awsInspector2Resource struct {
	ID   string `json:"id"`
	Type string `json:"type"`
}

func normalizeAWSInspector2(event awsEventBridgeEnvelope, eventID, account, region string, gate AWSInspector2Gate) (AWSIntakeRequest, error) {
	if err := validateAWSSecurityScope(account, region); err != nil {
		return AWSIntakeRequest{}, err
	}
	rawDetail := bytes.TrimSpace(event.Detail)
	if len(rawDetail) == 0 || bytes.Equal(rawDetail, []byte("null")) {
		return AWSIntakeRequest{}, errors.New("aws inspector2 finding is missing detail")
	}
	var detail awsInspector2Detail
	if err := json.Unmarshal(rawDetail, &detail); err != nil {
		return AWSIntakeRequest{}, fmt.Errorf("decode aws inspector2 detail: %w", err)
	}
	findingARN := strings.TrimSpace(detail.FindingARN)
	if findingARN == "" {
		return AWSIntakeRequest{}, errors.New("aws inspector2 finding is missing findingArn")
	}
	severity := strings.TrimSpace(detail.Severity)
	if !slices.Contains(inspector2Severities, severity) {
		return AWSIntakeRequest{}, errors.New("aws inspector2 finding has a missing or unknown severity")
	}
	var (
		resourceIDs []string
		identified  []awsInspector2Resource
		seen        = map[string]struct{}{}
	)
	for _, res := range detail.Resources {
		id, resType := strings.TrimSpace(res.ID), strings.TrimSpace(res.Type)
		resourceIDs = appendUnique(resourceIDs, seen, id)
		if id != "" && resType != "" {
			identified = append(identified, awsInspector2Resource{ID: id, Type: resType})
		}
	}
	if len(identified) == 0 {
		return AWSIntakeRequest{}, errors.New("aws inspector2 finding requires at least one resource with an id and type")
	}
	for _, top := range event.Resources {
		resourceIDs = appendUnique(resourceIDs, seen, top)
	}
	primary, typeAllowed := identified[0], false
	for _, res := range identified {
		if gate.allowsResourceType(res.Type) {
			primary, typeAllowed = res, true
			break
		}
	}
	req := AWSIntakeRequest{
		APIVersion:   APIVersionV1,
		EventID:      eventID,
		Kind:         awsKindConfigChange,
		AccountID:    account,
		Region:       region,
		ServiceKind:  awsServiceInspector2,
		ResourceType: primary.Type,
		ResourceID:   primary.ID,
		ObservedAt:   parseObservedAtWithFallbacks(event.Time),
		FindingIDs:   []string{findingARN},
		ResourceIDs:  resourceIDs,
	}
	// Bounds are enforced before gating so an oversized payload is a 422
	// regardless of which gate would have dropped it.
	if err := validateAWSRequest(req); err != nil {
		return AWSIntakeRequest{}, err
	}
	if !gate.allowsSeverity(severity) {
		return AWSIntakeRequest{}, &AWSIgnoredError{Reason: reasonInspector2SeverityFiltered}
	}
	if !typeAllowed {
		return AWSIntakeRequest{}, &AWSIgnoredError{Reason: reasonInspector2ResourceTypeFiltered}
	}
	return req, nil
}
