// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 eshu-hq

package webhook

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// NormalizeGitHubActions converts a verified workflow_run or workflow_job
// payload into an actions intake request.
func NormalizeGitHubActions(event string, deliveryID string, payload []byte) (ActionsIntakeRequest, error) {
	event = strings.TrimSpace(event)
	if event != "workflow_run" && event != "workflow_job" {
		return ActionsIntakeRequest{}, unsupportedEvent("github actions event", event)
	}
	var decoded struct {
		Action     string `json:"action"`
		Repository struct {
			ID       json.RawMessage `json:"id"`
			FullName string          `json:"full_name"`
		} `json:"repository"`
		WorkflowRun struct {
			ID json.RawMessage `json:"id"`
		} `json:"workflow_run"`
		WorkflowJob struct {
			ID    json.RawMessage `json:"id"`
			RunID json.RawMessage `json:"run_id"`
		} `json:"workflow_job"`
		RunID json.RawMessage `json:"run_id"`
	}
	if err := decodePayload(payload, &decoded); err != nil {
		return ActionsIntakeRequest{}, err
	}
	runID := rawScalar(decoded.WorkflowRun.ID)
	if runID == "" {
		runID = rawScalar(decoded.RunID)
	}
	if runID == "" {
		runID = rawScalar(decoded.WorkflowJob.RunID)
	}
	req := ActionsIntakeRequest{
		APIVersion:   APIVersionV1,
		Provider:     "github",
		DeliveryID:   strings.TrimSpace(deliveryID),
		EventKind:    event,
		Action:       strings.TrimSpace(decoded.Action),
		RepositoryID: rawScalar(decoded.Repository.ID),
		Repository:   strings.ToLower(strings.Trim(strings.TrimSpace(decoded.Repository.FullName), "/")),
		RunID:        runID,
		JobID:        rawScalar(decoded.WorkflowJob.ID),
	}
	if req.DeliveryID == "" || req.Action == "" || req.RepositoryID == "" || req.RunID == "" {
		return ActionsIntakeRequest{}, errors.New("github actions identity is missing required fields")
	}
	if event == "workflow_job" && req.JobID == "" {
		return ActionsIntakeRequest{}, errors.New("github workflow_job identity requires job id")
	}
	if err := CheckWireLengths(map[string]string{
		"delivery_id": req.DeliveryID, "action": req.Action, "repository_id": req.RepositoryID,
		"repository": req.Repository, "run_id": req.RunID, "job_id": req.JobID,
	}); err != nil {
		return ActionsIntakeRequest{}, err
	}
	return req, nil
}

// NormalizePagerDuty converts a verified PagerDuty webhook into an incident
// intake request scoped to the operator-configured scope. It reads the
// Webhooks v3 shape first (event.event_type, event.id, event.data.id with
// the same html_url/self fallbacks core's incident parser uses) and falls
// back to the legacy v2 identity (top-level incident.id,
// messages[0].incident.id).
func NormalizePagerDuty(payload []byte, scopeID string) (IncidentIntakeRequest, error) {
	var event struct {
		Event struct {
			ID   string `json:"id"`
			Type string `json:"event_type"`
			Data struct {
				ID      string `json:"id"`
				HTMLURL string `json:"html_url"`
				Self    string `json:"self"`
			} `json:"data"`
		} `json:"event"`
		Incident struct {
			ID    string `json:"id"`
			Title string `json:"title"`
		} `json:"incident"`
		Messages []struct {
			Incident struct {
				ID string `json:"id"`
			} `json:"incident"`
		} `json:"messages"`
	}
	if err := decodePayload(payload, &event); err != nil {
		return IncidentIntakeRequest{}, err
	}
	var firstMessageIncidentID string
	if len(event.Messages) > 0 {
		firstMessageIncidentID = event.Messages[0].Incident.ID
	}
	resourceID := firstNonEmpty(
		strings.TrimSpace(event.Event.Data.ID),
		strings.TrimSpace(event.Event.Data.HTMLURL),
		strings.TrimSpace(event.Event.Data.Self),
		strings.TrimSpace(event.Incident.ID),
		strings.TrimSpace(firstMessageIncidentID),
	)
	return newIncidentRequest("pagerduty", strings.TrimSpace(event.Event.Type),
		firstNonEmpty(strings.TrimSpace(event.Event.ID), strings.TrimSpace(event.Incident.ID)),
		scopeID, resourceID)
}

// NormalizeJira converts a verified Jira webhook into an incident intake
// request scoped to the operator-configured scope.
func NormalizeJira(payload []byte, scopeID string) (IncidentIntakeRequest, error) {
	var event struct {
		WebhookEvent string `json:"webhookEvent"`
		IssueEventID int64  `json:"issueEventId"`
		Issue        struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"issue"`
	}
	if err := decodePayload(payload, &event); err != nil {
		return IncidentIntakeRequest{}, err
	}
	eventID := strings.TrimSpace(event.Issue.Key)
	if event.IssueEventID > 0 {
		eventID = fmt.Sprintf("%s:%d", eventID, event.IssueEventID)
	}
	return newIncidentRequest("jira", event.WebhookEvent, eventID, scopeID, event.Issue.ID)
}

func newIncidentRequest(provider, eventKind, eventID, scopeID, resourceID string) (IncidentIntakeRequest, error) {
	req := IncidentIntakeRequest{
		APIVersion: APIVersionV1,
		Provider:   provider,
		EventKind:  strings.TrimSpace(eventKind),
		EventID:    strings.TrimSpace(eventID),
		ScopeID:    strings.TrimSpace(scopeID),
		ResourceID: strings.TrimSpace(resourceID),
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
	}
	if req.EventKind == "" || req.EventID == "" || req.ScopeID == "" {
		return IncidentIntakeRequest{}, errors.New("incident trigger requires event_kind, event_id, and scope_id")
	}
	if err := CheckWireLengths(map[string]string{
		"event_kind": req.EventKind, "event_id": req.EventID,
		"scope_id": req.ScopeID, "resource_id": req.ResourceID,
	}); err != nil {
		return IncidentIntakeRequest{}, err
	}
	return req, nil
}
