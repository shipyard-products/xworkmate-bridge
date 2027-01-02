package acp

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	EventApprovalRequested = "approval.requested"
	EventApprovalResolved  = "approval.resolved"
	EventQuestionRequested = "question.requested"
	EventQuestionResolved  = "question.resolved"
	EventDiffSummary       = "diff.summary"

	maxApprovalReasonRunes = 500
)

var (
	errInvalidEvent = errors.New("invalid canonical event payload")

	validApprovalRiskLevels = map[string]struct{}{
		"low":      {},
		"medium":   {},
		"high":     {},
		"critical": {},
	}
	validApprovalOutcomes = map[string]struct{}{
		"allowed-once":    {},
		"allowed-session": {},
		"rejected":        {},
		"expired":         {},
		"cancelled":       {},
	}
	validQuestionSelectionModes = map[string]struct{}{
		"single": {},
		"multi":  {},
		"text":   {},
	}
	validQuestionOutcomes = map[string]struct{}{
		"answered":  {},
		"skipped":   {},
		"expired":   {},
		"cancelled": {},
	}
	validDiffFileStatuses = map[string]struct{}{
		"added":    {},
		"modified": {},
		"deleted":  {},
		"renamed":  {},
	}
)

// IsCanonicalMobileEvent reports whether eventType is one of the five
// canonical mobile interaction/summary event types.
func IsCanonicalMobileEvent(eventType string) bool {
	switch strings.TrimSpace(eventType) {
	case EventApprovalRequested, EventApprovalResolved,
		EventQuestionRequested, EventQuestionResolved,
		EventDiffSummary:
		return true
	default:
		return false
	}
}

// ValidateCanonicalSyncEvents checks any canonical mobile event inside a
// session.push batch while leaving legacy/generic event types untouched.
func ValidateCanonicalSyncEvents(events []StoredSyncEvent) error {
	for i, ev := range events {
		if !IsCanonicalMobileEvent(ev.Type) {
			continue
		}
		if err := ValidateCanonicalEventPayload(ev.Type, ev.Payload); err != nil {
			return fmt.Errorf("events[%d] (%s): %w", i, ev.Type, err)
		}
	}
	return nil
}

// ValidateCanonicalEventPayload validates required fields, enum values, and
// safety bounds for canonical mobile event types.
func ValidateCanonicalEventPayload(eventType string, payload map[string]any) error {
	switch strings.TrimSpace(eventType) {
	case EventApprovalRequested:
		return validateApprovalRequestedPayload(payload)
	case EventApprovalResolved:
		return validateApprovalResolvedPayload(payload)
	case EventQuestionRequested:
		return validateQuestionRequestedPayload(payload)
	case EventQuestionResolved:
		return validateQuestionResolvedPayload(payload)
	case EventDiffSummary:
		return validateDiffSummaryPayload(payload)
	default:
		return nil
	}
}

func validateApprovalRequestedPayload(payload map[string]any) error {
	if _, err := requireEventString(payload, "approvalId"); err != nil {
		return err
	}
	if _, err := requireEventString(payload, "tool"); err != nil {
		return err
	}
	reason, err := requireEventString(payload, "reason")
	if err != nil {
		return err
	}
	if utf8.RuneCountInString(reason) > maxApprovalReasonRunes {
		return fmt.Errorf("%w: reason exceeds %d characters", errInvalidEvent, maxApprovalReasonRunes)
	}
	if err := requireEventEnum(payload, "riskLevel", validApprovalRiskLevels); err != nil {
		return err
	}
	if err := requireEventBool(payload, "answerable"); err != nil {
		return err
	}
	if err := requireEventRFC3339(payload, "createdAt"); err != nil {
		return err
	}
	if err := requireEventRFC3339(payload, "expiresAt"); err != nil {
		return err
	}
	return nil
}

func validateApprovalResolvedPayload(payload map[string]any) error {
	if _, err := requireEventString(payload, "approvalId"); err != nil {
		return err
	}
	if err := requireEventEnum(payload, "outcome", validApprovalOutcomes); err != nil {
		return err
	}
	if _, err := requireEventString(payload, "resolvedBy"); err != nil {
		return err
	}
	if err := requireEventRFC3339(payload, "resolvedAt"); err != nil {
		return err
	}
	return nil
}

func validateQuestionRequestedPayload(payload map[string]any) error {
	if _, err := requireEventString(payload, "questionId"); err != nil {
		return err
	}
	if _, err := requireEventString(payload, "prompt"); err != nil {
		return err
	}
	if err := requireEventEnum(payload, "selectionMode", validQuestionSelectionModes); err != nil {
		return err
	}
	mode, _ := payload["selectionMode"].(string)
	if err := requireEventBool(payload, "allowCustomText"); err != nil {
		return err
	}
	if err := requireEventRFC3339(payload, "createdAt"); err != nil {
		return err
	}
	if rawExp, ok := payload["expiresAt"]; ok && rawExp != nil {
		if err := requireEventRFC3339(payload, "expiresAt"); err != nil {
			return err
		}
	}
	if mode == "single" || mode == "multi" {
		opts, ok := payload["options"].([]any)
		if !ok || len(opts) == 0 {
			return fmt.Errorf("%w: options must be a non-empty array for selectionMode %q", errInvalidEvent, mode)
		}
		for i, rawOpt := range opts {
			opt, ok := rawOpt.(map[string]any)
			if !ok {
				return fmt.Errorf("%w: options[%d] must be an object", errInvalidEvent, i)
			}
			if _, err := requireEventString(opt, "id"); err != nil {
				return fmt.Errorf("%w: options[%d].id is required", errInvalidEvent, i)
			}
			if _, err := requireEventString(opt, "label"); err != nil {
				return fmt.Errorf("%w: options[%d].label is required", errInvalidEvent, i)
			}
		}
	}
	return nil
}

func validateQuestionResolvedPayload(payload map[string]any) error {
	if _, err := requireEventString(payload, "questionId"); err != nil {
		return err
	}
	rawSelected, exists := payload["selectedOptionIds"]
	if !exists || rawSelected == nil {
		return fmt.Errorf("%w: selectedOptionIds is required", errInvalidEvent)
	}
	switch typed := rawSelected.(type) {
	case []string:
	case []any:
		for i, item := range typed {
			if _, ok := item.(string); !ok {
				return fmt.Errorf("%w: selectedOptionIds[%d] must be a string", errInvalidEvent, i)
			}
		}
	default:
		return fmt.Errorf("%w: selectedOptionIds must be an array of strings", errInvalidEvent)
	}
	if _, err := requireEventString(payload, "resolvedBy"); err != nil {
		return err
	}
	if err := requireEventRFC3339(payload, "resolvedAt"); err != nil {
		return err
	}
	if rawOutcome, ok := payload["outcome"]; ok && rawOutcome != nil {
		if err := requireEventEnum(payload, "outcome", validQuestionOutcomes); err != nil {
			return err
		}
	}
	return nil
}

func validateDiffSummaryPayload(payload map[string]any) error {
	if _, err := requireEventString(payload, "diffId"); err != nil {
		return err
	}
	rawFiles, ok := payload["files"].([]any)
	if !ok {
		return fmt.Errorf("%w: files must be an array", errInvalidEvent)
	}
	for i, rawFile := range rawFiles {
		file, ok := rawFile.(map[string]any)
		if !ok {
			return fmt.Errorf("%w: files[%d] must be an object", errInvalidEvent, i)
		}
		if _, err := requireEventString(file, "path"); err != nil {
			return fmt.Errorf("%w: files[%d].path is required", errInvalidEvent, i)
		}
		if err := requireEventEnum(file, "status", validDiffFileStatuses); err != nil {
			return fmt.Errorf("%w: files[%d].status invalid", errInvalidEvent, i)
		}
		if err := requireEventNonNegInt(file, "additions"); err != nil {
			return fmt.Errorf("%w: files[%d].additions invalid", errInvalidEvent, i)
		}
		if err := requireEventNonNegInt(file, "deletions"); err != nil {
			return fmt.Errorf("%w: files[%d].deletions invalid", errInvalidEvent, i)
		}
	}
	if err := requireEventNonNegInt(payload, "totalAdditions"); err != nil {
		return err
	}
	if err := requireEventNonNegInt(payload, "totalDeletions"); err != nil {
		return err
	}
	return nil
}

func requireEventString(m map[string]any, key string) (string, error) {
	if m == nil {
		return "", fmt.Errorf("%w: %s is required", errInvalidEvent, key)
	}
	val, ok := m[key].(string)
	if !ok || strings.TrimSpace(val) == "" {
		return "", fmt.Errorf("%w: %s must be a non-empty string", errInvalidEvent, key)
	}
	return strings.TrimSpace(val), nil
}

func requireEventEnum(m map[string]any, key string, allowed map[string]struct{}) error {
	val, err := requireEventString(m, key)
	if err != nil {
		return err
	}
	if _, ok := allowed[val]; !ok {
		return fmt.Errorf("%w: %s has unsupported value %q", errInvalidEvent, key, val)
	}
	return nil
}

func requireEventBool(m map[string]any, key string) error {
	if m == nil {
		return fmt.Errorf("%w: %s is required", errInvalidEvent, key)
	}
	if _, ok := m[key].(bool); !ok {
		return fmt.Errorf("%w: %s must be a boolean", errInvalidEvent, key)
	}
	return nil
}

func requireEventRFC3339(m map[string]any, key string) error {
	val, err := requireEventString(m, key)
	if err != nil {
		return err
	}
	if _, err := time.Parse(time.RFC3339Nano, val); err != nil {
		return fmt.Errorf("%w: %s must be RFC3339 timestamp", errInvalidEvent, key)
	}
	return nil
}

func requireEventNonNegInt(m map[string]any, key string) error {
	if m == nil {
		return fmt.Errorf("%w: %s is required", errInvalidEvent, key)
	}
	raw, ok := m[key]
	if !ok || raw == nil {
		return fmt.Errorf("%w: %s is required", errInvalidEvent, key)
	}
	switch v := raw.(type) {
	case int:
		if v < 0 {
			return fmt.Errorf("%w: %s must be >= 0", errInvalidEvent, key)
		}
		return nil
	case int64:
		if v < 0 {
			return fmt.Errorf("%w: %s must be >= 0", errInvalidEvent, key)
		}
		return nil
	case float64:
		if v < 0 || v != float64(int64(v)) {
			return fmt.Errorf("%w: %s must be a non-negative integer", errInvalidEvent, key)
		}
		return nil
	default:
		return fmt.Errorf("%w: %s must be a non-negative integer", errInvalidEvent, key)
	}
}
