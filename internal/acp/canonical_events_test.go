package acp

import (
	"strings"
	"testing"

	"xworkmate-bridge/internal/shared"
)

func TestSyncRPCCanonicalMobileEvents(t *testing.T) {
	_, httpSrv := newSyncTestServer(t, nil)
	tok := "tok-tenant-a-secret-123456"
	now := "2027-01-03T00:00:00Z"
	exp := "2027-01-03T00:10:00Z"

	// 1. Reject invalid canonical event payload (-32602 / invalid_event).
	_, badResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-canon-1",
		"expectedRevision": 0,
		"events": []map[string]any{
			{
				"seq":     1,
				"type":    EventApprovalRequested,
				"payload": map[string]any{"approvalId": "a1"},
			},
		},
	})
	if code, data := rpcErrorCode(badResp); code != -32602 || data["errorCode"] != "invalid_event" {
		t.Fatalf("expected -32602/invalid_event, got code=%d data=%v", code, data)
	}

	// 2. Reject reason > 500 chars.
	_, badReason := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-canon-1",
		"expectedRevision": 0,
		"events": []map[string]any{
			{
				"seq":  1,
				"type": EventApprovalRequested,
				"payload": map[string]any{
					"approvalId": "a1",
					"tool":       "shell.exec",
					"reason":     strings.Repeat("x", 501),
					"riskLevel":  "high",
					"answerable": true,
					"createdAt":  now,
					"expiresAt":  exp,
				},
			},
		},
	})
	if code, data := rpcErrorCode(badReason); code != -32602 || data["errorCode"] != "invalid_event" {
		t.Fatalf("expected -32602/invalid_event for long reason, got code=%d data=%v", code, data)
	}

	// 3. Push all 5 canonical mobile events + 1 legacy event cleanly.
	_, pushResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-canon-1",
		"title":            "Canonical Mobile Sync",
		"expectedRevision": 0,
		"events": []map[string]any{
			{"seq": 1, "role": "user", "content": "Run deploy"},
			{
				"seq":  2,
				"type": EventApprovalRequested,
				"payload": map[string]any{
					"approvalId": "a1", "tool": "shell.exec", "reason": "Run deploy",
					"riskLevel": "high", "answerable": true, "createdAt": now, "expiresAt": exp,
				},
			},
			{
				"seq":  3,
				"type": EventApprovalResolved,
				"payload": map[string]any{
					"approvalId": "a1", "outcome": "allowed-once", "resolvedBy": "acc-a", "resolvedAt": now,
				},
			},
			{
				"seq":  4,
				"type": EventQuestionRequested,
				"payload": map[string]any{
					"questionId": "q1", "prompt": "Select region", "selectionMode": "multi",
					"allowCustomText": true,
					"options":         []map[string]any{{"id": "jp", "label": "Tokyo"}, {"id": "us", "label": "Oregon"}},
					"createdAt":       now,
				},
			},
			{
				"seq":  5,
				"type": EventQuestionResolved,
				"payload": map[string]any{
					"questionId": "q1", "selectedOptionIds": []string{"jp"}, "resolvedBy": "acc-a", "resolvedAt": now, "outcome": "answered",
				},
			},
			{
				"seq":  6,
				"type": EventDiffSummary,
				"payload": map[string]any{
					"diffId":         "d1",
					"files":          []map[string]any{{"path": "api/ecosystem.go", "status": "modified", "additions": 2, "deletions": 2}},
					"totalAdditions": 2,
					"totalDeletions": 2,
					"artifactRef":    "tasks/s1/r1/diff.patch",
				},
			},
		},
	})
	if code, _ := rpcErrorCode(pushResp); code != 0 {
		t.Fatalf("expected canonical push ok, got %v", pushResp)
	}

	// 4. Pull with afterSeq=1 returns the 5 canonical events in order.
	_, pullResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.pull", map[string]any{
		"sessionId": "sess-canon-1",
		"afterSeq":  1,
	})
	pullRes := shared.AsMap(pullResp["result"])
	events, _ := pullRes["events"].([]any)
	if len(events) != 5 || pullRes["truncated"] != false {
		t.Fatalf("expected 5 canonical events, got %v", pullRes)
	}
	wantTypes := []string{
		EventApprovalRequested,
		EventApprovalResolved,
		EventQuestionRequested,
		EventQuestionResolved,
		EventDiffSummary,
	}
	for i, want := range wantTypes {
		ev := shared.AsMap(events[i])
		if ev["type"] != want {
			t.Fatalf("event[%d].type = %v, want %s", i, ev["type"], want)
		}
	}

	// 5. Cross-tenant caller cannot see sess-canon-1.
	_, crossPull := callSyncRPC(t, httpSrv.URL, "tok-tenant-b-secret-654321", "xworkmate.sync.session.pull", map[string]any{
		"sessionId": "sess-canon-1",
	})
	if code, _ := rpcErrorCode(crossPull); code != -32004 {
		t.Fatalf("expected -32004 cross-tenant pull, got %d (%v)", code, crossPull)
	}

	// 6. Stale expectedRevision returns -32009 sync_conflict.
	_, conflictResp := callSyncRPC(t, httpSrv.URL, tok, "xworkmate.sync.session.push", map[string]any{
		"sessionId":        "sess-canon-1",
		"expectedRevision": 0,
		"events":           []map[string]any{},
	})
	if code, data := rpcErrorCode(conflictResp); code != -32009 || data["errorCode"] != "sync_conflict" || data["serverRevision"] != float64(1) {
		t.Fatalf("expected -32009 sync_conflict, got code=%d data=%v", code, data)
	}
}
