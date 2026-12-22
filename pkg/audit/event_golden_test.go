// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
)

// goldenEventFixture is the audit record of goldenEvent, captured from the
// AuditEvent type this package defined before it became an alias of the
// toolhive-core type.
const goldenEventFixture = "testdata/audit_event_golden.json"

// goldenEvent returns an event with every field set to a fixed value.
func goldenEvent() *AuditEvent {
	data := json.RawMessage(`{"request":{"location":"New York"},"response":{"temperature":"22C"}}`)
	return &AuditEvent{
		Metadata: EventMetadata{
			AuditID: "01be8d47-3ab0-4aa9-ad14-bd5bb408005d",
			Extra: map[string]any{
				MetadataExtraKeyDuration:  150,
				MetadataExtraKeyTransport: "http",
			},
		},
		Type:     EventTypeMCPToolCall,
		LoggedAt: time.Date(2025, 12, 15, 10, 38, 32, 164124000, time.UTC),
		Source: EventSource{
			Type:  SourceTypeNetwork,
			Value: "192.0.2.7",
			Extra: map[string]any{SourceExtraKeyUserAgent: "mcp-client/1.0"},
		},
		Outcome: OutcomeSuccess,
		Subjects: map[string]string{
			SubjectKeyUser:   "jane.doe@example.com",
			SubjectKeyUserID: "user-123",
		},
		Component: "example-server",
		Target: map[string]string{
			TargetKeyEndpoint: "/mcp",
			TargetKeyMethod:   "tools/call",
			TargetKeyType:     TargetTypeTool,
			TargetKeyName:     "weather",
		},
		Data: &data,
		DelegationChain: &coreaudit.DelegationChain{
			Chain: []coreaudit.DelegatedActor{
				{Issuer: "https://auth.example.com", Subject: "agent-1"},
				{Subject: "agent-2"},
			},
			Truncated:       true,
			Omitted:         1,
			Malformed:       true,
			MalformedReason: coreaudit.MalformedReasonSubNotString,
		},
	}
}

// decodeAuditRecord decodes one audit log line, dropping the slog time key,
// which is the wall clock of the write rather than part of the event.
func decodeAuditRecord(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var record map[string]any
	require.NoError(t, json.Unmarshal(line, &record))
	delete(record, "time")
	return record
}

// TestAuditEvent_SerializationMatchesGolden pins the audit record shape: an
// event with every field set, logged through NewAuditLogger, decodes to the
// same JSON object as the fixture. Only the order of keys may differ.
func TestAuditEvent_SerializationMatchesGolden(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer
	goldenEvent().LogTo(context.Background(), NewAuditLogger(&buf), LevelAudit)

	want, err := os.ReadFile(filepath.Clean(goldenEventFixture))
	require.NoError(t, err)
	require.Equal(t, decodeAuditRecord(t, want), decodeAuditRecord(t, buf.Bytes()))
}

// TestAuditEvent_IsCoreType pins that the event types are the toolhive-core
// types. Two separately defined struct types are never assignable to each
// other, so these conversion-free calls compile only while each pair is one
// type.
func TestAuditEvent_IsCoreType(t *testing.T) {
	t.Parallel()

	toCore := func(e AuditEvent, m EventMetadata, s EventSource) (
		coreaudit.AuditEvent, coreaudit.EventMetadata, coreaudit.EventSource,
	) {
		return e, m, s
	}
	fromCore := func(e coreaudit.AuditEvent, m coreaudit.EventMetadata, s coreaudit.EventSource) (
		AuditEvent, EventMetadata, EventSource,
	) {
		return e, m, s
	}

	event, metadata, source := fromCore(toCore(*goldenEvent(), EventMetadata{AuditID: "id"}, EventSource{Value: "v"}))
	require.Equal(t, goldenEvent().Metadata.AuditID, event.Metadata.AuditID)
	require.Equal(t, "id", metadata.AuditID)
	require.Equal(t, "v", source.Value)
}
