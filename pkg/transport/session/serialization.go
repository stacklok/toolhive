// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"encoding/json"
	"fmt"
	"time"
)

// sessionData is the JSON representation of a session.
// This structure is used for serializing sessions to/from storage backends.
type sessionData struct {
	ID        string            `json:"id"`
	Type      SessionType       `json:"type"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
	Data      json.RawMessage   `json:"data,omitempty"`
	Metadata  map[string]string `json:"metadata,omitempty"`
}

// SerializeSession converts a Session to its JSON representation.
func SerializeSession(s Session) ([]byte, error) {
	if s == nil {
		return nil, fmt.Errorf("cannot serialize nil session")
	}

	data := sessionData{
		ID:        s.ID(),
		Type:      s.Type(),
		CreatedAt: s.CreatedAt(),
		UpdatedAt: s.UpdatedAt(),
		Metadata:  s.GetMetadata(),
	}

	// Handle session-specific data
	if sessionData := s.GetData(); sessionData != nil {
		jsonData, err := json.Marshal(sessionData)
		if err != nil {
			return nil, fmt.Errorf("failed to marshal session data: %w", err)
		}
		data.Data = jsonData
	}

	return json.Marshal(data)
}

// SerializedMetadata returns the metadata of a session serialized by SerializeSession.
func SerializedMetadata(data []byte) (map[string]string, error) {
	var sd sessionData
	if err := json.Unmarshal(data, &sd); err != nil {
		return nil, err
	}
	return sd.Metadata, nil
}

// DeserializeSession reconstructs a Session from its JSON representation.
// It creates the appropriate session type based on the Type field.
func DeserializeSession(data []byte) (Session, error) {
	if len(data) == 0 {
		return nil, fmt.Errorf("cannot deserialize empty data")
	}

	var sd sessionData
	if err := json.Unmarshal(data, &sd); err != nil {
		return nil, fmt.Errorf("failed to unmarshal session data: %w", err)
	}

	// Create appropriate session type using existing constructors
	var session Session
	switch sd.Type {
	case SessionTypeSSE:
		// Use existing NewSSESession constructor
		sseSession := NewSSESession(sd.ID)
		// Update timestamps to match stored values
		sseSession.setTimestamps(sd.CreatedAt, sd.UpdatedAt)
		// Restore metadata
		sseSession.setMetadataMap(sd.Metadata)
		// Note: SSE channels and client info will be recreated when reconnected
		session = sseSession

	case SessionTypeStreamable:
		// Use existing NewStreamableSession constructor
		sess := NewStreamableSession(sd.ID)
		streamSession, ok := sess.(*StreamableSession)
		if !ok {
			return nil, fmt.Errorf("failed to create StreamableSession")
		}
		// Update timestamps to match stored values
		streamSession.setTimestamps(sd.CreatedAt, sd.UpdatedAt)
		// Restore metadata
		streamSession.setMetadataMap(sd.Metadata)
		session = streamSession

	case SessionTypeMCP:
		fallthrough
	default:
		// Use existing NewTypedProxySession constructor
		proxySession := NewTypedProxySession(sd.ID, sd.Type)
		// Update timestamps to match stored values
		proxySession.setTimestamps(sd.CreatedAt, sd.UpdatedAt)
		// Restore metadata
		proxySession.setMetadataMap(sd.Metadata)
		session = proxySession
	}

	// Restore session-specific data if present
	if len(sd.Data) > 0 {
		// For now, we store the raw JSON. Session-specific implementations
		// can unmarshal this as needed.
		session.SetData(sd.Data)
	}

	return session, nil
}
