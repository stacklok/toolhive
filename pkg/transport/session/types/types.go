// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package types holds the session contracts.
package types

import (
	"context"
	"time"
)

// SessionType represents the type of session
type SessionType string

const (
	// SessionTypeMCP represents a standard MCP session
	SessionTypeMCP SessionType = "mcp"
	// SessionTypeSSE represents an SSE (Server-Sent Events) session
	SessionTypeSSE SessionType = "sse"
	// SessionTypeStreamable represents a streamable HTTP session
	SessionTypeStreamable SessionType = "streamable"
)

const (
	// DefaultSessionTTL is the default time-to-live for sessions (2 hours)
	DefaultSessionTTL = 2 * time.Hour
)

// Session interface defines the contract for all session types
type Session interface {
	ID() string
	Type() SessionType
	CreatedAt() time.Time
	UpdatedAt() time.Time

	// Data and metadata methods
	GetData() interface{}
	SetData(data interface{})
	GetMetadata() map[string]string
	GetMetadataValue(key string) (string, bool)
	SetMetadata(key, value string)
}

// Storage defines the minimal interface for session storage backends.
// This interface is designed to be simple and efficient, supporting both
// local in-memory storage and distributed storage backends like Redis/Valkey.
type Storage interface {
	// Create atomically inserts a session, returning ErrSessionAlreadyExists on collision.
	Create(ctx context.Context, session Session) error

	// Store creates or updates a session in the storage backend.
	// If the session already exists, it will be overwritten.
	Store(ctx context.Context, session Session) error

	// Load retrieves a session by ID from the storage backend.
	// Returns ErrSessionNotFound if the session doesn't exist.
	//
	// Implementations should refresh their backend's eviction TTL on every Load to
	// prevent active sessions from expiring between reads. For Redis, this is done via
	// GETEX. For LocalStorage, Load updates a storage-owned last-access timestamp so
	// that DeleteExpired does not evict sessions that are actively being accessed.
	Load(ctx context.Context, id string) (Session, error)

	// LoadIfOwner atomically validates expectedOwner against the current record,
	// refreshes its eviction TTL only on a match, and returns that same record.
	// It returns ErrSessionNotFound when the record is absent or has another owner.
	LoadIfOwner(ctx context.Context, id, expectedOwner string) (Session, error)

	// LoadMetadata retrieves authoritative session metadata without refreshing the
	// session's eviction TTL or exposing a live session object.
	LoadMetadata(ctx context.Context, id string) (map[string]string, error)

	// StoreIfOwner replaces a session only when the current record has expectedOwner.
	// It returns false without modifying the record when it is absent or has another owner.
	StoreIfOwner(ctx context.Context, session Session, expectedOwner string) (bool, error)

	// Delete removes a session from the storage backend.
	// It is not an error if the session doesn't exist.
	Delete(ctx context.Context, id string) error

	// DeleteIfOwner removes a session only when its current owner is expectedOwner.
	// It returns false without modifying the record when it is absent or has another owner.
	DeleteIfOwner(ctx context.Context, id, expectedOwner string) (bool, error)

	// DeleteExpired removes all sessions that haven't been updated since the given time.
	// This is used by the cleanup routine to remove stale sessions.
	DeleteExpired(ctx context.Context, before time.Time) error

	// Close performs cleanup of the storage backend.
	// For local storage, this clears all sessions. For remote storage, it closes connections.
	Close() error
}
