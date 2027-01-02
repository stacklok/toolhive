// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/vmcp/core"
)

// discoverCore answers Discover from the subject of the identity it is given.
type discoverCore struct {
	core.VMCP
	bySubject map[string]map[string]string
}

func (c discoverCore) Discover(_ context.Context, identity *auth.Identity) (core.DiscoverCapabilities, error) {
	if identity == nil {
		return core.DiscoverCapabilities{}, errors.New("no identity")
	}
	return core.DiscoverCapabilities{BackendInstructions: c.bySubject[identity.Subject]}, nil
}

// TestInitializeInstructions verifies that the text comes from what the caller
// may discover, that there is none when the discovery fails or the session is
// gone, and that a backend left out for its length is logged once and not on
// every connect.
//
//nolint:paralleltest // slog.SetDefault mutates process-global state
func TestInitializeInstructions(t *testing.T) {
	var logged logSyncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	long := strings.Repeat("x", 100)
	bySubject := map[string]map[string]string{
		"alice": {"git": "Use git.", "jira": long},
		"bob":   {"jira": long, "wiki": long},
	}
	s := &Server{
		config:         &Config{Instructions: &instructions.Config{Forward: &instructions.Forward{MaxLength: 50}}},
		core:           discoverCore{bySubject: bySubject},
		callBinding:    newCallBinding(nil, nil, nil),
		vmcpSessionMgr: &stubSessionManager{},
	}
	textFor := func(subject string) string {
		r := httptest.NewRequest(http.MethodPost, "/mcp", nil)
		if subject != "" {
			r = r.WithContext(auth.WithIdentity(r.Context(), &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: subject}}))
		}
		return s.initializeInstructions(r, http.Header{})
	}

	assert.Empty(t, textFor(""))
	assert.Empty(t, logged.String(), "a caller can cause a failed discovery on every connect")
	for range 2 {
		assert.Equal(t, "[git]\nUse git.", textFor("alice"))
		assert.Empty(t, textFor("bob"))
	}
	assert.Equal(t, 1, strings.Count(logged.String(), "backend=jira"), logged.String())
	assert.Equal(t, 1, strings.Count(logged.String(), "backend=wiki"), logged.String())

	bySubject["alice"] = map[string]string{"git": "Use git often."}
	assert.Equal(t, "[git]\nUse git often.", textFor("alice"), "the next connect gets the new text")

	s.vmcpSessionMgr = &stubSessionManager{lookupErr: sessionbinding.ErrNotFound}
	assert.Empty(t, textFor("alice"))
}
