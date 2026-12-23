// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/authserver/storage"
)

// TestAuditUserResolveFailure pins how a failed user resolution after a
// successful upstream login is written: a refusal with a reason naming the
// resolver's deliberate denial, and an error for any other failure.
func TestAuditUserResolveFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		err         error
		wantOutcome string
		wantReason  string
	}{
		{
			name:        "user storage refuses to provision",
			err:         fmt.Errorf("resolve: %w", storage.ErrUserNotProvisioned),
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "user_not_provisioned",
		},
		{
			name:        "upstream may not create users",
			err:         fmt.Errorf("resolve: %w", ErrUpstreamCannotCreateUsers),
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "upstream_cannot_create_users",
		},
		{
			name:        "identity link under another binding",
			err:         fmt.Errorf("resolve: %w", ErrIdentityBindingMismatch),
			wantOutcome: audit.OutcomeDenied,
			wantReason:  "identity_binding_mismatch",
		},
		{
			name:        "storage failure",
			err:         errors.New("connection refused"),
			wantOutcome: audit.OutcomeError,
			wantReason:  "user_resolution_failed",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			h, _, _ := handlerTestSetup(t)
			log := withTestAuditor(t, h, &audit.Config{})
			req := httptest.NewRequest(http.MethodGet, "/oauth/callback", nil)

			h.auditUserResolveFailure(req, testAuthClientID, "test-upstream", tt.err)

			events := log.events(t)
			require.Len(t, events, 1, log.String())
			event := events[0]
			assert.Equal(t, audit.EventTypeAuthServerUpstreamLoginComplete, event["type"])
			assert.Equal(t, tt.wantOutcome, event["outcome"])
			assert.Equal(t, tt.wantReason, eventExtra(t, event)[coreaudit.MetadataExtraKeyReason])
			assert.Equal(t, map[string]any{
				coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindAnonymous),
				coreaudit.SubjectKeyClientID:      testAuthClientID,
			}, eventObject(t, event, "subjects"))
			assert.Equal(t, map[string]any{"type": "upstream_login", "id": "", "upstream_provider": "test-upstream"},
				eventObject(t, event, "target"))
		})
	}
}
