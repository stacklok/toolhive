// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	coreaudit "github.com/stacklok/toolhive-core/audit"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	aggmocks "github.com/stacklok/toolhive/pkg/vmcp/aggregator/mocks"
	"github.com/stacklok/toolhive/pkg/vmcp/composer"
	vmcpmocks "github.com/stacklok/toolhive/pkg/vmcp/mocks"
	routermocks "github.com/stacklok/toolhive/pkg/vmcp/router/mocks"
	sessionmocks "github.com/stacklok/toolhive/pkg/vmcp/session/mocks"
)

// syncBuffer is a bytes.Buffer safe for the concurrent writes of workflow
// step goroutines and the request auditor.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestServer_AuditLoggerReachesBothAuditors pins that Config.AuditLogger
// reaches both auditors a server builds: the request auditor in Handler and
// the workflow auditor of the core New builds. One composite tool call through
// the handler produces a request event and workflow events, all on the logger.
func TestServer_AuditLoggerReachesBothAuditors(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	target := &vmcp.BackendTarget{WorkloadID: "backend"}
	agg := aggmocks.NewMockAggregator(ctrl)
	agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{{Name: "echo", BackendID: target.WorkloadID}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"echo": target}},
	}, nil).AnyTimes()
	backend := vmcpmocks.NewMockBackendClient(ctrl)
	backend.EXPECT().CallTool(gomock.Any(), target, "echo", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil).AnyTimes()

	var logBuf syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: audit.LevelAudit}))

	srv, err := New(t.Context(), &Config{
		Host:           "127.0.0.1",
		Port:           0,
		Aggregator:     agg,
		SessionFactory: sessionmocks.NewMockMultiSessionFactory(ctrl),
		AuditConfig:    &audit.Config{Component: "test"},
		AuditLogger:    logger,
	}, routermocks.NewMockRouter(ctrl), backend,
		vmcp.NewImmutableRegistry([]vmcp.Backend{{ID: target.WorkloadID}}),
		map[string]*composer.WorkflowDefinition{
			"workflow": {Name: "workflow", Steps: []composer.WorkflowStep{
				{ID: "step", Type: composer.StepTypeTool, Tool: "echo"},
			}},
		})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, srv.Stop(context.Background())) })

	handler, err := srv.Handler(t.Context())
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workflow","arguments":{},`+
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "workflow")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	var types []string
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "audit line is not JSON: %s", line)
		eventType, _ := event["type"].(string)
		types = append(types, eventType)
	}
	assert.Contains(t, types, audit.EventTypeMCPToolCall, "the request auditor writes to Config.AuditLogger")
	assert.Contains(t, types, audit.EventTypeWorkflowStarted, "the workflow auditor writes to Config.AuditLogger")
	assert.Contains(t, types, audit.EventTypeWorkflowCompleted, "the workflow auditor writes to Config.AuditLogger")
}

// TestServer_AuditActorResolverWhenAuditWrapsAuth pins that
// Config.AuditActorResolver reaches both auditors and that the request
// auditor, which wraps the auth middleware, still resolves the identity that
// middleware attaches. One composite tool call through the handler produces a
// tools/call event and workflow events, each built for the resolver's actor.
func TestServer_AuditActorResolverWhenAuditWrapsAuth(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	target := &vmcp.BackendTarget{WorkloadID: "backend"}
	agg := aggmocks.NewMockAggregator(ctrl)
	agg.EXPECT().AggregateCapabilities(gomock.Any(), gomock.Any()).Return(&aggregator.AggregatedCapabilities{
		Tools:        []vmcp.Tool{{Name: "echo", BackendID: target.WorkloadID}},
		RoutingTable: &vmcp.RoutingTable{Tools: map[string]*vmcp.BackendTarget{"echo": target}},
	}, nil).AnyTimes()
	backend := vmcpmocks.NewMockBackendClient(ctrl)
	backend.EXPECT().CallTool(gomock.Any(), target, "echo", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{StructuredContent: map[string]any{"ok": true}}, nil).AnyTimes()

	const issuer = "https://issuer.example.com"
	// innerAuth stands in for the auth middleware, which the audit
	// middleware wraps: it attaches the caller's identity inside the auditor.
	innerAuth := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "user-123", Name: "Jane Doe", Claims: map[string]any{"sub": "user-123"},
			}}
			next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
		})
	}
	resolver := func(ctx context.Context) (coreaudit.Actor, bool) {
		identity, ok := auth.IdentityFromContext(ctx)
		if !ok {
			return coreaudit.Actor{}, false
		}
		return coreaudit.NewUserActor(identity.Subject, issuer), true
	}

	var logBuf syncBuffer
	logger := slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(&logBuf))(slog.DiscardHandler))

	srv, err := New(t.Context(), &Config{
		Host:               "127.0.0.1",
		Port:               0,
		Aggregator:         agg,
		SessionFactory:     sessionmocks.NewMockMultiSessionFactory(ctrl),
		AuthMiddleware:     innerAuth,
		AuditConfig:        &audit.Config{Component: "test"},
		AuditLogger:        logger,
		AuditActorResolver: resolver,
	}, routermocks.NewMockRouter(ctrl), backend,
		vmcp.NewImmutableRegistry([]vmcp.Backend{{ID: target.WorkloadID}}),
		map[string]*composer.WorkflowDefinition{
			"workflow": {Name: "workflow", Steps: []composer.WorkflowStep{
				{ID: "step", Type: composer.StepTypeTool, Tool: "echo"},
			}},
		})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, srv.Stop(context.Background())) })

	handler, err := srv.Handler(t.Context())
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workflow","arguments":{},`+
			`"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("MCP-Protocol-Version", "2026-07-28")
	req.Header.Set("Mcp-Method", "tools/call")
	req.Header.Set("Mcp-Name", "workflow")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())

	wantSubjects := map[string]any{
		coreaudit.SubjectKeyPrincipalKind: string(coreaudit.PrincipalKindUser),
		coreaudit.SubjectKeyUserID:        "user-123",
		coreaudit.SubjectKeyIssuer:        issuer,
	}
	subjectsByType := map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(logBuf.String()), "\n") {
		var event map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &event), "audit line is not JSON: %s", line)
		eventType, _ := event["type"].(string)
		subjectsByType[eventType] = event["subjects"]
	}
	assert.Equal(t, wantSubjects, subjectsByType[audit.EventTypeMCPToolCall],
		"the request auditor builds the tools/call event for the resolver's actor")
	assert.Equal(t, wantSubjects, subjectsByType[audit.EventTypeWorkflowStepCompleted],
		"the workflow auditor builds step events for the resolver's actor")
	assert.Equal(t, wantSubjects, subjectsByType[audit.EventTypeWorkflowCompleted],
		"the workflow auditor builds workflow events for the resolver's actor")
}

// TestServer_AuditLoggerWithLogFileRejected pins that a server given both
// Config.AuditLogger and an AuditConfig.LogFile fails to build and opens no
// file.
func TestServer_AuditLoggerWithLogFileRejected(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	path := filepath.Join(t.TempDir(), "audit.log")
	logger := slog.New(slog.NewJSONHandler(io.Discard, nil))

	_, err := New(t.Context(), &Config{
		Host:           "127.0.0.1",
		Port:           0,
		Aggregator:     aggmocks.NewMockAggregator(ctrl),
		SessionFactory: sessionmocks.NewMockMultiSessionFactory(ctrl),
		AuditConfig:    &audit.Config{Component: "test", LogFile: path},
		AuditLogger:    logger,
	}, routermocks.NewMockRouter(ctrl), vmcpmocks.NewMockBackendClient(ctrl),
		vmcp.NewImmutableRegistry(nil), nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "logFile")
	assert.Contains(t, err.Error(), "WithLogger")

	_, statErr := os.Stat(path)
	assert.ErrorIs(t, statErr, fs.ErrNotExist, "no log file is opened")
}

// TestServer_AuditRefusalLimiterReachesRequestAuditor pins that
// Config.AuditRefusalLimiter reaches the request auditor: with a resolver,
// repeated refusals by one caller go through the limiter, which writes one
// event and, once closed, a summary; without a resolver the handler is
// refused.
func TestServer_AuditRefusalLimiterReachesRequestAuditor(t *testing.T) {
	t.Parallel()

	// refuseAuthenticated stands in for an auth middleware that verifies the
	// caller and a check inside the auditor that then refuses the request.
	refuseAuthenticated := func(http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
				Subject: "user-123", Claims: map[string]any{"sub": "user-123"},
			}}
			ctx := auth.WithIdentity(r.Context(), identity)
			mcpparser.MarkDenied(ctx, mcpparser.DenialReasonPolicyDenied)
			w.WriteHeader(http.StatusForbidden)
		})
	}
	resolver := func(ctx context.Context) (coreaudit.Actor, bool) {
		identity, ok := auth.IdentityFromContext(ctx)
		if !ok {
			return coreaudit.Actor{}, false
		}
		return coreaudit.NewUserActor(identity.Subject, "https://issuer.example.com"), true
	}

	newServer := func(t *testing.T, resolver coreaudit.ActorResolver) (*Server, *syncBuffer, *coreaudit.RefusalLimiter) {
		t.Helper()
		ctrl := gomock.NewController(t)
		var logBuf syncBuffer
		logger := slog.New(coreaudit.HandlerMiddleware(coreaudit.WithWriter(&logBuf))(slog.DiscardHandler))
		limiter := coreaudit.NewRefusalLimiter(logger, "test")
		t.Cleanup(func() { _ = limiter.Close() })
		srv, err := New(t.Context(), &Config{
			Host:                "127.0.0.1",
			Port:                0,
			Aggregator:          aggmocks.NewMockAggregator(ctrl),
			SessionFactory:      sessionmocks.NewMockMultiSessionFactory(ctrl),
			AuthMiddleware:      refuseAuthenticated,
			AuditConfig:         &audit.Config{Component: "test"},
			AuditLogger:         logger,
			AuditActorResolver:  resolver,
			AuditRefusalLimiter: limiter,
		}, routermocks.NewMockRouter(ctrl), vmcpmocks.NewMockBackendClient(ctrl),
			vmcp.NewImmutableRegistry(nil), nil)
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, srv.Stop(context.Background())) })
		return srv, &logBuf, limiter
	}

	t.Run("refusals go through the limiter", func(t *testing.T) {
		t.Parallel()
		srv, logBuf, limiter := newServer(t, resolver)
		handler, err := srv.Handler(t.Context())
		require.NoError(t, err)

		for range 5 {
			req := httptest.NewRequest(http.MethodPost, "/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
			req.Header.Set("Content-Type", "application/json")
			handler.ServeHTTP(httptest.NewRecorder(), req)
		}
		require.Len(t, strings.Split(strings.TrimSpace(logBuf.String()), "\n"), 1,
			"one caller refused on one target writes one event within the window")

		require.NoError(t, limiter.Close())
		lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
		require.Len(t, lines, 2, "closing the limiter writes the summary")
		var summary map[string]any
		require.NoError(t, json.Unmarshal([]byte(lines[1]), &summary))
		metadata, ok := summary["metadata"].(map[string]any)
		require.True(t, ok)
		extra, ok := metadata["extra"].(map[string]any)
		require.True(t, ok)
		assert.InDelta(t, 4, extra[coreaudit.MetadataExtraKeySuppressed], 0)
	})

	t.Run("a limiter without a resolver is refused", func(t *testing.T) {
		t.Parallel()
		srv, _, _ := newServer(t, nil)
		_, err := srv.Handler(t.Context())
		require.ErrorContains(t, err, "WithActorResolver")
	})
}
