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

	"github.com/stacklok/toolhive/pkg/audit"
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
