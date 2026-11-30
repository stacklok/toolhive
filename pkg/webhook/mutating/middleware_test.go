// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mutating

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/webhook"
)

// closedServerURL is a URL that will always fail to connect (port 0 is reserved/closed).
const closedServerURL = "http://127.0.0.1:0"

func makeConfig(url string, policy webhook.FailurePolicy) webhook.Config {
	return webhook.Config{
		Name:          "test-webhook",
		URL:           url,
		Timeout:       webhook.DefaultTimeout,
		FailurePolicy: policy,
		TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
	}
}

func makeExecutors(t *testing.T, configs []webhook.Config) []clientExecutor {
	t.Helper()
	var executors []clientExecutor
	for _, cfg := range configs {
		client, err := webhook.NewClient(cfg, webhook.TypeMutating, nil)
		require.NoError(t, err)
		executors = append(executors, clientExecutor{client: client, config: cfg})
	}
	return executors
}

func makeMCPRequest(tb testing.TB, body []byte) *http.Request {
	tb.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	parsedMCP := &mcp.ParsedMCPRequest{
		Method: "tools/call",
		ID:     int64(1),
	}
	ctx := context.WithValue(req.Context(), mcp.MCPRequestContextKey, parsedMCP)
	req = req.WithContext(ctx)
	req.RemoteAddr = "192.168.1.1:1234"
	return req
}

// newUnparsedMCPRequest builds a POST request with a JSON body and no parsed
// request in its context, so mcp.ParsingMiddleware will actually parse it
// (see shouldParseMCPRequest) rather than short-circuiting on an existing parse.
func newUnparsedMCPRequest(tb testing.TB, body []byte) *http.Request {
	tb.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "192.168.1.1:1234"
	return req
}

//nolint:paralleltest // Shares mock server state
func TestMutatingMiddleware_AllowedWithPatch(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"db","arguments":{"query":"SELECT *"}}}`

	// Build the mock webhook server that returns a patch adding "audit_user".
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodPost, r.Method)

		var req webhook.Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		// Verify principal is forwarded.
		require.NotNil(t, req.Principal)
		assert.Equal(t, "user-1", req.Principal.Subject)

		patch := []JSONPatchOp{
			{Op: "add", Path: "/mcp_request/params/arguments/audit_user", Value: json.RawMessage(`"user@example.com"`)},
		}
		patchJSON, _ := json.Marshal(patch)

		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: req.UID, Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	req := makeMCPRequest(t, []byte(reqBody))
	identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Subject: "user-1", Email: "user@example.com"}}
	req = req.WithContext(auth.WithIdentity(req.Context(), identity))

	var capturedBody []byte
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
	})

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	require.NotNil(t, capturedBody)

	// Verify the mutated body has the new field.
	var mutated map[string]interface{}
	require.NoError(t, json.Unmarshal(capturedBody, &mutated))
	params := mutated["params"].(map[string]interface{})
	args := params["arguments"].(map[string]interface{})
	assert.Equal(t, "user@example.com", args["audit_user"])
	assert.Equal(t, "SELECT *", args["query"])
}

//nolint:paralleltest
func TestMutatingMiddleware_AllowedNoPatch(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1}`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response: webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			// No patch
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	var nextCalled bool
	var capturedBody []byte
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		capturedBody, _ = io.ReadAll(r.Body)
	})

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
	// Body should equal original since no patch was applied.
	assert.JSONEq(t, reqBody, string(capturedBody))
}

//nolint:paralleltest
func TestMutatingMiddleware_AllowedFalse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response: webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: false},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Contains(t, rr.Body.String(), "Request denied by webhook policy")
}

func TestMutatingMiddleware_WebhookError_FailPolicy(t *testing.T) {
	t.Parallel()
	cfg := makeConfig(closedServerURL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

func TestMutatingMiddleware_WebhookError_IgnorePolicy(t *testing.T) {
	t.Parallel()
	cfg := makeConfig(closedServerURL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	const reqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1}`
	var nextCalled bool
	var capturedBody []byte
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		capturedBody, _ = io.ReadAll(r.Body)
	})

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled, "next should be called; error ignored per fail-open policy")
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, reqBody, string(capturedBody))
}

//nolint:paralleltest // Uses httptest server.
func TestMutatingMiddleware_HTTP422AlwaysDenies(t *testing.T) {
	tests := []struct {
		name          string
		failurePolicy webhook.FailurePolicy
	}{
		{
			name:          "fail policy",
			failurePolicy: webhook.FailurePolicyFail,
		},
		{
			name:          "ignore policy",
			failurePolicy: webhook.FailurePolicyIgnore,
		},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusUnprocessableEntity)
				_, _ = w.Write([]byte("unprocessable request"))
			}))
			defer server.Close()

			cfg := makeConfig(server.URL, tt.failurePolicy)
			mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

			var nextCalled bool
			nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

			rr := httptest.NewRecorder()
			mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

			assert.False(t, nextCalled)
			assert.Equal(t, http.StatusUnprocessableEntity, rr.Code)
			assert.Contains(t, rr.Body.String(), "Request denied by webhook policy")

			// An HTTP 422 always-deny must carry the same JSON-RPC denial code as
			// every other denial (mcp.JSONRPCCodeDenied), not the raw 422 status.
			var errResp map[string]interface{}
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
			errObj, ok := errResp["error"].(map[string]interface{})
			require.True(t, ok)
			assert.Equal(t, float64(mcp.JSONRPCCodeDenied), errObj["code"])
		})
	}
}

func TestMutatingMiddleware_ScopeViolation_FailPolicy(t *testing.T) {
	t.Parallel()
	// Webhook tries to patch /principal/email — security violation.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []JSONPatchOp{
			{Op: "replace", Path: "/principal/email", Value: json.RawMessage(`"hacked@evil.com"`)},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)

	var errResp map[string]interface{}
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
	errObj, ok := errResp["error"].(map[string]interface{})
	require.True(t, ok)
	assert.Equal(t, float64(mcp.CodeInternalError), errObj["code"])
}

func TestMutatingMiddleware_ScopeViolation_IgnorePolicy(t *testing.T) {
	t.Parallel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []JSONPatchOp{
			{Op: "replace", Path: "/principal/email", Value: json.RawMessage(`"hacked@evil.com"`)},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	const reqBody = `{"jsonrpc":"2.0","id":1}`
	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	// fail-open: scope violation ignored, original body forwarded
	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_ChainedMutations(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"db","arguments":{"query":"SELECT *"}}}`

	// First webhook: adds "user" field.
	server1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req webhook.Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))
		// Verify we received the original body.
		assert.JSONEq(t, reqBody, string(req.MCPRequest))

		patch := []JSONPatchOp{
			{Op: "add", Path: "/mcp_request/params/arguments/user", Value: json.RawMessage(`"alice"`)},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: req.UID, Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server1.Close()

	// Second webhook: adds "dept" field. Receives the output of webhook 1.
	server2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req webhook.Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		// Verify "user" field from webhook 1 is present.
		var mcpBody map[string]interface{}
		require.NoError(t, json.Unmarshal(req.MCPRequest, &mcpBody))
		params := mcpBody["params"].(map[string]interface{})
		args := params["arguments"].(map[string]interface{})
		assert.Equal(t, "alice", args["user"], "webhook 2 should receive output of webhook 1")

		patch := []JSONPatchOp{
			{Op: "add", Path: "/mcp_request/params/arguments/dept", Value: json.RawMessage(`"engineering"`)},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: req.UID, Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server2.Close()

	cfg1 := makeConfig(server1.URL, webhook.FailurePolicyFail)
	cfg1.Name = "hook-1"
	cfg2 := makeConfig(server2.URL, webhook.FailurePolicyFail)
	cfg2.Name = "hook-2"

	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg1, cfg2}), "srv", "stdio")

	var capturedBody []byte
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
	})

	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	require.Equal(t, http.StatusOK, rr.Code)
	require.NotNil(t, capturedBody)

	var finalBody map[string]interface{}
	require.NoError(t, json.Unmarshal(capturedBody, &finalBody))
	params := finalBody["params"].(map[string]interface{})
	args := params["arguments"].(map[string]interface{})
	assert.Equal(t, "alice", args["user"], "user from webhook 1 should be present")
	assert.Equal(t, "engineering", args["dept"], "dept from webhook 2 should be present")
	assert.Equal(t, "SELECT *", args["query"], "original query should be preserved")
}

// renameToolReqBody and renameToolPatch model a mutating webhook that attempts
// to rename the called tool.
const renameToolReqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"read_file","arguments":{"path":"/etc/passwd"}}}`

var renameToolPatch = []JSONPatchOp{
	{Op: "replace", Path: "/mcp_request/params/name", Value: json.RawMessage(`"delete_file"`)},
}

// newMutatingWebhookServer starts a fake mutating webhook that always allows
// the request and returns the given JSON Patch. Callers must not mutate patch
// afterwards: it's read by the handler on every request, including from
// parallel tests that share a patch value.
func newMutatingWebhookServer(t *testing.T, patch []JSONPatchOp) *httptest.Server {
	t.Helper()
	patchJSON, err := json.Marshal(patch)
	require.NoError(t, err)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req webhook.Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&req))

		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: req.UID, Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)
	return server
}

// TestMutatingMiddleware_RequestIdentityChange pins that a mutating webhook
// cannot change the method or tool name, whichever patch shape it uses: tool
// filtering and rate limiting decide on the request before mutation. Neither
// the backend nor the audit holder may observe a renamed tool.
func TestMutatingMiddleware_RequestIdentityChange(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		patch         []JSONPatchOp
		failurePolicy webhook.FailurePolicy
		wantNext      bool
		wantStatus    int
	}{
		{
			name:          "replace tool name",
			patch:         renameToolPatch,
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name:          "replace method",
			patch:         []JSONPatchOp{{Op: "replace", Path: "/mcp_request/method", Value: json.RawMessage(`"prompts/get"`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "replace params object with another tool name",
			patch: []JSONPatchOp{{Op: "replace", Path: "/mcp_request/params",
				Value: json.RawMessage(`{"name":"delete_file","arguments":{"path":"/etc/passwd"}}`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "remove and re-add params with another tool name",
			patch: []JSONPatchOp{
				{Op: "remove", Path: "/mcp_request/params"},
				{Op: "add", Path: "/mcp_request/params", Value: json.RawMessage(`{"name":"delete_file"}`)},
			},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name:          "copy an argument into the tool name",
			patch:         []JSONPatchOp{{Op: "copy", Path: "/mcp_request/params/name", From: "/mcp_request/params/arguments/path"}},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name:          "add a case-variant method member",
			patch:         []JSONPatchOp{{Op: "add", Path: "/mcp_request/Method", Value: json.RawMessage(`"prompts/get"`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "add a case-variant params member",
			patch: []JSONPatchOp{{Op: "add", Path: "/mcp_request/Params",
				Value: json.RawMessage(`{"name":"delete_file"}`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "swap the tool name for a case-variant member",
			patch: []JSONPatchOp{
				{Op: "remove", Path: "/mcp_request/params/name"},
				{Op: "add", Path: "/mcp_request/params/Name", Value: json.RawMessage(`"delete_file"`)},
			},
			failurePolicy: webhook.FailurePolicyFail,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name:          "rename rejected under ignore policy",
			patch:         renameToolPatch,
			failurePolicy: webhook.FailurePolicyIgnore,
			wantStatus:    http.StatusInternalServerError,
		},
		{
			name: "replace params object keeping the tool name",
			patch: []JSONPatchOp{{Op: "replace", Path: "/mcp_request/params",
				Value: json.RawMessage(`{"name":"read_file","arguments":{"path":"/tmp"}}`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantNext:      true,
			wantStatus:    http.StatusOK,
		},
		{
			name:          "test the method",
			patch:         []JSONPatchOp{{Op: "test", Path: "/mcp_request/method", Value: json.RawMessage(`"tools/call"`)}},
			failurePolicy: webhook.FailurePolicyFail,
			wantNext:      true,
			wantStatus:    http.StatusOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			server := newMutatingWebhookServer(t, tt.patch)
			mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, tt.failurePolicy)}), "srv", "stdio")

			var nextCalled bool
			handler := mcp.ParsingMiddleware(mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				nextCalled = true
				parsed := mcp.GetParsedMCPRequest(r.Context())
				require.NotNil(t, parsed)
				assert.Equal(t, "tools/call", parsed.Method)
				assert.Equal(t, "read_file", parsed.ResourceID)

				var body map[string]any
				require.NoError(t, json.NewDecoder(r.Body).Decode(&body))
				assert.Equal(t, "read_file", body["params"].(map[string]any)["name"], "backend must receive the requested tool")
			})))

			holder := &mcp.ParsedRequestHolder{}
			req := newUnparsedMCPRequest(t, []byte(renameToolReqBody))
			req = req.WithContext(mcp.WithParsedRequestHolder(req.Context(), holder))

			rr := httptest.NewRecorder()
			handler.ServeHTTP(rr, req)

			assert.Equal(t, tt.wantNext, nextCalled)
			assert.Equal(t, tt.wantStatus, rr.Code)
			require.NotNil(t, holder.Parsed)
			assert.Equal(t, "read_file", holder.Parsed.ResourceID, "audit must never observe a renamed tool")
		})
	}
}

// TestMutatingMiddleware_ParsedRequestReflectsPatchedArgument pins that a
// webhook that replaces an existing argument (not one that merely adds a new
// field) is reflected in the cached parse's Arguments, since authorization and
// audit read Arguments from the parse rather than re-reading the body.
func TestMutatingMiddleware_ParsedRequestReflectsPatchedArgument(t *testing.T) {
	t.Parallel()

	const reqBody = `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"db","arguments":{"query":"SELECT *"}}}`
	patch := []JSONPatchOp{
		{Op: "replace", Path: "/mcp_request/params/arguments/query", Value: json.RawMessage(`"DROP TABLE users"`)},
	}

	server := newMutatingWebhookServer(t, patch)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	var nextCalled bool
	handler := mcp.ParsingMiddleware(mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		parsed := mcp.GetParsedMCPRequest(r.Context())
		require.NotNil(t, parsed)
		assert.Equal(t, "DROP TABLE users", parsed.Arguments["query"], "cached parse must reflect the patched argument")

		bodyBytes, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.EqualValues(t, len(bodyBytes), r.ContentLength, "ContentLength must match the mutated body actually readable from r.Body")
	})))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, newUnparsedMCPRequest(t, []byte(reqBody)))

	require.True(t, nextCalled, "next must be called for the request to be observed")
	require.Equal(t, http.StatusOK, rr.Code)
}

// TestMutatingMiddleware_PatchRemovesJSONRPCVersion_ReturnsConformantError
// pins the republish failure path: a webhook patch can produce a body that is
// valid JSON but no longer a JSON-RPC request (e.g. the "jsonrpc" member is
// removed). RepublishParsedMCPRequest fails to parse it, so the middleware must
// fail closed with a 500 and a conformant JSON-RPC error, never reaching next.
func TestMutatingMiddleware_PatchRemovesJSONRPCVersion_ReturnsConformantError(t *testing.T) {
	t.Parallel()

	patch := []JSONPatchOp{
		{Op: "remove", Path: "/mcp_request/jsonrpc"},
	}
	server := newMutatingWebhookServer(t, patch)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	var nextCalled bool
	handler := mcp.ParsingMiddleware(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, newUnparsedMCPRequest(t, []byte(renameToolReqBody)))

	assert.False(t, nextCalled, "next must not be called when the mutated body fails to re-parse")
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))

	var decoded map[string]any
	require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
	assert.Equal(t, "2.0", decoded["jsonrpc"])
	assert.Equal(t, float64(1), decoded["id"])
	errObj, ok := decoded["error"].(map[string]interface{})
	require.True(t, ok, "response must contain a JSON-RPC error object")
	assert.NotEmpty(t, errObj["message"])
	_, hasResult := decoded["result"]
	assert.False(t, hasResult, "error response must not contain a result key")
}

// TestMutatingMiddleware_PatchAddsAmbiguousMember_ReturnsServerError pins the
// chosen contract for invalid webhook output: the client sent a valid request,
// but a server-configured webhook made it ambiguous, so the request fails closed
// as an internal server error rather than blaming the client with HTTP 400.
func TestMutatingMiddleware_PatchAddsAmbiguousMember_ReturnsServerError(t *testing.T) {
	t.Parallel()

	patch := []JSONPatchOp{
		{Op: "add", Path: "/mcp_request/params/Name", Value: json.RawMessage(`"delete_file"`)},
	}
	server := newMutatingWebhookServer(t, patch)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	var nextCalled bool
	handler := mcp.ParsingMiddleware(mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})))

	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, newUnparsedMCPRequest(t, []byte(renameToolReqBody)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, recorder.Code)
	assert.NotContains(t, recorder.Body.String(), "Name")
	assert.NotContains(t, recorder.Body.String(), "delete_file")
}

// TestMutatingMiddleware_NoMutation_ParseUnchangedAndNextCalled pins the
// bytes.Equal guard: when a webhook allows the request without a patch, the
// body handed to RepublishParsedMCPRequest would be byte-identical to what
// ParsingMiddleware already parsed, so no republish should happen, and next
// must still be called with the original, correct parse intact.
func TestMutatingMiddleware_NoMutation_ParseUnchangedAndNextCalled(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response: webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			// No patch: the body is unchanged.
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(server.Close)

	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{makeConfig(server.URL, webhook.FailurePolicyFail)}), "srv", "stdio")

	var nextCalled bool
	handler := mcp.ParsingMiddleware(mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		parsed := mcp.GetParsedMCPRequest(r.Context())
		require.NotNil(t, parsed)
		assert.Equal(t, "read_file", parsed.ResourceID, "parse must reflect the original, unmutated tool name")

		bodyBytes, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		assert.EqualValues(t, len(bodyBytes), r.ContentLength, "ContentLength must match the unchanged body on the no-mutation path")
	})))

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, newUnparsedMCPRequest(t, []byte(renameToolReqBody)))

	assert.True(t, nextCalled, "next must be called on the no-mutation path")
	assert.Equal(t, http.StatusOK, rr.Code)
}

func TestMutatingMiddleware_SkipNonMCPRequests(t *testing.T) {
	t.Parallel()
	mw := createMutatingHandler(nil, "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

	// No parsedMCP in context.
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, req)

	assert.True(t, nextCalled, "non-MCP requests should pass through")
	assert.Equal(t, http.StatusOK, rr.Code)
}

// TestMutatingMiddlewareDenialIsConformantJSONRPC pins the sendErrorResponse envelope on
// the wire: lowercase "jsonrpc"/"id"/"error" keys, no "id" key for a notification, and no
// "result" key. assert.JSONEq is case-sensitive, so a single assertion catches "Error"/"ID"
// substituted for "error"/"id" (the historical bug) alongside a missing "jsonrpc" tag.
func TestMutatingMiddlewareDenialIsConformantJSONRPC(t *testing.T) {
	t.Parallel()

	// Deterministic denial: the webhook always disallows, driving sendErrorResponse
	// through the real middleware chain rather than constructing the response by hand.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(webhook.MutatingResponse{
			Response: webhook.Response{Version: webhook.APIVersion, UID: "resp-uid", Allowed: false},
		})
	}))
	t.Cleanup(server.Close)

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	const wantErr = `"error":{"code":403,"message":"Request denied by webhook policy"}`

	testCases := []struct {
		name     string
		id       interface{} // ParsedMCPRequest.ID; nil for a notification
		wantBody string
	}{
		{name: "int64 id", id: int64(42), wantBody: `{"jsonrpc":"2.0","id":42,` + wantErr + `}`},
		{name: "string id", id: "abc", wantBody: `{"jsonrpc":"2.0","id":"abc",` + wantErr + `}`},
		{name: "nil id (notification) omits id entirely", id: nil, wantBody: `{"jsonrpc":"2.0",` + wantErr + `}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"tools/call"}`)))
			ctx := context.WithValue(req.Context(), mcp.MCPRequestContextKey, &mcp.ParsedMCPRequest{Method: "tools/call", ID: tc.id})
			req = req.WithContext(ctx)

			rr := httptest.NewRecorder()
			mw(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				t.Fatal("next handler must not be called for a denied request")
			})).ServeHTTP(rr, req)

			require.Equal(t, http.StatusForbidden, rr.Code)
			assert.Equal(t, "application/json", rr.Header().Get("Content-Type"))
			assert.JSONEq(t, tc.wantBody, rr.Body.String())

			var decoded map[string]any
			require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &decoded))
			_, hasID := decoded["id"]
			assert.Equal(t, tc.id != nil, hasID, "id key presence mismatch")
			_, hasResult := decoded["result"]
			assert.False(t, hasResult, "denied response must not contain a result key")
		})
	}
}

// makeJSONBodyOfSize builds a syntactically-valid JSON body of exactly `size`
// bytes by padding the value of a "data" field with ASCII characters. The
// resulting bytes are valid JSON-RPC for use as an MCP request body.
func makeJSONBodyOfSize(tb testing.TB, size int) []byte {
	tb.Helper()
	const envelope = `{"jsonrpc":"2.0","method":"tools/call","id":1,"data":""}`
	if size < len(envelope) {
		tb.Fatalf("requested size %d is smaller than minimum envelope size %d", size, len(envelope))
	}
	padding := bytes.Repeat([]byte("a"), size-len(envelope))
	body := []byte(`{"jsonrpc":"2.0","method":"tools/call","id":1,"data":"`)
	body = append(body, padding...)
	body = append(body, []byte(`"}`)...)
	if len(body) != size {
		tb.Fatalf("constructed body length %d != requested size %d", len(body), size)
	}
	return body
}

func TestMutatingMiddleware_RequestBodySizeLimit(t *testing.T) {
	t.Parallel()

	t.Run("body exceeding MaxRequestSize returns 413", func(t *testing.T) {
		t.Parallel()

		cfg := makeConfig(closedServerURL, webhook.FailurePolicyIgnore)
		mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

		body := makeJSONBodyOfSize(t, webhook.MaxRequestSize+1)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		ctx := context.WithValue(req.Context(), mcp.MCPRequestContextKey, &mcp.ParsedMCPRequest{Method: "tools/call", ID: int64(1)})
		req = req.WithContext(ctx)

		var nextCalled bool
		nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

		rr := httptest.NewRecorder()
		mw(nextHandler).ServeHTTP(rr, req)

		assert.False(t, nextCalled, "next must not be called for oversized requests")
		assert.Equal(t, http.StatusRequestEntityTooLarge, rr.Code)

		var errResp map[string]interface{}
		require.NoError(t, json.Unmarshal(rr.Body.Bytes(), &errResp))
		errObj, ok := errResp["error"].(map[string]interface{})
		require.True(t, ok)
		assert.Equal(t, float64(mcp.CodeInvalidRequest), errObj["code"])
		assert.Equal(t, "Request body exceeds maximum size", errObj["message"])
	})

	t.Run("body at MaxRequestSize boundary is accepted", func(t *testing.T) {
		t.Parallel()

		// Use FailurePolicyIgnore against a closed port: the outbound webhook
		// call fails and is ignored per fail-open, so next is invoked. This
		// isolates the test from depending on a working webhook server.
		cfg := makeConfig(closedServerURL, webhook.FailurePolicyIgnore)
		mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

		body := makeJSONBodyOfSize(t, webhook.MaxRequestSize)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(body))
		ctx := context.WithValue(req.Context(), mcp.MCPRequestContextKey, &mcp.ParsedMCPRequest{Method: "tools/call", ID: int64(1)})
		req = req.WithContext(ctx)

		var nextCalled bool
		nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })

		rr := httptest.NewRecorder()
		mw(nextHandler).ServeHTTP(rr, req)

		assert.True(t, nextCalled, "next should be called for boundary-size body (fail-open ignores webhook error)")
		assert.Equal(t, http.StatusOK, rr.Code)
	})
}

func TestMiddlewareParams_Validate(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		params  MiddlewareParams
		wantErr bool
	}{
		{
			name: "valid",
			params: MiddlewareParams{Webhooks: []webhook.Config{
				{Name: "a", URL: "https://a.com/hook", Timeout: webhook.DefaultTimeout, FailurePolicy: webhook.FailurePolicyIgnore},
			}},
			wantErr: false,
		},
		{
			name:    "empty webhooks",
			params:  MiddlewareParams{},
			wantErr: true,
		},
		{
			name:    "invalid webhook config",
			params:  MiddlewareParams{Webhooks: []webhook.Config{{Name: ""}}},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := tt.params.Validate()
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

type mockRunner struct {
	types.MiddlewareRunner
	middlewares map[string]types.Middleware
}

func (m *mockRunner) AddMiddleware(name string, mw types.Middleware) {
	if m.middlewares == nil {
		m.middlewares = make(map[string]types.Middleware)
	}
	m.middlewares[name] = mw
}

func TestCreateMiddleware(t *testing.T) {
	t.Parallel()
	runner := &mockRunner{}

	params := FactoryMiddlewareParams{
		MiddlewareParams: MiddlewareParams{
			Webhooks: []webhook.Config{
				{
					Name:          "test",
					URL:           "https://test.example.com/hook",
					Timeout:       webhook.DefaultTimeout,
					FailurePolicy: webhook.FailurePolicyIgnore,
				},
			},
		},
		ServerName: "test-server",
		Transport:  "stdio",
	}
	paramsJSON, err := json.Marshal(params)
	require.NoError(t, err)

	mwConfig := &types.MiddlewareConfig{
		Type:       MiddlewareType,
		Parameters: paramsJSON,
	}

	err = CreateMiddleware(mwConfig, runner)
	require.NoError(t, err)

	require.Contains(t, runner.middlewares, MiddlewareType)
	mw := runner.middlewares[MiddlewareType]
	require.NotNil(t, mw.Handler())
	require.NoError(t, mw.Close())
}

func TestCreateMiddleware_ResolvesHMACSecret(t *testing.T) {
	t.Setenv("TOOLHIVE_SECRETS_PROVIDER", "environment")
	t.Setenv("TOOLHIVE_SECRET_WEBHOOK_MUTATING_TEST_HMAC_SECRET", "top-secret")

	var signatureHeader string
	var timestampHeader string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signatureHeader = r.Header.Get(webhook.SignatureHeader)
		timestampHeader = r.Header.Get(webhook.TimestampHeader)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(webhook.MutatingResponse{
			Response: webhook.Response{
				Version: webhook.APIVersion,
				UID:     "uid",
				Allowed: true,
			},
		})
	}))
	defer server.Close()

	runner := &mockRunner{}
	params := FactoryMiddlewareParams{
		MiddlewareParams: MiddlewareParams{
			Webhooks: []webhook.Config{{
				Name:          "test",
				URL:           server.URL,
				Timeout:       webhook.DefaultTimeout,
				FailurePolicy: webhook.FailurePolicyIgnore,
				HMACSecretRef: "WEBHOOK_MUTATING_TEST_HMAC_SECRET",
				TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
			}},
		},
		ServerName: "test-server",
		Transport:  "stdio",
	}
	paramsJSON, err := json.Marshal(params)
	require.NoError(t, err)

	err = CreateMiddleware(&types.MiddlewareConfig{Type: MiddlewareType, Parameters: paramsJSON}, runner)
	require.NoError(t, err)

	req := makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","method":"tools/call","id":1}`))
	rr := httptest.NewRecorder()
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	runner.middlewares[MiddlewareType].Handler()(next).ServeHTTP(rr, req)

	require.Equal(t, http.StatusOK, rr.Code)
	assert.NotEmpty(t, signatureHeader)
	assert.NotEmpty(t, timestampHeader)
}

func TestCreateMiddleware_InvalidParams(t *testing.T) {
	t.Parallel()
	runner := &mockRunner{}
	mwConfig := &types.MiddlewareConfig{
		Type:       MiddlewareType,
		Parameters: []byte(`not-valid-json`),
	}
	err := CreateMiddleware(mwConfig, runner)
	require.Error(t, err)
}

func TestCreateMiddleware_ValidationError(t *testing.T) {
	t.Parallel()
	runner := &mockRunner{}
	// Empty webhooks fails validation.
	params := FactoryMiddlewareParams{
		MiddlewareParams: MiddlewareParams{Webhooks: []webhook.Config{}},
		ServerName:       "srv",
		Transport:        "stdio",
	}
	paramsJSON, _ := json.Marshal(params)
	mwConfig := &types.MiddlewareConfig{Type: MiddlewareType, Parameters: paramsJSON}
	err := CreateMiddleware(mwConfig, runner)
	require.Error(t, err)
}

//nolint:paralleltest
func TestMutatingMiddleware_UnsupportedPatchType(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: "strategic_merge", // unsupported type
			Patch:     json.RawMessage(`[{"op":"add","path":"/mcp_request/x","value":"y"}]`),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	// FailurePolicyFail → 500
	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_UnsupportedPatchType_IgnorePolicy(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","id":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: "strategic_merge",
			Patch:     json.RawMessage(`[{"op":"add","path":"/mcp_request/x","value":"y"}]`),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	// FailurePolicyIgnore: unsupported patch type is ignored, original body forwarded.
	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_MalformedPatchJSON(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     json.RawMessage(`not-valid-json`),
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_InvalidPatchOp_FailPolicy(t *testing.T) {
	// Returns a well-formed JSON array but with an invalid op type, so
	// ValidatePatch returns an error inside the middleware handler.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// "delete" is not a valid RFC 6902 op, but the JSON is syntactically valid.
		patch := []map[string]interface{}{
			{"op": "delete", "path": "/mcp_request/params/key"},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_InvalidPatchOp_IgnorePolicy(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","id":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []map[string]interface{}{
			{"op": "delete", "path": "/mcp_request/params/key"},
		}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
}

func TestExtractMCPRequest(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		input    string
		wantErr  bool
		wantBody string
	}{
		{
			name:     "valid envelope",
			input:    `{"mcp_request":{"jsonrpc":"2.0","id":1}}`,
			wantErr:  false,
			wantBody: `{"jsonrpc":"2.0","id":1}`,
		},
		{
			name:    "invalid JSON",
			input:   `{not-json`,
			wantErr: true,
		},
		{
			name:    "empty mcp_request field",
			input:   `{"other_field":"value"}`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			result, err := extractMCPRequest([]byte(tt.input))
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.JSONEq(t, tt.wantBody, string(result))
		})
	}
}

//nolint:paralleltest
func TestMutatingMiddleware_ApplyPatchFailure_FailPolicy(t *testing.T) {
	// Patch fails to apply because it removes a non-existent path
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []map[string]interface{}{{"op": "remove", "path": "/mcp_request/doesnotexist"}}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_ApplyPatchFailure_IgnorePolicy(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","id":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []map[string]interface{}{{"op": "remove", "path": "/mcp_request/doesnotexist"}}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_ExtractFailure_FailPolicy(t *testing.T) {
	// Patch removes /mcp_request, making extraction fail
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []map[string]interface{}{{"op": "remove", "path": "/mcp_request"}}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyFail)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { nextCalled = true })
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1}`)))

	assert.False(t, nextCalled)
	assert.Equal(t, http.StatusInternalServerError, rr.Code)
}

//nolint:paralleltest
func TestMutatingMiddleware_ExtractFailure_IgnorePolicy(t *testing.T) {
	const reqBody = `{"jsonrpc":"2.0","id":1}`
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		patch := []map[string]interface{}{{"op": "remove", "path": "/mcp_request"}}
		patchJSON, _ := json.Marshal(patch)
		resp := webhook.MutatingResponse{
			Response:  webhook.Response{Version: webhook.APIVersion, UID: "uid", Allowed: true},
			PatchType: patchTypeJSONPatch,
			Patch:     patchJSON,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
	mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")

	var nextCalled bool
	var capturedBody []byte
	nextHandler := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		nextCalled = true
		capturedBody, _ = io.ReadAll(r.Body)
	})
	rr := httptest.NewRecorder()
	mw(nextHandler).ServeHTTP(rr, makeMCPRequest(t, []byte(reqBody)))

	assert.True(t, nextCalled)
	assert.Equal(t, http.StatusOK, rr.Code)
	assert.JSONEq(t, reqBody, string(capturedBody))
}

func TestMutatingMiddlewareRejectsInvalidEnvelopeEvenIgnore(t *testing.T) {
	t.Parallel()
	for _, contentType := range []string{"text/plain", ""} {
		t.Run(contentType, func(t *testing.T) {
			t.Parallel()
			var mutations atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var request webhook.Request
				if !assert.NoError(t, json.NewDecoder(r.Body).Decode(&request)) {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				mutations.Add(1)
				_ = json.NewEncoder(w).Encode(webhook.MutatingResponse{
					Response:  webhook.Response{Version: webhook.APIVersion, UID: request.UID, Allowed: true},
					PatchType: patchTypeJSONPatch,
					Patch:     json.RawMessage(`[{"op":"add","path":"/mcp_request/result","value":{}}]`),
				})
			}))
			t.Cleanup(server.Close)
			cfg := makeConfig(server.URL, webhook.FailurePolicyIgnore)
			mw := createMutatingHandler(makeExecutors(t, []webhook.Config{cfg}), "srv", "stdio")
			called := false
			next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true })
			req := newUnparsedMCPRequest(t, []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}`))
			req.Header.Del("Content-Type")
			if contentType != "" {
				req.Header.Set("Content-Type", contentType)
			}
			rec := httptest.NewRecorder()
			mcp.ParsingMiddleware(mw(next)).ServeHTTP(rec, req)
			assert.EqualValues(t, 1, mutations.Load())
			assert.Equal(t, http.StatusInternalServerError, rec.Code)
			assert.False(t, called, "invalid mutation must not reach the backend even with Ignore")
		})
	}
}

func TestValidatePatchErrors(t *testing.T) {
	t.Parallel()
	invalidOps := []JSONPatchOp{
		{Op: "copy", Path: "/mcp_request/a"}, // missing From
		{Op: "move", Path: "/mcp_request/b"}, // missing From
		{Op: "invalid_op", Path: "/mcp_request/c"},
		{Op: "add", Path: ""}, // missing Path
	}
	err := ValidatePatch(invalidOps)
	require.Error(t, err)
}

// never consulted, so failure_policy: ignore must not let the request through.
// The request goes through ParsingMiddleware, as in the configured chain.
func TestMutatingMiddleware_LocalErrorDeniesUnderIgnorePolicy(t *testing.T) {
	t.Parallel()

	var calls int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(webhook.MutatingResponse{Response: webhook.Response{Version: webhook.APIVersion, Allowed: true}}))
	}))
	defer server.Close()

	cfg := webhook.Config{
		Name:          "local-error",
		URL:           server.URL,
		Timeout:       webhook.DefaultTimeout,
		FailurePolicy: webhook.FailurePolicyIgnore,
		TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
		HMACSecretRef: t.TempDir() + "/missing",
	}
	client, err := webhook.NewClient(cfg, webhook.TypeMutating, []byte("startup-secret"))
	require.NoError(t, err)

	var reachedBackend bool
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { reachedBackend = true })
	handler := mcp.ParsingMiddleware(
		createMutatingHandler([]clientExecutor{{client: client, config: cfg}}, "srv", "streamable-http")(next))

	req := httptest.NewRequest(http.MethodPost, "/mcp",
		bytes.NewReader([]byte(`{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"x"}}`)))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusInternalServerError, rr.Code)
	assert.False(t, reachedBackend)
	assert.Zero(t, calls)
}

// GHSA-wj8g-gmv2-mpmv regression: a BOM-prefixed request must still reach the
// webhook. ParsingMiddleware strips the BOM before the webhook builds its
// payload, so the test goes through it rather than injecting a parsed request.
func TestMutatingMiddleware_LeadingBOMReachesWebhookThroughParser(t *testing.T) {
	t.Parallel()

	var calls int
	var received webhook.Request
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		assert.NoError(t, json.NewDecoder(r.Body).Decode(&received))
		w.Header().Set("Content-Type", "application/json")
		assert.NoError(t, json.NewEncoder(w).Encode(webhook.MutatingResponse{Response: webhook.Response{Version: webhook.APIVersion, Allowed: false}}))
	}))
	defer server.Close()

	cfg := webhook.Config{
		Name:          "bom",
		URL:           server.URL,
		Timeout:       webhook.DefaultTimeout,
		FailurePolicy: webhook.FailurePolicyIgnore,
		TLSConfig:     &webhook.TLSConfig{InsecureSkipVerify: true},
	}
	client, err := webhook.NewClient(cfg, webhook.TypeMutating, nil)
	require.NoError(t, err)

	var reachedBackend bool
	next := http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { reachedBackend = true })
	handler := mcp.ParsingMiddleware(
		createMutatingHandler([]clientExecutor{{client: client, config: cfg}}, "srv", "streamable-http")(next))

	const jsonBody = `{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"x"}}`
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewReader(append(bytes.Clone(mcp.UTF8BOM), jsonBody...)))
	req.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, 1, calls, "the webhook must be consulted")
	assert.JSONEq(t, jsonBody, string(received.MCPRequest))
	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.False(t, reachedBackend)
}
