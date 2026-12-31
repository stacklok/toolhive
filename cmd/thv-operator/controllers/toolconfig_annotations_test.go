// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/transport/types/mocks"
)

// Exercise the serialized configuration the proxy runner receives, not just
// the controller's Go fields: both middleware factories must accept an
// annotation-only override and the advertised tool must still be callable.
func TestToolConfigAnnotationOverrides(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"MCPServer", "MCPRemoteProxy"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			tools := &mcpv1beta1.MCPToolConfig{
				ObjectMeta: metav1.ObjectMeta{Name: "tools", Namespace: "default"},
				Spec: mcpv1beta1.MCPToolConfigSpec{ToolsOverride: map[string]mcpv1beta1.ToolOverride{
					"lookup": {Annotations: &mcpv1beta1.ToolAnnotationsOverride{OpenWorldHint: new(false)}},
				}},
			}
			var cfg *runner.RunConfig
			var err error
			if kind == "MCPServer" {
				server := v1beta1test.NewMCPServer("srv", tools.Namespace, v1beta1test.WithImage("test:v1"), v1beta1test.WithToolConfigRef(tools.Name))
				scheme := testutil.NewScheme(t)
				c := fake.NewClientBuilder().WithScheme(scheme).WithObjects(server, tools).Build()
				cfg, err = newTestMCPServerReconciler(c, scheme, kubernetes.PlatformKubernetes).createRunConfigFromMCPServer(server)
			} else {
				proxy := v1beta1test.NewMCPRemoteProxy("remote", tools.Namespace, v1beta1test.WithRemoteProxyToolConfigRef(tools.Name))
				r, _ := newTestMCPRemoteProxyReconciler(t, proxy, tools)
				cfg, err = r.createRunConfigFromMCPRemoteProxy(t.Context(), proxy)
			}
			require.NoError(t, err)
			wire, err := json.Marshal(cfg)
			require.NoError(t, err)
			var decoded runner.RunConfig
			require.NoError(t, json.Unmarshal(wire, &decoded))
			require.Equal(t, &mcp.ToolAnnotationsOverride{OpenWorldHint: new(false)}, decoded.ToolsOverride["lookup"].Annotations)

			checkToolOverrideMiddleware(t, decoded.MiddlewareConfigs)
		})
	}
}

func checkToolOverrideMiddleware(t *testing.T, configs []types.MiddlewareConfig) {
	t.Helper()
	const (
		listRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
		callRequest = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"lookup","arguments":{}}}`
		backendList = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup","annotations":{"openWorldHint":true,"readOnlyHint":true}}]}}`
		clientList  = `{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"lookup","annotations":{"openWorldHint":false,"readOnlyHint":true}}]}}`
	)
	handlers := map[string]types.MiddlewareFunction{}
	collector := mocks.NewMockMiddlewareRunner(gomock.NewController(t))
	for name, factory := range map[string]types.MiddlewareFactory{
		mcp.ToolFilterMiddlewareType:     mcp.CreateToolFilterMiddleware,
		mcp.ToolCallFilterMiddlewareType: mcp.CreateToolCallFilterMiddleware,
	} {
		collector.EXPECT().AddMiddleware(name, gomock.Any()).Do(func(key string, m types.Middleware) { handlers[key] = m.Handler() })
		for _, cfg := range configs {
			if cfg.Type == name {
				require.NoError(t, factory(&cfg, collector))
			}
		}
		require.Contains(t, handlers, name)
	}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		require.NoError(t, err)
		if string(body) == listRequest {
			w.Header().Set("Content-Type", "application/json")
			_, err = io.WriteString(w, backendList)
			require.NoError(t, err)
			return
		}
		require.JSONEq(t, callRequest, string(body))
		w.WriteHeader(http.StatusNoContent)
	})
	handler := handlers[mcp.ToolFilterMiddlewareType](handlers[mcp.ToolCallFilterMiddlewareType](backend))
	list := httptest.NewRecorder()
	handler.ServeHTTP(list, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(listRequest)))
	require.JSONEq(t, clientList, list.Body.String())
	call := httptest.NewRecorder()
	handler.ServeHTTP(call, httptest.NewRequest(http.MethodPost, "/mcp", strings.NewReader(callRequest)))
	require.Equal(t, http.StatusNoContent, call.Code)
}
