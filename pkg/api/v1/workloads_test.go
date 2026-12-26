// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/adrg/xdg"
	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	apierrors "github.com/stacklok/toolhive/pkg/api/errors"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/tokenexchange"
	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	runtimemocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	"github.com/stacklok/toolhive/pkg/container/templates"
	"github.com/stacklok/toolhive/pkg/core"
	groupsmocks "github.com/stacklok/toolhive/pkg/groups/mocks"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/runner/retriever"
	transporttypes "github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/workloads"
	workloadsmocks "github.com/stacklok/toolhive/pkg/workloads/mocks"
	wt "github.com/stacklok/toolhive/pkg/workloads/types"
)

func TestGetWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		workloadName   string
		setupMock      func(*workloadsmocks.MockManager, *runtimemocks.MockRuntime, *groupsmocks.MockManager)
		expectedStatus int
		expectedBody   string
	}{
		{
			name:         "workload not found",
			workloadName: "nonexistent",
			setupMock: func(wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "nonexistent").
					Return(core.Workload{}, runtime.ErrWorkloadNotFound)
			},
			expectedStatus: http.StatusNotFound,
			expectedBody:   "workload not found",
		},
		{
			name:         "invalid workload name",
			workloadName: "invalid-name",
			setupMock: func(wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "invalid-name").
					Return(core.Workload{}, wt.ErrInvalidWorkloadName)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "invalid workload name",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
			mockRuntime := runtimemocks.NewMockRuntime(ctrl)
			mockGroupManager := groupsmocks.NewMockManager(ctrl)
			tt.setupMock(mockWorkloadManager, mockRuntime, mockGroupManager)

			routes := &WorkloadRoutes{
				workloadManager:  mockWorkloadManager,
				containerRuntime: mockRuntime,
				groupManager:     mockGroupManager,
				debugMode:        false,
			}

			req := httptest.NewRequest("GET", "/"+tt.workloadName, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("name", tt.workloadName)
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

			w := httptest.NewRecorder()
			apierrors.ErrorHandler(routes.getWorkload).ServeHTTP(w, req)

			assert.Equal(t, tt.expectedStatus, w.Code)
			assert.Contains(t, w.Body.String(), tt.expectedBody)
		})
	}
}

// TestExportWorkload_RedactsOIDCClientSecrets ensures export does not disclose
// the canonical or serialized authentication-middleware OIDC client secret.
//
//nolint:paralleltest // SaveState/LoadState use process-wide XDG state settings; keep sequential.
func TestExportWorkload_RedactsOIDCClientSecrets(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	const (
		workloadName = "test-workload"
		clientSecret = "test-secret"
	)
	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	// The state store keys on BaseName, not Name (state.SaveRunConfig uses
	// GetBaseName), so both must be set for LoadState to find this config.
	persisted.BaseName = workloadName
	persisted.OIDCConfig = &auth.TokenValidatorConfig{
		Issuer:           "https://issuer.example.com",
		IntrospectionURL: "https://issuer.example.com/introspect",
		ClientID:         "test-client",
		ClientSecret:     clientSecret,
	}
	require.NoError(t, runner.PopulateMiddlewareConfigs(persisted))
	require.NoError(t, persisted.SaveState(context.Background()))

	loadedBeforeExport, err := runner.LoadState(context.Background(), workloadName)
	require.NoError(t, err)
	_, err = redactRunConfigClientSecrets(loadedBeforeExport)
	require.NoError(t, err)
	require.NotNil(t, loadedBeforeExport.OIDCConfig)
	assert.Equal(t, clientSecret, loadedBeforeExport.OIDCConfig.ClientSecret)
	for _, middlewareConfig := range loadedBeforeExport.MiddlewareConfigs {
		if middlewareConfig.Type != auth.MiddlewareType {
			continue
		}
		var params auth.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.OIDCConfig)
		assert.Equal(t, clientSecret, params.OIDCConfig.ClientSecret)
	}

	req := httptest.NewRequest(http.MethodGet, "/"+workloadName+"/export", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("name", workloadName)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()

	apierrors.ErrorHandler((&WorkloadRoutes{}).exportWorkload).ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), clientSecret)

	var exported runner.RunConfig
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &exported))
	require.NotNil(t, exported.OIDCConfig)
	assert.Empty(t, exported.OIDCConfig.ClientSecret)
	for _, middlewareConfig := range exported.MiddlewareConfigs {
		if middlewareConfig.Type != auth.MiddlewareType {
			continue
		}
		var params auth.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.OIDCConfig)
		assert.Empty(t, params.OIDCConfig.ClientSecret)
	}

	loaded, err := runner.LoadState(context.Background(), workloadName)
	require.NoError(t, err)
	require.NotNil(t, loaded.OIDCConfig)
	assert.Equal(t, clientSecret, loaded.OIDCConfig.ClientSecret)
	for _, middlewareConfig := range loaded.MiddlewareConfigs {
		if middlewareConfig.Type != auth.MiddlewareType {
			continue
		}
		var params auth.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.OIDCConfig)
		assert.Equal(t, clientSecret, params.OIDCConfig.ClientSecret)
	}
}

// TestExportWorkload_RedactsTokenExchangeClientSecret ensures export does not
// disclose the token exchange client secret, whether it is stored in the
// canonical RunConfig field or serialized inside the token exchange
// middleware parameters.
//
//nolint:paralleltest // SaveState/LoadState use process-wide XDG state settings; keep sequential.
func TestExportWorkload_RedactsTokenExchangeClientSecret(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	const (
		workloadName       = "test-workload-token-exchange"
		clientSecret       = "token-exchange-secret"
		additionalSecret   = "additional-token-exchange-secret"
		additionalClientID = "additional-client"
		additionalTokenURL = "https://issuer.example.com/additional-token"
	)
	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	persisted.BaseName = workloadName
	persisted.TokenExchangeConfig = &tokenexchange.Config{
		TokenURL:     "https://issuer.example.com/token",
		ClientID:     "test-client",
		ClientSecret: clientSecret,
		Audience:     "https://backend.example.com",
	}
	require.NoError(t, runner.PopulateMiddlewareConfigs(persisted))
	additionalParams, err := json.Marshal(tokenexchange.MiddlewareParams{
		TokenExchangeConfig: &tokenexchange.Config{
			TokenURL:     additionalTokenURL,
			ClientID:     additionalClientID,
			ClientSecret: additionalSecret,
			Audience:     "https://backend.example.com",
		},
	})
	require.NoError(t, err)
	persisted.AdditionalMiddlewareConfigs = []transporttypes.MiddlewareConfig{
		{Type: tokenexchange.MiddlewareType, Parameters: additionalParams},
	}
	require.NoError(t, persisted.SaveState(context.Background()))

	loadedBeforeExport, err := runner.LoadState(context.Background(), workloadName)
	require.NoError(t, err)
	require.NotNil(t, loadedBeforeExport.TokenExchangeConfig)
	assert.Equal(t, clientSecret, loadedBeforeExport.TokenExchangeConfig.ClientSecret)
	foundTokenExchangeMiddleware := false
	for _, middlewareConfig := range loadedBeforeExport.MiddlewareConfigs {
		if middlewareConfig.Type != tokenexchange.MiddlewareType {
			continue
		}
		foundTokenExchangeMiddleware = true
		var params tokenexchange.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.TokenExchangeConfig)
		assert.Equal(t, clientSecret, params.TokenExchangeConfig.ClientSecret)
	}
	require.True(t, foundTokenExchangeMiddleware, "expected a token exchange middleware config")

	redacted, err := redactRunConfigClientSecrets(loadedBeforeExport)
	require.NoError(t, err)
	require.NotNil(t, redacted.TokenExchangeConfig)
	assert.Empty(t, redacted.TokenExchangeConfig.ClientSecret)
	assert.Equal(t, clientSecret, loadedBeforeExport.TokenExchangeConfig.ClientSecret,
		"redaction must not mutate the loaded configuration")

	req := httptest.NewRequest(http.MethodGet, "/"+workloadName+"/export", nil)
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("name", workloadName)
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))
	w := httptest.NewRecorder()

	apierrors.ErrorHandler((&WorkloadRoutes{}).exportWorkload).ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	assert.NotContains(t, w.Body.String(), clientSecret)
	assert.NotContains(t, w.Body.String(), additionalSecret)

	var exported runner.RunConfig
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &exported))
	require.NotNil(t, exported.TokenExchangeConfig)
	assert.Empty(t, exported.TokenExchangeConfig.ClientSecret)
	foundExportedTokenExchangeMiddleware := false
	for _, middlewareConfig := range exported.MiddlewareConfigs {
		if middlewareConfig.Type != tokenexchange.MiddlewareType {
			continue
		}
		foundExportedTokenExchangeMiddleware = true
		var params tokenexchange.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.TokenExchangeConfig)
		assert.Empty(t, params.TokenExchangeConfig.ClientSecret)
		assert.Equal(t, "test-client", params.TokenExchangeConfig.ClientID)
		assert.Equal(t, "https://issuer.example.com/token", params.TokenExchangeConfig.TokenURL)
	}
	require.True(t, foundExportedTokenExchangeMiddleware,
		"expected a token exchange middleware config in the export")

	foundExportedAdditionalTokenExchange := false
	for _, middlewareConfig := range exported.AdditionalMiddlewareConfigs {
		if middlewareConfig.Type != tokenexchange.MiddlewareType {
			continue
		}
		foundExportedAdditionalTokenExchange = true
		var params tokenexchange.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.TokenExchangeConfig)
		assert.Empty(t, params.TokenExchangeConfig.ClientSecret)
		assert.Equal(t, additionalClientID, params.TokenExchangeConfig.ClientID)
		assert.Equal(t, additionalTokenURL, params.TokenExchangeConfig.TokenURL)
	}
	require.True(t, foundExportedAdditionalTokenExchange,
		"expected a token exchange entry in additional_middleware_configs in the export")

	loaded, err := runner.LoadState(context.Background(), workloadName)
	require.NoError(t, err)
	require.NotNil(t, loaded.TokenExchangeConfig)
	assert.Equal(t, clientSecret, loaded.TokenExchangeConfig.ClientSecret)
	for _, middlewareConfig := range loaded.MiddlewareConfigs {
		if middlewareConfig.Type != tokenexchange.MiddlewareType {
			continue
		}
		var params tokenexchange.MiddlewareParams
		require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
		require.NotNil(t, params.TokenExchangeConfig)
		assert.Equal(t, clientSecret, params.TokenExchangeConfig.ClientSecret)
	}
}

// TestCreateWorkload cannot call t.Parallel() at its own level: two cases
// below compute their expectation via getBaseRuntimeConfig, which reads the
// process-wide config singleton (config.NewProvider() -> getSingletonConfig).
// Fixing that singleton to a known-empty config makes both the test's
// expectation and the production code path deterministic regardless of the
// developer's real ~/.config/toolhive - a configured additional_packages or
// runtime_env would otherwise make the expectation wrong on that machine.
// Subtests still run in parallel with each other; they just all observe the
// same fixed singleton, so there's nothing to race on.
//
//nolint:paralleltest,tparallel // Mutates the process-global config singleton; see comment above.
func TestCreateWorkload(t *testing.T) {
	config.SetSingletonConfig(&config.Config{})
	t.Cleanup(config.ResetSingleton)

	tests := []struct {
		name                  string
		requestBody           string
		setupMock             func(*testing.T, *workloadsmocks.MockManager, *runtimemocks.MockRuntime, *groupsmocks.MockManager)
		expectedServerOrImage string
		expectedRuntimeConfig *templates.RuntimeConfig
		expectedStatus        int
		expectedBody          string
	}{
		{
			name:        "invalid JSON",
			requestBody: `{"name":`,
			setupMock: func(_ *testing.T, _ *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "failed to decode request",
		},
		{
			name:        "workload already exists",
			requestBody: `{"name": "existing-workload", "image": "test-image"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "existing-workload").Return(true, nil)
			},
			expectedStatus: http.StatusConflict,
			expectedBody:   "workload with name existing-workload already exists",
		},
		{
			name:        "invalid proxy mode",
			requestBody: `{"name": "test-workload", "image": "test-image", "proxy_mode": "invalid"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil).AnyTimes()
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "Invalid proxy_mode",
		},
		{
			name: "with runtime config override",
			requestBody: `{"name": "test-workload", "image": "go://github.com/example/server", ` +
				`"runtime_config": {"builder_image": "golang:1.24-alpine", "additional_packages": ["curl"]}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.NotNil(t, runConfig.RuntimeConfig)
						assert.Equal(t, "golang:1.24-alpine", runConfig.RuntimeConfig.BuilderImage)
						assert.Equal(t, []string{"curl"}, runConfig.RuntimeConfig.AdditionalPackages)
						return nil
					})
			},
			expectedRuntimeConfig: func() *templates.RuntimeConfig {
				base := getBaseRuntimeConfig(templates.TransportTypeGO)
				// "curl" is not a Go default on any machine's config, so it
				// must survive the merge regardless of local overrides in
				// ~/.config/toolhive — proves the override is genuinely
				// applied rather than the assertion being self-referential.
				// Dedupe itself is covered hermetically in
				// pkg/container/templates/runtime_config_test.go.
				return &templates.RuntimeConfig{
					BuilderImage:       "golang:1.24-alpine",
					AdditionalPackages: append(append([]string{}, base.AdditionalPackages...), "curl"),
				}
			}(),
			expectedServerOrImage: "go://github.com/example/server",
			expectedStatus:        http.StatusCreated,
			expectedBody:          "test-workload",
		},
		{
			name:        "empty runtime config is ignored",
			requestBody: `{"name": "test-workload", "image": "go://github.com/example/server", "runtime_config": {}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.Nil(t, runConfig.RuntimeConfig)
						return nil
					})
			},
			expectedServerOrImage: "go://github.com/example/server",
			expectedStatus:        http.StatusCreated,
			expectedBody:          "test-workload",
		},
		{
			name:        "runtime config with non protocol image is rejected",
			requestBody: `{"name": "test-workload", "image": "nginx:latest", "runtime_config": {"builder_image": "golang:1.24-alpine"}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "runtime_config is only supported for protocol-scheme images",
		},
		{
			// build_with is only supported for uvx builds; npx must be
			// rejected with an actionable 400, not a scrubbed 500 (the
			// bug this design closes — see pkg/api/errors/handler.go).
			name:        "npx build_with is rejected with 400, not a scrubbed 500",
			requestBody: `{"name": "test-workload", "image": "npx://some-pkg", "runtime_config": {"build_with": ["mcp<2"]}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "build_with is not supported for npx:// builds",
		},
		{
			// runtime_env-only requests must not slip past the emptiness
			// short-circuit: a request carrying only runtime_env against a
			// non-protocol image must still hit the protocol-scheme guard,
			// not be silently discarded and accepted.
			name:        "runtime_env only, non protocol image is rejected",
			requestBody: `{"name": "test-workload", "image": "nginx:latest", "runtime_config": {"runtime_env": {"NODE_ENV": "production"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "runtime_config is only supported for protocol-scheme images",
		},
		{
			// The headline bug: build_with (and runtime_env) must actually
			// reach the build, not just be accepted. Pins both sinks fed by
			// runtimeConfigFromRequest: the retriever config (via
			// expectedRuntimeConfig, coming from runtimeConfigForImageBuild's
			// WithOverrides merge) and the persisted config (via the
			// RunWorkloadDetached closure, coming from runtimeConfigFromRequest
			// unmerged) — these are two different functions.
			name: "uvx build_with and runtime_env reach both the build and the persisted config",
			requestBody: `{"name": "test-workload", "image": "uvx://arxiv-mcp-server", ` +
				`"runtime_config": {"build_with": ["mcp<2"], "runtime_env": {"NODE_ENV": "production"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.NotNil(t, runConfig.RuntimeConfig)
						assert.Equal(t, []string{"mcp<2"}, runConfig.RuntimeConfig.BuildWith)
						assert.Equal(t, map[string]string{"NODE_ENV": "production"}, runConfig.RuntimeConfig.RuntimeEnv)
						return nil
					})
			},
			expectedRuntimeConfig: func() *templates.RuntimeConfig {
				base := getBaseRuntimeConfig(templates.TransportTypeUVX)
				return &templates.RuntimeConfig{
					BuilderImage:       base.BuilderImage,
					AdditionalPackages: base.AdditionalPackages,
					BuildWith:          []string{"mcp<2"},
					RuntimeEnv:         map[string]string{"NODE_ENV": "production"},
				}
			}(),
			expectedServerOrImage: "uvx://arxiv-mcp-server",
			expectedStatus:        http.StatusCreated,
			expectedBody:          "test-workload",
		},
		{
			name:        "with tool filters",
			requestBody: `{"name": "test-workload", "image": "test-image", "tools": ["filter1", "filter2"]}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string{"filter1", "filter2"}

				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						return nil
					})
			},
			expectedStatus: http.StatusCreated,
			expectedBody:   "test-workload",
		},
		{
			name:        "with tool override",
			requestBody: `{"name": "test-workload", "image": "test-image", "tools_override": {"actual-tool": {"name": "override-tool", "description": "Overridden tool"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string(nil)

				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						return nil
					})
			},
			expectedStatus: http.StatusCreated,
			expectedBody:   "test-workload",
		},
		{
			name:        "with both tool filters and tool override",
			requestBody: `{"name": "test-workload", "image": "test-image", "tools": ["filter1"], "tools_override": {"actual-tool": {"name": "override-tool", "description": "Overridden tool"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string{"filter1"}

				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().RunWorkloadDetached(gomock.Any(), gomock.Any()).
					DoAndReturn(func(_ context.Context, runConfig *runner.RunConfig) error {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						return nil
					})
			},
			expectedStatus: http.StatusCreated,
			expectedBody:   "test-workload",
		},
		{
			name:        "with bogus tool override",
			requestBody: `{"name": "test-workload", "image": "test-image", "tools_override": {"actual-tool": {"name": "", "description": ""}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().DoesWorkloadExist(gomock.Any(), "test-workload").Return(false, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "tool override for actual-tool must have either Name or Description set",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
			mockRuntime := runtimemocks.NewMockRuntime(ctrl)
			mockGroupManager := groupsmocks.NewMockManager(ctrl)

			tt.setupMock(t, mockWorkloadManager, mockRuntime, mockGroupManager)
			expectedServerOrImage := tt.expectedServerOrImage
			if expectedServerOrImage == "" {
				expectedServerOrImage = "test-image"
			}

			mockRetriever := makeMockRetriever(t,
				expectedServerOrImage,
				&regtypes.ImageMetadata{Image: "test-image"},
				tt.expectedRuntimeConfig,
			)

			routes := &WorkloadRoutes{
				workloadManager:  mockWorkloadManager,
				containerRuntime: mockRuntime,
				groupManager:     mockGroupManager,
				debugMode:        false,
				workloadService: &WorkloadService{
					groupManager:      mockGroupManager,
					workloadManager:   mockWorkloadManager,
					imageRetriever:    mockRetriever,
					imagePuller:       func(_ context.Context, _ string) error { return nil },
					configProvider:    config.NewDefaultProvider(),
					imageVerification: retriever.VerifyImageWarn,
				},
			}

			req := httptest.NewRequest("POST", "/", strings.NewReader(tt.requestBody))
			req.Header.Set("Content-Type", "application/json")

			w := httptest.NewRecorder()
			apierrors.ErrorHandler(routes.createWorkload).ServeHTTP(w, req)

			assert.Equal(t, tt.expectedStatus, w.Code)
			assert.Contains(t, w.Body.String(), tt.expectedBody)
		})
	}
}

func TestUpdateWorkload(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		workloadName   string
		requestBody    string
		setupMock      func(*testing.T, *workloadsmocks.MockManager, *runtimemocks.MockRuntime, *groupsmocks.MockManager)
		expectedStatus int
		expectedBody   string
	}{
		{
			name:         "invalid JSON",
			workloadName: "test-workload",
			requestBody:  `{"image":`,
			setupMock: func(_ *testing.T, _ *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "invalid JSON",
		},
		{
			name:         "workload not found",
			workloadName: "nonexistent",
			requestBody:  `{"image": "test-image"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, _ *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "nonexistent").
					Return(core.Workload{}, runtime.ErrWorkloadNotFound)
			},
			expectedStatus: http.StatusNotFound,
			expectedBody:   "workload not found",
		},
		{
			name:         "stop workload fails",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					Return(nil, fmt.Errorf("stop failed"))
			},
			expectedStatus: http.StatusInternalServerError,
			expectedBody:   "Internal Server Error", // 5xx errors return generic message
		},
		{
			name:         "delete workload fails",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					Return(nil, fmt.Errorf("delete failed"))
			},
			expectedStatus: http.StatusInternalServerError,
			expectedBody:   "Internal Server Error", // 5xx errors return generic message
		},
		{
			name:         "with tool filters",
			workloadName: "test-workload",
			requestBody:  `{"name": "test-workload", "image": "test-image", "tools": ["filter1", "filter2"]}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string{"filter1", "filter2"}
				toolsOverride := map[string]runner.ToolOverride{}

				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						assert.Equal(t, toolsOverride, runConfig.ToolsOverride, "Tools override should be equal")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
		},
		{
			name:         "with tool override",
			workloadName: "test-workload",
			requestBody:  `{"name": "test-workload", "image": "test-image", "tools_override": {"actual-tool": {"name": "override-tool", "description": "Overridden tool"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string(nil)
				toolsOverride := map[string]runner.ToolOverride{
					"actual-tool": {
						Name:        "override-tool",
						Description: "Overridden tool",
					},
				}

				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						assert.Equal(t, toolsOverride, runConfig.ToolsOverride, "Tools override should be equal")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
		},
		{
			name:         "with both tool filters and tool override",
			workloadName: "test-workload",
			requestBody:  `{"name": "test-workload", "image": "test-image", "tools": ["filter1"], "tools_override": {"actual-tool": {"name": "override-tool", "description": "Overridden tool"}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				toolsFilter := []string{"filter1"}
				toolsOverride := map[string]runner.ToolOverride{
					"actual-tool": {
						Name:        "override-tool",
						Description: "Overridden tool",
					},
				}

				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, toolsFilter, runConfig.ToolsFilter, "Tools filter should be equal")
						assert.Equal(t, toolsOverride, runConfig.ToolsOverride, "Tools override should be equal")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
		},
		{
			name:         "with bogus tool override",
			workloadName: "test-workload",
			requestBody:  `{"name": "test-workload", "image": "test-image", "tools_override": {"actual-tool": {"name": "", "description": ""}}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				// The validation error should occur before UpdateWorkload is called
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "tool override for actual-tool must have either Name or Description set",
		},
		{
			name:         "OIDC configuration populates canonical and middleware fields",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image", "oidc": {"issuer": "https://issuer.example.com", "introspection_url": "https://issuer.example.com/introspect", "client_id": "test-client", "client_secret": "test-secret"}}`,
			setupMock: func(t *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				t.Helper()
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						require.NotNil(t, runConfig.OIDCConfig)
						assert.Equal(t, "https://issuer.example.com", runConfig.OIDCConfig.Issuer)
						assert.Equal(t, "https://issuer.example.com/introspect", runConfig.OIDCConfig.IntrospectionURL)
						assert.Equal(t, "test-client", runConfig.OIDCConfig.ClientID)
						assert.Equal(t, "test-secret", runConfig.OIDCConfig.ClientSecret)

						for _, middlewareConfig := range runConfig.MiddlewareConfigs {
							if middlewareConfig.Type != auth.MiddlewareType {
								continue
							}

							var params auth.MiddlewareParams
							require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
							require.NotNil(t, params.OIDCConfig)
							assert.Equal(t, runConfig.OIDCConfig, params.OIDCConfig)
							return nil, nil
						}
						t.Fatal("authentication middleware configuration not found")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
		},
		{
			name:         "runtime config omitted on update clears stored override",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image"}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Nil(t, runConfig.RuntimeConfig)
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
		},
		{
			name:         "runtime config with non protocol image is rejected",
			workloadName: "test-workload",
			requestBody:  `{"image": "nginx:latest", "runtime_config": {"builder_image": "golang:1.24-alpine"}}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "runtime_config is only supported for protocol-scheme images",
		},
		{
			name:         "negative max request body size is rejected",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image", "max_request_body_size": -1}`,
			setupMock: func(_ *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload"}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
			},
			expectedStatus: http.StatusBadRequest,
			expectedBody:   "must be non-negative",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
			mockRuntime := runtimemocks.NewMockRuntime(ctrl)
			mockGroupManager := groupsmocks.NewMockManager(ctrl)
			tt.setupMock(t, mockWorkloadManager, mockRuntime, mockGroupManager)

			mockRetriever := makeMockRetriever(t,
				"test-image",
				&regtypes.ImageMetadata{Image: "test-image"},
				nil,
			)

			routes := &WorkloadRoutes{
				workloadManager:  mockWorkloadManager,
				containerRuntime: mockRuntime,
				groupManager:     mockGroupManager,
				debugMode:        false,
				workloadService: &WorkloadService{
					groupManager:      mockGroupManager,
					workloadManager:   mockWorkloadManager,
					imageRetriever:    mockRetriever,
					imagePuller:       func(_ context.Context, _ string) error { return nil },
					configProvider:    config.NewDefaultProvider(),
					imageVerification: retriever.VerifyImageWarn,
				},
			}

			req := httptest.NewRequest("POST", "/"+tt.workloadName+"/edit", strings.NewReader(tt.requestBody))
			req.Header.Set("Content-Type", "application/json")
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("name", tt.workloadName)
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

			w := httptest.NewRecorder()
			apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(w, req)

			assert.Equal(t, tt.expectedStatus, w.Code)
			assert.Contains(t, w.Body.String(), tt.expectedBody)
		})
	}
}

// TestUpdateWorkload_ProxyLimitsRoundTrip verifies that the Workloads API
// includes proxy request limits in GET responses and preserves them when that
// response is submitted unchanged to the edit endpoint.
//
//nolint:paralleltest // SaveState/LoadState use process-wide XDG state settings; keep sequential.
func TestUpdateWorkload_ProxyLimitsRoundTrip(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()
	const (
		workloadName     = "proxy-limits-workload"
		maxBytes         = int64(16 << 20)
		proxyReadTimeout = "45s"
	)

	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	persisted.BaseName = workloadName
	persisted.ContainerName = workloadName
	persisted.RemoteURL = "https://mcp.example.com/mcp"
	persisted.MaxRequestBodySize = maxBytes
	persisted.ProxyReadTimeout = proxyReadTimeout
	require.NoError(t, persisted.SaveState(ctx))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
	mockRuntime := runtimemocks.NewMockRuntime(ctrl)
	mockGroupManager := groupsmocks.NewMockManager(ctrl)
	routes := &WorkloadRoutes{
		workloadManager:  mockWorkloadManager,
		containerRuntime: mockRuntime,
		groupManager:     mockGroupManager,
		workloadService: &WorkloadService{
			groupManager:      mockGroupManager,
			workloadManager:   mockWorkloadManager,
			configProvider:    config.NewDefaultProvider(),
			imageVerification: retriever.VerifyImageWarn,
		},
	}

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)
	getReq := httptest.NewRequest(http.MethodGet, "/"+workloadName, nil)
	getRouteCtx := chi.NewRouteContext()
	getRouteCtx.URLParams.Add("name", workloadName)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), chi.RouteCtxKey, getRouteCtx))
	getRecorder := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.getWorkload).ServeHTTP(getRecorder, getReq)
	require.Equal(t, http.StatusOK, getRecorder.Code, getRecorder.Body.String())
	assert.Contains(t, getRecorder.Body.String(), `"max_request_body_size":16777216`)
	assert.Contains(t, getRecorder.Body.String(), `"proxy_read_timeout":"45s"`)

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)
	mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
	mockWorkloadManager.EXPECT().UpdateWorkload(gomock.Any(), workloadName, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
			assert.Equal(t, maxBytes, runConfig.MaxRequestBodySize)
			assert.Equal(t, proxyReadTimeout, runConfig.ProxyReadTimeout)
			return nil, nil
		})

	editReq := httptest.NewRequest(http.MethodPost, "/"+workloadName+"/edit", bytes.NewReader(getRecorder.Body.Bytes()))
	editReq.Header.Set("Content-Type", "application/json")
	editRouteCtx := chi.NewRouteContext()
	editRouteCtx.URLParams.Add("name", workloadName)
	editReq = editReq.WithContext(context.WithValue(editReq.Context(), chi.RouteCtxKey, editRouteCtx))
	editRecorder := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(editRecorder, editReq)
	assert.Equal(t, http.StatusOK, editRecorder.Code, editRecorder.Body.String())
}

// TestUpdateWorkload_ProtocolBuiltRuntimeConfigRoundTrip guards the GET-edit-PUT
// regression: a workload built from a protocol-scheme image (uvx://, npx://,
// go://) persists Image as the *built* image (no longer a protocol scheme)
// plus the RuntimeConfig used to build it. GET echoes both back, and PUT-ing
// that response unchanged must succeed rather than 400 on the protocol-scheme
// guard in runtimeConfigForImageBuild. A genuinely different runtime_config on
// the same non-protocol image must still be rejected.
//
//nolint:paralleltest // SaveState/LoadState use process-wide XDG state settings; keep sequential.
func TestUpdateWorkload_ProtocolBuiltRuntimeConfigRoundTrip(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()
	const workloadName = "test-workload"
	builtImage := "toolhivelocal/uvx-arxiv-mcp-server:20260101000000"

	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	persisted.BaseName = workloadName
	persisted.ContainerName = workloadName
	persisted.Image = builtImage
	persisted.OIDCConfig = &auth.TokenValidatorConfig{
		Issuer:           "https://issuer.example.com",
		IntrospectionURL: "https://issuer.example.com/introspect",
		ClientID:         "test-client",
		ClientSecret:     "test-secret",
	}
	persisted.RuntimeConfig = &templates.RuntimeConfig{
		BuilderImage:       "python:3.14-slim",
		AdditionalPackages: []string{"ca-certificates"},
		BuildWith:          []string{"mcp<2"},
		RuntimeEnv:         map[string]string{"NODE_ENV": "production"},
	}
	require.NoError(t, persisted.SaveState(ctx))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
	mockRuntime := runtimemocks.NewMockRuntime(ctrl)
	mockGroupManager := groupsmocks.NewMockManager(ctrl)

	routes := &WorkloadRoutes{
		workloadManager:  mockWorkloadManager,
		containerRuntime: mockRuntime,
		groupManager:     mockGroupManager,
		workloadService: &WorkloadService{
			groupManager:      mockGroupManager,
			workloadManager:   mockWorkloadManager,
			imagePuller:       func(_ context.Context, _ string) error { return nil },
			configProvider:    config.NewDefaultProvider(),
			imageVerification: retriever.VerifyImageWarn,
		},
	}

	// GET: fetch the persisted config as JSON, exactly as a client would.
	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)

	getReq := httptest.NewRequest("GET", "/"+workloadName, nil)
	getRctx := chi.NewRouteContext()
	getRctx.URLParams.Add("name", workloadName)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), chi.RouteCtxKey, getRctx))
	getW := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.getWorkload).ServeHTTP(getW, getReq)
	require.Equal(t, http.StatusOK, getW.Code, getW.Body.String())
	getBody := getW.Body.Bytes()
	assert.NotContains(t, getW.Body.String(), "test-secret", "GET responses must not expose OIDC client secrets")

	t.Run("PUT the GET response back unchanged succeeds and preserves the config", func(t *testing.T) {
		mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
			Return(core.Workload{Name: workloadName}, nil)
		mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
		mockWorkloadManager.EXPECT().UpdateWorkload(gomock.Any(), workloadName, gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
				require.NotNil(t, runConfig.OIDCConfig)
				assert.Equal(t, "test-secret", runConfig.OIDCConfig.ClientSecret)
				require.NotNil(t, runConfig.RuntimeConfig)
				assert.Equal(t, "python:3.14-slim", runConfig.RuntimeConfig.BuilderImage)
				assert.Equal(t, []string{"ca-certificates"}, runConfig.RuntimeConfig.AdditionalPackages)
				assert.Equal(t, []string{"mcp<2"}, runConfig.RuntimeConfig.BuildWith)
				assert.Equal(t, map[string]string{"NODE_ENV": "production"}, runConfig.RuntimeConfig.RuntimeEnv)
				for _, middlewareConfig := range runConfig.MiddlewareConfigs {
					if middlewareConfig.Type != auth.MiddlewareType {
						continue
					}
					var params auth.MiddlewareParams
					require.NoError(t, json.Unmarshal(middlewareConfig.Parameters, &params))
					require.NotNil(t, params.OIDCConfig)
					assert.Equal(t, "test-secret", params.OIDCConfig.ClientSecret)
					return nil, nil
				}
				t.Fatal("authentication middleware configuration not found")
				return nil, nil
			})
		// The runtime_config is an exact echo, so it's suppressed from the
		// retriever/builder input only (nothing to rebuild); the request's
		// runtime_config itself is never cleared, so runConfig.RuntimeConfig
		// (asserted above) is populated from the request throughout.
		routes.workloadService.imageRetriever = makeMockRetriever(t, builtImage, &regtypes.ImageMetadata{Image: builtImage}, nil)

		putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", bytes.NewReader(getBody))
		putReq.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("name", workloadName)
		putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

		putW := httptest.NewRecorder()
		apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
		assert.Equal(t, http.StatusOK, putW.Code, putW.Body.String())
	})

	t.Run("genuinely different runtime_config on the same non-protocol image still 400s", func(t *testing.T) {
		mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
			Return(core.Workload{Name: workloadName}, nil)
		mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)

		body := fmt.Sprintf(`{"image": %q, "runtime_config": {"build_with": ["mcp>=3"]}}`, builtImage)
		putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", strings.NewReader(body))
		putReq.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("name", workloadName)
		putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

		putW := httptest.NewRecorder()
		apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
		assert.Equal(t, http.StatusBadRequest, putW.Code)
		assert.Contains(t, putW.Body.String(), "runtime_config is only supported for protocol-scheme images")
	})

	t.Run("changed image with echoed runtime_config still 400s", func(t *testing.T) {
		mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
			Return(core.Workload{Name: workloadName}, nil)
		mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)

		// Same runtime_config as persisted, but a different image - not an
		// echo of the source, so the guard must still fire.
		body := `{"image": "nginx:latest", "runtime_config": {"builder_image": "python:3.14-slim", ` +
			`"additional_packages": ["ca-certificates"], "build_with": ["mcp<2"], ` +
			`"runtime_env": {"NODE_ENV": "production"}}}`
		putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", strings.NewReader(body))
		putReq.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("name", workloadName)
		putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

		putW := httptest.NewRecorder()
		apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
		assert.Equal(t, http.StatusBadRequest, putW.Code)
		assert.Contains(t, putW.Body.String(), "runtime_config is only supported for protocol-scheme images")
	})

	t.Run("changed url with echoed runtime_config still 400s", func(t *testing.T) {
		mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
			Return(core.Workload{Name: workloadName}, nil)
		mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)

		// Same runtime_config as persisted, but a URL where the persisted
		// workload had none - not an echo of the source.
		body := `{"url": "https://example.com", "runtime_config": {"builder_image": "python:3.14-slim", ` +
			`"additional_packages": ["ca-certificates"], "build_with": ["mcp<2"], ` +
			`"runtime_env": {"NODE_ENV": "production"}}}`
		putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", strings.NewReader(body))
		putReq.Header.Set("Content-Type", "application/json")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("name", workloadName)
		putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

		putW := httptest.NewRecorder()
		apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
		assert.Equal(t, http.StatusBadRequest, putW.Code)
		assert.Contains(t, putW.Body.String(), "runtime_config is only supported for protocol-scheme images")
	})
}

// TestUpdateWorkload_RemoteEchoPreservesRuntimeConfig guards against the
// req.URL == "" guard on WithRuntimeConfig silently dropping an accepted
// echo's RuntimeConfig for remote workloads. thv run --remote-url with
// --runtime-image persists a RuntimeConfig on a remote workload today
// (configureRuntimeOptions in cmd/thv/app/run_flags.go does not exclude
// remote workloads), so an unchanged GET-edit-PUT of such a workload must
// round-trip the config, not silently lose it.
//
//nolint:paralleltest // Uses process-wide XDG state settings; keep sequential.
func TestUpdateWorkload_RemoteEchoPreservesRuntimeConfig(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()
	const workloadName = "test-remote-workload"

	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	persisted.BaseName = workloadName
	persisted.ContainerName = workloadName
	persisted.RemoteURL = "https://mcp.example.com/mcp"
	persisted.RuntimeConfig = &templates.RuntimeConfig{BuilderImage: "python:3.14-slim"}
	require.NoError(t, persisted.SaveState(ctx))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
	mockRuntime := runtimemocks.NewMockRuntime(ctrl)
	mockGroupManager := groupsmocks.NewMockManager(ctrl)

	routes := &WorkloadRoutes{
		workloadManager:  mockWorkloadManager,
		containerRuntime: mockRuntime,
		groupManager:     mockGroupManager,
		workloadService: &WorkloadService{
			groupManager:      mockGroupManager,
			workloadManager:   mockWorkloadManager,
			configProvider:    config.NewDefaultProvider(),
			imageVerification: retriever.VerifyImageWarn,
		},
	}

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)

	getReq := httptest.NewRequest("GET", "/"+workloadName, nil)
	getRctx := chi.NewRouteContext()
	getRctx.URLParams.Add("name", workloadName)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), chi.RouteCtxKey, getRctx))
	getW := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.getWorkload).ServeHTTP(getW, getReq)
	require.Equal(t, http.StatusOK, getW.Code, getW.Body.String())
	getBody := getW.Body.Bytes()

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)
	mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
	mockWorkloadManager.EXPECT().UpdateWorkload(gomock.Any(), workloadName, gomock.Any()).
		DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
			require.NotNil(t, runConfig.RuntimeConfig)
			assert.Equal(t, "python:3.14-slim", runConfig.RuntimeConfig.BuilderImage)
			return nil, nil
		})

	putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", bytes.NewReader(getBody))
	putReq.Header.Set("Content-Type", "application/json")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("name", workloadName)
	putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

	putW := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
	assert.Equal(t, http.StatusOK, putW.Code, putW.Body.String())
}

// TestUpdateWorkload_PaddedBuilderImageEchoRoundTrips guards normalization
// being applied to the persisted side of the echo comparison, not just the
// request side: a builder_image persisted with surrounding whitespace
// (reachable via --runtime-image, a plain StringVar with no trim-on-store)
// must still compare equal to its own unchanged echo.
//
//nolint:paralleltest // Uses process-wide XDG state settings; keep sequential.
func TestUpdateWorkload_PaddedBuilderImageEchoRoundTrips(t *testing.T) {
	t.Cleanup(xdg.Reload)
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	xdg.Reload()

	ctx := context.Background()
	const workloadName = "test-padded-workload"
	builtImage := "toolhivelocal/uvx-arxiv-mcp-server:20260101000000"

	persisted := runner.NewRunConfig()
	persisted.Name = workloadName
	persisted.BaseName = workloadName
	persisted.ContainerName = workloadName
	persisted.Image = builtImage
	persisted.RuntimeConfig = &templates.RuntimeConfig{BuilderImage: "  golang:1.24-alpine  "}
	require.NoError(t, persisted.SaveState(ctx))

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
	mockRuntime := runtimemocks.NewMockRuntime(ctrl)
	mockGroupManager := groupsmocks.NewMockManager(ctrl)

	routes := &WorkloadRoutes{
		workloadManager:  mockWorkloadManager,
		containerRuntime: mockRuntime,
		groupManager:     mockGroupManager,
		workloadService: &WorkloadService{
			groupManager:      mockGroupManager,
			workloadManager:   mockWorkloadManager,
			imageRetriever:    makeMockRetriever(t, builtImage, &regtypes.ImageMetadata{Image: builtImage}, nil),
			imagePuller:       func(_ context.Context, _ string) error { return nil },
			configProvider:    config.NewDefaultProvider(),
			imageVerification: retriever.VerifyImageWarn,
		},
	}

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)

	getReq := httptest.NewRequest("GET", "/"+workloadName, nil)
	getRctx := chi.NewRouteContext()
	getRctx.URLParams.Add("name", workloadName)
	getReq = getReq.WithContext(context.WithValue(getReq.Context(), chi.RouteCtxKey, getRctx))
	getW := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.getWorkload).ServeHTTP(getW, getReq)
	require.Equal(t, http.StatusOK, getW.Code, getW.Body.String())
	getBody := getW.Body.Bytes()

	mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), workloadName).
		Return(core.Workload{Name: workloadName}, nil)
	mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
	mockWorkloadManager.EXPECT().UpdateWorkload(gomock.Any(), workloadName, gomock.Any()).
		Return(nil, nil)

	putReq := httptest.NewRequest("POST", "/"+workloadName+"/edit", bytes.NewReader(getBody))
	putReq.Header.Set("Content-Type", "application/json")
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("name", workloadName)
	putReq = putReq.WithContext(context.WithValue(putReq.Context(), chi.RouteCtxKey, rctx))

	putW := httptest.NewRecorder()
	apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(putW, putReq)
	assert.Equal(t, http.StatusOK, putW.Code, putW.Body.String())
}

// TestUpdateWorkload_PortReuse tests the port reuse logic when editing workloads
func TestUpdateWorkload_PortReuse(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		workloadName   string
		requestBody    string
		existingPort   int
		setupMock      func(*testing.T, *workloadsmocks.MockManager, *runtimemocks.MockRuntime, *groupsmocks.MockManager)
		expectedStatus int
		expectedBody   string
		description    string
	}{
		{
			name:         "Edit with port=0 should reuse existing port",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image", "proxy_port": 0}`,
			existingPort: 8080,
			setupMock: func(t *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				t.Helper()
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload", Port: 8080}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, 8080, runConfig.Port, "Port should be reused from existing workload")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
			description:    "When proxy_port is 0, the existing port should be reused",
		},
		{
			name:         "Edit with same port should skip validation",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image", "proxy_port": 8080}`,
			existingPort: 8080,
			setupMock: func(t *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				t.Helper()
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload", Port: 8080}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, 8080, runConfig.Port, "Port should remain the same")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
			description:    "When reusing the same port, validation should be skipped",
		},
		{
			name:         "Edit with no port specified should default to existing",
			workloadName: "test-workload",
			requestBody:  `{"image": "test-image"}`,
			existingPort: 8080,
			setupMock: func(t *testing.T, wm *workloadsmocks.MockManager, _ *runtimemocks.MockRuntime, gm *groupsmocks.MockManager) {
				t.Helper()
				wm.EXPECT().GetWorkload(gomock.Any(), "test-workload").
					Return(core.Workload{Name: "test-workload", Port: 8080}, nil)
				gm.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
				wm.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
					DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
						assert.Equal(t, 8080, runConfig.Port, "Port should default to existing port")
						return nil, nil
					})
			},
			expectedStatus: http.StatusOK,
			expectedBody:   "test-workload",
			description:    "When no port is specified in request, existing port should be reused",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			ctrl := gomock.NewController(t)
			defer ctrl.Finish()

			mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
			mockRuntime := runtimemocks.NewMockRuntime(ctrl)
			mockGroupManager := groupsmocks.NewMockManager(ctrl)
			tt.setupMock(t, mockWorkloadManager, mockRuntime, mockGroupManager)

			mockRetriever := makeMockRetriever(t,
				"test-image",
				&regtypes.ImageMetadata{Image: "test-image"},
				nil,
			)

			routes := &WorkloadRoutes{
				workloadManager:  mockWorkloadManager,
				containerRuntime: mockRuntime,
				groupManager:     mockGroupManager,
				debugMode:        false,
				workloadService: &WorkloadService{
					groupManager:      mockGroupManager,
					workloadManager:   mockWorkloadManager,
					containerRuntime:  mockRuntime,
					imageRetriever:    mockRetriever,
					imagePuller:       func(_ context.Context, _ string) error { return nil },
					configProvider:    config.NewDefaultProvider(),
					imageVerification: retriever.VerifyImageWarn,
				},
			}

			req := httptest.NewRequest("POST", "/api/v1beta/workloads/"+tt.workloadName+"/edit",
				strings.NewReader(tt.requestBody))
			req.Header.Set("Content-Type", "application/json")

			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("name", tt.workloadName)
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

			w := httptest.NewRecorder()
			apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(w, req)

			assert.Equal(t, tt.expectedStatus, w.Code, tt.description)
			assert.Contains(t, w.Body.String(), tt.expectedBody, tt.description)
		})
	}

	// This sub-test must allocate a free port at runtime; it cannot use a
	// hardcoded port number because the port availability check makes a real
	// network bind and an in-use port causes a spurious 400 response.
	t.Run("Edit with explicit port should use that port", func(t *testing.T) {
		t.Parallel()

		// Obtain a free port, then release it so the port-availability check
		// inside config.WithPorts can bind it immediately afterward.
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err, "should be able to listen on a free port")
		freePort := ln.Addr().(*net.TCPAddr).Port
		require.NoError(t, ln.Close(), "should be able to release the free port")

		ctrl := gomock.NewController(t)
		defer ctrl.Finish()

		mockWorkloadManager := workloadsmocks.NewMockManager(ctrl)
		mockRuntime := runtimemocks.NewMockRuntime(ctrl)
		mockGroupManager := groupsmocks.NewMockManager(ctrl)

		mockWorkloadManager.EXPECT().GetWorkload(gomock.Any(), "test-workload").
			Return(core.Workload{Name: "test-workload", Port: 8080}, nil)
		mockGroupManager.EXPECT().Exists(gomock.Any(), "default").Return(true, nil)
		mockWorkloadManager.EXPECT().UpdateWorkload(gomock.Any(), "test-workload", gomock.Any()).
			DoAndReturn(func(_ context.Context, _ string, runConfig *runner.RunConfig) (workloads.CompletionFunc, error) {
				assert.Equal(t, freePort, runConfig.Port, "Port should be set to explicitly requested port")
				return nil, nil
			})

		mockRetriever := makeMockRetriever(t,
			"test-image",
			&regtypes.ImageMetadata{Image: "test-image"},
			nil,
		)

		routes := &WorkloadRoutes{
			workloadManager:  mockWorkloadManager,
			containerRuntime: mockRuntime,
			groupManager:     mockGroupManager,
			debugMode:        false,
			workloadService: &WorkloadService{
				groupManager:      mockGroupManager,
				workloadManager:   mockWorkloadManager,
				containerRuntime:  mockRuntime,
				imageRetriever:    mockRetriever,
				imagePuller:       func(_ context.Context, _ string) error { return nil },
				configProvider:    config.NewDefaultProvider(),
				imageVerification: retriever.VerifyImageWarn,
			},
		}

		body := fmt.Sprintf(`{"image": "test-image", "proxy_port": %d}`, freePort)
		req := httptest.NewRequest("POST", "/api/v1beta/workloads/test-workload/edit",
			strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")

		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("name", "test-workload")
		req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

		w := httptest.NewRecorder()
		apierrors.ErrorHandler(routes.updateWorkload).ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code, "When an explicit port is provided, it should be used instead of reusing")
		assert.Contains(t, w.Body.String(), "test-workload", "When an explicit port is provided, it should be used instead of reusing")
	})
}

func TestWorkloadRoutes_RuntimeMismatchReturnsConflict(t *testing.T) {
	t.Parallel()

	mismatchErr := httperr.WithCode(
		errors.New(`workload "apple-app" is managed by the "apple" runtime, but the active runtime is "docker"`),
		http.StatusConflict,
	)

	tests := []struct {
		name    string
		method  string
		path    string
		setup   func(*workloadsmocks.MockManager)
		handler func(*WorkloadRoutes) func(http.ResponseWriter, *http.Request) error
	}{
		{
			name:   "delete returns 409 Conflict",
			method: http.MethodDelete,
			path:   "/api/v1beta/workloads/apple-app",
			setup: func(m *workloadsmocks.MockManager) {
				m.EXPECT().GetWorkload(gomock.Any(), "apple-app").Return(core.Workload{Name: "apple-app"}, nil)
				m.EXPECT().DeleteWorkloads(gomock.Any(), []string{"apple-app"}).Return(nil, mismatchErr)
			},
			handler: func(r *WorkloadRoutes) func(http.ResponseWriter, *http.Request) error { return r.deleteWorkload },
		},
		{
			name:   "stop returns 409 Conflict",
			method: http.MethodPost,
			path:   "/api/v1beta/workloads/apple-app/stop",
			setup: func(m *workloadsmocks.MockManager) {
				m.EXPECT().GetWorkload(gomock.Any(), "apple-app").Return(core.Workload{Name: "apple-app"}, nil)
				m.EXPECT().StopWorkloads(gomock.Any(), []string{"apple-app"}).Return(nil, mismatchErr)
			},
			handler: func(r *WorkloadRoutes) func(http.ResponseWriter, *http.Request) error { return r.stopWorkload },
		},
		{
			name:   "restart returns 409 Conflict",
			method: http.MethodPost,
			path:   "/api/v1beta/workloads/apple-app/restart",
			setup: func(m *workloadsmocks.MockManager) {
				m.EXPECT().GetWorkload(gomock.Any(), "apple-app").Return(core.Workload{Name: "apple-app"}, nil)
				m.EXPECT().RestartWorkloads(gomock.Any(), []string{"apple-app"}, false).Return(nil, mismatchErr)
			},
			handler: func(r *WorkloadRoutes) func(http.ResponseWriter, *http.Request) error { return r.restartWorkload },
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			mockMgr := workloadsmocks.NewMockManager(ctrl)
			tt.setup(mockMgr)

			routes := &WorkloadRoutes{workloadManager: mockMgr}
			req := httptest.NewRequest(tt.method, tt.path, nil)
			rctx := chi.NewRouteContext()
			rctx.URLParams.Add("name", "apple-app")
			req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rctx))

			w := httptest.NewRecorder()
			apierrors.ErrorHandler(tt.handler(routes)).ServeHTTP(w, req)

			assert.Equal(t, http.StatusConflict, w.Code)
			assert.Contains(t, w.Body.String(), "apple")
		})
	}
}

func makeMockRetriever(
	t *testing.T,
	expectedServerOrImage string,
	returnedServerMetadata regtypes.ServerMetadata,
	expectedRuntimeConfig *templates.RuntimeConfig,
) retriever.Retriever {
	t.Helper()

	return func(_ context.Context, serverOrImage string, _ string, verificationType string, _ string, runtimeConfig *templates.RuntimeConfig) (string, regtypes.ServerMetadata, error) {
		assert.Equal(t, expectedServerOrImage, serverOrImage)
		assert.Equal(t, retriever.VerifyImageWarn, verificationType)
		assert.Equal(t, expectedRuntimeConfig, runtimeConfig)
		return "test-image", returnedServerMetadata, nil
	}
}
