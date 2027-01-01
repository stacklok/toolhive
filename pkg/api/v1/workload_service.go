// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/stacklok/toolhive-core/httperr"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	groupval "github.com/stacklok/toolhive-core/validation/group"
	httpval "github.com/stacklok/toolhive-core/validation/http"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/remote"
	"github.com/stacklok/toolhive/pkg/auth/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/container/templates"
	"github.com/stacklok/toolhive/pkg/groups"
	"github.com/stacklok/toolhive/pkg/ignore"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/registry"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/runner/retriever"
	"github.com/stacklok/toolhive/pkg/secrets"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/webhook"
	"github.com/stacklok/toolhive/pkg/workloads"
	wterrors "github.com/stacklok/toolhive/pkg/workloads/types/errors"
)

const (
	// imageRetrievalTimeout is the timeout for pulling Docker images
	// Set to 10 minutes to handle large images (1GB+) on slower connections
	imageRetrievalTimeout = 10 * time.Minute
)

// WorkloadService handles business logic for workload operations
type WorkloadService struct {
	workloadManager  workloads.Manager
	groupManager     groups.Manager
	containerRuntime runtime.Runtime
	debugMode        bool
	imageRetriever   retriever.Retriever
	imagePuller      retriever.ImagePuller
	configProvider   config.Provider
	// imageVerification is the mode (warn/enabled/disabled) used when verifying
	// image provenance for both the registry-resolved path and the imageRetriever
	// path. Kept as a single field so the two paths can't drift.
	imageVerification string
}

// NewWorkloadService creates a new WorkloadService instance
func NewWorkloadService(
	workloadManager workloads.Manager,
	groupManager groups.Manager,
	containerRuntime runtime.Runtime,
	debugMode bool,
) *WorkloadService {
	return &WorkloadService{
		workloadManager:   workloadManager,
		groupManager:      groupManager,
		containerRuntime:  containerRuntime,
		debugMode:         debugMode,
		imageRetriever:    retriever.ResolveMCPServer,
		imagePuller:       retriever.PullMCPServerImage,
		configProvider:    config.NewProvider(),
		imageVerification: retriever.VerifyImageWarn,
	}
}

// CreateWorkloadFromRequest creates a workload from a request
func (s *WorkloadService) CreateWorkloadFromRequest(ctx context.Context, req *createRequest) (*runner.RunConfig, error) {
	// Build the full run config (no existing port, so pass 0; no persisted
	// workload exists yet, so pass nil)
	runConfig, err := s.BuildFullRunConfig(ctx, req, 0, nil)
	if err != nil {
		return nil, err
	}

	// Enforce policy before saving state or starting the workload, so
	// violations are returned as API errors rather than creating the server
	// in a broken state.
	if err := runner.EagerCheckCreateServer(ctx, runConfig); err != nil {
		return nil, fmt.Errorf("server creation blocked by policy: %w", err)
	}

	// Save the workload state with import-lock and cross-runtime ownership coordination.
	if err := workloads.SaveRunConfigCoordinated(ctx, s.workloadManager, runConfig); err != nil {
		slog.Error("failed to save workload config", "error", err)
		return nil, fmt.Errorf("failed to save workload config: %w", err)
	}

	// Start workload
	if err := s.workloadManager.RunWorkloadDetached(ctx, runConfig); err != nil {
		slog.Error("failed to start workload", "error", err)
		return nil, fmt.Errorf("failed to start workload: %w", err)
	}

	return runConfig, nil
}

// UpdateWorkloadFromRequest updates a workload from a request
func (s *WorkloadService) UpdateWorkloadFromRequest(ctx context.Context, name string, req *createRequest, existingPort int) (*runner.RunConfig, error) { //nolint:lll
	// If ProxyPort is 0, reuse the existing port
	if req.ProxyPort == 0 && existingPort > 0 {
		req.ProxyPort = existingPort
		slog.Debug("reusing existing port", "port", existingPort, "name", name)
	}

	// A workload built from a protocol-scheme image (uvx://, npx://, go://)
	// persists Image as the *built* image, which is no longer a protocol
	// scheme, plus the RuntimeConfig used to build it. GET echoes both back
	// (see runtimeConfigForResponse), so PUT-ing that response unchanged
	// would otherwise hit runtimeConfigForImageBuild's protocol-scheme guard.
	// The persisted config is threaded through to BuildFullRunConfig so
	// runtimeConfigForImageBuild can recognize an exact echo - same image,
	// same URL, same runtime_config - and skip only the retriever/build
	// input for it. req.RuntimeConfig itself is never touched here, so
	// runConfig.RuntimeConfig is always populated from the request before
	// the policy gate below evaluates it - a policy can't be bypassed by
	// echoing an unchanged config back.
	//
	// State is always loaded: besides the echo and OIDC secret cases above, an
	// edit keeps the authorization, audit, token exchange, webhook and other
	// `thv run` settings the API cannot express. Missing state falls through with persisted nil -
	// the workload exists (the handler already checked), only its state file
	// doesn't, so this can't be an echo and the protocol-scheme guard is the
	// correct 400, not a 404. Any other load error (corrupt file, cancelled
	// context) is surfaced instead of silently dropping those protections.
	persisted, err := runner.LoadState(ctx, name)
	switch {
	case err == nil:
	case errors.Is(err, wterrors.ErrRunConfigNotFound):
		persisted = nil
	default:
		return nil, fmt.Errorf("failed to load persisted state for workload %q: %w", name, err)
	}

	// Build the full run config
	runConfig, err := s.BuildFullRunConfig(ctx, req, existingPort, persisted)
	if err != nil {
		return nil, fmt.Errorf("failed to build workload config: %w", err)
	}

	// Use the manager's UpdateWorkload method to handle the lifecycle
	// Use background context since this is async operation
	if _, err := s.workloadManager.UpdateWorkload(context.Background(), name, runConfig); err != nil {
		return nil, fmt.Errorf("failed to update workload: %w", err)
	}

	return runConfig, nil
}

// BuildFullRunConfig builds a complete RunConfig. persisted is the
// workload's existing RunConfig on update, or nil on create; it is used
// to recognize an unchanged runtime_config echo on a non-protocol image
// (see runtimeConfigForImageBuild) and preserve a write-only OIDC client
// secret only when the request retains its OIDC credential binding and omits
// the secret.
//
//nolint:gocyclo // TODO: refactor this into shorter functions
func (s *WorkloadService) BuildFullRunConfig(
	ctx context.Context, req *createRequest, existingPort int, persisted *runner.RunConfig,
) (*runner.RunConfig, error) {
	// If registry+server specified, resolve from registry and fill defaults.
	// The returned metadata is assigned to the local variables so the rest of
	// BuildFullRunConfig (registry info, tool validation, remote auth, etc.)
	// has access to it without re-looking up the server. The route handler
	// already rejects partial registry+server pairs with a 400.
	var registryResolvedMetadata regtypes.ServerMetadata
	if req.Registry != "" && req.Server != "" {
		var err error
		registryResolvedMetadata, err = s.resolveRegistryServer(req)
		if err != nil {
			return nil, fmt.Errorf("failed to resolve server from registry: %w", err)
		}
	}

	// Default proxy mode to streamable-http if not specified (SSE is deprecated)
	if !types.IsValidProxyMode(req.ProxyMode) {
		if req.ProxyMode == "" {
			req.ProxyMode = types.ProxyModeStreamableHTTP.String()
		} else {
			return nil, fmt.Errorf("%w: %s", retriever.ErrInvalidRunConfig, fmt.Sprintf("Invalid proxy_mode: %s", req.ProxyMode))
		}
	}

	// Validate user-provided resource indicator (RFC 8707)
	if req.OAuthConfig.Resource != "" {
		if err := httpval.ValidateResourceURI(req.OAuthConfig.Resource); err != nil {
			return nil, fmt.Errorf("%w: invalid resource parameter: %w", retriever.ErrInvalidRunConfig, err)
		}
	}

	// Validate user-provided OAuth callback port
	if req.OAuthConfig.CallbackPort != 0 {
		if err := networking.ValidateCallbackPort(req.OAuthConfig.CallbackPort, req.OAuthConfig.ClientID); err != nil {
			return nil, fmt.Errorf("%w: invalid OAuth callback port configuration", retriever.ErrInvalidRunConfig)
		}
	}

	// Validate header forward configuration
	if err := validateHeaderForwardConfig(req.HeaderForward); err != nil {
		return nil, fmt.Errorf("%w: %w", retriever.ErrInvalidRunConfig, err)
	}

	// Default group if not specified
	groupName := req.Group
	if groupName == "" {
		groupName = groups.DefaultGroup
	}

	// Validate that the group exists
	exists, err := s.groupManager.Exists(ctx, groupName)
	if err != nil {
		return nil, fmt.Errorf("failed to check if group exists: %w", err)
	}
	if !exists {
		return nil, fmt.Errorf("group '%s' does not exist", groupName)
	}

	var remoteAuthConfig *remote.Config
	var imageURL string
	var imageMetadata *regtypes.ImageMetadata
	var serverMetadata regtypes.ServerMetadata
	var registryProxyPort int

	// If we resolved metadata from a registry reference, assign it to the
	// local variables so downstream code (registry info, tool validation,
	// remote auth config, proxy port) picks it up automatically.
	if registryResolvedMetadata != nil {
		serverMetadata = registryResolvedMetadata
		switch md := registryResolvedMetadata.(type) {
		case *regtypes.ImageMetadata:
			imageMetadata = md
			imageURL = md.Image
		case *regtypes.RemoteServerMetadata:
			if req.ProxyPort == 0 && md.ProxyPort > 0 {
				registryProxyPort = md.ProxyPort
			}
			remoteAuthConfig = buildRemoteAuthConfigFromMetadata(req, md)
		}
	}

	// Verify image provenance for registry-resolved image servers.
	// The normal imageRetriever path calls verifyImage internally, but
	// we bypass it for registry references, so we must verify here.
	// Both paths use s.imageVerification so their behavior stays in sync.
	if imageMetadata != nil && registryResolvedMetadata != nil {
		if err := retriever.VerifyImage(imageURL, imageMetadata, s.imageVerification); err != nil {
			return nil, fmt.Errorf("image verification failed: %w", err)
		}
	}

	runtimeConfigOverride := runtimeConfigFromRequest(req)
	retrievalRuntimeConfig, err := runtimeConfigForImageBuild(req, runtimeConfigOverride, persisted)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", retriever.ErrInvalidRunConfig, err)
	}

	if req.URL != "" && registryResolvedMetadata == nil {
		// Direct URL from user (not resolved from registry) — build auth from request fields.
		if req.Transport == "" {
			req.Transport = types.TransportTypeStreamableHTTP.String()
		}
		remoteAuthConfig = createRequestToRemoteAuthConfig(ctx, req)
	} else if req.URL != "" && registryResolvedMetadata != nil {
		// URL was filled by registry resolution — remoteAuthConfig was already built
		// in the assignment block above. Just ensure transport has a default.
		if req.Transport == "" {
			req.Transport = types.TransportTypeStreamableHTTP.String()
		}
	} else if registryResolvedMetadata == nil {
		// Only call imageRetriever if we didn't already resolve from a registry
		// reference. When registry+server was used, serverMetadata and imageMetadata
		// are already populated above and re-looking up by bare image ref would fail
		// (the image ref doesn't match any server name in the registry).
		imageCtx, cancel := context.WithTimeout(ctx, imageRetrievalTimeout)
		defer cancel()

		imageURL, serverMetadata, err = s.imageRetriever(
			imageCtx,
			req.Image,
			"", // We do not let the user specify a CA cert path here.
			s.imageVerification,
			"", // Registry-based group lookups are not supported
			retrievalRuntimeConfig,
		)
		if err != nil {
			// Check if the error is due to context timeout
			if errors.Is(imageCtx.Err(), context.DeadlineExceeded) {
				return nil, fmt.Errorf("image retrieval timed out after %v - image may be too large or connection too slow",
					imageRetrievalTimeout)
			}
			return nil, fmt.Errorf("failed to retrieve MCP server image: %w", err)
		}

		if remoteServerMetadata, ok := serverMetadata.(*regtypes.RemoteServerMetadata); ok && remoteServerMetadata != nil {
			// Use registry proxy port if not set by request
			if req.ProxyPort == 0 && remoteServerMetadata.ProxyPort > 0 {
				registryProxyPort = remoteServerMetadata.ProxyPort
			}
			remoteAuthConfig = buildRemoteAuthConfigFromMetadata(req, remoteServerMetadata)
		}
		// Handle server metadata - API only supports container servers.
		// Use type assertion with nil check to guard against typed nil pointers.
		if md, ok := serverMetadata.(*regtypes.ImageMetadata); ok && md != nil {
			imageMetadata = md
		}
	}

	// Build RunConfig
	runSecrets := secrets.SecretParametersToCLI(req.Secrets)

	toolsOverride := make(map[string]runner.ToolOverride)
	for toolName, toolOverride := range req.ToolsOverride {
		toolsOverride[toolName] = runner.ToolOverride{
			Name:        toolOverride.Name,
			Description: toolOverride.Description,
		}
	}

	// Snapshot config once for this request so all fields within a single BuildFullRunConfig
	// call are consistent with each other, even if a concurrent registry update fires mid-call.
	cfg := s.configProvider.GetConfig()

	// Apply telemetry defaults from the application config so workloads created
	// via the API inherit the same OTEL settings as workloads created via
	// "thv run". The API request struct does not expose OTEL fields, so the
	// application config is the only source. See issue #5253.
	telemetryConfig := runner.BuildTelemetryConfigFromAppConfig(cfg.OTEL, "", nil, "")

	// Resolve registry source URLs and server name when the server was discovered via registry lookup.
	regAPIURL, regURL := runner.ResolveRegistrySourceURLs(serverMetadata, cfg)
	regServerName := runner.ResolveRegistryServerName(serverMetadata)

	// API OIDC authentication is enabled only when one of the supported
	// validator fields is configured. Scopes alone advertise no authentication.
	apiOIDCConfig := func() *auth.TokenValidatorConfig {
		if !hasOIDCValidatorConfig(req.OIDC) {
			return nil
		}
		clientSecret := req.OIDC.ClientSecret
		if clientSecret == "" && persisted != nil && persisted.OIDCConfig != nil &&
			req.OIDC.Issuer == persisted.OIDCConfig.Issuer &&
			req.OIDC.IntrospectionURL == persisted.OIDCConfig.IntrospectionURL &&
			req.OIDC.ClientID == persisted.OIDCConfig.ClientID {
			clientSecret = persisted.OIDCConfig.ClientSecret
		}
		oidcConfig := &auth.TokenValidatorConfig{
			Issuer:           req.OIDC.Issuer,
			Audience:         req.OIDC.Audience,
			JWKSURL:          req.OIDC.JwksURL,
			IntrospectionURL: req.OIDC.IntrospectionURL,
			ClientID:         req.OIDC.ClientID,
			ClientSecret:     clientSecret,
			Scopes:           req.OIDC.Scopes,
		}
		if persisted != nil {
			keepOIDCSettings(oidcConfig, persisted.OIDCConfig)
		}
		return oidcConfig
	}()

	proxyReadTimeout, parseErr := func() (time.Duration, error) {
		if req.ProxyReadTimeout == "" {
			return 0, nil
		}
		return time.ParseDuration(req.ProxyReadTimeout)
	}()
	if parseErr != nil {
		return nil, fmt.Errorf("%w: invalid proxy_read_timeout %q: %w",
			retriever.ErrInvalidRunConfig, req.ProxyReadTimeout, parseErr)
	}

	kept := settingsKeptOnEdit(req, persisted)

	options := []runner.RunConfigBuilderOption{
		runner.WithRuntime(s.containerRuntime),
		runner.WithCmdArgs(req.CmdArguments),
		runner.WithName(req.Name),
		runner.WithGroup(groupName),
		runner.WithImage(imageURL),
		runner.WithRemoteURL(req.URL),
		runner.WithRemoteAuth(remoteAuthConfig),
		runner.WithHost(req.Host),
		runner.WithTargetHost(transport.LocalhostIPv4),
		runner.WithDebug(s.debugMode),
		runner.WithVolumes(req.Volumes),
		runner.WithSecrets(runSecrets),
		runner.WithAuthzConfigPath(kept.authzConfigPath),
		runner.WithAuthzConfig(kept.authzConfig),
		runner.WithAuditConfigPath(kept.auditConfigPath),
		runner.WithTokenExchangeConfig(kept.tokenExchange),
		runner.WithValidatingWebhooks(kept.validatingWebhooks),
		runner.WithMutatingWebhooks(kept.mutatingWebhooks),
		runner.WithPermissionProfile(req.PermissionProfile),
		runner.WithNetworkIsolation(networkIsolationEnabled(req.NetworkIsolation)),
		runner.WithTrustProxyHeaders(req.TrustProxyHeaders),
		runner.WithAllowDockerGateway(req.AllowDockerGateway),
		runner.WithReadOnlyRootfs(req.ReadOnlyRootfs),
		runner.WithK8sPodPatch(""),
		runner.WithProxyMode(types.ProxyMode(req.ProxyMode)),
		runner.WithTransportAndPorts(req.Transport, req.ProxyPort, req.TargetPort),
		runner.WithMaxRequestBodySize(req.MaxRequestBodySize),
		runner.WithProxyReadTimeout(proxyReadTimeout),
		runner.WithAuditEnabled(kept.enableAudit, kept.auditConfigPath),
		runner.WithTokenValidatorConfig(apiOIDCConfig),
		runner.WithToolsFilter(req.ToolsFilter),
		runner.WithToolsOverride(toolsOverride),
		runner.WithTelemetryConfig(telemetryConfig),
		runner.WithRegistrySourceURLs(regAPIURL, regURL),
		runner.WithRegistryServerName(regServerName),
	}

	// A non-nil override here is either a protocol-scheme build (validated
	// above) or an accepted echo on an otherwise-rejected image/URL - both
	// must be preserved on the RunConfig, so no req.URL guard here.
	if runtimeConfigOverride != nil {
		options = append(options, runner.WithRuntimeConfig(runtimeConfigOverride))
	}

	// Add header forward configuration if specified
	if req.HeaderForward != nil {
		if len(req.HeaderForward.AddPlaintextHeaders) > 0 {
			options = append(options, runner.WithHeaderForward(req.HeaderForward.AddPlaintextHeaders))
		}
		if len(req.HeaderForward.AddHeadersFromSecret) > 0 {
			options = append(options, runner.WithHeaderForwardSecrets(req.HeaderForward.AddHeadersFromSecret))
		}
	}

	// Use registry proxy port for remote servers if not set by request
	if registryProxyPort > 0 {
		options = append(options, runner.WithRegistryProxyPort(registryProxyPort))
	}

	// Add existing port if provided (for update operations)
	if existingPort > 0 {
		options = append(options, runner.WithExistingPort(existingPort))
	}

	// Determine transport type
	transportType := "streamable-http"
	if req.Transport != "" {
		transportType = req.Transport
	} else if md, ok := serverMetadata.(*regtypes.ImageMetadata); ok && md != nil {
		if t := md.GetTransport(); t != "" {
			transportType = t
		}
	}

	// Resolve the OTel service name from the workload name when not explicitly
	// set. Mirrors what the CLI does in configureMiddlewareAndAuthOptions.
	telemetry.ResolveServiceName(telemetryConfig, req.Name)

	// Instructions - not supported via API yet. An edit keeps the ones set
	// with thv run, as the upgrade applier does. This must come before the
	// middleware options, which read them.
	if persisted != nil {
		options = append(options, runner.WithInstructions(persisted.Instructions))
		options = append(options, runOptionsKeptOnEdit(persisted, transportType)...)
	}

	// .thvignore processing, so paths hidden from `thv run` workloads are hidden
	// from API workloads too.
	options = append(options, runner.WithIgnoreConfig(ignoreConfigFor(persisted)))

	// Configure middleware from flags
	options = append(options,
		runner.WithMiddlewareFromFlags(
			apiOIDCConfig,
			kept.tokenExchange,
			req.ToolsFilter,
			toolsOverride,
			telemetryConfig,
			kept.authzConfigPath,
			kept.enableAudit,
			kept.auditConfigPath,
			req.Name,
			transportType,
			cfg.DisableUsageMetrics,
		),
	)

	runConfig, err := runner.NewRunConfigBuilder(ctx, imageMetadata, req.EnvVars, &runner.DetachedEnvVarValidator{}, options...)
	if err != nil {
		slog.Error("failed to build run config", "error", err)
		return nil, fmt.Errorf("%w: Failed to build run config: %w", retriever.ErrInvalidRunConfig, err)
	}

	// Enforce policy gate and pull image before returning. The policy check
	// runs before the pull so that a rejected server fails fast.
	// For remote workloads (req.URL != "") there is no image to pull.
	if req.URL == "" {
		if err := retriever.EnforcePolicyAndPullImage(
			ctx, runConfig, serverMetadata, imageURL, s.imagePuller, imageRetrievalTimeout,
			runner.IsImageProtocolScheme(req.Image),
		); err != nil {
			return nil, err
		}
	}

	return runConfig, nil
}

// buildRemoteAuthConfigFromMetadata builds a remote.Config from registry
// RemoteServerMetadata, layering user-provided secrets (ClientSecret,
// BearerToken) and an optional user-provided Resource on top. Returns nil
// if the metadata has no OAuthConfig.
func buildRemoteAuthConfigFromMetadata(req *createRequest, md *regtypes.RemoteServerMetadata) *remote.Config {
	if md.OAuthConfig == nil {
		return nil
	}

	// Default resource: user-provided > registry metadata
	resource := req.OAuthConfig.Resource
	if resource == "" {
		resource = md.OAuthConfig.Resource
	}

	cfg := &remote.Config{
		ClientID:     req.OAuthConfig.ClientID,
		Scopes:       md.OAuthConfig.Scopes,
		CallbackPort: md.OAuthConfig.CallbackPort,
		Issuer:       md.OAuthConfig.Issuer,
		AuthorizeURL: md.OAuthConfig.AuthorizeURL,
		TokenURL:     md.OAuthConfig.TokenURL,
		UsePKCE:      md.OAuthConfig.UsePKCE,
		Resource:     resource,
		OAuthParams:  md.OAuthConfig.OAuthParams,
		Headers:      md.Headers,
		EnvVars:      md.EnvVars,
	}
	if req.OAuthConfig.ClientSecret != nil {
		cfg.ClientSecret = req.OAuthConfig.ClientSecret.ToCLIString()
	}
	if req.OAuthConfig.BearerToken != nil {
		cfg.BearerToken = req.OAuthConfig.BearerToken.ToCLIString()
	}
	return cfg
}

// createRequestToRemoteAuthConfig converts API request to runner RemoteAuthConfig
func createRequestToRemoteAuthConfig(
	_ context.Context,
	req *createRequest,
) *remote.Config {

	// Create RemoteAuthConfig
	remoteAuthConfig := &remote.Config{
		ClientID:     req.OAuthConfig.ClientID,
		Scopes:       req.OAuthConfig.Scopes,
		Issuer:       req.OAuthConfig.Issuer,
		AuthorizeURL: req.OAuthConfig.AuthorizeURL,
		TokenURL:     req.OAuthConfig.TokenURL,
		UsePKCE:      req.OAuthConfig.UsePKCE,
		Resource:     req.OAuthConfig.Resource,
		OAuthParams:  req.OAuthConfig.OAuthParams,
		CallbackPort: req.OAuthConfig.CallbackPort,
		SkipBrowser:  req.OAuthConfig.SkipBrowser,
		Headers:      req.Headers,
	}

	// Store the client secret in CLI format if provided
	if req.OAuthConfig.ClientSecret != nil {
		remoteAuthConfig.ClientSecret = req.OAuthConfig.ClientSecret.ToCLIString()
	}

	// Store the bearer token in CLI format if provided
	if req.OAuthConfig.BearerToken != nil {
		remoteAuthConfig.BearerToken = req.OAuthConfig.BearerToken.ToCLIString()
	}

	return remoteAuthConfig
}

// hasOIDCValidatorConfig reports whether options enable OIDC authentication.
// Scopes alone only advertise authentication metadata and do not enable it.
func hasOIDCValidatorConfig(oidc oidcOptions) bool {
	return oidc.Issuer != "" || oidc.Audience != "" || oidc.JwksURL != "" ||
		oidc.IntrospectionURL != "" || oidc.ClientID != "" || oidc.ClientSecret != ""
}

// runtimeConfigFromRequest normalizes the request's runtime config in place
// on a clone, rather than copying it field by field, so a future field rides
// along without needing a new branch here. Returns nil if there is no
// runtime config, or if every field is empty after normalization — callers
// must treat nil as "no override" and not build one, since a nil result
// skips runtimeConfigForImageBuild's protocol-scheme guard downstream.
func runtimeConfigFromRequest(req *createRequest) *templates.RuntimeConfig {
	if req == nil {
		return nil
	}

	rc := normalizeRuntimeConfig(req.RuntimeConfig)
	if rc == nil || rc.IsEmpty() {
		return nil
	}

	return rc
}

// normalizeRuntimeConfig returns a deep copy of rc with fields trimmed and
// emptied consistently, so two configs that differ only in incidental
// whitespace or a nil-vs-empty collection compare equal. Used both to
// normalize an incoming request (runtimeConfigFromRequest) and to normalize
// a persisted config before comparing it against an already-normalized
// override for an echo (runtimeConfigForImageBuild) - a stored config
// persisted before this normalization existed (e.g. an untrimmed
// builder_image) must still compare equal to its own unchanged echo.
// Returns nil for a nil input.
func normalizeRuntimeConfig(rc *templates.RuntimeConfig) *templates.RuntimeConfig {
	if rc == nil {
		return nil
	}
	out := rc.Clone()
	out.BuilderImage = strings.TrimSpace(out.BuilderImage)
	out.AdditionalPackages = trimAndFilterEmpty(out.AdditionalPackages)
	out.BuildWith = trimAndFilterEmpty(out.BuildWith)
	if len(out.RuntimeEnv) == 0 {
		out.RuntimeEnv = nil
	}
	return out
}

// trimAndFilterEmpty trims whitespace from each entry and drops any that
// become empty, without mutating the input slice.
func trimAndFilterEmpty(entries []string) []string {
	if len(entries) == 0 {
		return nil
	}
	var out []string
	for _, entry := range entries {
		if trimmed := strings.TrimSpace(entry); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// persisted is the workload's existing RunConfig on update (nil on create).
// It is used solely to recognize an unchanged runtime_config echo on a
// non-protocol image, in which case this returns nil, nil instead of
// rejecting: nothing needs to be (re)built. This only suppresses the value
// fed to the retriever - the caller populates runConfig.RuntimeConfig from
// runtimeConfigOverride regardless, so the policy gate still sees it.
func runtimeConfigForImageBuild(
	req *createRequest,
	runtimeConfigOverride *templates.RuntimeConfig,
	persisted *runner.RunConfig,
) (*templates.RuntimeConfig, error) {
	if runtimeConfigOverride == nil || req == nil {
		return nil, nil
	}
	if req.URL != "" || !runner.IsImageProtocolScheme(req.Image) {
		// An exact echo of the persisted workload - same image, same URL,
		// same runtime_config - is inert: nothing to rebuild, so it isn't
		// rejected even though the image isn't a protocol scheme.
		if persisted != nil && req.Image == persisted.Image && req.URL == persisted.RemoteURL &&
			reflect.DeepEqual(runtimeConfigOverride, normalizeRuntimeConfig(persisted.RuntimeConfig)) {
			return nil, nil
		}
		return nil, fmt.Errorf("runtime_config is only supported for protocol-scheme images")
	}

	transportType, _, err := runner.ParseProtocolScheme(req.Image)
	if err != nil {
		return nil, err
	}

	base := getBaseRuntimeConfig(transportType)
	merged := base.WithOverrides(runtimeConfigOverride)
	// Validating here, before the merged config ever reaches the builder, is
	// load-bearing, not incidental: the caller wraps this error in
	// retriever.ErrInvalidRunConfig, which is coded 400 and returned to the
	// client intact. The same failure surfacing inside imageRetriever instead
	// would be >=500, and pkg/api/errors/handler.go scrubs those down to a
	// bare "Internal Server Error" — silently reintroducing the bug this
	// design exists to close.
	if err := merged.ValidateFor(transportType); err != nil {
		return nil, fmt.Errorf("runtime_config: %w", err)
	}

	return merged, nil
}

func getBaseRuntimeConfig(transportType templates.TransportType) *templates.RuntimeConfig {
	provider := config.NewProvider()
	if userConfig, err := provider.GetRuntimeConfig(string(transportType)); err == nil && userConfig != nil {
		return userConfig.Clone()
	}

	defaultConfig := templates.GetDefaultRuntimeConfig(transportType)
	return defaultConfig.Clone()
}

// GetWorkloadNamesFromRequest gets workload names from either the names field or group
func (s *WorkloadService) GetWorkloadNamesFromRequest(ctx context.Context, req bulkOperationRequest) ([]string, error) {
	if len(req.Names) > 0 {
		return req.Names, nil
	}

	if err := groupval.ValidateName(req.Group); err != nil {
		return nil, fmt.Errorf("invalid group name: %w", err)
	}

	// Check if the group exists
	exists, err := s.groupManager.Exists(ctx, req.Group)
	if err != nil {
		return nil, fmt.Errorf("failed to check if group exists: %w", err)
	}
	if !exists {
		return nil, fmt.Errorf("group '%s' does not exist", req.Group)
	}

	// Get all workload names in the group
	workloadNames, err := s.workloadManager.ListWorkloadsInGroup(ctx, req.Group)
	if err != nil {
		return nil, fmt.Errorf("failed to list workloads in group: %w", err)
	}

	return workloadNames, nil
}

// resolveRegistryServer resolves a server from the registry and fills in
// default values on the request. User-provided fields are not overwritten.
func (s *WorkloadService) resolveRegistryServer(req *createRequest) (regtypes.ServerMetadata, error) {
	// Only "default" registry is currently supported.
	if req.Registry != "default" {
		return nil, httperr.WithCode(
			fmt.Errorf("unknown registry %q; only \"default\" is currently supported", req.Registry),
			http.StatusBadRequest,
		)
	}

	provider, err := registry.GetDefaultProviderWithConfig(
		s.configProvider,
		registry.WithInteractive(false),
	)
	if err != nil {
		return nil, httperr.WithCode(
			fmt.Errorf("failed to get registry provider: %w", err),
			http.StatusServiceUnavailable,
		)
	}

	metadata, err := provider.GetServer(req.Server)
	if err != nil {
		if errors.Is(err, registry.ErrServerNotFound) {
			return nil, httperr.WithCode(
				fmt.Errorf("server %q not found in registry: %w", req.Server, err),
				http.StatusNotFound,
			)
		}
		return nil, httperr.WithCode(
			fmt.Errorf("failed to look up server %q in registry: %w", req.Server, err),
			http.StatusServiceUnavailable,
		)
	}

	applyRegistryDefaults(req, metadata)
	return metadata, nil
}

func applyRegistryDefaults(req *createRequest, metadata regtypes.ServerMetadata) {
	if req.Transport == "" {
		req.Transport = metadata.GetTransport()
	}
	if req.Name == "" {
		req.Name = metadata.GetName()
	}

	switch md := metadata.(type) {
	case *regtypes.ImageMetadata:
		applyImageDefaults(req, md)
	case *regtypes.RemoteServerMetadata:
		applyRemoteDefaults(req, md)
	}
}

func applyImageDefaults(req *createRequest, md *regtypes.ImageMetadata) {
	if req.Image == "" {
		req.Image = md.Image
	}
	if req.TargetPort == 0 && md.TargetPort != 0 {
		req.TargetPort = md.TargetPort
	}
	if len(req.CmdArguments) == 0 && len(md.Args) > 0 {
		req.CmdArguments = md.Args
	}
	if req.PermissionProfile == nil && md.Permissions != nil {
		req.PermissionProfile = md.Permissions
	}
	// Merge env vars: registry defaults first, user overrides take precedence
	if req.EnvVars == nil {
		req.EnvVars = make(map[string]string)
	}
	for _, ev := range md.EnvVars {
		if ev.Default != "" {
			if _, userSet := req.EnvVars[ev.Name]; !userSet {
				req.EnvVars[ev.Name] = ev.Default
			}
		}
	}
}

func applyRemoteDefaults(req *createRequest, md *regtypes.RemoteServerMetadata) {
	if req.URL == "" {
		req.URL = md.URL
	}
	if len(req.Headers) == 0 && len(md.Headers) > 0 {
		req.Headers = md.Headers
	}
}

// keptSettings holds the settings the API cannot express and an edit therefore
// carries over from the persisted RunConfig.
type keptSettings struct {
	authzConfigPath    string
	authzConfig        *authz.Config
	enableAudit        bool
	auditConfigPath    string
	tokenExchange      *tokenexchange.Config
	validatingWebhooks []webhook.Config
	mutatingWebhooks   []webhook.Config
}

// settingsKeptOnEdit returns the authorization, audit, token exchange and
// webhook settings an edit keeps. A non-empty authz_config path in the request
// replaces the persisted authorization config. The other settings have no API
// field, so the persisted ones are always kept, as the upgrade applier does.
func settingsKeptOnEdit(req *createRequest, persisted *runner.RunConfig) keptSettings {
	kept := keptSettings{authzConfigPath: req.AuthzConfig}
	if persisted == nil {
		return kept
	}
	if kept.authzConfigPath == "" {
		kept.authzConfigPath = persisted.AuthzConfigPath
		kept.authzConfig = persisted.AuthzConfig
	}
	kept.enableAudit = persisted.AuditConfig != nil
	kept.auditConfigPath = persisted.AuditConfigPath
	kept.tokenExchange = persistedTokenExchange(persisted)
	kept.validatingWebhooks = slices.Clone(persisted.ValidatingWebhooks)
	kept.mutatingWebhooks = slices.Clone(persisted.MutatingWebhooks)
	return kept
}

// persistedTokenExchange returns the token exchange config of a persisted
// workload. A workload created with `thv run` keeps it only in its saved
// middleware list, not in RunConfig.TokenExchangeConfig, so that list is read
// when the field is empty.
func persistedTokenExchange(persisted *runner.RunConfig) *tokenexchange.Config {
	if persisted.TokenExchangeConfig != nil {
		return persisted.TokenExchangeConfig
	}
	for _, mw := range persisted.MiddlewareConfigs {
		if mw.Type != tokenexchange.MiddlewareType {
			continue
		}
		var params tokenexchange.MiddlewareParams
		if err := json.Unmarshal(mw.Parameters, &params); err != nil {
			slog.Warn("ignoring unreadable token exchange middleware config", "error", err)
			return nil
		}
		return params.TokenExchangeConfig
	}
	return nil
}

// runOptionsKeptOnEdit returns the options for the settings that only `thv run`
// can set. The API has no field for them, so an edit keeps the persisted ones,
// as the upgrade applier does. transportType is the transport after the edit.
func runOptionsKeptOnEdit(persisted *runner.RunConfig, transportType string) []runner.RunConfigBuilderOption {
	options := []runner.RunConfigBuilderOption{
		runner.WithPublish(slices.Clone(persisted.Publish)),
		runner.WithAllowedOrigins(slices.Clone(persisted.AllowedOrigins)),
		runner.WithStrictProtocolValidation(persisted.StrictProtocolValidation),
		runner.WithEndpointPrefix(persisted.EndpointPrefix),
		// Stateless only fits streamable HTTP: the runner refuses to start a
		// stateless stdio workload, and the proxy answers 405 to the GET that
		// opens an SSE stream. An edit to either transport drops the flag.
		runner.WithStateless(persisted.Stateless && transportType == types.TransportTypeStreamableHTTP.String()),
		runner.WithLabels(customLabels(persisted.ContainerLabels)),
	}
	// The target host of a remote workload is derived from its URL, so it means
	// nothing once the workload runs an image.
	if persisted.RemoteURL == "" {
		options = append(options, runner.WithTargetHost(persisted.TargetHost))
	}
	if persisted.SessionTTL != "" {
		ttl, err := time.ParseDuration(persisted.SessionTTL)
		if err != nil {
			slog.Warn("ignoring unreadable session TTL", "session_ttl", persisted.SessionTTL, "error", err)
		} else {
			options = append(options, runner.WithSessionTTL(ttl))
		}
	}
	return options
}

// customLabels returns the user-set labels as key=value strings. The builder
// sets the standard ToolHive labels itself and rejects the auxiliary one.
func customLabels(containerLabels map[string]string) []string {
	custom := make([]string, 0, len(containerLabels))
	for key, value := range containerLabels {
		if !labels.IsStandardToolHiveLabel(key) && key != labels.LabelAuxiliary {
			custom = append(custom, key+"="+value)
		}
	}
	return custom
}

// keepOIDCSettings copies onto cfg the persisted validator settings the API
// cannot express. The subject restriction is always kept, so an edit never
// widens who is accepted. The CA bundle, the JWKS token file, the token header
// and the private IP and HTTP allowances were given for one provider, so they
// are kept only while the edit still points at it.
func keepOIDCSettings(cfg, persisted *auth.TokenValidatorConfig) {
	if persisted == nil {
		return
	}
	cfg.ResourceURL = persisted.ResourceURL
	cfg.RequiredSubject = persisted.RequiredSubject
	cfg.RequiredSubjectPrefix = persisted.RequiredSubjectPrefix
	if cfg.Issuer != persisted.Issuer || cfg.JWKSURL != persisted.JWKSURL ||
		cfg.IntrospectionURL != persisted.IntrospectionURL {
		return
	}
	cfg.CACertPath = persisted.CACertPath
	cfg.AuthTokenFile = persisted.AuthTokenFile
	cfg.TokenHeader = persisted.TokenHeader
	cfg.AllowPrivateIP = persisted.AllowPrivateIP
	cfg.InsecureAllowHTTP = persisted.InsecureAllowHTTP
}

// ignoreConfigFor returns the .thvignore settings of a created or edited
// workload. An edit keeps the persisted settings, which only `thv run` can set.
// A create, or an edit of a workload saved without any, gets the `thv run`
// defaults: global patterns on, overlays not printed.
func ignoreConfigFor(persisted *runner.RunConfig) *ignore.Config {
	if persisted != nil && persisted.IgnoreConfig != nil {
		kept := *persisted.IgnoreConfig
		return &kept
	}
	return &ignore.Config{LoadGlobal: true}
}
