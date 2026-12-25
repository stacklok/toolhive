// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/stacklok/toolhive-core/permissions"
	regtypes "github.com/stacklok/toolhive-core/registry/types"
	v1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/pkg/audit"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/awssts"
	"github.com/stacklok/toolhive/pkg/auth/remote"
	"github.com/stacklok/toolhive/pkg/auth/tokenexchange"
	"github.com/stacklok/toolhive/pkg/authserver"
	"github.com/stacklok/toolhive/pkg/authserver/server/registration"
	"github.com/stacklok/toolhive/pkg/authz"
	appconfig "github.com/stacklok/toolhive/pkg/config"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/container/templates"
	"github.com/stacklok/toolhive/pkg/ignore"
	"github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/recovery"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/usagemetrics"
	"github.com/stacklok/toolhive/pkg/webhook"
)

// BuildContext defines the context in which the RunConfigBuilder is being used
type BuildContext int

const (
	// BuildContextCLI indicates the builder is being used in CLI context with full validation
	BuildContextCLI BuildContext = iota
	// BuildContextOperator indicates the builder is being used in Kubernetes operator context
	BuildContextOperator
)

// runConfigBuilder provides a fluent interface for building RunConfig instances
type runConfigBuilder struct {
	config *RunConfig
	// Store transport string separately to avoid type confusion
	transportString string
	// Store ports separately for proper validation
	port       int
	targetPort int
	// registryProxyPort is the proxy port from the registry metadata (remote servers).
	// Used as a fallback when port is 0 (not set by CLI).
	registryProxyPort int
	// Store network mode to apply to permission profile after it's loaded
	networkMode string
	// isolateNetworkExplicit records whether the user explicitly requested network
	// isolation (e.g. --isolate-network was passed) rather than it being the default.
	// It controls whether an incompatible network mode fails fast or silently degrades.
	isolateNetworkExplicit bool
	// Build context determines which validation and features are enabled
	buildContext BuildContext
}

// RunConfigBuilderOption is a function that modifies the RunConfigBuilder
type RunConfigBuilderOption func(*runConfigBuilder) error

// WithRuntime sets the container runtime
func WithRuntime(deployer rt.Deployer) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if b.buildContext == BuildContextCLI {
			b.config.Deployer = deployer
		}
		return nil
	}
}

// WithImage sets the Docker image
func WithImage(image string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Image = image
		return nil
	}
}

// WithMCPServerGeneration sets the MCPServer generation as the monotonic version stamp.
func WithMCPServerGeneration(gen int64) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.MCPServerGeneration = gen
		return nil
	}
}

// WithRuntimeConfig sets the runtime configuration (base images and packages)
func WithRuntimeConfig(runtimeConfig *templates.RuntimeConfig) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.RuntimeConfig = runtimeConfig
		return nil
	}
}

// WithRemoteURL sets the remote URL for the MCP server
func WithRemoteURL(remoteURL string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.RemoteURL = remoteURL
		return nil
	}
}

// WithRegistrySourceURLs records the registry URLs that served this server's metadata.
func WithRegistrySourceURLs(apiURL, registryURL string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.RegistryAPIURL = apiURL
		b.config.RegistryURL = registryURL
		return nil
	}
}

// ResolveRegistrySourceURLs returns the registry API URL and registry URL from
// config when the server was discovered via registry lookup (non-nil metadata).
// Both values are empty when metadata is nil (direct image reference or protocol scheme)
// or when appConfig is nil.
func ResolveRegistrySourceURLs(serverMetadata regtypes.ServerMetadata, appConfig *appconfig.Config) (apiURL, registryURL string) {
	if serverMetadata == nil || appConfig == nil {
		return "", ""
	}
	return appConfig.RegistryApiUrl, appConfig.RegistryUrl
}

// WithRegistryServerName records the registry entry name used to look up this server's metadata.
func WithRegistryServerName(name string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.RegistryServerName = name
		return nil
	}
}

// ResolveRegistryServerName returns the registry entry name from server metadata
// when the server was discovered via registry lookup (non-nil metadata).
// Returns empty string when metadata is nil (direct image reference or protocol scheme).
func ResolveRegistryServerName(serverMetadata regtypes.ServerMetadata) string {
	if serverMetadata == nil {
		return ""
	}
	return serverMetadata.GetName()
}

// WithRegistryProxyPort sets the proxy port from registry metadata.
// This is used as a fallback when the CLI --proxy-port flag is not set.
func WithRegistryProxyPort(port int) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.registryProxyPort = port
		return nil
	}
}

// WithRemoteAuth sets the remote authentication configuration
func WithRemoteAuth(config *remote.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if config == nil {
			config = &remote.Config{
				CallbackPort: remote.DefaultCallbackPort,
			}
		}
		b.config.RemoteAuthConfig = config
		return nil
	}
}

// WithName sets the MCP server name
func WithName(name string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Name = name
		return nil
	}
}

// WithCmdArgs sets the command arguments
func WithCmdArgs(args []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.CmdArgs = args
		return nil
	}
}

// WithHost sets the host (applies default if empty)
func WithHost(host string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if host == "" {
			host = transport.LocalhostIPv4
		}
		b.config.Host = host
		return nil
	}
}

// WithTargetHost sets the target host (applies default if empty)
func WithTargetHost(targetHost string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if b.config.RemoteURL != "" {
			remoteURL, err := url.Parse(b.config.RemoteURL)
			if err == nil {
				targetHost = remoteURL.Host
			} else {
				slog.Warn("Failed to parse remote URL", "error", err)
				targetHost = transport.LocalhostIPv4
			}
		} else if targetHost == "" {
			targetHost = transport.LocalhostIPv4
		}
		b.config.TargetHost = targetHost
		return nil
	}
}

// WithPublish sets the published ports
func WithPublish(publish []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Publish = publish
		return nil
	}
}

// WithDebug sets debug mode
func WithDebug(debug bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Debug = debug
		return nil
	}
}

// WithVolumes sets the volume mounts
func WithVolumes(volumes []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Volumes = volumes
		return nil
	}
}

// WithSecrets sets the secrets list
func WithSecrets(secrets []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Secrets = secrets
		return nil
	}
}

// WithAuthzConfigPath sets the authorization config path
func WithAuthzConfigPath(path string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AuthzConfigPath = path
		return nil
	}
}

// WithAuthzConfig sets the authorization config data
func WithAuthzConfig(config *authz.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AuthzConfig = config
		return nil
	}
}

// WithValidatingWebhooks sets the validating webhook configurations.
// These webhooks run after mutating webhooks and can accept or deny requests.
func WithValidatingWebhooks(webhooks []webhook.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.ValidatingWebhooks = webhooks
		return nil
	}
}

// WithMutatingWebhooks sets the mutating webhook configurations.
// These webhooks run before validating webhooks and can transform requests.
func WithMutatingWebhooks(webhooks []webhook.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.MutatingWebhooks = webhooks
		return nil
	}
}

// WithAuditConfigPath sets the audit config path
func WithAuditConfigPath(path string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AuditConfigPath = path
		return nil
	}
}

// WithPermissionProfileNameOrPath sets the permission profile name or path.
// If called multiple times or mixed with WithPermissionProfile,
// the last call takes precedence.
func WithPermissionProfileNameOrPath(profile string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.PermissionProfileNameOrPath = profile
		b.config.PermissionProfile = nil // Clear any existing profile
		return nil
	}
}

// WithPermissionProfile sets the permission profile directly.
// If called multiple times or mixed with WithPermissionProfile,
// the last call takes precedence.
func WithPermissionProfile(profile *permissions.Profile) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.PermissionProfile = profile
		b.config.PermissionProfileNameOrPath = "" // Clear any existing name or path
		return nil
	}
}

// WithNetworkIsolation sets network isolation.
//
// Network isolation is only enforceable in bridge mode. When it is requested
// together with a non-bridge network mode (host/none/custom), the build
// reconciles the conflict: without the WithNetworkIsolationExplicit companion
// (i.e. the user did not actively pass --isolate-network), a host/custom
// conflict degrades to isolation=false with a warning rather than failing fast.
// See WithNetworkIsolationExplicit and issue #5775.
func WithNetworkIsolation(isolate bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.IsolateNetwork = isolate
		return nil
	}
}

// WithNetworkIsolationExplicit records whether network isolation was explicitly
// requested by the user (i.e. --isolate-network was actually passed) rather than
// defaulted. It exists to drive the fail-fast-vs-degrade decision when isolation
// conflicts with a non-bridge network mode: when true, a host/custom conflict
// fails the build so the user learns their request cannot be honored; when false
// (defaulted), the conflict degrades to isolation=false with a warning. See #5775.
func WithNetworkIsolationExplicit(explicit bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.isolateNetworkExplicit = explicit
		return nil
	}
}

// WithReadOnlyRootfs sets whether to mount the container's root filesystem as read-only
func WithReadOnlyRootfs(readOnly bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.ReadOnlyRootfs = readOnly
		return nil
	}
}

// WithAllowDockerGateway sets whether to allow outbound connections to Docker gateway addresses
func WithAllowDockerGateway(allow bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AllowDockerGateway = allow
		return nil
	}
}

// WithAllowedOrigins sets the HTTP Origin-header allowlist used for
// DNS-rebinding protection (MCP 2025-11-25 §"Security Warning").
// An empty slice defers the choice to middleware wiring, which derives a
// loopback-only default when the bind host is loopback and otherwise leaves
// the middleware disabled.
func WithAllowedOrigins(origins []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AllowedOrigins = origins
		return nil
	}
}

// WithTrustProxyHeaders sets whether to trust X-Forwarded-* headers from reverse proxies
func WithTrustProxyHeaders(trust bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.TrustProxyHeaders = trust
		return nil
	}
}

// WithStrictProtocolValidation sets whether the streamable HTTP proxy rejects
// requests carrying an unknown/unsupported MCP-Protocol-Version header with
// HTTP 400. Default false accepts any version string.
func WithStrictProtocolValidation(strict bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.StrictProtocolValidation = strict
		return nil
	}
}

// WithStateless declares the server is stateless (POST-only, no SSE).
func WithStateless(stateless bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Stateless = stateless
		return nil
	}
}

// WithEndpointPrefix sets the path prefix for SSE endpoint URLs
func WithEndpointPrefix(prefix string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.EndpointPrefix = prefix
		return nil
	}
}

// WithSessionTTL sets the inactivity timeout for proxy sessions.
// Zero is valid and means "use the transport default" (2h).
// Negative values return an error.
//
// The value is stored as a Go duration string on RunConfig so it survives a
// JSON/YAML round-trip in the runconfig API contract; a time.Duration field
// would serialize as nanoseconds.
func WithSessionTTL(ttl time.Duration) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if ttl < 0 {
			return fmt.Errorf("session-ttl must be non-negative, got %s", ttl)
		}
		if ttl == 0 {
			b.config.SessionTTL = ""
			return nil
		}
		b.config.SessionTTL = ttl.String()
		return nil
	}
}

// WithMaxRequestBodySize sets the maximum inbound MCP proxy request body size in bytes.
// Zero uses the default limit of 8 MiB. Negative values return an error.
func WithMaxRequestBodySize(maxBytes int64) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if maxBytes < 0 {
			return fmt.Errorf("max-request-body-size must be non-negative, got %d", maxBytes)
		}
		b.config.MaxRequestBodySize = maxBytes
		return nil
	}
}

// WithProxyReadTimeout sets http.Server.ReadTimeout on the proxy, bounding how
// long the server will spend reading a request (headers + body). Zero is valid
// and means "use the proxy default" (30s). Negative values return an error.
//
// The value is stored as a Go duration string on RunConfig so it survives a
// JSON/YAML round-trip; a time.Duration field would serialize as nanoseconds.
func WithProxyReadTimeout(d time.Duration) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if d < 0 {
			return fmt.Errorf("proxy-read-timeout must be non-negative, got %s", d)
		}
		if d == 0 {
			b.config.ProxyReadTimeout = ""
			return nil
		}
		b.config.ProxyReadTimeout = d.String()
		return nil
	}
}

// WithNetworkMode sets the network mode for the container.
// The network mode will be applied to the permission profile after it is loaded.
func WithNetworkMode(networkMode string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.networkMode = networkMode
		return nil
	}
}

// WithK8sPodPatch sets the Kubernetes pod template patch
func WithK8sPodPatch(patch string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.K8sPodTemplatePatch = patch
		return nil
	}
}

// WithProxyMode sets the proxy mode
func WithProxyMode(mode types.ProxyMode) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.ProxyMode = mode
		return nil
	}
}

// WithGroup sets the group name for the workload
func WithGroup(groupName string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.Group = groupName
		return nil
	}
}

// WithLabels sets custom labels from command-line flags
func WithLabels(labelStrings []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if len(labelStrings) == 0 {
			return nil
		}

		// Initialize ContainerLabels if it's nil
		if b.config.ContainerLabels == nil {
			b.config.ContainerLabels = make(map[string]string)
		}

		// Parse and add each label
		for _, labelString := range labelStrings {
			key, value, err := labels.ParseLabel(labelString)
			if err != nil {
				slog.Warn("Skipping invalid label", "label", labelString, "error", err)
				continue
			}
			if key == labels.LabelAuxiliary {
				return fmt.Errorf("label %q is reserved for trusted auxiliary deployments", key)
			}
			b.config.ContainerLabels[key] = value
		}

		return nil
	}
}

// WithTransportAndPorts sets transport and port configuration
func WithTransportAndPorts(mcpTransport string, port, targetPort int) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.transportString = mcpTransport
		b.port = port
		b.targetPort = targetPort
		return nil
	}
}

// WithExistingPort sets the existing port for update operations
// This allows port reuse during workload updates by skipping validation for the same port
func WithExistingPort(port int) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.existingPort = port
		return nil
	}
}

// WithAuditEnabled configures audit settings
func WithAuditEnabled(enableAudit bool, auditConfigPath string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if enableAudit && auditConfigPath == "" {
			b.config.AuditConfig = audit.DefaultConfig()
		}
		return nil
	}
}

// WithTokenValidatorConfig sets a copy of the canonical OIDC token validator configuration.
func WithTokenValidatorConfig(config *auth.TokenValidatorConfig) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if config == nil {
			b.config.OIDCConfig = nil
			return nil
		}

		configCopy := *config
		configCopy.Scopes = slices.Clone(config.Scopes)
		b.config.OIDCConfig = &configCopy
		return nil
	}
}

// WithOIDCConfig configures OIDC settings
func WithOIDCConfig(
	oidcIssuer string,
	oidcAudience string,
	oidcJwksURL string,
	oidcIntrospectionURL string,
	oidcClientID string,
	oidcClientSecret string,
	thvCABundle string,
	jwksAuthTokenFile string,
	resourceURL string,
	jwksAllowPrivateIP bool,
	insecureAllowHTTP bool,
	scopes []string,
) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if oidcIssuer != "" || oidcAudience != "" || oidcJwksURL != "" || oidcIntrospectionURL != "" ||
			oidcClientID != "" || oidcClientSecret != "" {
			b.config.OIDCConfig = &auth.TokenValidatorConfig{
				Issuer:            oidcIssuer,
				Audience:          oidcAudience,
				JWKSURL:           oidcJwksURL,
				IntrospectionURL:  oidcIntrospectionURL,
				ClientID:          oidcClientID,
				ClientSecret:      oidcClientSecret,
				CACertPath:        thvCABundle,
				AuthTokenFile:     jwksAuthTokenFile,
				AllowPrivateIP:    jwksAllowPrivateIP,
				InsecureAllowHTTP: insecureAllowHTTP,
				Scopes:            scopes,
			}
		}

		// Set JWKS-related configuration
		b.config.ThvCABundle = thvCABundle
		b.config.JWKSAuthTokenFile = jwksAuthTokenFile

		// Set ResourceURL if OIDCConfig exists or if resourceURL is not empty
		if b.config.OIDCConfig != nil {
			b.config.OIDCConfig.ResourceURL = resourceURL
		} else if resourceURL != "" {
			// Create OIDCConfig just for ResourceURL if it doesn't exist but resourceURL is provided
			b.config.OIDCConfig = &auth.TokenValidatorConfig{
				ResourceURL: resourceURL,
			}
		}

		return nil
	}
}

// WithOIDCRequiredSubject restricts the token "sub" claim accepted by the OIDC
// validator: subject requires an exact match, prefix requires a prefix match.
// Empty values apply no restriction. It must be applied after WithOIDCConfig;
// setting a restriction when no OIDC configuration exists is an error, so a
// subject restriction is never silently dropped.
func WithOIDCRequiredSubject(subject, prefix string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if subject == "" && prefix == "" {
			return nil
		}
		if b.config.OIDCConfig == nil {
			return errors.New("OIDC subject restriction requires an OIDC configuration")
		}
		b.config.OIDCConfig.RequiredSubject = subject
		b.config.OIDCConfig.RequiredSubjectPrefix = prefix
		return nil
	}
}

// WithTokenExchangeConfig sets the token exchange configuration
func WithTokenExchangeConfig(config *tokenexchange.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.TokenExchangeConfig = config
		return nil
	}
}

// WithAWSStsConfig sets the AWS STS token exchange configuration
func WithAWSStsConfig(config *awssts.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.AWSStsConfig = config
		return nil
	}
}

// WithTelemetryConfigFromFlags configures telemetry settings (legacy - custom attributes handled via middleware)
func WithTelemetryConfigFromFlags(
	otelEndpoint string,
	otelEnablePrometheusMetricsPath bool,
	otelTracingEnabled bool,
	otelMetricsEnabled bool,
	otelServiceName string,
	otelSamplingRate float64,
	otelHeaders []string,
	otelInsecure bool,
	otelEnvironmentVariables []string,
	otelUseLegacyAttributes bool,
) RunConfigBuilderOption {
	config := telemetry.MaybeMakeConfig(
		otelEndpoint,
		otelEnablePrometheusMetricsPath,
		otelTracingEnabled,
		otelMetricsEnabled,
		otelServiceName,
		otelSamplingRate,
		otelHeaders,
		otelInsecure,
		otelEnvironmentVariables,
		otelUseLegacyAttributes,
	)
	return WithTelemetryConfig(config)
}

// WithMetricsOnTransportPort records whether /metrics should also be served on the
// main transport port. Nil means the caller expressed no preference and the current
// default applies at startup; see telemetry.DefaultMetricsOnTransportPort.
//
// Must be applied after the telemetry configuration; it is a no-op when telemetry is
// disabled, since there is no config to record it on.
func WithMetricsOnTransportPort(v *bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if v == nil || b.config.TelemetryConfig == nil {
			return nil
		}
		b.config.TelemetryConfig.MetricsOnTransportPort = v
		return nil
	}
}

// WithSampleUnsampledParents records whether a request whose incoming trace
// context marks its parent as not sampled is sampled at the configured rate;
// see telemetry.Config.SampleUnsampledParents.
//
// Must be applied after the telemetry configuration; it is a no-op when telemetry is
// disabled, since there is no config to record it on. The proxy started by thv run
// builds its provider from the telemetry middleware parameters, so the CLI also sets
// the value on the config it passes to WithMiddlewareFromFlags.
func WithSampleUnsampledParents(v bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if b.config.TelemetryConfig == nil {
			return nil
		}
		b.config.TelemetryConfig.SampleUnsampledParents = v
		return nil
	}
}

// WithOmitToolCallContent records whether spans leave tool-call content out;
// see telemetry.Config.OmitToolCallContent.
//
// Must be applied after the telemetry configuration; it is a no-op when telemetry is
// disabled, since there is no config to record it on. The proxy started by thv run
// builds its provider from the telemetry middleware parameters, so the CLI also sets
// the value on the config it passes to WithMiddlewareFromFlags.
func WithOmitToolCallContent(v bool) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if b.config.TelemetryConfig == nil {
			return nil
		}
		b.config.TelemetryConfig.OmitToolCallContent = v
		return nil
	}
}

// WithTelemetryConfig sets the telemetry configuration
func WithTelemetryConfig(config *telemetry.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.TelemetryConfig = config
		return nil
	}
}

// WithRateLimitConfig sets the rate limiting configuration.
func WithRateLimitConfig(namespace string, config *v1beta1.RateLimitConfig) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.RateLimitConfig = config
		b.config.RateLimitNamespace = namespace
		return nil
	}
}

// WithToolsFilter sets the tools filter
func WithToolsFilter(toolsFilter []string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.ToolsFilter = toolsFilter
		return nil
	}
}

// WithToolsOverride sets the tool override map for the RunConfig
// This method is mutually exclusive with WithToolOverrideFile
func WithToolsOverride(toolOverride map[string]ToolOverride) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.ToolsOverride = toolOverride
		return nil
	}
}

// WithInstructions sets the instructions the server returns in its initialize
// and server/discover results. A nil cfg leaves them as the server sends them.
func WithInstructions(cfg *instructions.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if cfg == nil {
			return nil
		}
		if err := cfg.Validate(); err != nil {
			return err
		}
		b.config.Instructions = cfg
		return nil
	}
}

// WithIgnoreConfig sets the ignore configuration
func WithIgnoreConfig(ignoreConfig *ignore.Config) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.IgnoreConfig = ignoreConfig
		return nil
	}
}

// WithMiddlewareFromFlags creates middleware configurations directly from flag values
func WithMiddlewareFromFlags(
	oidcConfig *auth.TokenValidatorConfig,
	tokenExchangeConfig *tokenexchange.Config,
	toolsFilter []string,
	toolsOverride map[string]ToolOverride,
	telemetryConfig *telemetry.Config,
	authzConfigPath string,
	enableAudit bool,
	auditConfigPath string,
	serverName string,
	transportType string,
	disableUsageMetrics bool,
) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		var middlewareConfigs []types.MiddlewareConfig

		// NOTE: order matters here. Specifically, these routines use append
		// to add new middleware configs. The proxy wraps the handler in
		// reverse slice order (see applyMiddlewares), so the first entry
		// added here is the OUTERMOST wrapper and runs first at HTTP request
		// time; the last entry runs closest to the handler.
		//
		// We should avoid doing this and a better pattern would be to let the
		// actual proxy determine the order of application of middlewares, since
		// the types of middleware are known at compile time.

		// Audit middleware (if enabled) goes first so it is the outermost
		// wrapper after the body-limit prepended in runner.Run: every request
		// that passes the size cap produces an audit event no matter which
		// middleware rejects it — authentication (401), webhook denials, and
		// authorization (403, outcome "denied") included. Identity and parsed
		// MCP data are read back from the inner auth/parser middlewares via
		// the holder carriers (auth.IdentityHolder, mcp.ParsedRequestHolder).
		middlewareConfigs = addAuditMiddleware(middlewareConfigs, enableAudit, auditConfigPath, serverName, transportType)

		// Add tool filter middlewares
		middlewareConfigs = addToolFilterMiddlewares(middlewareConfigs, toolsFilter, toolsOverride)

		// Add core middlewares (always present)
		embeddedAuthServerIssuer := func() string {
			if b.config.EmbeddedAuthServerConfig != nil {
				return b.config.EmbeddedAuthServerConfig.Issuer
			}
			return ""
		}()
		middlewareConfigs = addCoreMiddlewares(
			middlewareConfigs,
			oidcConfig,
			tokenExchangeConfig,
			embeddedAuthServerIssuer,
			disableUsageMetrics,
		)

		// Add the instructions middleware inside the MCP parser that
		// addCoreMiddlewares added, as PopulateMiddlewareConfigs does. It reads
		// the RunConfig's Instructions and ProxyMode, so WithInstructions and
		// WithProxyMode must come first.
		var err error
		middlewareConfigs, err = addInstructionsMiddleware(middlewareConfigs, b.config.Instructions,
			types.EffectiveProxyMode(types.TransportType(transportType), b.config.ProxyMode))
		if err != nil {
			return err
		}

		// NOTE: Header forward middleware is NOT added here because secret-backed
		// headers are not yet resolved at builder time. It is added in Runner.Run()
		// after WithSecrets() resolves all secret references.

		// NOTE: AWS STS middleware is NOT added here because it is only configured
		// through the operator path via PopulateMiddlewareConfigs(), not via CLI flags.
		//
		// NOTE: addCoreMiddlewares also injects usage metrics before webhook insertion here,
		// which differs slightly from PopulateMiddlewareConfigs where usage metrics is added
		// after webhooks. Mutating webhooks cannot change the JSON-RPC method, so both
		// paths count the same tool calls. The broader ordering TODO remains to unify these paths.

		// Add Mutating webhooks before Validating webhooks
		middlewareConfigs, err = addMutatingWebhookMiddleware(middlewareConfigs, b.config)
		if err != nil {
			return err
		}

		// Add Validating webhooks
		middlewareConfigs, err = addValidatingWebhookMiddleware(middlewareConfigs, b.config)
		if err != nil {
			return err
		}

		// Add optional middlewares. Audit was added at the top of the chain
		// so authorization denials (403) still produce an audit event with
		// outcome "denied".
		middlewareConfigs = addTelemetryMiddleware(middlewareConfigs, telemetryConfig, serverName, transportType)
		var authzErr error
		middlewareConfigs, authzErr = addAuthzMiddleware(middlewareConfigs, authzConfigPath, b.config.EmbeddedAuthServerConfig)
		if authzErr != nil {
			return authzErr
		}

		// Add recovery middleware (always present, added last so it is the
		// innermost wrapper, executing closest to the handler — matching
		// PopulateMiddlewareConfigs)
		middlewareConfigs = addRecoveryMiddleware(middlewareConfigs)

		// Set the populated middleware configs
		b.config.MiddlewareConfigs = middlewareConfigs
		return nil
	}
}

// WithAdditionalMiddlewareConfigs appends pre-built middleware configs to the
// RunConfig's AdditionalMiddlewareConfigs slice.
//
// Unlike the typed-field middleware (auth, token exchange, AWS STS, ...) that
// PopulateMiddlewareConfigs derives from RunConfig fields, these configs are
// supplied already-built by external-auth handlers reached via
// *[]RunConfigBuilderOption. PopulateMiddlewareConfigs splices them into the
// backend-egress group — after auth and before recovery — so they survive
// population and reach the serialized RunConfig the proxyrunner reads.
//
// The carrier is generic: upstream moves these configs verbatim and never
// interprets their parameters; the middleware type identity is supplied by the
// caller via the config's Type. Multiple calls and multiple arguments are
// additive; nil entries are skipped.
//
// NOTE: the injected configs are consumed only by PopulateMiddlewareConfigs (the
// operator build path). The CLI flag path (WithMiddlewareFromFlags) builds
// MiddlewareConfigs directly and never reads AdditionalMiddlewareConfigs, so
// combining this option with that path would silently drop the injected config.
//
// SECURITY: a config's Parameters are serialized verbatim into the RunConfig the
// operator writes to a ConfigMap — plaintext, not a Secret — readable by anyone
// with ConfigMap read access in the workload namespace. Injected parameters must
// therefore NEVER embed raw credentials (client secrets, refresh tokens,
// service-account keys, …). Reference such secrets by environment-variable name
// and resolve them at runtime instead, mirroring the typed token-exchange
// middleware, which leaves its serialized client_secret empty and reads
// TOOLHIVE_TOKEN_EXCHANGE_CLIENT_SECRET at startup. Because the seam carries
// parameters opaquely it cannot enforce this — it is a contract the injecting
// handler must uphold.
func WithAdditionalMiddlewareConfigs(configs ...*types.MiddlewareConfig) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		for _, c := range configs {
			if c == nil {
				continue
			}
			b.config.AdditionalMiddlewareConfigs = append(b.config.AdditionalMiddlewareConfigs, *c)
		}
		return nil
	}
}

// WithEnvVars sets environment variables from a map
func WithEnvVars(envVars map[string]string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if b.config.EnvVars == nil {
			b.config.EnvVars = make(map[string]string)
		}
		for key, value := range envVars {
			b.config.EnvVars[key] = value
		}
		return nil
	}
}

// addToolFilterMiddlewares adds tool filter middlewares if tools filter is provided
func addToolFilterMiddlewares(
	middlewareConfigs []types.MiddlewareConfig,
	toolsFilter []string,
	toolsOverride map[string]ToolOverride,
) []types.MiddlewareConfig {
	if len(toolsFilter) == 0 && len(toolsOverride) == 0 {
		return middlewareConfigs
	}

	overrides := make(map[string]mcp.ToolOverride)
	for actualName, tool := range toolsOverride {
		overrides[actualName] = mcp.ToolOverride{
			Name:        tool.Name,
			Description: tool.Description,
		}
	}

	toolFilterParams := mcp.ToolFilterMiddlewareParams{
		FilterTools:   toolsFilter,
		ToolsOverride: overrides,
	}

	// Add tool filter middleware
	if toolFilterConfig, err := types.NewMiddlewareConfig(mcp.ToolFilterMiddlewareType, toolFilterParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *toolFilterConfig)
	}

	// Add tool call filter middleware
	if toolCallFilterConfig, err := types.NewMiddlewareConfig(mcp.ToolCallFilterMiddlewareType, toolFilterParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *toolCallFilterConfig)
	}

	return middlewareConfigs
}

// addCoreMiddlewares adds core middlewares that are always present
func addCoreMiddlewares(
	middlewareConfigs []types.MiddlewareConfig,
	oidcConfig *auth.TokenValidatorConfig,
	tokenExchangeConfig *tokenexchange.Config,
	embeddedAuthServerIssuer string,
	disableUsageMetrics bool,
) []types.MiddlewareConfig {
	// Authentication middleware (always present)
	authParams := auth.MiddlewareParams{
		OIDCConfig:               oidcConfig,
		EmbeddedAuthServerIssuer: embeddedAuthServerIssuer,
	}
	if authConfig, err := types.NewMiddlewareConfig(auth.MiddlewareType, authParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *authConfig)
	}

	// Token Exchange middleware (conditionally present)
	if tokenExchangeConfig != nil {
		tokenExchangeParams := tokenexchange.MiddlewareParams{
			TokenExchangeConfig: tokenExchangeConfig,
		}
		if tokenExchangeMwConfig, err := types.NewMiddlewareConfig(tokenexchange.MiddlewareType, tokenExchangeParams); err == nil {
			middlewareConfigs = append(middlewareConfigs, *tokenExchangeMwConfig)
		} else {
			slog.Warn("Failed to create token exchange middleware config", "error", err)
		}
	}

	// MCP Parser middleware (always present)
	mcpParserParams := mcp.ParserMiddlewareParams{}
	if mcpParserConfig, err := types.NewMiddlewareConfig(mcp.ParserMiddlewareType, mcpParserParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *mcpParserConfig)
	}

	// Usage metrics middleware (if enabled)
	if usagemetrics.ShouldEnableMetrics(disableUsageMetrics) {
		usageMetricsParams := usagemetrics.MiddlewareParams{}
		if usageMetricsConfig, err := types.NewMiddlewareConfig(usagemetrics.MiddlewareType, usageMetricsParams); err == nil {
			middlewareConfigs = append(middlewareConfigs, *usageMetricsConfig)
		}
	}

	return middlewareConfigs
}

// addTelemetryMiddleware adds telemetry middleware if enabled
func addTelemetryMiddleware(
	middlewareConfigs []types.MiddlewareConfig,
	telemetryConfig *telemetry.Config,
	serverName, transportType string,
) []types.MiddlewareConfig {
	if telemetryConfig == nil {
		return middlewareConfigs
	}

	telemetryParams := telemetry.FactoryMiddlewareParams{
		Config:     telemetryConfig,
		ServerName: serverName,
		Transport:  transportType,
	}
	if telemetryMwConfig, err := types.NewMiddlewareConfig(telemetry.MiddlewareType, telemetryParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *telemetryMwConfig)
	}

	return middlewareConfigs
}

// addAuthzMiddleware adds authorization middleware if a config path is provided.
// When embeddedAuthServerCfg is non-nil, the loaded Cedar config is enriched
// with the upstream provider name so Cedar policies evaluate claims from the
// upstream IDP token rather than the ToolHive-issued JWT.
func addAuthzMiddleware(
	middlewareConfigs []types.MiddlewareConfig,
	authzConfigPath string,
	embeddedAuthServerCfg *authserver.RunConfig,
) ([]types.MiddlewareConfig, error) {
	if authzConfigPath == "" {
		return middlewareConfigs, nil
	}

	// Load the authz config eagerly so that a malformed file produces a clear
	// error now rather than a confusing failure at request time.
	authzConfigData, err := authz.LoadConfig(authzConfigPath)
	if err != nil {
		return nil, fmt.Errorf("failed to load authorization config from %q: %w", authzConfigPath, err)
	}

	enriched, err := injectUpstreamProviderIfNeeded(authzConfigData, embeddedAuthServerCfg)
	if err != nil {
		return nil, fmt.Errorf("failed to inject upstream provider into authz config: %w", err)
	}

	authzParams := authz.FactoryMiddlewareParams{
		ConfigPath: authzConfigPath, // Keep for backwards compatibility.
		ConfigData: enriched,
	}

	authzConfig, err := types.NewMiddlewareConfig(authz.MiddlewareType, authzParams)
	if err != nil {
		return nil, fmt.Errorf("failed to create authorization middleware config: %w", err)
	}
	return append(middlewareConfigs, *authzConfig), nil
}

// addAuditMiddleware adds audit middleware if enabled or config path is provided
func addAuditMiddleware(
	middlewareConfigs []types.MiddlewareConfig,
	enableAudit bool,
	auditConfigPath, serverName, transportType string,
) []types.MiddlewareConfig {
	if !enableAudit && auditConfigPath == "" {
		return middlewareConfigs
	}

	auditParams := audit.MiddlewareParams{
		ConfigPath:    auditConfigPath, // Keep for backwards compatibility
		Component:     serverName,      // Use server name as component
		TransportType: transportType,   // Pass the actual transport type
	}

	// Read audit config contents if path is provided
	if auditConfigPath != "" {
		if auditConfigData, err := audit.LoadFromFile(auditConfigPath); err == nil {
			auditParams.ConfigData = auditConfigData
		}
		// Note: We keep ConfigPath set for backwards compatibility
	}

	if auditConfig, err := types.NewMiddlewareConfig(audit.MiddlewareType, auditParams); err == nil {
		middlewareConfigs = append(middlewareConfigs, *auditConfig)
	}

	return middlewareConfigs
}

// addRecoveryMiddleware adds recovery middleware (always present, added last).
// The proxy wraps the handler in reverse slice order, so the last entry is the
// INNERMOST wrapper: it catches panics from the handler itself, but not from
// middleware added earlier in the slice (which wrap it).
func addRecoveryMiddleware(middlewareConfigs []types.MiddlewareConfig) []types.MiddlewareConfig {
	recoveryConfig, err := types.NewMiddlewareConfig(recovery.MiddlewareType, nil)
	if err != nil {
		slog.Warn("failed to create recovery middleware", "error", err)
		return middlewareConfigs
	}
	middlewareConfigs = append(middlewareConfigs, *recoveryConfig)
	return middlewareConfigs
}

// NewOperatorRunConfigBuilder creates a new RunConfigBuilder configured for operator use
func NewOperatorRunConfigBuilder(
	ctx context.Context,
	imageMetadata *regtypes.ImageMetadata,
	envVars map[string]string,
	envVarValidator EnvVarValidator,
	runConfigOptions ...RunConfigBuilderOption,
) (*RunConfig, error) {
	return internalRunConfigBuilder(ctx,
		&runConfigBuilder{
			config: &RunConfig{
				ContainerLabels: make(map[string]string),
				EnvVars:         make(map[string]string),
			},
			buildContext: BuildContextOperator,
		}, imageMetadata, envVars, envVarValidator, runConfigOptions...)
}

// NewRunConfigBuilder creates the final RunConfig instance with validation and processing
func NewRunConfigBuilder(
	ctx context.Context,
	imageMetadata *regtypes.ImageMetadata,
	envVars map[string]string,
	envVarValidator EnvVarValidator,
	runConfigOptions ...RunConfigBuilderOption,
) (*RunConfig, error) {
	return internalRunConfigBuilder(ctx,
		&runConfigBuilder{
			config: &RunConfig{
				ContainerLabels: make(map[string]string),
				EnvVars:         make(map[string]string),
			},
			buildContext: BuildContextCLI,
		}, imageMetadata, envVars, envVarValidator, runConfigOptions...)
}

func internalRunConfigBuilder(
	ctx context.Context,
	b *runConfigBuilder,
	imageMetadata *regtypes.ImageMetadata,
	envVars map[string]string,
	envVarValidator EnvVarValidator,
	runConfigOptions ...RunConfigBuilderOption,
) (*RunConfig, error) {
	// Set the build context on the config to control validation behavior
	b.config.buildContext = b.buildContext

	// Apply all the options
	for _, option := range runConfigOptions {
		if err := option(b); err != nil {
			return nil, fmt.Errorf("failed to apply run config option: %w", err)
		}
	}

	// Resolve the OTel service name from the workload name when not explicitly set.
	// This ensures the service name is always populated before persisting the config.
	telemetry.ResolveServiceName(b.config.TelemetryConfig, b.config.Name)

	// When the embedded auth server is configured and the proxy has no
	// explicit PRM scopes, derive them from the AS's ScopesSupported.
	// This ensures the PRM advertises the same scopes the AS supports
	// (including offline_access for refresh tokens).
	// If the AS also has no explicit scopes, use the auth server's
	// default scopes (registration.DefaultScopes).
	if b.config.EmbeddedAuthServerConfig != nil &&
		b.config.OIDCConfig != nil &&
		len(b.config.OIDCConfig.Scopes) == 0 {
		scopes := b.config.EmbeddedAuthServerConfig.ScopesSupported
		if len(scopes) == 0 {
			scopes = registration.DefaultScopes
		}
		b.config.OIDCConfig.Scopes = scopes
	}

	if err := canonicalizeOIDCMiddlewareConfig(b.config); err != nil {
		return nil, fmt.Errorf("invalid OIDC middleware configuration: %w", err)
	}

	// When using the CLI validation strategy, this is where the prompting for
	// missing environment variables will happen.
	processedEnvVars := envVars
	if envVarValidator != nil {
		validatedEnvVars, err := envVarValidator.Validate(ctx, imageMetadata, b.config, envVars)
		if err != nil {
			return nil, fmt.Errorf("failed to validate environment variables: %w", err)
		}
		processedEnvVars = validatedEnvVars
	}

	// Do some final validation which can only be done after everything else is set.
	// Apply image metadata overrides if needed.
	if err := b.validateConfig(imageMetadata); err != nil {
		return nil, fmt.Errorf("failed to validate run config: %w", err)
	}

	// Now set environment variables with the correct transport and ports resolved
	if _, err := b.config.WithEnvironmentVariables(processedEnvVars); err != nil {
		return nil, fmt.Errorf("failed to set environment variables: %w", err)
	}

	// Set schema version.
	b.config.SchemaVersion = CurrentSchemaVersion

	// Normalize proxyMode to the effective value before returning.
	b.config.NormalizeProxyMode()

	return b.config, nil
}

// validateConfig ensures the RunConfig is valid and sets up some of the final
// configuration details which can only be applied after all other flags are added.
// This function also handles setting missing values based on the image metadata (if present).
//
//nolint:gocyclo // This function needs to be refactored to reduce cyclomatic complexity.
func (b *runConfigBuilder) validateConfig(imageMetadata *regtypes.ImageMetadata) error {
	c := b.config
	var err error

	// The old logic claimed to override the name with the name from the registry
	// but didn't. Instead, it used the name passed in from the CLI.
	// See: https://github.com/stacklok/toolhive/blob/2873152b62bf61698cbcdd0aba1707a046151e67/cmd/thv/app/run.go#L425
	// The following code implements what I believe was the intended behavior:
	if c.Name == "" && imageMetadata != nil {
		c.Name = imageMetadata.Name
	}

	// Check to see if the mcpTransport is defined in the metadata.
	// Use this value if it was not set by the user.
	// Else, default to stdio.
	mcpTransport := b.transportString
	if mcpTransport == "" {
		if imageMetadata != nil && imageMetadata.Transport != "" {
			slog.Debug("Using registry transport", "transport", imageMetadata.Transport)
			mcpTransport = imageMetadata.Transport
		} else {
			slog.Debug("Defaulting mcpTransport to stdio")
			mcpTransport = types.TransportTypeStdio.String()
		}
	}
	// Set mcpTransport
	if _, err = c.WithTransport(mcpTransport); err != nil {
		return err
	}

	// Use registry ports if not overridden and if the mcpTransport is HTTP-based.
	proxyPort := b.port
	targetPort := b.targetPort
	if imageMetadata != nil {
		isHTTPServer := mcpTransport == types.TransportTypeSSE.String() ||
			mcpTransport == types.TransportTypeStreamableHTTP.String()
		if isHTTPServer {
			// Use registry proxy port if not set by CLI
			if proxyPort == 0 && imageMetadata.ProxyPort > 0 {
				slog.Debug("Using registry proxy port", "port", imageMetadata.ProxyPort)
				proxyPort = imageMetadata.ProxyPort
			}
			// Use registry target port if not set by CLI
			if targetPort == 0 && imageMetadata.TargetPort > 0 {
				slog.Debug("Using registry target port", "port", imageMetadata.TargetPort)
				targetPort = imageMetadata.TargetPort
			}
		}
	}
	// Use registry proxy port from remote server metadata if not set by CLI
	if proxyPort == 0 && b.registryProxyPort > 0 {
		slog.Debug("Using remote server registry proxy port", "port", b.registryProxyPort)
		proxyPort = b.registryProxyPort
	}
	// Configure ports and target host
	if _, err = c.WithPorts(proxyPort, targetPort); err != nil {
		return err
	}

	// Load or default the permission profile
	// NOTE: This must be done before processing volume mounts
	permissionProfile, err := b.loadPermissionProfile(imageMetadata)
	if err != nil {
		return err
	}
	c.PermissionProfile = clonePermissionProfile(permissionProfile)

	// Apply network mode to permission profile if specified
	if b.networkMode != "" {
		// Ensure Network permissions struct exists
		if c.PermissionProfile.Network == nil {
			c.PermissionProfile.Network = &permissions.NetworkPermissions{}
		}
		c.PermissionProfile.Network.Mode = b.networkMode
		slog.Debug("Setting network mode on permission profile", "network_mode", b.networkMode)
	}

	// Reconcile network isolation against the resolved network mode. Isolation is
	// only enforceable in bridge mode; for host/none/custom modes the isolation
	// sidecars have no route out and the workload bypasses them (issue #5775).
	// Key off the resolved profile mode so this also covers modes coming from a
	// permission-profile file rather than the --network flag.
	if err = b.reconcileNetworkIsolation(); err != nil {
		return err
	}
	// Warn where the user is: the deploy-time warning lands in the detached
	// runner's log. A nil network profile is left out, since only the Squid
	// backend treats it as allow-all, and so are remote servers, which have no
	// egress proxy.
	if c.IsolateNetwork && c.RemoteURL == "" && c.PermissionProfile != nil &&
		networking.AllowsAnyHost(c.PermissionProfile.Network) {
		slog.Warn(networking.AnyHostWarning, "workload", c.Name)
	}

	// Process volume mounts
	if err = b.processVolumeMounts(); err != nil {
		return err
	}

	// Generate container name if not already set
	_, wasModified := c.WithContainerName()
	if wasModified && c.Name != "" {
		slog.Warn("The provided name contained invalid characters and was sanitized", "name", c.Name)
	}

	// Add standard labels
	c.WithStandardLabels()

	// Add authorization configuration if provided
	if c.AuthzConfigPath != "" {
		authzConfig, err := authz.LoadConfig(c.AuthzConfigPath)
		if err != nil {
			return fmt.Errorf("failed to load authorization configuration: %w", err)
		}
		c.WithAuthz(authzConfig)
	}

	// Add audit configuration if provided
	if c.AuditConfigPath != "" {
		auditConfig, err := audit.LoadFromFile(c.AuditConfigPath)
		if err != nil {
			return fmt.Errorf("failed to load audit configuration: %w", err)
		}
		c.WithAudit(auditConfig)
	}
	// Note: AuditConfig is already set from --enable-audit flag if provided

	if imageMetadata != nil && len(imageMetadata.Args) > 0 {
		if len(c.CmdArgs) == 0 {
			// No user args provided, use registry defaults
			slog.Debug("Using registry default args", "args", imageMetadata.Args)
			c.CmdArgs = append(c.CmdArgs, imageMetadata.Args...)
		}
	}

	for toolName, tool := range c.ToolsOverride {
		if tool.Name == "" && tool.Description == "" {
			return fmt.Errorf("tool override for %s must have either Name or Description set", toolName)
		}
	}

	if c.ToolsOverride != nil && imageMetadata != nil && imageMetadata.Tools != nil {
		slog.Debug("Using tools override", "tools", c.ToolsOverride)
		for toolName := range c.ToolsOverride {
			if !slices.Contains(imageMetadata.Tools, toolName) {
				return fmt.Errorf("tool %s not found in registry", toolName)
			}
		}
	}

	if c.ToolsFilter != nil && imageMetadata != nil && imageMetadata.Tools != nil {
		slog.Debug("Using tools filter", "filter", c.ToolsFilter)
		for _, tool := range c.ToolsFilter {
			name := tool

			if c.ToolsOverride != nil {
				for actualName, toolOverride := range c.ToolsOverride {
					if toolOverride.Name == tool {
						name = actualName
						break
					}
				}
			}

			if !slices.Contains(imageMetadata.Tools, name) {
				return fmt.Errorf("tool %s not found in registry", name)
			}
		}
	}

	return nil
}

// reconcileNetworkIsolation drops network isolation when the resolved network
// mode cannot enforce it. In bridge mode isolation is left untouched. For "none"
// (already maximally confined) isolation is silently dropped. For host/other
// non-bridge modes isolation is dropped with a warning, unless the user
// explicitly requested isolation, in which case the build fails fast.
func (b *runConfigBuilder) reconcileNetworkIsolation() error {
	c := b.config
	if !c.IsolateNetwork {
		return nil
	}

	// Resolve the effective network mode from the permission profile.
	mode := ""
	if c.PermissionProfile != nil && c.PermissionProfile.Network != nil {
		mode = c.PermissionProfile.Network.Mode
	}
	if networking.IsBridgeMode(mode) {
		return nil
	}

	if mode == "none" {
		// "none" is already maximally confined; isolation is merely redundant.
		c.IsolateNetwork = false
		slog.Debug(networking.NetworkIsolationNoneRedundantMsg, "network_mode", mode)
		return nil
	}

	// host (or other non-bridge) is less restrictive than isolation, so dropping
	// it reduces confinement. Fail fast when it was explicitly requested.
	//
	// The mode may come from --permission-profile rather than --network, so the
	// message names the resolved mode instead of assuming a flag the user may
	// never have passed. See #5794 review discussion.
	if b.isolateNetworkExplicit {
		return fmt.Errorf(
			"network isolation cannot be enforced with the resolved network mode %q: "+
				"use a bridge network mode to keep enforced isolation, or pass --isolate-network=false to keep %q networking",
			mode, mode)
	}

	c.IsolateNetwork = false
	slog.Warn(networking.NetworkIsolationHostDroppedMsg, "network_mode", mode)
	return nil
}

func (b *runConfigBuilder) loadPermissionProfile(imageMetadata *regtypes.ImageMetadata) (*permissions.Profile, error) {
	// The permission profile object takes precedence over the name or path.
	if b.config.PermissionProfile != nil {
		return b.config.PermissionProfile, nil
	}

	// Try to load the permission profile by name or path.
	if b.config.PermissionProfileNameOrPath != "" {
		switch b.config.PermissionProfileNameOrPath {
		case permissions.ProfileNone, "stdio":
			return permissions.BuiltinNoneProfile(), nil
		case permissions.ProfileNetwork:
			return permissions.BuiltinNetworkProfile(), nil
		default:
			// Try to load from file
			return permissions.FromFile(b.config.PermissionProfileNameOrPath)
		}
	}

	// If a profile was not set by name or path, check the image metadata.
	if imageMetadata != nil && imageMetadata.Permissions != nil {

		slog.Debug("Using registry permission profile", "permissions", imageMetadata.Permissions)
		return imageMetadata.Permissions, nil
	}

	// If no metadata is available, use the network permission profile as default.
	slog.Debug("Using default permission profile", "profile", permissions.ProfileNetwork)
	return permissions.BuiltinNetworkProfile(), nil
}

// clonePermissionProfile returns a deep copy that the builder can safely mutate.
func clonePermissionProfile(profile *permissions.Profile) *permissions.Profile {
	if profile == nil {
		return nil
	}

	cloned := *profile
	cloned.Read = slices.Clone(profile.Read)
	cloned.Write = slices.Clone(profile.Write)

	if profile.Network != nil {
		network := *profile.Network
		cloned.Network = &network

		if profile.Network.Outbound != nil {
			outbound := *profile.Network.Outbound
			outbound.AllowHost = slices.Clone(profile.Network.Outbound.AllowHost)
			outbound.AllowPort = slices.Clone(profile.Network.Outbound.AllowPort)
			network.Outbound = &outbound
		}

		if profile.Network.Inbound != nil {
			inbound := *profile.Network.Inbound
			inbound.AllowHost = slices.Clone(profile.Network.Inbound.AllowHost)
			network.Inbound = &inbound
		}
	}

	return &cloned
}

// processVolumeMounts processes volume mounts and adds them to the permission profile
func (b *runConfigBuilder) processVolumeMounts() error {

	// Skip if no volumes to process
	if len(b.config.Volumes) == 0 {
		return nil
	}

	// Ensure permission profile is loaded
	if b.config.PermissionProfile == nil {
		return fmt.Errorf("permission profile is required when using volume mounts")
	}

	// Create a map of existing mount targets for quick lookup
	existingMounts := make(map[string]string)

	// Add existing read mounts to the map
	for _, m := range b.config.PermissionProfile.Read {
		source, target, _ := m.Parse()
		existingMounts[target] = source
	}

	// Add existing write mounts to the map
	for _, m := range b.config.PermissionProfile.Write {
		source, target, _ := m.Parse()
		existingMounts[target] = source
	}

	// Process each volume mount
	for _, volume := range b.config.Volumes {
		// Parse read-only flag
		readOnly := strings.HasSuffix(volume, ":ro")
		volumeSpec := volume
		if readOnly {
			volumeSpec = strings.TrimSuffix(volume, ":ro")
		}

		// Create and parse mount declaration
		mount := permissions.MountDeclaration(volumeSpec)
		source, target, err := mount.Parse()
		if err != nil {
			return fmt.Errorf("invalid volume format: %s (%w)", volume, err)
		}

		// Validate source path exists on the host (CLI context only)
		if b.buildContext == BuildContextCLI {
			absSource := source
			if !filepath.IsAbs(source) {
				cwd, err := os.Getwd()
				if err != nil {
					return fmt.Errorf("failed to resolve relative volume path %s: %w", source, err)
				}
				absSource = filepath.Join(cwd, source)
			}
			if _, err := os.Stat(absSource); err != nil {
				if errors.Is(err, os.ErrNotExist) {
					return fmt.Errorf("volume source path does not exist: %s", absSource)
				}
				return fmt.Errorf("failed to access volume source path %s: %w", absSource, err)
			}
		}

		// Check for duplicate mount target
		if existingSource, isDuplicate := existingMounts[target]; isDuplicate {
			slog.Warn("Skipping duplicate mount target", "target", target, "existing_source", existingSource)
			continue
		}

		// Add the mount to the appropriate permission list
		if readOnly {
			b.config.PermissionProfile.Read = append(b.config.PermissionProfile.Read, mount)
		} else {
			b.config.PermissionProfile.Write = append(b.config.PermissionProfile.Write, mount)
		}

		// Add to the map of existing mounts
		existingMounts[target] = source

		slog.Debug("Adding volume mount", "source", source, "target", target,
			"mode", map[bool]string{true: "read-only", false: "read-write"}[readOnly])
	}

	return nil
}

// BuildForOperator creates a RunConfig for operator use, using the same validation as CLI
func (b *runConfigBuilder) BuildForOperator() (*RunConfig, error) {
	if b.buildContext != BuildContextOperator {
		return nil, fmt.Errorf("BuildForOperator can only be used with BuildContextOperator")
	}

	// Set build context on the config to control validation behavior
	b.config.buildContext = BuildContextOperator

	// Use the same validation logic as CLI, but without image metadata (pass nil)
	if err := b.validateConfig(nil); err != nil {
		return nil, fmt.Errorf("failed to validate run config: %w", err)
	}

	// Set schema version
	b.config.SchemaVersion = CurrentSchemaVersion

	return b.config, nil
}

// WithEnvVars sets environment variables from a map
func (b *runConfigBuilder) WithEnvVars(envVars map[string]string) *runConfigBuilder {
	if b.config.EnvVars == nil {
		b.config.EnvVars = make(map[string]string)
	}
	for key, value := range envVars {
		b.config.EnvVars[key] = value
	}
	return b
}

// WithEnvFile adds environment variables from a single file
func WithEnvFile(filePath string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if _, err := b.config.WithEnvFile(filePath); err != nil {
			return err
		}
		return nil
	}
}

// WithEnvFilesFromDirectory adds environment variables from all files in a directory
func WithEnvFilesFromDirectory(dirPath string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if _, err := b.config.WithEnvFilesFromDirectory(dirPath); err != nil {
			return err
		}
		return nil
	}
}

// WithHeaderForward adds plaintext header forward entries for remote MCP servers.
// The headers parameter contains literal header values (non-sensitive, stored as-is in RunConfig).
// Multiple calls are additive; later values for the same header name overwrite earlier ones.
func WithHeaderForward(headers map[string]string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if len(headers) == 0 {
			return nil
		}
		hf := b.ensureHeaderForward()
		if hf.AddPlaintextHeaders == nil {
			hf.AddPlaintextHeaders = make(map[string]string, len(headers))
		}
		maps.Copy(hf.AddPlaintextHeaders, headers)
		return nil
	}
}

// WithHeaderForwardSecrets adds secret-backed header forward entries for remote MCP servers.
// The headers parameter maps header names to secret names in the secrets manager.
// Secret values are resolved at runtime via WithSecrets() and never persisted to disk.
// Multiple calls are additive; later values for the same header name overwrite earlier ones.
func WithHeaderForwardSecrets(headers map[string]string) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		if len(headers) == 0 {
			return nil
		}
		hf := b.ensureHeaderForward()
		if hf.AddHeadersFromSecret == nil {
			hf.AddHeadersFromSecret = make(map[string]string, len(headers))
		}
		maps.Copy(hf.AddHeadersFromSecret, headers)
		return nil
	}
}

func (b *runConfigBuilder) ensureHeaderForward() *HeaderForwardConfig {
	if b.config.HeaderForward == nil {
		b.config.HeaderForward = &HeaderForwardConfig{}
	}
	return b.config.HeaderForward
}

// WithEmbeddedAuthServerConfig sets the embedded auth server configuration.
// The config is a RunConfig with file paths and env var names for secrets.
func WithEmbeddedAuthServerConfig(config *authserver.RunConfig) RunConfigBuilderOption {
	return func(b *runConfigBuilder) error {
		b.config.EmbeddedAuthServerConfig = config
		return nil
	}
}
