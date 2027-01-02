// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/spf13/cobra"

	regtypes "github.com/stacklok/toolhive-core/registry/types"
	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/remote"
	authsecrets "github.com/stacklok/toolhive/pkg/auth/secrets"
	"github.com/stacklok/toolhive/pkg/authz"
	"github.com/stacklok/toolhive/pkg/cli"
	cfg "github.com/stacklok/toolhive/pkg/config"
	"github.com/stacklok/toolhive/pkg/container"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/container/templates"
	"github.com/stacklok/toolhive/pkg/environment"
	"github.com/stacklok/toolhive/pkg/ignore"
	"github.com/stacklok/toolhive/pkg/mcp/instructions"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/process"
	"github.com/stacklok/toolhive/pkg/runner"
	"github.com/stacklok/toolhive/pkg/runner/retriever"
	"github.com/stacklok/toolhive/pkg/secrets"
	"github.com/stacklok/toolhive/pkg/telemetry"
	"github.com/stacklok/toolhive/pkg/transport"
	"github.com/stacklok/toolhive/pkg/transport/types"
	"github.com/stacklok/toolhive/pkg/webhook"
)

const (
	defaultTransportType = "streamable-http"
)

// RunFlags holds the configuration for running MCP servers
type RunFlags struct {
	// Transport and proxy settings
	Transport  string
	ProxyMode  string
	Host       string
	ProxyPort  int
	TargetPort int
	TargetHost string
	Publish    []string

	// Server configuration
	Name              string
	Group             string
	PermissionProfile string
	Env               []string
	Volumes           []string
	Secrets           []string

	// Remote MCP server support
	RemoteURL string

	// Stateless indicates the server is stateless (POST-only, no SSE)
	Stateless bool

	// Security and audit
	AuthzConfig string
	AuditConfig string
	EnableAudit bool
	K8sPodPatch string

	// Image verification
	CACertPath  string
	VerifyImage string

	// OIDC configuration
	ThvCABundle        string
	JWKSAuthTokenFile  string
	JWKSAllowPrivateIP bool
	InsecureAllowHTTP  bool

	// OAuth discovery configuration
	ResourceURL string

	// Telemetry configuration
	OtelEndpoint                    string
	OtelServiceName                 string
	OtelTracingEnabled              bool
	OtelMetricsEnabled              bool
	OtelSamplingRate                float64
	OtelHeaders                     []string
	OtelInsecure                    bool
	OtelEnablePrometheusMetricsPath bool
	// OtelMetricsOnTransportPort is bound by cobra as a plain bool. Use
	// resolveMetricsOnTransportPort to read it: an unset flag must stay unset rather
	// than resolving to false, so the eventual default change reaches workloads that
	// never expressed a preference.
	OtelMetricsOnTransportPort bool
	// metricsOnTransportPort is the tri-state resolved from the flag above. Not a
	// cobra binding: it is set by resolveMetricsOnTransportPort, which needs the
	// command to tell "unset" from "explicitly false".
	metricsOnTransportPort   *bool
	OtelEnvironmentVariables []string // renamed binding to otel-env-vars
	OtelCustomAttributes     string   // Custom attributes in key=value format
	OtelUseLegacyAttributes  bool     // Emit legacy attribute names alongside new ones
	// OtelSampleUnsampledParents samples requests under an unsampled remote parent at the sampling rate
	OtelSampleUnsampledParents bool
	// OtelOmitToolCallContent leaves tool-call arguments and backend error messages off spans
	OtelOmitToolCallContent bool

	// Network isolation
	IsolateNetwork     bool
	AllowDockerGateway bool

	// Container hardening
	ReadOnlyRootfs bool

	// Proxy headers
	TrustProxyHeaders bool

	// StrictProtocolValidation enables strict MCP-Protocol-Version validation
	// on the streamable HTTP proxy.
	StrictProtocolValidation bool

	// Endpoint prefix for SSE endpoint URLs
	EndpointPrefix string

	// SessionTTL is the session inactivity timeout. Zero uses the transport default.
	SessionTTL time.Duration

	// MaxRequestBodySize is the maximum inbound request body size in bytes. Zero uses the default.
	MaxRequestBodySize int64

	// ProxyReadTimeout bounds reading a full request on the proxy. Zero uses the default.
	ProxyReadTimeout time.Duration

	// Network mode
	Network string

	// Labels
	Labels []string

	// Execution mode
	Foreground bool

	// Tools filter
	ToolsFilter []string
	// Tools override file
	ToolsOverride string

	// Instructions file and how its text combines with the server's instructions
	InstructionsFile string
	InstructionsMode string

	// Configuration import
	FromConfig string

	// Environment file processing
	EnvFile    string
	EnvFileDir string

	// Ignore functionality
	IgnoreGlobally bool
	PrintOverlays  bool

	// Remote authentication
	RemoteAuthFlags RemoteAuthFlags
	OAuthParams     map[string]string

	// Remote header forwarding
	RemoteForwardHeaders       []string
	RemoteForwardHeadersSecret []string

	// AllowedOrigins is the HTTP Origin-header allowlist for DNS-rebinding protection
	// (MCP 2025-11-25 §"Security Warning"). Empty with a loopback host auto-derives
	// loopback-only defaults; empty with a non-loopback host disables the check
	// (operator must supply explicit origins for public bind).
	AllowedOrigins []string

	// Runtime configuration
	RuntimeImage       string
	RuntimeAddPackages []string
	BuildWith          []string

	// WebhookConfigs is a list of paths to webhook configuration files.
	// Each file may define validating and/or mutating webhooks.
	WebhookConfigs []string
}

// AddRunFlags adds all the run flags to a command
func AddRunFlags(cmd *cobra.Command, config *RunFlags) {
	cmd.Flags().StringVar(&config.Transport, "transport", "",
		"Transport mode (sse, streamable-http or stdio); defaults to the registry's transport, "+
			"else stdio for uvx:// packages (unless --target-port or --stateless is set), else streamable-http")
	cmd.Flags().StringVar(&config.ProxyMode,
		"proxy-mode",
		"streamable-http",
		"Proxy mode for stdio (streamable-http or sse (deprecated, will be removed))")
	cmd.Flags().StringVar(&config.Name, "name", "", "Name of the MCP server (default to auto-generated from image)")
	cmd.Flags().StringVar(&config.Group, "group", "default", "Name of the group this workload should belong to")
	cmd.Flags().StringVar(&config.Host, "host", transport.LocalhostIPv4, "Host for the HTTP proxy to listen on (IP or hostname)")
	cmd.Flags().StringArrayVar(&config.AllowedOrigins, "allowed-origins", nil,
		"Exact-match allowlist for the HTTP Origin header (repeatable). Recommended when binding publicly; "+
			"loopback binds derive a default allowlist automatically, non-loopback binds log a warning when "+
			"no value is supplied. Example: https://my-mcp.example.com")
	cmd.Flags().IntVar(&config.ProxyPort, "proxy-port", 0, "Port for the HTTP proxy to listen on (host port)")
	cmd.Flags().IntVar(&config.TargetPort, "target-port", 0,
		"Port for the container to expose (only applicable to SSE or Streamable HTTP transport)")
	cmd.Flags().StringVar(
		&config.TargetHost,
		"target-host",
		transport.LocalhostIPv4,
		"Host to forward traffic to (only applicable to SSE or Streamable HTTP transport)")
	cmd.Flags().StringArrayVarP(&config.Publish, "publish", "p", []string{},
		"Publish a container's port(s) to the host (format: hostPort:containerPort)")
	cmd.Flags().StringVar(
		&config.PermissionProfile,
		"permission-profile",
		"",
		"Permission profile to use (none, network, or path to JSON file) (default is to use the permission profile from "+
			"the registry or \"network\" if not part of the registry)",
	)
	cmd.Flags().StringArrayVarP(
		&config.Env,
		"env",
		"e",
		[]string{},
		"Environment variables to pass to the MCP server (format: KEY=VALUE)",
	)
	cmd.Flags().StringArrayVarP(
		&config.Volumes,
		"volume",
		"v",
		[]string{},
		"Mount a volume into the container (format: host-path:container-path[:ro])",
	)
	cmd.Flags().StringArrayVar(
		&config.Secrets,
		"secret",
		[]string{},
		"Specify a secret to be fetched from the secrets manager and set as an environment variable (format: NAME,target=TARGET)",
	)
	cmd.Flags().StringVar(&config.AuthzConfig, "authz-config", "", "Path to the authorization configuration file")
	cmd.Flags().StringVar(&config.AuditConfig, "audit-config", "", "Path to the audit configuration file")
	cmd.Flags().BoolVar(&config.EnableAudit, "enable-audit", false, "Enable audit logging with default configuration "+
		"(default false)")
	cmd.Flags().StringVar(&config.K8sPodPatch, "k8s-pod-patch", "",
		"JSON string to patch the Kubernetes pod template (only applicable when using Kubernetes runtime)")
	cmd.Flags().StringVar(&config.CACertPath, "ca-cert", "", "Path to a custom CA certificate file to use for container builds")
	cmd.Flags().StringVar(&config.RuntimeImage, "runtime-image", "",
		"Override the default base image for protocol schemes (e.g., golang:1.24-alpine, node:20-alpine, python:3.11-slim)")
	cmd.Flags().StringArrayVar(&config.RuntimeAddPackages, "runtime-add-package", []string{},
		"Add additional packages to install in the builder and runtime stages (can be repeated)")
	cmd.Flags().StringArrayVar(&config.BuildWith, "build-with", []string{},
		"Build-time dependency constraint for protocol scheme builds, interpreted per package ecosystem "+
			"(uvx://: PEP 508 specifier passed to 'uv tool install --with', e.g. --build-with 'mcp<2'); "+
			"errors on ecosystems without constraint support (can be specified multiple times)")
	cmd.Flags().StringVar(&config.VerifyImage, "image-verification", retriever.VerifyImageWarn,
		fmt.Sprintf("Set image verification mode (%s, %s, %s)",
			retriever.VerifyImageWarn, retriever.VerifyImageEnabled, retriever.VerifyImageDisabled))
	cmd.Flags().StringVar(&config.ThvCABundle, "thv-ca-bundle", "",
		"Path to CA certificate bundle for ToolHive HTTP operations (JWKS, OIDC discovery, etc.)")
	cmd.Flags().StringVar(&config.JWKSAuthTokenFile, "jwks-auth-token-file", "",
		"Path to file containing bearer token for authenticating JWKS/OIDC requests")
	cmd.Flags().BoolVar(&config.JWKSAllowPrivateIP, "jwks-allow-private-ip", false,
		"Allow JWKS/OIDC endpoints on private IP addresses (use with caution) (default false)")
	cmd.Flags().BoolVar(&config.InsecureAllowHTTP, "oidc-insecure-allow-http", false,
		"Allow HTTP (non-HTTPS) OIDC issuers for local development/testing (WARNING: Insecure!) (default false)")

	// Remote authentication flags
	AddRemoteAuthFlags(cmd, &config.RemoteAuthFlags)

	// Remote header forwarding flags
	// Using StringArrayVar (not StringSliceVar) to avoid comma-splitting in header values
	cmd.Flags().StringArrayVar(&config.RemoteForwardHeaders, "remote-forward-headers", []string{},
		"Headers to inject into requests to remote MCP server (format: Name=Value, can be repeated)")
	cmd.Flags().StringArrayVar(&config.RemoteForwardHeadersSecret, "remote-forward-headers-secret", []string{},
		"Headers with secret values from ToolHive secrets manager (format: Name=secret-name, can be repeated)")

	// OAuth discovery configuration
	cmd.Flags().StringVar(&config.ResourceURL, "resource-url", "",
		"Explicit resource URL for OAuth discovery endpoint (RFC 9728); also enables sending the remote server URL as the "+
			"OAuth resource indicator (RFC 8707)")

	// OpenTelemetry flags updated per origin/main
	cmd.Flags().StringVar(&config.OtelEndpoint, "otel-endpoint", "",
		"OpenTelemetry OTLP endpoint URL (e.g., https://api.honeycomb.io)")
	cmd.Flags().StringVar(&config.OtelServiceName, "otel-service-name", "",
		"OpenTelemetry service name (defaults to thv-<workload-name>)")
	cmd.Flags().BoolVar(&config.OtelTracingEnabled, "otel-tracing-enabled", true,
		"Enable distributed tracing (when OTLP endpoint is configured)")
	cmd.Flags().BoolVar(&config.OtelMetricsEnabled, "otel-metrics-enabled", true,
		"Enable OTLP metrics export (when OTLP endpoint is configured)")
	cmd.Flags().Float64Var(&config.OtelSamplingRate, "otel-sampling-rate", 0.1, "OpenTelemetry trace sampling rate (0.0-1.0)")
	cmd.Flags().StringArrayVar(&config.OtelHeaders, "otel-headers", nil,
		"OpenTelemetry OTLP headers in key=value format (e.g., x-honeycomb-team=your-api-key)")
	cmd.Flags().BoolVar(&config.OtelInsecure, "otel-insecure", false,
		"Connect to the OpenTelemetry endpoint using HTTP instead of HTTPS (default false)")
	cmd.Flags().BoolVar(&config.OtelMetricsOnTransportPort, "otel-metrics-on-transport-port",
		telemetry.DefaultMetricsOnTransportPort,
		"Also serve Prometheus /metrics on the transport port, alongside the diagnostics port. "+
			"Deprecated: this is a migration aid and the default will become false; "+
			"see https://github.com/stacklok/toolhive/issues/6384 for the timeline. "+
			"Move scrapers to the diagnostics port and set this to false to verify.")
	cmd.Flags().BoolVar(&config.OtelEnablePrometheusMetricsPath, "otel-enable-prometheus-metrics-path", false,
		"Enable Prometheus-style /metrics endpoint on a dedicated diagnostics port (default false)")
	cmd.Flags().StringArrayVar(&config.OtelEnvironmentVariables, "otel-env-vars", nil,
		"Environment variable names to include in OpenTelemetry spans (comma-separated: ENV1,ENV2)")
	cmd.Flags().StringVar(&config.OtelCustomAttributes, "otel-custom-attributes", "",
		"Custom resource attributes for OpenTelemetry in key=value format (e.g., server_type=prod,region=us-east-1,team=platform)")
	cmd.Flags().BoolVar(&config.OtelUseLegacyAttributes, "otel-use-legacy-attributes", true,
		"Emit legacy attribute names alongside new OTEL semantic convention names (default true)")
	cmd.Flags().BoolVar(&config.OtelSampleUnsampledParents, "otel-sample-unsampled-parents", false,
		"Sample requests whose incoming trace context is marked as not sampled at --otel-sampling-rate "+
			"instead of recording no span for them")
	cmd.Flags().BoolVar(&config.OtelOmitToolCallContent, "otel-omit-tool-call-content", false,
		"Leave tool-call arguments and backend error messages off spans")

	cmd.Flags().BoolVar(&config.IsolateNetwork, "isolate-network", true,
		"Isolate the container network from the host. Use --isolate-network=false to opt out. "+
			"Not enforced with --network host or --network none (isolation requires bridge networking). "+
			"On Apple container (macOS 26+), internal vmnet networks use hostOnly mode: direct internet egress "+
			"and host loopback (127.0.0.1) listeners are blocked, but host services listening on any "+
			"non-loopback address (0.0.0.0, a LAN or VPN IP) remain directly reachable without going through the proxy.")
	cmd.Flags().BoolVar(&config.ReadOnlyRootfs, "read-only-rootfs", false,
		"Mount the MCP server container's root filesystem as read-only (Docker/Podman/Apple container). "+
			"/tmp, /var/tmp and /run get a 64 MiB noexec tmpfs unless a volume already targets them "+
			"(on Apple container 1.0-1.2, default tmpfs options apply); "+
			"servers that write anywhere else outside their mounted volumes will fail.")
	cmd.Flags().BoolVar(&config.AllowDockerGateway, "allow-docker-gateway", false,
		"Allow outbound connections to Docker/Podman host addresses (all daemon bridge gateways, runtime host-alias IPs, "+
			"host.docker.internal, gateway.docker.internal, and host.containers.internal), and stop refusing the host's own "+
			"interface addresses, which the permission profile then decides about. "+
			"Only applies when --isolate-network is set. "+
			"Addresses are snapshotted at deployment; redeploy after runtime network changes. "+
			"These are blocked by default even when insecure_allow_all is enabled. "+
			"Gateway access is port-independent: it ignores the permission profile's allowed ports, so once enabled the "+
			"gateway is reachable on any port. Also lets a profile that allows any host (insecure_allow_all, or allow_port "+
			"without allow_host), and hosts matched by a wildcard allow_host entry, reach other containers on the "+
			"runtime's bridge networks. Loopback, link-local and cloud metadata addresses stay refused for those. "+
			"On the default Squid egress proxy a host whose DNS answers change quickly can get past these refusals; "+
			"set TOOLHIVE_NETWORK_PROXY=envoy where that matters.")
	cmd.Flags().BoolVar(&config.TrustProxyHeaders, "trust-proxy-headers", false,
		"Trust X-Forwarded-* headers from reverse proxies (X-Forwarded-Proto, X-Forwarded-Host, X-Forwarded-Port, X-Forwarded-Prefix) "+
			"(default false)")
	cmd.Flags().BoolVar(&config.StrictProtocolValidation, "strict-protocol-validation", false,
		"Reject client requests whose MCP-Protocol-Version header is an unknown/unsupported MCP revision with HTTP 400 "+
			"(streamable-HTTP proxy only; an absent header is accepted). Off by default: any version is accepted.")
	cmd.Flags().BoolVar(&config.Stateless, "stateless", false,
		"Declare the server as stateless (POST-only, no SSE). "+
			"Use for MCP servers implementing streamable-HTTP stateless mode.")
	cmd.Flags().DurationVar(&config.SessionTTL, "session-ttl", 0,
		"Session inactivity timeout (e.g., 30m, 2h); zero uses the default (2h)")
	cmd.Flags().Int64Var(&config.MaxRequestBodySize, "max-request-body-size", 0,
		"Maximum inbound request body size in bytes; zero uses the default (8 MiB)")
	cmd.Flags().DurationVar(&config.ProxyReadTimeout, "proxy-read-timeout", 0,
		"Maximum time to read a full request on the proxy (e.g., 30s, 1m); zero uses the default (30s)")
	cmd.Flags().StringVar(&config.EndpointPrefix, "endpoint-prefix", "",
		"Path prefix to prepend to SSE endpoint URLs (e.g., /playwright)")
	cmd.Flags().StringVar(&config.Network, "network", "",
		"Connect the container to a network (e.g., 'host' for host networking). "+
			"Note: 'host' and 'none' cannot enforce network isolation, so isolation is dropped for those modes.")
	cmd.Flags().StringArrayVarP(&config.Labels, "label", "l", []string{}, "Set labels on the container (format: key=value)")
	cmd.Flags().BoolVarP(&config.Foreground, "foreground", "f", false, "Run in foreground mode (block until container exits) "+
		"(default false)")
	cmd.Flags().StringArrayVar(
		&config.ToolsFilter,
		"tools",
		nil,
		"Filter MCP server tools (comma-separated list of tool names)",
	)
	cmd.Flags().StringVar(
		&config.ToolsOverride,
		"tools-override",
		"",
		"Path to a JSON file containing overrides for MCP server tools names and descriptions",
	)
	cmd.Flags().StringVar(&config.InstructionsFile, "instructions-file", "",
		"Path to a text file whose content is added to the instructions the MCP server returns to clients")
	cmd.Flags().StringVar(&config.InstructionsMode, "instructions-mode", "",
		"How the --instructions-file text combines with the server's instructions: "+
			"replace, append, or prepend (default append)")
	cmd.Flags().StringVar(&config.FromConfig, "from-config", "", "Load configuration from exported file")

	// Environment file processing flags
	cmd.Flags().StringVar(&config.EnvFile, "env-file", "", "Load environment variables from a single file")
	cmd.Flags().StringVar(&config.EnvFileDir, "env-file-dir", "", "Load environment variables from all files in a directory")

	// Webhook configuration flags
	cmd.Flags().StringArrayVar(&config.WebhookConfigs, "webhook-config", nil,
		"Path to webhook configuration file (can be specified multiple times to merge configs)")

	// Ignore functionality flags
	cmd.Flags().BoolVar(&config.IgnoreGlobally, "ignore-globally", true,
		"Load global ignore patterns from ~/.config/toolhive/thvignore")
	cmd.Flags().BoolVar(&config.PrintOverlays, "print-resolved-overlays", false,
		"Debug: show resolved container paths for tmpfs overlays (default false)")
}

// BuildRunnerConfig creates a runner.RunConfig from the configuration
func BuildRunnerConfig(
	ctx context.Context,
	runFlags *RunFlags,
	serverOrImage string,
	cmdArgs []string,
	debugMode bool,
	cmd *cobra.Command,
	groupName string,
) (*runner.RunConfig, error) {
	// Validate and setup basic configuration
	validatedHost, err := ValidateAndNormaliseHostFlag(runFlags.Host)
	if err != nil {
		return nil, fmt.Errorf("invalid host: %s", runFlags.Host)
	}

	// Validate endpoint prefix
	if runFlags.EndpointPrefix != "" && !strings.HasPrefix(runFlags.EndpointPrefix, "/") {
		return nil, fmt.Errorf("endpoint-prefix must start with '/' when provided, got: %s", runFlags.EndpointPrefix)
	}

	// Setup OIDC configuration
	oidcConfig, err := setupOIDCConfiguration(cmd, runFlags)
	if err != nil {
		return nil, err
	}

	// Load application config once for the entire build.
	configProvider := cfg.NewProvider()
	appConfig, err := configProvider.LoadOrCreateConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load application config: %w", err)
	}

	// Setup telemetry configuration
	telemetryConfig := setupTelemetryConfiguration(cmd, runFlags, appConfig)
	runFlags.metricsOnTransportPort = resolveMetricsOnTransportPort(cmd, runFlags)

	// Setup runtime and validation
	rt, envVarValidator, err := setupRuntimeAndValidation(ctx, configProvider)
	if err != nil {
		return nil, err
	}

	// Whether --isolate-network was explicitly passed (vs. defaulted). This
	// controls whether an incompatible network mode fails fast or degrades.
	isolateExplicit := cmd.Flags().Changed("isolate-network")

	if runFlags.RemoteURL != "" {
		slog.Debug(fmt.Sprintf("Attempting to run remote MCP server: %s", runFlags.RemoteURL))
		return buildRunnerConfig(ctx, runFlags, cmdArgs, debugMode, validatedHost, rt, runFlags.RemoteURL, serverOrImage,
			nil, nil, envVarValidator, oidcConfig, telemetryConfig, appConfig,
			runner.WithNetworkIsolationExplicit(isolateExplicit))
	}

	// Resolve image from registry without pulling (fast registry lookup only).
	imageURL, serverMetadata, err := handleImageResolution(ctx, serverOrImage, runFlags, groupName)
	if err != nil {
		return nil, err
	}

	// Validate and setup proxy mode
	if err := validateAndSetupProxyMode(runFlags); err != nil {
		return nil, err
	}

	// Parse environment variables
	envVars, err := environment.ParseEnvironmentVariables(runFlags.Env)
	if err != nil {
		return nil, fmt.Errorf("failed to parse environment variables: %w", err)
	}

	// Resolve registry source URLs and server name when the server was discovered via registry lookup.
	regAPIURL, regURL := runner.ResolveRegistrySourceURLs(serverMetadata, appConfig)
	regServerName := runner.ResolveRegistryServerName(serverMetadata)

	// Build the runner config
	runConfig, err := buildRunnerConfig(ctx, runFlags, cmdArgs, debugMode, validatedHost, rt, imageURL, serverOrImage,
		serverMetadata, envVars, envVarValidator, oidcConfig, telemetryConfig, appConfig,
		runner.WithRegistrySourceURLs(regAPIURL, regURL),
		runner.WithRegistryServerName(regServerName),
		runner.WithNetworkIsolationExplicit(isolateExplicit))
	if err != nil {
		return nil, err
	}

	// Enforce policy gate and pull image before returning. The policy check
	// runs before the pull so that a rejected server fails fast.
	if err := retriever.EnforcePolicyAndPullImage(
		ctx, runConfig, serverMetadata, imageURL, retriever.PullMCPServerImage, 0,
		runner.IsImageProtocolScheme(serverOrImage),
	); err != nil {
		return nil, err
	}

	return runConfig, nil
}

// setupOIDCConfiguration sets up OIDC configuration and validates URLs
func setupOIDCConfiguration(cmd *cobra.Command, runFlags *RunFlags) (*auth.TokenValidatorConfig, error) {
	oidcIssuer, oidcAudience, oidcJwksURL, oidcIntrospectionURL, oidcClientID, oidcClientSecret, oidcScopes := getOidcFromFlags(cmd)

	if oidcJwksURL != "" {
		if err := networking.ValidateEndpointURL(oidcJwksURL); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", oidcJwksURL, err)
		}
	}
	if oidcIntrospectionURL != "" {
		if err := networking.ValidateEndpointURL(oidcIntrospectionURL); err != nil {
			return nil, fmt.Errorf("invalid %s: %w", oidcIntrospectionURL, err)
		}
	}

	return createOIDCConfig(oidcIssuer, oidcAudience, oidcJwksURL, oidcIntrospectionURL,
		oidcClientID, oidcClientSecret, runFlags.ResourceURL, runFlags.ThvCABundle, runFlags.JWKSAuthTokenFile,
		runFlags.JWKSAllowPrivateIP, runFlags.InsecureAllowHTTP, oidcScopes), nil
}

// resolveMetricsOnTransportPort turns the bound bool into a tri-state. Only an
// explicitly-passed flag becomes a value; otherwise nil, so the workload follows
// whatever telemetry.DefaultMetricsOnTransportPort is at startup — including after
// that default changes.
func resolveMetricsOnTransportPort(cmd *cobra.Command, runFlags *RunFlags) *bool {
	if !cmd.Flags().Changed("otel-metrics-on-transport-port") {
		return nil
	}
	v := runFlags.OtelMetricsOnTransportPort
	return &v
}

// setupTelemetryConfiguration sets up telemetry configuration with config fallbacks
func setupTelemetryConfiguration(cmd *cobra.Command, runFlags *RunFlags, appConfig *cfg.Config) *telemetry.Config {
	finalTelemetry := getTelemetryFromFlags(
		cmd, appConfig, runFlags.OtelEndpoint,
		runFlags.OtelSamplingRate, runFlags.OtelEnvironmentVariables, runFlags.OtelInsecure,
		runFlags.OtelEnablePrometheusMetricsPath, runFlags.OtelUseLegacyAttributes,
		runFlags.OtelTracingEnabled, runFlags.OtelMetricsEnabled)

	telemetryConfig := createTelemetryConfig(finalTelemetry.OtelEndpoint, finalTelemetry.OtelEnablePrometheusMetricsPath,
		runFlags.OtelServiceName, finalTelemetry.OtelTracingEnabled, finalTelemetry.OtelMetricsEnabled,
		finalTelemetry.OtelSamplingRate, runFlags.OtelHeaders, finalTelemetry.OtelInsecure,
		finalTelemetry.OtelEnvironmentVariables, runFlags.OtelCustomAttributes,
		finalTelemetry.OtelUseLegacyAttributes)
	if telemetryConfig != nil {
		// WithMiddlewareFromFlags serializes this config into the telemetry
		// middleware parameters, which the proxy builds its provider from.
		telemetryConfig.SampleUnsampledParents = runFlags.OtelSampleUnsampledParents
		telemetryConfig.OmitToolCallContent = runFlags.OtelOmitToolCallContent
	}
	return telemetryConfig
}

// setupRuntimeAndValidation creates container runtime and selects environment variable validator.
// The provided configProvider is reused so the factory-registered provider is not bypassed.
func setupRuntimeAndValidation(
	ctx context.Context, configProvider cfg.Provider,
) (runtime.Deployer, runner.EnvVarValidator, error) {
	rt, err := container.NewFactory().Create(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to create container runtime: %w", err)
	}

	var envVarValidator runner.EnvVarValidator
	if process.IsDetached() || runtime.IsKubernetesRuntime() {
		envVarValidator = &runner.DetachedEnvVarValidator{}
	} else {
		envVarValidator = runner.NewCLIEnvVarValidator(configProvider)
	}

	return rt, envVarValidator, nil
}

// handleImageResolution resolves the image from the registry without pulling it.
// The actual image pull is deferred so that a policy check can run first.
func handleImageResolution(
	ctx context.Context,
	serverOrImage string,
	runFlags *RunFlags,
	groupName string,
) (
	string,
	regtypes.ServerMetadata,
	error,
) {

	// Build runtime config override from flags (if any).
	// Validation here is intentionally duplicated with configureRuntimeOptions
	// so that invalid input is caught early before registry lookups.
	var runtimeOverride *templates.RuntimeConfig
	if runFlags.RuntimeImage != "" || len(runFlags.RuntimeAddPackages) > 0 || len(runFlags.BuildWith) > 0 {
		runtimeOverride = &templates.RuntimeConfig{
			BuilderImage:       runFlags.RuntimeImage,
			AdditionalPackages: runFlags.RuntimeAddPackages,
			BuildWith:          runFlags.BuildWith,
		}
		if err := runtimeOverride.Validate(); err != nil {
			return "", nil, fmt.Errorf("invalid runtime configuration: %w", err)
		}
	}

	// Resolve server from registry (container or remote) without pulling the image.
	imageURL, serverMetadata, err := retriever.ResolveMCPServer(
		ctx, serverOrImage, runFlags.CACertPath, runFlags.VerifyImage, groupName, runtimeOverride)
	if err != nil {
		return "", nil, fmt.Errorf("failed to find or create the MCP server %s: %w", serverOrImage, err)
	}

	// Check if we have a remote server
	if serverMetadata != nil && serverMetadata.IsRemote() {
		return imageURL, serverMetadata, nil
	}

	// Only return server metadata if we are not running in Kubernetes mode.
	// This split will go away if we implement a separate command or binary
	// for running MCP servers in Kubernetes.
	if !runtime.IsKubernetesRuntime() {
		if serverMetadata != nil {
			return imageURL, serverMetadata, nil
		}
	}
	return imageURL, nil, nil
}

// validateAndSetupProxyMode validates and sets default proxy mode if needed
func validateAndSetupProxyMode(runFlags *RunFlags) error {
	if !types.IsValidProxyMode(runFlags.ProxyMode) {
		if runFlags.ProxyMode == "" {
			runFlags.ProxyMode = types.ProxyModeStreamableHTTP.String() // default to streamable-http (SSE is deprecated)
		} else {
			return fmt.Errorf("invalid value for --proxy-mode: %s", runFlags.ProxyMode)
		}
	}
	return nil
}

// resolveTransportType selects the appropriate transport type based on flags and metadata.
// Uses a type assertion with nil check to guard against typed nil pointers wrapped
// in a non-nil interface (e.g., nil *ImageMetadata returned as ServerMetadata).
//
// When neither the flag nor the metadata sets a transport, uvx:// packages default
// to stdio: Python MCP servers run through uvx are almost always stdio servers, and
// the streamable-http default starts their container without stdin, so they exit
// at once and get restarted in a loop. The stdio default is skipped when an
// HTTP-only flag (--target-port, --stateless) says the server speaks HTTP, since
// stdio would silently drop --target-port and fail at startup with --stateless.
func resolveTransportType(runFlags *RunFlags, serverMetadata regtypes.ServerMetadata, serverOrImage string) string {
	if runFlags.Transport != "" {
		return runFlags.Transport
	}
	if imageMetadata, ok := serverMetadata.(*regtypes.ImageMetadata); ok && imageMetadata != nil {
		if t := imageMetadata.GetTransport(); t != "" {
			return t
		}
	}
	if remoteMetadata, ok := serverMetadata.(*regtypes.RemoteServerMetadata); ok && remoteMetadata != nil {
		if t := remoteMetadata.GetTransport(); t != "" {
			return t
		}
	}
	if strings.HasPrefix(serverOrImage, runner.UVXScheme) && !hasHTTPOnlyFlags(runFlags) {
		slog.Warn("no --transport given for a uvx:// package, using stdio; "+
			"pass --transport streamable-http or --transport sse if the server speaks HTTP",
			"package", serverOrImage)
		return types.TransportTypeStdio.String()
	}
	return defaultTransportType
}

// hasHTTPOnlyFlags reports whether the run flags include an option that only
// applies to the SSE or streamable-http transports.
func hasHTTPOnlyFlags(runFlags *RunFlags) bool {
	return runFlags.TargetPort != 0 || runFlags.Stateless
}

// resolveServerName resolves the server name for telemetry from flags or metadata
func resolveServerName(runFlags *RunFlags, serverMetadata regtypes.ServerMetadata) string {
	if runFlags.Name != "" {
		return runFlags.Name
	}
	if imageMetadata, ok := serverMetadata.(*regtypes.ImageMetadata); ok && imageMetadata != nil {
		return imageMetadata.Name
	}
	return ""
}

// loadToolsOverrideConfig loads and parses the tools override configuration file
func loadToolsOverrideConfig(toolsOverridePath string) (map[string]runner.ToolOverride, error) {
	if toolsOverridePath == "" {
		return nil, nil
	}
	loadedToolsOverride, err := cli.LoadToolsOverride(toolsOverridePath)
	if err != nil {
		return nil, fmt.Errorf("failed to load tools override: %w", err)
	}
	return *loadedToolsOverride, nil
}

// loadInstructionsConfig reads the instructions file and pairs its text with
// the mode. It returns nil when no file is given.
func loadInstructionsConfig(path, mode string) (*instructions.Config, error) {
	if path == "" {
		if mode != "" {
			return nil, fmt.Errorf("--instructions-mode requires --instructions-file")
		}
		return nil, nil
	}
	// #nosec G304 -- path is the user-supplied --instructions-file flag
	value, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, fmt.Errorf("failed to read instructions file: %w", err)
	}
	loaded := &instructions.Config{Mode: instructions.Mode(mode), Value: string(value)}
	if err := loaded.Validate(); err != nil {
		return nil, fmt.Errorf("invalid instructions: %w", err)
	}
	return loaded, nil
}

// loadAndMergeWebhookConfigs loads, merges, and validates webhook configuration files.
// Each file may define validating and/or mutating webhooks. Later files override earlier
// ones for webhooks with the same name.
func loadAndMergeWebhookConfigs(paths []string) (*webhook.FileConfig, error) {
	configs := make([]*webhook.FileConfig, 0, len(paths))
	for _, path := range paths {
		config, err := webhook.LoadConfig(path)
		if err != nil {
			return nil, err
		}
		configs = append(configs, config)
	}
	merged := webhook.MergeConfigs(configs...)
	if err := webhook.ValidateConfig(merged); err != nil {
		return nil, fmt.Errorf("invalid webhook configuration: %w", err)
	}
	return merged, nil
}

// configureRemoteHeaderOptions configures header forwarding options for remote servers
func configureRemoteHeaderOptions(runFlags *RunFlags) ([]runner.RunConfigBuilderOption, error) {
	var opts []runner.RunConfigBuilderOption

	if runFlags.RemoteURL == "" {
		return opts, nil
	}

	addHeaders, err := parseHeaderForwardFlags(runFlags.RemoteForwardHeaders)
	if err != nil {
		return nil, fmt.Errorf("failed to parse header forward flags: %w", err)
	}
	if len(addHeaders) > 0 {
		opts = append(opts, runner.WithHeaderForward(addHeaders))
	}

	if len(runFlags.RemoteForwardHeadersSecret) > 0 {
		secretHeaders, err := parseHeaderSecretFlags(runFlags.RemoteForwardHeadersSecret)
		if err != nil {
			return nil, fmt.Errorf("failed to parse header secret flags: %w", err)
		}
		if len(secretHeaders) > 0 {
			opts = append(opts, runner.WithHeaderForwardSecrets(secretHeaders))
		}
	}

	return opts, nil
}

// configureRuntimeOptions configures runtime image and package options.
// It validates the configuration to prevent shell injection when values
// are interpolated into Dockerfile templates.
func configureRuntimeOptions(runFlags *RunFlags) ([]runner.RunConfigBuilderOption, error) {
	if runFlags.RuntimeImage == "" && len(runFlags.RuntimeAddPackages) == 0 && len(runFlags.BuildWith) == 0 {
		return nil, nil
	}

	runtimeConfig := &templates.RuntimeConfig{
		BuilderImage:       runFlags.RuntimeImage,
		AdditionalPackages: runFlags.RuntimeAddPackages,
		BuildWith:          runFlags.BuildWith,
	}
	if err := runtimeConfig.Validate(); err != nil {
		return nil, fmt.Errorf("invalid runtime configuration: %w", err)
	}
	return []runner.RunConfigBuilderOption{runner.WithRuntimeConfig(runtimeConfig)}, nil
}

// buildRunnerConfig creates the final RunnerConfig using the builder pattern
func buildRunnerConfig(
	ctx context.Context,
	runFlags *RunFlags,
	cmdArgs []string,
	debugMode bool,
	validatedHost string,
	rt runtime.Deployer,
	imageURL string,
	serverOrImage string,
	serverMetadata regtypes.ServerMetadata,
	envVars map[string]string,
	envVarValidator runner.EnvVarValidator,
	oidcConfig *auth.TokenValidatorConfig,
	telemetryConfig *telemetry.Config,
	appConfig *cfg.Config,
	extraOpts ...runner.RunConfigBuilderOption,
) (*runner.RunConfig, error) {
	transportType := resolveTransportType(runFlags, serverMetadata, serverOrImage)
	serverName := resolveServerName(runFlags, serverMetadata)

	// Use type assertion with nil check to guard against typed nil pointers
	// wrapped in a non-nil interface (e.g., protocol scheme images).
	var imageMetadata *regtypes.ImageMetadata
	if md, ok := serverMetadata.(*regtypes.ImageMetadata); ok && md != nil {
		imageMetadata = md
	}

	// Extract registry proxy port from remote server metadata when CLI flag is not set
	var registryProxyPort int
	if runFlags.ProxyPort == 0 {
		if remoteMd, ok := serverMetadata.(*regtypes.RemoteServerMetadata); ok && remoteMd != nil {
			registryProxyPort = remoteMd.ProxyPort
		}
	}

	// Build default options
	opts := []runner.RunConfigBuilderOption{
		runner.WithRuntime(rt),
		runner.WithCmdArgs(cmdArgs),
		runner.WithName(runFlags.Name),
		runner.WithImage(imageURL),
		runner.WithRemoteURL(runFlags.RemoteURL),
		runner.WithHost(validatedHost),
		runner.WithTargetHost(runFlags.TargetHost),
		runner.WithDebug(debugMode),
		runner.WithVolumes(runFlags.Volumes),
		runner.WithSecrets(runFlags.Secrets),
		runner.WithAuthzConfigPath(runFlags.AuthzConfig),
		runner.WithAuditConfigPath(runFlags.AuditConfig),
		runner.WithPermissionProfileNameOrPath(runFlags.PermissionProfile),
		runner.WithNetworkIsolation(runFlags.IsolateNetwork),
		runner.WithAllowDockerGateway(runFlags.AllowDockerGateway),
		runner.WithReadOnlyRootfs(runFlags.ReadOnlyRootfs),
		runner.WithTrustProxyHeaders(runFlags.TrustProxyHeaders),
		runner.WithStrictProtocolValidation(runFlags.StrictProtocolValidation),
		runner.WithStateless(runFlags.Stateless),
		runner.WithSessionTTL(runFlags.SessionTTL),
		runner.WithMaxRequestBodySize(runFlags.MaxRequestBodySize),
		runner.WithProxyReadTimeout(runFlags.ProxyReadTimeout),
		runner.WithEndpointPrefix(runFlags.EndpointPrefix),
		runner.WithNetworkMode(runFlags.Network),
		runner.WithK8sPodPatch(runFlags.K8sPodPatch),
		runner.WithProxyMode(types.ProxyMode(runFlags.ProxyMode)),
		runner.WithTransportAndPorts(transportType, runFlags.ProxyPort, runFlags.TargetPort),
		runner.WithAuditEnabled(runFlags.EnableAudit, runFlags.AuditConfig),
		runner.WithLabels(runFlags.Labels),
		runner.WithGroup(runFlags.Group),
		runner.WithIgnoreConfig(&ignore.Config{
			LoadGlobal:    runFlags.IgnoreGlobally,
			PrintOverlays: runFlags.PrintOverlays,
		}),
		runner.WithPublish(runFlags.Publish),
		runner.WithAllowedOrigins(runFlags.AllowedOrigins),
	}
	opts = append(opts, extraOpts...)

	// Load tools override configuration
	toolsOverride, err := loadToolsOverrideConfig(runFlags.ToolsOverride)
	if err != nil {
		return nil, err
	}

	// Load the instructions before the middleware options below, which read them
	instructionsConfig, err := loadInstructionsConfig(runFlags.InstructionsFile, runFlags.InstructionsMode)
	if err != nil {
		return nil, err
	}
	opts = append(opts, runner.WithInstructions(instructionsConfig))

	// Configure remote header forwarding options
	remoteHeaderOpts, err := configureRemoteHeaderOptions(runFlags)
	if err != nil {
		return nil, err
	}
	opts = append(opts, remoteHeaderOpts...)

	// Use registry proxy port for remote servers if CLI flag is not set
	if registryProxyPort > 0 {
		opts = append(opts, runner.WithRegistryProxyPort(registryProxyPort))
	}

	// Configure runtime options
	runtimeOpts, err := configureRuntimeOptions(runFlags)
	if err != nil {
		return nil, err
	}
	opts = append(opts, runtimeOpts...)

	// Load and merge webhook configurations
	if len(runFlags.WebhookConfigs) > 0 {
		whCfg, err := loadAndMergeWebhookConfigs(runFlags.WebhookConfigs)
		if err != nil {
			return nil, err
		}
		opts = append(opts,
			runner.WithValidatingWebhooks(whCfg.Validating),
			runner.WithMutatingWebhooks(whCfg.Mutating),
		)
	}

	// Configure middleware and additional options
	additionalOpts, err := configureMiddlewareAndOptions(runFlags, serverMetadata, toolsOverride, oidcConfig,
		telemetryConfig, serverName, transportType, appConfig)
	if err != nil {
		return nil, err
	}
	opts = append(opts, additionalOpts...)

	return runner.NewRunConfigBuilder(ctx, imageMetadata, envVars, envVarValidator, opts...)
}

// configureMiddlewareAndOptions configures middleware and additional runner options
func configureMiddlewareAndOptions(
	runFlags *RunFlags,
	serverMetadata regtypes.ServerMetadata,
	toolsOverride map[string]runner.ToolOverride,
	oidcConfig *auth.TokenValidatorConfig,
	telemetryConfig *telemetry.Config,
	serverName string,
	transportType string,
	appConfig *cfg.Config,
) ([]runner.RunConfigBuilderOption, error) {
	var opts []runner.RunConfigBuilderOption

	// Resolve the OTel service name from the workload name when not explicitly set
	telemetry.ResolveServiceName(telemetryConfig, serverName)

	// Configure middleware from flags
	tokenExchangeConfig, err := runFlags.RemoteAuthFlags.BuildTokenExchangeConfig()
	if err != nil {
		return nil, fmt.Errorf("invalid token exchange configuration: %w", err)
	}

	// Use computed serverName and transportType for correct telemetry labels
	opts = append(opts, runner.WithToolsOverride(toolsOverride))
	opts = append(
		opts,
		runner.WithMiddlewareFromFlags(
			oidcConfig,
			tokenExchangeConfig,
			runFlags.ToolsFilter,
			toolsOverride,
			telemetryConfig,
			runFlags.AuthzConfig,
			runFlags.EnableAudit,
			runFlags.AuditConfig,
			serverName,
			transportType,
			appConfig.DisableUsageMetrics,
		),
	)

	// Configure remote authentication if applicable
	remoteAuthOpts, err := configureRemoteAuth(runFlags, serverMetadata)
	if err != nil {
		return nil, err
	}
	opts = append(opts, remoteAuthOpts...)

	// Load authz config if path is provided
	if runFlags.AuthzConfig != "" {
		if authzConfigData, err := authz.LoadConfig(runFlags.AuthzConfig); err == nil {
			opts = append(opts, runner.WithAuthzConfig(authzConfigData))
		}
		// Note: Path is already set via WithAuthzConfigPath above
	}

	// Get OIDC and telemetry values for legacy configuration
	oidcIssuer, oidcAudience, oidcJwksURL, oidcIntrospectionURL, oidcClientID, oidcClientSecret,
		oidcScopes := extractOIDCValues(oidcConfig)
	finalOtelEndpoint, finalOtelSamplingRate, finalOtelEnvironmentVariables := extractTelemetryValues(telemetryConfig)

	// Extract resolved tracing/metrics values from the middleware telemetry config.
	// These must match what setupTelemetryConfiguration resolved (with global config
	// fallbacks) rather than the raw runFlags values, which ignore global config.
	// Default to false when telemetryConfig is nil (both signals disabled or no endpoint)
	// rather than falling back to runFlags defaults, which would re-enable signals
	// that the user explicitly disabled via global config.
	var finalTracingEnabled, finalMetricsEnabled bool
	if telemetryConfig != nil {
		finalTracingEnabled = telemetryConfig.TracingEnabled
		finalMetricsEnabled = telemetryConfig.MetricsEnabled
	}

	// Set additional configurations that are still needed in old format for other parts of the system
	opts = append(opts,
		runner.WithOIDCConfig(
			oidcIssuer, oidcAudience, oidcJwksURL, oidcIntrospectionURL, oidcClientID, oidcClientSecret,
			runFlags.ThvCABundle, runFlags.JWKSAuthTokenFile, runFlags.ResourceURL,
			runFlags.JWKSAllowPrivateIP, runFlags.InsecureAllowHTTP, oidcScopes,
		),
		runner.WithTelemetryConfigFromFlags(finalOtelEndpoint, runFlags.OtelEnablePrometheusMetricsPath,
			finalTracingEnabled, finalMetricsEnabled, runFlags.OtelServiceName,
			finalOtelSamplingRate, runFlags.OtelHeaders, runFlags.OtelInsecure, finalOtelEnvironmentVariables,
			runFlags.OtelUseLegacyAttributes,
		),
		// Applied after the telemetry config it records onto.
		runner.WithMetricsOnTransportPort(runFlags.metricsOnTransportPort),
		runner.WithSampleUnsampledParents(runFlags.OtelSampleUnsampledParents),
		runner.WithOmitToolCallContent(runFlags.OtelOmitToolCallContent),
		runner.WithToolsFilter(runFlags.ToolsFilter))

	// Process environment files
	if runFlags.EnvFile != "" {
		opts = append(opts, runner.WithEnvFile(runFlags.EnvFile))
	}
	if runFlags.EnvFileDir != "" {
		opts = append(opts, runner.WithEnvFilesFromDirectory(runFlags.EnvFileDir))
	}

	return opts, nil
}

// configureRemoteAuth configures remote authentication options if applicable
func configureRemoteAuth(runFlags *RunFlags, serverMetadata regtypes.ServerMetadata) ([]runner.RunConfigBuilderOption, error) {
	var opts []runner.RunConfigBuilderOption

	if remoteServerMetadata, ok := serverMetadata.(*regtypes.RemoteServerMetadata); ok && remoteServerMetadata != nil {
		remoteAuthConfig, err := getRemoteAuthFromRemoteServerMetadata(remoteServerMetadata, runFlags)
		if err != nil {
			return nil, err
		}

		// Validate OAuth callback port availability upfront for better user experience
		if err := networking.ValidateCallbackPort(remoteAuthConfig.CallbackPort, remoteAuthConfig.ClientID); err != nil {
			return nil, err
		}

		opts = append(opts, runner.WithRemoteAuth(remoteAuthConfig), runner.WithRemoteURL(remoteServerMetadata.URL))
	}

	if runFlags.RemoteURL != "" {
		remoteAuthConfig, err := getRemoteAuthFromRunFlags(runFlags)
		if err != nil {
			return nil, err
		}

		// Validate OAuth callback port availability upfront for better user experience
		if err := networking.ValidateCallbackPort(remoteAuthConfig.CallbackPort, remoteAuthConfig.ClientID); err != nil {
			return nil, err
		}

		opts = append(opts, runner.WithRemoteAuth(remoteAuthConfig))
	}

	return opts, nil
}

// extractOIDCValues extracts OIDC values from the OIDC config for legacy configuration
func extractOIDCValues(
	config *auth.TokenValidatorConfig,
) (string, string, string, string, string, string, []string) {
	if config == nil {
		return "", "", "", "", "", "", nil
	}
	return config.Issuer, config.Audience, config.JWKSURL, config.IntrospectionURL,
		config.ClientID, config.ClientSecret, config.Scopes
}

// extractTelemetryValues extracts telemetry values from the telemetry config for legacy configuration
func extractTelemetryValues(config *telemetry.Config) (string, float64, []string) {
	if config == nil {
		return "", 0.0, nil
	}
	return config.Endpoint, config.GetSamplingRateFloat(), config.EnvironmentVariables
}

// getRemoteAuthFromRemoteServerMetadata creates RemoteAuthConfig from RemoteServerMetadata,
// giving CLI flags priority. For OAuthParams: if CLI provides any, they REPLACE metadata entirely.
func getRemoteAuthFromRemoteServerMetadata(
	remoteServerMetadata *regtypes.RemoteServerMetadata,
	runFlags *RunFlags,
) (*remote.Config, error) {
	if remoteServerMetadata == nil || remoteServerMetadata.OAuthConfig == nil {
		return getRemoteAuthFromRunFlags(runFlags)
	}

	oc := remoteServerMetadata.OAuthConfig
	f := runFlags.RemoteAuthFlags

	firstNonEmpty := func(a, b string) string {
		if a != "" {
			return a
		}
		return b
	}

	// Resolve OAuth client secret from multiple sources (flag, file, environment variable)
	// This follows the same priority as resolveSecret: flag → file → environment variable
	resolvedClientSecret, err := resolveSecret(
		f.RemoteAuthClientSecret,
		f.RemoteAuthClientSecretFile,
		"", // No specific environment variable for OAuth client secret
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve OAuth client secret: %w", err)
	}

	// Process the resolved client secret (convert plain text to secret reference if needed)
	clientSecret, err := authsecrets.ProcessSecret(runFlags.Name, resolvedClientSecret, authsecrets.TokenTypeOAuthClientSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to process OAuth client secret: %w", err)
	}

	authCfg := &remote.Config{
		ClientID:     f.RemoteAuthClientID,
		ClientSecret: clientSecret,
		SkipBrowser:  f.RemoteAuthSkipBrowser,
		Timeout:      f.RemoteAuthTimeout,
		Headers:      remoteServerMetadata.Headers,
		EnvVars:      remoteServerMetadata.EnvVars,
	}

	// Scopes: CLI overrides if provided
	if len(f.RemoteAuthScopes) > 0 {
		authCfg.Scopes = f.RemoteAuthScopes
	} else {
		authCfg.Scopes = oc.Scopes
	}

	// Heuristic: treat default runner.DefaultCallbackPort as "unset"
	if f.RemoteAuthCallbackPort > 0 && f.RemoteAuthCallbackPort != runner.DefaultCallbackPort {
		authCfg.CallbackPort = f.RemoteAuthCallbackPort
	} else if oc.CallbackPort > 0 {
		authCfg.CallbackPort = oc.CallbackPort
	} else {
		authCfg.CallbackPort = runner.DefaultCallbackPort
	}

	// Issuer / URLs / Resource: CLI non-empty wins
	authCfg.Issuer = firstNonEmpty(f.RemoteAuthIssuer, oc.Issuer)
	authCfg.AuthorizeURL = firstNonEmpty(f.RemoteAuthAuthorizeURL, oc.AuthorizeURL)
	authCfg.TokenURL = firstNonEmpty(f.RemoteAuthTokenURL, oc.TokenURL)

	// Resource is only set from explicit user flag or registry metadata.
	// Unlike the direct-URL path (getRemoteAuthFromRunFlags), --resource-url
	// derivation is intentionally not applied here: registry metadata is the
	// authoritative source for the resource indicator in this path.
	authCfg.Resource = firstNonEmpty(f.RemoteAuthResource, oc.Resource)

	// OAuthParams: REPLACE metadata when CLI provides any key/value.
	if len(runFlags.OAuthParams) > 0 {
		authCfg.OAuthParams = runFlags.OAuthParams
	} else {
		authCfg.OAuthParams = oc.OAuthParams
	}

	// ScopeParamName: from CLI flag only (not yet supported in registry metadata)
	authCfg.ScopeParamName = f.RemoteAuthScopeParamName

	// Resolve bearer token from multiple sources (flag, file, environment variable)
	resolvedBearerToken, err := resolveSecret(
		f.RemoteAuthBearerToken,
		f.RemoteAuthBearerTokenFile,
		remote.BearerTokenEnvVarName, // Hardcoded environment variable
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve bearer token: %w", err)
	}

	bearerToken, err := authsecrets.ProcessSecret(runFlags.Name, resolvedBearerToken, authsecrets.TokenTypeBearerToken)
	if err != nil {
		if errors.Is(err, secrets.ErrSecretsNotSetup) {
			return nil, fmt.Errorf(
				"failed to process bearer token: run 'thv secret setup', or pass a NAME,target=bearer_token reference "+
					"with TOOLHIVE_SECRETS_PROVIDER=environment and TOOLHIVE_SECRET_<NAME> set: %w",
				err,
			)
		}
		return nil, fmt.Errorf("failed to process bearer token: %w", err)
	}
	authCfg.BearerToken = bearerToken
	authCfg.BearerTokenFile = f.RemoteAuthBearerTokenFile

	return authCfg, nil
}

// getRemoteAuthFromRunFlags creates RemoteAuthConfig from RunFlags
func getRemoteAuthFromRunFlags(runFlags *RunFlags) (*remote.Config, error) {
	// Resolve OAuth client secret from multiple sources (flag, file, environment variable)
	// This follows the same priority as resolveSecret: flag → file → environment variable
	resolvedClientSecret, err := resolveSecret(
		runFlags.RemoteAuthFlags.RemoteAuthClientSecret,
		runFlags.RemoteAuthFlags.RemoteAuthClientSecretFile,
		"", // No specific environment variable for OAuth client secret
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve OAuth client secret: %w", err)
	}

	// Process the resolved client secret (convert plain text to secret reference if needed)
	clientSecret, err := authsecrets.ProcessSecret(runFlags.Name, resolvedClientSecret, authsecrets.TokenTypeOAuthClientSecret)
	if err != nil {
		return nil, fmt.Errorf("failed to process OAuth client secret: %w", err)
	}

	// Resolve bearer token from multiple sources (flag, file, environment variable)
	// This follows the same priority as resolveSecret: flag → file → environment variable
	resolvedBearerToken, err := resolveSecret(
		runFlags.RemoteAuthFlags.RemoteAuthBearerToken,
		runFlags.RemoteAuthFlags.RemoteAuthBearerTokenFile,
		remote.BearerTokenEnvVarName, // Hardcoded environment variable
	)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve bearer token: %w", err)
	}

	// Process the resolved bearer token (convert plain text to secret reference if needed)
	bearerToken, err := authsecrets.ProcessSecret(runFlags.Name, resolvedBearerToken, authsecrets.TokenTypeBearerToken)
	if err != nil {
		return nil, fmt.Errorf("failed to process bearer token: %w", err)
	}

	// Derive the resource parameter (RFC 8707)
	resource := runFlags.RemoteAuthFlags.RemoteAuthResource
	if resource == "" && runFlags.ResourceURL != "" {
		resource = remote.DefaultResourceIndicator(runFlags.RemoteURL)
	}

	return &remote.Config{
		ClientID:        runFlags.RemoteAuthFlags.RemoteAuthClientID,
		ClientSecret:    clientSecret,
		Scopes:          runFlags.RemoteAuthFlags.RemoteAuthScopes,
		ScopeParamName:  runFlags.RemoteAuthFlags.RemoteAuthScopeParamName,
		SkipBrowser:     runFlags.RemoteAuthFlags.RemoteAuthSkipBrowser,
		Timeout:         runFlags.RemoteAuthFlags.RemoteAuthTimeout,
		CallbackPort:    runFlags.RemoteAuthFlags.RemoteAuthCallbackPort,
		Issuer:          runFlags.RemoteAuthFlags.RemoteAuthIssuer,
		AuthorizeURL:    runFlags.RemoteAuthFlags.RemoteAuthAuthorizeURL,
		TokenURL:        runFlags.RemoteAuthFlags.RemoteAuthTokenURL,
		Resource:        resource,
		OAuthParams:     runFlags.OAuthParams,
		BearerToken:     bearerToken,
		BearerTokenFile: runFlags.RemoteAuthFlags.RemoteAuthBearerTokenFile,
	}, nil
}

// getOidcFromFlags extracts OIDC configuration from command flags
func getOidcFromFlags(cmd *cobra.Command) (string, string, string, string, string, string, []string) {
	oidcIssuer := GetStringFlagOrEmpty(cmd, "oidc-issuer")
	oidcAudience := GetStringFlagOrEmpty(cmd, "oidc-audience")
	oidcJwksURL := GetStringFlagOrEmpty(cmd, "oidc-jwks-url")
	introspectionURL := GetStringFlagOrEmpty(cmd, "oidc-introspection-url")
	oidcClientID := GetStringFlagOrEmpty(cmd, "oidc-client-id")
	oidcClientSecret := GetStringFlagOrEmpty(cmd, "oidc-client-secret")
	oidcScopes, _ := cmd.Flags().GetStringSlice("oidc-scopes")

	return oidcIssuer, oidcAudience, oidcJwksURL, introspectionURL, oidcClientID, oidcClientSecret, oidcScopes
}

// finalTelemetry holds the telemetry configuration values after applying
// global config fallbacks to CLI flag values.
type finalTelemetry struct {
	OtelEndpoint                    string
	OtelSamplingRate                float64
	OtelEnvironmentVariables        []string
	OtelInsecure                    bool
	OtelEnablePrometheusMetricsPath bool
	OtelUseLegacyAttributes         bool
	OtelTracingEnabled              bool
	OtelMetricsEnabled              bool
}

// getTelemetryFromFlags extracts telemetry configuration from command flags
func getTelemetryFromFlags(cmd *cobra.Command, config *cfg.Config, otelEndpoint string, otelSamplingRate float64,
	otelEnvironmentVariables []string, otelInsecure bool, otelEnablePrometheusMetricsPath bool,
	otelUseLegacyAttributes bool, otelTracingEnabled bool, otelMetricsEnabled bool) finalTelemetry {
	// Use config values as fallbacks for OTEL flags if not explicitly set
	finalOtelEndpoint := otelEndpoint
	if !cmd.Flags().Changed("otel-endpoint") && config.OTEL.Endpoint != "" {
		finalOtelEndpoint = config.OTEL.Endpoint
	}

	finalOtelSamplingRate := otelSamplingRate
	if !cmd.Flags().Changed("otel-sampling-rate") && config.OTEL.SamplingRate != 0.0 {
		finalOtelSamplingRate = config.OTEL.SamplingRate
	}

	finalOtelEnvironmentVariables := otelEnvironmentVariables
	if !cmd.Flags().Changed("otel-env-vars") && len(config.OTEL.EnvVars) > 0 {
		finalOtelEnvironmentVariables = config.OTEL.EnvVars
	}

	finalOtelInsecure := otelInsecure
	if !cmd.Flags().Changed("otel-insecure") {
		finalOtelInsecure = config.OTEL.Insecure
	}

	finalOtelEnablePrometheusMetricsPath := otelEnablePrometheusMetricsPath
	if !cmd.Flags().Changed("otel-enable-prometheus-metrics-path") {
		finalOtelEnablePrometheusMetricsPath = config.OTEL.EnablePrometheusMetricsPath
	}

	finalOtelTracingEnabled := otelTracingEnabled
	if !cmd.Flags().Changed("otel-tracing-enabled") && config.OTEL.TracingEnabled != nil {
		finalOtelTracingEnabled = *config.OTEL.TracingEnabled
	}

	finalOtelMetricsEnabled := otelMetricsEnabled
	if !cmd.Flags().Changed("otel-metrics-enabled") && config.OTEL.MetricsEnabled != nil {
		finalOtelMetricsEnabled = *config.OTEL.MetricsEnabled
	}

	// UseLegacyAttributes defaults to true for this release to avoid breaking existing
	// dashboards and alerts. When the config file explicitly sets this field (non-nil),
	// use the config value. Otherwise, use the CLI flag value (which defaults to true).
	// This default will change to false in a future release.
	finalOtelUseLegacyAttributes := otelUseLegacyAttributes
	if !cmd.Flags().Changed("otel-use-legacy-attributes") && config.OTEL.UseLegacyAttributes != nil {
		finalOtelUseLegacyAttributes = *config.OTEL.UseLegacyAttributes
	}

	return finalTelemetry{
		OtelEndpoint:                    finalOtelEndpoint,
		OtelSamplingRate:                finalOtelSamplingRate,
		OtelEnvironmentVariables:        finalOtelEnvironmentVariables,
		OtelInsecure:                    finalOtelInsecure,
		OtelEnablePrometheusMetricsPath: finalOtelEnablePrometheusMetricsPath,
		OtelUseLegacyAttributes:         finalOtelUseLegacyAttributes,
		OtelTracingEnabled:              finalOtelTracingEnabled,
		OtelMetricsEnabled:              finalOtelMetricsEnabled,
	}
}

// createOIDCConfig creates an OIDC configuration if any OIDC parameters are provided
func createOIDCConfig(oidcIssuer, oidcAudience, oidcJwksURL, oidcIntrospectionURL,
	oidcClientID, oidcClientSecret, resourceURL, caCertPath, authTokenFile string,
	allowPrivateIP, insecureAllowHTTP bool, scopes []string) *auth.TokenValidatorConfig {
	if oidcIssuer != "" || oidcAudience != "" || oidcJwksURL != "" || oidcIntrospectionURL != "" ||
		oidcClientID != "" || oidcClientSecret != "" || resourceURL != "" {
		return &auth.TokenValidatorConfig{
			Issuer:            oidcIssuer,
			Audience:          oidcAudience,
			JWKSURL:           oidcJwksURL,
			IntrospectionURL:  oidcIntrospectionURL,
			ClientID:          oidcClientID,
			ClientSecret:      oidcClientSecret,
			ResourceURL:       resourceURL,
			CACertPath:        caCertPath,
			AuthTokenFile:     authTokenFile,
			AllowPrivateIP:    allowPrivateIP,
			InsecureAllowHTTP: insecureAllowHTTP,
			Scopes:            scopes,
		}
	}
	return nil
}

// createTelemetryConfig creates a telemetry configuration if any telemetry parameters are provided.
//
// The bool inputs have already been resolved by getTelemetryFromFlags
// (which layers global config defaults under any flag the user did not set),
// so we forward them as non-nil *bool to the shared builder. This keeps the
// CLI and the API's POST /api/v1/workloads path on the same build path; see
// issue #5253.
func createTelemetryConfig(otelEndpoint string, otelEnablePrometheusMetricsPath bool,
	otelServiceName string, otelTracingEnabled bool, otelMetricsEnabled bool, otelSamplingRate float64, otelHeaders []string,
	otelInsecure bool, otelEnvironmentVariables []string, otelCustomAttributes string,
	otelUseLegacyAttributes bool) *telemetry.Config {
	return runner.BuildTelemetryConfigFromAppConfig(
		cfg.OpenTelemetryConfig{
			Endpoint:                    otelEndpoint,
			SamplingRate:                otelSamplingRate,
			EnvVars:                     otelEnvironmentVariables,
			MetricsEnabled:              &otelMetricsEnabled,
			TracingEnabled:              &otelTracingEnabled,
			Insecure:                    otelInsecure,
			EnablePrometheusMetricsPath: otelEnablePrometheusMetricsPath,
			UseLegacyAttributes:         &otelUseLegacyAttributes,
		},
		otelServiceName,
		otelHeaders,
		otelCustomAttributes,
	)
}
