// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package runtime provides workload deployment setup functionality
// that was previously part of the transport package.
package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"strconv"
	"strings"

	"github.com/stacklok/toolhive-core/permissions"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

var transportEnvMap = map[types.TransportType]string{
	types.TransportTypeSSE:            "sse",
	types.TransportTypeStreamableHTTP: "streamable-http",
	types.TransportTypeStdio:          "stdio",
}

// SetupResult contains the results of setting up a workload
type SetupResult struct {
	ContainerName string
	TargetURI     string
	TargetPort    int
	TargetHost    string
	// IngressToken is the secret the proxy runner must send in
	// rt.IngressTokenHeader on every request to TargetURI, or "" when the
	// workload has no ingress proxy (see rt.DeployWorkloadOptions). Never log
	// or persist it.
	IngressToken string
}

// Setup prepares and deploys a workload for use with a transport.
// The runtime parameter provides access to container operations.
// The permissionProfile is used to configure container permissions (including network mode).
// The k8sPodTemplatePatch is a JSON string to patch the Kubernetes pod template.
// Returns the container name and target URI for configuring the transport.
func Setup(
	ctx context.Context,
	transportType types.TransportType,
	runtime rt.Deployer,
	containerName string,
	image string,
	cmdArgs []string,
	envVars, labels map[string]string,
	permissionProfile *permissions.Profile,
	k8sPodTemplatePatch string,
	isolateNetwork bool,
	allowDockerGateway bool,
	readOnlyRootfs bool,
	ignoreConfig *ignore.Config,
	host string,
	targetPort int,
	targetHost string,
	publishedPorts []string,
	scalingConfig *rt.ScalingConfig,
	runConfigMCPServerGeneration int64,
) (*SetupResult, error) {
	if _, hasAux := labels[lb.LabelAuxiliary]; hasAux {
		return nil, fmt.Errorf("label %q is reserved for trusted auxiliary deployments", lb.LabelAuxiliary)
	}

	// Add transport-specific environment variables
	env, ok := transportEnvMap[transportType]
	if !ok && transportType != types.TransportTypeStdio {
		return nil, fmt.Errorf("unsupported transport type: %s", transportType)
	}

	// For stdio transport, env is already set above
	if transportType == types.TransportTypeStdio {
		envVars["MCP_TRANSPORT"] = "stdio"
	} else {
		envVars["MCP_TRANSPORT"] = env

		// Use the target port for the container's environment variables
		envVars["MCP_PORT"] = fmt.Sprintf("%d", targetPort)
		envVars["FASTMCP_PORT"] = fmt.Sprintf("%d", targetPort)
		envVars["MCP_HOST"] = targetHost
	}

	// Create workload options
	containerOptions := rt.NewDeployWorkloadOptions()
	containerOptions.K8sPodTemplatePatch = k8sPodTemplatePatch
	containerOptions.IgnoreConfig = ignoreConfig

	// Process published ports
	for _, portSpec := range publishedPorts {
		hostPort, containerPort, err := networking.ParsePortSpec(portSpec)
		if err != nil {
			return nil, fmt.Errorf("failed to parse published port '%s': %w", portSpec, err)
		}

		// Add to exposed ports
		containerPortStr := fmt.Sprintf("%d/tcp", containerPort)
		containerOptions.ExposedPorts[containerPortStr] = struct{}{}

		// Add to port bindings
		// Check if we already have bindings for this port
		bindings := containerOptions.PortBindings[containerPortStr]
		bindings = append(bindings, rt.PortBinding{
			HostPort: hostPort,
		})
		containerOptions.PortBindings[containerPortStr] = bindings
	}
	containerOptions.ScalingConfig = scalingConfig
	containerOptions.AllowDockerGateway = allowDockerGateway
	containerOptions.ReadOnlyRootfs = readOnlyRootfs
	containerOptions.RunConfigMCPServerGeneration = runConfigMCPServerGeneration

	if transportType == types.TransportTypeStdio {
		containerOptions.AttachStdio = true
	} else {
		addTargetPortBinding(containerOptions, targetPort, host, targetHost)
	}

	// Create the container
	slog.Debug("deploying workload", "container", containerName, "image", image)
	exposedPort, err := runtime.DeployWorkload(
		ctx,
		image,
		containerName,
		cmdArgs,
		envVars,
		labels,
		permissionProfile,
		transportType.String(),
		containerOptions,
		isolateNetwork,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create container: %w", err)
	}
	slog.Debug("container created", "container", containerName)

	result := &SetupResult{
		ContainerName: containerName,
		TargetHost:    targetHost,
		TargetPort:    targetPort,
		IngressToken:  containerOptions.IngressToken,
	}

	// For stdio transport, there's no target URI
	if transportType == types.TransportTypeStdio {
		result.TargetURI = ""
	} else {
		populateResultTargetURI(result, transportType, targetHost, exposedPort, permissionProfile, containerOptions, isolateNetwork)
	}

	return result, nil
}

func populateResultTargetURI(
	result *SetupResult,
	transportType types.TransportType,
	targetHost string,
	exposedPort int,
	permissionProfile *permissions.Profile,
	containerOptions *rt.DeployWorkloadOptions,
	isolateNetwork bool,
) {
	if (transportType == types.TransportTypeSSE || transportType == types.TransportTypeStreamableHTTP) && rt.IsKubernetesRuntime() {
		if containerOptions.MCPServiceName != "" {
			result.TargetHost = containerOptions.MCPServiceName
		}
	}

	// Don't override targetPort in Kubernetes (where exposedPort is 0; see #902, #924).
	if !rt.IsKubernetesRuntime() {
		networkMode := effectiveNetworkMode(permissionProfile)
		effectiveIsolation := containerOptions.IngressToken != "" ||
			(isolateNetwork && networking.IsBridgeMode(networkMode))
		result.TargetHost = resolveBackendDialHost(targetHost, effectiveIsolation)
		result.TargetPort = exposedPort
	}

	result.TargetURI = "http://" + net.JoinHostPort(result.TargetHost, strconv.Itoa(result.TargetPort))
}

// addTargetPortBinding configures the container's implicit MCP transport port
// exposure and host binding.
func addTargetPortBinding(containerOptions *rt.DeployWorkloadOptions, targetPort int, host, targetHost string) {
	containerOptions.TargetPort = targetPort

	containerPortStr := fmt.Sprintf("%d/tcp", targetPort)
	containerOptions.ExposedPorts[containerPortStr] = struct{}{}

	// Keep the implicit backend port on host loopback whenever --target-host is
	// default, loopback, or wildcard so binding the authenticated proxy runner
	// to a non-loopback --host (e.g. 0.0.0.0 or a vmnet gateway IP) never
	// exposes the unauthenticated backend externally. Only when the caller
	// explicitly pairs a non-loopback, non-wildcard --target-host (such as
	// host.docker.internal in a Linux devcontainer) with an explicit --host IP
	// do we publish on that host interface.
	portBindings := []rt.PortBinding{
		{
			HostIP:   resolveBackendBindHostIP(host, targetHost),
			HostPort: fmt.Sprintf("%d", targetPort),
		},
	}

	// Note: if the user explicitly publishes the target port using --publish,
	// we append the default transport binding to the list of bindings for that port.
	containerOptions.PortBindings[containerPortStr] = append(containerOptions.PortBindings[containerPortStr], portBindings...)
}

func isLoopbackOrWildcardTarget(targetHost string) bool {
	trimmed := strings.TrimSpace(targetHost)
	if trimmed == "" || trimmed == "0.0.0.0" || trimmed == "::" || strings.EqualFold(trimmed, "localhost") {
		return true
	}
	if ip := net.ParseIP(trimmed); ip != nil {
		return ip.IsLoopback() || ip.IsUnspecified()
	}
	return false
}

// resolveBackendBindHostIP returns the host IP used to publish an implicit
// backend port for local container runtimes. For default, loopback, or wildcard
// --target-host values it always returns host loopback (127.0.0.1 or ::1). When
// the caller explicitly passes a non-loopback, non-wildcard --target-host
// (for example host.docker.internal from a Linux devcontainer) together with a
// literal --host IP (for example 0.0.0.0 or 172.17.0.1), it honors that host IP
// so the proxy can reach the published backend on the requested interface.
func resolveBackendBindHostIP(host, targetHost string) string {
	trimmedTarget := strings.TrimSpace(targetHost)
	if !isLoopbackOrWildcardTarget(trimmedTarget) {
		if trimmedHost := strings.TrimSpace(host); net.ParseIP(trimmedHost) != nil {
			return trimmedHost
		}
	}
	if trimmedTarget == "::1" {
		return "::1"
	}
	return types.LocalhostIPv4
}

func effectiveNetworkMode(profile *permissions.Profile) string {
	if profile != nil && profile.Network != nil {
		return strings.TrimSpace(profile.Network.Mode)
	}
	return ""
}

// resolveBackendDialHost selects the dial address for the host proxy:
//   - empty or wildcard addresses ("", "0.0.0.0", "::") fall back to 127.0.0.1,
//   - IPv6 loopback ("::1") under network isolation dials 127.0.0.1 because the
//     isolated ingress proxy always binds IPv4 loopback, and
//   - any other explicit targetHost (such as "host.docker.internal") is honored
//     as the dial host.
func resolveBackendDialHost(targetHost string, effectiveIsolation bool) string {
	trimmed := strings.TrimSpace(targetHost)
	if trimmed == "" || trimmed == "0.0.0.0" || trimmed == "::" {
		return types.LocalhostIPv4
	}
	if effectiveIsolation && trimmed == "::1" {
		return types.LocalhostIPv4
	}
	return trimmed
}
