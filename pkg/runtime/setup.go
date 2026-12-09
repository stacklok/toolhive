// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package runtime provides workload deployment setup functionality
// that was previously part of the transport package.
package runtime

import (
	"context"
	"fmt"
	"log/slog"

	"github.com/stacklok/toolhive-core/permissions"
	rt "github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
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
		// Expose the target port in the container
		containerPortStr := fmt.Sprintf("%d/tcp", targetPort)
		containerOptions.ExposedPorts[containerPortStr] = struct{}{}

		// Create host port bindings (configurable through the --host flag)
		portBindings := []rt.PortBinding{
			{
				HostIP:   host,
				HostPort: fmt.Sprintf("%d", targetPort),
			},
		}

		// Set the port bindings
		// Note: if the user explicitly publishes the target port using --publish,
		// we append the default transport binding to the list of bindings for that port.
		if _, ok := containerOptions.PortBindings[containerPortStr]; ok {
			containerOptions.PortBindings[containerPortStr] = append(containerOptions.PortBindings[containerPortStr], portBindings...)
		} else {
			containerOptions.PortBindings[containerPortStr] = portBindings
		}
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
		// Update target host and port if needed (for Kubernetes)
		if (transportType == types.TransportTypeSSE || transportType == types.TransportTypeStreamableHTTP) && rt.IsKubernetesRuntime() {
			// If the MCPServiceName is set, use it as the target host
			if containerOptions.MCPServiceName != "" {
				result.TargetHost = containerOptions.MCPServiceName
			}
		}

		// we don't want to override the targetPort in a Kubernetes deployment. Because
		// by default the Kubernetes container deployer returns `0` for the exposedPort
		// therefore causing the "target port not set" error when it is assigned to the targetPort.
		// Issues:
		// - https://github.com/stacklok/toolhive/issues/902
		// - https://github.com/stacklok/toolhive/issues/924
		if !rt.IsKubernetesRuntime() {
			result.TargetPort = exposedPort
		}

		// Construct target URI
		result.TargetURI = fmt.Sprintf("http://%s:%d", result.TargetHost, result.TargetPort)
	}

	return result, nil
}
