// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package docker provides Docker-specific implementation of container runtime,
// including creating, starting, stopping, and monitoring containers.
package docker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	rt "runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/containerd/errdefs"
	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/mount"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"

	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/container/docker/sdk"
	"github.com/stacklok/toolhive/pkg/container/images"
	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	"github.com/stacklok/toolhive/pkg/ignore"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
)

// DnsImage is the default DNS image used for network permissions
const DnsImage = "dockurr/dnsmasq:latest"

// RuntimeName is the name identifier for the Docker runtime
const RuntimeName = "docker"

// IsAvailable checks if Docker is available by attempting to connect to the Docker daemon
func IsAvailable() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	_, err := NewClient(ctx)
	return err == nil
}

// Workloads
const (
	ToolhiveAuxiliaryWorkloadLabel = netproxy.AuxiliaryWorkloadLabel
	LabelValueTrue                 = netproxy.LabelValueTrue
)

// dockerAPI defines the minimal Docker client surface we need for unit-testing
// ListWorkloads/GetWorkloadInfo through an adapter without requiring a live daemon.
// The signatures mirror the methods on *mobyclient.Client so the real client can
// be assigned directly to Client.api.
type dockerAPI interface {
	ContainerList(ctx context.Context, options mobyclient.ContainerListOptions) (mobyclient.ContainerListResult, error)
	ContainerInspect(
		ctx context.Context,
		containerID string,
		options mobyclient.ContainerInspectOptions,
	) (mobyclient.ContainerInspectResult, error)
	ContainerStop(
		ctx context.Context,
		containerID string,
		options mobyclient.ContainerStopOptions,
	) (mobyclient.ContainerStopResult, error)
	ContainerCreate(ctx context.Context, options mobyclient.ContainerCreateOptions) (mobyclient.ContainerCreateResult, error)
	ContainerStart(
		ctx context.Context,
		containerID string,
		options mobyclient.ContainerStartOptions,
	) (mobyclient.ContainerStartResult, error)
	ContainerRemove(
		ctx context.Context,
		containerID string,
		options mobyclient.ContainerRemoveOptions,
	) (mobyclient.ContainerRemoveResult, error)
}

// deployOps defines the internal operations used by DeployWorkload.
// It allows unit tests to substitute a fake implementation to avoid hitting a real Docker daemon.
type bridgeNetworkAPI interface {
	NetworkList(context.Context, mobyclient.NetworkListOptions) (mobyclient.NetworkListResult, error)
	NetworkInspect(context.Context, string, mobyclient.NetworkInspectOptions) (mobyclient.NetworkInspectResult, error)
}

// networkCreateAPI is the subset of the Docker API that createNetwork uses.
type networkCreateAPI interface {
	NetworkList(context.Context, mobyclient.NetworkListOptions) (mobyclient.NetworkListResult, error)
	NetworkCreate(context.Context, string, mobyclient.NetworkCreateOptions) (mobyclient.NetworkCreateResult, error)
}

type deployOps interface {
	createExternalNetworks(ctx context.Context) error
	createNetwork(ctx context.Context, name string, labels map[string]string, internal bool) error
	createDnsContainer(
		ctx context.Context,
		dnsContainerName string,
		attachStdio bool,
		networkName string,
		endpointsConfig map[string]*network.EndpointSettings,
	) (string, string, error)
	createMcpContainer(
		ctx context.Context,
		name string,
		networkName string,
		image string,
		command []string,
		envVars map[string]string,
		labels map[string]string,
		attachStdio bool,
		permissionConfig *runtime.PermissionConfig,
		additionalDNS string,
		exposedPorts map[string]struct{},
		portBindings map[string][]runtime.PortBinding,
		isolateNetwork bool,
	) error
	getContainerNetworkIP(ctx context.Context, containerName, networkName string) (string, error)
	discoverBridgeGateways(ctx context.Context) ([]netip.Addr, []netip.Prefix, error)
	hostInterfaceAddrs() ([]netip.Addr, error)
	networkSubnets(ctx context.Context, name string) ([]netip.Prefix, error)
	// cleanupFailedIsolation best-effort removes the given sidecars and the
	// internal network of a workload whose setup failed.
	cleanupFailedIsolation(ctx context.Context, name, networkName string, sidecars []string)
}

// Client implements the Deployer interface for Docker (and compatible runtimes)
type Client struct {
	runtimeType  runtime.Type
	socketPath   string
	client       *mobyclient.Client
	api          dockerAPI
	imageManager images.ImageManager
	ops          deployOps
	proxy        networkProxy // selected at construction time via newNetworkProxy
	bridgeAPI    bridgeNetworkAPI
	networkAPI   networkCreateAPI
	hostAPI      hostDiscoveryAPI
}

// NewClient creates a new container client
func NewClient(ctx context.Context) (*Client, error) {
	dockerClient, socketPath, runtimeType, err := sdk.NewDockerClient(ctx)
	if err != nil {
		return nil, err // there is already enough context in the error.
	}

	imageManager := images.NewRegistryImageManager(dockerClient)

	c := &Client{
		runtimeType:  runtimeType,
		socketPath:   socketPath,
		client:       dockerClient,
		api:          dockerClient,
		imageManager: imageManager,
		bridgeAPI:    dockerClient,
		networkAPI:   dockerClient,
		hostAPI:      dockerClient,
	}
	// Default ops implementation uses the real client methods.
	c.ops = c

	proxy, err := newNetworkProxy(c)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize network proxy: %w", err)
	}
	c.proxy = proxy

	return c, nil
}

// RuntimeType returns the container runtime this client is connected to
// (docker, podman or colima).
func (c *Client) RuntimeType() runtime.Type {
	return c.runtimeType
}

// Compile-time assertion that Client can resolve the host gateway.
var _ runtime.HostGatewayResolver = (*Client)(nil)

// HostGateway returns the hostname a container uses to reach host services.
func (c *Client) HostGateway(_ context.Context) (string, error) {
	if c.runtimeType == runtime.TypePodman {
		return podmanGatewayHostname, nil
	}
	return dockerGatewayHostname, nil
}

// DeployWorkload creates and starts a workload.
// It configures the workload based on the provided permission profile and transport type.
// If options is nil, default options will be used.
//
//nolint:gocyclo // This function has high complexity due to comprehensive workload setup
func (c *Client) DeployWorkload(
	ctx context.Context,
	image,
	name string,
	command []string,
	envVars,
	labels map[string]string,
	permissionProfile *permissions.Profile,
	transportType string,
	options *runtime.DeployWorkloadOptions,
	isolateNetwork bool,
) (_ int, retErr error) {
	// Get permission config from profile
	var ignoreConfig *ignore.Config
	if options != nil {
		ignoreConfig = options.IgnoreConfig
		// Set below only when this deployment creates an ingress, so options
		// reused from an earlier deployment cannot make the proxy runner send
		// an old token straight to an MCP server.
		options.IngressToken = ""
	}
	permissionConfig, err := c.getPermissionConfigFromProfile(permissionProfile, transportType, ignoreConfig)
	if err != nil {
		return 0, fmt.Errorf("failed to get permission config: %w", err)
	}
	permissionConfig.ReadOnlyRootfs = options != nil && options.ReadOnlyRootfs
	if err := c.validateNetworkMode(ctx, permissionConfig.NetworkMode); err != nil {
		return 0, err
	}

	// Determine if we should attach stdio
	attachStdio := options == nil || options.AttachStdio

	// create networks
	var additionalDNS string
	networkName := fmt.Sprintf("toolhive-%s-internal", name)
	externalEndpointsConfig := map[string]*network.EndpointSettings{
		networkName: {},
	}

	// Network isolation is only enforceable in bridge mode. For non-bridge
	// modes (host/none/custom) the sidecars have no route out and the workload
	// bypasses them, so isolation must be dropped. See issue #5775.
	effectiveIsolation := isolateNetwork && networking.IsBridgeMode(permissionConfig.NetworkMode)
	if isolateNetwork && !effectiveIsolation {
		if permissionConfig.NetworkMode == "none" {
			// "none" is already maximally confined; isolation is merely redundant.
			//nolint:gosec // G706: network mode from permission config
			slog.Debug(networking.NetworkIsolationNoneRedundantMsg, "network_mode", permissionConfig.NetworkMode)
		} else {
			// host (or other non-bridge) is less restrictive than isolation, so
			// dropping it is a real reduction in confinement.
			//nolint:gosec // G706: network mode from permission config
			slog.Warn(networking.NetworkIsolationHostDroppedMsg, "network_mode", permissionConfig.NetworkMode)
		}
	}

	// Only create external networks and add endpoints if we're not using a custom network mode like "host" or "none"
	if networking.IsBridgeMode(permissionConfig.NetworkMode) {
		// Add toolhive-external to endpoints config for default networking modes
		externalEndpointsConfig["toolhive-external"] = &network.EndpointSettings{}

		err = c.ops.createExternalNetworks(ctx)
		if err != nil {
			return 0, fmt.Errorf("failed to create external networks: %w", err)
		}
	} else {
		//nolint:gosec // G706: network mode from permission config
		slog.Debug("skipping external network creation for custom network mode", "network_mode", permissionConfig.NetworkMode)
	}

	// For non-stdio isolated workloads, extract the upstream port so the ingress
	// proxy can be configured. Done here so a bad exposed-ports config fails fast.
	var upstreamPort int
	if transportType != "stdio" && effectiveIsolation {
		upstreamPort, err = extractFirstPort(options)
		if err != nil {
			return 0, err // extractFirstPort already wraps the error with context.
		}
		// The ingress admits only requests that carry this token, which the
		// caller, the proxy runner, gets back in options.
		options.IngressToken = newIngressToken()
	}

	networkIsolation := false
	// mcpCreated is set once the MCP container exists. From then on `thv rm`
	// can find the auxiliary containers and network through it, and removing
	// them here would leave the MCP container without its network.
	mcpCreated := false
	// pspec and egress are populated in the isolation block and reused by
	// SetupIngress after the MCP container is created.
	var (
		pspec  proxySpec
		egress egressResult
	)
	if effectiveIsolation {
		networkIsolation = true

		// A restart reaches this point with the stopped MCP container still in
		// place, so the network and sidecars below belong to an existing
		// workload and must survive a failed attempt. If the lookup fails,
		// assume the container exists: leaving resources behind beats removing
		// ones a workload depends on.
		existingMcpID, lookupErr := c.findExistingContainer(ctx, name)
		mcpExisted := lookupErr != nil || existingMcpID != ""

		internalNetworkLabels := map[string]string{}
		lb.AddNetworkLabels(internalNetworkLabels, networkName)
		err := c.ops.createNetwork(ctx, networkName, internalNetworkLabels, true)
		if err != nil {
			return 0, fmt.Errorf("failed to create internal network: %w", err)
		}
		// sidecars lists the auxiliary containers this attempt has started
		// to create. Ingress is only set up after the MCP container exists,
		// so it is never part of a rollback.
		var sidecars []string
		// The internal network and the dns/egress containers are not
		// tied to the MCP container yet, so `thv rm` cannot find them if setup
		// fails before the MCP container is created. Remove them in that case,
		// but only for a new workload (see mcpExisted above).
		defer func() {
			if retErr != nil && !mcpCreated && !mcpExisted {
				// Detach from the caller's cancellation so a cancelled request
				// still cleans up, but bound the cleanup so it cannot hang.
				cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
				defer cancel()
				c.ops.cleanupFailedIsolation(cleanupCtx, name, networkName, sidecars)
			}
		}()

		// Start or reuse DNS normally before reading Podman's generated hosts.
		dnsContainerName := fmt.Sprintf("%s-dns", name)
		sidecars = append(sidecars, "dns")
		dnsContainerID, dnsContainerIP, err := c.ops.createDnsContainer(
			ctx, dnsContainerName, attachStdio, networkName, externalEndpointsConfig,
		)
		if err != nil {
			return 0, fmt.Errorf("failed to create dns container: %w", err)
		}
		additionalDNS = dnsContainerIP

		// Snapshot after DNS startup, which may recreate a missing network.
		// Bridges, host mappings or host addresses changed later require a
		// workload redeploy.
		gatewayIPs, bridgeSubnets, err := c.ops.discoverBridgeGateways(ctx)
		if err != nil {
			return 0, fmt.Errorf("failed to discover Docker bridge gateways: %w", err)
		}
		aliases, err := c.discoverHostAliases(ctx, dnsContainerID)
		if err != nil {
			return 0, fmt.Errorf("failed to discover runtime host addresses: %w", err)
		}
		gatewayIPs = slices.Concat(gatewayIPs, aliases)
		allowDockerGateway := options != nil && options.AllowDockerGateway
		// The host's own interface addresses are refused with the gateways,
		// but never allowed with them: with --allow-docker-gateway the gateway
		// set is allowed on any port ahead of the profile, so they are left
		// out and the profile decides about them.
		if !allowDockerGateway {
			hostAddrs, err := c.ops.hostInterfaceAddrs()
			if err != nil {
				return 0, fmt.Errorf("failed to discover host interface addresses: %w", err)
			}
			gatewayIPs = append(gatewayIPs, hostAddrs...)
		}
		slices.SortFunc(gatewayIPs, netip.Addr.Compare)
		gatewayIPs = slices.Compact(gatewayIPs)
		//nolint:gosec // G706: workload name from config
		slog.Debug("egress proxy host addresses",
			"workload", name, "addresses", gatewayIPs, "allow_docker_gateway", allowDockerGateway)

		// The running DNS sidecar pins the internal network.
		internalSubnets, err := c.ops.networkSubnets(ctx, networkName)
		if err != nil {
			return 0, fmt.Errorf("failed to inspect internal network: %w", err)
		}

		pspec = proxySpec{
			WorkloadName:       name,
			Permissions:        permissionProfile.Network,
			AllowDockerGateway: allowDockerGateway,
			GatewayIPs:         gatewayIPs,
			BridgeSubnets:      bridgeSubnets,
			InternalSubnets:    internalSubnets,
			IngressToken:       options.IngressToken,
			TransportType:      transportType,
			UpstreamPort:       upstreamPort,
			AttachStdio:        attachStdio,
			Endpoints:          externalEndpointsConfig,
		}
		// Squid treats a nil network profile as allow-all, Envoy as deny-all.
		if _, squid := c.proxy.(*squidProxy); pspec.allowsAnyHost(squid) {
			//nolint:gosec // G706: workload name from config
			slog.Warn(networking.AnyHostWarning, "workload", name)
		}

		// SetupEgress runs before createMcpContainer so its env vars can be
		// injected into the workload and the egress proxy has a head start.
		sidecars = append(sidecars, "egress")
		egress, err = c.proxy.SetupEgress(ctx, pspec)
		if err != nil {
			return 0, fmt.Errorf("failed to set up egress proxy: %w", err)
		}
		envVars = mergeEnvVars(envVars, egress.EnvVars)
	} else {
		networkName = ""
	}

	// only remap if is not an auxiliary tool
	newPortBindings, hostPort, err := generatePortBindings(labels, options.PortBindings)
	if err != nil {
		return 0, fmt.Errorf("failed to generate port bindings: %w", err)
	}

	// Add a label to the MCP server indicating network isolation.
	// This allows other methods to determine whether it needs to care
	// about ingress/egress/dns containers.
	lb.AddNetworkIsolationLabel(labels, networkIsolation)

	err = c.ops.createMcpContainer(
		ctx,
		name,
		networkName,
		image,
		command,
		envVars,
		labels,
		attachStdio,
		permissionConfig,
		additionalDNS,
		options.ExposedPorts,
		newPortBindings,
		effectiveIsolation,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to create mcp container: %w", err)
	}
	mcpCreated = true

	// Don't try and set up an ingress proxy if the transport type is stdio.
	if transportType == "stdio" {
		return 0, nil
	}

	firstPortInt, err := extractFirstPort(options)
	if err != nil {
		return 0, err // extractFirstPort already wraps the error with context.
	}
	if effectiveIsolation {
		// Point the ingress reverse proxy at the MCP container's IP rather than
		// its name. Ordering ingress after createMcpContainer is not enough: under
		// concurrent startup the container's DNS record can still lag, and the
		// squid cache_peer caches the failed lookup and never recovers within the
		// readiness window (see #6063). An IP has no lookup, so a transient
		// connection failure is retried instead of latching the peer dead.
		upstreamIP, ipErr := c.ops.getContainerNetworkIP(ctx, name, networkName)
		if ipErr != nil {
			return 0, fmt.Errorf("failed to resolve MCP container IP for ingress: %w", ipErr)
		}
		pspec.UpstreamHost = upstreamIP
		hostPort, err = c.proxy.SetupIngress(ctx, pspec, egress)
		if err != nil {
			return 0, fmt.Errorf("failed to set up ingress proxy: %w", err)
		}
	}

	// NOTE: this is a hack to get the final port for the workload.
	// The intended behavior is the following
	// * if network is "bridge" (default) and network isolation is not enabled, then
	//   the Proxy should use the Docker assigned port
	// * if network is "bridge" (default) and network isolation is enabled, then
	//   the Proxy should use the egress container port
	// * if network is "host", then the Proxy should use the MCP server port
	//
	// The last case is not supported in VM-based installations like Docker Desktop.
	// Unfortunately, there's no reliable way to know if the user is using a VM-based
	// installation and we assume that Linux installations are Docker Engine installations.
	finalPort := calculateFinalPort(hostPort, firstPortInt, permissionConfig.NetworkMode)

	return finalPort, nil
}

// ListWorkloads lists workloads
func (c *Client) ListWorkloads(ctx context.Context) ([]runtime.ContainerInfo, error) {
	// Create filter for toolhive containers
	filterArgs := mobyclient.Filters{}.Add("label", "toolhive=true")

	// List containers
	listResult, err := c.api.ContainerList(ctx, mobyclient.ContainerListOptions{
		All:     true,
		Filters: filterArgs,
	})
	if err != nil {
		return nil, NewContainerError(err, "", fmt.Sprintf("failed to list containers: %v", err))
	}
	containers := listResult.Items

	// Convert to our ContainerInfo format
	result := make([]runtime.ContainerInfo, 0, len(containers))
	for _, c := range containers {
		// Skip containers that have the auxiliary workload label set to "true"
		if val, ok := c.Labels["toolhive-auxiliary-workload"]; ok && val == "true" {
			continue
		}

		// Extract container name (remove leading slash)
		name := ""
		if len(c.Names) > 0 {
			name = c.Names[0]
			name = strings.TrimPrefix(name, "/")
		}

		// Extract port mappings
		ports := make([]runtime.PortMapping, 0, len(c.Ports))
		for _, p := range c.Ports {
			ports = append(ports, runtime.PortMapping{
				ContainerPort: int(p.PrivatePort),
				HostPort:      int(p.PublicPort),
				Protocol:      p.Type,
			})
		}

		// Convert creation time
		created := time.Unix(c.Created, 0)

		result = append(result, runtime.ContainerInfo{
			Name:    name,
			Image:   c.Image,
			Status:  c.Status,
			State:   dockerToDomainStatus(string(c.State)),
			Created: created,
			Labels:  c.Labels,
			Ports:   ports,
		})
	}

	return result, nil
}

// StopWorkload stops a workload
// If the workload is already stopped, it returns success
func (c *Client) StopWorkload(ctx context.Context, workloadName string) error {
	// Check if the workload is running
	info, err := c.GetWorkloadInfo(ctx, workloadName)
	if err != nil {
		// If the container doesn't exist, that's fine - it's already "stopped"
		if errors.Is(err, ErrContainerNotFound) {
			return nil
		}
		return err
	}

	// If the container is not running, return success
	if info.State != runtime.WorkloadStatusRunning {
		return nil
	}

	// Use a reasonable timeout
	timeoutSeconds := 30
	_, err = c.api.ContainerStop(ctx, workloadName, mobyclient.ContainerStopOptions{Timeout: &timeoutSeconds})
	if err != nil {
		return NewContainerError(err, workloadName, fmt.Sprintf("failed to stop workload: %v", err))
	}

	// If network isolation is not enabled, then there is nothing else to do.
	// NOTE: This check treats all workloads created before the introduction of
	// this label as having network isolation enabled. This is to ensure that they
	// get cleaned up properly during stop/rm.
	if !lb.HasNetworkIsolation(info.Labels) {
		return nil
	}

	// remove / from container name
	containerName := strings.TrimPrefix(info.Name, "/")
	egressContainerName := fmt.Sprintf("%s-egress", containerName)
	ingressContainerName := fmt.Sprintf("%s-ingress", containerName)
	dnsContainerName := fmt.Sprintf("%s-dns", containerName)

	// Attempt to stop each auxiliary container gracefully.
	// Treat any errors as non-fatal and log them.
	proxyContainers := []string{egressContainerName, ingressContainerName, dnsContainerName}
	for _, name := range proxyContainers {
		c.stopProxyContainer(ctx, name, timeoutSeconds)
	}

	return nil
}

// RemoveWorkload removes a workload
// If the workload doesn't exist, it returns success
func (c *Client) RemoveWorkload(ctx context.Context, workloadName string) error {
	// get container name from ID
	containerResponse, err := c.inspectContainerByName(ctx, workloadName)
	if err != nil {
		slog.Warn("failed to inspect container", "name", workloadName, "error", err)
	}

	// remove the / if it starts with it
	containerName := containerResponse.Name
	containerName = strings.TrimPrefix(containerName, "/")

	// remove the workload containers
	var labels map[string]string
	if containerResponse.Config != nil {
		labels = containerResponse.Config.Labels
	} else {
		labels = make(map[string]string)
	}
	err = c.removeContainer(ctx, containerResponse.ID)
	if err != nil {
		return err // removeContainer already wraps the error with context.
	}

	// Clean up any proxy containers associated with this workload.
	err = c.removeProxyContainers(ctx, containerName, labels)
	if err != nil {
		return err // removeProxyContainers already wraps the error with context.
	}

	// Clear up any networks associated with this workload.
	// This also deletes the external network if no other workloads are using it.
	err = c.deleteNetworks(ctx, containerName)
	if err != nil {
		slog.Warn("failed to delete networks for container", "name", containerName, "error", err)
	}
	return nil
}

// GetWorkloadLogs gets workload logs
func (c *Client) GetWorkloadLogs(ctx context.Context, workloadName string, follow bool, lines int) (string, error) {
	// follow=true means infinite streaming, lines>0 means finite limit - these are contradictory
	if follow && lines > 0 {
		return "", NewContainerError(
			fmt.Errorf("cannot use both follow and line limit"),
			workloadName,
			"follow mode streams logs indefinitely, which conflicts with line limiting",
		)
	}

	// Configure tail option based on lines parameter
	tail := "all"
	if lines > 0 {
		tail = fmt.Sprintf("%d", lines)
	}

	options := mobyclient.ContainerLogsOptions{
		ShowStdout: true,
		ShowStderr: true,
		Follow:     follow,
		Tail:       tail,
	}

	workloadContainer, err := c.inspectContainerByName(ctx, workloadName)
	if err != nil {
		return "", err
	}

	logs, err := c.client.ContainerLogs(ctx, workloadContainer.ID, options)
	if err != nil {
		return "", NewContainerError(err, workloadName, fmt.Sprintf("failed to get workload logs: %v", err))
	}
	defer func() {
		if err := logs.Close(); err != nil {
			// Non-fatal: log stream cleanup failure
			slog.Debug("failed to close log stream", "error", err)
		}
	}()

	if follow {
		_, err = stdcopy.StdCopy(os.Stdout, os.Stderr, logs)
		if err != nil && err != io.EOF {
			slog.Error("error reading workload logs", "error", err)
			return "", NewContainerError(err, workloadName, fmt.Sprintf("failed to follow workload logs: %v", err))
		}
	}

	// Read logs
	var buf bytes.Buffer
	_, err = stdcopy.StdCopy(&buf, &buf, logs)
	if err != nil {
		return "", NewContainerError(err, workloadName, fmt.Sprintf("failed to read workload logs: %v", err))
	}

	return buf.String(), nil
}

// IsWorkloadRunning checks if a workload is running
func (c *Client) IsWorkloadRunning(ctx context.Context, workloadName string) (bool, error) {
	// Inspect workload
	info, err := c.inspectContainerByName(ctx, workloadName)
	if err != nil {
		// Check if the error is because the workload doesn't exist
		if errdefs.IsNotFound(err) {
			return false, NewContainerError(ErrContainerNotFound, workloadName, "workload not found")
		}
		return false, NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	return info.State.Running, nil
}

// GetWorkloadInfo gets workload information
func (c *Client) GetWorkloadInfo(ctx context.Context, workloadName string) (runtime.ContainerInfo, error) {
	// Inspect workload
	info, err := c.inspectContainerByName(ctx, workloadName)
	if err != nil {
		// Check if the error is because the workload doesn't exist
		if errdefs.IsNotFound(err) {
			return runtime.ContainerInfo{}, NewContainerError(ErrContainerNotFound, workloadName, "workload not found")
		}
		return runtime.ContainerInfo{}, NewContainerError(err, workloadName, fmt.Sprintf("failed to inspect workload: %v", err))
	}

	// Extract port mappings
	ports := make([]runtime.PortMapping, 0)
	for containerPort, bindings := range info.NetworkSettings.Ports {
		for _, binding := range bindings {
			hostPort := 0
			if _, err := fmt.Sscanf(binding.HostPort, "%d", &hostPort); err != nil {
				// If we can't parse the port, just use 0
				//nolint:gosec // G706: host port from container network settings
				slog.Warn("failed to parse host port", "host_port", binding.HostPort, "error", err)
			}

			ports = append(ports, runtime.PortMapping{
				ContainerPort: int(containerPort.Num()),
				HostPort:      hostPort,
				Protocol:      string(containerPort.Proto()),
			})
		}
	}

	// Convert creation time
	created, err := time.Parse(time.RFC3339, info.Created)
	if err != nil {
		created = time.Time{} // Use zero time if parsing fails
	}

	// Convert start time
	startedAt, err := time.Parse(time.RFC3339Nano, info.State.StartedAt)
	if err != nil {
		startedAt = time.Time{} // Use zero time if parsing fails
	}

	return runtime.ContainerInfo{
		Name:      strings.TrimPrefix(info.Name, "/"),
		Image:     info.Config.Image,
		Status:    string(info.State.Status),
		State:     dockerToDomainStatus(string(info.State.Status)),
		Created:   created,
		StartedAt: startedAt,
		Labels:    info.Config.Labels,
		Ports:     ports,
	}, nil
}

// AttachToWorkload attaches to a workload
func (c *Client) AttachToWorkload(ctx context.Context, workloadName string) (io.WriteCloser, io.ReadCloser, error) {
	// Check if workload exists and is running
	running, err := c.IsWorkloadRunning(ctx, workloadName)
	if err != nil {
		return nil, nil, err
	}
	if !running {
		return nil, nil, NewContainerError(ErrContainerNotRunning, workloadName, "workload is not running")
	}

	// Attach to workload
	resp, err := c.client.ContainerAttach(ctx, workloadName, mobyclient.ContainerAttachOptions{
		Stream: true,
		Stdin:  true,
		Stdout: true,
		Stderr: true,
	})
	if err != nil {
		return nil, nil, NewContainerError(ErrAttachFailed, workloadName, fmt.Sprintf("failed to attach to workload: %v", err))
	}

	stdoutReader, stdoutWriter := io.Pipe()

	go func() {
		defer func() {
			if err := stdoutWriter.Close(); err != nil {
				// Non-fatal: writer cleanup failure
				slog.Debug("failed to close stdout writer", "error", err)
			}
		}()
		defer resp.Close()

		// Use stdcopy to demultiplex the container streams
		_, err := stdcopy.StdCopy(stdoutWriter, io.Discard, resp.Reader)
		if err != nil && err != io.EOF {
			slog.Error("error demultiplexing container streams", "error", err)
		}
	}()

	return resp.Conn, stdoutReader, nil
}

// IsRunning checks the health of the container runtime.
// This is used to verify that the runtime is operational and can manage workloads.
func (c *Client) IsRunning(ctx context.Context) error {
	// Try to ping the Docker server
	_, err := c.client.Ping(ctx, mobyclient.PingOptions{})
	if err != nil {
		return fmt.Errorf("failed to ping Docker server: %w", err)
	}

	return nil
}

// getPermissionConfigFromProfile converts a permission profile to a container permission config
// with transport-specific settings (internal function)
// addReadOnlyMounts adds read-only mounts to the permission config
func (*Client) addReadOnlyMounts(
	config *runtime.PermissionConfig,
	mounts []permissions.MountDeclaration,
	ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	for _, mountDecl := range mounts {
		source, target, err := mountDecl.Parse()
		if err != nil {
			// Skip invalid mounts
			slog.Warn("skipping invalid mount declaration", "mount", mountDecl, "error", err)
			continue
		}

		// Skip resource URIs for now (they need special handling)
		if strings.Contains(source, "://") {
			slog.Warn("resource URI mounts not yet supported", "source", source)
			continue
		}

		// Convert relative paths to absolute paths
		absPath, ok := convertRelativePathToAbsolute(source, mountDecl)
		if !ok {
			continue
		}

		config.Mounts = append(config.Mounts, runtime.Mount{
			Source:   absPath,
			Target:   target,
			ReadOnly: true,
			Type:     runtime.MountTypeBind,
		})

		// Process ignore patterns and add tmpfs overlays
		if err := addIgnoreOverlays(config, absPath, target, ignoreConfig, processors); err != nil {
			return err
		}
	}
	return nil
}

// addReadWriteMounts adds read-write mounts to the permission config
func (*Client) addReadWriteMounts(
	config *runtime.PermissionConfig,
	mounts []permissions.MountDeclaration,
	ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	for _, mountDecl := range mounts {
		source, target, err := mountDecl.Parse()
		if err != nil {
			// Skip invalid mounts
			slog.Warn("skipping invalid mount declaration", "mount", mountDecl, "error", err)
			continue
		}

		// Skip resource URIs for now (they need special handling)
		if strings.Contains(source, "://") {
			slog.Warn("resource URI mounts not yet supported", "source", source)
			continue
		}

		// Convert relative paths to absolute paths
		absPath, ok := convertRelativePathToAbsolute(source, mountDecl)
		if !ok {
			continue
		}

		// Check if the path is already mounted read-only
		alreadyMounted := false
		for i, m := range config.Mounts {
			if m.Target == target {
				// Update the mount to be read-write
				config.Mounts[i].ReadOnly = false
				alreadyMounted = true
				break
			}
		}

		// If not already mounted, add a new mount
		if !alreadyMounted {
			config.Mounts = append(config.Mounts, runtime.Mount{
				Source:   absPath,
				Target:   target,
				ReadOnly: false,
				Type:     runtime.MountTypeBind,
			})
		}

		// Process ignore patterns and add tmpfs overlays
		if err := addIgnoreOverlays(config, absPath, target, ignoreConfig, processors); err != nil {
			return err
		}
	}
	return nil
}

// addIgnoreOverlays processes ignore patterns for a mount and adds overlay mounts.
// It returns an error when an ignore file exists but cannot be read, or when a
// path it names cannot be hidden, so the container is not started with that
// path visible. A missing ignore file is not an error.
func addIgnoreOverlays(
	config *runtime.PermissionConfig, sourceDir, containerPath string, ignoreConfig *ignore.Config,
	processors *[]*ignore.Processor,
) error {
	// Skip if no ignore configuration is provided
	if ignoreConfig == nil {
		return nil
	}

	// Create ignore processor with configuration
	ignoreProcessor := ignore.NewProcessor(ignoreConfig)
	// Record the processor so the caller can remove its artifacts if a later
	// step of building the permission config fails.
	*processors = append(*processors, ignoreProcessor)

	// Load global ignore patterns if enabled
	if ignoreConfig.LoadGlobal {
		if err := ignoreProcessor.LoadGlobal(); err != nil {
			return fmt.Errorf("failed to load global ignore patterns "+
				"(fix the file, or disable global patterns with thv run --ignore-globally=false): %w", err)
		}
	}

	// Load local ignore patterns from the source directory
	if err := ignoreProcessor.LoadLocal(sourceDir); err != nil {
		return fmt.Errorf("failed to load ignore patterns for mount %s: %w", sourceDir, err)
	}

	// Get overlay mounts (all using bind mounts now)
	overlayMounts, err := ignoreProcessor.GetOverlayMounts(sourceDir, containerPath)
	if err != nil {
		return fmt.Errorf("failed to set up .thvignore overlays for mount %s: %w", sourceDir, err)
	}

	// Add overlay mounts to the configuration
	for _, overlayMount := range overlayMounts {
		// All overlays now use bind mounts (no more tmpfs)
		config.Mounts = append(config.Mounts, runtime.Mount{
			Source:   overlayMount.HostPath,
			Target:   overlayMount.ContainerPath,
			ReadOnly: false,
			Type:     runtime.MountTypeBind,
		})
		//nolint:gosec // G706: overlay paths from ignore config processing
		slog.Debug("added bind overlay for ignored path",
			"host_path", overlayMount.HostPath,
			"container_path", overlayMount.ContainerPath)
	}
	return nil
}

// convertRelativePathToAbsolute converts a relative path to an absolute path
// Returns the absolute path and a boolean indicating if the conversion was successful
func convertRelativePathToAbsolute(source string, mountDecl permissions.MountDeclaration) (string, bool) {
	// If it's already an absolute path, return it as is
	if filepath.IsAbs(source) {
		return source, true
	}

	// Special case for Windows: expand ~ to user profile directory.
	if rt.GOOS == "windows" && strings.HasPrefix(source, "~") {
		homeDir := os.Getenv("USERPROFILE")
		source = strings.Replace(source, "~", homeDir, 1)
	}

	absPath, err := filepath.Abs(source)
	if err != nil {
		slog.Warn("failed to convert to absolute path", "mount", mountDecl, "error", err)
		return "", false
	}

	//nolint:gosec // G706: file path from mount declaration config
	slog.Debug("converting relative path to absolute", "mount", mountDecl, "abs_path", absPath)
	return absPath, true
}

// getPermissionConfigFromProfile converts a permission profile to a container permission config
func (c *Client) getPermissionConfigFromProfile(
	profile *permissions.Profile,
	transportType string,
	ignoreConfig *ignore.Config,
) (_ *runtime.PermissionConfig, err error) {
	// Overlay artifacts are created per mount. When building the config fails
	// after some exist, remove them all so a failed run leaves nothing behind.
	var processors []*ignore.Processor
	defer func() {
		if err == nil {
			return
		}
		for _, processor := range processors {
			if cleanupErr := processor.Cleanup(); cleanupErr != nil {
				slog.Warn("failed to clean up ignore overlay artifacts", "error", cleanupErr)
			}
		}
	}()

	// Get network mode from permission profile
	networkMode := ""
	if profile.Network != nil && profile.Network.Mode != "" {
		networkMode = profile.Network.Mode
	}

	// Start with a default permission config
	config := &runtime.PermissionConfig{
		Mounts:      []runtime.Mount{},
		NetworkMode: networkMode,
		CapDrop:     []string{"ALL"},
		CapAdd:      []string{},
		SecurityOpt: []string{"label:disable"},
		Privileged:  profile.Privileged,
	}

	// Add mounts
	if err := c.addReadOnlyMounts(config, profile.Read, ignoreConfig, &processors); err != nil {
		return nil, err
	}
	if err := c.addReadWriteMounts(config, profile.Write, ignoreConfig, &processors); err != nil {
		return nil, err
	}

	// Validate transport type
	switch transportType {
	case "sse", "stdio", "inspector", "streamable-http":
		// valid, do nothing
	default:
		return nil, fmt.Errorf("unsupported transport type: %s", transportType)
	}

	return config, nil
}

// findExistingContainer finds a container with the exact name
// Uses container runtime's name filter for efficiency but then verifies exact match to prevent partial matching
func (c *Client) findExistingContainer(ctx context.Context, name string) (string, error) {
	found, err := c.findContainerByName(ctx, name)
	if err != nil || found == nil {
		return "", err
	}
	return found.ID, nil
}

// findContainerByName returns the container with the exact name, or nil when
// there is none.
func (c *Client) findContainerByName(ctx context.Context, name string) (*container.Summary, error) {
	// Use name filter to narrow results, then verify exact match
	listResult, err := c.api.ContainerList(ctx, mobyclient.ContainerListOptions{
		All:     true, // Include stopped containers
		Filters: mobyclient.Filters{}.Add("name", name),
	})
	if err != nil {
		return nil, NewContainerError(err, "", fmt.Sprintf("failed to list containers: %v", err))
	}

	// Verify exact name match from the filtered results (name filter does partial matching)
	for _, cont := range listResult.Items {
		for _, containerName := range cont.Names {
			// Container names in the API have a leading slash
			if containerName == "/"+name || containerName == name {
				return &cont, nil
			}
		}
	}

	return nil, nil
}

// compareBasicConfig compares basic container configuration (image, command, env vars, labels, stdio settings)
func compareBasicConfig(existing *container.InspectResponse, desired *container.Config) bool {
	// Compare image
	if existing.Config.Image != desired.Image {
		return false
	}

	// Compare command
	if len(existing.Config.Cmd) != len(desired.Cmd) {
		return false
	}
	for i, cmd := range existing.Config.Cmd {
		if i >= len(desired.Cmd) || cmd != desired.Cmd[i] {
			return false
		}
	}

	// Compare environment variables
	if !compareEnvVars(existing.Config.Env, desired.Env) {
		return false
	}

	// Compare labels
	if !compareLabels(existing.Config.Labels, desired.Labels) {
		return false
	}

	// Compare stdio settings
	if existing.Config.AttachStdin != desired.AttachStdin ||
		existing.Config.AttachStdout != desired.AttachStdout ||
		existing.Config.AttachStderr != desired.AttachStderr ||
		existing.Config.OpenStdin != desired.OpenStdin {
		return false
	}

	return true
}

// compareEnvVars compares environment variables
func compareEnvVars(existingEnv, desiredEnv []string) bool {
	// Convert to maps for easier comparison
	existingMap := envSliceToMap(existingEnv)
	desiredMap := envSliceToMap(desiredEnv)

	// Check if all desired env vars are in existing env with correct values
	for k, v := range desiredMap {
		existingVal, exists := existingMap[k]
		if !exists || existingVal != v {
			return false
		}
	}

	return true
}

// envSliceToMap converts a slice of environment variables to a map
func envSliceToMap(env []string) map[string]string {
	result := make(map[string]string)
	for _, e := range env {
		parts := strings.SplitN(e, "=", 2)
		if len(parts) == 2 {
			result[parts[0]] = parts[1]
		}
	}
	return result
}

// compareLabels compares container labels
func compareLabels(existingLabels, desiredLabels map[string]string) bool {
	// Check if all desired labels are in existing labels with correct values
	for k, v := range desiredLabels {
		existingVal, exists := existingLabels[k]
		if !exists || existingVal != v {
			return false
		}
	}
	return true
}

// compareHostConfig compares host configuration (network mode, capabilities, security options,
// privileged mode, read-only rootfs, restart policy)
func compareHostConfig(existing *container.InspectResponse, desired *container.HostConfig) bool {
	// Compare network mode
	if string(existing.HostConfig.NetworkMode) != string(desired.NetworkMode) {
		return false
	}

	// Compare capabilities
	if !compareStringSlices(existing.HostConfig.CapAdd, desired.CapAdd) {
		return false
	}
	if !compareStringSlices(existing.HostConfig.CapDrop, desired.CapDrop) {
		return false
	}

	// Compare security options
	if !compareStringSlices(existing.HostConfig.SecurityOpt, desired.SecurityOpt) {
		return false
	}

	// Compare privileged mode
	if existing.HostConfig.Privileged != desired.Privileged {
		return false
	}

	// Compare read-only root filesystem
	if existing.HostConfig.ReadonlyRootfs != desired.ReadonlyRootfs {
		return false
	}

	// Compare restart policy
	if existing.HostConfig.RestartPolicy.Name != desired.RestartPolicy.Name {
		return false
	}

	// Compare requested host mappings, so DNS sidecars created before the
	// host-gateway mapping was added are recreated rather than reused without
	// it. Containers that request none are not compared: runtimes may report
	// mappings they add themselves.
	if len(desired.ExtraHosts) > 0 && !compareStringSlices(existing.HostConfig.ExtraHosts, desired.ExtraHosts) {
		return false
	}

	return true
}

// compareStringSlices compares two string slices
func compareStringSlices(existing, desired []string) bool {
	if len(existing) != len(desired) {
		return false
	}
	for i, s := range existing {
		if i >= len(desired) || s != desired[i] {
			return false
		}
	}
	return true
}

// compareMounts compares volume mounts
func compareMounts(existing *container.InspectResponse, desired *container.HostConfig) bool {
	if len(existing.HostConfig.Mounts) != len(desired.Mounts) {
		return false
	}

	// Create maps by target path for easier comparison
	existingMountsMap := make(map[string]mount.Mount)
	for _, m := range existing.HostConfig.Mounts {
		existingMountsMap[m.Target] = m
	}

	// Check if all desired mounts exist in the container with matching source and read-only flag
	for _, desiredMount := range desired.Mounts {
		existingMount, exists := existingMountsMap[desiredMount.Target]
		if !exists || existingMount.Source != desiredMount.Source || existingMount.ReadOnly != desiredMount.ReadOnly {
			return false
		}
	}

	return true
}

// comparePortConfig compares port configuration (exposed ports and port bindings)
func comparePortConfig(existing *container.InspectResponse, desired *container.Config, desiredHost *container.HostConfig) bool {
	// Compare exposed ports
	if len(existing.Config.ExposedPorts) != len(desired.ExposedPorts) {
		return false
	}
	for port := range desired.ExposedPorts {
		if _, exists := existing.Config.ExposedPorts[port]; !exists {
			return false
		}
	}

	// Compare port bindings
	if len(existing.HostConfig.PortBindings) != len(desiredHost.PortBindings) {
		return false
	}
	for port, bindings := range desiredHost.PortBindings {
		existingBindings, exists := existing.HostConfig.PortBindings[port]
		if !exists || len(existingBindings) != len(bindings) {
			return false
		}
		for i, binding := range bindings {
			if i >= len(existingBindings) ||
				existingBindings[i].HostIP != binding.HostIP ||
				existingBindings[i].HostPort != binding.HostPort {
				return false
			}
		}
	}

	return true
}

// compareContainerConfig compares an existing container's configuration with the desired configuration
func compareContainerConfig(
	existing *container.InspectResponse,
	desired *container.Config,
	desiredHost *container.HostConfig,
) bool {
	// Compare basic configuration
	if !compareBasicConfig(existing, desired) {
		return false
	}

	// Compare host configuration
	if !compareHostConfig(existing, desiredHost) {
		return false
	}

	// Compare mounts
	if !compareMounts(existing, desiredHost) {
		return false
	}

	// Compare port configuration
	if !comparePortConfig(existing, desired, desiredHost) {
		return false
	}

	// All checks passed, configurations match
	return true
}

// handleExistingContainer checks if an existing container's configuration matches the desired configuration
// Returns true if the container can be reused, false if it was removed and needs to be recreated
func (c *Client) handleExistingContainer(
	ctx context.Context,
	containerID string,
	desiredConfig *container.Config,
	desiredHostConfig *container.HostConfig,
) (bool, error) {
	// Get container info
	inspectResult, err := c.api.ContainerInspect(ctx, containerID, mobyclient.ContainerInspectOptions{})
	if err != nil {
		return false, NewContainerError(err, containerID, fmt.Sprintf("failed to inspect container: %v", err))
	}
	info := inspectResult.Container

	// Compare configurations
	if compareContainerConfig(&info, desiredConfig, desiredHostConfig) {
		// Configurations match, container can be reused

		// Check if the container is running
		if !info.State.Running {
			// Container exists but is not running, start it
			_, err = c.api.ContainerStart(ctx, containerID, mobyclient.ContainerStartOptions{})
			if err != nil {
				return false, NewContainerError(err, containerID, fmt.Sprintf("failed to start existing container: %v", err))
			}
		}

		return true, nil
	}

	// Configurations don't match, we need to recreate the container.
	// Remove only this container, leave any associated networks and containers intact
	// Any proxy containers (like ingress/egress) will have already recreated themselves at this point
	if err := c.removeContainer(ctx, containerID); err != nil {
		return false, err
	}

	// Container was removed and needs to be recreated
	return false, nil
}

// CreateNetwork creates a network following configuration. An internal network
// is created without a host address on its bridge (see internalNetworkOptions).
func (c *Client) createNetwork(
	ctx context.Context,
	name string,
	labels map[string]string,
	internal bool,
) error {
	api := c.networkAPI
	if api == nil {
		if c.client == nil {
			return errors.New("docker client is unavailable")
		}
		api = c.client
	}

	// Check if the network already exists
	// Use name filter for efficiency but verify exact match to avoid partial matching
	networks, err := api.NetworkList(ctx, mobyclient.NetworkListOptions{
		Filters: mobyclient.Filters{}.Add("name", name),
	})
	if err != nil {
		return fmt.Errorf("failed to list networks: %w", err)
	}
	// Verify exact name match from filtered results
	for _, n := range networks.Items {
		if n.Name == name {
			// Network already exists
			if internal {
				warnIfInternalNetworkReachesHost(c.runtimeType, n.Network)
			}
			return nil
		}
	}

	networkCreate := mobyclient.NetworkCreateOptions{
		Driver:   "bridge",
		Internal: internal,
		Labels:   labels,
	}
	if internal {
		networkCreate.Options = internalNetworkOptions(c.runtimeType)
	}

	_, err = api.NetworkCreate(ctx, name, networkCreate)
	if err != nil && networkCreate.Options != nil && errdefs.IsInvalidArgument(err) {
		// Docker Engine 27 rejects gateway mode "isolated". Keep the host off
		// the network over IPv4, which every supported engine can do.
		slog.Warn("container runtime does not support isolated bridge gateways (Docker Engine 28 or later); "+
			"the workload can reach host services over IPv6 if the network has IPv6 enabled",
			"network", name, "error", err)
		networkCreate.Options = legacyInternalNetworkOptions()
		_, err = api.NetworkCreate(ctx, name, networkCreate)
	}
	if err != nil {
		// The existence check above is not atomic with the create: another
		// process (e.g. a second `thv run` sharing the "toolhive-external"
		// network) can create the same network in between. Docker rejects a
		// duplicate name with a conflict error, so treat that as success — the
		// network is already in the state we wanted. Without this, workloads
		// that start concurrently race here and all but one fail to launch.
		if errdefs.IsConflict(err) {
			return nil
		}
		return err
	}
	return nil
}

// getContainerNetworkIP returns a container's IP address on the named network.
// Used to give the ingress proxy a DNS-free upstream address (see proxySpec.UpstreamHost).
func (c *Client) getContainerNetworkIP(ctx context.Context, containerName, networkName string) (string, error) {
	inspectResult, err := c.client.ContainerInspect(ctx, containerName, mobyclient.ContainerInspectOptions{})
	if err != nil {
		return "", fmt.Errorf("failed to inspect container %s: %w", containerName, err)
	}
	netSettings, ok := inspectResult.Container.NetworkSettings.Networks[networkName]
	if !ok {
		return "", fmt.Errorf("network %s not found in container %s network settings", networkName, containerName)
	}
	// EndpointSettings.IPAddress is a netip.Addr; render it to string form.
	if !netSettings.IPAddress.IsValid() {
		return "", fmt.Errorf("container %s has no IP address on network %s", containerName, networkName)
	}
	return netSettings.IPAddress.String(), nil
}

// discoverBridgeGateways returns every gateway and every subnet configured on
// every bridge network. Networks are inspected by immutable ID; a concurrent
// deletion causes one bounded relist before failing closed.
func (c *Client) discoverBridgeGateways(ctx context.Context) ([]netip.Addr, []netip.Prefix, error) {
	api, err := c.bridgeNetworkAPI()
	if err != nil {
		return nil, nil, err
	}

	for attempt := 0; attempt < 2; attempt++ {
		networks, err := api.NetworkList(ctx, mobyclient.NetworkListOptions{})
		if err != nil {
			return nil, nil, fmt.Errorf("list Docker networks: %w", err)
		}

		gateways := make(map[netip.Addr]struct{})
		subnets := make(map[netip.Prefix]struct{})
		relist := false
		bridgeCount := 0
		for _, summary := range networks.Items {
			if summary.Driver != "bridge" {
				continue
			}
			if summary.ID == "" {
				return nil, nil, errors.New("docker daemon returned a bridge network without an ID")
			}
			bridgeCount++
			networkGateways, networkSubnets, err := inspectBridgeNetworkGateways(
				ctx,
				api,
				summary,
				c.runtimeType == runtime.TypePodman,
			)
			if err != nil {
				if errdefs.IsNotFound(err) && attempt == 0 {
					relist = true
					break
				}
				return nil, nil, err
			}
			for _, gateway := range networkGateways {
				gateways[gateway] = struct{}{}
			}
			for _, subnet := range networkSubnets {
				subnets[subnet] = struct{}{}
			}
		}
		if relist {
			continue
		}
		if bridgeCount == 0 || len(gateways) == 0 {
			return nil, nil, errors.New("docker daemon returned no bridge gateways")
		}

		result := slices.Collect(maps.Keys(gateways))
		slices.SortFunc(result, netip.Addr.Compare)
		subnetList := slices.Collect(maps.Keys(subnets))
		slices.SortFunc(subnetList, netip.Prefix.Compare)
		return result, subnetList, nil
	}
	return nil, nil, errors.New("docker bridge networks changed during discovery")
}

func inspectBridgeNetworkGateways(
	ctx context.Context,
	api bridgeNetworkAPI,
	summary network.Summary,
	allowAbsentGateways bool,
) (gateways []netip.Addr, subnets []netip.Prefix, err error) {
	inspected, err := api.NetworkInspect(ctx, summary.ID, mobyclient.NetworkInspectOptions{})
	if err != nil {
		return nil, nil, fmt.Errorf("inspect Docker bridge network %s: %w", summary.ID, err)
	}
	if inspected.Network.ID != summary.ID || inspected.Network.Driver != "bridge" {
		return nil, nil, fmt.Errorf("docker bridge network %s inspection returned inconsistent identity", summary.ID)
	}
	if len(inspected.Network.IPAM.Config) == 0 {
		return nil, nil, fmt.Errorf("docker bridge network %s has no IPAM configuration", summary.ID)
	}

	for _, config := range inspected.Network.IPAM.Config {
		if config.Subnet.IsValid() {
			subnets = append(subnets, config.Subnet.Masked())
		}
		if !config.Gateway.IsValid() {
			if gatewayAbsentByDesign(inspected.Network.Options, config.Subnet) {
				// The host holds no address on this network (for example a
				// workload's internal network), so there is nothing to deny.
				continue
			}
			if allowAbsentGateways {
				// The Podman compatibility transport maps its explicit "<nil>"
				// sentinel to an invalid address. Malformed non-empty values fail
				// during JSON decoding before discovery reaches this case.
				continue
			}
			return nil, nil, fmt.Errorf("docker bridge network %s has an invalid IPAM gateway", summary.ID)
		}
		gateways = append(gateways, config.Gateway.Unmap())
	}
	return gateways, subnets, nil
}

// DeleteNetwork deletes a network by name.
func (c *Client) deleteNetwork(ctx context.Context, name string) error {
	// find the network by name using filter for efficiency but verify exact match
	networks, err := c.client.NetworkList(ctx, mobyclient.NetworkListOptions{
		Filters: mobyclient.Filters{}.Add("name", name),
	})
	if err != nil {
		return err
	}

	// Verify exact name match from filtered results
	var networkToRemove *network.Summary
	for _, n := range networks.Items {
		if n.Name == name {
			networkToRemove = &n
			break
		}
	}

	// If the network does not exist, there is nothing to do here.
	if networkToRemove == nil {
		slog.Debug("network not found, nothing to delete", "name", name)
		return nil
	}

	if _, err := c.client.NetworkRemove(ctx, networkToRemove.ID, mobyclient.NetworkRemoveOptions{}); err != nil {
		return fmt.Errorf("failed to remove network %s: %w", name, err)
	}
	return nil
}

// cleanupFailedIsolation best-effort removes the given sidecars and the internal
// network of a workload whose setup failed. A container is only removed when it
// carries the auxiliary label, because a user workload may be named like a
// sidecar (e.g. "app-egress"). Every sidecar is attempted and the network is
// always deleted, even when an earlier step fails. Failures are logged: the
// original setup error is what the caller needs.
func (c *Client) cleanupFailedIsolation(ctx context.Context, name, networkName string, sidecars []string) {
	var errs []error
	for _, suffix := range sidecars {
		sidecarName := fmt.Sprintf("%s-%s", name, suffix)
		found, err := c.findContainerByName(ctx, sidecarName)
		if err != nil {
			errs = append(errs, fmt.Errorf("find %s container: %w", suffix, err))
			continue
		}
		if found == nil || found.Labels[ToolhiveAuxiliaryWorkloadLabel] != LabelValueTrue {
			continue
		}
		if err := c.removeContainer(ctx, found.ID); err != nil {
			errs = append(errs, fmt.Errorf("remove %s container: %w", suffix, err))
		}
	}
	if err := c.deleteNetwork(ctx, networkName); err != nil {
		errs = append(errs, fmt.Errorf("remove internal network %s: %w", networkName, err))
	}
	if err := errors.Join(errs...); err != nil {
		slog.Warn("failed to fully clean up after failed setup", "name", name, "error", err)
	}
}

// removeContainer removes a container by ID, without removing any associated networks or proxy containers.
func (c *Client) removeContainer(ctx context.Context, containerID string) error {
	_, err := c.api.ContainerRemove(ctx, containerID, mobyclient.ContainerRemoveOptions{
		Force: true,
	})
	if err != nil {
		// If the workload doesn't exist, that's fine - it's already removed
		if errdefs.IsNotFound(err) {
			return nil
		}
		return NewContainerError(err, containerID, fmt.Sprintf("failed to remove container: %v", err))
	}

	return nil
}

// removeProxyContainers removes the MCP server container and any proxy containers.
func (c *Client) removeProxyContainers(
	ctx context.Context,
	containerName string,
	workloadLabels map[string]string,
) error {
	// remove the / if it starts with it
	containerName = strings.TrimPrefix(containerName, "/")

	// If network isolation is not enabled, then there is nothing else to do.
	// NOTE: This check treats all workloads created before the introduction of
	// this label as having network isolation enabled. This is to ensure that they
	// get cleaned up properly during stop/rm. There may be some spurious warnings
	// from the following code, but they can be ignored.
	if !lb.HasNetworkIsolation(workloadLabels) {
		return nil
	}

	// remove egress, ingress, and dns containers
	suffixes := []string{"egress", "ingress", "dns"}

	for _, suffix := range suffixes {
		containerName := fmt.Sprintf("%s-%s", containerName, suffix)
		containerId, err := c.findExistingContainer(ctx, containerName)
		if err != nil {
			slog.Debug("failed to find container", "type", suffix, "name", containerName, "error", err)
			continue
		}
		if containerId == "" {
			continue
		}

		_, err = c.client.ContainerRemove(ctx, containerId, mobyclient.ContainerRemoveOptions{
			Force: true,
		})
		if err != nil {
			if errdefs.IsNotFound(err) {
				continue
			}
			return NewContainerError(err, containerId, fmt.Sprintf("failed to remove %s container: %v", suffix, err))
		}
	}

	return nil
}

// CreateContainer creates a container without starting it
// If options is nil, default options will be used
// convertEnvVars converts a map of environment variables to a slice
func convertEnvVars(envVars map[string]string) []string {
	env := make([]string, 0, len(envVars))
	for k, v := range envVars {
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	return env
}

// readOnlyScratchPaths are the paths given a writable tmpfs when the root
// filesystem is read-only.
var readOnlyScratchPaths = []string{"/tmp", "/var/tmp", "/run"}

// readOnlyScratchTmpfsOptions caps each scratch tmpfs, because MCP containers
// run without memory limits and an uncapped tmpfs could consume host memory.
const readOnlyScratchTmpfsOptions = "rw,nosuid,nodev,noexec,size=64m"

// readOnlyRootfsTmpfs returns the tmpfs mounts for a read-only root filesystem.
//
// Setting them explicitly keeps Docker and Podman consistent: Podman's compat
// API adds its own executable, uncapped tmpfs on /tmp, /var/tmp and /run
// whenever ReadonlyRootfs is set, but only for paths nothing else mounts,
// while Docker adds none. Paths already targeted by a mount are skipped,
// since Docker refuses to start a container with a duplicate mount point.
func readOnlyRootfsTmpfs(mounts []runtime.Mount) map[string]string {
	taken := make(map[string]bool, len(mounts))
	for _, m := range mounts {
		taken[m.Target] = true
	}
	tmpfs := make(map[string]string, len(readOnlyScratchPaths))
	for _, p := range readOnlyScratchPaths {
		if !taken[p] {
			tmpfs[p] = readOnlyScratchTmpfsOptions
		}
	}
	return tmpfs
}

// convertMounts converts internal mount format to Docker mount format
func convertMounts(mounts []runtime.Mount) []mount.Mount {
	result := make([]mount.Mount, 0, len(mounts))
	for _, m := range mounts {
		// All mounts are now bind mounts (removed tmpfs support for overlays)
		result = append(result, mount.Mount{
			Type:     mount.TypeBind,
			Source:   m.Source,
			Target:   m.Target,
			ReadOnly: m.ReadOnly,
		})
	}
	return result
}

// setupExposedPorts configures exposed ports for a container
func setupExposedPorts(config *container.Config, exposedPorts map[string]struct{}) error {
	if len(exposedPorts) == 0 {
		return nil
	}

	config.ExposedPorts = network.PortSet{}
	for port := range exposedPorts {
		networkPort, err := network.ParsePort(strings.Split(port, "/")[0])
		if err != nil {
			return fmt.Errorf("failed to parse port: %w", err)
		}
		config.ExposedPorts[networkPort] = struct{}{}
	}

	return nil
}

// setupPortBindings configures port bindings for a container
func setupPortBindings(hostConfig *container.HostConfig, portBindings map[string][]runtime.PortBinding) error {
	if len(portBindings) == 0 {
		return nil
	}

	hostConfig.PortBindings = network.PortMap{}
	for port, bindings := range portBindings {
		networkPort, err := network.ParsePort(strings.Split(port, "/")[0])
		if err != nil {
			return fmt.Errorf("failed to parse port: %w", err)
		}

		networkBindings := make([]network.PortBinding, len(bindings))
		for i, binding := range bindings {
			hostIP, err := parseHostIP(binding.HostIP)
			if err != nil {
				return fmt.Errorf("failed to parse host IP %q: %w", binding.HostIP, err)
			}
			networkBindings[i] = network.PortBinding{
				HostIP:   hostIP,
				HostPort: binding.HostPort,
			}
		}
		hostConfig.PortBindings[networkPort] = networkBindings
	}

	return nil
}

// parseHostIP converts a host IP string into a netip.Addr. An empty string
// (meaning "all interfaces") maps to the zero netip.Addr, preserving the
// previous behavior where an empty HostIP string was passed through verbatim.
func parseHostIP(hostIP string) (netip.Addr, error) {
	if hostIP == "" {
		return netip.Addr{}, nil
	}
	return netip.ParseAddr(hostIP)
}

func (c *Client) createContainer(
	ctx context.Context,
	containerName string,
	config *container.Config,
	hostConfig *container.HostConfig,
	endpointsConfig map[string]*network.EndpointSettings,
) (string, error) {
	existingID, err := c.findExistingContainer(ctx, containerName)
	if err != nil {
		return "", err
	}

	// If container exists, check if we need to recreate it
	if existingID != "" {
		canReuse, err := c.handleExistingContainer(ctx, existingID, config, hostConfig)
		if err != nil {
			return "", err
		}

		if canReuse {
			// Container exists with the right configuration, return its ID
			return existingID, nil
		}
		// Container was removed and needs to be recreated
	}

	// network config
	networkConfig := &network.NetworkingConfig{
		EndpointsConfig: endpointsConfig,
	}

	id, err := c.createAndStartContainer(ctx, containerName, config, hostConfig, networkConfig)
	if err != nil && errdefs.IsNotFound(err) {
		if _, sharesExternalNetwork := endpointsConfig["toolhive-external"]; sharesExternalNetwork {
			// "toolhive-external" is shared, concurrency-created infrastructure
			// reused by every workload; deleteNetworks removes it opportunistically
			// once it looks like no workload needs it anymore. Under concurrent
			// `thv` processes that teardown can race this container's own creation,
			// so the network can vanish between our create-time existence check and
			// this container actually attaching to it, surfacing as a not-found
			// error from either Create or Start. Recreate it and retry once instead
			// of failing the whole workload for what is a transient condition.
			if recreateErr := c.createExternalNetworks(ctx); recreateErr == nil {
				id, err = c.createAndStartContainer(ctx, containerName, config, hostConfig, networkConfig)
			}
		}
	}
	return id, err
}

// createAndStartContainer creates and starts a container, wrapping any
// Docker API error with contextual information.
func (c *Client) createAndStartContainer(
	ctx context.Context,
	containerName string,
	config *container.Config,
	hostConfig *container.HostConfig,
	networkConfig *network.NetworkingConfig,
) (string, error) {
	resp, err := c.api.ContainerCreate(ctx, mobyclient.ContainerCreateOptions{
		Config:           config,
		HostConfig:       hostConfig,
		NetworkingConfig: networkConfig,
		Platform:         nil,
		Name:             containerName,
	})
	if err != nil {
		return "", NewContainerError(err, "", fmt.Sprintf("failed to create container: %v", err))
	}
	if resp.Warnings != nil {
		//nolint:gosec // G706: warnings from container API response
		slog.Debug("container creation warnings", "warnings", resp.Warnings)
	}

	// Start the container
	_, err = c.api.ContainerStart(ctx, resp.ID, mobyclient.ContainerStartOptions{})
	if err != nil {
		// Docker leaves the container behind in a "created" state on a failed
		// start (e.g. its network vanished underneath it). Clean it up so a
		// caller-driven retry under the same name doesn't collide with it.
		if _, rmErr := c.api.ContainerRemove(ctx, resp.ID, mobyclient.ContainerRemoveOptions{Force: true}); rmErr != nil {
			slog.Debug("failed to remove container after failed start", "id", resp.ID, "error", rmErr)
		}
		return "", NewContainerError(err, resp.ID, fmt.Sprintf("failed to start container: %v", err))
	}

	return resp.ID, nil
}

func (c *Client) createDnsContainer(ctx context.Context, dnsContainerName string,
	attachStdio bool, networkName string, endpointsConfig map[string]*network.EndpointSettings) (string, string, error) {
	slog.Debug("setting up DNS container", "name", dnsContainerName, "image", DnsImage)
	dnsLabels := map[string]string{}
	lb.AddStandardLabels(dnsLabels, dnsContainerName, dnsContainerName, "stdio", 80)
	dnsLabels[ToolhiveAuxiliaryWorkloadLabel] = LabelValueTrue

	// pull the dns image if it is not already pulled
	err := c.imageManager.PullImage(ctx, DnsImage)
	if err != nil {
		// Check if the DNS image exists locally before failing
		_, inspectErr := c.client.ImageInspect(ctx, DnsImage)
		if inspectErr == nil {
			slog.Debug("dns image exists locally, continuing despite pull failure", "image", DnsImage)
		} else {
			return "", "", fmt.Errorf("failed to pull DNS image: %w", err)
		}
	}

	configDns := &container.Config{
		Image:        DnsImage,
		Cmd:          nil,
		Env:          nil,
		Labels:       dnsLabels,
		AttachStdin:  attachStdio,
		AttachStdout: attachStdio,
		AttachStderr: attachStdio,
		OpenStdin:    attachStdio,
		Tty:          false,
	}

	dnsHostConfig := &container.HostConfig{
		Mounts:      nil,
		NetworkMode: container.NetworkMode("bridge"),
		ExtraHosts:  dnsExtraHosts(c.runtimeType),
		CapAdd:      nil,
		CapDrop:     nil,
		SecurityOpt: []string{"label:disable"},
		RestartPolicy: container.RestartPolicy{
			Name: "unless-stopped",
		},
	}

	// now create the dns container
	dnsContainerId, err := c.createContainer(ctx, dnsContainerName, configDns, dnsHostConfig, endpointsConfig)
	if err != nil {
		return "", "", fmt.Errorf("failed to create dns container: %w", err)
	}

	dnsInspectResult, err := c.client.ContainerInspect(ctx, dnsContainerId, mobyclient.ContainerInspectOptions{})
	if err != nil {
		return "", "", fmt.Errorf("failed to inspect DNS container: %w", err)
	}

	dnsNetworkSettings, ok := dnsInspectResult.Container.NetworkSettings.Networks[networkName]
	if !ok {
		return "", "", fmt.Errorf("network %s not found in container's network settings", networkName)
	}
	// EndpointSettings.IPAddress is a netip.Addr; render it back to the string
	// form the callers expect, treating the zero value as an empty address.
	dnsContainerIP := ""
	if dnsNetworkSettings.IPAddress.IsValid() {
		dnsContainerIP = dnsNetworkSettings.IPAddress.String()
	}

	return dnsContainerId, dnsContainerIP, nil
}

func (c *Client) createMcpContainer(
	ctx context.Context,
	name string,
	networkName string,
	image string,
	command []string,
	envVars map[string]string,
	labels map[string]string,
	attachStdio bool,
	permissionConfig *runtime.PermissionConfig,
	additionalDNS string,
	exposedPorts map[string]struct{},
	portBindings map[string][]runtime.PortBinding,
	isolateNetwork bool,
) error {
	// Create container configuration
	config := &container.Config{
		Image:        image,
		Cmd:          command,
		Env:          convertEnvVars(envVars),
		Labels:       labels,
		AttachStdin:  attachStdio,
		AttachStdout: attachStdio,
		AttachStderr: attachStdio,
		OpenStdin:    attachStdio,
		Tty:          false,
	}

	// Create host configuration
	hostConfig := &container.HostConfig{
		Mounts:         convertMounts(permissionConfig.Mounts),
		NetworkMode:    container.NetworkMode(permissionConfig.NetworkMode),
		CapAdd:         permissionConfig.CapAdd,
		CapDrop:        permissionConfig.CapDrop,
		SecurityOpt:    permissionConfig.SecurityOpt,
		Privileged:     permissionConfig.Privileged,
		ReadonlyRootfs: permissionConfig.ReadOnlyRootfs,
		RestartPolicy: container.RestartPolicy{
			Name: "unless-stopped",
		},
	}
	if additionalDNS != "" {
		dnsAddr, err := netip.ParseAddr(additionalDNS)
		if err != nil {
			return NewContainerError(err, "", fmt.Sprintf("invalid additional DNS address %q: %v", additionalDNS, err))
		}
		hostConfig.DNS = []netip.Addr{dnsAddr}
	}
	if permissionConfig.ReadOnlyRootfs {
		hostConfig.Tmpfs = readOnlyRootfsTmpfs(permissionConfig.Mounts)
	}

	// Configure ports if options are provided
	// Setup exposed ports
	if err := setupExposedPorts(config, exposedPorts); err != nil {
		return NewContainerError(err, "", err.Error())
	}

	// Setup port bindings
	if err := setupPortBindings(hostConfig, portBindings); err != nil {
		return NewContainerError(err, "", err.Error())
	}

	// create mcp container
	internalEndpointsConfig := map[string]*network.EndpointSettings{}

	// Check if we have a custom network mode (e.g., "host", "none", etc.)
	if !networking.IsBridgeMode(permissionConfig.NetworkMode) {
		// For custom network modes like "host", "none", etc., don't add any endpoint configurations
		// The NetworkMode in hostConfig will handle the networking
		//nolint:gosec // G706: network mode from permission config
		slog.Debug("using custom network mode", "network_mode", permissionConfig.NetworkMode)
		// Leave internalEndpointsConfig as empty map
	} else if isolateNetwork {
		internalEndpointsConfig[networkName] = &network.EndpointSettings{
			NetworkID: networkName,
		}
	} else {
		// for other workloads such as inspector, add to external network
		internalEndpointsConfig["toolhive-external"] = &network.EndpointSettings{
			NetworkID: "toolhive-external",
		}
	}
	_, err := c.createContainer(ctx, name, config, hostConfig, internalEndpointsConfig)
	if err != nil {
		return fmt.Errorf("failed to create container: %w", err)
	}

	return nil

}

// addEgressEnvVars returns a new map containing all entries from envVars plus
// the HTTP_PROXY/HTTPS_PROXY/NO_PROXY variables for the given egress container.
// The caller's map is never mutated.
func addEgressEnvVars(envVars map[string]string, egressContainerName string) map[string]string {
	return netproxy.AddEgressEnvVars(envVars, egressContainerName)
}

// mergeEnvVars returns a new map containing all entries from base with all
// entries from extra added (extra values overwrite base on conflict). Neither
// input map is mutated.
func mergeEnvVars(base, extra map[string]string) map[string]string {
	return netproxy.MergeEnvVars(base, extra)
}

// setupIngressContainer creates the ingress Squid reverse-proxy container for
// the workload and returns the host-side port it is bound on.
func (c *Client) setupIngressContainer(ctx context.Context, containerName, upstreamHost string, upstreamPort int,
	attachStdio bool, externalEndpointsConfig map[string]*network.EndpointSettings, ingressToken string) (int, error) {
	// A random port avoids every same-image workload racing to bind the same
	// preferred port when starting concurrently (see #6063).
	squidPort, err := networking.FindOrUsePort(0)
	if err != nil {
		return 0, fmt.Errorf("failed to find an available port: %w", err)
	}
	squidExposedPorts := map[string]struct{}{
		fmt.Sprintf("%d/tcp", squidPort): {},
	}
	squidPortBindings := map[string][]runtime.PortBinding{
		fmt.Sprintf("%d/tcp", squidPort): {
			{
				HostIP:   "127.0.0.1",
				HostPort: fmt.Sprintf("%d", squidPort),
			},
		},
	}
	ingressContainerName := fmt.Sprintf("%s-ingress", containerName)
	_, err = createIngressSquidContainer(
		ctx,
		c,
		containerName,
		upstreamHost,
		ingressContainerName,
		attachStdio,
		upstreamPort,
		squidPort,
		squidExposedPorts,
		externalEndpointsConfig,
		squidPortBindings,
		ingressToken,
	)
	if err != nil {
		return 0, fmt.Errorf("failed to create ingress container: %w", err)
	}
	return squidPort, nil

}

func extractFirstPort(options *runtime.DeployWorkloadOptions) (int, error) {
	var firstPort string
	if len(options.ExposedPorts) == 0 {
		return 0, fmt.Errorf("no exposed ports specified in options.ExposedPorts")
	}
	for port := range options.ExposedPorts {
		firstPort = port

		// need to strip the protocol
		firstPort = strings.Split(firstPort, "/")[0]
		break // take only the first one
	}
	firstPortInt, err := strconv.Atoi(firstPort)
	if err != nil {
		return 0, fmt.Errorf("failed to convert port %s to int: %w", firstPort, err)
	}
	return firstPortInt, nil
}

func (c *Client) createExternalNetworks(ctx context.Context) error {
	externalNetworkLabels := map[string]string{}
	lb.AddNetworkLabels(externalNetworkLabels, "toolhive-external")
	err := c.createNetwork(ctx, "toolhive-external", externalNetworkLabels, false)
	if err != nil {
		return err
	}
	return nil
}

func generatePortBindings(labels map[string]string,
	portBindings map[string][]runtime.PortBinding) (map[string][]runtime.PortBinding, int, error) {
	// Clone portBindings so we never mutate the caller's map.
	portBindings = maps.Clone(portBindings)
	var hostPort int
	// check if we need to map to a random port of not
	if _, ok := labels[ToolhiveAuxiliaryWorkloadLabel]; ok && labels[ToolhiveAuxiliaryWorkloadLabel] == LabelValueTrue {
		// find first port
		var err error
		for _, bindings := range portBindings {
			if len(bindings) > 0 {
				hostPortStr := bindings[0].HostPort
				hostPort, err = strconv.Atoi(hostPortStr)
				if err != nil {
					return nil, 0, fmt.Errorf("failed to convert host port %s to int: %w", hostPortStr, err)
				}
				break
			}
		}
	} else {
		// first port binding needs to map to the host port
		// For consistency, we only use FindAvailable for the primary port if it's not already set
		for key, bindings := range portBindings {
			if len(bindings) > 0 {
				hostPortStr := bindings[0].HostPort
				if hostPortStr == "" || hostPortStr == "0" {
					hostPort = networking.FindAvailable()
					if hostPort == 0 {
						return nil, 0, fmt.Errorf("could not find an available port")
					}
					bindings[0].HostPort = fmt.Sprintf("%d", hostPort)
					portBindings[key] = bindings
				} else {
					var err error
					hostPort, err = strconv.Atoi(hostPortStr)
					if err != nil {
						return nil, 0, fmt.Errorf("failed to convert host port %s to int: %w", hostPortStr, err)
					}
				}
				break
			}
		}
	}

	return portBindings, hostPort, nil
}

func (c *Client) stopProxyContainer(ctx context.Context, containerName string, timeoutSeconds int) {
	containerId, err := c.findExistingContainer(ctx, containerName)
	if err != nil {
		slog.Debug("failed to find internal container", "name", containerName, "error", err)
		return
	}
	if containerId == "" {
		return
	}
	if _, err := c.api.ContainerStop(ctx, containerId, mobyclient.ContainerStopOptions{Timeout: &timeoutSeconds}); err != nil {
		slog.Debug("failed to stop internal container", "name", containerName, "error", err)
	}
}

func (c *Client) deleteNetworks(ctx context.Context, containerName string) error {
	// Delete networks if there are no containers using them.
	toolHiveContainers, err := c.client.ContainerList(ctx, mobyclient.ContainerListOptions{
		All:     true,
		Filters: mobyclient.Filters{}.Add("label", "toolhive=true"),
	})
	if err != nil {
		return fmt.Errorf("failed to list containers: %w", err)
	}

	// Delete associated internal network
	networkName := fmt.Sprintf("toolhive-%s-internal", containerName)
	if err := c.deleteNetwork(ctx, networkName); err != nil {
		// just log the error and continue
		slog.Warn("failed to delete network", "name", networkName, "error", err)
	}

	if len(toolHiveContainers.Items) == 0 {
		// remove external network
		if err := c.deleteNetwork(ctx, "toolhive-external"); err != nil {
			// just log the error and continue
			slog.Warn("failed to delete network", "name", "toolhive-external", "error", err)
		}
	}
	return nil
}

func dockerToDomainStatus(status string) runtime.WorkloadStatus {
	// Reference: https://docs.docker.com/reference/cli/docker/container/ls/#status
	switch status {
	case "running":
		return runtime.WorkloadStatusRunning
	case "created", "restarting":
		return runtime.WorkloadStatusStarting
	case "paused", "exited", "dead":
		return runtime.WorkloadStatusStopped
	case "removing": // TODO: add handling new workload creation
		return runtime.WorkloadStatusRemoving
	}
	// We should not reach here.
	return runtime.WorkloadStatusUnknown
}

// findContainerByLabel finds a container by the base name label.
// Returns the container ID if found, empty string otherwise.
func (c *Client) findContainerByLabel(ctx context.Context, workloadName string) (string, error) {
	filterArgs := mobyclient.Filters{}.
		Add("label", "toolhive=true").
		Add("label", fmt.Sprintf("toolhive-basename=%s", workloadName))

	listResult, err := c.api.ContainerList(ctx, mobyclient.ContainerListOptions{
		All:     true,
		Filters: filterArgs,
	})
	if err != nil {
		return "", NewContainerError(err, "", fmt.Sprintf("failed to list containers: %v", err))
	}
	containers := listResult.Items

	if len(containers) == 0 {
		return "", nil
	}

	// If multiple containers have the same base name, prefer the running one
	var containerID string
	for _, cont := range containers {
		if cont.State == "running" {
			containerID = cont.ID
			break
		}
	}
	// If no running container found, use the first one
	if containerID == "" {
		containerID = containers[0].ID
	}

	return containerID, nil
}

// findContainerByExactName finds a container by exact name matching.
// Returns the container ID if found, empty string otherwise.
// Uses container runtime's name filter for efficiency but then verifies exact match to prevent partial matching
func (c *Client) findContainerByExactName(ctx context.Context, workloadName string) (string, error) {
	filterArgs := mobyclient.Filters{}.
		Add("label", "toolhive=true").
		Add("name", workloadName) // Use name filter for efficiency

	listResult, err := c.api.ContainerList(ctx, mobyclient.ContainerListOptions{
		All:     true,
		Filters: filterArgs,
	})
	if err != nil {
		return "", NewContainerError(err, "", fmt.Sprintf("failed to list containers: %v", err))
	}
	containers := listResult.Items

	if len(containers) == 0 {
		return "", nil
	}

	// Verify exact name match from the filtered results (name filter does partial matching)
	// The name in the API has a leading slash, so we need to search for that.
	prefixedName := "/" + workloadName
	for _, cont := range containers {
		// Check if any of the container names match exactly
		if slices.Contains(cont.Names, prefixedName) || slices.Contains(cont.Names, workloadName) {
			return cont.ID, nil
		}
	}

	return "", nil
}

// inspectContainerByName finds a container by the workload name and inspects it.
// It first tries to find by base name label, then falls back to exact name matching.
func (c *Client) inspectContainerByName(ctx context.Context, workloadName string) (container.InspectResponse, error) {
	empty := container.InspectResponse{}

	// First try to find container by base name label
	containerID, err := c.findContainerByLabel(ctx, workloadName)
	if err != nil {
		return empty, err
	}
	if containerID != "" {
		result, err := c.api.ContainerInspect(ctx, containerID, mobyclient.ContainerInspectOptions{})
		return result.Container, err
	}

	// Fall back to exact name matching for backward compatibility
	containerID, err = c.findContainerByExactName(ctx, workloadName)
	if err != nil {
		return empty, err
	}
	if containerID == "" {
		return empty, NewContainerError(runtime.ErrWorkloadNotFound, workloadName, "no containers found")
	}

	result, err := c.api.ContainerInspect(ctx, containerID, mobyclient.ContainerInspectOptions{})
	return result.Container, err
}
