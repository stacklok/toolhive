// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/container/internal/netproxy"
	"github.com/stacklok/toolhive/pkg/container/runtime"
	lb "github.com/stacklok/toolhive/pkg/labels"
	"github.com/stacklok/toolhive/pkg/networking"
)

const (
	proxyConfigDirLabel = "toolhive-config-dir"
	proxyCPUs           = "1"
	proxyMemory         = "256M"
	defaultNetworkName  = "default"
	squidConfigMountDir = "/etc/toolhive-squid"
	squidConfigFileName = "squid.conf"
	envoyConfigMountDir = "/etc/toolhive-envoy"
	envoyConfigFileName = "envoy.json"
	squidDirPrefix      = "toolhive-apple-squid-"
	envoyDirPrefix      = "toolhive-apple-envoy-"
	proxyConfigSubdir   = "config"
)

// maxAppleNameLen is the longest container ID or network name apple/container
// accepts; longer names are rejected as invalid IDs.
const maxAppleNameLen = 63

// boundedResourceName returns prefix+base+suffix when it fits within
// maxAppleNameLen. Otherwise it truncates base and appends a short hash of the
// full base, so derived names stay deterministic and unique per workload.
func boundedResourceName(prefix, base, suffix string) string {
	candidate := prefix + base + suffix
	if len(candidate) <= maxAppleNameLen {
		return candidate
	}

	sum := sha256.Sum256([]byte(base))
	hash := hex.EncodeToString(sum[:4])
	maxBaseLen := maxAppleNameLen - len(prefix) - 1 - len(hash) - len(suffix)
	trimmed := base
	if len(trimmed) > maxBaseLen {
		trimmed = trimmed[:maxBaseLen]
	}
	trimmed = strings.TrimRight(trimmed, "-._")
	if trimmed == "" {
		return prefix + hash + suffix
	}
	return prefix + trimmed + "-" + hash + suffix
}

func internalNetworkName(workloadName string) string {
	return boundedResourceName("toolhive-", workloadName, "-internal")
}

func egressContainerName(workloadName string) string {
	return boundedResourceName("", workloadName, "-egress")
}

func ingressContainerName(workloadName string) string {
	return boundedResourceName("", workloadName, "-ingress")
}

// validateNetworkMode refuses network modes that would join a ToolHive-managed
// internal network or share another container's network namespace.
func validateNetworkMode(mode string) error {
	if networking.IsBridgeMode(mode) || strings.EqualFold(mode, "host") || strings.EqualFold(mode, "none") {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(mode), "toolhive-") {
		return fmt.Errorf("network mode %q is not allowed: it names a network managed by ToolHive", mode)
	}
	if strings.HasPrefix(strings.ToLower(mode), "container:") {
		return fmt.Errorf("network mode %q is not allowed: container network namespace sharing is not supported", mode)
	}
	return nil
}

// isEmptyJSONResult reports whether trimmed CLI JSON output describes no
// objects, matching how parseInspectOutput treats absent results.
func isEmptyJSONResult(trimmed []byte) bool {
	return len(trimmed) == 0 || bytes.Equal(trimmed, []byte("[]")) || bytes.Equal(trimmed, []byte("null"))
}

func (client *Client) listNetworks(ctx context.Context) ([]appleNetworkJSON, error) {
	out, err := client.runner.Run(ctx, containerBinary, "network", "list", "--format", "json")
	if err != nil {
		return nil, fmt.Errorf("failed to list Apple container networks: %w", err)
	}
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var networks []appleNetworkJSON
	if err := json.Unmarshal(trimmed, &networks); err != nil {
		return nil, fmt.Errorf("failed to parse Apple container network list: %w", err)
	}
	return networks, nil
}

func (client *Client) discoverGatewayIPs(ctx context.Context, requiredNetworks ...string) ([]netip.Addr, error) {
	networks, err := client.listNetworks(ctx)
	if err != nil {
		return nil, err
	}
	return extractGatewayIPs(networks, requiredNetworks...)
}

func (client *Client) discoverIsolationNetworkInfo(
	ctx context.Context,
	internalNet string,
) (gatewayIPs []netip.Addr, bridgeSubnets []netip.Prefix, internalSubnets []netip.Prefix, err error) {
	networks, err := client.listNetworks(ctx)
	if err != nil {
		return nil, nil, nil, err
	}

	gatewayIPs, err = extractGatewayIPs(networks, defaultNetworkName, internalNet)
	if err != nil {
		return nil, nil, nil, err
	}

	internalSubnets, err = extractNetworkSubnets(networks, internalNet)
	if err != nil {
		return nil, nil, nil, err
	}

	bridgeSubnets = extractAllNetworkSubnets(networks)
	return gatewayIPs, bridgeSubnets, internalSubnets, nil
}

func extractGatewayIPs(networks []appleNetworkJSON, requiredNetworks ...string) ([]netip.Addr, error) {
	gatewayIPs := make([]netip.Addr, 0, len(networks))
	seenNetworks := make(map[string]struct{}, len(networks))
	for _, netInfo := range networks {
		raw := stripCIDR(netInfo.Status.IPv4Gateway)
		if raw == "" {
			continue
		}
		addr, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			slog.Debug("ignoring invalid Apple network gateway address",
				"network", netInfo.ID, "gateway", netInfo.Status.IPv4Gateway, "error", parseErr)
			continue
		}
		gatewayIPs = append(gatewayIPs, addr)
		seenNetworks[netInfo.ID] = struct{}{}
	}

	if len(gatewayIPs) == 0 {
		return nil, fmt.Errorf("could not discover any Apple container network gateway IPs")
	}

	for _, reqNet := range requiredNetworks {
		if reqNet == "" {
			continue
		}
		if _, ok := seenNetworks[reqNet]; !ok {
			return nil, fmt.Errorf("could not discover gateway IP for required Apple container network %q", reqNet)
		}
	}

	slices.SortFunc(gatewayIPs, netip.Addr.Compare)
	return slices.Compact(gatewayIPs), nil
}

// extractNetworkSubnets returns the CIDR subnets of networkName from the Apple
// container network list. The egress proxy admits clients only from the
// workload's internal network, so this fails closed when no valid subnet is
// reported rather than leave the proxy without that rule.
func extractNetworkSubnets(networks []appleNetworkJSON, networkName string) ([]netip.Prefix, error) {
	for _, netInfo := range networks {
		if netInfo.ID != networkName {
			continue
		}
		var subnets []netip.Prefix
		for _, raw := range []string{netInfo.Status.IPv4Subnet, netInfo.Status.IPv6Subnet} {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			prefix, err := netip.ParsePrefix(trimmed)
			if err != nil {
				return nil, fmt.Errorf("apple container network %q has invalid subnet %q: %w", networkName, trimmed, err)
			}
			subnets = append(subnets, prefix.Masked())
		}
		// Fallback for older CLI schemas or fixtures that report the CIDR prefix
		// on ipv4Gateway (for example "192.168.70.1/24") without ipv4Subnet.
		if len(subnets) == 0 && strings.Contains(netInfo.Status.IPv4Gateway, "/") {
			prefix, err := netip.ParsePrefix(strings.TrimSpace(netInfo.Status.IPv4Gateway))
			if err == nil {
				subnets = append(subnets, prefix.Masked())
			}
		}
		if len(subnets) == 0 {
			return nil, fmt.Errorf("could not discover subnet for Apple container network %q", networkName)
		}
		return subnets, nil
	}
	return nil, fmt.Errorf("apple container network %q not found when discovering subnets", networkName)
}

// extractAllNetworkSubnets returns the sorted, unique CIDR subnets reported
// across all Apple container networks so allow-any-host and wildcard profiles
// cannot reach other containers on any vmnet network unless --allow-docker-gateway
// is set.
func extractAllNetworkSubnets(networks []appleNetworkJSON) []netip.Prefix {
	var subnets []netip.Prefix
	for _, netInfo := range networks {
		found := false
		for _, raw := range []string{netInfo.Status.IPv4Subnet, netInfo.Status.IPv6Subnet} {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if prefix, err := netip.ParsePrefix(trimmed); err == nil {
				subnets = append(subnets, prefix.Masked())
				found = true
			}
		}
		if !found && strings.Contains(netInfo.Status.IPv4Gateway, "/") {
			if prefix, err := netip.ParsePrefix(strings.TrimSpace(netInfo.Status.IPv4Gateway)); err == nil {
				subnets = append(subnets, prefix.Masked())
			}
		}
	}
	slices.SortFunc(subnets, netip.Prefix.Compare)
	return slices.Compact(subnets)
}

func (client *Client) resolveHostGateway(ctx context.Context) (string, error) {
	networks, err := client.listNetworks(ctx)
	if err != nil {
		return "", err
	}

	fallback := ""
	for _, netInfo := range networks {
		raw := stripCIDR(netInfo.Status.IPv4Gateway)
		if raw == "" {
			continue
		}
		addr, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			continue
		}
		if netInfo.ID == defaultNetworkName {
			return addr.String(), nil
		}
		if fallback == "" {
			fallback = addr.String()
		}
	}

	if fallback != "" {
		return fallback, nil
	}

	return "", fmt.Errorf("could not determine host gateway IP from Apple container networks")
}

// createInternalNetwork ensures an isolated per-workload Apple vmnet network
// exists. Note that apple/container's `--internal` flag creates a macOS vmnet
// `hostOnly` network: direct internet egress, the default vmnet gateway, and
// host loopback (127.0.0.1) listeners are unreachable from containers on this
// network, and Squid/Envoy deny proxied traffic to all discovered gateway IPs
// unless AllowDockerGateway is set. However, macOS host services bound to
// wildcard addresses (0.0.0.0) remain directly reachable on this internal
// network's own vmnet gateway IP without traversing the proxy.
func (client *Client) createInternalNetwork(ctx context.Context, networkName string) error {
	out, err := client.runner.Run(ctx, containerBinary, "network", "inspect", "--", networkName)
	if err == nil {
		if !isEmptyJSONResult(bytes.TrimSpace(out)) {
			return nil
		}
	} else if !isNotFoundError(err) {
		return fmt.Errorf("failed to inspect Apple container network %q: %w", networkName, err)
	}

	networkLabels := map[string]string{}
	lb.AddNetworkLabels(networkLabels, networkName)

	args := []string{"network", "create", "--internal"}
	args = appendSortedLabels(args, networkLabels)
	args = append(args, "--", networkName)

	if _, err := client.runner.Run(ctx, containerBinary, args...); err != nil {
		return fmt.Errorf("failed to create internal Apple container network %q: %w", networkName, err)
	}
	return nil
}

func (client *Client) deleteInternalNetwork(ctx context.Context, networkName string) error {
	if _, err := client.runner.Run(ctx, containerBinary, "network", "delete", "--", networkName); err != nil {
		if isNotFoundError(err) {
			return nil
		}
		// apple/container 1.7+ reports missing networks on delete as a generic
		// "failed to delete one or more networks" error; verify via inspect.
		if strings.Contains(strings.ToLower(err.Error()), "failed to delete one or more networks") {
			out, inspectErr := client.runner.Run(ctx, containerBinary, "network", "inspect", "--", networkName)
			if isNotFoundError(inspectErr) {
				return nil
			}
			if inspectErr == nil && isEmptyJSONResult(bytes.TrimSpace(out)) {
				return nil
			}
		}
		return fmt.Errorf("failed to delete internal Apple container network %q: %w", networkName, err)
	}
	return nil
}

func (client *Client) getContainerNetworkIP(
	ctx context.Context,
	containerName, networkName string,
) (string, error) {
	pollTimeout := client.pollTimeout
	if pollTimeout <= 0 {
		pollTimeout = defaultPollTimeout
	}
	pollInterval := client.pollInterval
	if pollInterval <= 0 {
		pollInterval = defaultPollInterval
	}

	deadline := time.Now().Add(pollTimeout)
	for {
		cont, err := client.inspectContainer(ctx, containerName)
		if err == nil {
			if ipAddr := extractNetworkIP(cont.Networks, networkName); ipAddr != "" {
				return ipAddr, nil
			}
			status := appleToDomainStatus(cont.Status)
			if status == runtime.WorkloadStatusStopped || status == runtime.WorkloadStatusError {
				return "", fmt.Errorf(
					"container %q entered %s state (%s) before receiving an IPv4 address on network %q",
					containerName, status, cont.Status, networkName,
				)
			}
		} else if !errors.Is(err, runtime.ErrContainerNotFound) {
			return "", fmt.Errorf("failed to inspect container %q while resolving network IP: %w", containerName, err)
		}

		remaining := time.Until(deadline)
		if remaining <= 0 {
			return "", fmt.Errorf(
				"timed out waiting for container %q to receive an IPv4 address on network %q",
				containerName, networkName,
			)
		}

		waitDur := min(pollInterval, remaining)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return "", ctx.Err()
		case <-timer.C:
		}
	}
}

func extractNetworkIP(networks []appleContainerNetworkJSON, networkName string) string {
	for _, netInfo := range networks {
		if netInfo.Network != networkName {
			continue
		}
		raw := stripCIDR(netInfo.IPv4Address)
		if raw == "" {
			continue
		}
		if addr, err := netip.ParseAddr(raw); err == nil {
			return addr.String()
		}
	}
	return ""
}

func (client *Client) ensureProxyImage(ctx context.Context, imageName string) error {
	if err := client.imageManager.PullImage(ctx, imageName); err != nil {
		exists, inspectErr := client.imageManager.ImageExists(ctx, imageName)
		if inspectErr != nil || !exists {
			return fmt.Errorf("failed to pull proxy image %q: %w", imageName, err)
		}
		slog.Debug("proxy image exists locally, continuing despite pull failure", "image", imageName)
	}
	return nil
}

func (client *Client) setupEgressProxy(
	ctx context.Context,
	backend string,
	spec netproxy.Spec,
	internalNet string,
) (string, string, error) {
	proxyName := egressContainerName(spec.WorkloadName)

	var (
		imageName       string
		configDir       string
		mountDir        string
		proxyCmd        []string
		blockedPagePath string
		err             error
	)

	if backend == netproxy.BackendEnvoy {
		bootstrap := netproxy.BuildEgressBootstrap(spec)
		data, marshalErr := json.MarshalIndent(bootstrap, "", "  ")
		if marshalErr != nil {
			return "", "", fmt.Errorf("failed to marshal Envoy egress bootstrap: %w", marshalErr)
		}
		configDir, err = writeProxyConfigDir(envoyDirPrefix, envoyConfigFileName, data)
		if err != nil {
			return "", "", err
		}
		imageName = netproxy.GetEnvoyImage()
		mountDir = envoyConfigMountDir
		proxyCmd = []string{"-c", path.Join(envoyConfigMountDir, envoyConfigFileName)}
	} else {
		blocked := spec.BlockedDestinations(netproxy.SquidNilProfileAllowsAll)
		conf := netproxy.BuildEgressSquidConf(
			spec.Permissions,
			spec.WorkloadName,
			spec.AllowDockerGateway,
			spec.GatewayIPs,
			spec.InternalSubnets,
			blocked,
		)
		configDir, err = writeProxyConfigDir(squidDirPrefix, squidConfigFileName, []byte(conf))
		if err != nil {
			return "", "", err
		}
		if len(blocked) > 0 {
			blockedPagePath, err = writeProxyConfigExtraFile(configDir, netproxy.SquidBlockedPageName, []byte(netproxy.SquidBlockedPage))
			if err != nil {
				cleanupProxyConfigDir(configDir)
				return "", "", err
			}
		}
		imageName = netproxy.GetSquidImage()
		mountDir = squidConfigMountDir
		proxyCmd = []string{"-f", path.Join(squidConfigMountDir, squidConfigFileName)}
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			cleanupProxyConfigDir(configDir)
		}
	}()

	if err := client.ensureProxyImage(ctx, imageName); err != nil {
		return "", "", err
	}

	if err := client.removeManagedContainer(ctx, proxyName); err != nil {
		return "", "", fmt.Errorf("failed to replace egress proxy container %q: %w", proxyName, err)
	}

	args := buildProxyRunArgs(proxyName, backend, imageName, internalNet, true, configDir, mountDir, blockedPagePath, 0, proxyCmd)
	if _, err := client.runner.Run(ctx, containerBinary, args...); err != nil {
		return "", "", fmt.Errorf("failed to start egress proxy container %q: %w", proxyName, err)
	}

	egressIP, err := client.getContainerNetworkIP(ctx, proxyName, internalNet)
	if err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
		defer cancel()
		_, _ = client.runner.Run(cleanupCtx, containerBinary, "delete", "--force", "--", proxyName)
		return "", "", fmt.Errorf("failed to resolve egress proxy IP for %q: %w", proxyName, err)
	}

	cleanupOnErr = false
	return egressIP, configDir, nil
}

func (client *Client) setupIngressProxy(
	ctx context.Context,
	backend string,
	spec netproxy.Spec,
	internalNet string,
) (int, string, error) {
	if err := netproxy.ValidateIngressToken(spec.IngressToken); err != nil {
		return 0, "", err
	}

	hostPort, err := networking.FindOrUsePort(0)
	if err != nil {
		return 0, "", fmt.Errorf("failed to allocate ingress host port: %w", err)
	}

	proxyName := ingressContainerName(spec.WorkloadName)

	var (
		imageName string
		configDir string
		mountDir  string
		proxyCmd  []string
	)

	if backend == netproxy.BackendEnvoy {
		bootstrap := netproxy.BuildIngressBootstrap(spec, hostPort)
		data, marshalErr := json.MarshalIndent(bootstrap, "", "  ")
		if marshalErr != nil {
			return 0, "", fmt.Errorf("failed to marshal Envoy ingress bootstrap: %w", marshalErr)
		}
		configDir, err = writeProxyConfigDir(envoyDirPrefix, envoyConfigFileName, data)
		if err != nil {
			return 0, "", err
		}
		imageName = netproxy.GetEnvoyImage()
		mountDir = envoyConfigMountDir
		proxyCmd = []string{"-c", path.Join(envoyConfigMountDir, envoyConfigFileName)}
	} else {
		conf := netproxy.BuildIngressSquidConf(
			spec.WorkloadName,
			spec.UpstreamHost,
			spec.UpstreamPort,
			hostPort,
			spec.IngressToken,
		)
		configDir, err = writeProxyConfigDir(squidDirPrefix, squidConfigFileName, []byte(conf))
		if err != nil {
			return 0, "", err
		}
		imageName = netproxy.GetSquidImage()
		mountDir = squidConfigMountDir
		proxyCmd = []string{"-f", path.Join(squidConfigMountDir, squidConfigFileName)}
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			cleanupProxyConfigDir(configDir)
		}
	}()

	if err := client.ensureProxyImage(ctx, imageName); err != nil {
		return 0, "", err
	}

	if err := client.removeManagedContainer(ctx, proxyName); err != nil {
		return 0, "", fmt.Errorf("failed to replace ingress proxy container %q: %w", proxyName, err)
	}

	args := buildProxyRunArgs(proxyName, backend, imageName, internalNet, false, configDir, mountDir, "", hostPort, proxyCmd)
	if _, err := client.runner.Run(ctx, containerBinary, args...); err != nil {
		return 0, "", fmt.Errorf("failed to start ingress proxy container %q: %w", proxyName, err)
	}

	cleanupOnErr = false
	return hostPort, configDir, nil
}

func buildProxyRunArgs(
	proxyName string,
	backend string,
	imageName string,
	internalNet string,
	attachDefaultNetwork bool,
	configDir string,
	mountDir string,
	blockedPagePath string,
	publishPort int,
	proxyCmd []string,
) []string {
	proxyLabels := map[string]string{}
	lb.AddStandardLabels(proxyLabels, proxyName, proxyName, "stdio", 80)
	proxyLabels[netproxy.AuxiliaryWorkloadLabel] = netproxy.LabelValueTrue
	proxyLabels[proxyConfigDirLabel] = configDir

	args := []string{
		"run", "-d",
		"--name", proxyName,
		"--cpus", proxyCPUs,
		"--memory", proxyMemory,
	}
	if attachDefaultNetwork {
		args = append(args, "--network", defaultNetworkName)
	}
	mountSource := filepath.Join(configDir, proxyConfigSubdir)
	args = append(args,
		"--network", internalNet,
		"--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", mountSource, mountDir),
	)

	if backend == netproxy.BackendEnvoy {
		args = append(args, "--cap-drop", "ALL")
	} else {
		args = append(args, "--cap-add", "CAP_SETUID", "--cap-add", "CAP_SETGID")
		if publishPort > 0 {
			// Ingress only: an empty read-only tmpfs over the packaged error
			// templates so Squid error pages never echo the ingress token.
			args = append(args, "--tmpfs", netproxy.SquidErrorTemplatesDir+":ro,size=16k")
		} else if blockedPagePath != "" {
			// Egress only: mount the refusal page where Squid looks for templates.
			args = append(args, "--volume", fmt.Sprintf("%s:%s:ro", blockedPagePath, netproxy.SquidBlockedPagePath))
		}
	}

	if publishPort > 0 {
		portStr := strconv.Itoa(publishPort)
		args = append(args, "-p", fmt.Sprintf("127.0.0.1:%s:%s/tcp", portStr, portStr))
	}

	args = appendSortedLabels(args, proxyLabels)
	args = append(args, "--", imageName)
	if len(proxyCmd) > 0 {
		args = append(args, proxyCmd...)
	}
	return args
}

func (client *Client) stopProxyContainers(ctx context.Context, workloadName string) {
	proxyNames := []string{
		egressContainerName(workloadName),
		ingressContainerName(workloadName),
	}
	for _, proxyName := range proxyNames {
		if _, err := client.runner.Run(
			ctx, containerBinary, "stop", "--time", strconv.Itoa(stopTimeoutSeconds), "--", proxyName,
		); err != nil && !isNotFoundError(err) {
			slog.Debug("failed to stop proxy container", "name", proxyName, "error", err)
		}
	}
}

func (client *Client) removeProxyContainers(ctx context.Context, workloadName string) {
	proxyNames := []string{
		egressContainerName(workloadName),
		ingressContainerName(workloadName),
	}
	for _, proxyName := range proxyNames {
		if err := client.removeManagedContainer(ctx, proxyName); err != nil {
			slog.Warn("failed to remove proxy container", "name", proxyName, "error", err)
		}
	}
}

// removeManagedContainer force-deletes containerName and its bind-mounted proxy
// config directory. A missing container is not an error. A container that does
// not carry the ToolHive label is left untouched and reported as an error, so a
// name collision never deletes a container ToolHive did not create. The config
// directory is removed only after the container is gone, never from under a
// container that failed to delete.
func (client *Client) removeManagedContainer(ctx context.Context, containerName string) error {
	cont, err := client.inspectContainer(ctx, containerName)
	if errors.Is(err, runtime.ErrContainerNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("failed to inspect container %q: %w", containerName, err)
	}
	if !isToolHiveManaged(cont) {
		return fmt.Errorf("container %q exists but is not managed by ToolHive", containerName)
	}

	_, delErr := client.runner.Run(ctx, containerBinary, "delete", "--force", "--", containerName)
	if delErr != nil && !isNotFoundError(delErr) {
		return fmt.Errorf("failed to delete container %q: %w", containerName, delErr)
	}

	if configDir := cont.Configuration.Labels[proxyConfigDirLabel]; configDir != "" {
		cleanupProxyConfigDir(configDir)
	}
	return nil
}

// writeProxyConfigDir creates a private (0700) temporary directory containing
// a traversable (0755) config subdirectory and a world-readable (0644) config
// file. The private outer directory keeps other local users from reading
// ingress tokens on disk, while mounting the inner config subdirectory via
// VirtioFS lets non-root proxy users inside the Linux VM read the config.
func writeProxyConfigDir(prefix, fileName string, content []byte) (string, error) {
	dir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", fmt.Errorf("failed to create temporary proxy config directory: %w", err)
	}
	if strings.Contains(dir, ",") {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("temporary proxy config directory %q contains a comma, which is incompatible with --mount", dir)
	}

	// Keep the outer directory private (0700) so other local users cannot
	// traverse into it and read the ingress token.
	//nolint:gosec // G302: directory requires execute bit for owner traversal (0700)
	if err := os.Chmod(dir, 0o700); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("failed to set proxy config root directory permissions: %w", err)
	}

	subDir := filepath.Join(dir, proxyConfigSubdir)
	//nolint:gosec // G301: mounted via VirtioFS so non-root container UIDs (squid/envoy) can traverse it; parent is 0700
	if err := os.Mkdir(subDir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("failed to create proxy config subdirectory: %w", err)
	}
	// Chmod explicitly because Mkdir is subject to the process umask.
	//nolint:gosec // G302: mounted via VirtioFS so non-root container UIDs (squid/envoy) can traverse it; parent is 0700
	if err := os.Chmod(subDir, 0o755); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("failed to set proxy config subdirectory permissions: %w", err)
	}

	filePath := filepath.Join(subDir, fileName)
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("failed to write proxy config file %q: %w", fileName, err)
	}
	// Chmod explicitly because WriteFile is subject to the process umask.
	//nolint:gosec // G302: config must be readable by non-root container UIDs (squid/envoy); parent dir is 0700
	if err := os.Chmod(filePath, 0o644); err != nil {
		_ = os.RemoveAll(dir)
		return "", fmt.Errorf("failed to set proxy config file permissions: %w", err)
	}

	return dir, nil
}

func writeProxyConfigExtraFile(configDir, fileName string, content []byte) (string, error) {
	filePath := filepath.Join(configDir, proxyConfigSubdir, fileName)
	if err := os.WriteFile(filePath, content, 0o600); err != nil {
		return "", fmt.Errorf("failed to write proxy config file %q: %w", fileName, err)
	}
	// Chmod explicitly because WriteFile is subject to the process umask.
	//nolint:gosec // G302: file must be readable by non-root container UIDs (squid/envoy); parent dir is 0700
	if err := os.Chmod(filePath, 0o644); err != nil {
		return "", fmt.Errorf("failed to set proxy config file permissions: %w", err)
	}
	return filePath, nil
}

func cleanupProxyConfigDir(dir string) {
	if !isSafeProxyConfigDir(dir) {
		slog.Debug("skipping cleanup of non-managed proxy config directory", "dir", dir)
		return
	}
	if err := os.RemoveAll(filepath.Clean(dir)); err != nil {
		slog.Debug("failed to remove proxy config directory", "dir", dir, "error", err)
	}
}

func isSafeProxyConfigDir(dir string) bool {
	if strings.TrimSpace(dir) == "" || !filepath.IsAbs(dir) {
		return false
	}

	cleaned := filepath.Clean(dir)
	base := filepath.Base(cleaned)
	if !strings.HasPrefix(base, squidDirPrefix) && !strings.HasPrefix(base, envoyDirPrefix) {
		return false
	}

	parent := filepath.Dir(cleaned)
	rawTempDir := filepath.Clean(os.TempDir())
	if parent == rawTempDir {
		return true
	}

	resolvedTempDir, tempErr := filepath.EvalSymlinks(rawTempDir)
	if tempErr != nil {
		return false
	}
	if parent == filepath.Clean(resolvedTempDir) {
		return true
	}

	resolvedParent, parentErr := filepath.EvalSymlinks(parent)
	if parentErr != nil {
		return false
	}
	return filepath.Clean(resolvedParent) == filepath.Clean(resolvedTempDir)
}
