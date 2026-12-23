// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package apple

import (
	"context"
	"io"
	"net/netip"
	"time"

	"github.com/stacklok/toolhive/pkg/container/images"
)

// Constants exposed for external package tests in apple_test.
const (
	ContainerBinary     = containerBinary
	SwVersBinary        = swVersBinary
	ProxyConfigDirLabel = proxyConfigDirLabel
	ProxyOwnerLabel     = proxyOwnerLabel
	ProxyRoleLabel      = proxyRoleLabel
	DeployIDLabel       = deployIDLabel
	ProxyRoleEgress     = proxyRoleEgress
	ProxyRoleIngress    = proxyRoleIngress
	SquidDirPrefix      = squidDirPrefix
	SquidConfigFileName = squidConfigFileName
	ProxyConfigSubdir   = proxyConfigSubdir
	ProxyExtraSubdir    = proxyExtraSubdir
	MaxStderrLineBytes  = maxStderrLineBytes
)

// NewClientWithDependencies constructs a Client with injected test dependencies.
func NewClientWithDependencies(runner CommandRunner, imageManager images.ImageManager) *Client {
	return newClientWithDependencies(runner, imageManager)
}

// SetPollConfigForTest overrides the client's polling interval and timeout for unit tests.
func SetPollConfigForTest(client *Client, interval, timeout time.Duration) {
	client.pollInterval = interval
	client.pollTimeout = timeout
}

// SetDeployLockDirForTest overrides the directory used for deployment locks in tests.
func SetDeployLockDirForTest(client *Client, dir string) {
	client.deployLockDir = dir
}

// SetHostInterfaceAddrsForTest overrides host interface address discovery in tests.
func SetHostInterfaceAddrsForTest(client *Client, fn func() ([]netip.Addr, error)) {
	client.hostInterfaceAddrs = fn
}

// SetCLIVersionForTest overrides the detected apple/container CLI version in tests.
func SetCLIVersionForTest(client *Client, major, minor, patch int) {
	client.cliVersion = cliVersion{major: major, minor: minor, patch: patch}
}

// NewImageManagerWithRunner constructs an ImageManager backed by a mock CommandRunner.
func NewImageManagerWithRunner(runner CommandRunner) *ImageManager {
	return newImageManagerWithRunner(runner)
}

// ParseVersion exposes parseVersion for external package tests.
func ParseVersion(output string) (major, minor, patch int, ok bool) {
	return parseVersion(output)
}

// CheckAvailability exposes checkAvailability for external package tests.
func CheckAvailability(ctx context.Context, runner CommandRunner, goos, goarch string) error {
	return checkAvailability(ctx, runner, goos, goarch)
}

// CheckMacOSVersionForIsolation exposes checkMacOSVersionForIsolation for external package tests.
func CheckMacOSVersionForIsolation(ctx context.Context, runner CommandRunner) error {
	return checkMacOSVersionForIsolation(ctx, runner)
}

// DiscoverGatewayIPs exposes Client.discoverGatewayIPs for external package tests.
func DiscoverGatewayIPs(ctx context.Context, client *Client, requiredNetworks ...string) ([]netip.Addr, error) {
	return client.discoverGatewayIPs(ctx, requiredNetworks...)
}

// ResolveHostGateway exposes Client.resolveHostGateway for external package tests.
func ResolveHostGateway(ctx context.Context, client *Client) (string, error) {
	return client.resolveHostGateway(ctx)
}

// CreateInternalNetwork exposes Client.createInternalNetwork for external package tests.
func CreateInternalNetwork(ctx context.Context, client *Client, workloadName, networkName string) error {
	return client.createInternalNetwork(ctx, workloadName, networkName, "", false, "", nil)
}

// DeleteInternalNetwork exposes Client.deleteInternalNetwork for external package tests.
func DeleteInternalNetwork(ctx context.Context, client *Client, workloadName, networkName string) error {
	return client.deleteInternalNetwork(ctx, workloadName, networkName)
}

// DrainStderr exposes drainStderr for external package tests.
func DrainStderr(stderr io.ReadCloser, workloadName string, done chan<- struct{}) {
	drainStderr(stderr, workloadName, done)
}

// GetContainerNetworkIP exposes Client.getContainerNetworkIP for external package tests.
func GetContainerNetworkIP(ctx context.Context, client *Client, containerName, networkName string) (string, error) {
	return client.getContainerNetworkIP(ctx, containerName, networkName)
}

// WriteProxyConfigDir exposes writeProxyConfigDir for external package tests.
func WriteProxyConfigDir(prefix, fileName string, content []byte) (string, error) {
	return writeProxyConfigDir(prefix, fileName, content)
}

// WriteProxyConfigExtraFile exposes writeProxyConfigExtraFile for external package tests.
func WriteProxyConfigExtraFile(configDir, fileName string, content []byte) (string, error) {
	return writeProxyConfigExtraFile(configDir, fileName, content)
}

// ValidateNetworkMode exposes validateNetworkMode for external package tests.
func ValidateNetworkMode(mode string) error {
	return validateNetworkMode(mode)
}

// CleanupProxyConfigDir exposes cleanupProxyConfigDir for external package tests.
func CleanupProxyConfigDir(dir string) {
	cleanupProxyConfigDir(dir)
}

// IsSafeProxyConfigDir exposes isSafeProxyConfigDir for external package tests.
func IsSafeProxyConfigDir(dir string) bool {
	return isSafeProxyConfigDir(dir)
}

// InternalNetworkName exposes internalNetworkName for external package tests.
func InternalNetworkName(workloadName string) string {
	return internalNetworkName(workloadName)
}

// EgressContainerName exposes egressContainerName for external package tests.
func EgressContainerName(workloadName string) string {
	return egressContainerName(workloadName)
}

// IngressContainerName exposes ingressContainerName for external package tests.
func IngressContainerName(workloadName string) string {
	return ingressContainerName(workloadName)
}
