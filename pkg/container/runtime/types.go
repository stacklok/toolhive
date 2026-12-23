// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package runtime provides interfaces and types for container runtimes,
// including creating, starting, stopping, and monitoring containers.
package runtime

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/stacklok/toolhive-core/env"
	"github.com/stacklok/toolhive-core/httperr"
	"github.com/stacklok/toolhive-core/permissions"
	"github.com/stacklok/toolhive/pkg/ignore"
)

// WorkloadStatus is an enum representing the possible statuses of a workload.
type WorkloadStatus string

const (
	// WorkloadStatusRunning indicates that the workload is currently running.
	WorkloadStatusRunning WorkloadStatus = "running"
	// WorkloadStatusStopped indicates that the workload is stopped.
	WorkloadStatusStopped WorkloadStatus = "stopped"
	// WorkloadStatusError indicates that the workload has encountered an error
	// during creation/stop/restart/delete.
	WorkloadStatusError WorkloadStatus = "error"
	// WorkloadStatusStarting indicates that the workload is being started.
	WorkloadStatusStarting WorkloadStatus = "starting"
	// WorkloadStatusStopping indicates that the workload is being stopped.
	WorkloadStatusStopping WorkloadStatus = "stopping"
	// WorkloadStatusUnhealthy indicates that the workload is running, but is
	// in an inconsistent state which prevents normal operation.
	WorkloadStatusUnhealthy WorkloadStatus = "unhealthy"
	// WorkloadStatusRemoving indicates that the workload is being removed.
	WorkloadStatusRemoving WorkloadStatus = "removing"
	// WorkloadStatusUnknown indicates that the workload status is unknown.
	WorkloadStatusUnknown WorkloadStatus = "unknown"
	// WorkloadStatusUnauthenticated indicates that the workload is running but
	// cannot authenticate with the remote MCP server (e.g., expired refresh token).
	WorkloadStatusUnauthenticated WorkloadStatus = "unauthenticated"
	// WorkloadStatusAuthRetrying indicates that background authentication
	// refresh is failing transiently and the monitor is still retrying.
	// The workload may recover on its own (→ Running) or be marked
	// unauthenticated when the configured ceiling is exceeded
	// (→ Unauthenticated). Hot requests fail fast with 503+Retry-After
	// while in this state.
	WorkloadStatusAuthRetrying WorkloadStatus = "auth_retrying"
	// WorkloadStatusPolicyStopped indicates that the workload was stopped by
	// policy enforcement. The StatusContext field carries the human-readable reason.
	WorkloadStatusPolicyStopped WorkloadStatus = "policy_stopped"
)

// ContainerInfo represents information about a container
// TODO: Consider merging this with workloads.Workload
type ContainerInfo struct {
	// Name is the container name
	Name string
	// Image is the container image
	Image string
	// Status is the container status
	// This is usually some human-readable context.
	Status string
	// State is the container state
	State WorkloadStatus
	// Created is the container creation timestamp
	Created time.Time
	// StartedAt is when the container was last started (changes on restart)
	StartedAt time.Time
	// Labels is the container labels
	Labels map[string]string
	// Ports is the container port mappings
	Ports []PortMapping
}

// IsRunning returns true if the container is currently running.
func (c *ContainerInfo) IsRunning() bool {
	return c.State == WorkloadStatusRunning
}

// PortMapping represents a port mapping for a container
type PortMapping struct {
	// ContainerPort is the port inside the container
	ContainerPort int
	// HostPort is the port on the host
	HostPort int
	// Protocol is the protocol (tcp, udp)
	Protocol string
}

// Deployer contains the methods to start and stop a workload.
// This is intended as a subset of the Runtime interface for
// the runner code.
type Deployer interface {
	// DeployWorkload creates and starts a complete workload deployment.
	// This includes the primary container, any required sidecars, networking setup,
	// volume mounts, and service configuration. The workload is started as part
	// of this operation, making it immediately available for use.
	//
	// Parameters:
	// - image: The primary container image to deploy
	// - name: The workload name (used for identification and networking)
	// - command: Command to run in the primary container
	// - envVars: Environment variables for the primary container
	// - labels: Labels to apply to all workload components
	// - permissionProfile: Security and permission configuration
	// - transportType: Communication transport (sse, stdio, etc.)
	// - options: Additional deployment options (ports, sidecars, etc.)
	//
	// Returns the workload ID for subsequent operations.
	// If options is nil, default options will be used.
	//todo: make args a struct to reduce number of args (linter going crazy)
	DeployWorkload(
		ctx context.Context,
		image, name string,
		command []string,
		envVars, labels map[string]string,
		permissionProfile *permissions.Profile,
		transportType string,
		options *DeployWorkloadOptions,
		isolateNetwork bool,
	) (int, error)

	// StopWorkload gracefully stops a running workload and all its components.
	// This includes stopping the primary container, sidecars, and cleaning up
	// any associated network resources. The workload remains available for restart.
	StopWorkload(ctx context.Context, workloadName string) error

	// AttachToWorkload establishes a direct connection to the primary container
	// of the workload for interactive communication. This is typically used
	// for stdio transport where direct input/output streaming is required.
	AttachToWorkload(ctx context.Context, workloadName string) (io.WriteCloser, io.ReadCloser, error)

	// IsWorkloadRunning checks if a workload is currently running and healthy.
	// This verifies that the primary container is running and that any
	// required sidecars are also operational.
	IsWorkloadRunning(ctx context.Context, workloadName string) (bool, error)
}

// Runtime defines the interface for container runtimes that manage workloads.
//
// A workload in ToolHive represents a complete deployment unit that may consist of:
// - Primary MCP server container
// - Sidecar containers (for logging, monitoring, proxying, etc.)
// - Network configurations and port mappings
// - Volume mounts and storage
// - Service discovery and load balancing components
// - Security policies and permission profiles
//
// This is a departure from simple container management, as modern deployments
// often require orchestrating multiple interconnected components that work
// together to provide a complete service.
//
//go:generate mockgen -destination=mocks/mock_runtime.go -package=mocks -source=types.go Runtime
type Runtime interface {
	Deployer

	// ListWorkloads lists all deployed workloads managed by this runtime.
	// Returns information about each workload including its components,
	// status, and resource usage.
	ListWorkloads(ctx context.Context) ([]ContainerInfo, error)

	// RemoveWorkload completely removes a workload and all its components.
	// This includes removing containers, cleaning up networks, volumes,
	// and any other resources associated with the workload. This operation
	// is irreversible.
	RemoveWorkload(ctx context.Context, workloadName string) error

	// GetWorkloadLogs retrieves logs from the primary container of the workload.
	// If follow is true, the logs will be streamed continuously.
	// The lines parameter specifies the maximum number of lines to return from the end of the logs.
	// If lines is 0, all logs are returned.
	// For workloads with multiple containers, this returns logs from the
	// main MCP server container.
	GetWorkloadLogs(ctx context.Context, workloadName string, follow bool, lines int) (string, error)

	// GetWorkloadInfo retrieves detailed information about a workload.
	// This includes status, resource usage, network configuration,
	// and metadata about all components in the workload.
	GetWorkloadInfo(ctx context.Context, workloadName string) (ContainerInfo, error)

	// IsRunning checks the health of the container runtime.
	// This is used to verify that the runtime is operational and can manage workloads.
	IsRunning(ctx context.Context) error
}

// Monitor defines the interface for container monitoring
type Monitor interface {
	// StartMonitoring starts monitoring the container
	// Returns a channel that will receive an error if the container exits unexpectedly
	StartMonitoring(ctx context.Context) (<-chan error, error)

	// StopMonitoring stops monitoring the container
	StopMonitoring()
}

// SocketConfig holds optional socket path overrides for container runtimes,
// read from the container_runtime block of the ToolHive config file. When set,
// these paths take precedence over auto-detection but not over environment
// variables (TOOLHIVE_PODMAN_SOCKET, TOOLHIVE_DOCKER_SOCKET, etc.).
//
// It lives here rather than in pkg/config because pkg/config transitively
// imports the Docker SDK client package that consumes it.
type SocketConfig struct {
	PodmanSocket string `yaml:"podman_socket,omitempty"`
	DockerSocket string `yaml:"docker_socket,omitempty"`
	ColimaSocket string `yaml:"colima_socket,omitempty"`
}

// SocketFor returns the configured socket path for the given runtime type, or
// an empty string if none is configured. Each runtime only ever consults its
// own field, so a stale override for one runtime cannot block discovery of
// another.
func (c SocketConfig) SocketFor(rt Type) string {
	switch rt {
	case TypePodman:
		return c.PodmanSocket
	case TypeDocker:
		return c.DockerSocket
	case TypeColima:
		return c.ColimaSocket
	case TypeKubernetes, TypeApple:
		return ""
	}
	return ""
}

// Type represents the type of container runtime
type Type string

const (
	// TypePodman represents the Podman runtime
	TypePodman Type = "podman"
	// TypeDocker represents the Docker runtime
	TypeDocker Type = "docker"
	// TypeKubernetes represents the Kubernetes runtime
	TypeKubernetes Type = "kubernetes"
	// TypeColima represents the Colima runtime
	TypeColima Type = "colima"
	// TypeApple represents Apple's macOS native container runtime
	TypeApple Type = "apple"
)

// HostGatewayResolver is an optional capability interface implemented by runtimes
// that can resolve the hostname or IP address a container should use to reach
// services listening on the host machine (for example, "host.docker.internal",
// "host.containers.internal", or Apple's vmnet gateway IP).
type HostGatewayResolver interface {
	HostGateway(ctx context.Context) (string, error)
}

// OrphanCleaner is an optional capability interface implemented by runtimes
// whose isolated sidecars and networks can outlive an externally deleted
// primary container. Implementations must only remove verified auxiliary
// resources belonging to containerName, must never delete a primary workload
// container, and must return an error if a primary container belonging to
// workloadName appears (for example from a concurrent deployment).
type OrphanCleaner interface {
	CleanupOrphanedResources(ctx context.Context, workloadName, containerName string) error
}

// AtomicDeployRollback is an optional capability interface implemented by
// runtimes whose DeployWorkload rolls back all resources it created (including
// post-creation failures) using deployment-scoped ownership checks. Callers
// should not run generic DeleteWorkloads cleanup when DeployWorkload fails on
// such a runtime, because that could delete a concurrent winning deployment.
type AtomicDeployRollback interface {
	HasAtomicDeployRollback() bool
}

// ExactContainerRuntime is an optional capability interface implemented by
// runtimes that can inspect, attach, stream logs, stop, or remove a workload
// by its exact resolved container ID while verifying its expected canonical
// workload basename. This avoids ambiguous basename-first re-resolution across
// manager, transport, and monitor boundaries when one workload's container ID
// collides with another workload's basename.
type ExactContainerRuntime interface {
	StopContainerByID(ctx context.Context, containerID, expectedBaseName string) error
	RemoveContainerByID(ctx context.Context, containerID, expectedBaseName string) error
	AttachToContainerByID(ctx context.Context, containerID, expectedBaseName string) (io.WriteCloser, io.ReadCloser, error)
	IsContainerRunningByID(ctx context.Context, containerID, expectedBaseName string) (bool, error)
	GetContainerInfoByID(ctx context.Context, containerID, expectedBaseName string) (ContainerInfo, error)
	GetContainerLogsByID(ctx context.Context, containerID, expectedBaseName string, follow bool, lines int) (string, error)
}

// Typer is an optional capability interface implemented by runtimes that
// report their concrete runtime.Type.
type Typer interface {
	RuntimeType() Type
}

// FamilyName returns the registered runtime family name for t ("docker" for
// Docker-compatible runtimes, "apple" for Apple container, "kubernetes" for
// Kubernetes), or "" when unknown.
func (t Type) FamilyName() string {
	switch t {
	case TypeDocker, TypePodman, TypeColima:
		return string(TypeDocker)
	case TypeApple:
		return string(TypeApple)
	case TypeKubernetes:
		return string(TypeKubernetes)
	default:
		return ""
	}
}

// Family returns the registered runtime family name for rt ("docker",
// "apple", "kubernetes"), or "" if rt does not implement Typer.
func Family(rt any) string {
	typer, ok := rt.(Typer)
	if !ok {
		return ""
	}
	return typer.RuntimeType().FamilyName()
}

// MountType represents the type of mount
type MountType string

const (
	// MountTypeBind represents a bind mount
	MountTypeBind MountType = "bind"
	// MountTypeTmpfs represents a tmpfs mount
	MountTypeTmpfs MountType = "tmpfs"
)

// String returns the string representation of the mount type
func (mt MountType) String() string {
	return string(mt)
}

// PermissionConfig represents container permission configuration
type PermissionConfig struct {
	// Mounts is the list of volume mounts
	Mounts []Mount
	// NetworkMode is the network mode
	NetworkMode string
	// CapDrop is the list of capabilities to drop
	CapDrop []string
	// CapAdd is the list of capabilities to add
	CapAdd []string
	// SecurityOpt is the list of security options
	SecurityOpt []string
	// Privileged indicates whether the container should run in privileged mode
	Privileged bool
	// ReadOnlyRootfs mounts the container's root filesystem as read-only
	ReadOnlyRootfs bool
}

// IngressTokenHeader carries DeployWorkloadOptions.IngressToken from the proxy
// runner to the ingress proxy of a network-isolated workload.
const IngressTokenHeader = "X-ToolHive-Ingress-Token" //nolint:gosec // G101: a header name, not a credential

// IngressRefusedHeader marks a response in which the ingress proxy of a
// network-isolated workload refused the request itself, as it does a request
// without the ingress token. The ingress strips it from the MCP server's
// responses, so its presence always means the ingress refused the request.
const IngressRefusedHeader = "X-ToolHive-Ingress-Refused"

// DeployWorkloadOptions represents configuration options for deploying a workload.
// These options control how the workload is deployed, including networking,
// platform-specific configurations, and communication settings.
type DeployWorkloadOptions struct {
	// TargetPort is the container port serving the MCP HTTP/SSE transport.
	// Zero for stdio workloads or callers that do not set it explicitly.
	TargetPort int

	// Auxiliary marks a trusted internal auxiliary deployment (such as the MCP
	// Inspector or local TEI embedding container) that is permitted to carry the
	// toolhive-auxiliary label. Never set by ordinary workload deploys.
	Auxiliary bool

	// ExposedPorts is a map of container ports to expose
	// The key is in the format "port/protocol" (e.g., "8080/tcp")
	// The value is an empty struct (not used)
	ExposedPorts map[string]struct{}

	// PortBindings is a map of container ports to host ports
	// The key is in the format "port/protocol" (e.g., "8080/tcp")
	// The value is a slice of host port bindings
	PortBindings map[string][]PortBinding

	// AttachStdio indicates whether to attach stdin/stdout/stderr
	// This is typically set to true for stdio transport
	AttachStdio bool

	// K8sPodTemplatePatch is a JSON string to patch the Kubernetes pod template
	// Only applicable when using Kubernetes runtime
	K8sPodTemplatePatch string

	// MCPServiceName is the name of the Kubernetes ClusterIP service used as the
	// proxy-runner target for MCP server workloads.
	// Only applicable when using Kubernetes runtime with SSE or streamable-http transport.
	MCPServiceName string

	// IgnoreConfig contains configuration for ignore patterns and tmpfs overlays
	// Used to filter bind mount contents by hiding sensitive files
	IgnoreConfig *ignore.Config

	// ScalingConfig contains scaling-related configuration for the workload.
	// Only applicable to Kubernetes deployments.
	ScalingConfig *ScalingConfig

	// AllowDockerGateway permits outbound connections to Docker/Podman host addresses
	// (all daemon bridge gateways, runtime host-alias IPs, host.docker.internal,
	// gateway.docker.internal, and host.containers.internal), and stops refusing
	// the host's own interface addresses, which the permission profile then
	// decides about. These are blocked by default in the egress proxy even when
	// InsecureAllowAll is set.
	// Only applicable to Docker/Podman deployments with network isolation enabled.
	// Addresses are snapshotted at deployment; redeploy after runtime network changes.
	// Gateway access is port-independent: it ignores the permission profile's
	// allowed ports, so once enabled the gateway is reachable on any port.
	// It also lets a profile that allows any host, and hosts matched by a
	// wildcard allow_host entry, reach other containers on the runtime's bridge
	// networks; loopback, link-local and cloud metadata addresses stay refused.
	AllowDockerGateway bool

	// IngressToken is set by DeployWorkload when it puts an ingress proxy in
	// front of the workload. The ingress refuses every request that does not
	// carry it in IngressTokenHeader, so only the caller, the proxy runner, can
	// use the ingress. Empty means there is no ingress. It is a secret: never
	// log or persist it.
	IngressToken string

	// ReadOnlyRootfs mounts the workload's root filesystem as read-only.
	// Only applicable to Docker/Podman deployments; the Kubernetes runtime
	// already sets readOnlyRootFilesystem on MCP server containers.
	ReadOnlyRootfs bool

	// RunConfigMCPServerGeneration is the monotonic version stamp from the source RunConfig
	// (the MCPServer .metadata.generation). K8s runtime uses it to refuse apply when the
	// StatefulSet is already stamped with a strictly greater value.
	RunConfigMCPServerGeneration int64
}

// ScalingConfig holds horizontal-scaling knobs threaded from RunConfig down to
// the Kubernetes client. Fields mirror runner.ScalingConfig but are defined here
// to avoid an import cycle between pkg/runner and pkg/container/runtime.
type ScalingConfig struct {
	// BackendReplicas is the desired StatefulSet replica count.
	// When nil, the replicas field is omitted from the server-side apply spec so that
	// HPA or kubectl retains control of scaling.
	BackendReplicas *int32
}

// PortBinding represents a host port binding
type PortBinding struct {
	// HostIP is the host IP to bind to (empty for all interfaces)
	HostIP string
	// HostPort is the host port to bind to (empty for random port)
	HostPort string
}

// NewDeployWorkloadOptions creates a new DeployWorkloadOptions with default values.
// This provides a baseline configuration suitable for most workload deployments,
// with empty port mappings and standard communication settings.
func NewDeployWorkloadOptions() *DeployWorkloadOptions {
	return &DeployWorkloadOptions{
		ExposedPorts:        make(map[string]struct{}),
		PortBindings:        make(map[string][]PortBinding),
		AttachStdio:         false,
		K8sPodTemplatePatch: "",
	}
}

// Mount represents a volume mount
type Mount struct {
	// Source is the source path on the host
	Source string
	// Target is the target path in the container
	Target string
	// ReadOnly indicates if the mount is read-only
	ReadOnly bool
	// Type is the mount type (bind or tmpfs)
	Type MountType
}

// IsKubernetesRuntime checks if the current runtime is Kubernetes
// This checks the TOOLHIVE_RUNTIME environment variable first, then falls back to
// checking if we're in a Kubernetes environment
func IsKubernetesRuntime() bool {
	return IsKubernetesRuntimeWithEnv(&env.OSReader{})
}

// IsKubernetesRuntimeWithEnv checks if the current runtime is Kubernetes using the provided environment reader.
// This allows for dependency injection of environment variable access for testing.
func IsKubernetesRuntimeWithEnv(envReader env.Reader) bool {
	// Check if TOOLHIVE_RUNTIME is explicitly set to kubernetes
	if runtimeEnv := strings.TrimSpace(envReader.Getenv("TOOLHIVE_RUNTIME")); runtimeEnv == "kubernetes" {
		return true
	}

	// Fall back to checking if we're in a Kubernetes environment
	return envReader.Getenv("KUBERNETES_SERVICE_HOST") != ""
}

// Initializer is a function that creates a new runtime instance.
type Initializer func(ctx context.Context) (Runtime, error)

// Info contains metadata about a runtime, including its initializer
// and auto-detection logic. This is used by the global runtime registry
// to manage available runtimes.
type Info struct {
	// Name is the runtime name (e.g., "docker", "kubernetes")
	Name string
	// Priority determines the order in which runtimes are tried during auto-detection.
	// Lower values are tried first. Convention:
	//   100 = Docker (default local runtime)
	//   200 = Kubernetes (detected via env vars)
	//   50-99 = External runtimes preferred before Docker
	//   101-199 = External runtimes between Docker and Kubernetes
	//   201+ = External fallback runtimes
	Priority int
	// Initializer is the function to create the runtime instance
	Initializer Initializer
	// AutoDetector is an optional function to detect if this runtime is available.
	// If nil, the runtime is always considered available.
	AutoDetector func() bool
}

// Common errors
var (
	// ErrWorkloadNotFound indicates that the specified workload was not found.
	ErrWorkloadNotFound = httperr.WithCode(
		errors.New("workload not found"),
		http.StatusNotFound,
	)
)
