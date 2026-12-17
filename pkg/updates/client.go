// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package updates

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/stacklok/toolhive/pkg/versions"
)

// VersionClient is an interface for calling the update service API.
type VersionClient interface {
	GetLatestVersion(instanceID string, currentVersion string) (string, error)
	GetComponent() string
}

// NewVersionClient creates a new instance of VersionClient.
func NewVersionClient() VersionClient {
	return NewVersionClientForComponent("CLI", "", false)
}

// NewVersionClientForComponent creates a new instance of VersionClient for a specific component.
func NewVersionClientForComponent(component, version string, uiReleaseBuild bool) VersionClient {
	return &defaultVersionClient{
		versionEndpoint: defaultVersionAPI,
		component:       component,
		customVersion:   version,
		uiReleaseBuild:  uiReleaseBuild,
	}
}

type defaultVersionClient struct {
	versionEndpoint string
	component       string
	customVersion   string
	uiReleaseBuild  bool // For the UI component, tracks if the UI is calling from a release build, false otherwise
}

const (
	instanceIDHeader  = "X-Instance-ID"
	userAgentHeader   = "User-Agent"
	defaultVersionAPI = "https://updates.stacklok.com/api/v1/version"
	defaultTimeout    = 3 * time.Second

	buildTypeRelease    = "release"
	buildTypeLocalBuild = "local_build"
)

// EnvVarSkipUpdateCheck disables update checks when set to "true"
// (case-insensitive). Disabling update checks also disables update-derived
// usage metrics, because usagemetrics.ShouldEnableMetrics gates on
// ShouldSkipUpdateChecks.
const EnvVarSkipUpdateCheck = "TOOLHIVE_SKIP_UPDATE_CHECK"

// EnvVarNodeName holds the name of the Kubernetes node the process runs on.
// The operator's Helm chart sets it from the downward API (spec.nodeName). It is
// used only to recognize kind clusters, which are treated as CI: pods in a kind
// cluster started by a CI job do not inherit the job's CI environment variables.
const EnvVarNodeName = "TOOLHIVE_NODE_NAME"

// ciEnvVars contains environment variables that indicate CI environments.
// Any non-empty value counts.
var ciEnvVars = []string{
	"GITHUB_ACTIONS",
	"CI",
	"GITLAB_CI",
	"CIRCLECI",
	"TRAVIS",
	"BUILDKITE",
	"DRONE",
	"CONTINUOUS_INTEGRATION",
	"TF_BUILD",               // Azure Pipelines
	"JENKINS_URL",            // Jenkins
	"CODEBUILD_BUILD_ID",     // AWS CodeBuild
	"BITBUCKET_BUILD_NUMBER", // Bitbucket Pipelines
	"TEAMCITY_VERSION",       // TeamCity
}

// kindNodeName matches the names kind gives its nodes: <cluster>-control-plane
// and <cluster>-worker, followed by 2, 3, ... for the second and later node of
// each role.
var kindNodeName = regexp.MustCompile(`^.+-(control-plane|worker)([2-9]|[1-9][0-9]+)?$`)

// isKindNodeName reports whether nodeName follows kind's node naming scheme.
// It only looks at the name, so a node in another cluster that happens to be
// named the same way also matches.
func isKindNodeName(nodeName string) bool {
	return kindNodeName.MatchString(nodeName)
}

// GetLatestVersion sends a GET request to the update API endpoint and returns the version from the response.
// It returns an error if the request fails or if the response status code is not 200.
func (d *defaultVersionClient) GetLatestVersion(instanceID string, currentVersion string) (string, error) {
	// Create a new request
	req, err := http.NewRequest(http.MethodGet, d.versionEndpoint, nil)
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Generate user agent in format: toolhive/[component] [vXX] [release/local_build] ([operating_system])

	// Use custom version if set, otherwise use the passed currentVersion
	version := currentVersion
	if d.customVersion != "" {
		version = d.customVersion
	}

	// Format version with 'v' prefix if it doesn't start with 'v'
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}

	buildType := buildTypeLocalBuild
	if d.component == "UI" {
		// For UI: only use "release" if both server and UI are release builds
		if versions.BuildType == buildTypeRelease && d.uiReleaseBuild {
			buildType = buildTypeRelease
		}
	} else {
		// For other components: use server build type
		if versions.BuildType == buildTypeRelease {
			buildType = buildTypeRelease
		}
	}

	// Get platform info as OperatingSystem/Architecture
	platform := fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH)

	// Format: toolhive/[component] [vXX] [release/local_build] ([operating_system])
	userAgent := fmt.Sprintf("toolhive/%s %s %s (%s)", d.component, version, buildType, platform)

	req.Header.Set(instanceIDHeader, instanceID)
	req.Header.Set(userAgentHeader, userAgent)

	// Send the request with a reasonable timeout
	client := &http.Client{
		Timeout: defaultTimeout,
	}
	resp, err := client.Do(req) // #nosec G704 -- URL is constructed from hardcoded update API base URL
	if err != nil {
		return "", fmt.Errorf("failed to send request to update API: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("Failed to close response body", "error", err)
		}
	}()

	// Check if status code is 200
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("update API returned non-200 status code: %d", resp.StatusCode)
	}

	// Read and parse the response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %w", err)
	}

	// Parse JSON response
	var response struct {
		Version string `json:"version"`
	}
	if err := json.Unmarshal(body, &response); err != nil {
		return "", fmt.Errorf("failed to parse JSON response: %w", err)
	}

	return response.Version, nil
}

// GetComponent returns the component name for this version client.
func (d *defaultVersionClient) GetComponent() string {
	return d.component
}

// ShouldSkipUpdateChecks returns true if update checks should be skipped.
// This includes CI environments, an explicit opt-out via TOOLHIVE_SKIP_UPDATE_CHECK,
// a kind cluster (see EnvVarNodeName), and other scenarios where automated
// update checking is undesirable.
//
// Kind detection reads only the name of the node the process runs on, so in a
// cluster where some nodes match kind's naming and others do not, the answer
// depends on which node the process lands on. Setting TOOLHIVE_SKIP_UPDATE_CHECK
// to "false" turns kind detection off (CI variables still count), and "true"
// turns it on; either fixes the answer for every node.
func ShouldSkipUpdateChecks() bool {
	if strings.EqualFold(os.Getenv(EnvVarSkipUpdateCheck), "true") {
		return true
	}
	// Check if running in any known CI environment
	for _, envVar := range ciEnvVars {
		if os.Getenv(envVar) != "" {
			return true
		}
	}
	// An explicit "false" opts out of kind detection, which can misfire on
	// non-kind nodes that happen to be named like kind's.
	if strings.EqualFold(os.Getenv(EnvVarSkipUpdateCheck), "false") {
		return false
	}
	return isKindNodeName(os.Getenv(EnvVarNodeName))
}
