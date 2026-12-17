// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package updates

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewVersionClientForComponent(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name           string
		component      string
		version        string
		uiReleaseBuild bool
		expected       string
	}{
		{
			name:           "CLI component",
			component:      "CLI",
			version:        "",
			uiReleaseBuild: false,
			expected:       "CLI",
		},
		{
			name:           "operator component",
			component:      "operator",
			version:        "",
			uiReleaseBuild: false,
			expected:       "operator",
		},
		{
			name:           "UI component with version and release build",
			component:      "UI",
			version:        "2.0.0",
			uiReleaseBuild: true,
			expected:       "UI",
		},
		{
			name:           "UI component with version and local build",
			component:      "UI",
			version:        "2.0.0",
			uiReleaseBuild: false,
			expected:       "UI",
		},
		{
			name:           "API component",
			component:      "API",
			version:        "",
			uiReleaseBuild: false,
			expected:       "API",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			client := NewVersionClientForComponent(tt.component, tt.version, tt.uiReleaseBuild)
			defaultClient, ok := client.(*defaultVersionClient)
			assert.True(t, ok, "Expected defaultVersionClient type")
			assert.Equal(t, tt.expected, defaultClient.component)
			assert.Equal(t, tt.version, defaultClient.customVersion)
			assert.Equal(t, tt.uiReleaseBuild, defaultClient.uiReleaseBuild)
		})
	}
}

func TestShouldSkipUpdateChecks_SkipEnvVar(t *testing.T) {
	// Not parallel: mutates process environment via t.Setenv, including the
	// CI variables that other tests in this binary may also rely on.
	tests := []struct {
		name    string
		value   string
		wantSet bool
	}{
		{name: "unset", value: "", wantSet: false},
		{name: "true", value: "true", wantSet: true},
		{name: "TRUE uppercase", value: "TRUE", wantSet: true},
		{name: "false does not skip", value: "false", wantSet: false},
		{name: "unrecognized value does not skip", value: "maybe", wantSet: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Clear CI vars so the opt-out path is exercised in isolation,
			// independent of whether the test runs under GitHub Actions.
			clearCIDetectionEnv(t)
			t.Setenv(EnvVarSkipUpdateCheck, tt.value)
			assert.Equal(t, tt.wantSet, ShouldSkipUpdateChecks())
		})
	}
}

// clearCIDetectionEnv clears every variable ShouldSkipUpdateChecks reads, so a
// test is independent of whether it runs in CI or in a kind cluster.
func clearCIDetectionEnv(t *testing.T) {
	t.Helper()
	for _, v := range ciEnvVars {
		t.Setenv(v, "")
	}
	t.Setenv(EnvVarSkipUpdateCheck, "")
	t.Setenv(EnvVarNodeName, "")
}

func TestShouldSkipUpdateChecks_CIEnvVars(t *testing.T) {
	// Not parallel: mutates process environment via t.Setenv.
	for _, envVar := range []string{
		"GITHUB_ACTIONS",
		"CI",
		"TF_BUILD",
		"JENKINS_URL",
		"CODEBUILD_BUILD_ID",
		"BITBUCKET_BUILD_NUMBER",
		"TEAMCITY_VERSION",
	} {
		t.Run(envVar, func(t *testing.T) {
			clearCIDetectionEnv(t)
			assert.False(t, ShouldSkipUpdateChecks(), "no CI variable set")

			// Any non-empty value counts, as CI systems set different ones
			// (Azure Pipelines sets TF_BUILD=True, Jenkins sets a URL).
			t.Setenv(envVar, "some-value")
			assert.True(t, ShouldSkipUpdateChecks())
		})
	}
}

func TestKindNodeName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		nodeName string
		want     bool
	}{
		{name: "default cluster control plane", nodeName: "kind-control-plane", want: true},
		{name: "second control plane", nodeName: "kind-control-plane2", want: true},
		{name: "named cluster worker", nodeName: "toolhive-e2e-worker", want: true},
		{name: "third worker", nodeName: "kind-worker3", want: true},
		{name: "twelfth worker", nodeName: "kind-worker12", want: true},
		{name: "empty", nodeName: "", want: false},
		{name: "role only", nodeName: "-control-plane", want: false},
		{name: "kind never numbers the first node 1", nodeName: "k8s-worker1", want: false},
		{name: "zero-padded number", nodeName: "k8s-worker02", want: false},
		{name: "EKS", nodeName: "ip-10-0-1-23.ec2.internal", want: false},
		{name: "GKE", nodeName: "gke-prod-default-pool-1a2b3c4d-xyz1", want: false},
		{name: "AKS", nodeName: "aks-nodepool1-12345678-vmss000000", want: false},
		{name: "minikube", nodeName: "minikube", want: false},
		{name: "role in the middle", nodeName: "kind-worker-pool-a", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, isKindNodeName(tt.nodeName))
		})
	}
}

func TestShouldSkipUpdateChecks_KindNode(t *testing.T) {
	// Not parallel: mutates process environment via t.Setenv.
	tests := []struct {
		name     string
		nodeName string
		want     bool
	}{
		{name: "unset", nodeName: "", want: false},
		{name: "kind node", nodeName: "kind-control-plane", want: true},
		{name: "other node", nodeName: "ip-10-0-1-23.ec2.internal", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clearCIDetectionEnv(t)
			t.Setenv(EnvVarNodeName, tt.nodeName)
			assert.Equal(t, tt.want, ShouldSkipUpdateChecks())
		})
	}
}

func TestShouldSkipUpdateChecks_ExplicitFalseTurnsKindDetectionOff(t *testing.T) {
	// Not parallel: mutates process environment via t.Setenv.
	clearCIDetectionEnv(t)
	t.Setenv(EnvVarNodeName, "kind-control-plane")
	assert.True(t, ShouldSkipUpdateChecks(), "kind node skips by default")

	t.Setenv(EnvVarSkipUpdateCheck, "false")
	assert.False(t, ShouldSkipUpdateChecks(), "explicit false turns kind detection off")

	t.Setenv("CI", "true")
	assert.True(t, ShouldSkipUpdateChecks(), "CI variables still count")
}
