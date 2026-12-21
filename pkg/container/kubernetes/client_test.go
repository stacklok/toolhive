// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package kubernetes

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8stypes "k8s.io/apimachinery/pkg/types"
	corev1apply "k8s.io/client-go/applyconfigurations/core/v1"
	metav1apply "k8s.io/client-go/applyconfigurations/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/kubernetes/fake"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/remotecommand"
	"k8s.io/utils/ptr"

	"github.com/stacklok/toolhive/pkg/container/runtime"
)

// mockWaitForStatefulSetReady is used to mock the waitForStatefulSetReady function in tests
var mockWaitForStatefulSetReady = func(_ context.Context, _ kubernetes.Interface, _, _ string, _ int64) error {
	return nil
}

// mockPlatformDetector is used to mock the platform detector in tests
type mockPlatformDetector struct {
	platform Platform
	err      error
}

func (m *mockPlatformDetector) DetectPlatform(_ *rest.Config) (Platform, error) {
	return m.platform, m.err
}

// TestCreateContainerWithPodTemplatePatch tests that the pod template patch is correctly applied
func TestCreateContainerWithPodTemplatePatch(t *testing.T) {
	t.Parallel()
	// Test cases will create their own clientset

	// Test cases
	testCases := []struct {
		name                             string
		k8sPodTemplatePatch              string
		expectedVolumes                  []corev1.Volume
		expectedTolerations              []corev1.Toleration
		expectedPodSecurityContext       *corev1apply.PodSecurityContextApplyConfiguration
		expectedContainerSecurityContext *corev1apply.SecurityContextApplyConfiguration
	}{
		{
			name: "with pod template patch",
			k8sPodTemplatePatch: `{
				"spec": {
					"securityContext": {
						"runAsNonRoot": false,
						"runAsUser": 2000,
						"runAsGroup": 2000,
						"fsGroup": 2000
					},
					"containers": [
						{
							"name": "mcp",
							"securityContext": {
								"privileged": true,
								"runAsNonRoot": false,
								"runAsUser": 2000,
								"runAsGroup": 2000,
								"fsGroup": 2000,
								"readOnlyRootFilesystem": false,
								"allowPrivilegeEscalation": true
							}
						}
					],
					"volumes": [
						{
							"name": "test-volume",
							"emptyDir": {}
						}
					],
					"tolerations": [
						{
							"key": "key1",
							"operator": "Equal",
							"value": "value1",
							"effect": "NoSchedule"
						}
					]
				}
			}`,
			expectedPodSecurityContext: corev1apply.PodSecurityContext().
				WithRunAsNonRoot(false).
				WithRunAsUser(int64(2000)).
				WithRunAsGroup(int64(2000)).
				WithFSGroup(int64(2000)),
			expectedContainerSecurityContext: corev1apply.SecurityContext().
				WithRunAsNonRoot(false).
				WithRunAsUser(int64(2000)).
				WithRunAsGroup(int64(2000)).
				WithPrivileged(true).
				WithReadOnlyRootFilesystem(false).
				WithAllowPrivilegeEscalation(true),
			expectedVolumes: []corev1.Volume{
				{
					Name: "test-volume",
					VolumeSource: corev1.VolumeSource{
						EmptyDir: &corev1.EmptyDirVolumeSource{},
					},
				},
			},
			expectedTolerations: []corev1.Toleration{
				{
					Key:      "key1",
					Operator: "Equal",
					Value:    "value1",
					Effect:   "NoSchedule",
				},
			},
		},
		{
			name:                "without pod template patch",
			k8sPodTemplatePatch: "",
			expectedPodSecurityContext: corev1apply.PodSecurityContext().
				WithRunAsNonRoot(true).
				WithRunAsUser(int64(1000)).
				WithRunAsGroup(int64(1000)).
				WithFSGroup(int64(1000)),
			expectedContainerSecurityContext: corev1apply.SecurityContext().
				WithRunAsNonRoot(true).
				WithRunAsUser(int64(1000)).
				WithRunAsGroup(int64(1000)).
				WithPrivileged(false).
				WithReadOnlyRootFilesystem(true).
				WithAllowPrivilegeEscalation(false),
			expectedVolumes:     nil,
			expectedTolerations: nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create a fake Kubernetes clientset with a mock statefulset
			mockStatefulSet := &appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-container",
					Namespace: "default",
				},
				Spec: appsv1.StatefulSetSpec{
					Replicas: func() *int32 { i := int32(1); return &i }(),
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{
								{
									Name:  "mcp",
									Image: "test-image",
									Args:  []string{"test-command"},
								},
							},
						},
					},
				},
				Status: appsv1.StatefulSetStatus{
					ReadyReplicas: 1,
				},
			}
			clientset := fake.NewClientset(mockStatefulSet)

			// Create a fake config for testing
			fakeConfig := &rest.Config{
				Host: "https://fake-k8s-api.example.com",
			}

			// Create a mock platform detector that returns Kubernetes platform
			mockDetector := &mockPlatformDetector{
				platform: PlatformKubernetes,
				err:      nil,
			}

			// Create a client with the fake clientset, config, and platform detector
			client := NewClientWithConfigAndPlatformDetector(clientset, fakeConfig, mockDetector)
			client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
			client.namespaceFunc = func() string { return defaultNamespace }
			// Create workload options with the pod template patch
			options := runtime.NewDeployWorkloadOptions()
			options.K8sPodTemplatePatch = tc.k8sPodTemplatePatch

			// Deploy the workload
			_, err := client.DeployWorkload(
				t.Context(),
				"test-image",
				"test-container",
				[]string{"test-command"},
				map[string]string{"TEST_ENV": "test-value"},
				map[string]string{"test-label": "test-value"},
				nil,
				"stdio",
				options,
				false,
			)

			// Skip test if not running in cluster (expected for unit tests)
			if err != nil && strings.Contains(err.Error(), "unable to load in-cluster configuration") {
				t.Skip("Skipping test - requires in-cluster Kubernetes configuration")
			}

			// Check that there was no error
			require.NoError(t, err)

			// Get the created StatefulSet
			statefulSet, err := clientset.AppsV1().StatefulSets("default").Get(
				t.Context(),
				"test-container",
				metav1.GetOptions{},
			)
			require.NoError(t, err)

			// Check that the StatefulSet was created with the correct values
			assert.Equal(t, "test-container", statefulSet.Name)
			assert.Equal(t, "test-image", statefulSet.Spec.Template.Spec.Containers[0].Image)
			assert.Equal(t, []string{"test-command"}, statefulSet.Spec.Template.Spec.Containers[0].Args)

			// Check that the pod template patch was applied correctly
			if tc.k8sPodTemplatePatch != "" {
				// Check volumes
				assert.Equal(t, tc.expectedVolumes, statefulSet.Spec.Template.Spec.Volumes)

				// Check tolerations
				assert.Equal(t, tc.expectedTolerations, statefulSet.Spec.Template.Spec.Tolerations)
			} else {
				assert.Empty(t, statefulSet.Spec.Template.Spec.Volumes)
				assert.Empty(t, statefulSet.Spec.Template.Spec.Tolerations)
			}

			// Check pod security context
			assert.NotNil(t, statefulSet.Spec.Template.Spec.SecurityContext, "Pod security context should not be nil")
			assert.Equal(t, tc.expectedPodSecurityContext.RunAsNonRoot, statefulSet.Spec.Template.Spec.SecurityContext.RunAsNonRoot, "RunAsNonRoot should be true")

			// Detect platform type based on security context fields
			var detectedPlatform Platform
			if statefulSet.Spec.Template.Spec.SecurityContext.RunAsUser == nil {
				detectedPlatform = PlatformOpenShift
			} else {
				detectedPlatform = PlatformKubernetes
			}

			if detectedPlatform == PlatformOpenShift {
				// In OpenShift, these fields are set to nil and managed by SCCs
				assert.Nil(t, statefulSet.Spec.Template.Spec.SecurityContext.RunAsUser, "RunAsUser should be nil in OpenShift")
				assert.Nil(t, statefulSet.Spec.Template.Spec.SecurityContext.RunAsGroup, "RunAsGroup should be nil in OpenShift")
				assert.Nil(t, statefulSet.Spec.Template.Spec.SecurityContext.FSGroup, "FSGroup should be nil in OpenShift")
			} else {
				// In standard Kubernetes, these fields should have explicit values
				assert.Equal(t, tc.expectedPodSecurityContext.RunAsUser, statefulSet.Spec.Template.Spec.SecurityContext.RunAsUser, "RunAsUser should be 1000")
				assert.Equal(t, tc.expectedPodSecurityContext.RunAsGroup, statefulSet.Spec.Template.Spec.SecurityContext.RunAsGroup, "RunAsGroup should be 1000")
				assert.Equal(t, tc.expectedPodSecurityContext.FSGroup, statefulSet.Spec.Template.Spec.SecurityContext.FSGroup, "FSGroup should be 1000")
			}

			// Check container security context
			container := statefulSet.Spec.Template.Spec.Containers[0]
			assert.NotNil(t, container.SecurityContext, "Container security context should not be nil")
			assert.Equal(t, tc.expectedContainerSecurityContext.RunAsNonRoot, container.SecurityContext.RunAsNonRoot, "Container RunAsNonRoot should be true")

			if detectedPlatform == PlatformOpenShift {
				// In OpenShift, these fields are set to nil and managed by SCCs
				assert.Nil(t, container.SecurityContext.RunAsUser, "Container RunAsUser should be nil in OpenShift")
				assert.Nil(t, container.SecurityContext.RunAsGroup, "Container RunAsGroup should be nil in OpenShift")
			} else {
				// In standard Kubernetes, these fields should have explicit values
				assert.Equal(t, tc.expectedContainerSecurityContext.RunAsUser, container.SecurityContext.RunAsUser, "Container RunAsUser should be 1000")
				assert.Equal(t, tc.expectedContainerSecurityContext.RunAsGroup, container.SecurityContext.RunAsGroup, "Container RunAsGroup should be 1000")
			}

			assert.Equal(t, tc.expectedContainerSecurityContext.Privileged, container.SecurityContext.Privileged, "Container Privileged should be false")
			assert.Equal(t, tc.expectedContainerSecurityContext.ReadOnlyRootFilesystem, container.SecurityContext.ReadOnlyRootFilesystem, "Container ReadOnlyRootFilesystem should be true")
			assert.Equal(t, tc.expectedContainerSecurityContext.AllowPrivilegeEscalation, container.SecurityContext.AllowPrivilegeEscalation, "Container AllowPrivilegeEscalation should be false")
		})
	}
}

// TestCreatePodTemplateFromPatch tests the createPodTemplateFromPatch function
func TestCreatePodTemplateFromPatch(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name      string
		patchJSON string
		expectErr bool
	}{
		{
			name: "valid patch",
			patchJSON: `{
				"metadata": {
					"labels": {
						"app": "test-app"
					}
				},
				"spec": {
					"volumes": [
						{
							"name": "test-volume",
							"emptyDir": {}
						}
					]
				}
			}`,
			expectErr: false,
		},
		{
			name:      "invalid JSON",
			patchJSON: `{invalid json`,
			expectErr: true,
		},
		{
			name:      "empty patch",
			patchJSON: `{}`,
			expectErr: false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Call the function
			podTemplateSpec, err := createPodTemplateFromPatch(tc.patchJSON)

			// Check the result
			if tc.expectErr {
				assert.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, podTemplateSpec)

				// If the patch is not empty, check that it was parsed correctly
				if tc.patchJSON != "{}" {
					// Convert the patch to a map for comparison
					var patchMap map[string]interface{}
					err := json.Unmarshal([]byte(tc.patchJSON), &patchMap)
					require.NoError(t, err)

					// Convert the pod template spec to JSON
					podTemplateJSON, err := json.Marshal(podTemplateSpec)
					require.NoError(t, err)

					// Convert the JSON back to a map
					var podTemplateMap map[string]interface{}
					err = json.Unmarshal(podTemplateJSON, &podTemplateMap)
					require.NoError(t, err)

					// Check that the pod template contains the patch data
					// This is a simplified check, as the exact structure may differ
					if metadata, ok := patchMap["metadata"].(map[string]interface{}); ok {
						if labels, ok := metadata["labels"].(map[string]interface{}); ok {
							if app, ok := labels["app"].(string); ok {
								assert.Equal(t, "test-app", app)
							}
						}
					}
				}
			}
		})
	}
}

// TestEnsurePodTemplateConfig tests the ensurePodTemplateConfig function
func TestEnsurePodTemplateConfig(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name            string
		podTemplateSpec *corev1apply.PodTemplateSpecApplyConfiguration
		containerLabels map[string]string
	}{
		{
			name:            "empty pod template",
			podTemplateSpec: corev1apply.PodTemplateSpec(),
			containerLabels: map[string]string{"app": "test-app"},
		},
		{
			name:            "pod template with existing labels",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithLabels(map[string]string{"existing": "label"}),
			containerLabels: map[string]string{"app": "test-app"},
		},
		{
			name:            "pod template with existing spec",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec()),
			containerLabels: map[string]string{"app": "test-app"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Call the function
			result := ensurePodTemplateConfig(tc.podTemplateSpec, tc.containerLabels, PlatformKubernetes)

			// Check the result
			assert.NotNil(t, result)
			assert.NotNil(t, result.Labels)
			assert.NotNil(t, result.Spec)
			assert.NotNil(t, result.Spec.RestartPolicy)

			// Check that the labels were merged correctly
			for k, v := range tc.containerLabels {
				assert.Equal(t, v, result.Labels[k])
			}

			// Check that the restart policy was set
			assert.Equal(t, corev1.RestartPolicyAlways, *result.Spec.RestartPolicy)
		})
	}
}

// TestGetMCPContainer tests the getMCPContainer function
func TestGetMCPContainer(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name            string
		podTemplateSpec *corev1apply.PodTemplateSpecApplyConfiguration
		expectNil       bool
		expectedName    string
	}{
		{
			name:            "empty pod template",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec()),
			expectNil:       true,
		},
		{
			name: "pod template with existing mcp container",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(corev1apply.Container().WithName(mcpContainerName).WithImage("existing-image"))),
			expectNil:    false,
			expectedName: "mcp",
		},
		{
			name: "pod template with different container",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(corev1apply.Container().WithName("other-container"))),
			expectNil: true,
		},
		{
			name: "pod template with multiple existing containers but no mcp",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(
					corev1apply.Container().WithName("container1"),
					corev1apply.Container().WithName("container2"),
				)),
			expectNil: true,
		},
		{
			name: "pod template with multiple existing containers including mcp",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(
					corev1apply.Container().WithName("container1"),
					corev1apply.Container().WithName(mcpContainerName),
					corev1apply.Container().WithName("container2"),
				)),
			expectNil:    false,
			expectedName: "mcp",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Call the function
			result := getMCPContainer(tc.podTemplateSpec)

			if tc.expectNil {
				// Check that the result is nil
				assert.Nil(t, result, "Expected nil result for %s", tc.name)
			} else {
				// Check that the result is not nil and has the expected name
				assert.NotNil(t, result, "Expected non-nil result for %s", tc.name)
				assert.NotNil(t, result.Name, "Expected non-nil name for %s", tc.name)
				assert.Equal(t, tc.expectedName, *result.Name, "Expected name %s for %s", tc.expectedName, tc.name)
			}
		})
	}
}

// TestConfigureMCPContainer tests the configureMCPContainer function
func TestConfigureMCPContainer(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name                string
		podTemplateSpec     *corev1apply.PodTemplateSpecApplyConfiguration
		image               string
		command             []string
		attachStdio         bool
		envVars             []*corev1apply.EnvVarApplyConfiguration
		transportType       string
		options             *runtime.DeployWorkloadOptions
		expectedContainers  int
		expectedImage       string
		expectedCommand     []string
		expectedEnvVarCount int
		expectedPorts       int
	}{
		{
			name: "create new container",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(corev1apply.Container().WithName("other-container"))),
			image:               "test-image",
			command:             []string{"test-command"},
			attachStdio:         true,
			envVars:             []*corev1apply.EnvVarApplyConfiguration{corev1apply.EnvVar().WithName("TEST_ENV").WithValue("test-value")},
			transportType:       "stdio",
			options:             nil,
			expectedContainers:  2,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
			expectedPorts:       0,
		},
		{
			name: "configure existing container",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec().
				WithContainers(
					corev1apply.Container().WithName(mcpContainerName).WithImage("old-image"),
					corev1apply.Container().WithName("other-container"),
				)),
			image:               "test-image",
			command:             []string{"test-command"},
			attachStdio:         true,
			envVars:             []*corev1apply.EnvVarApplyConfiguration{corev1apply.EnvVar().WithName("TEST_ENV").WithValue("test-value")},
			transportType:       "stdio",
			options:             nil,
			expectedContainers:  2,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
			expectedPorts:       0,
		},
		{
			name:            "configure with SSE transport",
			podTemplateSpec: corev1apply.PodTemplateSpec().WithSpec(corev1apply.PodSpec()),
			image:           "test-image",
			command:         []string{"test-command"},
			attachStdio:     true,
			envVars:         []*corev1apply.EnvVarApplyConfiguration{corev1apply.EnvVar().WithName("TEST_ENV").WithValue("test-value")},
			transportType:   "sse",
			options: &runtime.DeployWorkloadOptions{
				ExposedPorts: map[string]struct{}{
					"8080/tcp": {},
				},
			},
			expectedContainers:  1,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
			expectedPorts:       1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Call the function
			err := configureMCPContainer(
				tc.podTemplateSpec,
				tc.image,
				tc.command,
				tc.attachStdio,
				tc.envVars,
				tc.transportType,
				tc.options,
				PlatformKubernetes,
			)

			// Check that there was no error
			require.NoError(t, err)

			// Check that the pod template has a spec
			assert.NotNil(t, tc.podTemplateSpec.Spec)

			// Check that the container list is not nil
			assert.NotNil(t, tc.podTemplateSpec.Spec.Containers)

			// Check the number of containers
			assert.Equal(t, tc.expectedContainers, len(tc.podTemplateSpec.Spec.Containers))

			// Find the mcp container
			var mcpContainer *corev1apply.ContainerApplyConfiguration
			for i := range tc.podTemplateSpec.Spec.Containers {
				container := &tc.podTemplateSpec.Spec.Containers[i]
				if container.Name != nil && *container.Name == mcpContainerName {
					mcpContainer = container
					break
				}
			}

			// Check that the mcp container exists
			assert.NotNil(t, mcpContainer)

			// Check the container configuration
			assert.Equal(t, tc.expectedImage, *mcpContainer.Image)
			assert.Equal(t, tc.expectedCommand, mcpContainer.Args)
			assert.Equal(t, tc.attachStdio, *mcpContainer.Stdin)
			assert.Equal(t, tc.expectedEnvVarCount, len(mcpContainer.Env))

			// Check ports if expected
			if tc.expectedPorts > 0 {
				assert.NotNil(t, mcpContainer.Ports)
				assert.Equal(t, tc.expectedPorts, len(mcpContainer.Ports))
			}
		})
	}
}

// TestCreateContainerWithMCP tests the CreateContainer function with MCP container configuration
func TestCreateContainerWithMCP(t *testing.T) {
	t.Parallel()
	// Test cases
	testCases := []struct {
		name                string
		existingContainers  []corev1.Container
		image               string
		command             []string
		envVars             map[string]string
		attachStdio         bool
		transportType       string
		options             *runtime.DeployWorkloadOptions
		expectedContainers  int
		expectedImage       string
		expectedCommand     []string
		expectedEnvVarCount int
	}{
		{
			name:                "create container with no existing containers",
			existingContainers:  []corev1.Container{},
			image:               "test-image",
			command:             []string{"test-command"},
			envVars:             map[string]string{"TEST_ENV": "test-value"},
			attachStdio:         true,
			transportType:       "stdio",
			options:             nil,
			expectedContainers:  1,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
		},
		{
			name: "create container with existing non-mcp container",
			existingContainers: []corev1.Container{
				{
					Name:  "other-container",
					Image: "other-image",
				},
			},
			image:               "test-image",
			command:             []string{"test-command"},
			envVars:             map[string]string{"TEST_ENV": "test-value"},
			attachStdio:         true,
			transportType:       "stdio",
			options:             nil,
			expectedContainers:  2,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
		},
		{
			name: "create container with existing mcp container",
			existingContainers: []corev1.Container{
				{
					Name:  mcpContainerName,
					Image: "old-image",
				},
			},
			image:               "test-image",
			command:             []string{"test-command"},
			envVars:             map[string]string{"TEST_ENV": "test-value"},
			attachStdio:         true,
			transportType:       "stdio",
			options:             nil,
			expectedContainers:  1,
			expectedImage:       "test-image",
			expectedCommand:     []string{"test-command"},
			expectedEnvVarCount: 1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// Create a fake Kubernetes clientset with a mock statefulset
			mockStatefulSet := &appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-container",
					Namespace: "default",
				},
				Spec: appsv1.StatefulSetSpec{
					Replicas: func() *int32 { i := int32(1); return &i }(),
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: tc.existingContainers,
						},
					},
				},
				Status: appsv1.StatefulSetStatus{
					ReadyReplicas: 1,
				},
			}
			clientset := fake.NewClientset(mockStatefulSet)

			// Create a fake config for testing
			fakeConfig := &rest.Config{
				Host: "https://fake-k8s-api.example.com",
			}

			// Create a mock platform detector that returns Kubernetes platform
			mockDetector := &mockPlatformDetector{
				platform: PlatformKubernetes,
				err:      nil,
			}

			// Create a client with the fake clientset, config, and platform detector
			client := NewClientWithConfigAndPlatformDetector(clientset, fakeConfig, mockDetector)
			client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
			client.namespaceFunc = func() string { return defaultNamespace }

			// Deploy the workload
			_, err := client.DeployWorkload(
				t.Context(),
				tc.image,
				"test-container",
				tc.command,
				tc.envVars,
				map[string]string{"test-label": "test-value"},
				nil,
				tc.transportType,
				tc.options,
				false,
			)

			// Skip test if not running in cluster (expected for unit tests)
			if err != nil && strings.Contains(err.Error(), "unable to load in-cluster configuration") {
				t.Skip("Skipping test - requires in-cluster Kubernetes configuration")
			}

			// Check that there was no error
			require.NoError(t, err)

			// Get the created StatefulSet
			statefulSet, err := clientset.AppsV1().StatefulSets("default").Get(
				t.Context(),
				"test-container",
				metav1.GetOptions{},
			)
			require.NoError(t, err)

			// Check that the StatefulSet was created with the correct values
			assert.Equal(t, "test-container", statefulSet.Name)

			// Check the number of containers
			assert.Equal(t, tc.expectedContainers, len(statefulSet.Spec.Template.Spec.Containers))

			// Find the mcp container
			var mcpContainer *corev1.Container
			for i := range statefulSet.Spec.Template.Spec.Containers {
				container := &statefulSet.Spec.Template.Spec.Containers[i]
				if container.Name == mcpContainerName {
					mcpContainer = container
					break
				}
			}

			// Check that the mcp container exists
			assert.NotNil(t, mcpContainer)

			// Check the container configuration
			assert.Equal(t, tc.expectedImage, mcpContainer.Image)
			assert.Equal(t, tc.expectedCommand, mcpContainer.Args)
			assert.Equal(t, tc.attachStdio, mcpContainer.Stdin)
			assert.Equal(t, tc.expectedEnvVarCount, len(mcpContainer.Env))
		})
	}
}

// TestDeployWorkloadCreatesBackendServices verifies that deploying with HTTP-based
// transports (SSE and streamable-http) creates both a headless service and a ClusterIP
// service with session affinity, and that both services have the StatefulSet as owner
// without blockOwnerDeletion (#6836).
func TestDeployWorkloadCreatesBackendServices(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name          string
		transportType string
		// legacyBlockOwnerDeletion pre-applies both services under the same field
		// manager with blockOwnerDeletion set, as older runner versions did.
		legacyBlockOwnerDeletion bool
	}{
		{name: "sse transport", transportType: "sse"},
		{name: "streamable-http transport", transportType: "streamable-http"},
		{
			name:                     "re-apply drops legacy blockOwnerDeletion",
			transportType:            "streamable-http",
			legacyBlockOwnerDeletion: true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			containerName := "test-svc"
			mockStatefulSet := &appsv1.StatefulSet{
				ObjectMeta: metav1.ObjectMeta{
					Name:      containerName,
					Namespace: "default",
					UID:       "test-uid-123",
				},
				Spec: appsv1.StatefulSetSpec{
					Replicas: ptr.To(int32(1)),
					Template: corev1.PodTemplateSpec{
						Spec: corev1.PodSpec{
							Containers: []corev1.Container{},
						},
					},
				},
				Status: appsv1.StatefulSetStatus{
					ReadyReplicas: 1,
				},
			}
			clientset := fake.NewClientset(mockStatefulSet)
			fakeConfig := &rest.Config{Host: "https://fake-k8s-api.example.com"}
			mockDetector := &mockPlatformDetector{platform: PlatformKubernetes}

			client := NewClientWithConfigAndPlatformDetector(clientset, fakeConfig, mockDetector)
			client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
			client.namespaceFunc = func() string { return "default" }

			options := runtime.NewDeployWorkloadOptions()
			options.PortBindings = map[string][]runtime.PortBinding{
				"8080/tcp": {{HostPort: "8080"}},
			}

			if tc.legacyBlockOwnerDeletion {
				for _, svcName := range []string{"mcp-" + containerName, "mcp-" + containerName + "-headless"} {
					svc, err := clientset.CoreV1().Services("default").Apply(t.Context(),
						corev1apply.Service(svcName, "default").
							WithOwnerReferences(metav1apply.OwnerReference().
								WithAPIVersion("apps/v1").
								WithKind("StatefulSet").
								WithName(containerName).
								WithUID("test-uid-123").
								WithBlockOwnerDeletion(true).
								WithController(true)),
						metav1.ApplyOptions{FieldManager: serviceFieldManager, Force: true})
					require.NoError(t, err)
					require.Len(t, svc.OwnerReferences, 1)
					require.True(t, ptr.Deref(svc.OwnerReferences[0].BlockOwnerDeletion, false))
				}
			}

			_, err := client.DeployWorkload(
				t.Context(),
				"test-image",
				containerName,
				[]string{"serve"},
				nil,
				map[string]string{"app": containerName},
				nil,
				tc.transportType,
				options,
				false,
			)
			require.NoError(t, err)

			// Verify the headless service was created
			headlessSvc, err := clientset.CoreV1().Services("default").Get(
				t.Context(), "mcp-"+containerName+"-headless", metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, corev1.ClusterIPNone, headlessSvc.Spec.ClusterIP)
			assert.NotEqual(t, corev1.ServiceAffinityClientIP, headlessSvc.Spec.SessionAffinity)

			// Verify owner reference on headless service
			require.Len(t, headlessSvc.OwnerReferences, 1)
			assert.Equal(t, "apps/v1", headlessSvc.OwnerReferences[0].APIVersion)
			assert.Equal(t, "StatefulSet", headlessSvc.OwnerReferences[0].Kind)
			assert.Equal(t, containerName, headlessSvc.OwnerReferences[0].Name)
			assert.Equal(t, k8stypes.UID("test-uid-123"), headlessSvc.OwnerReferences[0].UID)
			require.NotNil(t, headlessSvc.OwnerReferences[0].Controller)
			assert.True(t, *headlessSvc.OwnerReferences[0].Controller)
			assert.Nil(t, headlessSvc.OwnerReferences[0].BlockOwnerDeletion)

			// Verify the MCP ClusterIP service was created
			mcpSvc, err := clientset.CoreV1().Services("default").Get(
				t.Context(), "mcp-"+containerName, metav1.GetOptions{})
			require.NoError(t, err)
			assert.Equal(t, corev1.ServiceAffinityClientIP, mcpSvc.Spec.SessionAffinity)
			require.NotNil(t, mcpSvc.Spec.SessionAffinityConfig)
			require.NotNil(t, mcpSvc.Spec.SessionAffinityConfig.ClientIP)
			assert.Equal(t, int32(1800), *mcpSvc.Spec.SessionAffinityConfig.ClientIP.TimeoutSeconds)

			// Verify owner reference on MCP service
			require.Len(t, mcpSvc.OwnerReferences, 1)
			assert.Equal(t, "apps/v1", mcpSvc.OwnerReferences[0].APIVersion)
			assert.Equal(t, "StatefulSet", mcpSvc.OwnerReferences[0].Kind)
			assert.Equal(t, containerName, mcpSvc.OwnerReferences[0].Name)
			assert.Equal(t, k8stypes.UID("test-uid-123"), mcpSvc.OwnerReferences[0].UID)
			require.NotNil(t, mcpSvc.OwnerReferences[0].Controller)
			assert.True(t, *mcpSvc.OwnerReferences[0].Controller)
			assert.Nil(t, mcpSvc.OwnerReferences[0].BlockOwnerDeletion)

			// Verify MCPServiceName was set on options
			assert.Equal(t, "mcp-"+containerName, options.MCPServiceName)
		})
	}
}

// TestDeployWorkloadEnvVarOrderingDeterministic verifies that DeployWorkload
// produces an env list in deterministic (sorted) order regardless of Go map
// iteration randomness. Without this, the StatefulSet pod template hash
// flapped between reconciles, triggering needless pod rollouts (#5063).
func TestDeployWorkloadEnvVarOrderingDeterministic(t *testing.T) {
	t.Parallel()

	containerName := "test-svc"
	envVars := map[string]string{
		"ULI_MCP_TOKEN": "tok",
		"MCP_PORT":      "8080",
		"MCP_TRANSPORT": "streamable-http",
		"MCP_HOST":      "0.0.0.0",
		"FASTMCP_PORT":  "8080",
	}

	deploy := func() []corev1.EnvVar {
		mockStatefulSet := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Name: containerName, Namespace: "default", UID: "test-uid",
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(1)),
				Template: corev1.PodTemplateSpec{Spec: corev1.PodSpec{Containers: []corev1.Container{}}},
			},
			Status: appsv1.StatefulSetStatus{ReadyReplicas: 1},
		}
		clientset := fake.NewClientset(mockStatefulSet)
		fakeConfig := &rest.Config{Host: "https://fake-k8s-api.example.com"}
		mockDetector := &mockPlatformDetector{platform: PlatformKubernetes}

		client := NewClientWithConfigAndPlatformDetector(clientset, fakeConfig, mockDetector)
		client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
		client.namespaceFunc = func() string { return "default" }

		options := runtime.NewDeployWorkloadOptions()
		options.PortBindings = map[string][]runtime.PortBinding{"8080/tcp": {{HostPort: "8080"}}}

		_, err := client.DeployWorkload(
			t.Context(),
			"test-image",
			containerName,
			[]string{"serve"},
			envVars,
			map[string]string{"app": containerName},
			nil,
			"streamable-http",
			options,
			false,
		)
		require.NoError(t, err)

		sts, err := clientset.AppsV1().StatefulSets("default").Get(t.Context(), containerName, metav1.GetOptions{})
		require.NoError(t, err)
		var mcp *corev1.Container
		for i := range sts.Spec.Template.Spec.Containers {
			if sts.Spec.Template.Spec.Containers[i].Name == mcpContainerName {
				mcp = &sts.Spec.Template.Spec.Containers[i]
				break
			}
		}
		require.NotNil(t, mcp, "mcp container should exist on the StatefulSet")
		return mcp.Env
	}

	// Sorted ordering is the contract; assert against it explicitly so the
	// reason for the order is documented in the test, not just stable across runs.
	expected := []string{"FASTMCP_PORT", "MCP_HOST", "MCP_PORT", "MCP_TRANSPORT", "ULI_MCP_TOKEN"}

	first := deploy()
	firstNames := make([]string, len(first))
	for i, e := range first {
		firstNames[i] = e.Name
	}
	assert.Equal(t, expected, firstNames, "first DeployWorkload should produce sorted env order")

	// Run multiple times to catch any non-determinism that would slip through
	// a single-call test (Go map iteration order is randomized per call).
	for i := 0; i < 10; i++ {
		got := deploy()
		gotNames := make([]string, len(got))
		for j, e := range got {
			gotNames[j] = e.Name
		}
		assert.Equal(t, expected, gotNames, "iteration %d: env order must be deterministic", i)
	}
}

// TestAttachToWorkloadExitFunc tests that the exit function is properly configured
// and can be mocked for testing
func TestAttachToWorkloadExitFunc(t *testing.T) {
	t.Parallel()

	// Create a client
	clientset := fake.NewClientset()
	fakeConfig := &rest.Config{
		Host: "https://fake-k8s-api.example.com",
	}
	client := NewClientWithConfig(clientset, fakeConfig)

	// Verify that exitFunc can be set and is initially nil
	assert.Nil(t, client.exitFunc, "Expected exitFunc to be nil by default")

	// Set a mock exit function
	exitCalled := false
	exitCode := 0
	client.exitFunc = func(code int) {
		exitCalled = true
		exitCode = code
	}

	// Verify the mock is set
	assert.NotNil(t, client.exitFunc, "Expected exitFunc to be set")

	// Call the exit function directly to verify it works
	client.exitFunc(1)
	assert.True(t, exitCalled, "Expected exit function to be called")
	assert.Equal(t, 1, exitCode, "Expected exit code 1")
}

// TestClientExitFuncDefaultsToNil verifies that the exitFunc field defaults to nil,
// meaning the code will use os.Exit in production. The actual exit behavior on
// connection failure is verified in E2E tests (see test/e2e/thv-operator/virtualmcp/
// virtualmcp_yardstick_base_test.go "should reflect backend health changes in status").
func TestClientExitFuncDefaultsToNil(t *testing.T) {
	t.Parallel()

	clientset := fake.NewClientset()
	fakeConfig := &rest.Config{
		Host: "https://fake-k8s-api.example.com",
	}
	client := NewClientWithConfig(clientset, fakeConfig)

	// Verify exitFunc defaults to nil (production will use os.Exit)
	assert.Nil(t, client.exitFunc, "Expected exitFunc to be nil by default")
}

// TestAttachToWorkloadNoPodFound tests that AttachToWorkload returns error when no pod is found
func TestAttachToWorkloadNoPodFound(t *testing.T) {
	t.Parallel()

	// Create a fake Kubernetes clientset with no pods
	clientset := fake.NewClientset()

	// Create a fake config
	fakeConfig := &rest.Config{
		Host: "https://fake-k8s-api.example.com",
	}

	// Create a client with the fake clientset and config
	client := NewClientWithConfig(clientset, fakeConfig)
	client.namespaceFunc = func() string { return defaultNamespace }

	// Call AttachToWorkload with a workload that has no pods
	_, _, err := client.AttachToWorkload(t.Context(), "nonexistent-workload")

	// Should return error immediately (no pods found)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "no pods found")
}

// fakeAttachExecutor stands in for the SPDY attach session. It writes fixed
// bytes to the stdout and stderr writers it is given, the way the kubelet
// copies a container's two output streams into an attach session.
type fakeAttachExecutor struct {
	stdout string
	stderr string
}

func (f *fakeAttachExecutor) Stream(opts remotecommand.StreamOptions) error {
	return f.StreamWithContext(context.Background(), opts)
}

func (f *fakeAttachExecutor) StreamWithContext(_ context.Context, opts remotecommand.StreamOptions) error {
	if opts.Stderr != nil {
		if _, err := io.WriteString(opts.Stderr, f.stderr); err != nil {
			return err
		}
	}
	if opts.Stdout != nil {
		if _, err := io.WriteString(opts.Stdout, f.stdout); err != nil {
			return err
		}
	}
	return nil
}

// TestAttachToWorkloadKeepsStderrOutOfStdout verifies that the container's
// stderr never reaches the reader returned by AttachToWorkload. The stdio
// transport parses everything on that reader as JSON-RPC from the MCP server,
// so a server that logs client input to stderr must not be able to inject
// protocol messages through it.
func TestAttachToWorkloadKeepsStderrOutOfStdout(t *testing.T) {
	t.Parallel()

	const (
		workloadName = "notes"
		podName      = "notes-0"
	)

	// A real clientset is needed because the fake clientset's RESTClient is nil
	// and AttachToWorkload builds the attach URL from it. The API server only
	// has to answer the pod lookup; the attach session itself is faked below.
	apiServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/namespaces/"+defaultNamespace+"/pods" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(&corev1.PodList{
			TypeMeta: metav1.TypeMeta{Kind: "PodList", APIVersion: "v1"},
			Items: []corev1.Pod{{
				ObjectMeta: metav1.ObjectMeta{
					Name:      podName,
					Namespace: defaultNamespace,
					Labels:    map[string]string{"app": workloadName},
				},
			}},
		})
	}))
	t.Cleanup(apiServer.Close)

	config := &rest.Config{Host: apiServer.URL, Transport: apiServer.Client().Transport}
	clientset, err := kubernetes.NewForConfig(config)
	require.NoError(t, err)

	client := NewClientWithConfig(clientset, config)
	client.namespaceFunc = func() string { return defaultNamespace }
	client.exitFunc = func(code int) { t.Errorf("unexpected exit with code %d", code) }

	const (
		stdoutLine = `{"jsonrpc":"2.0","id":1,"result":{}}` + "\n"
		// A server that logs a client-supplied string to stderr.
		stderrLine = `INFO:notes:search_notes query: ` +
			`{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"note":"injected"}}` + "\n"
	)
	var attachPath string
	client.newAttachExecutor = func(_ *rest.Config, _ string, u *url.URL) (remotecommand.Executor, error) {
		attachPath = u.Path
		return &fakeAttachExecutor{stdout: stdoutLine, stderr: stderrLine}, nil
	}

	stdin, stdout, err := client.AttachToWorkload(t.Context(), workloadName)
	require.NoError(t, err)
	t.Cleanup(func() { _ = stdin.Close() })

	// The attach goroutine closes the stdout pipe once the session ends, so
	// ReadAll returns everything the transport would have parsed.
	got, err := io.ReadAll(stdout)
	require.NoError(t, err)

	assert.Equal(t, "/api/v1/namespaces/"+defaultNamespace+"/pods/"+podName+"/attach", attachPath)
	assert.Equal(t, stdoutLine, string(got), "only the container's stdout may reach the JSON-RPC reader")
	assert.NotContains(t, string(got), "injected")
}

// TestAttachRetryConstants verifies the retry configuration constants are set
// to reasonable values for handling pod restarts.
func TestAttachRetryConstants(t *testing.T) {
	t.Parallel()

	// The retry timeout should be long enough to accommodate pod restarts
	// (including image pulls) but not so long that failures take forever to detect
	assert.Equal(t, 90*time.Second, attachRetryTimeout,
		"attachRetryTimeout should be 90 seconds to accommodate pod restarts")

	// Initial retry interval should be short for quick recovery from transient errors
	assert.Equal(t, 1*time.Second, attachInitialRetryInterval,
		"attachInitialRetryInterval should be 1 second for quick recovery")

	// Max retry interval caps the backoff to prevent excessive delays
	assert.Equal(t, 15*time.Second, attachMaxRetryInterval,
		"attachMaxRetryInterval should be 15 seconds to cap backoff")
}

// TestApplyPodTemplatePatchAnnotations tests that annotations are correctly applied
// from the pod template patch to the base template.
// This is a regression test for the bug where annotations were not being applied.
func TestApplyPodTemplatePatchAnnotations(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name                string
		patchJSON           string
		expectedAnnotations map[string]string
		expectedLabels      map[string]string
	}{
		{
			name: "patch with annotations only",
			patchJSON: `{
				"metadata": {
					"annotations": {
						"vault.hashicorp.com/agent-inject": "true",
						"vault.hashicorp.com/role": "mcp-server"
					}
				}
			}`,
			expectedAnnotations: map[string]string{
				"vault.hashicorp.com/agent-inject": "true",
				"vault.hashicorp.com/role":         "mcp-server",
			},
			expectedLabels: nil,
		},
		{
			name: "patch with both labels and annotations",
			patchJSON: `{
				"metadata": {
					"labels": {
						"app": "test-app",
						"version": "v1"
					},
					"annotations": {
						"prometheus.io/scrape": "true",
						"prometheus.io/port": "8080"
					}
				}
			}`,
			expectedAnnotations: map[string]string{
				"prometheus.io/scrape": "true",
				"prometheus.io/port":   "8080",
			},
			expectedLabels: map[string]string{
				"app":     "test-app",
				"version": "v1",
			},
		},
		{
			name: "patch with labels only (no annotations)",
			patchJSON: `{
				"metadata": {
					"labels": {
						"app": "test-app"
					}
				}
			}`,
			expectedAnnotations: nil,
			expectedLabels: map[string]string{
				"app": "test-app",
			},
		},
		{
			name:                "empty patch",
			patchJSON:           `{}`,
			expectedAnnotations: nil,
			expectedLabels:      nil,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			baseTemplate := corev1apply.PodTemplateSpec()
			result, err := applyPodTemplatePatch(baseTemplate, tc.patchJSON)

			require.NoError(t, err)
			require.NotNil(t, result)

			// Get labels and annotations safely (may be nil if ObjectMetaApplyConfiguration is nil)
			var resultLabels, resultAnnotations map[string]string
			if result.ObjectMetaApplyConfiguration != nil {
				resultLabels = result.Labels
				resultAnnotations = result.Annotations
			}

			// Verify labels
			if tc.expectedLabels == nil {
				assert.Empty(t, resultLabels, "Expected no labels")
			} else {
				assert.Equal(t, tc.expectedLabels, resultLabels, "Labels mismatch")
			}

			// Verify annotations - this is the key assertion for the bug fix
			if tc.expectedAnnotations == nil {
				assert.Empty(t, resultAnnotations, "Expected no annotations")
			} else {
				assert.Equal(t, tc.expectedAnnotations, resultAnnotations,
					"BUG: Annotations are not being applied from the patch")
			}
		})
	}
}

// Test_isStatefulSetReady tests the isStatefulSetReady function.
//
// The function checks three conditions before returning ready:
// 1. ObservedGeneration >= desiredGeneration (controller processed our spec)
// 2. UpdatedReplicas == Replicas (all pods on new spec)
// 3. ReadyReplicas == Replicas (all pods ready)
func Test_isStatefulSetReady(t *testing.T) {
	t.Parallel()

	testCases := []struct {
		name            string
		desiredGen      int64
		observedGen     int64
		updatedReplicas int32
		readyReplicas   int32
		replicas        int32
		expectedReady   bool
	}{
		{
			name:            "controller_not_caught_up_old_pod_ready",
			desiredGen:      2,
			observedGen:     1,
			updatedReplicas: 0,
			readyReplicas:   1,
			replicas:        1,
			expectedReady:   false,
		},
		{
			name:            "controller_caught_up_no_new_pods",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 0,
			readyReplicas:   1,
			replicas:        1,
			expectedReady:   false,
		},
		{
			name:            "new_pod_starting_not_ready",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 1,
			readyReplicas:   0,
			replicas:        1,
			expectedReady:   false,
		},
		{
			name:            "rolling_update_complete",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 1,
			readyReplicas:   1,
			replicas:        1,
			expectedReady:   true,
		},
		{
			name:            "steady_state",
			desiredGen:      1,
			observedGen:     1,
			updatedReplicas: 1,
			readyReplicas:   1,
			replicas:        1,
			expectedReady:   true,
		},
		// Multi-replica tests
		{
			name:            "multi_replica_rolling_update_not_started",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 0, // no pods updated yet
			readyReplicas:   3, // all old pods still ready
			replicas:        3,
			expectedReady:   false,
		},
		{
			name:            "multi_replica_rolling_update_one_updated",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 1,
			readyReplicas:   3,
			replicas:        3,
			expectedReady:   false,
		},
		{
			name:            "multi_replica_rolling_update_two_updated",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 2,
			readyReplicas:   3,
			replicas:        3,
			expectedReady:   false,
		},
		{
			name:            "multi_replica_rolling_update_complete",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 3,
			readyReplicas:   3,
			replicas:        3,
			expectedReady:   true,
		},
		{
			name:            "multi_replica_last_pod_not_ready",
			desiredGen:      2,
			observedGen:     2,
			updatedReplicas: 3,
			readyReplicas:   2,
			replicas:        3,
			expectedReady:   false,
		},
		{
			name:            "multi_replica_steady_state",
			desiredGen:      1,
			observedGen:     1,
			updatedReplicas: 3,
			readyReplicas:   3,
			replicas:        3,
			expectedReady:   true,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ss := &appsv1.StatefulSet{
				Spec: appsv1.StatefulSetSpec{
					Replicas: &tc.replicas,
				},
				Status: appsv1.StatefulSetStatus{
					ObservedGeneration: tc.observedGen,
					UpdatedReplicas:    tc.updatedReplicas,
					ReadyReplicas:      tc.readyReplicas,
					Replicas:           tc.replicas,
				},
			}

			result := isStatefulSetReady(tc.desiredGen, ss)
			assert.Equal(t, tc.expectedReady, result)
		})
	}

	// Test nil/zero value edge cases - all should return false
	nilTests := []struct {
		name  string
		input *appsv1.StatefulSet
	}{
		{
			name:  "nil_statefulset",
			input: nil,
		},
		{
			name:  "empty_statefulset",
			input: &appsv1.StatefulSet{},
		},
		{
			name: "spec_replicas_nil",
			input: &appsv1.StatefulSet{
				Status: appsv1.StatefulSetStatus{
					ObservedGeneration: 1,
					UpdatedReplicas:    1,
					ReadyReplicas:      1,
				},
			},
		},
		{
			name: "status_all_zero",
			input: &appsv1.StatefulSet{
				Spec: appsv1.StatefulSetSpec{
					Replicas: func() *int32 { v := int32(1); return &v }(),
				},
			},
		},
	}

	for _, tc := range nilTests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			result := isStatefulSetReady(1, tc.input)
			assert.False(t, result)
		})
	}
}

func TestDeployWorkloadBackendReplicas(t *testing.T) {
	t.Parallel()

	deployAndGetStatefulSet := func(t *testing.T, options *runtime.DeployWorkloadOptions) *appsv1.StatefulSet {
		t.Helper()
		mockStatefulSet := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "test-container",
				Namespace: defaultNamespace,
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(2)),
			},
			Status: appsv1.StatefulSetStatus{ReadyReplicas: 2},
		}
		clientset := fake.NewClientset(mockStatefulSet)
		client := NewClientWithConfigAndPlatformDetector(
			clientset,
			&rest.Config{Host: "https://fake-k8s-api.example.com"},
			&mockPlatformDetector{platform: PlatformKubernetes},
		)
		client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
		client.namespaceFunc = func() string { return defaultNamespace }

		_, err := client.DeployWorkload(
			t.Context(),
			"test-image", "test-container", nil,
			map[string]string{}, map[string]string{},
			nil, "streamable-http", options, false,
		)
		require.NoError(t, err)

		sts, err := clientset.AppsV1().StatefulSets(defaultNamespace).Get(
			t.Context(), "test-container", metav1.GetOptions{},
		)
		require.NoError(t, err)
		return sts
	}

	t.Run("nil BackendReplicas omits replicas field from applied spec", func(t *testing.T) {
		t.Parallel()
		options := runtime.NewDeployWorkloadOptions()
		// BackendReplicas is nil by default

		sts := deployAndGetStatefulSet(t, options)

		// The fake client retains whatever was pre-seeded; the key assertion is that
		// we did not call WithReplicas, so the applied patch must not contain a
		// replicas field. We verify by checking the managed-fields patch: a nil
		// BackendReplicas must not override the existing replica count.
		assert.Nil(t, options.ScalingConfig, "ScalingConfig should remain nil")
		// Replica value is unchanged from the pre-seeded StatefulSet (2).
		// Seeding with 2 ensures an accidental WithReplicas(1) default would be caught.
		require.NotNil(t, sts.Spec.Replicas)
		assert.Equal(t, int32(2), *sts.Spec.Replicas)
	})

	t.Run("BackendReplicas=3 sets replicas:3 in applied spec", func(t *testing.T) {
		t.Parallel()
		options := runtime.NewDeployWorkloadOptions()
		options.ScalingConfig = &runtime.ScalingConfig{BackendReplicas: ptr.To(int32(3))}

		sts := deployAndGetStatefulSet(t, options)

		require.NotNil(t, sts.Spec.Replicas)
		assert.Equal(t, int32(3), *sts.Spec.Replicas)
	})

	t.Run("BackendReplicas=1 sets replicas:1 explicitly (distinct from nil)", func(t *testing.T) {
		t.Parallel()
		options := runtime.NewDeployWorkloadOptions()
		options.ScalingConfig = &runtime.ScalingConfig{BackendReplicas: ptr.To(int32(1))}

		sts := deployAndGetStatefulSet(t, options)

		require.NotNil(t, sts.Spec.Replicas)
		assert.Equal(t, int32(1), *sts.Spec.Replicas)
	})

	t.Run("BackendReplicas=0 sets replicas:0 (scale to zero)", func(t *testing.T) {
		t.Parallel()
		options := runtime.NewDeployWorkloadOptions()
		options.ScalingConfig = &runtime.ScalingConfig{BackendReplicas: ptr.To(int32(0))}

		sts := deployAndGetStatefulSet(t, options)

		require.NotNil(t, sts.Spec.Replicas)
		assert.Equal(t, int32(0), *sts.Spec.Replicas)
	})
}

func TestDeployWorkload_RunConfigMCPServerGenerationGate(t *testing.T) {
	t.Parallel()

	const containerName = "test-container"
	const oursGen = int64(100)
	oursFormatted := strconv.FormatInt(oursGen, 10)

	// seededImage is distinct from the image passed to DeployWorkload so the
	// "skipped apply" case can assert the seeded spec was NOT overwritten.
	const seededImage = "seeded-image:pre-existing"
	const deployImage = "test-image"

	newSeededSTS := func(annotation string) *appsv1.StatefulSet {
		sts := &appsv1.StatefulSet{
			ObjectMeta: metav1.ObjectMeta{
				Name:      containerName,
				Namespace: defaultNamespace,
			},
			Spec: appsv1.StatefulSetSpec{
				Replicas: ptr.To(int32(1)),
				Template: corev1.PodTemplateSpec{
					ObjectMeta: metav1.ObjectMeta{},
					Spec: corev1.PodSpec{
						Containers: []corev1.Container{{
							Name:  mcpContainerName,
							Image: seededImage,
						}},
					},
				},
			},
			Status: appsv1.StatefulSetStatus{ReadyReplicas: 1},
		}
		if annotation != "" {
			sts.Spec.Template.Annotations = map[string]string{
				RunConfigMCPServerGenerationAnnotation: annotation,
			}
		}
		return sts
	}

	testCases := []struct {
		name             string
		seedSTS          bool
		seedAnnotation   string
		optionsGen       int64
		expectApply      bool
		wantAnnotation   string // expected annotation value on STS after call
		wantAnnotationIs string // "missing" | "equal" — how to interpret wantAnnotation
	}{
		{
			name:             "no_existing_sts",
			seedSTS:          false,
			optionsGen:       oursGen,
			expectApply:      true,
			wantAnnotation:   oursFormatted,
			wantAnnotationIs: "equal",
		},
		{
			name:             "existing_sts_no_annotation",
			seedSTS:          true,
			seedAnnotation:   "",
			optionsGen:       oursGen,
			expectApply:      true,
			wantAnnotation:   oursFormatted,
			wantAnnotationIs: "equal",
		},
		{
			name:             "existing_sts_older_annotation",
			seedSTS:          true,
			seedAnnotation:   strconv.FormatInt(int64(50), 10),
			optionsGen:       oursGen,
			expectApply:      true,
			wantAnnotation:   oursFormatted,
			wantAnnotationIs: "equal",
		},
		{
			name:             "existing_sts_equal_annotation",
			seedSTS:          true,
			seedAnnotation:   oursFormatted,
			optionsGen:       oursGen,
			expectApply:      true,
			wantAnnotation:   oursFormatted,
			wantAnnotationIs: "equal",
		},
		{
			name:             "existing_sts_newer_annotation",
			seedSTS:          true,
			seedAnnotation:   strconv.FormatInt(int64(200), 10),
			optionsGen:       oursGen,
			expectApply:      false,
			wantAnnotation:   strconv.FormatInt(int64(200), 10),
			wantAnnotationIs: "equal",
		},
		{
			name:             "existing_sts_unparsable_annotation",
			seedSTS:          true,
			seedAnnotation:   "not-a-number",
			optionsGen:       oursGen,
			expectApply:      true,
			wantAnnotation:   oursFormatted,
			wantAnnotationIs: "equal",
		},
		{
			name:             "zero_options_generation",
			seedSTS:          true,
			seedAnnotation:   strconv.FormatInt(int64(200), 10),
			optionsGen:       int64(0),
			expectApply:      true,
			wantAnnotation:   strconv.FormatInt(int64(200), 10),
			wantAnnotationIs: "equal",
		},
		{
			name:             "zero_options_generation_no_existing_sts",
			seedSTS:          false,
			optionsGen:       int64(0),
			expectApply:      true,
			wantAnnotationIs: "missing",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var clientset *fake.Clientset
			if tc.seedSTS {
				clientset = fake.NewClientset(newSeededSTS(tc.seedAnnotation))
			} else {
				clientset = fake.NewClientset()
			}

			client := NewClientWithConfigAndPlatformDetector(
				clientset,
				&rest.Config{Host: "https://fake-k8s-api.example.com"},
				&mockPlatformDetector{platform: PlatformKubernetes},
			)
			client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
			client.namespaceFunc = func() string { return defaultNamespace }

			options := runtime.NewDeployWorkloadOptions()
			options.RunConfigMCPServerGeneration = tc.optionsGen

			_, err := client.DeployWorkload(
				t.Context(),
				deployImage, containerName, nil,
				map[string]string{}, map[string]string{},
				nil, "streamable-http", options, false,
			)
			require.NoError(t, err)

			sts, getErr := clientset.AppsV1().StatefulSets(defaultNamespace).Get(
				t.Context(), containerName, metav1.GetOptions{},
			)

			if !tc.expectApply {
				// Apply was gated off. The seeded STS should still exist with its
				// original image and annotation untouched.
				require.NoError(t, getErr)
				require.NotEmpty(t, sts.Spec.Template.Spec.Containers)
				assert.Equal(t, seededImage, sts.Spec.Template.Spec.Containers[0].Image,
					"seeded image should be preserved when apply is gated")
				assert.Equal(t, tc.seedAnnotation,
					sts.Spec.Template.Annotations[RunConfigMCPServerGenerationAnnotation],
					"seeded annotation should be preserved when apply is gated")
				return
			}

			// Apply should have occurred.
			require.NoError(t, getErr)
			switch tc.wantAnnotationIs {
			case "missing":
				_, present := sts.Spec.Template.Annotations[RunConfigMCPServerGenerationAnnotation]
				assert.False(t, present,
					"annotation should not be added when options.RunConfigMCPServerGeneration is zero")
			case "equal":
				got := sts.Spec.Template.Annotations[RunConfigMCPServerGenerationAnnotation]
				// Compare as int64 so a formatting mismatch (e.g. "+100" vs "100") doesn't
				// cause a false positive; the canonical representation is strconv.FormatInt.
				wantInt, werr := strconv.ParseInt(tc.wantAnnotation, 10, 64)
				require.NoError(t, werr, "test expected annotation must be a parseable int64")
				gotInt, gerr := strconv.ParseInt(got, 10, 64)
				require.NoError(t, gerr, "annotation on STS must be a parseable int64, got %q", got)
				assert.Equal(t, wantInt, gotInt,
					"annotation value mismatch: got %q, want %q", got, tc.wantAnnotation)
			}
		})
	}
}

// TestDeployWorkload_EqualGenerationDifferentImageClobbers documents the
// regression mode for issue #5360. Two proxyrunner pods coexist during a
// rolling update; both have read the same MCPServerGeneration N from the
// live-mounted RunConfig ConfigMap, but each holds a different image in
// its CLI positional arg (frozen at pod creation). The gate at
// skipStatefulSetApply uses strict-greater-than, so equal
// generations cannot distinguish the callers — the stale-image apply
// lands successfully and clobbers the fresh-image apply.
//
// The fix is upstream of this layer: freeze MCPServerGeneration per pod
// (downward-API env var) so the two callers carry different ourGen
// values and the gate fires correctly. This test pins down what the gate
// cannot defend against alone; it continues to pass after the fix
// because the production scenario it models can no longer occur.
func TestDeployWorkload_EqualGenerationDifferentImageClobbers(t *testing.T) {
	t.Parallel()

	const containerName = "test-container"
	const gen = int64(100)
	const freshImage = "fresh-image:new"
	const staleImage = "stale-image:old"

	clientset := fake.NewClientset()
	client := NewClientWithConfigAndPlatformDetector(
		clientset,
		&rest.Config{Host: "https://fake-k8s-api.example.com"},
		&mockPlatformDetector{platform: PlatformKubernetes},
	)
	client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
	client.namespaceFunc = func() string { return defaultNamespace }

	options := runtime.NewDeployWorkloadOptions()
	options.RunConfigMCPServerGeneration = gen

	// Fresh-image proxyrunner pod applies first.
	_, err := client.DeployWorkload(
		t.Context(),
		freshImage, containerName, nil,
		map[string]string{}, map[string]string{},
		nil, "streamable-http", options, false,
	)
	require.NoError(t, err)

	// Stale-image proxyrunner pod (restarted old-RS pod that re-read the
	// live ConfigMap) applies second with the SAME generation.
	_, err = client.DeployWorkload(
		t.Context(),
		staleImage, containerName, nil,
		map[string]string{}, map[string]string{},
		nil, "streamable-http", options, false,
	)
	require.NoError(t, err)

	sts, err := clientset.AppsV1().StatefulSets(defaultNamespace).Get(
		t.Context(), containerName, metav1.GetOptions{},
	)
	require.NoError(t, err)
	require.NotEmpty(t, sts.Spec.Template.Spec.Containers)
	assert.Equal(t, staleImage, sts.Spec.Template.Spec.Containers[0].Image,
		"stale apply must clobber the fresh image when generations are equal; "+
			"the gate cannot defend against this and the fix must live upstream "+
			"(see issue #5360)")
}

func TestDeployWorkload_PreservesKubectlRestartedAt(t *testing.T) {
	t.Parallel()
	const containerName = "test-container"
	const restartedAt = "2026-08-19T06:00:00Z"

	sts := &appsv1.StatefulSet{
		ObjectMeta: metav1.ObjectMeta{
			Name:      containerName,
			Namespace: defaultNamespace,
		},
		Spec: appsv1.StatefulSetSpec{
			Replicas: ptr.To(int32(1)),
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{
					Annotations: map[string]string{
						KubectlRestartedAtAnnotation: restartedAt,
					},
				},
				Spec: corev1.PodSpec{
					Containers: []corev1.Container{{
						Name:  mcpContainerName,
						Image: "seeded-image:pre-existing",
					}},
				},
			},
		},
		Status: appsv1.StatefulSetStatus{ReadyReplicas: 1},
	}
	clientset := fake.NewClientset(sts)
	client := NewClientWithConfigAndPlatformDetector(
		clientset,
		&rest.Config{Host: "https://fake-k8s-api.example.com"},
		&mockPlatformDetector{platform: PlatformKubernetes},
	)
	client.waitForStatefulSetReadyFunc = mockWaitForStatefulSetReady
	client.namespaceFunc = func() string { return defaultNamespace }

	_, err := client.DeployWorkload(
		t.Context(),
		"test-image", containerName, nil,
		map[string]string{}, map[string]string{},
		nil, "streamable-http", runtime.NewDeployWorkloadOptions(), false,
	)
	require.NoError(t, err)

	got, getErr := clientset.AppsV1().StatefulSets(defaultNamespace).Get(
		t.Context(), containerName, metav1.GetOptions{},
	)
	require.NoError(t, getErr)
	assert.Equal(t, restartedAt, got.Spec.Template.Annotations[KubectlRestartedAtAnnotation])
}

// NewClientWithConfigAndPlatformDetector creates a container client with a
// provided config and platform detector, for tests that use fake clientsets
// and mock platform detectors.
func NewClientWithConfigAndPlatformDetector(
	clientset kubernetes.Interface,
	config *rest.Config,
	platformDetector PlatformDetector,
) *Client {
	return &Client{
		runtimeType:      runtime.TypeKubernetes,
		client:           clientset,
		config:           config,
		platformDetector: platformDetector,
	}
}

// TestAttachPodName pins that the runner attaches to the StatefulSet's first
// pod, the only one its Role may attach to, whatever order the pods are listed
// in, and falls back to the first pod listed when that pod is missing.
func TestAttachPodName(t *testing.T) {
	t.Parallel()

	pod := func(name string) corev1.Pod { return corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name}} }
	tests := []struct {
		name string
		pods []corev1.Pod
		want string
	}{
		{name: "single pod", pods: []corev1.Pod{pod("notes-0")}, want: "notes-0"},
		{name: "first pod listed last", pods: []corev1.Pod{pod("notes-2"), pod("notes-1"), pod("notes-0")}, want: "notes-0"},
		{name: "first pod missing", pods: []corev1.Pod{pod("notes-1"), pod("notes-2")}, want: "notes-1"},
		{name: "other workload's first pod ignored", pods: []corev1.Pod{pod("notes-x"), pod("notesy-0")}, want: "notes-x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.want, attachPodName(tt.pods, "notes"))
		})
	}
}
