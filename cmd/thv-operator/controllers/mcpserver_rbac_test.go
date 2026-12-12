// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package controllers

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	"github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1/v1beta1test"
	"github.com/stacklok/toolhive/cmd/thv-operator/internal/testutil"
	"github.com/stacklok/toolhive/pkg/container/kubernetes"
)

type testContext struct {
	mcpServer              *mcpv1beta1.MCPServer
	client                 client.Client
	reconciler             *MCPServerReconciler
	proxyRunnerNameForRBAC string
}

func setupTest(t *testing.T, name, namespace string) *testContext {
	t.Helper()
	mcpServer := createTestMCPServer(name, namespace)
	mcpServer.UID = types.UID(name + "-uid")
	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(testScheme).Build()
	proxyRunnerNameForRBAC := fmt.Sprintf("%s-proxy-runner", name)
	return &testContext{
		mcpServer:              mcpServer,
		client:                 fakeClient,
		reconciler:             newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes),
		proxyRunnerNameForRBAC: proxyRunnerNameForRBAC,
	}
}

func (tc *testContext) ensureRBACResources() error {
	return tc.reconciler.ensureRBACResources(context.TODO(), tc.mcpServer)
}

func (tc *testContext) assertServiceAccountExists(t *testing.T) {
	t.Helper()
	sa := &corev1.ServiceAccount{}
	err := tc.client.Get(context.TODO(), types.NamespacedName{
		Name:      tc.proxyRunnerNameForRBAC,
		Namespace: tc.mcpServer.Namespace,
	}, sa)
	require.NoError(t, err)
	assert.Equal(t, tc.proxyRunnerNameForRBAC, sa.Name)
	assert.Equal(t, tc.mcpServer.Namespace, sa.Namespace)
}

func (tc *testContext) assertRoleExists(t *testing.T) {
	t.Helper()
	role := &rbacv1.Role{}
	err := tc.client.Get(context.TODO(), types.NamespacedName{
		Name:      tc.proxyRunnerNameForRBAC,
		Namespace: tc.mcpServer.Namespace,
	}, role)
	require.NoError(t, err)
	assert.Equal(t, tc.proxyRunnerNameForRBAC, role.Name)
	assert.Equal(t, tc.mcpServer.Namespace, role.Namespace)
	assert.Equal(t, expectedRoleRules(tc.mcpServer.Name, tc.mcpServer.Spec.Transport), role.Rules)
}

// expectedRoleRules restates the proxy-runner Role rather than reusing
// proxyRunnerRBACRules, so a change to the production rules shows up as a test
// failure instead of being mirrored silently.
func expectedRoleRules(name, mcpTransport string) []rbacv1.PolicyRule {
	rules := []rbacv1.PolicyRule{
		{
			APIGroups:     []string{"apps"},
			Resources:     []string{"statefulsets"},
			ResourceNames: []string{name},
			Verbs:         []string{"get", "watch", "patch"},
		},
		{
			APIGroups:     []string{""},
			Resources:     []string{"services"},
			ResourceNames: []string{"mcp-" + name, "mcp-" + name + "-headless"},
			Verbs:         []string{"get", "patch", "delete"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"pods"},
			Verbs:     []string{"get", "list", "watch"},
		},
	}
	if mcpTransport == "stdio" || mcpTransport == "" {
		rules = append(rules, podAttachRuleFixture(name))
	}
	return rules
}

// podAttachRuleFixture is the pods/attach rule, limited to the workload's pod.
func podAttachRuleFixture(name string) rbacv1.PolicyRule {
	return rbacv1.PolicyRule{
		APIGroups:     []string{""},
		Resources:     []string{"pods/attach"},
		ResourceNames: []string{name + "-0"},
		Verbs:         []string{"create", "get"},
	}
}

func (tc *testContext) assertRoleBindingExists(t *testing.T) {
	t.Helper()
	rb := &rbacv1.RoleBinding{}
	err := tc.client.Get(context.TODO(), types.NamespacedName{
		Name:      tc.proxyRunnerNameForRBAC,
		Namespace: tc.mcpServer.Namespace,
	}, rb)
	require.NoError(t, err)
	assert.Equal(t, tc.proxyRunnerNameForRBAC, rb.Name)
	assert.Equal(t, tc.mcpServer.Namespace, rb.Namespace)

	expectedRoleRef := rbacv1.RoleRef{
		APIGroup: "rbac.authorization.k8s.io",
		Kind:     "Role",
		Name:     tc.proxyRunnerNameForRBAC,
	}
	assert.Equal(t, expectedRoleRef, rb.RoleRef)

	expectedSubjects := []rbacv1.Subject{
		{
			Kind:      "ServiceAccount",
			Name:      tc.proxyRunnerNameForRBAC,
			Namespace: tc.mcpServer.Namespace,
		},
	}
	assert.Equal(t, expectedSubjects, rb.Subjects)
}

func (tc *testContext) assertAllRBACResourcesExist(t *testing.T) {
	t.Helper()
	tc.assertServiceAccountExists(t)
	tc.assertRoleExists(t)
	tc.assertRoleBindingExists(t)
}

func TestEnsureRBACResources_ServiceAccount_Creation(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server", "default")

	err := tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertServiceAccountExists(t)
}

func TestEnsureRBACResources_ServiceAccount_Update(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-sa-update", "default")

	existingSA := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
			Labels:          map[string]string{"old": "label"},
		},
	}
	err := tc.client.Create(context.TODO(), existingSA)
	require.NoError(t, err)

	err = tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertServiceAccountExists(t)
}

func TestEnsureRBACResources_Role_Creation(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server", "default")

	err := tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertRoleExists(t)
}

func TestEnsureRBACResources_Role_Update(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-role-update", "default")

	existingRole := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
		},
		Rules: []rbacv1.PolicyRule{
			{
				APIGroups: []string{""},
				Resources: []string{"pods"},
				Verbs:     []string{"get"},
			},
		},
	}
	err := tc.client.Create(context.TODO(), existingRole)
	require.NoError(t, err)

	err = tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertRoleExists(t)
}

func TestEnsureRBACResources_RoleBinding_Creation(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server", "default")

	err := tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertRoleBindingExists(t)
}

func TestEnsureRBACResources_RoleBinding_Update(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-rb-update", "default")

	existingRB := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     tc.proxyRunnerNameForRBAC,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      "different-sa",
				Namespace: tc.mcpServer.Namespace,
			},
		},
	}
	err := tc.client.Create(context.TODO(), existingRB)
	require.NoError(t, err)

	err = tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertRoleBindingExists(t)
}

func TestEnsureRBACResources_MultipleNamespaces(t *testing.T) {
	t.Parallel()
	testCases := []struct {
		name      string
		namespace string
	}{
		{"server1", "namespace1"},
		{"server2", "namespace2"},
		{"server3", "default"},
	}

	for _, testCase := range testCases {
		t.Run(testCase.name+"-"+testCase.namespace, func(t *testing.T) {
			t.Parallel()
			tc := setupTest(t, testCase.name, testCase.namespace)

			err := tc.ensureRBACResources()
			require.NoError(t, err)

			tc.assertAllRBACResourcesExist(t)
		})
	}
}

func TestEnsureRBACResources_ResourceNames(t *testing.T) {
	t.Parallel()
	testCases := []string{
		"simple-server",
		"mcp-server-test",
		"server123",
	}

	for _, serverName := range testCases {
		t.Run(serverName, func(t *testing.T) {
			t.Parallel()
			tc := setupTest(t, serverName, "default")

			err := tc.ensureRBACResources()
			require.NoError(t, err)

			tc.assertAllRBACResourcesExist(t)
		})
	}
}

func TestEnsureRBACResources_NoChangesNeeded(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-no-changes", "default")

	sa := &corev1.ServiceAccount{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
		},
	}
	err := tc.client.Create(context.TODO(), sa)
	require.NoError(t, err)

	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
		},
		Rules: proxyRunnerRBACRules(tc.mcpServer.Name, tc.mcpServer.Spec.Transport),
	}
	err = tc.client.Create(context.TODO(), role)
	require.NoError(t, err)

	rb := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{
			Name:            tc.proxyRunnerNameForRBAC,
			Namespace:       tc.mcpServer.Namespace,
			OwnerReferences: controlledBy(tc.mcpServer, "MCPServer"),
		},
		RoleRef: rbacv1.RoleRef{
			APIGroup: "rbac.authorization.k8s.io",
			Kind:     "Role",
			Name:     tc.proxyRunnerNameForRBAC,
		},
		Subjects: []rbacv1.Subject{
			{
				Kind:      "ServiceAccount",
				Name:      tc.proxyRunnerNameForRBAC,
				Namespace: tc.mcpServer.Namespace,
			},
		},
	}
	err = tc.client.Create(context.TODO(), rb)
	require.NoError(t, err)

	err = tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertAllRBACResourcesExist(t)
}

func TestEnsureRBACResources_Idempotency(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-idempotency", "default")

	for i := 0; i < 3; i++ {
		err := tc.ensureRBACResources()
		require.NoError(t, err, "Iteration %d failed", i)
	}

	tc.assertAllRBACResourcesExist(t)
}

func TestEnsureRBACResources_CustomServiceAccount(t *testing.T) {
	t.Parallel()
	customSA := "custom-mcpserver-sa"
	mcpServer := v1beta1test.NewMCPServer("test-server-custom-sa", "default",
		v1beta1test.Mutate(func(m *mcpv1beta1.MCPServer) {
			m.UID = "test-uid"
			m.Spec.ServiceAccount = &customSA
		}),
	)

	testScheme := testutil.NewScheme(t)
	fakeClient := fake.NewClientBuilder().WithScheme(testScheme).WithObjects(mcpServer).Build()
	reconciler := newTestMCPServerReconciler(fakeClient, testScheme, kubernetes.PlatformKubernetes)

	// Call ensureRBACResources
	err := reconciler.ensureRBACResources(context.TODO(), mcpServer)
	require.NoError(t, err)

	// For MCPServer, proxy runner RBAC is ALWAYS created
	proxyRunnerNameForRBAC := fmt.Sprintf("%s-proxy-runner", mcpServer.Name)

	// Verify proxy runner RBAC resources WERE created
	sa := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerNameForRBAC,
		Namespace: mcpServer.Namespace,
	}, sa)
	assert.NoError(t, err, "Proxy runner ServiceAccount should be created")

	role := &rbacv1.Role{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerNameForRBAC,
		Namespace: mcpServer.Namespace,
	}, role)
	assert.NoError(t, err, "Proxy runner Role should be created")

	rb := &rbacv1.RoleBinding{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      proxyRunnerNameForRBAC,
		Namespace: mcpServer.Namespace,
	}, rb)
	assert.NoError(t, err, "Proxy runner RoleBinding should be created")

	// Verify MCP server ServiceAccount was NOT created (because custom SA is provided)
	mcpServerSAName := mcpServerServiceAccountName(mcpServer.Name)
	mcpServerSA := &corev1.ServiceAccount{}
	err = fakeClient.Get(context.TODO(), types.NamespacedName{
		Name:      mcpServerSAName,
		Namespace: mcpServer.Namespace,
	}, mcpServerSA)
	assert.Error(t, err, "MCP server ServiceAccount should not be created when custom ServiceAccount is provided")
}

func TestEnsureRBACResources_ImagePullSecrets(t *testing.T) {
	t.Parallel()
	tc := setupTest(t, "test-server-pull-secrets", "default")

	// Set ImagePullSecrets via ResourceOverrides
	tc.mcpServer.Spec.ResourceOverrides = &mcpv1beta1.ResourceOverrides{
		ProxyDeployment: &mcpv1beta1.ProxyDeploymentOverrides{
			ImagePullSecrets: []corev1.LocalObjectReference{
				{Name: "my-secret"},
			},
		},
	}

	err := tc.ensureRBACResources()
	require.NoError(t, err)

	tc.assertServiceAccountExists(t)

	// Verify ImagePullSecrets are present on the Proxy Runner ServiceAccount
	sa := &corev1.ServiceAccount{}
	// Re-get the client from fake client to ensure we have the created object
	err = tc.client.Get(context.TODO(), types.NamespacedName{
		Name:      tc.proxyRunnerNameForRBAC,
		Namespace: tc.mcpServer.Namespace,
	}, sa)
	require.NoError(t, err)

	expectedSecrets := []corev1.LocalObjectReference{
		{Name: "my-secret"},
	}
	assert.Equal(t, expectedSecrets, sa.ImagePullSecrets)

	// Verify ImagePullSecrets are present on the MCP Server ServiceAccount (since we didn't specify a custom one)
	mcpServerSAName := mcpServerServiceAccountName(tc.mcpServer.Name)
	mcpServerSA := &corev1.ServiceAccount{}
	err = tc.client.Get(context.TODO(), types.NamespacedName{
		Name:      mcpServerSAName,
		Namespace: tc.mcpServer.Namespace,
	}, mcpServerSA)
	require.NoError(t, err)
	assert.Equal(t, expectedSecrets, mcpServerSA.ImagePullSecrets)
}

// TestEnsureRBACResources_Role_PodsAttachScopedToStdio pins the permission to
// the one transport that uses it. The proxy runner attaches to the MCP pod's
// stdio only for the stdio transport; granting pods/attach for the HTTP
// transports hands every such deployment a permission equivalent to pod exec
// that it can never exercise.
func TestEnsureRBACResources_Role_PodsAttachScopedToStdio(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name           string
		transport      string
		wantPodsAttach bool
	}{
		{
			name:           "stdio attaches to the pod",
			transport:      "stdio",
			wantPodsAttach: true,
		},
		{
			name:           "streamable-http never calls AttachToWorkload",
			transport:      "streamable-http",
			wantPodsAttach: false,
		},
		{
			name:           "sse never calls AttachToWorkload",
			transport:      "sse",
			wantPodsAttach: false,
		},
		{
			name:           "empty transport is treated as the stdio CRD default",
			transport:      "",
			wantPodsAttach: true,
		},
	}

	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			tc := setupTest(t, fmt.Sprintf("test-server-attach-%d", i), "default")
			tc.mcpServer.Spec.Transport = tt.transport

			require.NoError(t, tc.ensureRBACResources())

			role := &rbacv1.Role{}
			require.NoError(t, tc.client.Get(context.TODO(), types.NamespacedName{
				Name:      tc.proxyRunnerNameForRBAC,
				Namespace: tc.mcpServer.Namespace,
			}, role))

			if tt.wantPodsAttach {
				assert.Contains(t, role.Rules, podAttachRuleFixture(tc.mcpServer.Name),
					"transport %q attaches to the pod and needs pods/attach", tt.transport)
			} else {
				assert.NotContains(t, role.Rules, podAttachRuleFixture(tc.mcpServer.Name),
					"transport %q never attaches and must not be granted pods/attach", tt.transport)
			}

			// Whatever the transport, the rest of the Role is unchanged.
			assert.Equal(t, expectedRoleRules(tc.mcpServer.Name, tt.transport), role.Rules)
		})
	}
}

// TestProxyRunnerRBACRules_LeastPrivilege pins what the proxy-runner Role must
// never grant: create on StatefulSets or Services (RBAC cannot limit create by
// name), unnamed writes, pod logs, or ConfigMap and Secret access.
func TestProxyRunnerRBACRules_LeastPrivilege(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		server    string
		transport string
	}{
		{name: "stdio", server: "fetch", transport: "stdio"},
		{name: "empty transport", server: "fetch", transport: ""},
		{name: "streamable-http", server: "yardstick", transport: "streamable-http"},
		{name: "sse", server: "other", transport: "sse"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rules := proxyRunnerRBACRules(tt.server, tt.transport)
			require.NotEmpty(t, rules)
			for _, rule := range rules {
				for _, resource := range rule.Resources {
					assert.NotContains(t, []string{"secrets", "configmaps", "pods/log"}, resource,
						"the proxy runner must not be granted %s", resource)
					if resource == "statefulsets" || resource == "services" {
						assert.NotContains(t, rule.Verbs, "create", "%s must not be creatable", resource)
						assert.NotEmpty(t, rule.ResourceNames, "%s must be limited by name", resource)
					}
				}
				writes := slices.ContainsFunc(rule.Verbs, func(v string) bool {
					return v == "create" || v == "update" || v == "patch" || v == "delete" || v == "deletecollection"
				})
				if writes {
					assert.NotEmpty(t, rule.ResourceNames, "write rule %v must be limited by name", rule)
					for _, n := range rule.ResourceNames {
						assert.Contains(t, n, tt.server, "write rule %v names another server's object", rule)
					}
				}
			}
		})
	}
}

func createTestMCPServer(name, namespace string) *mcpv1beta1.MCPServer {
	// Builder defaults (image "test-image:latest", transport "stdio",
	// proxyPort 8080) match this fixture exactly.
	return v1beta1test.NewMCPServer(name, namespace)
}
