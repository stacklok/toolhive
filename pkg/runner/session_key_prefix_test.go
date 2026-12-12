// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package runner

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestScopedSessionKeyPrefix(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		base      string
		kind      string
		namespace string
		workload  string
		want      string
		wantErr   bool
	}{
		{
			name:      "empty base uses the proxy default",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-a",
			workload:  "github",
			want:      "thv:proxy:session:{mcpserver:team-a:github}:",
		},
		{
			name:      "explicit base is kept and still scoped",
			base:      "shared:",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-a",
			workload:  "github",
			want:      "shared:{mcpserver:team-a:github}:",
		},
		{
			name:      "remote proxy with the same namespace and name is distinct",
			kind:      SessionKeyKindMCPRemoteProxy,
			namespace: "team-a",
			workload:  "github",
			want:      "thv:proxy:session:{mcpremoteproxy:team-a:github}:",
		},
		{
			name:      "same name in another namespace is distinct",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-b",
			workload:  "github",
			want:      "thv:proxy:session:{mcpserver:team-b:github}:",
		},
		{
			name:      "base without a trailing colon still yields a valid prefix",
			base:      "myapp",
			kind:      SessionKeyKindVirtualMCPServer,
			namespace: "team-a",
			workload:  "vmcp",
			want:      "myapp{virtualmcpserver:team-a:vmcp}:",
		},
		{
			name:     "a name with a separator is refused",
			kind:     SessionKeyKindWorkload,
			workload: "a}:{workload::b",
			wantErr:  true,
		},
		{
			name:      "a base with an opening brace is refused",
			base:      "thv:{tenant",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-a",
			workload:  "github",
			wantErr:   true,
		},
		{
			name:      "a base with a hash tag is refused",
			base:      "thv:{tenant}:",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-a",
			workload:  "github",
			wantErr:   true,
		},
		{
			name:     "a name with a colon is refused",
			kind:     SessionKeyKindWorkload,
			workload: "a:b",
			wantErr:  true,
		},
		{
			name:      "a namespace with a brace is refused",
			kind:      SessionKeyKindMCPServer,
			namespace: "team-a{",
			workload:  "github",
			wantErr:   true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := ScopedSessionKeyPrefix(tt.base, tt.kind, tt.namespace, tt.workload)
			if tt.wantErr {
				require.ErrorContains(t, err, "must not contain")
				assert.Empty(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestProxySessionKeyPrefix covers the runner's prefix for proxy session
// records. Workloads that share a Redis and set no prefix must not read each
// other's records, explicit prefixes (including the operator's already-scoped
// one) are used unchanged, and a prefix that cannot be scoped fails startup.
func TestProxySessionKeyPrefix(t *testing.T) {
	t.Parallel()

	outsideKubernetes := func() (string, error) { return "", nil }
	inNamespace := func(ns string) func() (string, error) {
		return func() (string, error) { return ns, nil }
	}
	noPodNamespace := func() (string, error) { return "", errors.New("pod namespace not found") }

	t.Run("two CLI workloads without a prefix get different prefixes", func(t *testing.T) {
		t.Parallel()
		a, err := proxySessionKeyPrefix("", "github", outsideKubernetes)
		require.NoError(t, err)
		b, err := proxySessionKeyPrefix("", "fetch", outsideKubernetes)
		require.NoError(t, err)
		assert.Equal(t, "thv:proxy:session:{workload::github}:", a)
		assert.Equal(t, "thv:proxy:session:{workload::fetch}:", b)
	})

	tests := []struct {
		name      string
		explicit  string
		workload  string
		namespace func() (string, error)
		want      string
		wantErr   string
	}{
		{
			name:      "namespace is part of the default prefix",
			workload:  "github",
			namespace: inNamespace("team-a"),
			want:      "thv:proxy:session:{workload:team-a:github}:",
		},
		{
			name:      "operator prefix is not scoped twice",
			explicit:  "thv:proxy:session:{mcpserver:team-a:github}:",
			workload:  "github",
			namespace: noPodNamespace,
			want:      "thv:proxy:session:{mcpserver:team-a:github}:",
		},
		{
			name:      "user prefix is kept as-is",
			explicit:  "shared:",
			namespace: noPodNamespace,
			want:      "shared:",
		},
		{
			name:      "an unnamed workload without a prefix fails",
			namespace: inNamespace("team-a"),
			wantErr:   "no name",
		},
		{
			name:      "a workload name with a separator fails",
			workload:  "github}:{workload::fetch",
			namespace: outsideKubernetes,
			wantErr:   "must not contain",
		},
		{
			name:      "a pod namespace that cannot be read fails",
			workload:  "github",
			namespace: noPodNamespace,
			wantErr:   "POD_NAMESPACE",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := proxySessionKeyPrefix(tt.explicit, tt.workload, tt.namespace)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
