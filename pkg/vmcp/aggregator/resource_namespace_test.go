// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package aggregator

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

// TestDefaultAggregator_PrefixNamespacesDuplicateResourceURIs pins #7791:
// under conflictResolution prefix, two backends that expose the same resource
// URI and the same template must both stay listed, each URI naming its
// workload, and reads of the advertised URI must route back to that workload
// with the backend's own URI.
func TestDefaultAggregator_PrefixNamespacesDuplicateResourceURIs(t *testing.T) {
	t.Parallel()

	const shared = "demo://resource/static/document/architecture.md"
	const sharedTmpl = "demo://resource/dynamic/{id}"

	caps := map[string]*BackendCapabilities{
		"rt-res-everything": {
			BackendID: "rt-res-everything",
			Resources: []vmcp.Resource{newTestResource(shared, "rt-res-everything")},
			ResourceTemplates: []vmcp.ResourceTemplate{{
				URITemplate: sharedTmpl, Name: "dyn", BackendID: "rt-res-everything",
			}},
		},
		"rt-res-everything2": {
			BackendID: "rt-res-everything2",
			Resources: []vmcp.Resource{newTestResource(shared, "rt-res-everything2")},
			ResourceTemplates: []vmcp.ResourceTemplate{{
				URITemplate: sharedTmpl, Name: "dyn", BackendID: "rt-res-everything2",
			}},
		},
	}

	agg := NewDefaultAggregator(nil, NewPrefixConflictResolver(""), &config.AggregationConfig{
		ConflictResolution: vmcp.ConflictStrategyPrefix,
	}, nil)

	resolved, err := agg.ResolveConflicts(context.Background(), caps)
	require.NoError(t, err)

	got := map[string]string{}
	for _, res := range resolved.Resources {
		got[res.URI] = res.BackendID
	}
	require.Len(t, got, 2, "duplicate resource URIs must both be advertised under prefix, got %v", got)

	gotT := map[string]string{}
	for _, tmpl := range resolved.ResourceTemplates {
		gotT[tmpl.URITemplate] = tmpl.BackendID
	}
	require.Len(t, gotT, 2, "duplicate resource templates must both be advertised under prefix, got %v", gotT)

	merged, err := agg.MergeCapabilities(context.Background(), resolved, vmcp.NewImmutableRegistry(nil))
	require.NoError(t, err)
	require.NotNil(t, merged.RoutingTable)

	seenBackends := map[string]bool{}
	for advertised, backendID := range got {
		target := merged.RoutingTable.Resources[advertised]
		require.NotNilf(t, target, "advertised resource %q missing from routing table", advertised)
		assert.Equal(t, backendID, target.WorkloadID)
		assert.Equal(t, shared, target.GetBackendCapabilityName(advertised),
			"read of %q must forward the backend URI", advertised)
		seenBackends[backendID] = true
		assert.NotEqual(t, shared, advertised, "advertised URI must be rewritten to name the workload")
		assert.Contains(t, advertised, backendID)
		assert.Contains(t, advertised, shared)
	}
	assert.True(t, seenBackends["rt-res-everything"])
	assert.True(t, seenBackends["rt-res-everything2"])

	for advertised, backendID := range gotT {
		target := merged.RoutingTable.ResourceTemplates[advertised]
		require.NotNilf(t, target, "advertised template %q missing from routing table", advertised)
		assert.Equal(t, backendID, target.WorkloadID)
		assert.NotEqual(t, sharedTmpl, advertised, "advertised template must be rewritten to name the workload")
		assert.Contains(t, advertised, backendID)
		assert.Contains(t, advertised, sharedTmpl)
	}
}
