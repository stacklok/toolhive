// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
)

func TestReadResource_NamespacedURIRoutesToOwningBackend(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	const original = "demo://resource/static/document/architecture.md"
	advertised := vmcp.NamespaceResourceURI("everything2", original)
	target := &vmcp.BackendTarget{WorkloadID: "everything2", OriginalCapabilityName: original}
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{
			NamespaceResourceURIs: true,
			Resources:             map[string]*vmcp.BackendTarget{advertised: target},
		},
	})

	m.client.EXPECT().
		ReadResource(gomock.Any(), target, original).
		Return(&vmcp.ResourceReadResult{Contents: []vmcp.ResourceContent{{URI: original, Text: "from-2"}}}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.ReadResource(context.Background(), nil, advertised)
	require.NoError(t, err)
	assert.Equal(t, "everything2", got.BackendID)
	require.Len(t, got.Contents, 1)
	assert.Equal(t, advertised, got.Contents[0].URI)
	assert.Equal(t, "from-2", got.Contents[0].Text)
}

func TestReadResource_NamespacedTemplateForwardsExpandedBackendURI(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	advertisedTemplate := vmcp.NamespaceResourceURI("everything2", "demo://resource/dynamic/{id}")
	advertisedRead := vmcp.NamespaceResourceURI("everything2", "demo://resource/dynamic/42")
	target := &vmcp.BackendTarget{WorkloadID: "everything2"}
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		RoutingTable: &vmcp.RoutingTable{
			NamespaceResourceURIs: true,
			ResourceTemplates:     map[string]*vmcp.BackendTarget{advertisedTemplate: target},
		},
	})

	m.client.EXPECT().
		ReadResource(gomock.Any(), target, "demo://resource/dynamic/42").
		Return(&vmcp.ResourceReadResult{Contents: []vmcp.ResourceContent{{URI: "demo://resource/dynamic/42", Text: "dyn"}}}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.ReadResource(context.Background(), nil, advertisedRead)
	require.NoError(t, err)
	assert.Equal(t, "everything2", got.BackendID)
	require.Len(t, got.Contents, 1)
	assert.Equal(t, advertisedRead, got.Contents[0].URI)
}

func TestCallTool_NamespacesResourceLinksFromServingBackend(t *testing.T) {
	t.Parallel()
	cfg, m := baseConfig(t)

	target := &vmcp.BackendTarget{WorkloadID: "everything2"}
	expectAggregation(m, &aggregator.AggregatedCapabilities{
		Tools: []vmcp.Tool{{Name: "everything2_get-resource-links", BackendID: "everything2"}},
		RoutingTable: &vmcp.RoutingTable{
			NamespaceResourceURIs: true,
			Tools:                 map[string]*vmcp.BackendTarget{"everything2_get-resource-links": target},
		},
	})

	m.client.EXPECT().
		CallTool(gomock.Any(), target, "everything2_get-resource-links", gomock.Any(), gomock.Any(), gomock.Any()).
		Return(&vmcp.ToolCallResult{Content: []vmcp.Content{
			{Type: vmcp.ContentTypeLink, URI: "demo://resource/dynamic/1", Name: "link"},
			{Type: vmcp.ContentTypeResource, URI: "demo://resource/static/document/architecture.md", Text: "embedded"},
			{Type: vmcp.ContentTypeText, Text: "plain"},
		}}, nil)

	c, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = c.Close() })

	got, err := c.CallTool(context.Background(), nil, "everything2_get-resource-links", nil, nil)
	require.NoError(t, err)
	require.Len(t, got.Content, 3)
	assert.Equal(t, vmcp.NamespaceResourceURI("everything2", "demo://resource/dynamic/1"), got.Content[0].URI)
	assert.Equal(t, vmcp.NamespaceResourceURI("everything2", "demo://resource/static/document/architecture.md"), got.Content[1].URI)
	assert.Empty(t, got.Content[2].URI)
}
