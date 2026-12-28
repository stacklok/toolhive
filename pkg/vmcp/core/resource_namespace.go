// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package core

import "github.com/stacklok/toolhive/pkg/vmcp"

// namespaceContentURIs rewrites resource_link and embedded-resource URIs in
// content returned by backendID so they match the namespaced URIs advertised
// under the prefix strategy. Other content types are left unchanged.
func namespaceContentURIs(content []vmcp.Content, backendID string) {
	for i := range content {
		switch content[i].Type {
		case vmcp.ContentTypeLink, vmcp.ContentTypeResource:
			if content[i].URI == "" {
				continue
			}
			content[i].URI = vmcp.NamespaceResourceURI(backendID, content[i].URI)
		}
	}
}

func namespaceReadContents(result *vmcp.ResourceReadResult, backendID string) {
	if result == nil {
		return
	}
	for i := range result.Contents {
		if result.Contents[i].URI == "" {
			continue
		}
		result.Contents[i].URI = vmcp.NamespaceResourceURI(backendID, result.Contents[i].URI)
	}
}

func namespacePromptContents(result *vmcp.PromptGetResult, backendID string) {
	if result == nil {
		return
	}
	for i := range result.Messages {
		switch result.Messages[i].Content.Type {
		case vmcp.ContentTypeLink, vmcp.ContentTypeResource:
			if result.Messages[i].Content.URI == "" {
				continue
			}
			result.Messages[i].Content.URI = vmcp.NamespaceResourceURI(backendID, result.Messages[i].Content.URI)
		}
	}
}
