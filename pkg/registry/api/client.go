// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package api provides client functionality for interacting with MCP Registry API endpoints
package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"

	v0 "github.com/modelcontextprotocol/registry/pkg/api/v0"
	"go.yaml.in/yaml/v3"

	"github.com/stacklok/toolhive/pkg/registry/auth"
	"github.com/stacklok/toolhive/pkg/versions"
	"github.com/stacklok/toolhive/pkg/yamlutil"
)

// maxOpenAPISpecSize caps the /openapi.yaml body read by ValidateEndpoint.
const maxOpenAPISpecSize = 1 << 20

// Client represents an MCP Registry API client
type Client interface {
	// GetServer retrieves a single server by its reverse-DNS name
	GetServer(ctx context.Context, name string) (*v0.ServerJSON, error)

	// ListServers retrieves all servers with automatic pagination handling
	ListServers(ctx context.Context, opts *ListOptions) ([]*v0.ServerJSON, error)

	// SearchServers searches for servers matching the query string
	// Always returns the latest version of each server
	SearchServers(ctx context.Context, query string) ([]*v0.ServerJSON, error)

	// ValidateEndpoint validates that the endpoint implements the MCP Registry API
	ValidateEndpoint(ctx context.Context) error
}

// ListOptions contains options for listing servers
type ListOptions struct {
	// Limit is the maximum number of servers to retrieve per page (default: 100)
	Limit int

	// MaxPages limits the total number of pages to fetch. If 0, paginate until cursor is empty.
	MaxPages int

	// UpdatedSince filters servers updated after this RFC3339 timestamp
	UpdatedSince string

	// Version filters servers by version (e.g., "latest")
	Version string
}

// mcpRegistryClient implements the Client interface for MCP Registry v0.1 API
type mcpRegistryClient struct {
	baseURL        string
	httpClient     *http.Client
	allowPrivateIp bool
	userAgent      string
}

// NewClient creates a new MCP Registry API client.
// If tokenSource is non-nil, the HTTP client transport will be wrapped to inject
// Bearer tokens into all requests.
func NewClient(baseURL string, allowPrivateIp bool, tokenSource auth.TokenSource) (Client, error) {
	// Build HTTP client with security controls
	// If private IPs are allowed, also allow HTTP (for localhost testing)
	httpClient, err := buildHTTPClient(allowPrivateIp, tokenSource)
	if err != nil {
		return nil, err
	}

	// Ensure base URL doesn't have trailing slash
	if baseURL[len(baseURL)-1] == '/' {
		baseURL = baseURL[:len(baseURL)-1]
	}

	return &mcpRegistryClient{
		baseURL:        baseURL,
		httpClient:     httpClient,
		allowPrivateIp: allowPrivateIp,
		userAgent:      versions.GetUserAgent(),
	}, nil
}

// GetServer retrieves a single server by its reverse-DNS name
// Always returns the latest version
func (c *mcpRegistryClient) GetServer(ctx context.Context, name string) (*v0.ServerJSON, error) {
	// URL encode the server name to handle special characters
	encodedName := url.PathEscape(name)
	endpoint := fmt.Sprintf("%s/v0.1/servers/%s/versions/latest", c.baseURL, encodedName)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: URL from configured registry
	if err != nil {
		return nil, fmt.Errorf("failed to fetch server %s: %w", name, err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, newRegistryHTTPError(resp)
	}

	var serverResp v0.ServerResponse
	if err := json.NewDecoder(resp.Body).Decode(&serverResp); err != nil {
		return nil, fmt.Errorf("failed to decode server response: %w", err)
	}

	return &serverResp.Server, nil
}

// ListServers retrieves all servers with automatic pagination handling
// Defaults to returning only the latest version of each server
func (c *mcpRegistryClient) ListServers(ctx context.Context, opts *ListOptions) ([]*v0.ServerJSON, error) {
	if opts == nil {
		opts = &ListOptions{Limit: 100, Version: "latest"}
	}
	if opts.Limit == 0 {
		opts.Limit = 100
	}
	if opts.Version == "" {
		opts.Version = "latest"
	}

	var allServers []*v0.ServerJSON
	cursor := ""
	pageCount := 0

	// Pagination loop - continue until no more cursors or max pages reached
	for {
		servers, nextCursor, err := c.fetchServersPage(ctx, cursor, opts)
		if err != nil {
			return nil, err
		}

		allServers = append(allServers, servers...)
		pageCount++

		// Check if we have more pages
		if nextCursor == "" {
			break
		}

		cursor = nextCursor

		// Respect MaxPages limit
		if opts.MaxPages > 0 && pageCount >= opts.MaxPages {
			break
		}

		// Safety limit: prevent infinite loops
		if len(allServers) > 10000 {
			return nil, fmt.Errorf("exceeded maximum server limit (10000)")
		}
	}

	return allServers, nil
}

// fetchServersPage fetches a single page of servers
func (c *mcpRegistryClient) fetchServersPage(
	ctx context.Context, cursor string, opts *ListOptions,
) ([]*v0.ServerJSON, string, error) {
	endpoint := fmt.Sprintf("%s/v0.1/servers", c.baseURL)

	// Build query parameters
	params := url.Values{}
	if cursor != "" {
		params.Add("cursor", cursor)
	}
	if opts.Limit > 0 {
		params.Add("limit", fmt.Sprintf("%d", opts.Limit))
	}
	if opts.UpdatedSince != "" {
		params.Add("updated_since", opts.UpdatedSince)
	}
	if opts.Version != "" {
		params.Add("version", opts.Version)
	}

	if len(params) > 0 {
		endpoint = fmt.Sprintf("%s?%s", endpoint, params.Encode())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, "", fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req) //nolint:gosec // G704: URL from configured registry
	if err != nil {
		return nil, "", fmt.Errorf("failed to fetch servers: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, "", newRegistryHTTPError(resp)
	}

	var listResp v0.ServerListResponse
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		return nil, "", fmt.Errorf("failed to decode list response: %w", err)
	}

	// Extract ServerJSON from ServerResponse entries
	servers := make([]*v0.ServerJSON, len(listResp.Servers))
	for i, serverResp := range listResp.Servers {
		servers[i] = &serverResp.Server
	}

	return servers, listResp.Metadata.NextCursor, nil
}

// SearchServers searches for servers matching the query string
// Always returns the latest version of each server
func (c *mcpRegistryClient) SearchServers(ctx context.Context, query string) ([]*v0.ServerJSON, error) {
	// Build query parameters - always include version=latest
	params := url.Values{}
	params.Add("search", query)
	params.Add("version", "latest")

	endpoint := fmt.Sprintf("%s/v0.1/servers?%s", c.baseURL, params.Encode())

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req) // #nosec G704 -- URL is built from the configured registry base URL
	if err != nil {
		return nil, fmt.Errorf("failed to search servers: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return nil, newRegistryHTTPError(resp)
	}

	var listResp v0.ServerListResponse
	if err := json.NewDecoder(resp.Body).Decode(&listResp); err != nil {
		return nil, fmt.Errorf("failed to decode search response: %w", err)
	}

	// Extract ServerJSON from ServerResponse entries
	servers := make([]*v0.ServerJSON, len(listResp.Servers))
	for i, serverResp := range listResp.Servers {
		servers[i] = &serverResp.Server
	}

	return servers, nil
}

// ValidateEndpoint validates that the endpoint implements the MCP Registry API
// by checking for the presence of /openapi.yaml with correct version and description
func (c *mcpRegistryClient) ValidateEndpoint(ctx context.Context) error {
	endpoint := fmt.Sprintf("%s/openapi.yaml", c.baseURL)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req) // #nosec G704 -- URL is built from the configured registry base URL
	if err != nil {
		return fmt.Errorf("failed to fetch /openapi.yaml: %w", err)
	}
	defer func() {
		if err := resp.Body.Close(); err != nil {
			slog.Debug("failed to close response body", "error", err)
		}
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("/openapi.yaml not found (status %d) - not a valid MCP Registry API", resp.StatusCode)
	}

	// Bound the read: the upstream registry spec is about 64KB.
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxOpenAPISpecSize+1))
	if err != nil {
		return fmt.Errorf("failed to read /openapi.yaml: %w", err)
	}
	if int64(len(data)) > maxOpenAPISpecSize {
		return fmt.Errorf("/openapi.yaml exceeds maximum size of %d bytes", maxOpenAPISpecSize)
	}

	// Read the two fields we need straight from the node tree. Decoding the
	// whole spec into a Go value would compare every pair of keys in each
	// mapping, which is quadratic in the number of keys.
	doc, err := yamlutil.Parse(data)
	if err != nil {
		return fmt.Errorf("failed to parse /openapi.yaml: %w", err)
	}

	info := yamlutil.MappingValue(doc, "info")
	if info == nil || info.Kind != yaml.MappingNode {
		return fmt.Errorf("/openapi.yaml missing 'info' section")
	}

	version, ok := stringScalar(yamlutil.MappingValue(info, "version"))
	if !ok {
		return fmt.Errorf("/openapi.yaml info section missing 'version' field")
	}

	// MCP Registry API should be version 1.0.0
	if version != "1.0.0" {
		return fmt.Errorf("/openapi.yaml version is %s, expected 1.0.0", version)
	}

	// Check description contains GitHub URL
	description, ok := stringScalar(yamlutil.MappingValue(info, "description"))
	if !ok {
		return fmt.Errorf("/openapi.yaml info section missing 'description' field")
	}

	expectedGitHubURL := "https://github.com/modelcontextprotocol/registry"
	if !contains(description, expectedGitHubURL) {
		return fmt.Errorf("/openapi.yaml description does not contain expected GitHub URL: %s", expectedGitHubURL)
	}

	return nil
}

// stringScalar returns the value of n if it is a string scalar.
func stringScalar(n *yaml.Node) (string, bool) {
	if n == nil || n.Kind != yaml.ScalarNode || n.ShortTag() != "!!str" {
		return "", false
	}
	return n.Value, true
}

// contains checks if a string contains a substring
func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && containsRec(s, substr))
}

func containsRec(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
