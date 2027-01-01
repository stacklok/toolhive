// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package transparent provides a transparent HTTP proxy implementation
// that forwards requests to a destination without modifying them.
package transparent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/transport/session"
)

// inboundRequestKey is the context key for storing the original inbound request.
// This is needed because httputil.ReverseProxy's ModifyResponse receives resp.Request
// as the *outbound* request, which has auto-injected X-Forwarded-* headers from
// SetXForwarded(). To read the client's original headers, we stash the inbound
// request in the outbound request's context during Rewrite.
type inboundRequestKey struct{}

// InboundRequestToContext returns a new context that carries the inbound request.
func InboundRequestToContext(ctx context.Context, req *http.Request) context.Context {
	return context.WithValue(ctx, inboundRequestKey{}, req)
}

// inboundRequestFromContext retrieves the inbound request from the context.
// Returns nil if not present.
func inboundRequestFromContext(ctx context.Context) *http.Request {
	req, _ := ctx.Value(inboundRequestKey{}).(*http.Request)
	return req
}

// sseRewriteConfig holds the configuration for rewriting SSE endpoint URLs.
// This is used to handle path-based ingress routing scenarios where the ingress
// strips a path prefix before forwarding to the backend MCP server.
type sseRewriteConfig struct {
	// prefix is the path prefix to prepend to endpoint URLs (e.g., "/playwright")
	prefix string
	// scheme is the URL scheme to use (e.g., "https"), empty means preserve original
	scheme string
	// host is the host to use (e.g., "public.example.com"), empty means preserve original
	host string
}

// hasRewriteConfig returns true if any rewriting is configured.
func (c sseRewriteConfig) hasRewriteConfig() bool {
	return c.prefix != "" || c.scheme != "" || c.host != ""
}

// SSEResponseProcessor handles SSE-specific response processing including:
// - Session ID extraction from SSE streams
// - Endpoint URL rewriting for path-based routing
type SSEResponseProcessor struct {
	proxy             *TransparentProxy
	endpointPrefix    string
	trustProxyHeaders bool
}

// NewSSEResponseProcessor creates a new SSE response processor.
func NewSSEResponseProcessor(
	proxy *TransparentProxy,
	endpointPrefix string,
	trustProxyHeaders bool,
) *SSEResponseProcessor {
	return &SSEResponseProcessor{
		proxy:             proxy,
		endpointPrefix:    endpointPrefix,
		trustProxyHeaders: trustProxyHeaders,
	}
}

// ShouldProcess returns true if the response is an SSE stream.
func (*SSEResponseProcessor) ShouldProcess(resp *http.Response) bool {
	mediaType, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return mediaType == "text/event-stream"
}

// ProcessResponse modifies SSE responses to:
// 1. Extract session IDs from endpoint events for session tracking
// 2. Rewrite endpoint URLs when X-Forwarded-Prefix or endpointPrefix is configured
//
// SSE Event Format:
//
//	event: endpoint
//	data: /sse?sessionId=abc
//
// Only "event: endpoint" events have their data field rewritten.
// Other events (e.g., "event: message") are passed through unchanged.
func (s *SSEResponseProcessor) ProcessResponse(resp *http.Response) error {
	if !s.ShouldProcess(resp) {
		return nil
	}

	// Get rewrite config from the request headers
	var rewriteConfig sseRewriteConfig
	if resp.Request != nil {
		rewriteConfig = s.getSSERewriteConfig(resp.Request)
	}

	ctx := context.Background()
	if resp.Request != nil {
		identity, _ := auth.IdentityFromContext(resp.Request.Context())
		ctx = auth.WithIdentity(ctx, identity)
	}
	identity, _ := auth.IdentityFromContext(ctx)
	if _, err := sessionbinding.FromIdentity(identity); err != nil {
		return err
	}
	var baseURL *url.URL
	if resp.Request != nil {
		baseURL = resp.Request.URL
	}
	pr, pw := io.Pipe()
	originalBody := resp.Body
	resp.Body = pr

	// NOTE: it would be better to have a proper function instead of a goroutine, as this
	// makes it harder to debug and test.
	go func() {
		defer func() {
			if err := pw.Close(); err != nil {
				slog.Debug("failed to close pipe writer", "error", err)
			}
		}()
		defer func() {
			if err := originalBody.Close(); err != nil {
				slog.Debug("failed to close upstream SSE body", "error", err)
			}
		}()
		s.processSSEStream(ctx, originalBody, pw, rewriteConfig, baseURL)
	}()

	return nil
}

// getSSERewriteConfig determines the SSE endpoint URL rewrite configuration based on priority:
// 1. Explicit endpointPrefix configuration (highest priority)
// 2. X-Forwarded-Prefix header (only when trustProxyHeaders is true)
// 3. No rewriting (default)
//
// IMPORTANT: req is the outbound request from httputil.ReverseProxy, which has
// auto-injected X-Forwarded-* headers via SetXForwarded(). To read the client's
// original headers we use the inbound request stashed in the context during Rewrite.
func (s *SSEResponseProcessor) getSSERewriteConfig(req *http.Request) sseRewriteConfig {
	config := sseRewriteConfig{}

	// Use the inbound (client-facing) request for reading forwarded headers,
	// because the outbound request has auto-injected X-Forwarded-* values
	// from httputil.ReverseProxy.SetXForwarded().
	inbound := inboundRequestFromContext(req.Context())
	if inbound == nil {
		// Fallback: if no inbound request in context (e.g. in tests), use
		// the outbound request directly.
		inbound = req
	}

	// Priority 1: Explicit endpointPrefix configuration
	if s.endpointPrefix != "" {
		config.prefix = s.endpointPrefix
	} else if s.trustProxyHeaders {
		// Priority 2: X-Forwarded-Prefix header from the original client request
		if prefix := inbound.Header.Get("X-Forwarded-Prefix"); prefix != "" {
			config.prefix = prefix
		}
	}

	// Also check for X-Forwarded-Proto and X-Forwarded-Host if trustProxyHeaders is enabled
	if s.trustProxyHeaders {
		if scheme := inbound.Header.Get("X-Forwarded-Proto"); scheme != "" {
			config.scheme = scheme
		}
		if host := inbound.Header.Get("X-Forwarded-Host"); host != "" {
			config.host = host
		}
	}

	return config
}

// rewriteEndpointURL rewrites an SSE endpoint URL with the given configuration.
// It handles both relative URLs (e.g., "/sse?sessionId=abc") and absolute URLs
// (e.g., "http://backend:8080/sse?sessionId=abc").
func rewriteEndpointURL(originalURL string, config sseRewriteConfig) (string, error) {
	if !config.hasRewriteConfig() {
		return originalURL, nil
	}

	parsed, err := url.Parse(originalURL)
	if err != nil {
		return originalURL, fmt.Errorf("failed to parse URL: %w", err)
	}

	// Prepend prefix to path
	if config.prefix != "" {
		// Ensure prefix starts with "/" and doesn't end with "/"
		prefix := config.prefix
		if !strings.HasPrefix(prefix, "/") {
			prefix = "/" + prefix
		}
		prefix = strings.TrimSuffix(prefix, "/")
		parsed.Path = prefix + parsed.Path
	}

	// Override host if configured
	if config.host != "" {
		parsed.Host = config.host

		// Override scheme if configured
		if config.scheme != "" {
			parsed.Scheme = config.scheme
		}
	}

	return parsed.String(), nil
}

// sseLineProcessor handles line-by-line processing of SSE streams.
// It tracks event types and processes data lines for session extraction and URL rewriting.
type sseLineProcessor struct {
	proxy            *TransparentProxy
	rewriteConfig    sseRewriteConfig
	baseURL          *url.URL
	currentEventType string
	ctx              context.Context
	err              error
}

// processLine processes a single SSE line and returns the potentially modified line.
func (s *sseLineProcessor) processLine(line string) string {
	// Parse SSE event type
	if strings.HasPrefix(line, "event:") {
		s.currentEventType = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		return line
	}

	// Empty line marks the end of an SSE event, reset event type
	if line == "" {
		s.currentEventType = ""
		return line
	}

	// Process data lines
	if strings.HasPrefix(line, "data:") {
		return s.processDataLine(line)
	}

	return line
}

// processDataLine handles SSE data lines for session extraction and URL rewriting.
func (s *sseLineProcessor) processDataLine(line string) string {
	dataContent := strings.TrimSpace(strings.TrimPrefix(line, "data:"))

	// Bind every endpoint before exposing its ID, including later endpoint events.
	if s.currentEventType == "endpoint" {
		s.err = s.extractSessionID(dataContent)
	}

	// Rewrite endpoint URLs only for "endpoint" events
	if s.currentEventType == "endpoint" && s.rewriteConfig.hasRewriteConfig() {
		return s.rewriteDataLine(line, dataContent)
	}

	return line
}

// extractSessionID extracts and stores the session ID from a data line.
func (s *sseLineProcessor) extractSessionID(endpoint string) error {
	var (
		parsed *url.URL
		err    error
	)
	if s.baseURL != nil {
		parsed, err = s.baseURL.Parse(endpoint)
	} else {
		parsed, err = url.Parse(endpoint)
	}
	if err != nil {
		return sessionbinding.ErrNotFound
	}
	sid, err := requestSessionID(&http.Request{URL: parsed})
	if err != nil || sid == "" {
		return sessionbinding.ErrNotFound
	}
	sess := session.NewProxySession(normalizeSessionID(sid))
	endpointPath := normalizeEndpointPath(parsed.Path)
	sess.SetMetadata(sessionMetadataEndpointPath, endpointPath)
	if s.baseURL != nil {
		if streamPath := normalizeEndpointPath(s.baseURL.Path); streamPath != endpointPath {
			sess.SetMetadata(sessionMetadataStreamPath, streamPath)
		}
	}
	if err := sessionbinding.AddOwnedSession(s.ctx, s.proxy.sessionManager, sess); err != nil {
		return err
	}
	s.proxy.setServerInitialized()
	return nil
}

// rewriteDataLine rewrites the URL in an endpoint event's data line.
func (s *sseLineProcessor) rewriteDataLine(line, dataContent string) string {
	rewrittenURL, err := rewriteEndpointURL(dataContent, s.rewriteConfig)
	if err != nil {
		//nolint:gosec // G706: logging endpoint URL from SSE stream
		slog.Warn("failed to rewrite endpoint URL",
			"url", dataContent, "error", err)
		return line
	}
	if rewrittenURL != dataContent {
		//nolint:gosec // G706: logging endpoint URLs from SSE stream
		slog.Debug("rewrote SSE endpoint URL",
			"from", dataContent, "to", rewrittenURL)
		return "data: " + rewrittenURL
	}
	return line
}

// processSSEStream processes an SSE stream, extracting session IDs and rewriting URLs.
func (s *SSEResponseProcessor) processSSEStream(
	ctx context.Context, originalBody io.Reader, pw *io.PipeWriter, rewriteConfig sseRewriteConfig, baseURL *url.URL,
) {
	scanner := bufio.NewScanner(originalBody)
	// NOTE: The following line mitigates the issue of the response body being too large.
	// By default, the maximum token size of the scanner is 64KB, which is too small in
	// the case of e.g. images. This raises the limit to 1MB. This is a workaround, and
	// not a proper fix.
	scanner.Buffer(make([]byte, 0, 1024), 1024*1024*1)

	processor := &sseLineProcessor{
		ctx:           ctx,
		proxy:         s.proxy,
		rewriteConfig: rewriteConfig,
		baseURL:       baseURL,
	}

	for scanner.Scan() {
		line := processor.processLine(scanner.Text())
		if processor.err != nil {
			_ = pw.CloseWithError(processor.err)
			return
		}
		if _, err := pw.Write([]byte(line + "\n")); err != nil {
			return
		}
	}

	if err := scanner.Err(); err != nil {
		slog.Error("failed to scan response body", "error", err)
	}

	if readCloser, ok := originalBody.(io.ReadCloser); ok {
		if _, err := io.Copy(pw, readCloser); err != nil && err != io.EOF {
			slog.Error("failed to copy response body", "error", err)
		}
	}
}
