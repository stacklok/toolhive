// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/stacklok/toolhive-core/mcpcompat/mcp"
	"github.com/stacklok/toolhive/pkg/auth"
	mcpparser "github.com/stacklok/toolhive/pkg/mcp"
	"github.com/stacklok/toolhive/pkg/oauthproto"
	transportsession "github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/vmcp"
	"github.com/stacklok/toolhive/pkg/vmcp/aggregator"
	"github.com/stacklok/toolhive/pkg/vmcp/config"
)

// Legacy SDK handlers cannot set HTTP headers, so scope refusals are rendered
// before dispatch, inside session ownership. Modern dispatch uses the same renderer.
func (s *Server) scopeChallengeMiddleware(next http.Handler) http.Handler {
	if s.config.ScopeAuthorization == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		parsed := mcpparser.GetParsedMCPRequest(r.Context())
		if r.Method != http.MethodPost || parsed == nil || !parsed.IsRequest || parsed.ID == nil ||
			parsed.Method != "tools/call" || hasNonObjectArguments(parsed.Params) {
			next.ServeHTTP(w, r)
			return
		}
		identity, _ := auth.IdentityFromContext(r.Context())
		checkErr := s.core.CheckToolCall(r.Context(), identity, parsed.ResourceID, parsed.Arguments)
		var refusal *vmcp.InsufficientScopeError
		if errors.As(checkErr, &refusal) {
			client, err := s.legacyScopeClient(r)
			if err != nil {
				if errors.Is(err, transportsession.ErrSessionNotFound) {
					http.Error(w, "Session terminated", http.StatusNotFound)
				} else {
					http.Error(w, "Session store unavailable", http.StatusServiceUnavailable)
				}
				return
			}
			s.writeScopeChallenge(r.Context(), w, parsed.ID, checkErr, false, client)
			return
		}
		if errors.Is(checkErr, vmcp.ErrAuthorizationFailed) {
			markAuthorizationDenial(r.Context(), checkErr)
			writeModernDenied(w, parsed.ID, vmcp.DenyMessageToolCall)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) writeScopeChallenge(
	ctx context.Context, w http.ResponseWriter, id any, err error, modern bool, client ScopeClientProfile,
) bool {
	var refusal *vmcp.InsufficientScopeError
	if s.config == nil || s.config.ScopeAuthorization == nil || !errors.As(err, &refusal) {
		return false
	}
	metadata, metadataErr := scopeMetadataURL(s.config.ScopeChallenge.ResourceURL)
	if metadataErr != nil {
		http.Error(w, "invalid scope challenge configuration", http.StatusInternalServerError)
		return true
	}
	challenge := fmt.Sprintf(`Bearer error="insufficient_scope", error_description="Additional scopes required", `+
		`scope="%s", resource_metadata="%s"`,
		auth.EscapeQuotes(strings.Join(refusal.RequiredScopes, " ")), auth.EscapeQuotes(metadata))
	w.Header().Set("Cache-Control", "no-store")
	if marker, ok := mcpparser.AuthzDenialMarkerFromContext(ctx); ok {
		marker.Denied = true
	}
	if !s.config.ScopeChallenge.toolResult(client) {
		w.Header().Set("WWW-Authenticate", challenge)
		writeModernDenied(w, id, "Insufficient scope")
		return true
	}
	meta := map[string]any{"mcp/www_authenticate": []string{challenge}}
	if modern {
		writeModernResult(w, id, newModernCallToolResult(&vmcp.ToolCallResult{
			IsError: true, Meta: meta,
			Content: []vmcp.Content{{Type: vmcp.ContentTypeText, Text: "Additional scopes required"}},
		}, s.config.Name, s.config.Version))
	} else {
		result := mcp.NewToolResultError("Additional scopes required")
		result.Meta = mcp.NewMetaFromMap(meta)
		writeModernResult(w, id, result)
	}
	return true
}

// Discovery describes actual OAuth requirements uniformly, independently of
// refusal encoding, so client profiles do not partition or contaminate tool caches.
func (s *Server) annotateScopeTool(tool *mcp.Tool) {
	if s.config == nil || s.config.ScopeAuthorization == nil || len(s.config.ScopeAuthorization.Tools[tool.Name]) == 0 {
		return
	}
	fields := map[string]any{}
	if tool.Meta != nil {
		maps.Copy(fields, tool.Meta.AdditionalFields)
	}
	fields["securitySchemes"] = []any{map[string]any{
		"type": "oauth2", "scopes": slices.Clone(s.config.ScopeAuthorization.Tools[tool.Name]),
	}}
	meta := mcp.NewMetaFromMap(fields)
	if tool.Meta != nil {
		meta.ProgressToken = tool.Meta.ProgressToken
	}
	tool.Meta = meta
}

func scopeMetadataURL(resource string) (string, error) {
	u, err := config.ParseScopeResourceURL(resource)
	if err != nil {
		return "", err
	}
	path := u.Path
	if path == "/" {
		path = ""
	}
	u.Path, u.RawPath = oauthproto.WellKnownOAuthResourcePath+path, ""
	return u.String(), nil
}

// Observe real aggregation sweeps inside the cache so tool calls and cache hits
// do not repeat diagnostics. The configured names are copied before publication.
func withScopeToolDiagnostics(inner aggregator.Aggregator, policy *vmcp.ScopeAuthorizationConfig) aggregator.Aggregator {
	if inner == nil || policy == nil {
		return inner
	}
	return &scopeToolObserver{Aggregator: inner, names: slices.Sorted(maps.Keys(policy.Tools))}
}

type scopeToolObserver struct {
	aggregator.Aggregator
	names []string
}

func (a *scopeToolObserver) MergeCapabilities(
	ctx context.Context, resolved *aggregator.ResolvedCapabilities, registry vmcp.BackendRegistry,
) (*aggregator.AggregatedCapabilities, error) {
	result, err := a.Aggregator.MergeCapabilities(ctx, resolved, registry)
	a.warnMissing(ctx, result, err)
	return result, err
}

func (a *scopeToolObserver) AggregateCapabilities(
	ctx context.Context, backends []vmcp.Backend,
) (*aggregator.AggregatedCapabilities, error) {
	result, err := a.Aggregator.AggregateCapabilities(ctx, backends)
	a.warnMissing(ctx, result, err)
	return result, err
}

func (a *scopeToolObserver) warnMissing(ctx context.Context, result *aggregator.AggregatedCapabilities, err error) {
	if err != nil || ctx.Err() != nil || result == nil || len(result.Pending) > 0 {
		return
	}
	for _, unavailable := range result.UnavailableLists {
		if slices.Contains(unavailable, "tools/list") {
			return
		}
	}
	available := make(map[string]bool, len(result.Tools))
	for _, tool := range result.Tools {
		available[tool.Name] = true
	}
	var missing []string
	for _, name := range a.names {
		if !available[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		slog.WarnContext(ctx, "configured scope rules are not present in the current aggregated view", "tools", missing,
			"hint", "check final advertised names and backend availability or caller access")
	}
}
