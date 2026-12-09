// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package streamable

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"golang.org/x/exp/jsonrpc2"

	"github.com/stacklok/toolhive/pkg/auth"
	"github.com/stacklok/toolhive/pkg/auth/sessionbinding"
	"github.com/stacklok/toolhive/pkg/transport/session"
	"github.com/stacklok/toolhive/pkg/transport/types"
)

type replaceAfterMetadataStorage struct {
	session.Storage
	replacement         session.Session
	replaced            bool
	unconditionalDelete bool
}

func (s *replaceAfterMetadataStorage) LoadMetadata(ctx context.Context, id string) (map[string]string, error) {
	metadata, err := s.Storage.LoadMetadata(ctx, id)
	if err != nil || s.replaced {
		return metadata, err
	}
	s.replaced = true
	if err := s.Store(ctx, s.replacement); err != nil {
		return nil, err
	}
	return metadata, nil
}

func (s *replaceAfterMetadataStorage) Delete(ctx context.Context, id string) error {
	s.unconditionalDelete = true
	return s.Storage.Delete(ctx, id)
}

func TestHandleDeletePreservesReplacementAfterOwnershipCheck(t *testing.T) {
	t.Parallel()

	id := uuid.NewString()
	replacement := session.NewStreamableSession(id)
	replacement.SetMetadata(session.MetadataKeyIdentityBinding, "issuer\x00replacement")
	replacement.SetMetadata("version", "replacement")
	storage := &replaceAfterMetadataStorage{
		Storage:     session.NewLocalStorage(),
		replacement: replacement,
	}
	proxy := NewHTTPProxy("127.0.0.1", 0, nil, nil, WithSessionStorage(storage))
	t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
	original := session.NewStreamableSession(id)
	original.SetMetadata(session.MetadataKeyIdentityBinding, sessionbinding.UnauthenticatedSentinel)
	require.NoError(t, proxy.sessionManager.AddSession(original))
	req := httptest.NewRequest(http.MethodDelete, StreamableHTTPEndpoint, nil)
	req.Header.Set("Mcp-Session-Id", id)
	rec := httptest.NewRecorder()

	proxy.handleDelete(rec, req)

	require.Equal(t, http.StatusNotFound, rec.Code)
	require.True(t, storage.replaced)
	require.False(t, storage.unconditionalDelete)
	metadata, err := storage.Storage.LoadMetadata(t.Context(), id)
	require.NoError(t, err)
	require.Equal(t, "issuer\x00replacement", metadata[session.MetadataKeyIdentityBinding])
	require.Equal(t, "replacement", metadata["version"])
}

func TestSessionlessLegacyMessagesAreRejectedBeforeForwarding(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		body string
	}{
		{name: "initialized notification", body: `{"jsonrpc":"2.0","method":"notifications/initialized"}`},
		{name: "other notification", body: `{"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}`},
		{name: "client response", body: `{"jsonrpc":"2.0","id":1,"result":{}}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proxy := NewHTTPProxy("127.0.0.1", 0, nil, nil)
			t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
			req := httptest.NewRequest(http.MethodPost, StreamableHTTPEndpoint, strings.NewReader(tc.body))
			rec := httptest.NewRecorder()

			proxy.handlePost(rec, req)

			require.Equal(t, http.StatusBadRequest, rec.Code)
			require.Empty(t, proxy.messageCh)
			require.Equal(t, 0, proxy.sessionManager.Count())
		})
	}
}

func TestSessionOwnershipHTTP(t *testing.T) {
	t.Parallel()
	proxy := NewHTTPProxy("127.0.0.1", 0, nil, nil)
	t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
	caller := func(token string) *auth.Identity {
		iss, sub := "issuer", "owner"
		if token == "foreign" {
			sub = "foreign"
		}
		if token == "other-issuer" {
			iss = "other"
		}
		return &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": iss, "sub": sub}}, Token: token}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := r.Header.Get("Authorization")
		if token == "" {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		proxy.handleStreamableRequest(w, r.WithContext(auth.WithIdentity(r.Context(), caller(token))))
	}))
	t.Cleanup(server.Close)
	sid := uuid.NewString()
	initReq := httptest.NewRequest(http.MethodPost, "/mcp", nil)
	initReq = initReq.WithContext(auth.WithIdentity(initReq.Context(), caller("owner")))
	require.NoError(t, proxy.ensureSession(initReq, sid))
	owner, err := proxy.sessionManager.LookupOwner(t.Context(), sid)
	require.NoError(t, err)
	require.NoError(t, sessionbinding.Validate(owner, caller("refresh")))
	client := &http.Client{Timeout: 5 * time.Second}
	send := func(method, token, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, server.URL+"/mcp", strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Mcp-Session-Id", sid)
		req.Header.Set("Authorization", token)
		resp, err := client.Do(req)
		require.NoError(t, err)
		return resp
	}
	stream := send(http.MethodGet, "owner", "")
	require.Equal(t, 200, stream.StatusCode)
	t.Cleanup(func() { _ = stream.Body.Close() })
	bodies := []string{`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`, `{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":1,"result":{}}`, `{"jsonrpc":"2.0","id":1,"method":"initialize"}`}
	for _, token := range []string{"foreign", "other-issuer", ""} {
		for _, method := range []string{http.MethodGet, http.MethodDelete, http.MethodPost} {
			for _, body := range bodies {
				resp := send(method, token, body)
				_, err := io.Copy(io.Discard, resp.Body)
				require.NoError(t, err)
				require.NoError(t, resp.Body.Close())
				want := 404
				if token == "" {
					want = 401
				}
				require.Equal(t, want, resp.StatusCode)
				require.Empty(t, proxy.messageCh, "rejected requests must never send upstream")
				require.Equal(t, 1, proxy.serverStreams.streamCount(), "foreign GET/DELETE must not evict owner's stream")
				_, exists := proxy.sessionManager.Get(sid)
				require.True(t, exists)
			}
		}
	}
	// The original owner connection, not a replacement, must still receive data.
	notification, err := jsonrpc2.NewNotification("notifications/tools/list_changed", nil)
	require.NoError(t, err)
	proxy.serverStreams.deliverToMany([]string{sid}, notification)
	scanner := bufio.NewScanner(stream.Body)
	for scanner.Scan() {
		if strings.HasPrefix(scanner.Text(), "data:") {
			require.Contains(t, scanner.Text(), "notifications/tools/list_changed")
			break
		}
	}
	require.NoError(t, scanner.Err())
	require.Contains(t, scanner.Text(), "notifications/tools/list_changed")
	// A refreshed owner's notification still forwards after every failed attack.
	resp := send(http.MethodPost, "refreshed", bodies[1])
	require.Equal(t, 202, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	select {
	case <-proxy.messageCh:
	case <-time.After(time.Second):
		t.Fatal("owner notification not sent")
	}
	resp = send(http.MethodDelete, "refreshed", "")
	require.Equal(t, 204, resp.StatusCode)
	require.NoError(t, resp.Body.Close())
	require.Equal(t, 0, proxy.serverStreams.streamCount())
	_, exists := proxy.sessionManager.Get(sid)
	require.False(t, exists)
}

const (
	delegatedListBody = `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	initializedBody   = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
)

func delegatedProxyIdentity(clientID, actorIssuer string) *auth.Identity {
	return &auth.Identity{
		AdmissionRoute: auth.AdmissionRouteDelegated,
		Token:          "original",
		PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{
			"iss": "issuer", "sub": "owner", "client_id": clientID,
			"act": map[string]any{"iss": actorIssuer, "sub": "actor-subject"},
			"jti": "original", "exp": int64(2_000_000_000),
			"authorization_details": []any{map[string]any{"type": "mcp", "actions": []any{"list"}}},
		}},
	}
}

func TestDelegatedSessionOwnershipHTTP(t *testing.T) {
	t.Parallel()

	owner := delegatedProxyIdentity("client", "actor-issuer")
	otherClient := delegatedProxyIdentity("other-client", "actor-issuer")
	otherActorIssuer := delegatedProxyIdentity("client", "other-issuer")
	interactive := &auth.Identity{
		AdmissionRoute: auth.AdmissionRouteInteractive,
		Token:          "interactive",
		PrincipalInfo:  auth.PrincipalInfo{Claims: map[string]any{"iss": "issuer", "sub": "owner"}},
	}
	tests := []struct {
		name, method, body string
		owner, caller      *auth.Identity
		rpcID              any
	}{
		{"other client lists tools", http.MethodPost, delegatedListBody, owner, otherClient, 1},
		{"other actor issuer", http.MethodPost, delegatedListBody, owner, otherActorIssuer, 1},
		{"interactive caller", http.MethodPost, delegatedListBody, owner, interactive, 1},
		{"delegated caller", http.MethodPost, delegatedListBody, interactive, owner, 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proxy, sid := newOwnedProxySession(t, tc.owner)
			stream := proxy.serverStreams.register(sid)
			t.Cleanup(func() { proxy.serverStreams.deregister(sid, stream) })

			resp := sendOwnedProxyRequest(t, proxy, sid, tc.method, tc.body, tc.caller)
			require.Equal(t, http.StatusNotFound, resp.Code)
			require.Equal(t, "application/json", resp.Header().Get("Content-Type"))
			require.JSONEq(t, string(session.NotFoundBody(tc.rpcID)), resp.Body.String())
			require.Empty(t, proxy.messageCh, "a rejected request must not be forwarded")
			require.Equal(t, 1, proxy.serverStreams.streamCount())
			select {
			case <-stream.stop:
				t.Fatal("a rejected request closed the owner's stream")
			default:
			}
			_, exists := proxy.sessionManager.Get(sid)
			require.True(t, exists, "the owner's session must survive")
		})
	}
}

func TestDelegatedSessionOwnershipRenewedToken(t *testing.T) {
	t.Parallel()

	owner := delegatedProxyIdentity("client", "actor-issuer")
	proxy, sid := newOwnedProxySession(t, owner)
	renewed := delegatedProxyIdentity("client", "actor-issuer")
	renewed.Token = "renewed"
	renewed.Claims["jti"] = "renewed"
	renewed.Claims["exp"] = int64(2_000_003_600)
	renewed.Claims["authorization_details"] = []any{map[string]any{"type": "mcp", "actions": []any{"list", "call"}}}

	post := sendOwnedProxyRequest(t, proxy, sid, http.MethodPost, initializedBody, renewed)
	require.Equal(t, http.StatusAccepted, post.Code)
	require.Len(t, proxy.messageCh, 1, "the renewed token's notification must be forwarded")
	del := sendOwnedProxyRequest(t, proxy, sid, http.MethodDelete, "", renewed)
	require.Equal(t, http.StatusNoContent, del.Code)
	_, err := proxy.sessionManager.LookupOwner(t.Context(), sid)
	require.ErrorIs(t, err, session.ErrSessionNotFound)
}

func newOwnedProxySession(t *testing.T, owner *auth.Identity) (*HTTPProxy, string) {
	t.Helper()
	proxy := NewHTTPProxy("127.0.0.1", 0, nil, nil)
	t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
	sid := uuid.NewString()
	ctx := auth.WithIdentity(t.Context(), owner)
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, StreamableHTTPEndpoint, nil)
	require.NoError(t, proxy.ensureSession(req, sid))
	return proxy, sid
}

func sendOwnedProxyRequest(
	t *testing.T, proxy *HTTPProxy, sid, method, body string, caller *auth.Identity,
) *httptest.ResponseRecorder {
	t.Helper()
	ctx, cancel := context.WithTimeout(auth.WithIdentity(t.Context(), caller), 2*time.Second)
	t.Cleanup(cancel)
	req := httptest.NewRequestWithContext(ctx, method, StreamableHTTPEndpoint, strings.NewReader(body))
	req.Header.Set("Mcp-Session-Id", sid)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	proxy.handleStreamableRequest(rec, req)
	return rec
}

// TestInitializeNeverCreatesSessionUnderClientID pins that session IDs are
// server-minted. Routing state (subscriptions, standalone GET streams) is keyed
// by session ID alone and reaped on its own ticker, so it can outlive the
// session record. An initialize carrying an ID with no live record gets 404
// and never starts a session under that ID, whoever sends it.
func TestInitializeNeverCreatesSessionUnderClientID(t *testing.T) {
	t.Parallel()

	const uri = "file:///docs/readme.md"
	identityFromAuthorization := types.NamedMiddleware{
		Name: "test-identity",
		Function: func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{
					Claims: map[string]any{"iss": "issuer", "sub": r.Header.Get("Authorization")},
				}}
				next.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
			})
		},
	}
	port := pickFreePort(t)
	proxy := NewHTTPProxy("127.0.0.1", port, nil, []types.NamedMiddleware{identityFromAuthorization})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	require.NoError(t, proxy.Start(ctx))
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = proxy.Stop(stopCtx)
	})
	waitForReady(t, fmt.Sprintf("127.0.0.1:%d", port))
	upstream := make(chan string, proxyChannelBufferSize)
	go func() {
		for {
			select {
			case msg := <-proxy.GetMessageChannel():
				if req, ok := msg.(*jsonrpc2.Request); ok && req.ID.IsValid() {
					upstream <- req.Method
					resp, _ := jsonrpc2.NewResponse(req.ID, map[string]any{}, nil)
					_ = proxy.ForwardResponseToClients(ctx, resp)
				}
			case <-ctx.Done():
				return
			}
		}
	}()
	endpoint := fmt.Sprintf("http://127.0.0.1:%d%s", port, StreamableHTTPEndpoint)
	send := func(method, user, sessID, body string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, endpoint, strings.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", user)
		if sessID != "" {
			req.Header.Set("Mcp-Session-Id", sessID)
		}
		resp, err := http.DefaultClient.Do(req)
		require.NoError(t, err)
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	const initialize = `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"t","version":"0"},"capabilities":{}}}`
	// An identity that cannot be bound (empty subject) starts no session.
	resp := send(http.MethodPost, "", "", initialize)
	require.Equal(t, http.StatusNotFound, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Mcp-Session-Id"))
	require.Zero(t, proxy.sessionManager.Count())
	require.Empty(t, upstream, "a rejected initialize must never reach the backend")

	// The owner starts a session, subscribes, and may repeat initialize on it.
	resp = send(http.MethodPost, "owner", "", initialize)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	sid := resp.Header.Get("Mcp-Session-Id")
	require.NotEmpty(t, sid)
	resp = send(http.MethodPost, "owner", sid,
		`{"jsonrpc":"2.0","id":"sub","method":"resources/subscribe","params":{"uri":"`+uri+`"}}`)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, []string{sid}, proxy.routing.subscribersOf(uri))
	resp = send(http.MethodPost, "owner", sid, initialize)
	require.Equal(t, http.StatusOK, resp.StatusCode, "the owner may repeat initialize on a live session")
	require.Empty(t, resp.Header.Get("Mcp-Session-Id"), "repeat initialize keeps the existing session")

	// The record expires before the reaper drops the routing state keyed by it.
	require.NoError(t, proxy.sessionManager.Delete(sid))
	require.Equal(t, []string{sid}, proxy.routing.subscribersOf(uri))

	// initialize with the expired ID starts no session for any caller, so no
	// caller can then attach a stream to it. Had the first initialize below
	// started a session, the GET from the same caller would be accepted.
	for _, user := range []string{"other", "owner"} {
		resp = send(http.MethodPost, user, sid, initialize)
		require.Equal(t, http.StatusNotFound, resp.StatusCode, "%s re-initialized an expired ID", user)
		require.Empty(t, resp.Header.Get("Mcp-Session-Id"))
		_, err := proxy.sessionManager.LookupOwner(ctx, sid)
		require.ErrorIs(t, err, session.ErrSessionNotFound)
		resp = send(http.MethodGet, user, sid, "")
		require.Equal(t, http.StatusNotFound, resp.StatusCode, "%s attached a stream to an expired ID", user)
		require.Zero(t, proxy.serverStreams.streamCount())
	}
}

// erroringLoadStorage fails every Load with err while leaving metadata reads,
// and therefore ownership checks, intact: the state when a record expires, or
// storage fails, between the ownership check and the later Manager.Get. A
// non-nil deleteErr also fails every Delete.
type erroringLoadStorage struct {
	session.Storage
	err       error
	deleteErr error
}

func (s erroringLoadStorage) Load(context.Context, string) (session.Session, error) {
	return nil, s.err
}

func (s erroringLoadStorage) Delete(ctx context.Context, id string) error {
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.Storage.Delete(ctx, id)
}

// TestInitializeOnSessionMissedAfterOwnershipCheck pins that an initialize
// whose session Manager.Get misses after the ownership check is never
// forwarded to the stdio backend, which accepts a single initialize: an
// expired session gets 404, a storage failure 503, and a session minted for
// the request is not left behind.
func TestInitializeOnSessionMissedAfterOwnershipCheck(t *testing.T) {
	t.Parallel()
	const initialize = `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"t","version":"0"},"capabilities":{}}}`
	tests := []struct {
		name         string
		loadErr      error
		deleteErr    error
		repeat       bool
		wantStatus   int
		wantSessions int
	}{
		{name: "session expired before a repeat initialize", loadErr: session.ErrSessionNotFound,
			repeat: true, wantStatus: http.StatusNotFound, wantSessions: 1},
		{name: "storage failure on a repeat initialize", loadErr: errors.New("storage unavailable"),
			repeat: true, wantStatus: http.StatusServiceUnavailable, wantSessions: 1},
		{name: "storage failure on a first initialize", loadErr: errors.New("storage unavailable"),
			wantStatus: http.StatusServiceUnavailable},
		{name: "storage failure on a first initialize, delete fails too", loadErr: errors.New("storage unavailable"),
			deleteErr: errors.New("storage unavailable"), wantStatus: http.StatusServiceUnavailable, wantSessions: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			local := session.NewLocalStorage()
			proxy := NewHTTPProxy("127.0.0.1", 0, nil, nil,
				WithSessionStorage(erroringLoadStorage{Storage: local, err: tc.loadErr, deleteErr: tc.deleteErr}))
			t.Cleanup(func() { require.NoError(t, proxy.Stop(context.Background())) })
			// Fail fast instead of waiting the default timeout if initialize is forwarded.
			proxy.requestTimeout = 100 * time.Millisecond
			identity := &auth.Identity{PrincipalInfo: auth.PrincipalInfo{Claims: map[string]any{"iss": "issuer", "sub": "owner"}}}
			req := httptest.NewRequest(http.MethodPost, StreamableHTTPEndpoint, strings.NewReader(initialize))
			req.Header.Set("Content-Type", "application/json")
			req = req.WithContext(auth.WithIdentity(req.Context(), identity))
			if tc.repeat {
				sid := uuid.NewString()
				require.NoError(t, proxy.ensureSession(req, sid))
				req.Header.Set("Mcp-Session-Id", sid)
			}
			rec := httptest.NewRecorder()

			proxy.handleStreamableRequest(rec, req)

			require.Equal(t, tc.wantStatus, rec.Code)
			require.Empty(t, rec.Header().Get("Mcp-Session-Id"))
			require.Empty(t, proxy.messageCh, "initialize must never be forwarded to the backend")
			require.Equal(t, tc.wantSessions, local.Count())
		})
	}
}
