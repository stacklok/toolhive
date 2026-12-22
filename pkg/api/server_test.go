// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	regtypes "github.com/stacklok/toolhive-core/registry/types"
	clientmocks "github.com/stacklok/toolhive/pkg/client/mocks"
	runtimemocks "github.com/stacklok/toolhive/pkg/container/runtime/mocks"
	pluginsmocks "github.com/stacklok/toolhive/pkg/plugins/mocks"
	"github.com/stacklok/toolhive/pkg/plugins/pluginsvc"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
)

func TestGenerateNonce(t *testing.T) {
	t.Parallel()

	t.Run("returns valid 32-char hex string", func(t *testing.T) {
		t.Parallel()

		nonce, err := GenerateNonce()
		require.NoError(t, err)

		assert.Len(t, nonce, 32)
		assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{32}$`), nonce)
	})

	t.Run("returns unique values on successive calls", func(t *testing.T) {
		t.Parallel()

		nonce1, err := GenerateNonce()
		require.NoError(t, err)

		nonce2, err := GenerateNonce()
		require.NoError(t, err)

		assert.NotEqual(t, nonce1, nonce2)
	})
}

func TestGenerateKeySigningCapability(t *testing.T) {
	t.Parallel()

	t.Run("returns valid 32-char hex string", func(t *testing.T) {
		t.Parallel()

		capability, err := GenerateKeySigningCapability()
		require.NoError(t, err)

		assert.Len(t, capability, 32)
		assert.Regexp(t, regexp.MustCompile(`^[0-9a-f]{32}$`), capability)
	})

	t.Run("returns values independent from the discovery nonce", func(t *testing.T) {
		t.Parallel()

		nonce, err := GenerateNonce()
		require.NoError(t, err)
		capability, err := GenerateKeySigningCapability()
		require.NoError(t, err)

		assert.NotEqual(t, nonce, capability)
	})
}

func TestListenURL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		server   func(t *testing.T) *Server
		expected func(s *Server) string
	}{
		{
			name: "TCP returns http URL with actual port",
			server: func(t *testing.T) *Server {
				t.Helper()
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				t.Cleanup(func() { listener.Close() })
				return &Server{
					listener:     listener,
					isUnixSocket: false,
					address:      "127.0.0.1:0",
				}
			},
			expected: func(s *Server) string {
				return fmt.Sprintf("http://%s", s.listener.Addr().String())
			},
		},
		{
			name: "Unix socket returns unix URL",
			server: func(_ *testing.T) *Server {
				return &Server{
					isUnixSocket: true,
					address:      "/tmp/test.sock",
				}
			},
			expected: func(_ *Server) string {
				return "unix:///tmp/test.sock"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			s := tt.server(t)
			assert.Equal(t, tt.expected(s), s.ListenURL())
		})
	}
}

// newTestServerBuilder returns a builder with mock container runtime, client,
// skill and plugin managers injected. The default runtime and client manager
// each need a container runtime on the host, and the default skill and plugin
// managers share a SQLite file on disk that races under parallel tests
// (SQLITE_BUSY). Build() calls no method on the mocks; tests that serve a
// route touching the runtime set expectations on the returned runtime mock.
func newTestServerBuilder(t *testing.T) (*ServerBuilder, *runtimemocks.MockRuntime) {
	t.Helper()
	ctrl := gomock.NewController(t)
	rt := runtimemocks.NewMockRuntime(ctrl)
	b := NewServerBuilder()
	b.containerRuntime = rt
	b.clientManager = clientmocks.NewMockManager(ctrl)
	b.skillManager = skillsmocks.NewMockSkillService(ctrl)
	b.pluginManager = pluginsmocks.NewMockPluginService(ctrl)
	return b, rt
}

func TestSecurityHeaders(t *testing.T) {
	t.Parallel()

	b, rt := newTestServerBuilder(t)
	rt.EXPECT().IsRunning(gomock.Any()).Return(nil)
	router, err := b.Build(context.Background())
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)

	assert.Equal(t, http.StatusNoContent, rec.Code)
	assert.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	assert.Equal(t, "same-origin", rec.Header().Get("Cross-Origin-Resource-Policy"))
}

func TestStudioClientMiddleware(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		clientTypes []string // X-Client-Type of each request, in order
		wantSeen    bool
	}{
		{name: "no client type", clientTypes: []string{""}},
		{name: "other client type", clientTypes: []string{"vscode-extension"}},
		{name: "studio request", clientTypes: []string{studioClientType}, wantSeen: true},
		{name: "stays set after a later non-studio request", clientTypes: []string{studioClientType, ""}, wantSeen: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var seen atomic.Bool
			nextCalls := 0
			handler := studioClientMiddleware(&seen)(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				nextCalls++
			}))
			for _, clientType := range tt.clientTypes {
				req := httptest.NewRequest(http.MethodGet, "/health", nil)
				if clientType != "" {
					req.Header.Set("X-Client-Type", clientType)
				}
				handler.ServeHTTP(httptest.NewRecorder(), req)
			}

			assert.Equal(t, tt.wantSeen, seen.Load())
			assert.Equal(t, len(tt.clientTypes), nextCalls, "every request must reach the next handler")
		})
	}
}

// TestStudioClientFlagAfterCustomMiddleware checks that the Studio flag runs
// after middleware added with WithMiddleware, which embedders use for their own
// authentication: a request that middleware rejects must not set it.
//
//nolint:paralleltest // t.Setenv forbids t.Parallel in this test and its subtests.
func TestStudioClientFlagAfterCustomMiddleware(t *testing.T) {
	// Not parallel: t.Setenv keeps the update check middleware from calling
	// the real update service for these Studio requests.
	t.Setenv("TOOLHIVE_SKIP_UPDATE_CHECK", "true")

	tests := []struct {
		name     string
		reject   bool
		wantSeen bool
	}{
		{name: "custom middleware allows the request", wantSeen: true},
		{name: "custom middleware rejects the request", reject: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, rt := newTestServerBuilder(t)
			rt.EXPECT().IsRunning(gomock.Any()).Return(nil).AnyTimes()
			b.WithMiddleware(func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if tt.reject {
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					next.ServeHTTP(w, r)
				})
			})
			router, err := b.Build(context.Background())
			require.NoError(t, err)

			req := httptest.NewRequest(http.MethodGet, "/health", nil)
			req.Header.Set("X-Client-Type", studioClientType)
			router.ServeHTTP(httptest.NewRecorder(), req)

			assert.Equal(t, tt.wantSeen, b.studioClientSeen.Load())
		})
	}
}

// TestServerBuilderExtensionPoints exercises WithMiddleware and WithRoute so
// they remain reachable to deadcode analysis. Both methods form the public
// surface for ApplyServerExtensions consumers, whose callers may live in
// downstream repositories that this module's analyzer cannot see. Without
// this test, a future deadcode pass would flag them as unreachable (as
// happened in #5355) even though external callers depend on them.
func TestServerBuilderExtensionPoints(t *testing.T) {
	t.Parallel()

	t.Run("WithMiddleware appends to middleware chain", func(t *testing.T) {
		t.Parallel()

		b := NewServerBuilder()
		mw := func(next http.Handler) http.Handler { return next }
		b.WithMiddleware(mw, mw)

		assert.Len(t, b.middlewares, 2)
	})

	t.Run("WithRoute registers handler at prefix", func(t *testing.T) {
		t.Parallel()

		b := NewServerBuilder()
		b.WithRoute("/ext", chi.NewRouter())

		_, ok := b.customRoutes["/ext"]
		assert.True(t, ok, "expected /ext to be registered")
	})

	t.Run("methods chain on the builder", func(t *testing.T) {
		t.Parallel()

		b := NewServerBuilder().
			WithMiddleware(func(next http.Handler) http.Handler { return next }).
			WithRoute("/ext", chi.NewRouter())

		assert.NotNil(t, b)
	})
}

// TestNewServer_ReadTimeoutConfigured verifies the management API http.Server is
// created with ReadTimeout set (bounding slow uploads) and WriteTimeout left
// unset, since the workload router serves multi-minute responses (image pulls).
func TestNewServer_ReadTimeoutConfigured(t *testing.T) {
	t.Parallel()

	b, _ := newTestServerBuilder(t)
	b.WithAddress("127.0.0.1:0")

	s, err := NewServer(context.Background(), b)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.listener.Close() })

	require.NotNil(t, s.httpServer)
	assert.Equal(t, readTimeout, s.httpServer.ReadTimeout)
	assert.Zero(t, s.httpServer.WriteTimeout)
}

func TestPluginHitsFromRegistry(t *testing.T) {
	t.Parallel()

	skillPkg := func(identifier, registryType, digest string) regtypes.SkillPackage {
		return regtypes.SkillPackage{Identifier: identifier, RegistryType: registryType, Digest: digest}
	}
	catalogProvenance := &regtypes.Provenance{
		SignerIdentity: "/.github/workflows/release.yml",
		CertIssuer:     "https://token.actions.githubusercontent.com",
	}

	tests := []struct {
		name   string
		input  []regtypes.Plugin
		assert func(t *testing.T, hits []pluginsvc.PluginSearchHit)
	}{
		{
			name: "single plugin with one oci package",
			input: []regtypes.Plugin{
				{
					Name:        "code-reviewer",
					Namespace:   "io.github.user",
					Version:     "1.0.0",
					Description: "Reviews code for bugs",
					Provenance:  catalogProvenance,
					Packages: []regtypes.SkillPackage{
						skillPkg("ghcr.io/org/code-reviewer:v1", "oci", "sha256:abc"),
					},
				},
			},
			assert: func(t *testing.T, hits []pluginsvc.PluginSearchHit) {
				t.Helper()
				require.Len(t, hits, 1)
				assert.Equal(t, "code-reviewer", hits[0].Name)
				assert.Equal(t, "io.github.user", hits[0].Namespace)
				assert.Equal(t, "1.0.0", hits[0].Version)
				assert.Equal(t, "Reviews code for bugs", hits[0].Description)
				assert.Same(t, catalogProvenance, hits[0].Provenance)
				require.Len(t, hits[0].Packages, 1)
				assert.Equal(t, "ghcr.io/org/code-reviewer:v1", hits[0].Packages[0].Reference)
				assert.Equal(t, "oci", hits[0].Packages[0].Type)
				assert.Equal(t, "sha256:abc", hits[0].Packages[0].Digest)
			},
		},
		{
			name: "multiple packages (oci + git)",
			input: []regtypes.Plugin{
				{
					Name:        "multi-pkg",
					Namespace:   "io.github.acme",
					Version:     "2.1.0",
					Description: "Has multiple packages",
					Packages: []regtypes.SkillPackage{
						skillPkg("ghcr.io/org/multi:latest", "oci", "sha256:def"),
						skillPkg("https://github.com/org/repo.git", "git", ""),
					},
				},
			},
			assert: func(t *testing.T, hits []pluginsvc.PluginSearchHit) {
				t.Helper()
				require.Len(t, hits, 1)
				assert.Equal(t, "io.github.acme", hits[0].Namespace)
				assert.Equal(t, "2.1.0", hits[0].Version)
				require.Len(t, hits[0].Packages, 2)
				assert.Equal(t, "ghcr.io/org/multi:latest", hits[0].Packages[0].Reference)
				assert.Equal(t, "oci", hits[0].Packages[0].Type)
				assert.Equal(t, "sha256:def", hits[0].Packages[0].Digest)
				assert.Equal(t, "https://github.com/org/repo.git", hits[0].Packages[1].Reference)
				assert.Equal(t, "git", hits[0].Packages[1].Type)
				assert.Empty(t, hits[0].Packages[1].Digest)
			},
		},
		{
			name: "plugin with zero packages",
			input: []regtypes.Plugin{
				{Name: "no-pkgs", Namespace: "io.github.bare", Version: "0.1.0", Description: "No packages"},
			},
			assert: func(t *testing.T, hits []pluginsvc.PluginSearchHit) {
				t.Helper()
				require.Len(t, hits, 1)
				assert.Equal(t, "no-pkgs", hits[0].Name)
				assert.Equal(t, "io.github.bare", hits[0].Namespace)
				assert.Equal(t, "0.1.0", hits[0].Version)
				assert.NotNil(t, hits[0].Packages)
				assert.Empty(t, hits[0].Packages)
			},
		},
		{
			name:  "empty input returns non-nil empty slice",
			input: []regtypes.Plugin{},
			assert: func(t *testing.T, hits []pluginsvc.PluginSearchHit) {
				t.Helper()
				assert.NotNil(t, hits)
				assert.Empty(t, hits)
			},
		},
		{
			name: "Description empty maps to empty string",
			input: []regtypes.Plugin{
				{Name: "bare-plugin"},
			},
			assert: func(t *testing.T, hits []pluginsvc.PluginSearchHit) {
				t.Helper()
				require.Len(t, hits, 1)
				assert.Equal(t, "bare-plugin", hits[0].Name)
				assert.Empty(t, hits[0].Description)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			hits := pluginHitsFromRegistry(tt.input)
			tt.assert(t, hits)
		})
	}
}

// TestCrossOriginCSRFProtection verifies the two barriers added for
// GHSA-xv9h-79wp-q9w6: a state-changing request that carries a body without an
// application/json content type is rejected (415), and a request bearing a
// disallowed Origin is rejected (403). Legitimate same-origin and non-browser
// (no Origin) JSON requests pass, as do empty-body mutating requests. A
// non-loopback bind without --allowed-origins rejects every Origin
// (GHSA-9x86-xxq3-6xmj); UNIX-socket mode is exempt from both gates.
func TestCrossOriginCSRFProtection(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T, addr string, socket bool) http.Handler {
		t.Helper()
		b, _ := newTestServerBuilder(t)
		b.WithAddress(addr).WithUnixSocket(socket)
		hit := chi.NewRouter()
		hit.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		b.WithRoute("/ext", hit)
		router, err := b.Build(context.Background())
		require.NoError(t, err)
		return router
	}

	// send issues one request and returns the status code. body may be nil for
	// an empty-body request (ContentLength 0).
	send := func(router http.Handler, method, contentType, origin string, body io.Reader) int {
		req := httptest.NewRequest(method, "/ext/", body)
		req.Host = "127.0.0.1:8080"
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	// do sends a non-empty body, so ContentLength > 0 and the content-type gate
	// applies. doEmpty sends no body (ContentLength 0), the empty-body path.
	do := func(router http.Handler, method, contentType, origin string) int {
		return send(router, method, contentType, origin, strings.NewReader(`{}`))
	}
	doEmpty := func(router http.Handler, method, contentType, origin string) int {
		return send(router, method, contentType, origin, nil)
	}

	t.Run("TCP loopback listener", func(t *testing.T) {
		t.Parallel()
		router := build(t, "127.0.0.1:8080", false)

		// The attack, in its variants: a body that is not declared
		// application/json is refused before the handler decodes it. This
		// includes an absent Content-Type, which is CORS-simple and was the
		// original bypass.
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "text/plain", ""))
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "text/plain; charset=UTF-8", ""))
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "application/x-www-form-urlencoded", ""))
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "", "")) // body present, no Content-Type

		// A JSON body from a disallowed Origin is refused by the origin gate.
		assert.Equal(t, http.StatusForbidden,
			do(router, http.MethodPost, "application/json", "http://127.0.0.1:9999"))
		assert.Equal(t, http.StatusForbidden,
			do(router, http.MethodPost, "application/json", "https://evil.example"))

		// Legitimate traffic is untouched: same-origin browser and no-Origin
		// clients (curl, CI runners) succeed with JSON, GET is never gated, and
		// an empty-body mutating request (e.g. stop/restart) passes with no
		// Content-Type.
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodPost, "application/json", "http://localhost:8080"))
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodPost, "application/json", ""))
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodGet, "", ""))
		assert.Equal(t, http.StatusOK,
			doEmpty(router, http.MethodPost, "", ""))
	})

	t.Run("non-loopback bind without allowlist rejects every Origin", func(t *testing.T) {
		t.Parallel()
		// A non-loopback bind derives no allowlist. The gate fails closed:
		// any request carrying an Origin is refused, including an empty-body
		// stop/restart (GHSA-9x86-xxq3-6xmj). Non-browser clients pass.
		router := build(t, "0.0.0.0:8080", false)

		assert.Equal(t, http.StatusForbidden,
			do(router, http.MethodPost, "application/json", "https://evil.example"))
		assert.Equal(t, http.StatusForbidden,
			doEmpty(router, http.MethodPost, "", "https://evil.example"))
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodPost, "application/json", ""))
		// Content-type gate is still on: the no-Content-Type bypass is closed.
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "", ""))
		assert.Equal(t, http.StatusUnsupportedMediaType,
			do(router, http.MethodPost, "text/plain", ""))
	})

	t.Run("UNIX socket mode is exempt", func(t *testing.T) {
		t.Parallel()
		router := build(t, "/tmp/thv-test.sock", true)

		// No browser can reach a socket, so neither gate applies.
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodPost, "text/plain", ""))
		assert.Equal(t, http.StatusOK,
			do(router, http.MethodPost, "application/json", "http://127.0.0.1:9999"))
	})
}

// TestDNSRebindingProtection verifies the Host check and the Sec-Fetch-Site
// gate on TCP listeners (GHSA-5rmv-vp45-994h). A DNS-rebinding page reaches
// the API with its own hostname in Host and, on a same-origin GET, no Origin
// header, so only the Host check can tell it apart from a local client. A
// cross-site no-cors GET also carries no Origin; Sec-Fetch-Site identifies it.
func TestDNSRebindingProtection(t *testing.T) {
	t.Parallel()

	build := func(t *testing.T, addr string, socket bool, allowedOrigins ...string) http.Handler {
		t.Helper()
		b, _ := newTestServerBuilder(t)
		b.WithAddress(addr).WithUnixSocket(socket).WithAllowedOrigins(allowedOrigins)
		hit := chi.NewRouter()
		hit.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
		b.WithRoute("/ext", hit)
		router, err := b.Build(context.Background())
		require.NoError(t, err)
		return router
	}
	get := func(router http.Handler, host string, headers map[string]string) int {
		req := httptest.NewRequest(http.MethodGet, "/ext/", nil)
		req.Host = host
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		return rec.Code
	}

	t.Run("loopback bind", func(t *testing.T) {
		t.Parallel()
		router := build(t, "127.0.0.1:8080", false)

		for _, host := range []string{
			"127.0.0.1:8080", "localhost:8080", "LOCALHOST:8080", "[::1]:8080", "127.0.0.1", "localhost.:8080", "localhost.",
		} {
			assert.Equal(t, http.StatusOK, get(router, host, nil), "host %q", host)
		}
		// The rebinding read: same-origin GET, attacker hostname, no Origin.
		assert.Equal(t, http.StatusForbidden,
			get(router, "attacker.example:8080", map[string]string{"Sec-Fetch-Site": "same-origin"}))
		assert.Equal(t, http.StatusForbidden, get(router, "localhost.attacker.example:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(router, "attacker.example.:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(router, "localhost..:8080", nil))
		// No Host at all (HTTP/1.0 health checkers): browsers always send one.
		assert.Equal(t, http.StatusOK, get(router, "", nil))
		// Cross-site and same-site requests without Origin (e.g. <img>, no-cors fetch).
		assert.Equal(t, http.StatusForbidden,
			get(router, "127.0.0.1:8080", map[string]string{"Sec-Fetch-Site": "cross-site"}))
		assert.Equal(t, http.StatusForbidden,
			get(router, "127.0.0.1:8080", map[string]string{"Sec-Fetch-Site": "same-site"}))
		// Same-origin page (e.g. /api/doc) and typed-URL navigation still work.
		assert.Equal(t, http.StatusOK,
			get(router, "localhost:8080", map[string]string{"Sec-Fetch-Site": "same-origin"}))
		assert.Equal(t, http.StatusOK,
			get(router, "localhost:8080", map[string]string{"Sec-Fetch-Site": "none"}))
	})

	t.Run("non-loopback bind accepts loopback literals and the bind name only", func(t *testing.T) {
		t.Parallel()
		router := build(t, "0.0.0.0:8080", false)
		assert.Equal(t, http.StatusOK, get(router, "127.0.0.1:8080", nil))
		assert.Equal(t, http.StatusOK, get(router, "[::1]:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(router, "192.168.1.10:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(router, "[fd00::1]:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(router, "thv.internal:8080", nil))

		// A LAN address is admitted when it is the bind address or listed.
		lan := build(t, "192.168.1.10:8080", false)
		assert.Equal(t, http.StatusOK, get(lan, "192.168.1.10:8080", nil))
		listed := build(t, "0.0.0.0:8080", false, "http://192.168.1.10:8080")
		assert.Equal(t, http.StatusOK, get(listed, "192.168.1.10:8080", nil))

		named := build(t, "thv.lan:8080", false)
		assert.Equal(t, http.StatusOK, get(named, "thv.lan:8080", nil))
		assert.Equal(t, http.StatusOK, get(named, "THV.LAN:8080", nil))
		assert.Equal(t, http.StatusOK, get(named, "thv.lan.:8080", nil))
		assert.Equal(t, http.StatusForbidden, get(named, "attacker.example:8080", nil))
	})

	t.Run("allowed origins admit their host names and origins", func(t *testing.T) {
		t.Parallel()
		router := build(t, "0.0.0.0:8080", false, "https://thv.internal", "http://toolhive:8080")
		assert.Equal(t, http.StatusOK, get(router, "thv.internal", nil))
		assert.Equal(t, http.StatusOK, get(router, "toolhive:8080", nil))
		assert.Equal(t, http.StatusOK,
			get(router, "thv.internal", map[string]string{"Origin": "https://thv.internal", "Sec-Fetch-Site": "same-origin"}))
		assert.Equal(t, http.StatusForbidden,
			get(router, "thv.internal", map[string]string{"Origin": "https://evil.example"}))
		assert.Equal(t, http.StatusForbidden, get(router, "attacker.example:8080", nil))
	})

	t.Run("UNIX socket mode is exempt", func(t *testing.T) {
		t.Parallel()
		router := build(t, "/tmp/thv-test.sock", true)
		assert.Equal(t, http.StatusOK,
			get(router, "attacker.example", map[string]string{"Sec-Fetch-Site": "cross-site"}))
	})
}

func TestBuildRejectsInvalidAllowedOrigins(t *testing.T) {
	t.Parallel()

	for _, o := range []string{"toolhive.example.com", "https://user@toolhive.example.com", "https://toolhive.example.com/ui", "*"} {
		b, _ := newTestServerBuilder(t)
		b.WithAddress("127.0.0.1:8080").WithAllowedOrigins([]string{"http://localhost:8080", o})
		_, err := b.Build(context.Background())
		require.Error(t, err, o)
		assert.Contains(t, err.Error(), "invalid --allowed-origins entry", o)
	}

	b, _ := newTestServerBuilder(t)
	b.WithAddress("127.0.0.1:8080").WithAllowedOrigins([]string{"https://toolhive.example.com/"})
	_, err := b.Build(context.Background())
	require.NoError(t, err)
}
