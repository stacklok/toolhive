// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/stretchr/testify/assert"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive/pkg/plugins"
	plugmocks "github.com/stacklok/toolhive/pkg/plugins/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
)

// fetchMetadataCases are the Sec-Fetch-Site values a browser can send, plus
// the absent header that every non-browser client (CLI, Studio's main
// process, curl, SDKs) produces. A cross-site <img> or navigation carries no
// Origin header, so this header is the only signal that tells them apart.
var fetchMetadataCases = []struct {
	name        string
	secFetch    string // "" means the header is absent
	wantAllowed bool
}{
	{name: "no fetch metadata (non-browser client)", secFetch: "", wantAllowed: true},
	{name: "same-origin page", secFetch: "same-origin", wantAllowed: true},
	{name: "user-initiated navigation", secFetch: "none", wantAllowed: true},
	{name: "value is case-insensitive", secFetch: "Same-Origin", wantAllowed: true},
	{name: "cross-site page", secFetch: "cross-site", wantAllowed: false},
	{name: "same-site page on another port", secFetch: "same-site", wantAllowed: false},
	{name: "unknown value fails closed", secFetch: "bogus", wantAllowed: false},
}

func TestSkillsContentRejectsCrossSiteFetch(t *testing.T) {
	t.Parallel()

	for _, tt := range fetchMetadataCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			mockSvc := skillsmocks.NewMockSkillService(ctrl)
			if tt.wantAllowed {
				mockSvc.EXPECT().GetContent(gomock.Any(), skills.ContentOptions{Reference: "ghcr.io/org/skill:v1"}).
					Return(&skills.SkillContent{Name: "skill"}, nil)
			}
			// No expectation when refused: gomock fails the test if
			// GetContent (and so the outbound pull) is reached.

			router := chi.NewRouter()
			router.Mount("/", SkillsRouter(mockSvc))

			rec := serveContentRequest(router, tt.secFetch, "/content?ref=ghcr.io/org/skill:v1")
			assertFetchMetadataOutcome(t, rec, tt.wantAllowed)
		})
	}
}

func TestPluginsContentRejectsCrossSiteFetch(t *testing.T) {
	t.Parallel()

	for _, tt := range fetchMetadataCases {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			mockSvc := plugmocks.NewMockPluginService(ctrl)
			if tt.wantAllowed {
				mockSvc.EXPECT().GetContent(gomock.Any(), plugins.ContentOptions{Reference: "ghcr.io/org/plugin:v1"}).
					Return(&plugins.PluginContent{Name: "plugin"}, nil)
			}

			router := chi.NewRouter()
			router.Mount("/", PluginsRouter(mockSvc))

			rec := serveContentRequest(router, tt.secFetch, "/content?ref=ghcr.io/org/plugin:v1")
			assertFetchMetadataOutcome(t, rec, tt.wantAllowed)
		})
	}
}

// The guard is scoped to the content routes: other GETs on the same router
// keep serving cross-site reads exactly as before.
func TestSkillsListIgnoresFetchMetadata(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	mockSvc := skillsmocks.NewMockSkillService(ctrl)
	mockSvc.EXPECT().List(gomock.Any(), gomock.Any()).Return(nil, nil)

	router := chi.NewRouter()
	router.Mount("/", SkillsRouter(mockSvc))

	rec := serveContentRequest(router, "cross-site", "/")
	assert.Equal(t, http.StatusOK, rec.Code)
}

func serveContentRequest(router http.Handler, secFetch, path string) *httptest.ResponseRecorder {
	// The request a browser sends for <img src> on a foreign page: a plain
	// GET with no Origin header and no custom headers.
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if secFetch != "" {
		req.Header.Set("Sec-Fetch-Site", secFetch)
		req.Header.Set("Sec-Fetch-Mode", "no-cors")
		req.Header.Set("Sec-Fetch-Dest", "image")
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func assertFetchMetadataOutcome(t *testing.T, rec *httptest.ResponseRecorder, wantAllowed bool) {
	t.Helper()
	if wantAllowed {
		assert.Equal(t, http.StatusOK, rec.Code)
		return
	}
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.Contains(t, rec.Body.String(), "cross-site request refused")
}
