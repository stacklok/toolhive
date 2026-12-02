// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skillsvc

import (
	"net/http"
	"testing"

	nameref "github.com/google/go-containerregistry/pkg/name"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/stacklok/toolhive-core/httperr"
	ociskills "github.com/stacklok/toolhive-core/oci/skills"
	ocimocks "github.com/stacklok/toolhive-core/oci/skills/mocks"
	"github.com/stacklok/toolhive/pkg/skills"
	skillsmocks "github.com/stacklok/toolhive/pkg/skills/mocks"
	"github.com/stacklok/toolhive/pkg/storage"
	storemocks "github.com/stacklok/toolhive/pkg/storage/mocks"
)

// Every skill OCI pull site refuses a registry on localhost or a literal
// private/loopback IP before it reaches the registry client, matching the
// plugin service. No Pull expectation is set on the mock registry, so gomock
// fails the test if any of these paths starts the outbound pull.
var privateRegistryRefs = []struct {
	name string
	ref  string
}{
	{name: "loopback IP registry", ref: "127.0.0.1:5000/org/skill:v1"},
	{name: "localhost registry", ref: "localhost:5000/org/skill:v1"},
	{name: "private IP registry", ref: "10.0.0.5/org/skill:v1"},
}

func assertSSRFRejection(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, http.StatusBadRequest, httperr.Code(err))
	assert.Contains(t, err.Error(), "SSRF prevention")
}

func TestGetContentRejectsPrivateRegistryHost(t *testing.T) {
	t.Parallel()

	for _, tt := range privateRegistryRefs {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ociStore, err := ociskills.NewStore(tempDir(t))
			require.NoError(t, err)

			svc := New(&storage.NoopSkillStore{},
				WithOCIStore(ociStore),
				WithRegistryClient(ocimocks.NewMockRegistryClient(ctrl)),
			)
			_, err = svc.GetContent(t.Context(), skills.ContentOptions{Reference: tt.ref})
			assertSSRFRejection(t, err)
		})
	}
}

func TestInstallOCIRejectsPrivateRegistryHost(t *testing.T) {
	t.Parallel()

	for _, tt := range privateRegistryRefs {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ociStore, err := ociskills.NewStore(tempDir(t))
			require.NoError(t, err)

			svc := New(storemocks.NewMockSkillStore(ctrl),
				WithOCIStore(ociStore),
				WithRegistryClient(ocimocks.NewMockRegistryClient(ctrl)),
				WithPathResolver(skillsmocks.NewMockPathResolver(ctrl)),
			)
			_, err = svc.Install(t.Context(), skills.InstallOptions{Name: tt.ref})
			assertSSRFRejection(t, err)
		})
	}
}

func TestResolveOCILatestRejectsPrivateRegistryHost(t *testing.T) {
	t.Parallel()

	for _, tt := range privateRegistryRefs {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			svc := newOCIUpgradeService(t, ocimocks.NewMockRegistryClient(ctrl), nil)

			ref, err := nameref.ParseReference(tt.ref)
			require.NoError(t, err)
			_, _, err = svc.resolveOCILatest(t.Context(), ref)
			assertSSRFRejection(t, err)
		})
	}
}

// An embedded toolhive.requires entry is pulled by the server like any other
// OCI install, so it gets the same registry host check.
func TestFetchEmbeddedOCIRejectsPrivateRegistryHost(t *testing.T) {
	t.Parallel()

	for _, tt := range privateRegistryRefs {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctrl := gomock.NewController(t)
			ociStore, err := ociskills.NewStore(tempDir(t))
			require.NoError(t, err)

			svc := New(&storage.NoopSkillStore{},
				WithOCIStore(ociStore),
				WithRegistryClient(ocimocks.NewMockRegistryClient(ctrl)),
			).(*service) //nolint:forcetypeassert // white-box test in the same package
			_, err = svc.fetchEmbedded(t.Context(), embedRequest{fetch: tt.ref})
			assertSSRFRejection(t, err)
		})
	}
}
