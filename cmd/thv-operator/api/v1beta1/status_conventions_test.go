// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1beta1_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCRDStatusConventions pins the status contract every ToolHive CRD
// version serves:
//
//   - a /status subresource, so a status write cannot zero spec fields and a
//     spec write cannot clobber status;
//   - status.observedGeneration as an int64, so consumers can tell whether
//     status reflects the current spec;
//   - status.conditions, where present, as a list map keyed by type, so
//     condition writers merge by type instead of replacing the list.
func TestCRDStatusConventions(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(crdDir, "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, file := range files {
		crd := readCRD(t, file)
		for _, version := range crd.Spec.Versions {
			where := crd.Spec.Names.Kind + "/" + version.Name

			if assert.NotNil(t, version.Subresources, "%s: no subresources", where) {
				assert.NotNil(t, version.Subresources.Status, "%s: no /status subresource", where)
			}

			status, ok := version.Schema.OpenAPIV3Schema.Properties["status"]
			if !assert.True(t, ok, "%s: no status schema", where) {
				continue
			}

			observed, ok := status.Properties["observedGeneration"]
			if assert.True(t, ok, "%s: status has no observedGeneration", where) {
				assert.Equal(t, "integer", observed.Type, "%s: observedGeneration type", where)
				assert.Equal(t, "int64", observed.Format, "%s: observedGeneration format", where)
			}

			conditions, ok := status.Properties["conditions"]
			if !ok {
				continue
			}
			require.NotNil(t, conditions.XListType, "%s: status.conditions has no x-kubernetes-list-type", where)
			assert.Equal(t, "map", *conditions.XListType, "%s: status.conditions list type", where)
			assert.Equal(t, []string{"type"}, conditions.XListMapKeys, "%s: status.conditions list map keys", where)
		}
	}
}
