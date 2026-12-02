// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	sigsyaml "sigs.k8s.io/yaml"
)

// realCRDDir holds the controller-gen output the chart templates are built from.
const realCRDDir = "../../../deploy/charts/operator-crds/files/crds"

const testCRD = `---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: widgets.example.dev
spec:
  group: example.dev
  names:
    kind: Widget
    plural: widgets
  scope: Namespaced
  versions:
  - deprecated: true
    name: v1alpha1
    schema:
      openAPIV3Schema:
        description: old top
        properties:
          description:
            description: a field named description
            type: string
          items:
            description: list
            items:
              description: list item
              properties:
                leaf:
                  description: nested leaf
                  type: string
              type: object
            type: array
          labels:
            additionalProperties:
              description: map value
              type: string
            description: map
            type: object
        type: object
    served: true
    storage: false
  - name: v1beta1
    schema:
      openAPIV3Schema:
        description: new top
        properties:
          description:
            description: a field named description
            type: string
        type: object
    served: true
    storage: true
`

func TestProcess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		strip      bool
		contains   []string
		notContain []string
	}{
		{
			name:  "strips deprecated version and keeps the current one",
			strip: true,
			contains: []string{
				"description: new top",
				"description: a field named description", // v1beta1 only
			},
			notContain: []string{"old top", "list item", "nested leaf", "map value", "description: list", "description: map"},
		},
		{
			name:     "pass-through keeps everything",
			strip:    false,
			contains: []string{"old top", "list item", "nested leaf", "map value", "new top"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, err := process([]byte(testCRD), tt.strip)
			require.NoError(t, err)
			s := string(out)
			assert.True(t, strings.HasPrefix(s, "---\n"))
			for _, c := range tt.contains {
				assert.Contains(t, s, c)
			}
			for _, c := range tt.notContain {
				assert.NotContains(t, s, c)
			}
		})
	}
}

func TestProcessKeepsPropertyNamedDescription(t *testing.T) {
	t.Parallel()

	out, err := process([]byte(testCRD), true)
	require.NoError(t, err)
	// The property key must survive in both versions: its key line appears twice.
	assert.Equal(t, 2, strings.Count(string(out), "\n          description:\n"))
}

func TestProcessIsIdempotent(t *testing.T) {
	t.Parallel()

	first, err := process([]byte(testCRD), true)
	require.NoError(t, err)
	second, err := process(first, true)
	require.NoError(t, err)
	assert.Equal(t, string(first), string(second))
}

// TestProcessRealCRDs guards the claim that the tool changes nothing but
// descriptions in deprecated versions. CI only diffs the generated templates
// against the committed ones, and this tool produces both, so a lossy
// round-trip (for example after a controller-gen or apiextensions bump) would
// otherwise pass unnoticed.
func TestProcessRealCRDs(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(realCRDDir, "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) {
			t.Parallel()
			in, err := os.ReadFile(filepath.Clean(file))
			require.NoError(t, err)

			// Without stripping the output is byte-identical to controller-gen's.
			out, err := process(in, false)
			require.NoError(t, err)
			assert.Equal(t, string(in), string(out))

			// With stripping, every non-deprecated version is unchanged.
			stripped, err := process(in, true)
			require.NoError(t, err)
			src, dst := parseCRD(t, in), parseCRD(t, stripped)
			require.Len(t, dst.Spec.Versions, len(src.Spec.Versions))
			for i, v := range src.Spec.Versions {
				if !v.Deprecated {
					assert.Equal(t, v, dst.Spec.Versions[i], "version %s changed", v.Name)
				}
			}
		})
	}
}

func parseCRD(t *testing.T, data []byte) apiextv1.CustomResourceDefinition {
	t.Helper()
	var crd apiextv1.CustomResourceDefinition
	require.NoError(t, sigsyaml.UnmarshalStrict(data, &crd))
	return crd
}
