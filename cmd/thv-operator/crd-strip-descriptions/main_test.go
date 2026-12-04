// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/version"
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

// testDeprecatedKindCRD is a kind deprecated as a whole that still stores the
// older version: v1beta1 is preferred, v1alpha1 is the storage version.
const testDeprecatedKindCRD = `---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: gadgets.example.dev
spec:
  group: example.dev
  names:
    kind: Gadget
    plural: gadgets
  scope: Namespaced
  versions:
  - deprecated: true
    name: v1alpha1
    schema:
      openAPIV3Schema:
        description: old kind top
        properties:
          spec:
            description: old kind nested
            type: string
        type: object
    served: true
    storage: true
  - deprecated: true
    name: v1beta1
    schema:
      openAPIV3Schema:
        description: preferred top
        properties:
          spec:
            description: preferred nested
            type: string
        type: object
    served: true
    storage: false
`

// testMigrationCRD is a kind in the middle of a migration to v1: v1 is new and
// preferred, v1beta1 is deprecated but still the storage version.
const testMigrationCRD = `---
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata:
  name: things.example.dev
spec:
  group: example.dev
  names:
    kind: Thing
    plural: things
  scope: Namespaced
  versions:
  - name: v1
    schema:
      openAPIV3Schema:
        description: v1 top
        type: object
    served: true
    storage: false
  - deprecated: true
    name: v1alpha1
    schema:
      openAPIV3Schema:
        description: v1alpha1 top
        type: object
    served: true
    storage: false
  - deprecated: true
    name: v1beta1
    schema:
      openAPIV3Schema:
        description: v1beta1 top
        type: object
    served: true
    storage: true
`

func TestProcess(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		input      string
		strip      bool
		contains   []string
		notContain []string
	}{
		{
			name:  "strips deprecated version and keeps the current one",
			input: testCRD,
			strip: true,
			contains: []string{
				"description: new top",
				"description: a field named description", // v1beta1 only
			},
			notContain: []string{"old top", "list item", "nested leaf", "map value", "description: list", "description: map"},
		},
		{
			name:     "pass-through keeps everything",
			input:    testCRD,
			strip:    false,
			contains: []string{"old top", "list item", "nested leaf", "map value", "new top"},
		},
		{
			name:       "keeps the preferred version of a kind deprecated as a whole",
			input:      testDeprecatedKindCRD,
			strip:      true,
			contains:   []string{"description: preferred top", "description: preferred nested"},
			notContain: []string{"old kind top", "old kind nested"},
		},
		{
			name:       "strips a deprecated storage version during a migration",
			input:      testMigrationCRD,
			strip:      true,
			contains:   []string{"description: v1 top"},
			notContain: []string{"v1alpha1 top", "v1beta1 top"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			out, err := process([]byte(tt.input), tt.strip)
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
// descriptions in deprecated versions other than the preferred version. CI only
// diffs the generated templates against the committed ones, and this tool
// produces both, so a lossy round-trip (for example after a controller-gen or
// apiextensions bump) would otherwise pass unnoticed.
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

			// With stripping, every non-deprecated version and the preferred
			// version are unchanged. The preferred version is worked out here
			// by sorting, not with the tool's helper.
			stripped, err := process(in, true)
			require.NoError(t, err)
			src, dst := parseCRD(t, in), parseCRD(t, stripped)
			require.Len(t, dst.Spec.Versions, len(src.Spec.Versions))
			var served []string
			for _, v := range src.Spec.Versions {
				if v.Served {
					served = append(served, v.Name)
				}
			}
			require.NotEmpty(t, served)
			sort.Slice(served, func(i, j int) bool {
				return version.CompareKubeAwareVersionStrings(served[i], served[j]) > 0
			})
			for i, v := range src.Spec.Versions {
				if !v.Deprecated || v.Name == served[0] {
					assert.Equal(t, v, dst.Spec.Versions[i], "version %s changed", v.Name)
					continue
				}
				// A stripped version differs from the source only by
				// description strings. The check works on generic JSON so it
				// does not share code with the tool, and it covers fields
				// outside the schema such as additionalPrinterColumns.
				origGeneric, outGeneric := toGeneric(t, v), toGeneric(t, dst.Spec.Versions[i])
				assert.Equal(t, withoutDescriptionStrings(origGeneric), withoutDescriptionStrings(outGeneric),
					"version %s changed more than descriptions", v.Name)
				schema := outGeneric.(map[string]any)["schema"].(map[string]any)["openAPIV3Schema"]
				assert.False(t, hasDescriptionString(schema), "version %s still has descriptions", v.Name)
			}
		})
	}
}

func TestRun(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		files   map[string]string
		wantErr string
	}{
		{name: "no YAML files", files: nil, wantErr: "no *.yaml files"},
		{name: "invalid CRD", files: map[string]string{"bad.yaml": "not: [valid"}, wantErr: "bad.yaml"},
		{name: "strips and writes", files: map[string]string{"widgets.yaml": testCRD}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			source := t.TempDir()
			for name, content := range tt.files {
				require.NoError(t, os.WriteFile(filepath.Join(source, name), []byte(content), 0o600))
			}
			// A nested target that does not exist exercises MkdirAll.
			target := filepath.Join(t.TempDir(), "a", "b")

			err := run(source, target, true)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)
			want, err := process([]byte(testCRD), true)
			require.NoError(t, err)
			got, err := os.ReadFile(filepath.Join(target, "widgets.yaml"))
			require.NoError(t, err)
			assert.Equal(t, string(want), string(got))
		})
	}
}

func parseCRD(t *testing.T, data []byte) apiextv1.CustomResourceDefinition {
	t.Helper()
	var crd apiextv1.CustomResourceDefinition
	require.NoError(t, sigsyaml.UnmarshalStrict(data, &crd))
	return crd
}

func toGeneric(t *testing.T, v any) any {
	t.Helper()
	data, err := json.Marshal(v)
	require.NoError(t, err)
	var out any
	require.NoError(t, json.Unmarshal(data, &out))
	return out
}

// withoutDescriptionStrings removes every "description" key whose value is a
// string. A property named "description" has a map value and is kept.
func withoutDescriptionStrings(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if _, isString := val.(string); k == "description" && isString {
				continue
			}
			out[k] = withoutDescriptionStrings(val)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			out[i] = withoutDescriptionStrings(val)
		}
		return out
	default:
		return v
	}
}

// hasDescriptionString reports whether any "description" key holds a string.
func hasDescriptionString(v any) bool {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			if _, isString := val.(string); k == "description" && isString {
				return true
			}
			if hasDescriptionString(val) {
				return true
			}
		}
	case []any:
		for _, val := range x {
			if hasDescriptionString(val) {
				return true
			}
		}
	}
	return false
}

// TestStripSchemaBranches covers the schema keywords no real CRD uses. Each
// case builds the same schema twice from one constructor: with a description
// at every level (input) and without any (want). Everything else must match.
func TestStripSchemaBranches(t *testing.T) {
	t.Parallel()

	raw := func(s string) apiextv1.JSON { return apiextv1.JSON{Raw: []byte(s)} }
	// leaf is a small schema carrying non-description fields that must survive.
	leaf := func(d string) apiextv1.JSONSchemaProps {
		return apiextv1.JSONSchemaProps{
			Description: d,
			Type:        "string",
			Enum:        []apiextv1.JSON{raw(`"a"`), raw(`"b"`)},
			Default:     &apiextv1.JSON{Raw: []byte(`"a"`)},
		}
	}
	leafPtr := func(d string) *apiextv1.JSONSchemaProps {
		l := leaf(d)
		return &l
	}

	tests := []struct {
		name  string
		build func(d string) apiextv1.JSONSchemaProps
	}{
		{"allOf", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{Description: d, Type: "object", AllOf: []apiextv1.JSONSchemaProps{leaf(d), leaf(d)}}
		}},
		{"anyOf", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{Description: d, AnyOf: []apiextv1.JSONSchemaProps{leaf(d), leaf(d)}}
		}},
		{"oneOf", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{Description: d, OneOf: []apiextv1.JSONSchemaProps{leaf(d), leaf(d)}}
		}},
		{"not", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{Description: d, Not: leafPtr(d)}
		}},
		{"properties", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "object", Required: []string{"a"},
				Properties: map[string]apiextv1.JSONSchemaProps{"a": leaf(d), "b": leaf(d)},
			}
		}},
		{"patternProperties", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "object",
				PatternProperties: map[string]apiextv1.JSONSchemaProps{"^x-": leaf(d)},
			}
		}},
		{"definitions", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d,
				Definitions: apiextv1.JSONSchemaDefinitions{"def": leaf(d)},
			}
		}},
		{"dependencies schema and property forms", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d,
				Dependencies: apiextv1.JSONSchemaDependencies{
					"a": {Schema: leafPtr(d)},
					"b": {Property: []string{"c", "d"}},
				},
			}
		}},
		{"items single schema", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "array",
				Items: &apiextv1.JSONSchemaPropsOrArray{Schema: leafPtr(d)},
			}
		}},
		{"items schema list", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "array",
				Items: &apiextv1.JSONSchemaPropsOrArray{JSONSchemas: []apiextv1.JSONSchemaProps{leaf(d), leaf(d)}},
			}
		}},
		{"additionalProperties schema", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "object",
				AdditionalProperties: &apiextv1.JSONSchemaPropsOrBool{Allows: true, Schema: leafPtr(d)},
			}
		}},
		{"additionalProperties bool only", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "object",
				AdditionalProperties: &apiextv1.JSONSchemaPropsOrBool{Allows: false},
			}
		}},
		{"additionalItems", func(d string) apiextv1.JSONSchemaProps {
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "array",
				AdditionalItems: &apiextv1.JSONSchemaPropsOrBool{Allows: true, Schema: leafPtr(d)},
			}
		}},
		{"nested combination", func(d string) apiextv1.JSONSchemaProps {
			inner := apiextv1.JSONSchemaProps{
				Description: d, Type: "object",
				AllOf: []apiextv1.JSONSchemaProps{{
					Description: d,
					AnyOf:       []apiextv1.JSONSchemaProps{{Description: d, OneOf: []apiextv1.JSONSchemaProps{leaf(d)}, Not: leafPtr(d)}},
				}},
			}
			return apiextv1.JSONSchemaProps{
				Description: d, Type: "object",
				Properties: map[string]apiextv1.JSONSchemaProps{"p": inner},
				Items:      &apiextv1.JSONSchemaPropsOrArray{Schema: &inner},
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := tt.build("some description")
			want := tt.build("")
			stripSchema(&got)
			assert.Equal(t, want, got)
		})
	}

	t.Run("nil schema", func(t *testing.T) {
		t.Parallel()
		assert.NotPanics(t, func() { stripSchema(nil) })
	})
}
