// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package v1beta1_test

import (
	"math"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/yaml"

	mcpv1alpha1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1alpha1"
	mcpv1beta1 "github.com/stacklok/toolhive/cmd/thv-operator/api/v1beta1"
	vmcpconfig "github.com/stacklok/toolhive/pkg/vmcp/config"
)

// durationPattern is the admission pattern every Go-duration field in the
// ToolHive CRDs carries. Every string it matches is valid
// time.ParseDuration syntax. It cannot bound magnitude, so each such field
// also carries a CEL rule that calls duration(), which parses with
// time.ParseDuration and so rejects values beyond Go's range (about 2562047h).
//
// The fields must not use `format: duration`: the apiserver checks that format
// with a looser parser that also accepts units such as "1d", and maps the
// value into CEL with that parser too, so neither check would catch a value
// the operator then fails to decode.
const durationPattern = `^([0-9]+(\.[0-9]+)?(ns|us|µs|ms|s|m|h))+$`

const crdDir = "../../../../deploy/charts/operator-crds/files/crds"

// TestDurationPatternBoundaries pins the inputs where the pattern and
// time.ParseDuration disagree, and the format: duration inputs Go rejects.
func TestDurationPatternBoundaries(t *testing.T) {
	t.Parallel()

	re := regexp.MustCompile(durationPattern)
	tests := []struct {
		name         string
		value        string
		wantMatch    bool
		wantGoParses bool
	}{
		{name: "seconds", value: "30s", wantMatch: true, wantGoParses: true},
		{name: "compound", value: "1h30m15.5s", wantMatch: true, wantGoParses: true},
		{name: "micro sign", value: "10µs", wantMatch: true, wantGoParses: true},
		{name: "largest whole hours Go represents", value: "2562047h", wantMatch: true, wantGoParses: true},
		// The pattern cannot bound magnitude; the CEL duration() rule rejects these.
		{name: "beyond Go range", value: "2562048h", wantMatch: true, wantGoParses: false},
		{name: "integer overflow", value: "99999999999999999999s", wantMatch: true, wantGoParses: false},
		// Accepted by format: duration, rejected by Go.
		{name: "days", value: "1d", wantMatch: false, wantGoParses: false},
		{name: "weeks", value: "2w", wantMatch: false, wantGoParses: false},
		{name: "spelled out", value: "1 hour", wantMatch: false, wantGoParses: false},
		{name: "not a duration", value: "banana", wantMatch: false, wantGoParses: false},
		{name: "missing unit", value: "5", wantMatch: false, wantGoParses: false},
		{name: "empty", value: "", wantMatch: false, wantGoParses: false},
		// Accepted by Go but refused by the pattern, which keeps the fields
		// to unsigned values written with digits on both sides of a point.
		{name: "bare zero", value: "0", wantMatch: false, wantGoParses: true},
		{name: "negative", value: "-1s", wantMatch: false, wantGoParses: true},
		{name: "explicit plus", value: "+1s", wantMatch: false, wantGoParses: true},
		{name: "leading point", value: ".5s", wantMatch: false, wantGoParses: true},
		{name: "trailing point", value: "1.s", wantMatch: false, wantGoParses: true},
		{name: "greek mu", value: "10μs", wantMatch: false, wantGoParses: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.wantMatch, re.MatchString(tc.value), "pattern match for %q", tc.value)
			_, err := time.ParseDuration(tc.value)
			assert.Equal(t, tc.wantGoParses, err == nil, "time.ParseDuration(%q) error: %v", tc.value, err)
		})
	}
}

// TestCRDDurationFieldsAreValidated walks every ToolHive CRD kind's Go type,
// finds each field decoded with time.ParseDuration (metav1.Duration and the
// vMCP config Duration), and checks that the generated CRD schema validates
// it. A value the schema admits but the decoder rejects makes the operator's
// list of that kind fail to decode, which stalls reconciliation for every
// object of the kind, so a new duration field without the markers fails here.
func TestCRDDurationFieldsAreValidated(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	require.NoError(t, mcpv1beta1.AddToScheme(scheme))
	require.NoError(t, mcpv1alpha1.AddToScheme(scheme))

	files, err := filepath.Glob(filepath.Join(crdDir, "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	found := map[string]bool{}
	for _, file := range files {
		crd := readCRD(t, file)
		for _, version := range crd.Spec.Versions {
			gvk := schema.GroupVersionKind{Group: crd.Spec.Group, Version: version.Name, Kind: crd.Spec.Names.Kind}
			obj, err := scheme.New(gvk)
			require.NoError(t, err, "no Go type registered for %s", gvk)
			root := version.Schema.OpenAPIV3Schema

			var paths [][]string
			collectDurationPaths(reflect.TypeOf(obj), nil, nil, &paths)
			for _, path := range paths {
				id := gvk.Kind + "." + formatPath(path)
				found[id] = true
				node, parent := schemaAt(root, path)
				if !assert.NotNil(t, node, "%s %s: no schema node", gvk, id) {
					continue
				}
				assertDurationSchema(t, gvk.String()+" "+id, node, parent, path[len(path)-1])
			}

			// Fields typed as plain strings cannot be found from Go types;
			// any node carrying the duration pattern must be equally guarded.
			walkSchema(root, nil, nil, func(path []string, node, parent *apiextensionsv1.JSONSchemaProps) {
				where := gvk.String() + " " + formatPath(path)
				assert.NotEqual(t, "duration", node.Format, "%s: format: duration admits values Go cannot parse", where)
				if node.Pattern == durationPattern {
					assertDurationSchema(t, where, node, parent, path[len(path)-1])
				}
			})
		}
	}

	// Prove the reflection walk reaches each kind of duration field.
	for _, id := range []string{
		"MCPServer.spec.proxyReadTimeout",
		"MCPServer.spec.rateLimiting.tools[].perUser.refillPeriod",
		"MCPWebhookConfig.spec.validating[].timeout",
		"MCPExternalAuthConfig.spec.obo.cacheSkew",
		"MCPExternalAuthConfig.spec.embeddedAuthServer.trustedIssuers[].jwtBearerGrant.maxAssertionAge",
		"MCPExternalAuthConfig.spec.embeddedAuthServer.upstreamProviders[].oidcConfig.dcrConfig.registrationProbeInterval",
		"VirtualMCPServer.spec.config.rateLimiting.shared.refillPeriod",
		"VirtualMCPServer.spec.config.operational.timeouts.default",
		"VirtualMCPCompositeToolDefinition.spec.steps[].timeout",
		"VirtualMCPCompositeToolDefinition.spec.steps[].step.onError.retryDelay",
	} {
		assert.True(t, found[id], "duration field %s not found by the type walk", id)
	}
}

// TestCRDInt32FieldsAreBounded checks that every int32 node in the CRDs is
// bounded to the int32 range at admission. The apiserver does not enforce
// `format: int32`, so without the bounds it stores a value such as
// 3000000000 that the operator cannot decode, which fails its list of the
// whole kind. Affinity weights come from corev1.Affinity, which cannot take
// markers, so a CEL rule on the affinity field bounds them instead.
func TestCRDInt32FieldsAreBounded(t *testing.T) {
	t.Parallel()

	files, err := filepath.Glob(filepath.Join(crdDir, "*.yaml"))
	require.NoError(t, err)
	require.NotEmpty(t, files)

	weightRule := regexp.MustCompile(`^affinity\.(nodeAffinity|podAffinity|podAntiAffinity)` +
		`\.preferredDuringSchedulingIgnoredDuringExecution\[\]\.weight$`)
	count := 0
	for _, file := range files {
		crd := readCRD(t, file)
		for _, version := range crd.Spec.Versions {
			root := version.Schema.OpenAPIV3Schema
			walkSchema(root, nil, nil, func(path []string, node, _ *apiextensionsv1.JSONSchemaProps) {
				if node.Format != "int32" {
					return
				}
				count++
				where := crd.Spec.Names.Kind + "/" + version.Name + " " + formatPath(path)
				if len(path) >= 5 {
					if m := weightRule.FindStringSubmatch(formatPath(path[len(path)-5:])); m != nil {
						affinity, _ := schemaAt(root, path[:len(path)-4])
						require.NotNil(t, affinity, where)
						want := "self." + m[1] + ".preferredDuringSchedulingIgnoredDuringExecution" +
							".all(t, t.weight >= -2147483648 && t.weight <= 2147483647)"
						assert.True(t, slices.ContainsFunc(affinity.XValidations, func(r apiextensionsv1.ValidationRule) bool {
							return strings.Contains(r.Rule, want)
						}), "%s: no CEL rule on the affinity field bounds the weight to int32", where)
						return
					}
				}
				if assert.NotNil(t, node.Minimum, "%s: no minimum", where) {
					assert.GreaterOrEqual(t, *node.Minimum, float64(math.MinInt32), "%s: minimum below int32", where)
				}
				if assert.NotNil(t, node.Maximum, "%s: no maximum", where) {
					assert.LessOrEqual(t, *node.Maximum, float64(math.MaxInt32), "%s: maximum above int32", where)
				}
			})
		}
	}
	assert.NotZero(t, count, "no int32 nodes found; the walk is broken")
}

func readCRD(t *testing.T, file string) *apiextensionsv1.CustomResourceDefinition {
	t.Helper()
	data, err := os.ReadFile(file)
	require.NoError(t, err)
	crd := &apiextensionsv1.CustomResourceDefinition{}
	require.NoError(t, yaml.Unmarshal(data, crd), file)
	return crd
}

// formatPath renders a schema path as dotted property names with "[]" and
// "{}" attached to the list or map they index.
func formatPath(path []string) string {
	var b strings.Builder
	for i, seg := range path {
		if i > 0 && seg != "[]" && seg != "{}" {
			b.WriteByte('.')
		}
		b.WriteString(seg)
	}
	return b.String()
}

// assertDurationSchema checks that node is a string guarded by the duration
// pattern and by a CEL rule that parses it with duration(), either on the
// node itself or on its parent object.
func assertDurationSchema(t *testing.T, where string, node, parent *apiextensionsv1.JSONSchemaProps, name string) {
	t.Helper()
	assert.Equal(t, "string", node.Type, "%s: type", where)
	assert.Empty(t, node.Format, "%s: format: duration admits values Go cannot parse", where)
	assert.Equal(t, durationPattern, node.Pattern, "%s: pattern", where)

	parses := slices.ContainsFunc(node.XValidations, func(r apiextensionsv1.ValidationRule) bool {
		return strings.Contains(r.Rule, "duration(self)")
	})
	if !parses && parent != nil {
		parses = slices.ContainsFunc(parent.XValidations, func(r apiextensionsv1.ValidationRule) bool {
			return strings.Contains(r.Rule, "duration(self."+name+")")
		})
	}
	assert.True(t, parses, "%s: no CEL rule parses the value with duration(), so out-of-range values are admitted", where)
}

var (
	metav1DurationType = reflect.TypeFor[metav1.Duration]()
	vmcpDurationType   = reflect.TypeFor[vmcpconfig.Duration]()
	objectMetaType     = reflect.TypeFor[metav1.ObjectMeta]()
)

// collectDurationPaths appends the JSON path of every duration field reachable
// from t. Path segments are property names, "[]" for list items and "{}" for
// map values. stack holds the struct types being walked. A recursive type is
// walked one level into its recursion, so a recursive field whose schema
// controller-gen leaves out (it cannot express recursion) fails the schema
// lookup instead of being skipped.
func collectDurationPaths(t reflect.Type, path []string, stack []reflect.Type, out *[][]string) {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == metav1DurationType || t == vmcpDurationType {
		*out = append(*out, slices.Clone(path))
		return
	}
	depth := 0
	for _, s := range stack {
		if s == t {
			depth++
		}
	}
	if t == objectMetaType || depth > 1 {
		return
	}
	switch t.Kind() { //nolint:exhaustive // only containers can hold a duration field; every other Kind is a leaf
	case reflect.Struct:
		stack = append(stack, t)
		for i := range t.NumField() {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
			if name == "-" {
				continue
			}
			if name == "" && (f.Anonymous || strings.Contains(opts, "inline")) {
				collectDurationPaths(f.Type, path, stack, out)
				continue
			}
			if name == "" {
				name = f.Name
			}
			collectDurationPaths(f.Type, append(slices.Clone(path), name), stack, out)
		}
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() != reflect.Uint8 {
			collectDurationPaths(t.Elem(), append(slices.Clone(path), "[]"), stack, out)
		}
	case reflect.Map:
		collectDurationPaths(t.Elem(), append(slices.Clone(path), "{}"), stack, out)
	default:
	}
}

// schemaAt returns the schema node at path and its parent object node.
func schemaAt(root *apiextensionsv1.JSONSchemaProps, path []string) (node, parent *apiextensionsv1.JSONSchemaProps) {
	node = root
	for _, seg := range path {
		parent = node
		switch seg {
		case "[]":
			if node.Items == nil || node.Items.Schema == nil {
				return nil, nil
			}
			node = node.Items.Schema
		case "{}":
			if node.AdditionalProperties == nil || node.AdditionalProperties.Schema == nil {
				return nil, nil
			}
			node = node.AdditionalProperties.Schema
		default:
			child, ok := node.Properties[seg]
			if !ok {
				return nil, nil
			}
			node = &child
		}
	}
	return node, parent
}

// walkSchema calls visit for every property, list item and map value node
// below node.
func walkSchema(
	node *apiextensionsv1.JSONSchemaProps, path []string, parent *apiextensionsv1.JSONSchemaProps,
	visit func(path []string, node, parent *apiextensionsv1.JSONSchemaProps),
) {
	if len(path) > 0 {
		visit(path, node, parent)
	}
	for name, child := range node.Properties {
		walkSchema(&child, append(slices.Clone(path), name), node, visit)
	}
	if node.Items != nil && node.Items.Schema != nil {
		walkSchema(node.Items.Schema, append(slices.Clone(path), "[]"), node, visit)
	}
	if node.AdditionalProperties != nil && node.AdditionalProperties.Schema != nil {
		walkSchema(node.AdditionalProperties.Schema, append(slices.Clone(path), "{}"), node, visit)
	}
}
