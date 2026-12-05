// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package testutil

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	. "github.com/onsi/ginkgo/v2" //nolint:revive,staticcheck // dot-import is the Ginkgo convention
	. "github.com/onsi/gomega"    //nolint:revive,staticcheck // dot-import is the Gomega convention
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// ValidDurations are accepted by every Go-duration field in the CRDs.
var ValidDurations = []string{"90s", "1h30m", "1.5h", "250ms"}

// MalformedDurations are refused by every Go-duration field in the CRDs.
// Besides plain garbage they cover the values a looser check would let
// through: "1d" (accepted by OpenAPI format: duration, rejected by Go),
// "2562048h" (well-formed but beyond Go's range, so only a CEL duration()
// rule catches it) and the empty string.
var MalformedDurations = []string{"banana", "1d", "5", "-1s", "2562048h", ""}

// DurationField is one Go-duration field under admission test.
type DurationField struct {
	// Name is a short DNS-label identifier, unique within a suite.
	Name string
	// GVK is the kind and served version the object is created as.
	GVK schema.GroupVersionKind
	// Base returns a valid object with the given name. Its value at Path is
	// overwritten, so Path must already exist in the object's JSON form.
	Base func(name string) client.Object
	// Path locates the field: string elements are object keys and int
	// elements are list indices.
	Path []any
	// Valid and Invalid extend ValidDurations and MalformedDurations with
	// values specific to the field's own bounds.
	Valid, Invalid []string
}

// DescribeDurationField registers one spec per value: each of ValidDurations
// and f.Valid must be admitted, and each of MalformedDurations and f.Invalid
// must be rejected with an error naming the field. env returns the suite's
// context and client when the spec runs.
func DescribeDurationField(f DurationField, env func() (context.Context, client.Client)) {
	field, ok := f.Path[len(f.Path)-1].(string)
	if !ok {
		panic(fmt.Sprintf("the last path element of %s must be a field name", f.Name))
	}

	for i, value := range append(slices.Clone(ValidDurations), f.Valid...) {
		It(fmt.Sprintf("%s admits %q", f.Name, value), func() {
			ctx, c := env()
			obj := ObjectWithValueAt(f.GVK, f.Base(fmt.Sprintf("dur-%s-ok-%d", f.Name, i)), f.Path, value)
			Expect(c.Create(ctx, obj)).To(Succeed(), "expected %s=%q to be admitted", field, value)
			DeferCleanup(func() {
				Expect(client.IgnoreNotFound(c.Delete(ctx, obj))).To(Succeed())
			})
		})
	}

	for i, value := range append(slices.Clone(MalformedDurations), f.Invalid...) {
		It(fmt.Sprintf("%s rejects %q", f.Name, value), func() {
			ctx, c := env()
			err := c.Create(ctx, ObjectWithValueAt(f.GVK, f.Base(fmt.Sprintf("dur-%s-bad-%d", f.Name, i)), f.Path, value))
			Expect(err).To(HaveOccurred(), "expected %s=%q to be rejected", field, value)
			Expect(apierrors.IsInvalid(err)).To(BeTrue(), "unexpected error: %v", err)
			Expect(err.Error()).To(ContainSubstring(field))
		})
	}
}

// ObjectWithValueAt renders obj as an unstructured object of kind gvk and
// sets value at path, whose string elements are object keys and int elements
// list indices. It round-trips through encoding/json because a typed client
// always serializes a valid value, and the unstructured converter would skip
// the custom MarshalJSON of vmcp config durations.
func ObjectWithValueAt(gvk schema.GroupVersionKind, obj client.Object, path []any, value any) *unstructured.Unstructured {
	raw, err := json.Marshal(obj)
	Expect(err).NotTo(HaveOccurred())
	u := &unstructured.Unstructured{}
	Expect(json.Unmarshal(raw, &u.Object)).To(Succeed())
	u.SetGroupVersionKind(gvk)

	var node any = u.Object
	for i, key := range path {
		last := i == len(path)-1
		switch k := key.(type) {
		case string:
			m, ok := node.(map[string]any)
			Expect(ok).To(BeTrue(), "path element %d (%q) is not inside an object", i, k)
			if last {
				m[k] = value
				break
			}
			node, ok = m[k]
			Expect(ok).To(BeTrue(), "object has no %q", k)
		case int:
			l, ok := node.([]any)
			Expect(ok && k < len(l)).To(BeTrue(), "path element %d (%d) is not a list index", i, k)
			Expect(last).To(BeFalse(), "path must end in a field name")
			node = l[k]
		default:
			Fail(fmt.Sprintf("unsupported path element %v", key))
		}
	}
	return u
}
