// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package yamlutil

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.yaml.in/yaml/v3"
)

func TestParse_DuplicateKeys(t *testing.T) {
	t.Parallel()

	const size = 64 << 10

	tests := []struct {
		name    string
		data    string
		wantErr string
		// unmarshalErr overrides wantErr for Unmarshal, which also caps
		// the number of keys per mapping.
		unmarshalErr string
	}{
		{
			name:    "duplicate top-level key",
			data:    "name: a\ndescription: d\nname: b\n",
			wantErr: `line 3: mapping key "name" already defined at line 1`,
		},
		{
			name:    "duplicate key in nested mapping",
			data:    "name: a\nmetadata:\n  k: v\n  k: w\n",
			wantErr: `line 4: mapping key "k" already defined at line 3`,
		},
		{
			name:    "duplicate key in flow mapping",
			data:    "extra: {x: 1, x: 2}\n",
			wantErr: `mapping key "x" already defined`,
		},
		{
			name:    "duplicate key in anchored mapping",
			data:    "base: &b {x: 1, x: 2}\nmetadata: *b\n",
			wantErr: `mapping key "x" already defined`,
		},
		{
			name:    "duplicate merge key",
			data:    "a: &a {x: 1}\nm:\n  <<: *a\n  <<: *a\n",
			wantErr: `mapping key "<<" already defined`,
		},
		{
			// A document of nothing but repeated keys takes tens of seconds
			// through yaml.Unmarshal (quadratic duplicate-key reporting).
			name:         "many repeated block keys",
			data:         strings.Repeat("a: \n", size/4),
			wantErr:      `mapping key "a" already defined`,
			unmarshalErr: "mapping has more than",
		},
		{
			name:         "many repeated flow keys",
			data:         "m: {" + strings.Repeat("a: ,", size/4) + "}\n",
			wantErr:      `mapping key "a" already defined`,
			unmarshalErr: "mapping has more than",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			_, err := Parse([]byte(tt.data))
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)

			want := tt.wantErr
			if tt.unmarshalErr != "" {
				want = tt.unmarshalErr
			}
			var out map[string]any
			err = Unmarshal([]byte(tt.data), &out)
			require.Error(t, err)
			assert.Contains(t, err.Error(), want)
		})
	}
}

func TestParse_DistinctKeysOfDifferentKinds(t *testing.T) {
	t.Parallel()

	// Same value, different node kind: yaml.Unmarshal accepts this too.
	doc, err := Parse([]byte("? [a]\n: 1\na: 2\n"))
	require.NoError(t, err)
	require.NotNil(t, doc)
}

func TestParse_Empty(t *testing.T) {
	t.Parallel()

	doc, err := Parse(nil)
	require.NoError(t, err)
	assert.Nil(t, doc)

	out := map[string]any{"keep": true}
	require.NoError(t, Unmarshal([]byte(""), &out))
	assert.Equal(t, map[string]any{"keep": true}, out)
}

func TestParse_SyntaxError(t *testing.T) {
	t.Parallel()

	_, err := Parse([]byte("a: [unclosed\n"))
	require.Error(t, err)
}

func TestUnmarshal(t *testing.T) {
	t.Parallel()

	var out struct {
		Name     string            `yaml:"name"`
		Metadata map[string]string `yaml:"metadata"`
	}
	data := "base: &b {author: x, team: y}\nname: s\nmetadata:\n  <<: *b\n  team: z\n"
	require.NoError(t, Unmarshal([]byte(data), &out))
	assert.Equal(t, "s", out.Name)
	assert.Equal(t, map[string]string{"author": "x", "team": "z"}, out.Metadata)
}

func TestUnmarshal_NonScalarKeys(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		data    string
		wantErr string
	}{
		{name: "sequence key", data: "? [a, b]\n: v\n", wantErr: "line 1: mapping key is not a scalar"},
		{name: "mapping key", data: "a:\n  ? {b: c}\n  : v\n", wantErr: "line 2: mapping key is not a scalar"},
		{name: "alias to a sequence", data: "a: &s [x]\n*s : v\n", wantErr: "line 2: mapping key is not a scalar"},
		{
			// Before the check, the decoder formatted the alias-expanded key
			// into an "invalid map key" error of about 1 MB.
			name: "nested key of aliases under a merge key",
			data: "x: &a [" + strings.Repeat("{},", 2000) + "{}]\n<<: {}\n? {? {? [" +
				strings.Repeat("{},", 1000) + strings.Repeat("*a,", 20) + "*a] : v} : v}\n: v\n",
			wantErr: "line 3: mapping key is not a scalar",
		},
		{name: "alias to a scalar", data: "a: &k b\n*k : v\n"},
		{name: "null key", data: "? \n: v\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			var out map[string]any
			err := Unmarshal([]byte(tt.data), &out)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tt.wantErr, err.Error())
		})
	}

	t.Run("Parse accepts them", func(t *testing.T) {
		t.Parallel()

		doc, err := Parse([]byte("? [a, b]\n: v\n"))
		require.NoError(t, err)
		require.NotNil(t, doc)
	})
}

// distinctKeys returns a block mapping of n distinct keys, or of distinct
// keys filling about size bytes when n is 0.
func distinctKeys(n, size int) string {
	var b strings.Builder
	for i := 0; (n > 0 && i < n) || (n == 0 && b.Len() < size); i++ {
		fmt.Fprintf(&b, "k%d: \n", i)
	}
	return b.String()
}

func TestUnmarshal_MappingKeyLimit(t *testing.T) {
	t.Parallel()

	t.Run("at limit decodes", func(t *testing.T) {
		t.Parallel()

		var out map[string]any
		require.NoError(t, Unmarshal([]byte(distinctKeys(MaxMappingKeys, 0)), &out))
		assert.Len(t, out, MaxMappingKeys)
	})

	t.Run("one over limit is rejected", func(t *testing.T) {
		t.Parallel()

		var out map[string]any
		err := Unmarshal([]byte(distinctKeys(MaxMappingKeys+1, 0)), &out)
		require.ErrorContains(t, err, fmt.Sprintf("mapping has more than %d keys", MaxMappingKeys))
	})

	t.Run("nested mapping over limit is rejected", func(t *testing.T) {
		t.Parallel()

		nested := "a:\n" + strings.ReplaceAll(distinctKeys(MaxMappingKeys+1, 0), "k", "  k")
		var out map[string]any
		err := Unmarshal([]byte(nested), &out)
		require.ErrorContains(t, err, "line 2: mapping has more than")
	})

	t.Run("1 MiB of distinct keys in one mapping is rejected", func(t *testing.T) {
		t.Parallel()

		// Decoding this took about 35s before the limit.
		var out map[string]any
		err := Unmarshal([]byte(distinctKeys(0, 1<<20)), &out)
		require.ErrorContains(t, err, "mapping has more than")
	})

	t.Run("Parse does not apply the limit", func(t *testing.T) {
		t.Parallel()

		doc, err := Parse([]byte(distinctKeys(0, 1<<20)))
		require.NoError(t, err)
		require.NotNil(t, MappingValue(doc, "k0"))
	})
}

func TestMappingValue(t *testing.T) {
	t.Parallel()

	doc, err := Parse([]byte("base: &b {version: 1.0.0}\ninfo: *b\nlist: [a]\n"))
	require.NoError(t, err)

	info := MappingValue(doc, "info")
	require.NotNil(t, info)
	assert.Equal(t, yaml.MappingNode, info.Kind)

	version := MappingValue(info, "version")
	require.NotNil(t, version)
	assert.Equal(t, "1.0.0", version.Value)

	assert.Nil(t, MappingValue(doc, "missing"))
	assert.Nil(t, MappingValue(MappingValue(doc, "list"), "a"))
	assert.Nil(t, MappingValue(nil, "info"))
}

// aliasBomb returns a list of one anchored string of size bytes followed by
// n aliases to it: a small document that expands to about size*n bytes.
func aliasBomb(size, n int) string {
	return "list:\n- &p \"" + strings.Repeat("A", size) + "\"\n" + strings.Repeat("- *p\n", n)
}

// nestedAliasBomb returns a document of depth levels, each a list of ten
// aliases to the level before: it expands to 10^depth scalars.
func nestedAliasBomb(depth int) string {
	var b strings.Builder
	b.WriteString("l0: &l0 [lol]\n")
	for i := 1; i <= depth; i++ {
		fmt.Fprintf(&b, "l%d: &l%d [%s]\n", i, i,
			strings.TrimSuffix(strings.Repeat(fmt.Sprintf("*l%d,", i-1), 10), ","))
	}
	return b.String()
}

func TestCheckExpandedSize(t *testing.T) {
	t.Parallel()

	const limit = 1 << 20

	tests := []struct {
		name    string
		data    string
		limit   int
		wantErr string
	}{
		{
			name:  "document without aliases",
			data:  "version: \"1.0\"\ntype: cedarv1\ncedar:\n  policies:\n  - permit(principal, action, resource);\n",
			limit: limit,
		},
		{
			name:  "small aliases and merge keys",
			data:  "base: &b {author: x, team: y}\nlist: [*b, *b]\nm:\n  <<: *b\n  team: z\n",
			limit: limit,
		},
		{
			name:  "empty document",
			data:  "",
			limit: limit,
		},
		{
			// Document node (1) + scalar "a" (2).
			name:  "weight at limit",
			data:  "a",
			limit: 3,
		},
		{
			name:    "weight one over limit",
			data:    "a",
			limit:   2,
			wantErr: "document is larger than 2 bytes with its aliases expanded",
		},
		{
			// About 200 KiB of input; 200 MB once expanded. The yaml
			// packages' alias ratio checks accept it.
			name:    "flat aliases to one large scalar",
			data:    aliasBomb(20<<10, 10000),
			limit:   limit,
			wantErr: "with its aliases expanded",
		},
		{
			name:    "nested aliases",
			data:    nestedAliasBomb(9),
			limit:   limit,
			wantErr: "with its aliases expanded",
		},
		{
			name: "merge keys",
			data: "a: &a {k: \"" + strings.Repeat("A", 20<<10) + "\"}\n" +
				mergeKeyMappings(100),
			limit:   limit,
			wantErr: "with its aliases expanded",
		},
		{
			name:    "alias to its own anchor",
			data:    "a: &a [*a]\n",
			limit:   limit,
			wantErr: `anchor "a" contains an alias to itself`,
		},
		{
			name:    "syntax error",
			data:    "a: [unclosed\n",
			limit:   limit,
			wantErr: "yaml:",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			err := CheckExpandedSize([]byte(tt.data), tt.limit)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

// mergeKeyMappings returns n mappings that each merge the anchor a.
func mergeKeyMappings(n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "m%d: {<<: *a}\n", i)
	}
	return b.String()
}
