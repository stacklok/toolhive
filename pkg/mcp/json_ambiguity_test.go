// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestHasAmbiguousJSONMembers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		body      string
		ambiguous bool
	}{
		{name: "duplicate root member", body: `{"method":"tools/list","method":"tools/call"}`, ambiguous: true},
		{name: "case variant root member", body: `{"method":"tools/list","Method":"tools/call"}`, ambiguous: true},
		{name: "duplicate nested member", body: `{"params":{"name":"allowed","name":"denied"}}`, ambiguous: true},
		{name: "case variant argument", body: `{"params":{"arguments":{"mode":"safe","Mode":"unsafe"}}}`, ambiguous: true},
		{name: "duplicate in array object", body: `{"items":[{"uri":"a","uri":"b"}]}`, ambiguous: true},
		{name: "unicode simple fold collision", body: `{"K":1,"K":2}`, ambiguous: true},
		{name: "BOM-prefixed collision", body: "\xEF\xBB\xBF" + `{"name":"allowed","Name":"denied"}`, ambiguous: true},
		{name: "overflow before collision", body: `{"padding":1e1000,"name":"allowed","Name":"denied"}`, ambiguous: true},
		{name: "overflow after collision", body: `{"name":"allowed","Name":"denied","padding":1e1000}`, ambiguous: true},
		{name: "NUL in a root member name", body: `{"a\u0000":1}`, ambiguous: true},
		{name: "NUL in a nested member name", body: `{"x":{"b\u0000":1}}`, ambiguous: true},
		{name: "dotted capital I in an array object", body: `[{"tenantId":1,"tenantİd":2}]`, ambiguous: true},
		{name: "dotted capital I in sibling objects", body: `{"a":{"id":1},"b":{"İd":2}}`},
		{name: "NUL in a string value", body: `{"a":"x\u0000y"}`},
		{name: "ordinary request", body: `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{"city":"Paris"}}}`},
		{name: "empty containers", body: `{"object":{},"array":[]}`},
		{name: "nested containers", body: `{"items":[{"first":1},{"second":{"third":3}}]}`},
		{name: "same key in sibling objects", body: `{"a":{"x":1},"b":{"x":1}}`},
		{name: "key matching string value", body: `{"a":"a"}`},
		{name: "large integer preserved", body: `{"value":9007199254740993}`},
		{name: "large exponent accepted", body: `{"padding":1e1000}`},
		{name: "unrelated names", body: `{"mode":1,"model":2}`},
		{name: "malformed JSON", body: `{"name":"a","name":"b"`, ambiguous: false},
		{name: "trailing JSON value", body: `{"name":"a","name":"b"} {}`, ambiguous: false},
		{name: "empty input", body: ``},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.ambiguous, HasAmbiguousJSONMembers([]byte(tt.body)))
		})
	}
}

func TestArgumentsHaveInexactNumber(t *testing.T) {
	t.Parallel()

	// Positional forms of 1e308 and 5e-324: long, but each reads back unchanged.
	largestPositional := "1" + strings.Repeat("0", 308)
	smallestPositional := "0." + strings.Repeat("0", 323) + "5"

	tests := []struct {
		name    string
		params  string
		inexact bool
	}{
		{name: "2^53 is exact", params: `{"arguments":{"n":9007199254740992}}`},
		{name: "2^53+1 rounds", params: `{"arguments":{"n":9007199254740993}}`, inexact: true},
		{name: "negative 2^53 is exact", params: `{"arguments":{"n":-9007199254740992}}`},
		{name: "negative 2^53+1 rounds", params: `{"arguments":{"n":-9007199254740993}}`, inexact: true},
		{name: "decimal 0.1 round-trips", params: `{"arguments":{"n":0.1}}`},
		{name: "exponent form", params: `{"arguments":{"n":1e2}}`},
		{name: "integer with zero fraction", params: `{"arguments":{"n":9007199254740992.000}}`},
		{name: "trailing zero fraction", params: `{"arguments":{"n":1.0}}`},
		{name: "fraction beyond float64 precision", params: `{"arguments":{"n":0.10000000000000000001}}`, inexact: true},
		{name: "exponent form of 2^53+1", params: `{"arguments":{"n":9.007199254740993e15}}`, inexact: true},
		{name: "zeros in every form", params: `{"arguments":{"a":0,"b":-0,"c":0.000,"d":0e999999999}}`},
		{name: "underflow to zero", params: `{"arguments":{"n":1e-999999999}}`, inexact: true},
		{name: "overflow", params: `{"arguments":{"n":1e999999999}}`, inexact: true},
		{name: "smallest subnormal round-trips", params: `{"arguments":{"n":5e-324}}`},
		{name: "subnormal beyond precision", params: `{"arguments":{"n":4.9406564584124654e-324}}`, inexact: true},
		{name: "largest float64 round-trips", params: `{"arguments":{"n":1.7976931348623157e308}}`},
		{name: "1e308 written out", params: `{"arguments":{"n":` + largestPositional + `}}`},
		{name: "5e-324 written out", params: `{"arguments":{"n":` + smallestPositional + `}}`},
		{
			name:    "literal over the length bound",
			params:  `{"arguments":{"n":1.` + strings.Repeat("0", maxExactNumberLiteral) + `}}`,
			inexact: true,
		},
		{name: "nested in arrays and objects", params: `{"arguments":{"a":[1,{"b":[2,{"c":9007199254740993}]}]}}`, inexact: true},
		{name: "outside arguments", params: `{"name":"t","arguments":{},"_meta":{"progressToken":9007199254740993}}`},
		{name: "no arguments member", params: `{"uri":"file:///a","n":9007199254740993}`},
		{name: "case-variant member is not arguments", params: `{"Arguments":{"n":9007199254740993}}`},
		{name: "large integer as string", params: `{"arguments":{"n":"9007199254740993"}}`},
		{name: "numeric member name", params: `{"arguments":{"9007199254740993":1}}`},
		{name: "no numbers", params: `{"name":"weather","arguments":{"city":"Paris"}}`},
		{name: "params not an object", params: `[9007199254740993]`},
		{name: "empty input", params: ``},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.inexact, ArgumentsHaveInexactNumber([]byte(tt.params)))
		})
	}
}

// TestArgumentsHaveInexactNumberLongLiteralIsCheap pins the CPU bound: compared
// exactly as a big.Rat, a 1 followed by three million zeros costs several
// seconds, so it must be refused on its length alone.
func TestArgumentsHaveInexactNumberLongLiteralIsCheap(t *testing.T) {
	t.Parallel()

	params := []byte(`{"arguments":{"n":1.` + strings.Repeat("0", 3_000_000) + `}}`)
	start := time.Now()
	inexact := ArgumentsHaveInexactNumber(params)
	elapsed := time.Since(start)

	assert.True(t, inexact)
	assert.Less(t, elapsed, time.Second, "a long literal must be decided without an exact comparison")
}

func TestFoldJSONMemberNameMatchesEqualFoldAndDottedI(t *testing.T) {
	t.Parallel()

	for _, pair := range [][2]string{
		{"name", "Name"},
		{"K", "K"},
		{"S", "ſ"},
		{"Σ", "ς"},
		{"Σ", "σ"},
	} {
		isEqualFold := strings.EqualFold(pair[0], pair[1])
		assert.True(t, isEqualFold, "test pair must be EqualFold-equivalent")
		assert.Equal(t, foldJSONMemberName(pair[0]), foldJSONMemberName(pair[1]))
	}
	for _, name := range []string{"İd", "ıd", "ID"} {
		assert.Equal(t, foldJSONMemberName("id"), foldJSONMemberName(name), name)
	}
}

func TestMemberNameAliases(t *testing.T) {
	t.Parallel()

	tests := []struct {
		member, name string
		aliases      bool
	}{
		{member: "arguments", name: "arguments"},
		{member: "Arguments", name: "arguments", aliases: true},
		{member: "ARGUMENTS", name: "arguments", aliases: true},
		{member: "argumentſ", name: "arguments", aliases: true},
		{member: "argu-ments", name: "arguments", aliases: true},
		{member: "arguments\x00", name: "arguments", aliases: true},
		{member: "arguments\x00tail", name: "arguments", aliases: true},
		{member: "meta", name: "_meta", aliases: true},
		{member: "_Meta", name: "_meta", aliases: true},
		{member: "uRİ", name: "uri", aliases: true},
		{member: "taskıd", name: "taskId", aliases: true},
		{member: "argument", name: "arguments"},
		{member: "args", name: "arguments"},
		{member: "x\x00arguments", name: "arguments"},
		{member: "names", name: "name"},
	}
	for _, tt := range tests {
		t.Run(strconv.Quote(tt.member)+"/"+tt.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tt.aliases, MemberNameAliases(tt.member, tt.name))
		})
	}
}

func BenchmarkHasAmbiguousJSONMembers(b *testing.B) {
	largeArguments := func() []byte {
		var body strings.Builder
		body.WriteString(`{"arguments":{`)
		for i := range 10_000 {
			if i > 0 {
				body.WriteByte(',')
			}
			body.WriteString(`"argument`)
			body.WriteString(strconv.Itoa(i))
			body.WriteString(`":true`)
		}
		body.WriteString(`}}`)
		return []byte(body.String())
	}()
	const wrapperBytes = len(`{"payload":""}`)
	nearLimit := []byte(`{"payload":"` + strings.Repeat("x", (8<<20)-wrapperBytes) + `"}`)

	for name, body := range map[string][]byte{
		"typical request": []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"weather","arguments":{"city":"Paris"}}}`),
		"large arguments": largeArguments,
		"near body limit": nearLimit,
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			b.SetBytes(int64(len(body)))
			for range b.N {
				HasAmbiguousJSONMembers(body)
			}
		})
	}
}
