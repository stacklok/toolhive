// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Schemas that generators commonly emit. Each must keep validating.
const (
	// pydantic v2: models under $defs, refs to them, a recursive model,
	// Optional as anyOf with null, enum and pattern.
	pydanticV2Schema = `{"$defs":{` +
		`"Address":{"properties":{"street":{"title":"Street","type":"string"},` +
		`"zip":{"pattern":"^[0-9]{5}$","title":"Zip","type":"string"}},` +
		`"required":["street","zip"],"title":"Address","type":"object"},` +
		`"Person":{"properties":{"name":{"title":"Name","type":"string"},` +
		`"address":{"$ref":"#/$defs/Address"},` +
		`"friends":{"items":{"$ref":"#/$defs/Person"},"title":"Friends","type":"array"},` +
		`"role":{"enum":["admin","user"],"title":"Role","type":"string"},` +
		`"manager":{"anyOf":[{"$ref":"#/$defs/Person"},{"type":"null"}],"default":null}},` +
		`"required":["name","address"],"title":"Person","type":"object"}},` +
		`"properties":{"person":{"$ref":"#/$defs/Person"},` +
		`"limit":{"default":10,"maximum":100,"minimum":1,"title":"Limit","type":"integer"}},` +
		`"required":["person"],"title":"Params","type":"object"}`

	// pydantic v1: the same shape under definitions.
	pydanticV1Schema = `{"title":"Params","type":"object","properties":{` +
		`"person":{"$ref":"#/definitions/Person"},"ratio":{"type":"number","maximum":1.7976931348623157e308}},` +
		`"required":["person"],"definitions":{` +
		`"Person":{"title":"Person","type":"object","properties":{"name":{"type":"string"},` +
		`"friends":{"type":"array","items":{"$ref":"#/definitions/Person"}}},"required":["name"]}}}`

	// zod-to-json-schema with a name: the root is a $ref into definitions.
	zodNamedSchema = `{"$ref":"#/definitions/Params","definitions":{"Params":{"type":"object",` +
		`"properties":{"query":{"type":"string","minLength":1}},"required":["query"],` +
		`"additionalProperties":false}},"$schema":"http://json-schema.org/draft-07/schema#"}`

	// zod-to-json-schema's default "root" strategy: a reused schema is a $ref
	// to its first location, and recursion is a $ref to an enclosing path.
	// fastmcp: a function's arguments, with Annotated descriptions, a
	// Literal, an Optional model and a list default.
	fastMCPSchema = `{"$defs":{"Filter":{"properties":{"field":{"title":"Field","type":"string"},` +
		`"op":{"enum":["eq","ne","lt","gt"],"title":"Op","type":"string"},"value":{"title":"Value"}},` +
		`"required":["field","op","value"],"title":"Filter","type":"object"}},` +
		`"properties":{"query":{"description":"Search text","title":"Query","type":"string"},` +
		`"limit":{"default":10,"maximum":100,"minimum":1,"title":"Limit","type":"integer"},` +
		`"filters":{"default":[],"items":{"$ref":"#/$defs/Filter"},"title":"Filters","type":"array"},` +
		`"sort":{"anyOf":[{"$ref":"#/$defs/Filter"},{"type":"null"}],"default":null}},` +
		`"required":["query"],"type":"object","additionalProperties":false}`

	// OpenAPI-derived: Swagger-style examples on two properties, both with an
	// "id" member, which is data and not a schema id.
	openAPIExamplesSchema = `{"type":"object","properties":{` +
		`"owner":{"type":"object","properties":{"id":{"type":"string"}},"example":{"id":"string"}},` +
		`"repo":{"type":"object","properties":{"id":{"type":"string"}},"example":{"id":"string"}}}}`

	zodRootStrategySchema = `{"type":"object","properties":{` +
		`"billing":{"type":"object","properties":{"street":{"type":"string"},"city":{"type":"string"}},` +
		`"required":["street","city"],"additionalProperties":false},` +
		`"shipping":{"$ref":"#/properties/billing"},` +
		`"tree":{"type":"object","properties":{"children":{"type":"array","items":{"$ref":"#/properties/tree"}}}},` +
		`"self":{"$ref":"#"}},` +
		`"required":["billing"],"additionalProperties":false,"$schema":"http://json-schema.org/draft-07/schema#"}`
)

func TestValidateJSONSchemaBoundsCompileWork(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		schema  string
		wantErr error // nil means the schema is accepted
	}{
		{name: "pydantic v2", schema: pydanticV2Schema},
		{name: "pydantic v1", schema: pydanticV1Schema},
		{name: "zod with a name", schema: zodNamedSchema},
		{name: "zod root strategy", schema: zodRootStrategySchema},
		{name: "fastmcp", schema: fastMCPSchema},
		{name: "OpenAPI examples with the same id", schema: openAPIExamplesSchema},
		{name: "pydantic-style schema near the size cap", schema: generatedModelsSchema(160)},
		{
			name:   "duplicate id in examples",
			schema: `{"properties":{"u":{"examples":[{"id":"user","n":1},{"id":"user","n":2}]}}}`,
		},
		{
			name: "pydantic defaults with the same ids",
			schema: `{"$defs":{"Item":{"properties":{"id":{"type":"string"}},"type":"object"}},"properties":{` +
				`"a":{"items":{"$ref":"#/$defs/Item"},"type":"array","default":[{"id":"x"}]},` +
				`"b":{"items":{"$ref":"#/$defs/Item"},"type":"array","default":[{"id":"x"}]}}}`,
		},
		{
			name:   "duplicate $id that no $ref uses",
			schema: `{"definitions":{"a":{"$id":"#x"},"b":{"$id":"#x"}}}`,
		},
		{
			// Each spelling compiles the small target again, well within budget.
			name: "a few spellings of one small target",
			schema: refsTo(`{"a":{"allOf":[{}]}}`, "#/definitions/a", "#/definitions/%61", "#/definitions/a/allOf/0",
				"#/definitions/a/allOf/00"),
		},
		{
			name:   "root $id with refs spelled relative to it",
			schema: `{"$id":"http://x/s","definitions":{"a":{}},"allOf":[{"$ref":"#/definitions/a"},{"$ref":"s#/definitions/a"}]}`,
		},
		{
			name:    "percent spellings of one large definition",
			schema:  percentSpellingsSchema(6000, 20),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "distinct refs into one nested subtree",
			schema:  nestedRefsSchema(12, 9000),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "refs through nested $ids",
			schema:  idChainSchema(12, 9000),
			wantErr: errSchemaTooExpensive,
		},
		{
			// gojsonschema does not rewrite refs in enum data, but parses them
			// when a ref points there.
			name:    "refs inside enum data that a ref points to",
			schema:  `{"allOf":[{"$ref":"#/enum/0"}],"enum":[` + nestedRefsAt("#/enum/0", 12, 9000) + `]}`,
			wantErr: errSchemaTooExpensive,
		},
		{
			// Few enough nodes to fit the budget, but 6 GB to compile on main.
			name:    "expanding patterns behind refs",
			schema:  refPatternSchema(20, 2400),
			wantErr: errSchemaTooExpensive,
		},
		{
			// gojsonschema pools a $id in examples data too, and compiles
			// each spelling of a pointer under it: 3.4 GB on main.
			name:    "spellings of a pointer under a $id in examples",
			schema:  idInExamplesSchema(6000, 1000),
			wantErr: errSchemaTooExpensive,
		},
		{
			// Without the unrewritten spellings, the refs would not resolve
			// here and look free: 3.4 GB on main in about one run in six.
			name:    "unrewritten refs under a duplicate $id",
			schema:  rawRefsUnderDuplicateIDSchema(6000, 1000),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "patterns at the root",
			schema:  patternsSchema(`(a?){1000}`, 3900),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "patternProperties keys",
			schema:  patternPropertiesSchema(`(a?){1000}`, 5168),
			wantErr: errSchemaTooExpensive,
		},
		{
			// A few anchored patterns over a large class take megabytes each.
			name:    "anchored patterns over a large class",
			schema:  patternsSchema(`^\\pL{0,63}$`, 100),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "long enum behind refs",
			schema:  enumBehindRefsSchema(15000, 6),
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "long required list",
			schema:  `{"required":[` + numberedStrings(9000) + `]}`,
			wantErr: errSchemaTooExpensive,
		},
		{
			name:    "$ref to a duplicate $id",
			schema:  `{"definitions":{"a":{"$id":"#x"},"b":{"$id":"#x"}},"allOf":[{"$ref":"#x"}]}`,
			wantErr: errDuplicateSchemaID,
		},
		{
			name: "$ref through a duplicate $id",
			schema: `{"definitions":{"a":{"$id":"http://x/d","allOf":[{}]},"b":{"$id":"http://x/d"}},` +
				`"allOf":[{"$ref":"http://x/d#/allOf/0"}]}`,
			wantErr: errDuplicateSchemaID,
		},
		{
			// gojsonschema panics on this.
			name:    "$id that does not resolve against its parent",
			schema:  `{"$id":"http://a/","properties":{"x":{"$id":"//::1","type":"string"}}}`,
			wantErr: errUnresolvableSchemaID,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			require.LessOrEqual(t, len(tt.schema), maxJSONSchemaSize)

			err := ValidateJSONSchema([]byte(tt.schema))

			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

// TestValidateJSONSchemaCompileCost measures time and allocation for schemas
// that are expensive to compile, each within the size cap: the refused
// attacks, and the most expensive schema of each kind that is still accepted.
//
//nolint:paralleltest // Measures process-wide allocation, so nothing else may run.
func TestValidateJSONSchemaCompileCost(t *testing.T) {
	const (
		maxAlloc = 100 << 20
		// Generous for the race detector; without it these take under 50 ms.
		maxTime = 2 * time.Second
	)

	type shape struct {
		name   string
		schema string
	}
	shapes := []shape{
		{"percent spellings of one definition", percentSpellingsSchema(14000, 1100)},
		{"distinct refs into one nested subtree", fillToCap(func(n int) string { return nestedRefsSchema(60, n) })},
		{"refs through nested $ids", fillToCap(func(n int) string { return idChainSchema(100, n) })},
		{"expanding patterns behind refs", refPatternSchema(20, 2400)},
		{"many refs to the root", `{"allOf":[` + strings.Repeat(`{"$ref":"#"},`, 7000) + `{}]}`},
		{"wide allOf with a self ref", fillToCap(func(n int) string { return `{"allOf":[{"$ref":"#"},` + emptySchemas(n) + `]}` })},
		{"patterns at the root", patternsSchema(`(a?){1000}`, 3900)},
		{"patternProperties keys", patternPropertiesSchema(`(a?){1000}`, 5168)},
		{"long enum behind six refs", enumBehindRefsSchema(15000, 6)},
		{"duplicate ids in examples (accepted)", fillToCap(func(n int) string {
			return `{"properties":{"u":{"examples":[` +
				strings.TrimSuffix(strings.Repeat(`{"id":"user","n":1},`, n), ",") + `]}}}`
		})},
	}
	for _, k := range []int{2, 10, 60} {
		shapes = append(shapes, shape{
			fmt.Sprintf("largest accepted: %d refs into one subtree", k),
			largestAccepted(t, func(n int) string { return nestedRefsSchema(k, n) }),
		})
	}
	shapes = append(shapes, shape{"largest accepted: patterns behind 10 refs",
		largestAccepted(t, func(n int) string { return refPatternSchema(10, n) })})
	for _, p := range []string{`a{0,1000}`, `^[a-z]{0,1000}$`, `^\\pL{0,63}$`, `^[A-Za-z][A-Za-z0-9_-]{0,63}$`} {
		shapes = append(shapes, shape{"largest accepted: patterns " + p,
			largestAccepted(t, func(n int) string { return patternsSchema(p, n) })})
	}
	shapes = append(shapes,
		shape{"largest accepted: enum", largestAccepted(t, func(n int) string { return `{"enum":[` + numbers(n) + `]}` })},
		shape{"largest accepted: enum behind six refs",
			largestAccepted(t, func(n int) string { return enumBehindRefsSchema(n, 6) })})

	for _, s := range shapes {
		require.LessOrEqual(t, len(s.schema), maxJSONSchemaSize, s.name)

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		err := ValidateJSONSchema([]byte(s.schema))
		elapsed := time.Since(start)
		runtime.ReadMemStats(&after)
		alloc := after.TotalAlloc - before.TotalAlloc

		t.Logf("%-45s %6d bytes  %8v  %6.1f MB  err=%v", s.name, len(s.schema), elapsed.Round(time.Millisecond),
			float64(alloc)/(1<<20), err)
		assert.Less(t, alloc, uint64(maxAlloc), s.name)
		assert.Less(t, elapsed, maxTime, s.name)
	}
}

// refsTo returns a schema with the given definitions and an allOf of refs.
func refsTo(definitions string, refs ...string) string {
	items := make([]string, len(refs))
	for i, r := range refs {
		items[i] = fmt.Sprintf(`{"$ref":%q}`, r)
	}
	return `{"definitions":` + definitions + `,"allOf":[` + strings.Join(items, ",") + `]}`
}

// nestedRefsSchema returns a chain of k "not" schemas around n empty schemas,
// with one ref to each level of the chain.
func nestedRefsSchema(k, n int) string {
	return nestedRefsAt("#", k, n)
}

// nestedRefsAt is nestedRefsSchema for a schema found at the pointer base.
func nestedRefsAt(base string, k, n int) string {
	refs := make([]string, k)
	for i := range refs {
		refs[i] = `{"$ref":"` + base + `/definitions/a` + strings.Repeat("/not", i) + `"}`
	}
	return `{"definitions":{"a":` + strings.Repeat(`{"not":`, k) + `{"allOf":[` + emptySchemas(n) + `]}` +
		strings.Repeat(`}`, k) + `},"allOf":[` + strings.Join(refs, ",") + `]}`
}

// refPatternSchema is a chain of k "not" schemas around n patterns that each
// compile to 2000 instructions, with one ref to each level of the chain.
func refPatternSchema(k, n int) string {
	refs := make([]string, k)
	for i := range refs {
		refs[i] = `{"$ref":"#/definitions/a` + strings.Repeat("/not", i) + `"}`
	}
	patterns := strings.TrimSuffix(strings.Repeat(`{"pattern":"(?:a?){1000}"},`, n), ",")
	return `{"definitions":{"a":` + strings.Repeat(`{"not":`, k) + `{"allOf":[` + patterns + `]}` +
		strings.Repeat(`}`, k) + `},"allOf":[` + strings.Join(refs, ",") + `]}`
}

// idChainSchema is nestedRefsSchema with an $id at each level, and each ref
// reaching the innermost schema through a different $id.
func idChainSchema(k, n int) string {
	var b strings.Builder
	b.WriteString(`{"$id":"http://x/root","definitions":{"a":`)
	refs := make([]string, k)
	for i := range refs {
		fmt.Fprintf(&b, `{"$id":"http://x/i%d","not":`, i)
		refs[i] = fmt.Sprintf(`{"$ref":"http://x/i%d#%s"}`, i, strings.Repeat("/not", k-i))
	}
	b.WriteString(`{"allOf":[` + emptySchemas(n) + `]}` + strings.Repeat(`}`, k))
	b.WriteString(`},"allOf":[` + strings.Join(refs, ",") + `]}`)
	return b.String()
}

// percentSpellingsSchema is the review's example: one definition of n empty
// schemas, referenced through m percent-encoded spellings of its name.
func percentSpellingsSchema(n, m int) string {
	const name = "bigbigbigbig"
	refs := make([]string, m)
	for i, sp := range percentSpellings(name, m) {
		refs[i] = `{"$ref":"#/definitions/` + sp + `"}`
	}
	return `{"type":"object","definitions":{"` + name + `":{"allOf":[` + emptySchemas(n) + `]}},"allOf":[` +
		strings.Join(refs, ",") + `]}`
}

// percentSpellings returns m spellings of name, each percent-encoding a
// different subset of its letters.
func percentSpellings(name string, m int) []string {
	out := make([]string, m)
	for i := range out {
		var b strings.Builder
		for j, c := range name {
			if i&(1<<j) != 0 {
				fmt.Fprintf(&b, "%%%02x", c)
			} else {
				b.WriteRune(c)
			}
		}
		out[i] = b.String()
	}
	return out
}

// generatedModelsSchema imitates a large pydantic schema: n models under $defs
// that reference each other.
func generatedModelsSchema(n int) string {
	defs := make([]string, n)
	for i := range defs {
		defs[i] = fmt.Sprintf(`"Model%d":{"properties":{`+
			`"id":{"title":"Id","type":"integer","minimum":0},`+
			`"name":{"title":"Name","type":"string","maxLength":128,"pattern":"^[A-Za-z][A-Za-z0-9_-]{0,63}$"},`+
			`"kind":{"enum":["alpha","beta","gamma","delta"],"title":"Kind","type":"string"},`+
			`"tags":{"items":{"type":"string"},"title":"Tags","type":"array","default":[]},`+
			`"parent":{"anyOf":[{"$ref":"#/$defs/Model%d"},{"type":"null"}],"default":null},`+
			`"children":{"items":{"$ref":"#/$defs/Model%d"},"title":"Children","type":"array"}},`+
			`"required":["id","name","kind"],"title":"Model%d","type":"object"}`,
			i, (i+1)%n, (i+7)%n, i)
	}
	return `{"$defs":{` + strings.Join(defs, ",") + `},"properties":{"root":{"$ref":"#/$defs/Model0"}},` +
		`"required":["root"],"title":"Params","type":"object"}`
}

// patternsSchema is an allOf of n copies of the pattern p, a JSON string body.
func patternsSchema(p string, n int) string {
	return `{"allOf":[` + strings.TrimSuffix(strings.Repeat(`{"pattern":"`+p+`"},`, n), ",") + `]}`
}

// patternPropertiesSchema has n patternProperties keys, each p and a number.
func patternPropertiesSchema(p string, n int) string {
	keys := make([]string, n)
	for i := range keys {
		keys[i] = fmt.Sprintf(`"%s%d":{}`, p, i)
	}
	return `{"patternProperties":{` + strings.Join(keys, ",") + `}}`
}

// enumBehindRefsSchema is an enum of n numbers, reached through k spellings
// of one pointer.
func enumBehindRefsSchema(n, k int) string {
	refs := make([]string, k)
	for i := range refs {
		refs[i] = `{"$ref":"#/definitions/e/allOf/` + strings.Repeat("0", i+1) + `"}`
	}
	return `{"definitions":{"e":{"allOf":[{"enum":[` + numbers(n) + `]}]}},"allOf":[` + strings.Join(refs, ",") + `]}`
}

// idInExamplesSchema puts a definition of n empty schemas under a $id inside
// examples data, and reaches it through m spellings of its name.
func idInExamplesSchema(n, m int) string {
	refs := make([]string, m)
	for i, sp := range percentSpellings("bigbigbigbig", m) {
		refs[i] = `{"$ref":"http://x/big#/definitions/` + sp + `"}`
	}
	return `{"properties":{"p":{"examples":[{"$id":"http://x/big","definitions":{"bigbigbigbig":{"allOf":[` +
		emptySchemas(n) + `]}}}]}},"allOf":[` + strings.Join(refs, ",") + `]}`
}

// rawRefsUnderDuplicateIDSchema declares one $id twice. Inside one of them,
// under a nested $id, are m spellings of a ref to a definition of n empty
// schemas. Rewritten against the nested $id they resolve to nothing, but
// gojsonschema leaves them unrewritten in whichever duplicate it meets second,
// and then they resolve against the root.
func rawRefsUnderDuplicateIDSchema(n, m int) string {
	refs := make([]string, m)
	for i, sp := range percentSpellings("bigbigbigbig", m) {
		refs[i] = `{"$ref":"#/definitions/` + sp + `"}`
	}
	return `{"definitions":{"bigbigbigbig":{"allOf":[` + emptySchemas(n) + `]},` +
		`"a":{"$id":"http://x/d","properties":{"p":{"$id":"http://x/e","allOf":[` + strings.Join(refs, ",") + `]}}},` +
		`"b":{"$id":"http://x/d"}}}`
}

// numbers is a JSON list body of the numbers 0 to n-1.
func numbers(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprint(i)
	}
	return strings.Join(items, ",")
}

// numberedStrings is a JSON list body of n distinct strings.
func numberedStrings(n int) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf(`"p%d"`, i)
	}
	return strings.Join(items, ",")
}

func emptySchemas(n int) string {
	return strings.TrimSuffix(strings.Repeat("{},", n), ",")
}

// fillToCap returns gen(n) for the largest n that fits the size cap.
func fillToCap(gen func(n int) string) string {
	return largestN(gen, func(s string) bool { return len(s) <= maxJSONSchemaSize })
}

// largestAccepted returns gen(n) for the largest n that fits the size cap and
// passes checkCompileWork.
func largestAccepted(t *testing.T, gen func(n int) string) string {
	t.Helper()
	s := largestN(gen, func(s string) bool {
		return len(s) <= maxJSONSchemaSize && checkCompileWork([]byte(s)) == nil
	})
	require.NotEmpty(t, s)
	return s
}

// largestN binary-searches n in [1, maxJSONSchemaSize] for the largest gen(n)
// that ok accepts, assuming ok holds up to some n and fails after it.
func largestN(gen func(n int) string, ok func(string) bool) string {
	best := ""
	lo, hi := 1, maxJSONSchemaSize
	for lo <= hi {
		mid := (lo + hi) / 2
		if s := gen(mid); ok(s) {
			best, lo = s, mid+1
		} else {
			hi = mid - 1
		}
	}
	return best
}
