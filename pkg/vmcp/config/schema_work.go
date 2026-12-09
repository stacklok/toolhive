// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp/syntax"

	"github.com/xeipuuv/gojsonreference"
)

const (
	// maxCompileWork bounds the work gojsonschema does to compile a schema. It
	// parses the schema once, then the target of every distinct $ref string
	// again, keyed by spelling rather than by node, so a few kilobytes of refs
	// into one large subtree, or many spellings of one target, cost gigabytes.
	// Some keywords also cost far more than their size, so they count extra:
	// Go's regexp copies a counted repetition up to its maximum count, and
	// gojsonschema checks each enum and required item against every earlier
	// one.
	//
	// A unit is one parsed JSON value, patternInstsPerUnit regexp
	// instructions, or listPairsPerUnit pairs of enum or required items.
	// Measured on the most expensive accepted schema of each kind (arm64, no
	// race detector), a unit takes up to about 0.5 µs and 850 bytes of
	// allocation, so a compile stays within about 50 ms and 85 MB allocated.
	maxCompileWork = 100_000

	patternInstsPerUnit = 4
	listPairsPerUnit    = 200
)

var (
	// gojsonschema skips the subtree of whichever duplicate it meets second in
	// map order, so a $ref to a duplicated $id resolves to either schema.
	errDuplicateSchemaID = errors.New("a $ref resolves to a $id that more than one schema declares")
	// gojsonschema dereferences a nil pointer on such a $id.
	errUnresolvableSchemaID = errors.New("$id cannot be resolved against the enclosing $id")
	errSchemaTooExpensive   = fmt.Errorf("schema is too expensive to compile: the schema plus the target of "+
		"each distinct $ref string add up to more than %d units of work, and expanding patterns and long enum "+
		"or required lists count extra", maxCompileWork)
)

// checkCompileWork refuses a schema that would make gojsonschema do more than
// maxCompileWork units of work to compile.
func checkCompileWork(schemaBytes []byte) error {
	work, err := compileWork(schemaBytes)
	if err != nil {
		return err
	}
	if work > maxCompileWork {
		return errSchemaTooExpensive
	}
	return nil
}

// compileWork estimates the work gojsonschema v1.2.0 does to compile a
// schema: the schema itself, plus the target of every distinct $ref string.
// It resolves $id and $ref exactly as gojsonschema does
// (schemaPool.parseReferencesRecursive and GetDocument), with the same
// gojsonreference and gojsonpointer code. It stops counting once over
// maxCompileWork.
func compileWork(schemaBytes []byte) (int, error) {
	var doc any
	if err := json.Unmarshal(schemaBytes, &doc); err != nil {
		return 0, err
	}
	root, err := gojsonreference.NewJsonReference("#")
	if err != nil {
		return 0, err
	}
	s := schemaRefs{ids: map[string]any{}, dups: map[string]bool{}, keys: map[string]bool{}}
	// The first pass finds every $id, so that the second knows which are
	// duplicated before it records the $refs under them.
	if err := s.scan(doc, &root, false); err != nil {
		return 0, err
	}
	s.ids[root.String()] = doc // pooled last, as gojsonschema does
	s.idsDone = true
	s.keys = map[string]bool{}
	if err := s.scan(doc, &root, false); err != nil {
		return 0, err
	}

	work := 0
	addWork(doc, &work)
	for key := range s.keys {
		// A ref that does not resolve here fails Compile too, so adds no work.
		target, ok, err := s.resolve(key)
		if err != nil {
			return 0, err
		}
		if ok {
			addWork(target, &work)
		}
	}
	return work, nil
}

type schemaRefs struct {
	ids     map[string]any  // resolved $id -> the first schema declaring it
	dups    map[string]bool // resolved $ids that more than one schema declares
	keys    map[string]bool // distinct $ref strings, as Compile caches them
	idsDone bool            // ids and dups are complete
}

// scan records the $id and $ref values under node. scope is the $id base, or
// nil where gojsonschema does not rewrite refs (const and enum data, and the
// map under properties and the like), which a $ref can still point into. raw
// is set under a duplicated $id: gojsonschema leaves the refs of whichever
// duplicate it meets second unrewritten, so both spellings are recorded.
func (s *schemaRefs) scan(node any, scope *gojsonreference.JsonReference, raw bool) error {
	switch n := node.(type) {
	case []any:
		for _, v := range n {
			if err := s.scan(v, scope, raw); err != nil {
				return err
			}
		}
	case map[string]any:
		if scope != nil {
			var dup bool
			var err error
			if scope, dup, err = s.addID(n, scope); err != nil {
				return err
			}
			raw = raw || dup
		}
		s.addRef(n, scope, raw)
		for k, v := range n {
			var err error
			switch k {
			case "const", "enum":
				err = s.scan(v, nil, raw)
			case "properties", "dependencies", "patternProperties":
				// gojsonschema walks the values but not the map itself.
				if m, ok := v.(map[string]any); ok {
					s.addRef(m, nil, raw)
					for _, child := range m {
						if err = s.scan(child, scope, raw); err != nil {
							break
						}
					}
				} else {
					err = s.scan(v, nil, raw)
				}
			default:
				err = s.scan(v, scope, raw)
			}
			if err != nil {
				return err
			}
		}
	}
	return nil
}

// addID resolves n's $id (or draft-4 id) against scope and returns the scope
// for n's children, and whether another schema declares the same $id. Until
// idsDone, it also registers n under its $id.
func (s *schemaRefs) addID(
	n map[string]any, scope *gojsonreference.JsonReference,
) (*gojsonreference.JsonReference, bool, error) {
	idKey := "$id"
	if _, ok := n["id"]; ok {
		idKey = "id"
	}
	id, ok := n[idKey].(string)
	if !ok {
		return scope, false, nil
	}
	r, err := gojsonreference.NewJsonReference(id)
	if err != nil {
		return scope, false, nil
	}
	resolved, err := scope.Inherits(r)
	if err != nil {
		return nil, false, errUnresolvableSchemaID
	}
	key := resolved.String()
	if !s.idsDone {
		if _, dup := s.ids[key]; dup {
			s.dups[key] = true
		} else {
			s.ids[key] = n
		}
	}
	return resolved, s.dups[key], nil
}

// addRef records n's $ref under the key Compile caches its target by, and
// under its unrewritten spelling too if raw.
func (s *schemaRefs) addRef(n map[string]any, scope *gojsonreference.JsonReference, raw bool) {
	ref, ok := n["$ref"].(string)
	if !ok {
		return
	}
	r, err := gojsonreference.NewJsonReference(ref)
	if err != nil {
		return
	}
	if raw {
		s.addKey(ref)
	}
	if scope != nil {
		if resolved, err := scope.Inherits(r); err == nil {
			ref = resolved.String()
		}
	}
	s.addKey(ref)
}

func (s *schemaRefs) addKey(ref string) {
	if key, err := gojsonreference.NewJsonReference(ref); err == nil {
		s.keys[key.String()] = true
	}
}

// resolve finds what a $ref key names: an exact $id match, otherwise the
// fragment's JSON pointer applied to the schema whose $id is the rest. It
// refuses a key that names a duplicated $id, which gojsonschema resolves to
// either schema.
func (s *schemaRefs) resolve(key string) (any, bool, error) {
	if s.dups[key] {
		return nil, false, errDuplicateSchemaID
	}
	if node, ok := s.ids[key]; ok {
		return node, true, nil
	}
	ref, err := gojsonreference.NewJsonReference(key)
	if err != nil {
		return nil, false, nil
	}
	base := *ref.GetUrl()
	base.Fragment = ""
	if s.dups[base.String()] {
		return nil, false, errDuplicateSchemaID
	}
	doc, ok := s.ids[base.String()]
	if !ok {
		return nil, false, nil
	}
	node, _, err := ref.GetPointer().Get(doc)
	return node, err == nil, nil
}

// addWork counts node and everything under it into work, stopping once over
// the limit. Patterns count by their compiled size, and enum and required
// lists by their length squared: gojsonschema keeps 3000 `(?:a?){1000}`
// patterns, 81 KB of schema, compiled at once in 270 MB, and checks an enum
// of 17,000 integers for duplicates in half a second.
func addWork(node any, work *int) {
	if *work > maxCompileWork {
		return
	}
	*work++
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			switch v := v.(type) {
			case string:
				if k == "pattern" {
					*work += regexpSize(v) / patternInstsPerUnit
				}
			case map[string]any:
				if k == "patternProperties" {
					for p := range v {
						*work += regexpSize(p) / patternInstsPerUnit
					}
				}
			case []any:
				if k == "enum" || k == "required" {
					*work += len(v) * len(v) / listPairsPerUnit
				}
			}
			addWork(v, work)
		}
	case []any:
		for _, v := range n {
			addWork(v, work)
		}
	}
}

// regexpSize is an upper estimate of the instructions regexp compiles p to,
// weighting a character class by its ranges: a counted repetition copies its
// operand up to its maximum count.
func regexpSize(p string) int {
	re, err := syntax.Parse(p, syntax.Perl)
	if err != nil {
		return len(p) // what parsing it again costs; Compile rejects it
	}
	var size func(re *syntax.Regexp) int
	size = func(re *syntax.Regexp) int {
		n := 1 + len(re.Rune) // a literal's runes
		if re.Op == syntax.OpCharClass {
			// An anchored pattern's one-pass program holds a class's ranges
			// at every instruction it reaches: 100 `^\pL{0,63}$` take 140 MB.
			n = 1 + len(re.Rune)/2
		}
		for _, sub := range re.Sub {
			n += size(sub)
		}
		if re.Op == syntax.OpRepeat {
			n *= max(re.Min, re.Max) + 1
		}
		return n
	}
	return size(re)
}
