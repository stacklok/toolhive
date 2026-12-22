// SPDX-FileCopyrightText: Copyright 2025 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"math/big"
	"strconv"
	"strings"
	"unicode"
)

var ambiguousRequest = &ambiguousRequestError{}

type ambiguousRequestError struct{}

// Error is deliberately fixed so conflicting request-controlled names and
// values are never reflected to the client.
func (*ambiguousRequestError) Error() string { return "Invalid Request" }

// Code implements CodedError.
func (*ambiguousRequestError) Code() int64 { return CodeInvalidRequest }

// Data implements CodedError.
func (*ambiguousRequestError) Data() map[string]any { return nil }

type jsonContainer struct {
	delim        json.Delim
	seen         map[string]struct{}
	expectingKey bool
}

type jsonAmbiguityScanner struct {
	containers   []jsonContainer
	ambiguous    bool
	rootComplete bool
}

// HasAmbiguousJSONMembers reports whether a syntactically valid JSON value has
// duplicate or case-fold-equivalent member names in any object, or a member
// name that contains U+0000. JSON permits case-distinct names, but ToolHive
// rejects them deliberately because downstream decoders may merge them and act
// on a value different from the one authorized. A decoder that ends a name at
// its first U+0000 reads "name\u0000" as "name" in the same way.
// Syntax errors and trailing values are left to the request parser. It is
// exported so tool arguments that do not arrive as a JSON-RPC message (vMCP code
// mode builds them from a script) are held to the rule the parser applies.
func HasAmbiguousJSONMembers(body []byte) bool {
	body = bytes.TrimPrefix(body, UTF8BOM)
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	scanner := jsonAmbiguityScanner{
		containers: make([]jsonContainer, 0, 8),
	}

	for {
		token, err := decoder.Token()
		if err == io.EOF {
			return scanner.isAmbiguous()
		}
		if err != nil || scanner.rootComplete {
			return false
		}
		if !scanner.consumeToken(token) {
			return false
		}
	}
}

// ArgumentsHaveInexactNumber reports whether params.arguments holds a number
// that does not survive a float64 round trip: a literal numerically different
// from the shortest decimal of the float64 it parses to, such as
// 9007199254740993 (read as 9007199254740992) or 0.10000000000000000001 (read
// as 0.1). Literals such as 0.1, 1e2 and 1.0 survive. Authorizers read the
// parsed arguments as float64, and an HTTP PDP receives that float64
// re-encoded, while the backend receives the original bytes, so for such a
// number the policy and the backend could act on different values.
//
// Only params.arguments is scanned: it is the only part of params an
// authorizer reads numbers from. params must already have been admitted by the
// request parser, which rejects syntax errors and duplicate or case-variant
// member names, so the member read here is the one the parser read. A literal
// longer than maxExactNumberLiteral is reported as inexact without being
// compared, which bounds the cost of the scan to one linear pass.
func ArgumentsHaveInexactNumber(params json.RawMessage) bool {
	var members map[string]json.RawMessage
	if json.Unmarshal(params, &members) != nil {
		return false
	}
	return hasInexactJSONNumbers(members["arguments"])
}

// MemberNameAliases reports whether member is spelled differently from name but
// a lenient decoder may still read it as name. That holds when the two are
// equal once member is cut at its first U+0000, '_' and '-' are removed from
// both, and both are folded with foldJSONMemberName. Go's encoding/json, for
// one, binds "Arguments" or "argumentſ" to a field tagged "arguments", and
// encoding/json/v2 also ignores '_' and '-' when it matches names that way.
// A check that reads only the exact spelling of name must refuse such a
// member, or the decoder downstream acts on a value the check never read.
func MemberNameAliases(member, name string) bool {
	return member != name && memberNameKey(member) == memberNameKey(name)
}

// memberNameKey is the form MemberNameAliases compares: name cut at its first
// U+0000, without '_' and '-', folded with foldJSONMemberName.
func memberNameKey(name string) string {
	if i := strings.IndexByte(name, 0); i >= 0 {
		name = name[:i]
	}
	return foldJSONMemberName(memberDelimiters.Replace(name))
}

// memberNames maps the memberNameKey of each of a set of member names to the
// name, so that a member can be checked against all of them with one fold.
type memberNames map[string]string

func newMemberNames(names ...string) memberNames {
	set := make(memberNames, len(names))
	for _, name := range names {
		set[memberNameKey(name)] = name
	}
	return set
}

// aliasedIn reports whether fields has a member that aliases one of the names
// (see MemberNameAliases).
func (n memberNames) aliasedIn(fields map[string]any) bool {
	for key := range fields {
		if name, ok := n[memberNameKey(key)]; ok && key != name {
			return true
		}
	}
	return false
}

// memberDelimiters are the characters a case-insensitive decoder may ignore
// when it matches a member name to a field.
var memberDelimiters = strings.NewReplacer("_", "", "-", "")

func (s *jsonAmbiguityScanner) isAmbiguous() bool {
	return s.rootComplete && len(s.containers) == 0 && s.ambiguous
}

func (s *jsonAmbiguityScanner) consumeToken(token json.Token) bool {
	if len(s.containers) == 0 {
		return s.consumeRootToken(token)
	}

	current := &s.containers[len(s.containers)-1]
	if current.delim == '{' && current.expectingKey {
		return s.consumeObjectKey(current, token)
	}
	if current.delim == '{' {
		current.expectingKey = true
	}

	delim, ok := token.(json.Delim)
	if !ok {
		return true
	}
	return s.consumeValueDelimiter(current, delim)
}

func (s *jsonAmbiguityScanner) consumeRootToken(token json.Token) bool {
	delim, ok := token.(json.Delim)
	if !ok {
		s.rootComplete = true
		return true
	}
	if delim != '{' && delim != '[' {
		return false
	}
	s.containers = append(s.containers, newJSONContainer(delim))
	return true
}

func (s *jsonAmbiguityScanner) consumeObjectKey(current *jsonContainer, token json.Token) bool {
	if delim, ok := token.(json.Delim); ok && delim == '}' {
		s.closeContainer()
		return true
	}

	key, ok := token.(string)
	if !ok {
		return false
	}
	folded := foldJSONMemberName(key)
	if _, exists := current.seen[folded]; exists || strings.ContainsRune(key, 0) {
		s.ambiguous = true
	} else {
		current.seen[folded] = struct{}{}
	}
	current.expectingKey = false
	return true
}

func (s *jsonAmbiguityScanner) consumeValueDelimiter(current *jsonContainer, delim json.Delim) bool {
	switch delim {
	case '{', '[':
		s.containers = append(s.containers, newJSONContainer(delim))
	case ']':
		if current.delim != '[' {
			return false
		}
		s.closeContainer()
	default:
		return false
	}
	return true
}

func (s *jsonAmbiguityScanner) closeContainer() {
	s.containers = s.containers[:len(s.containers)-1]
	if len(s.containers) == 0 {
		s.rootComplete = true
	}
}

func newJSONContainer(delim json.Delim) jsonContainer {
	container := jsonContainer{delim: delim}
	if delim == '{' {
		container.seen = make(map[string]struct{})
		container.expectingKey = true
	}
	return container
}

// foldJSONMemberName returns one stable representative for each Unicode simple
// case-folding equivalence class, matching strings.EqualFold semantics, except
// that U+0130 (İ) and U+0131 (ı) fold with 'i' and 'I'. Simple folding keeps
// them apart, but decoders that compare names through strings.ToLower or
// strings.ToUpper read "tenantİd" or "tenantıd" as "tenantid".
func foldJSONMemberName(name string) string {
	var folded strings.Builder
	folded.Grow(len(name))
	for _, r := range name {
		if r == '\u0130' || r == '\u0131' {
			r = 'i'
		}
		canonical := r
		for next := unicode.SimpleFold(r); next != r; next = unicode.SimpleFold(next) {
			if next < canonical {
				canonical = next
			}
		}
		folded.WriteRune(canonical)
	}
	return folded.String()
}

// maxExactNumberLiteral is the longest number literal exactFloat64 compares.
// A longer one is reported as inexact before it is parsed, because
// big.Rat.SetString is roughly quadratic in the literal's length and a request
// body can hold megabytes of digits (a single million-digit fraction cost
// seconds of CPU). Nothing that reads back unchanged needs to be that long:
// the shortest decimal of a float64 has at most 17 significant digits, and
// written out without an exponent it adds at most 308 zeros before the point
// (1.7976931348623157e308) or 323 after it (5e-324), under 350 bytes in all.
// 1 KiB leaves room for redundant zeros beyond that.
const maxExactNumberLiteral = 1024

// exactFloat64 reports whether the JSON number literal is numerically equal
// to the shortest decimal that encodes the float64 it parses to, which is what
// encoding/json writes for that float64. A literal outside float64 range, or
// longer than maxExactNumberLiteral, is not exact.
func exactFloat64(literal string) bool {
	if len(literal) > maxExactNumberLiteral {
		return false
	}
	f, err := strconv.ParseFloat(literal, 64)
	if err != nil {
		return false
	}
	if f == 0 {
		// Decided without big.Rat: a literal such as 1e-999999999 underflows to
		// zero, and its exponent would make an exact rational costly to build.
		// A zero float64 is exact only for a literal whose digits are all zero.
		mantissa := literal
		if i := strings.IndexAny(literal, "eE"); i >= 0 {
			mantissa = literal[:i]
		}
		return !strings.ContainsAny(mantissa, "123456789")
	}
	// A non-zero finite float64 and the length bound above keep the literal's
	// explicit exponent within about 1,350, so the rational is cheap to build.
	exact, ok := new(big.Rat).SetString(literal)
	if !ok {
		return false
	}
	shortest, ok := new(big.Rat).SetString(strconv.FormatFloat(f, 'g', -1, 64))
	return ok && exact.Cmp(shortest) == 0
}

// hasInexactJSONNumbers reports whether a JSON value holds a number that
// exactFloat64 rejects (see ArgumentsHaveInexactNumber). Syntax errors are left
// to the request parser, which has already admitted the value.
func hasInexactJSONNumbers(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		if number, ok := token.(json.Number); ok && !exactFloat64(string(number)) {
			return true
		}
	}
}
