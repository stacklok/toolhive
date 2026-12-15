// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package yamlutil provides YAML decoding helpers shared across ToolHive.
package yamlutil

import (
	"fmt"

	"go.yaml.in/yaml/v3"
)

// Parse parses YAML data into a node tree and rejects duplicate mapping keys
// in linear time, using the same rule as yaml.Unmarshal (same node kind and
// value). It returns nil for an empty document.
//
// yaml.Unmarshal into a Go value checks mapping keys for duplicates pairwise
// and formats an error for every duplicate pair, so a document of repeated
// keys costs quadratic time and memory (minutes for 64KB). Parsing into a
// yaml.Node skips that check.
//
// Parse does not limit the number of keys in a mapping. Decoding the returned
// node into a Go value compares every pair of keys in each mapping it visits,
// which is quadratic in the number of distinct keys, so read the values you
// need from the node tree, or use Unmarshal, which caps keys per mapping.
func Parse(data []byte) (*yaml.Node, error) {
	return parse(data, 0, false)
}

// MaxMappingKeys is the largest number of keys Unmarshal accepts in a single
// mapping. The yaml decoder compares every pair of keys in a mapping, so this
// bounds decoding to about MaxMappingKeys comparisons per key. Real documents
// stay far below it: the largest mapping in the MCP Registry OpenAPI spec has
// 30 keys, and large public OpenAPI specs have around a thousand paths.
const MaxMappingKeys = 4096

// Unmarshal decodes YAML data into out like yaml.Unmarshal, with three extra
// checks done in linear time before decoding: duplicate mapping keys are
// rejected (the same rule yaml.Unmarshal applies), and so is any mapping with
// more than MaxMappingKeys keys or with a key that is a sequence or mapping.
//
// A sequence or mapping cannot be a Go map key, so such a document never
// decodes, but the decoder only finds that out after building the key's value,
// then formats that whole value, with every alias in it expanded, into its
// error message. Rejecting these keys up front keeps the error short.
//
// Together the checks bound the cost of mapping keys, but not of aliases:
// decoding writes out the anchored value for every alias, so a caller decoding
// untrusted input should also bound the expanded size with CheckExpandedSize.
func Unmarshal(data []byte, out any) error {
	doc, err := parse(data, MaxMappingKeys, true)
	if err != nil || doc == nil {
		return err
	}
	return doc.Decode(out)
}

// parse parses data into a node tree and checks it with checkMappings.
// It returns nil for an empty document.
func parse(data []byte, maxKeys int, scalarKeys bool) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Kind == 0 {
		return nil, nil
	}
	if err := checkMappings(&doc, maxKeys, scalarKeys); err != nil {
		return nil, err
	}
	return &doc, nil
}

// checkMappings rejects any mapping in the tree that defines the same key
// twice, matching the yaml package's own rule (same node kind and value), in
// linear time. If maxKeys is positive, it also rejects any mapping with more
// than maxKeys keys, and if scalarKeys is set, any key that is not a scalar
// or an alias to one. Alias nodes are not followed: the node they point to is
// checked where it is defined, and following aliases would revisit shared
// subtrees.
func checkMappings(n *yaml.Node, maxKeys int, scalarKeys bool) error {
	if n.Kind == yaml.MappingNode {
		if maxKeys > 0 && len(n.Content)/2 > maxKeys {
			return fmt.Errorf("line %d: mapping has more than %d keys", n.Line, maxKeys)
		}
		type mapKey struct {
			kind  yaml.Kind
			value string
		}
		seen := make(map[mapKey]int, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i]
			if scalarKeys && resolve(k).Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: mapping key is not a scalar", k.Line)
			}
			mk := mapKey{kind: k.Kind, value: k.Value}
			if line, ok := seen[mk]; ok {
				return fmt.Errorf("line %d: mapping key %q already defined at line %d", k.Line, k.Value, line)
			}
			seen[mk] = k.Line
		}
	}
	if n.Kind == yaml.AliasNode {
		return nil
	}
	for _, c := range n.Content {
		if err := checkMappings(c, maxKeys, scalarKeys); err != nil {
			return err
		}
	}
	return nil
}

// CheckExpandedSize parses data and returns an error if the document, with
// every alias expanded into a copy of the node it refers to, would weigh more
// than limit. A node weighs one plus the length of its value, so the weight
// bounds both the number of nodes and the bytes of scalar text that a decoder
// produces when it builds a Go value from the document.
//
// Decoders that build a Go value, such as sigs.k8s.io/yaml, write out a full
// copy of the anchored node for every alias. The yaml packages' own alias
// checks count nodes, not bytes, so a 100 KiB document of aliases to one large
// anchored string passes them and expands to hundreds of megabytes. This check
// runs on the node tree, which keeps aliases as references, and takes time
// linear in the size of the document. Merge keys ("<<: *a") are aliases and
// are counted the same way.
func CheckExpandedSize(data []byte, limit int) error {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return err
	}
	w := expandedWeigher{limit: limit, memo: map[*yaml.Node]int{}}
	_, err := w.weigh(&doc)
	return err
}

// inProgress marks a node in expandedWeigher.memo whose weight is still being
// computed. Reaching it again through an alias means the alias refers to one of
// its own ancestors.
const inProgress = -1

type expandedWeigher struct {
	limit int
	// memo holds the weight of every node visited, so an alias costs a map
	// lookup however large the node it refers to is.
	memo map[*yaml.Node]int
}

// weigh returns the expanded weight of n. It stops with an error as soon as
// the weight passes the limit, so no sum grows past twice the limit.
func (w *expandedWeigher) weigh(n *yaml.Node) (int, error) {
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return 0, fmt.Errorf("line %d: alias has no anchor", n.Line)
		}
		n = n.Alias
	}
	if weight, ok := w.memo[n]; ok {
		if weight == inProgress {
			return 0, fmt.Errorf("line %d: anchor %q contains an alias to itself", n.Line, n.Anchor)
		}
		return weight, nil
	}
	w.memo[n] = inProgress
	weight := 1 + len(n.Value)
	for _, c := range n.Content {
		if weight > w.limit {
			break
		}
		cw, err := w.weigh(c)
		if err != nil {
			return 0, err
		}
		weight += cw
	}
	if weight > w.limit {
		return 0, fmt.Errorf("document is larger than %d bytes with its aliases expanded", w.limit)
	}
	w.memo[n] = weight
	return weight, nil
}

// MappingValue returns the value stored under key in the mapping n, or nil
// if n is not a mapping or has no such key. A document node is looked
// through to its root, and alias nodes (for n and for the returned value)
// are resolved. Merge keys ("<<") are not expanded.
func MappingValue(n *yaml.Node, key string) *yaml.Node {
	n = resolve(n)
	if n != nil && n.Kind == yaml.DocumentNode && len(n.Content) == 1 {
		n = resolve(n.Content[0])
	}
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind == yaml.ScalarNode && k.Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

func resolve(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}
