// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

// Package instructions defines the configuration that sets the instructions
// an MCP endpoint returns to clients in its initialize and server/discover
// results. MCPServer, MCPRemoteProxy and VirtualMCPServer share it.
//
// +kubebuilder:object:generate=true
// +groupName=toolhive.stacklok.dev
// +versionName=instructions
package instructions

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
	"unicode/utf8"
)

// Mode says how the configured value combines with the instructions the
// server returns.
type Mode string

const (
	// ModeReplace returns the configured value in place of the server's
	// instructions.
	ModeReplace Mode = "replace"
	// ModeAppend returns the server's instructions, a blank line, and then the
	// configured value.
	ModeAppend Mode = "append"
	// ModePrepend returns the configured value, a blank line, and then the
	// server's instructions.
	ModePrepend Mode = "prepend"
)

// separator joins the configured value, the server's instructions and the
// forwarded ones.
const separator = "\n\n"

// asciiSpace is the white space dropped around a value and that a value may
// not consist of: tab, LF, FF, CR and space. It is what \s matches in the RE2
// syntax the Kubernetes API server checks the CRD's \S pattern with, so
// admission and Validate agree on which values are blank. Other white space,
// such as a no-break space, is kept as text.
const asciiSpace = "\t\n\f\r "

// MaxValueLength is the most characters a value may hold. The RunConfig
// ConfigMap holds the value twice, in the typed field and in the middleware
// parameters, and JSON encodes a character in at most six bytes, so both
// copies stay well under the 1 MiB a ConfigMap may hold.
const MaxValueLength = 65536

const (
	// DefaultForwardLength is the bound on the forwarded text when
	// Forward.MaxLength is not set.
	DefaultForwardLength = 16384
	// MaxForwardLength is the largest bound Forward.MaxLength may set.
	MaxForwardLength = 65536
)

// Config sets the instructions an MCP endpoint returns to clients in the
// result of a successful initialize or server/discover request. Clients
// commonly add server instructions to the model's context, so this is where
// an operator adds policy or usage guidance without changing the server.
//
// +kubebuilder:validation:XValidation:rule="has(self.value) || has(self.forward)",message="value is required unless forward is set (VirtualMCPServer only)"
// +kubebuilder:validation:XValidation:rule="!has(self.forward) || !has(self.mode) || self.mode != 'replace'",message="mode replace would drop the forwarded instructions; use append or prepend with forward"
// +gendoc
//
//nolint:lll // CEL validation rules exceed line length limit
type Config struct {
	// Mode says how value combines with the instructions the server returns.
	// replace returns value alone. append returns the server's instructions,
	// a blank line, and value. prepend returns value, a blank line, and the
	// server's instructions. When the server returns no instructions, every
	// mode returns value alone.
	// +kubebuilder:validation:Enum=replace;append;prepend
	// +kubebuilder:default=append
	// +optional
	Mode Mode `json:"mode,omitempty" yaml:"mode,omitempty"`

	// Value is the text that mode combines with the server's instructions.
	// Leading and trailing ASCII white space (tab, LF, FF, CR, space) is
	// dropped, and a value that is only such white space is rejected.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=65536
	// +kubebuilder:validation:Pattern=`\S`
	// +optional
	Value string `json:"value,omitempty" yaml:"value,omitempty"`

	// Forward adds the instructions of a VirtualMCPServer's backends to the
	// server's instructions, before mode combines them with value. An empty
	// object turns it on with the defaults, and value may then be left out. A
	// client receives the instructions of the backends it may use when it
	// connects, and keeps them until it reconnects. Only a VirtualMCPServer
	// supports it.
	// +optional
	Forward *Forward `json:"forward,omitempty" yaml:"forward,omitempty" swaggerignore:"true"`
}

// Forward makes a VirtualMCPServer add the instructions of its backends to its
// own. They reach the model's context as the backends wrote them, so use it
// only with backends you trust.
//
// +gendoc
type Forward struct {
	// MaxLength is the most characters the forwarded text may have, including
	// the line that names each backend. The instructions of a backend that do
	// not fit are left out whole, never cut.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65536
	// +kubebuilder:default=16384
	// +optional
	MaxLength int `json:"maxLength,omitempty" yaml:"maxLength,omitempty"`
}

// Validate reports whether the configuration can be applied. An empty Mode is
// valid and means ModeAppend. It mirrors the CEL rules and the bounds of the
// CRDs on purpose: a vMCP configuration file and a RunConfig pass no API server.
// A MaxLength of 0 is one that is not set.
func (c *Config) Validate() error {
	if c == nil {
		return fmt.Errorf("instructions configuration is required")
	}
	switch c.Mode {
	case "", ModeReplace, ModeAppend, ModePrepend:
	default:
		return fmt.Errorf("invalid instructions mode %q: must be one of %q, %q or %q",
			c.Mode, ModeReplace, ModeAppend, ModePrepend)
	}
	if c.Forward != nil {
		if c.Mode == ModeReplace {
			return fmt.Errorf("instructions mode %q cannot be combined with forward: it would drop the forwarded instructions",
				ModeReplace)
		}
		if n := c.Forward.MaxLength; n < 0 || n > MaxForwardLength {
			return fmt.Errorf("instructions forward maxLength %d must be between 1 and %d", n, MaxForwardLength)
		}
	}
	if c.Value == "" {
		if c.Forward == nil {
			return fmt.Errorf("instructions value must not be empty unless forward is set (Virtual MCP server only)")
		}
		return nil
	}
	if strings.Trim(c.Value, asciiSpace) == "" {
		return fmt.Errorf("instructions value must not be empty or only white space")
	}
	if n := utf8.RuneCountInString(c.Value); n > MaxValueLength {
		return fmt.Errorf("instructions value has %d characters, more than the %d allowed", n, MaxValueLength)
	}
	return nil
}

// Apply returns the instructions a client receives when the server returns
// server, which is empty when the server returns none. The value is used
// without its leading and trailing ASCII white space (see asciiSpace), so a
// file that ends in a newline or a YAML block adds no blank line.
func (c *Config) Apply(server string) string {
	value := strings.Trim(c.Value, asciiSpace)
	switch c.Mode {
	case ModeReplace:
		return value
	case ModePrepend:
		return Join(value, server)
	case ModeAppend:
		return Join(server, value)
	}
	// An empty Mode means ModeAppend.
	return Join(server, value)
}

// Join returns first, a blank line, and second, or the one that is not empty.
func Join(first, second string) string {
	if first == "" || second == "" {
		return first + second
	}
	return first + separator + second
}

// Text returns the instructions in byBackend, which maps the name of a backend
// to the instructions it sent, as the one text a client receives: for each
// backend, in the order of their names, a line with the name in brackets and
// then its instructions, with a blank line between two backends. A backend
// whose instructions are blank adds nothing.
//
// A backend whose instructions would make the text longer than MaxLength is
// left out whole, since half an instruction can say the opposite, and leftOut
// names it. A later backend that still fits is kept.
func (f *Forward) Text(byBackend map[string]string) (text string, leftOut []string) {
	free := cmp.Or(f.MaxLength, DefaultForwardLength)
	for _, name := range slices.Sorted(maps.Keys(byBackend)) {
		body := strings.Trim(byBackend[name], asciiSpace)
		if body == "" {
			continue
		}
		block := "[" + name + "]\n" + body
		size := utf8.RuneCountInString(block)
		if text != "" {
			size += len(separator)
		}
		if size > free {
			leftOut = append(leftOut, name)
			continue
		}
		free -= size
		text = Join(text, block)
	}
	return text, leftOut
}
