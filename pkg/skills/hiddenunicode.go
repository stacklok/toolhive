// SPDX-FileCopyrightText: Copyright 2026 Stacklok, Inc.
// SPDX-License-Identifier: Apache-2.0

package skills

import (
	"fmt"
	"unicode/utf8"
)

// hiddenUnicodeClasses lists the character classes reported by
// checkHiddenUnicode, in the order they are reported.
//
// U+200C (ZWNJ) and U+200D (ZWJ) are left out on purpose: emoji sequences and
// several scripts, such as Persian and many Indic ones, need them.
var hiddenUnicodeClasses = []struct {
	name     string
	contains func(r rune) bool
}{
	{"Unicode tag characters", func(r rune) bool { return r >= 0xE0000 && r <= 0xE007F }},
	{"bidirectional control characters", func(r rune) bool {
		// Marks, embeddings and overrides, isolates. See CVE-2021-42574.
		return r == 0x200E || r == 0x200F || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069)
	}},
	{"zero-width characters", func(r rune) bool { return r == 0x200B || r == 0x2060 || r == 0xFEFF }},
	{"invisible math operators", func(r rune) bool { return r >= 0x2061 && r <= 0x2064 }},
}

// checkHiddenUnicode reports characters in SKILL.md that are not displayed, or
// that reorder the displayed text, and so can hide instructions from a
// reviewer. They are valid Unicode with legitimate uses, so they are warnings.
// Each class yields at most one finding, located at its first occurrence.
func checkHiddenUnicode(content []byte) []Finding {
	type occurrence struct {
		count, line, offset int
		first               rune
	}
	found := make([]occurrence, len(hiddenUnicodeClasses))
	line := 1
	for offset, r := range string(content) {
		if r == '\n' {
			line++
		}
		// A byte order mark at the start of the file only marks the encoding.
		if r < utf8.RuneSelf || (r == 0xFEFF && offset == 0) {
			continue
		}
		for i, class := range hiddenUnicodeClasses {
			if !class.contains(r) {
				continue
			}
			if found[i].count == 0 {
				found[i] = occurrence{line: line, offset: offset, first: r}
			}
			found[i].count++
			break
		}
	}

	var findings []Finding
	for i, o := range found {
		if o.count == 0 {
			continue
		}
		findings = append(findings, Finding{
			Severity: SeverityWarning,
			Rule:     RuleHiddenUnicode,
			File:     SkillMDFile,
			Line:     o.line,
			Message: fmt.Sprintf("SKILL.md contains %s (count: %d, first: %U at line %d, byte offset %d), "+
				"which can hide instructions from a reviewer",
				hiddenUnicodeClasses[i].name, o.count, o.first, o.line, o.offset),
		})
	}
	return findings
}
