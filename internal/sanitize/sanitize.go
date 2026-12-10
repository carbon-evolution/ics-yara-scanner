// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package sanitize makes attacker-controlled text (file names from a scanned
// target, paths from an upstream repository) safe to put in a CSV report or
// print to a terminal (issue #26).
package sanitize

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// CSVCell neutralises a value that a spreadsheet would run as a formula
// (CWE-1236). Following the OWASP CSV injection guidance, a cell beginning
// with '=', '+', '-', '@', tab or carriage return is prefixed with a single
// quote so it is shown as text. Quoting of commas, quotes and newlines is
// left to encoding/csv. Other values are returned unchanged.
func CSVCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

// Terminal escapes characters that could change what a terminal shows
// (CWE-150): C0 and C1 control characters including ESC, CR, LF and DEL,
// Unicode bidirectional overrides and isolates (as used in "Trojan Source"),
// and invalid UTF-8. Each is written as a Go-style \xNN or \uNNNN escape, so
// one input line stays one output line and cannot forge or hide output.
// Printable text, including non-ASCII letters, is unchanged.
func Terminal(s string) string {
	if !needsEscape(s) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r < 0x80 && unicode.IsControl(r):
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || isBidi(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

func needsEscape(s string) bool {
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size <= 1) || unicode.IsControl(r) || isBidi(r) {
			return true
		}
		i += size
	}
	return false
}

// isBidi reports Unicode bidirectional formatting characters: LRM/RLM/ALM,
// embeddings and overrides (U+202A-U+202E) and isolates (U+2066-U+2069).
func isBidi(r rune) bool {
	switch {
	case r == 0x200E, r == 0x200F, r == 0x061C:
		return true
	case r >= 0x202A && r <= 0x202E:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	}
	return false
}
