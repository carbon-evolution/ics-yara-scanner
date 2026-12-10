// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package sanitize

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func TestCSVCell(t *testing.T) {
	cases := map[string]string{
		`=HYPERLINK("http://evil","x")`: `'=HYPERLINK("http://evil","x")`,
		"+cmd|' /C calc'!A0":            "'+cmd|' /C calc'!A0",
		"-2+3":                          "'-2+3",
		"@SUM(A1:A2)":                   "'@SUM(A1:A2)",
		"\t=1":                          "'\t=1",
		"\r=1":                          "'\r=1",
		"/evidence/ews/a=b.dll":         "/evidence/ews/a=b.dll",
		"plain":                         "plain",
		"":                              "",
		"'already":                      "'already",
	}
	for in, want := range cases {
		if got := CSVCell(in); got != want {
			t.Errorf("CSVCell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTerminal(t *testing.T) {
	cases := map[string]string{
		"/ews/proj/main.s7p":           "/ews/proj/main.s7p",
		"/ews/Überwachung/日本.bin":      "/ews/Überwachung/日本.bin",
		"a\x1b[2J\x1b[31mb":            `a\x1b[2J\x1b[31mb`,
		"x\nMATCH  Fake   /etc/passwd": `x\x0aMATCH  Fake   /etc/passwd`,
		"x\ry":                         `x\x0dy`,
		"del\x7f":                      `del\x7f`,
		"c1\u009b31m":                  `c1\u009b31m`,
		"evil\u202Egnp.exe":            `evil\u202egnp.exe`,
		"iso\u2066x\u2069":             `iso\u2066x\u2069`,
		"bad\xffutf8":                  `bad\xffutf8`,
		"tab\there":                    `tab\x09here`,
	}
	for in, want := range cases {
		if got := Terminal(in); got != want {
			t.Errorf("Terminal(%q) = %q, want %q", in, got, want)
		}
	}
}

func FuzzSanitize(f *testing.F) {
	for _, s := range []string{"", "=1", "-x", "a\x1bb", "‮", "\xff", "ok/path", "\t\r\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c := CSVCell(s)
		if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
			t.Fatalf("CSVCell(%q) = %q still starts with a formula trigger", s, c)
		}
		if c != s && c != "'"+s {
			t.Fatalf("CSVCell(%q) = %q changed more than a leading quote", s, c)
		}
		out := Terminal(s)
		if !utf8.ValidString(out) {
			t.Fatalf("Terminal(%q) = %q is not valid UTF-8", s, out)
		}
		for _, r := range out {
			if unicode.IsControl(r) || isBidi(r) {
				t.Fatalf("Terminal(%q) = %q keeps %U", s, out, r)
			}
		}
		if !needsEscape(s) && out != s {
			t.Fatalf("Terminal changed safe input %q to %q", s, out)
		}
	})
}
