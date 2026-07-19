// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"strings"
	"testing"
)

func TestSplitRules(t *testing.T) {
	src := `
import "pe"
rule Alpha {
    strings: $a = "x"
    condition: $a
}
rule Beta { condition: true }
`
	rules, err := SplitRules(src)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("want 2 rules got %d: %+v", len(rules), rules)
	}
	if rules[0].Name != "Alpha" || rules[1].Name != "Beta" {
		t.Fatalf("names: %s %s", rules[0].Name, rules[1].Name)
	}
	if !strings.Contains(rules[0].Body, `import "pe"`) {
		t.Fatalf("import not prepended: %s", rules[0].Body)
	}
}

func TestNormalizedHashStableAcrossWhitespace(t *testing.T) {
	a, _ := SplitRules("rule R {\n condition: true\n}")
	b, _ := SplitRules("rule R {   condition:   true }")
	if a[0].Hash() != b[0].Hash() {
		t.Fatalf("hash should ignore whitespace: %s vs %s", a[0].Hash(), b[0].Hash())
	}
}

func TestMatchGlobRespectsPrefix(t *testing.T) {
	cases := []struct {
		pattern, name string
		want          bool
	}{
		{"malware/**/*.yar", "malware/foo/bar.yar", true},
		{"malware/**/*.yar", "utils/domain.yar", false}, // prefix guards this
		{"**/*.yara", "deep/dir/x.yara", true},
		{"**/*.yar", "x.yara", false},
		{"yara/**/*.yar", "yara/apt.yar", true},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.name); got != c.want {
			t.Errorf("matchGlob(%q,%q)=%v want %v", c.pattern, c.name, got, c.want)
		}
	}
}
