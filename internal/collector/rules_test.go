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
		// issue #14: "**" without a trailing slash used to panic.
		{"rules/**", "rules/a/b.yar", true},
		{"rules/**", "other/b.yar", false},
		{"**", "any/thing.yar", true},
		// "**" spans whole segments in the middle of a pattern.
		{"a/**/b/*.yar", "a/x/y/b/z.yar", true},
		{"a/**/b/*.yar", "a/b/z.yar", true},
		{"a/**/b/*.yar", "a/x/c/z.yar", false},
	}
	for _, c := range cases {
		if got := matchGlob(c.pattern, c.name); got != c.want {
			t.Errorf("matchGlob(%q,%q)=%v want %v", c.pattern, c.name, got, c.want)
		}
	}
}

// Braces inside strings, regexes and comments must not affect rule bounds
// (issue #15: these used to drop or truncate whole files).
func TestSplitRulesIgnoresBracesInLiterals(t *testing.T) {
	cases := []struct {
		name, src string
		want      []string // rule names, in order
		wantTail  string   // expected end of the first body
	}{
		{"log4shell string", "rule Log4j { strings: $a = \"${jndi:\" condition: $a }\nrule B { condition: true }", []string{"Log4j", "B"}, "condition: $a }"},
		{"close brace in string", `rule A { strings: $a = "}" condition: $a }`, []string{"A"}, "condition: $a }"},
		{"escaped quote then brace", `rule A { strings: $a = "\"}" condition: $a }`, []string{"A"}, "condition: $a }"},
		{"escaped brace in regex", `rule R { strings: $r = /a\{2/ nocase condition: $r }`, []string{"R"}, "condition: $r }"},
		{"brace in matches regex", `rule M { condition: "x" matches /\}/ }`, []string{"M"}, `/\}/ }`},
		{"braces in comments", "rule C { // }\n /* { */ condition: true }", []string{"C"}, "condition: true }"},
		{"hex string", `rule H { strings: $h = { 4D 5A [2-4] ?? } condition: $h }`, []string{"H"}, "condition: $h }"},
		{"division is not a regex", `rule D { condition: filesize / 2 > 10 }`, []string{"D"}, "> 10 }"},
		{"commented-out rule skipped", "/*\nrule Old { condition: true }\n*/\nrule New { condition: true }", []string{"New"}, "condition: true }"},
		{"line-commented header skipped", "// rule Old {\nrule Live { condition: true }", []string{"Live"}, "condition: true }"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rules, err := SplitRules(c.src)
			if err != nil {
				t.Fatalf("split: %v", err)
			}
			var got []string
			for _, r := range rules {
				got = append(got, r.Name)
			}
			if strings.Join(got, ",") != strings.Join(c.want, ",") {
				t.Fatalf("rules = %v, want %v", got, c.want)
			}
			if !strings.HasSuffix(rules[0].Body, c.wantTail) {
				t.Fatalf("body %q should end with %q", rules[0].Body, c.wantTail)
			}
		})
	}
}

func TestSplitRulesImports(t *testing.T) {
	src := "import \"pe\"\nimport \"pe\"\n/*\nimport \"cuckoo\"\n*/\nrule A { condition: true }"
	rules, err := SplitRules(src)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if want := "import \"pe\"\nrule A { condition: true }"; rules[0].Body != want {
		t.Fatalf("body = %q, want %q", rules[0].Body, want)
	}
}

// A truncated last rule (seen upstream in ics-cert-v2.yara) must not take the
// complete rules before it down with it.
func TestSplitRulesKeepsRulesBeforeTruncatedOne(t *testing.T) {
	rules, err := SplitRules("rule A { condition: true }\nrule B { condition: true }\nrule Cut { condition: true")
	if err == nil || !strings.Contains(err.Error(), "Cut") {
		t.Fatalf("want an error naming the truncated rule, got %v", err)
	}
	if len(rules) != 2 || rules[0].Name != "A" || rules[1].Name != "B" {
		t.Fatalf("want rules A and B, got %+v", rules)
	}
}
