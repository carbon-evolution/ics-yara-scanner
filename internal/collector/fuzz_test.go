// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Fuzz targets for the collector's untrusted inputs: rule files cloned from
// public repositories and the sources.yml catalog. The seeds below (plus
// testdata/fuzz/) run as ordinary tests under `go test ./...`; CI also runs
// each target briefly with -fuzz.

var ruleNameRe = regexp.MustCompile(`^[A-Za-z_]\w*$`)

func FuzzSplitRules(f *testing.F) {
	for _, s := range []string{
		"import \"pe\"\nrule Alpha {\n    strings: $a = \"x\"\n    condition: $a\n}\nrule Beta { condition: true }\n",
		"rule Log4j { strings: $a = \"${jndi:\" condition: $a }\nrule B { condition: true }",
		"rule A { strings: $a = \"}\" condition: $a }",
		"rule A { strings: $a = \"\\\"}\" condition: $a }",
		"rule R { strings: $r = /a\\{2/ nocase condition: $r }",
		"rule M { condition: pe.sections[0].name matches /\\}/ }",
		"rule H { strings: $h = { 4D 5A [2-4] ?? } condition: $h }",
		"/*\nrule Old { condition: true }\n*/\nrule New { condition: true }",
		"// rule Commented {\nrule Live { condition: true } // trailing }",
		"private global rule P : tag1 tag2 { meta: d = \"{{\" condition: true }",
		"rule Div { condition: filesize / 2 > 10 }",
		"rule Unterminated { strings: $a = \"{\n condition: true }",
		"rule Ok { condition: true }\nrule Truncated { condition: true",
		"import \"math\"\nimport \"math\"\nrule X { condition: math.entropy(0, filesize) > 7 }",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, src string) {
		// On error, any rules returned are the complete ones before a
		// truncated trailing rule, so they must satisfy the same checks.
		rules, err := SplitRules(src)
		if err == nil && len(rules) == 0 {
			t.Fatal("nil error but no rules")
		}
		for _, r := range rules {
			if !ruleNameRe.MatchString(r.Name) {
				t.Fatalf("bad rule name %q", r.Name)
			}
			if !strings.HasSuffix(r.Body, "}") {
				t.Fatalf("rule %s: body not closed by '}': %q", r.Name, r.Body)
			}
			if len(r.Hash()) != 64 {
				t.Fatalf("rule %s: bad hash", r.Name)
			}
			// Splitting is idempotent: a split-out body is exactly one rule.
			again, err := SplitRules(r.Body)
			if err != nil {
				t.Fatalf("rule %s: re-split failed: %v\nbody: %q", r.Name, err, r.Body)
			}
			if len(again) != 1 || again[0] != r {
				t.Fatalf("rule %s: re-split not idempotent:\nbody:  %q\nagain: %+v", r.Name, r.Body, again)
			}
		}
	})
}

func FuzzMatchGlob(f *testing.F) {
	for _, s := range [][2]string{
		{"malware/**/*.yar", "malware/foo/bar.yar"},
		{"malware/**/*.yar", "utils/domain.yar"},
		{"**/*.yara", "deep/dir/x.yara"},
		{"rules/**", "rules/x.yar"},
		{"**", "x"},
		{"a/**/b/*.yar", "a/x/y/b/z.yar"},
		{"**/**/*.yar", "a/b.yar"},
		{"[", "["},
		{"plain.yar", "plain.yar"},
	} {
		f.Add(s[0], s[1])
	}
	f.Fuzz(func(t *testing.T, pattern, name string) {
		got := matchGlob(pattern, name)
		// Without metacharacters a pattern is a literal path.
		if !strings.ContainsAny(pattern, `*?[\`) && got != (pattern == name) {
			t.Fatalf("literal %q vs %q: got %v", pattern, name, got)
		}
		// "**/<literal>" matches any path whose last segment is that literal.
		if !strings.ContainsAny(name, `*?[\`) && !strings.Contains(name, "/") && name != "" {
			if !matchGlob("**/"+name, "x/y/"+name) || !matchGlob("**/"+name, name) {
				t.Fatalf("**/%q should match at any depth", name)
			}
		}
	})
}

func FuzzParseSources(f *testing.F) {
	for _, s := range []string{
		"sources:\n  - name: signature-base\n    kind: git\n    url: https://github.com/Neo23x0/signature-base.git\n    paths: [\"yara/**/*.yar\"]\n    license: DRL-1.1\n    enabled: true\n",
		"sources:\n  - name: x\n    kind: http\n    url: https://example.org/r.yar\n    enabled: false\n",
		"sources:\n  - name: ..\n    kind: git\n    url: u\n    enabled: true\n",
		"sources:\n  - name: ../../etc\n    kind: git\n    url: u\n",
		"sources:\n  - name: a\n    kind: git\n  - name: a\n    kind: git\n",
		"sources:\n  - name: \"\"\n    kind: ftp\n",
		"sources:\n  - name: a\n    kind: git\n    url: --upload-pack=touch /tmp/x\n",
		"sources:\n  - name: a\n    kind: git\n    url: file:///etc\n",
		"sources:\n  - name: a\n    kind: http\n    url: https://u:p@example.org/x.yar\n",
		"sources:\n  - name: a\n    kind: git\n    url: \"https://example.org/a\\tb\"\n",
		"sources:\n  - name: a\n    kind: git\n    url: https://example.org/a.git\n    ref: v1.0\n",
		"sources:\n  - name: a\n    kind: git\n    url: https://example.org/a.git\n    ref: --upload-pack=x\n",
		"sources: [",
		"",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		srcs, err := ParseSources(b)
		if err != nil {
			return
		}
		root := filepath.Join("work", "cache")
		seen := map[string]bool{}
		for _, s := range srcs {
			dir := filepath.Join(root, s.Name)
			if filepath.Dir(dir) != root || filepath.Base(dir) != s.Name {
				t.Fatalf("source name %q escapes its root: %s", s.Name, dir)
			}
			if seen[s.Name] {
				t.Fatalf("duplicate source name %q accepted", s.Name)
			}
			seen[s.Name] = true
			if s.Kind != "git" && s.Kind != "http" {
				t.Fatalf("source %q: kind %q accepted", s.Name, s.Kind)
			}
			if s.Enabled && s.URL == "" {
				t.Fatalf("enabled source %q without url accepted", s.Name)
			}
			// A pinned ref is git-only and can never be read as an option.
			if s.Ref != "" && (s.Kind != "git" || strings.HasPrefix(s.Ref, "-") || strings.Contains(s.Ref, "..") || !ValidRef(s.Ref)) {
				t.Fatalf("source %q: unsafe ref %q accepted", s.Name, s.Ref)
			}
			if s.URL == "" {
				continue
			}
			// Accepted urls are https with a host, carry no credentials and
			// can never be read as a git option.
			if strings.HasPrefix(s.URL, "-") {
				t.Fatalf("source %q: url starting with '-' accepted: %q", s.Name, s.URL)
			}
			u, err := url.Parse(s.URL)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
				t.Fatalf("source %q: non-https or hostless url accepted: %q", s.Name, s.URL)
			}
			if strings.IndexFunc(s.URL, func(r rune) bool { return r <= ' ' || r >= 0x7f }) >= 0 {
				t.Fatalf("source %q: url with space/control/non-ASCII accepted: %q", s.Name, s.URL)
			}
			args := gitCloneArgs(s.URL, filepath.Join(root, s.Name))
			if args[len(args)-3] != "--" {
				t.Fatalf("git clone args lack -- before url: %q", args)
			}
		}
	})
}
