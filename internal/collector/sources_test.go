// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestShippedSourcesLoad(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	srcs, err := LoadSources(filepath.Join(filepath.Dir(file), "..", "..", "sources.yml"))
	if err != nil {
		t.Fatalf("shipped sources.yml must load: %v", err)
	}
	if len(Enabled(srcs)) == 0 {
		t.Fatal("no enabled sources")
	}
}

// Issue #16: names become cache/<name>, where Fetch runs git reset --hard.
func TestParseSourcesRejectsUnsafeEntries(t *testing.T) {
	cases := map[string]string{
		"dot-dot name":   "sources:\n  - {name: \"..\", kind: git, url: https://example.org/u.git}\n",
		"path name":      "sources:\n  - {name: \"../../x\", kind: git, url: https://example.org/u.git}\n",
		"slash name":     "sources:\n  - {name: \"a/b\", kind: git, url: https://example.org/u.git}\n",
		"empty name":     "sources:\n  - {name: \"\", kind: git, url: https://example.org/u.git}\n",
		"duplicate name": "sources:\n  - {name: a, kind: git, url: https://example.org/u.git}\n  - {name: a, kind: http, url: https://example.org/v.yar}\n",
		"unknown kind":   "sources:\n  - {name: a, kind: ftp, url: https://example.org/u.git}\n",
		"enabled no url": "sources:\n  - {name: a, kind: git, enabled: true}\n",
	}
	for name, y := range cases {
		if _, err := ParseSources([]byte(y)); err == nil {
			t.Errorf("%s: expected an error for %q", name, strings.TrimSpace(y))
		}
	}
	ok := "sources:\n  - {name: my-src_1.v2, kind: http, url: https://example.org/r.yar, enabled: true}\n  - {name: off, kind: git}\n"
	if _, err := ParseSources([]byte(ok)); err != nil {
		t.Fatalf("valid catalog rejected: %v", err)
	}
}

// Issue #24: urls reach git and the HTTP client, so only plain https is accepted.
func TestValidateURL(t *testing.T) {
	good := []string{
		"https://github.com/Neo23x0/signature-base.git",
		"https://example.org/r.yar",
		"https://example.org:8443/a/b.yara?x=1",
	}
	for _, u := range good {
		if err := ValidateURL(u); err != nil {
			t.Errorf("%q rejected: %v", u, err)
		}
	}
	bad := map[string]string{
		"empty":           "",
		"leading dash":    "--upload-pack=touch /tmp/pwned",
		"dash option":     "-c",
		"http":            "http://example.org/r.git",
		"file":            "file:///etc/passwd",
		"ssh":             "ssh://git@github.com/x/y.git",
		"scp style":       "git@github.com:x/y.git",
		"ext transport":   "ext::sh -c touch% /tmp/pwned",
		"relative path":   "../other-repo",
		"no host":         "https:///path",
		"opaque":          "https:example.org/x",
		"credentials":     "https://user:pass@example.org/x.git",
		"user only":       "https://token@example.org/x.git",
		"space":           "https://example.org/a b",
		"tab":             "https://example.org/a\tb",
		"newline":         "https://example.org/a\n--upload-pack=x",
		"nul":             "https://example.org/a\x00",
		"non-ascii":       "https://exämple.org/x",
		"upper scheme":    "HTTPS://example.org/x",
		"dash host":       "https://-oProxyCommand=x/y",
		"backslash host":  "https:\\\\example.org",
		"scheme-relative": "//example.org/x",
	}
	for name, u := range bad {
		if err := ValidateURL(u); err == nil {
			t.Errorf("%s: %q accepted", name, u)
		}
	}
}

func TestParseSourcesRejectsBadURL(t *testing.T) {
	for _, u := range []string{`"-u"`, `"file:///etc"`, `"http://example.org/x.git"`, `"https://a@b.org/x"`} {
		y := "sources:\n  - {name: a, kind: git, url: " + u + "}\n"
		if _, err := ParseSources([]byte(y)); err == nil {
			t.Errorf("url %s accepted", u)
		}
		// Disabled sources are validated too: enabling one later must not
		// be the first time its url is checked.
		y = "sources:\n  - {name: a, kind: git, enabled: false, url: " + u + "}\n"
		if _, err := ParseSources([]byte(y)); err == nil {
			t.Errorf("disabled source url %s accepted", u)
		}
	}
}
