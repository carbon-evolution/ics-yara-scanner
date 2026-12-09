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
		"dot-dot name":   "sources:\n  - {name: \"..\", kind: git, url: u}\n",
		"path name":      "sources:\n  - {name: \"../../x\", kind: git, url: u}\n",
		"slash name":     "sources:\n  - {name: \"a/b\", kind: git, url: u}\n",
		"empty name":     "sources:\n  - {name: \"\", kind: git, url: u}\n",
		"duplicate name": "sources:\n  - {name: a, kind: git, url: u}\n  - {name: a, kind: http, url: v}\n",
		"unknown kind":   "sources:\n  - {name: a, kind: ftp, url: u}\n",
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
