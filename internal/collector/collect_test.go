// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Issue #23: a cloned upstream repo is untrusted; a symlink in it must not
// make the collector read files outside the clone.
func TestSelectFilesSkipsSymlinks(t *testing.T) {
	base := t.TempDir()
	outside := filepath.Join(base, "outside")
	repo := filepath.Join(base, "repo")
	for _, d := range []string{outside, filepath.Join(repo, "yara"), filepath.Join(outside, "dir")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	secret := filepath.Join(outside, "secret.yar")
	write(secret, "rule Secret { condition: true }")
	write(filepath.Join(outside, "dir", "inner.yar"), "rule Inner { condition: true }")
	normal := filepath.Join(repo, "yara", "normal.yar")
	write(normal, "rule Normal { condition: true }")
	link := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(repo, name)); err != nil {
			t.Skipf("symlinks unsupported: %v", err)
		}
	}
	link(secret, "yara/evil.yar")                         // absolute file link out
	link("../../outside/secret.yar", "yara/rel_evil.yar") // relative file link out
	link(filepath.Join(outside, "dir"), "yara/linkdir")   // directory link out
	link(filepath.Join(outside, "dir"), "linkdir.yar")    // directory link whose name matches
	link("normal.yar", "yara/inside_link.yar")            // even in-repo links are skipped

	files, skipped, err := selectFiles(repo, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0] != normal {
		t.Fatalf("selected %q, want only %q", files, normal)
	}
	sort.Strings(skipped)
	want := []string{"linkdir.yar: symlink", "yara/evil.yar: symlink", "yara/inside_link.yar: symlink", "yara/rel_evil.yar: symlink"}
	if strings.Join(skipped, "|") != strings.Join(want, "|") {
		t.Fatalf("skipped = %q, want %q", skipped, want)
	}

	// "dir/**" style patterns must not reach through the linked directory.
	files, _, err = selectFiles(repo, []string{"yara/**"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.Contains(f, "inner.yar") || f != normal {
			t.Fatalf("yara/** selected %q", f)
		}
	}
}

// The clone root itself may sit behind a symlink (e.g. /tmp -> /private/tmp
// on macOS); files inside it are still selected.
func TestSelectFilesThroughSymlinkedRoot(t *testing.T) {
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "a.yar"), []byte("rule A { condition: true }"), 0o644); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "alias")
	if err := os.Symlink(repo, alias); err != nil {
		t.Skipf("symlinks unsupported: %v", err)
	}
	files, skipped, err := selectFiles(alias, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || len(skipped) != 0 {
		t.Fatalf("files=%q skipped=%q", files, skipped)
	}
}

func TestInsideRoot(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(base, "root")
	os.MkdirAll(filepath.Join(root, "..x"), 0o755)
	os.MkdirAll(filepath.Join(base, "rootsibling"), 0o755)
	in := filepath.Join(root, "..x", "f")
	out := filepath.Join(base, "rootsibling", "f")
	os.WriteFile(in, nil, 0o644)
	os.WriteFile(out, nil, 0o644)
	if !insideRoot(root, in) {
		t.Errorf("%s should be inside %s", in, root)
	}
	if insideRoot(root, out) {
		t.Errorf("%s should be outside %s", out, root)
	}
	if insideRoot(root, filepath.Join(root, "missing")) {
		t.Error("missing file treated as inside")
	}
}
