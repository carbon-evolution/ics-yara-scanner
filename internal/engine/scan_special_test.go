// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

//go:build unix

package engine

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// scanWithin fails the test instead of hanging when a scan blocks.
func scanWithin(t *testing.T, root string) ([]Finding, Stats, error) {
	t.Helper()
	rules, _, _, err := CompileDir(testRulesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	type result struct {
		f   []Finding
		s   Stats
		err error
	}
	done := make(chan result, 1)
	go func() {
		f, s, err := ScanTree(rules, root, Options{})
		done <- result{f, s, err}
	}()
	select {
	case r := <-done:
		return r.f, r.s, r.err
	case <-time.After(5 * time.Second):
		t.Fatal("scan blocked")
		return nil, Stats{}, nil
	}
}

// Issue #40: a symlink given as the target is followed, and findings keep
// the path the user typed.
func TestScanTreeFollowsSymlinkedRoot(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	os.MkdirAll(filepath.Join(real, "sub"), 0o755)
	os.WriteFile(filepath.Join(real, "sub", "hit.bin"), []byte("evilcfg"), 0o644)
	dirLink, fileLink := filepath.Join(base, "dir"), filepath.Join(base, "file")
	os.Symlink(real, dirLink)
	os.Symlink(filepath.Join(real, "sub", "hit.bin"), fileLink)

	for root, want := range map[string]string{
		dirLink:  filepath.Join(dirLink, "sub", "hit.bin"),
		fileLink: fileLink,
	} {
		f, s, err := scanWithin(t, root)
		if err != nil || s.Scanned != 1 || len(f) != 1 || f[0].File != want {
			t.Errorf("%s: findings=%+v stats=%+v err=%v, want %s", root, f, s, err, want)
		}
	}
}

// Links inside the target are still not followed out of it.
func TestScanTreeDoesNotFollowInnerLinks(t *testing.T) {
	outside, target := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(outside, "hit.bin"), []byte("evilcfg"), 0o644)
	os.Symlink(outside, filepath.Join(target, "link"))
	f, s, err := scanWithin(t, target)
	if err != nil || len(f) != 0 || s.Scanned != 0 {
		t.Fatalf("findings=%+v stats=%+v err=%v", f, s, err)
	}
}

func TestScanTreeDanglingRootIsAnError(t *testing.T) {
	link := filepath.Join(t.TempDir(), "gone")
	os.Symlink(link+"-target", link)
	if _, s, err := scanWithin(t, link); err == nil {
		t.Fatalf("dangling link reported as scanned: %+v", s)
	}
}

// Issue #40: opening a pipe waits for a writer, so it must never be opened.
func TestScanTreeSkipsPipes(t *testing.T) {
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "a.bin"), []byte("evilcfg"), 0o644)
	pipe := filepath.Join(target, "pipe")
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	f, s, err := scanWithin(t, target)
	if err != nil || len(f) != 1 || s.Scanned != 1 || s.Skipped != 1 {
		t.Errorf("findings=%+v stats=%+v err=%v", f, s, err)
	}
	if _, _, err := scanWithin(t, pipe); err == nil {
		t.Error("a pipe as the target is not an error")
	}
}
