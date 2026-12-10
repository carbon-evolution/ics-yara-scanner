// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testRulesDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "r.yar"),
		[]byte(`rule EvilCfg { strings: $a="evilcfg" condition: $a }`), 0o644)
	return d
}

func TestCompileDirSkipsBroken(t *testing.T) {
	d := t.TempDir()
	rd := filepath.Join(d, "src")
	os.MkdirAll(rd, 0o755)
	os.WriteFile(filepath.Join(rd, "a.yar"),
		[]byte(`rule Hit { strings: $a="evilcfg" condition: $a }`), 0o644)
	os.MkdirAll(filepath.Join(d, "_broken"), 0o755)
	os.WriteFile(filepath.Join(d, "_broken", "x.yar"),
		[]byte(`rule Bad { condition: $nope }`), 0o644)

	rules, n, err := CompileDir(d)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if n != 1 || rules == nil {
		t.Fatalf("want 1 rule compiled, got %d", n)
	}
}

func TestScanTreeFindsMatchAndSkipsLarge(t *testing.T) {
	rules, _, err := CompileDir(testRulesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "hit.bin"), []byte("xx evilcfg xx"), 0o644)
	os.WriteFile(filepath.Join(target, "clean.bin"), []byte("nothing here"), 0o644)
	big := append([]byte("evilcfg"), make([]byte, 50)...)
	os.WriteFile(filepath.Join(target, "big.bin"), big, 0o644)

	findings, stats, err := ScanTree(rules, target, Options{MaxSizeBytes: 20, Workers: 2})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Rule != "EvilCfg" || filepath.Base(findings[0].File) != "hit.bin" {
		t.Fatalf("wrong finding: %+v", findings[0])
	}
	if stats.Skipped < 1 {
		t.Fatalf("oversized file should be counted skipped: %+v", stats)
	}
}

// Issue #25: a pathological rule/file pair stops at the per-file timeout and
// is counted, not silently dropped or left running.
func TestScanTreeTimeout(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "slow.yar"), []byte(`rule Slow { condition:
		for all i in (0..filesize) : ( for all j in (0..filesize) : ( uint8(i) != uint8(j) or true ) ) }`), 0o644)
	rules, _, err := CompileDir(d)
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "big.bin"), make([]byte, 200_000), 0o644)
	start := time.Now()
	findings, stats, err := ScanTree(rules, target, Options{Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if stats.Timeouts != 1 || stats.Scanned != 0 || len(findings) != 0 || !stats.Incomplete() {
		t.Fatalf("stats = %+v findings = %d", stats, len(findings))
	}
	if el := time.Since(start); el > 10*time.Second {
		t.Fatalf("timeout not enforced: %v", el)
	}
}
