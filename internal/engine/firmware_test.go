// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"bytes"
	"compress/gzip"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// fakeBinwalk is a stand-in on PATH so the limit logic can be tested without
// real archive bombs. FAKE_BW_BANNER sets the --version output and
// FAKE_BW_MODE what "extraction" does. Arguments match ExtractFirmware:
// --extract --quiet --directory DIR -- BLOB.
const fakeBinwalk = `#!/bin/sh
case "$1" in
  --version) echo "${FAKE_BW_BANNER-binwalk 3.1.0}"; exit 0 ;;
  --help) echo "usage: binwalk [OPTIONS]"; exit 0 ;;
esac
out="$4"
case "$FAKE_BW_MODE" in
  bomb) dd if=/dev/zero of="$out/big.bin" bs=1048576 count=64 2>/dev/null; sleep 30 ;;
  fastbomb) dd if=/dev/zero of="$out/big.bin" bs=1048576 count=64 2>/dev/null ;;
  files) i=0; while [ $i -lt 300 ]; do : > "$out/f$i"; i=$((i+1)); done; sleep 30 ;;
  slow) sleep 30 ;;
  fail) echo "boom" >&2; exit 1 ;;
  escape)
    mkdir -p "$out/fw.extracted"
    echo "inside evilcfg" > "$out/fw.extracted/inside.bin"
    ln -s "$FAKE_BW_OUTSIDE" "$out/fw.extracted/escape.bin"
    ln -s "$(dirname "$FAKE_BW_OUTSIDE")" "$out/fw.extracted/escapedir" ;;
  *) mkdir -p "$out/fw.extracted"; echo "evilcfg" > "$out/fw.extracted/a.bin" ;;
esac
`

func withFakeBinwalk(t *testing.T, mode string) (blob, cacheRoot string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("fake binwalk is a POSIX shell script")
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "binwalk"), []byte(fakeBinwalk), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("FAKE_BW_MODE", mode)
	oldPoll := extractPoll
	extractPoll = 20 * time.Millisecond
	t.Cleanup(func() { extractPoll = oldPoll })
	d := t.TempDir()
	blob = filepath.Join(d, "fw.bin")
	if err := os.WriteFile(blob, []byte("firmware"), 0o644); err != nil {
		t.Fatal(err)
	}
	return blob, filepath.Join(d, "cache", "firmware")
}

func TestExtractFirmwareLimits(t *testing.T) {
	lim := ExtractLimits{Timeout: 3 * time.Second, MaxBytes: 1 << 20, MaxFiles: 100}
	cases := []struct {
		mode, want string
	}{
		{"bomb", "bytes extracted"},     // decompression bomb still running
		{"fastbomb", "bytes extracted"}, // bomb that finishes between polls
		{"files", "files extracted"},    // file-count bomb
		{"slow", "longer than"},         // hangs
	}
	for _, c := range cases {
		t.Run(c.mode, func(t *testing.T) {
			blob, cache := withFakeBinwalk(t, c.mode)
			out := FirmwareDir(cache, blob)
			start := time.Now()
			_, err := ExtractFirmware(blob, out, lim)
			if !errors.Is(err, ErrExtractLimit) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want ErrExtractLimit %q", err, c.want)
			}
			// The process group is killed, so the 30s sleep in the fake does
			// not hold the run open until WaitDelay.
			if d := time.Since(start); d > lim.Timeout+2*time.Second {
				t.Fatalf("took %v; binwalk not killed promptly", d)
			}
			if _, err := os.Stat(out); !os.IsNotExist(err) {
				t.Fatalf("partial extraction left at %s (%v)", out, err)
			}
		})
	}
}

func TestExtractFirmwareFreshDirAndFailure(t *testing.T) {
	blob, cache := withFakeBinwalk(t, "ok")
	out := FirmwareDir(cache, blob)
	stale := filepath.Join(out, "_old.extracted", "stale.bin")
	os.MkdirAll(filepath.Dir(stale), 0o755)
	os.WriteFile(stale, []byte("from an earlier image"), 0o644)

	dir, err := ExtractFirmware(blob, out, ExtractLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if dir != out {
		t.Fatalf("scan dir %s, want %s", dir, out)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Fatal("stale extraction from an earlier run survived")
	}
	if _, err := os.Stat(filepath.Join(out, "fw.extracted", "a.bin")); err != nil {
		t.Fatalf("new extraction missing: %v", err)
	}

	t.Setenv("FAKE_BW_MODE", "fail")
	if _, err := ExtractFirmware(blob, out, ExtractLimits{}); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("binwalk failure not reported: %v", err)
	}
	if _, err := ExtractFirmware(filepath.Dir(blob), out, ExtractLimits{}); err == nil {
		t.Fatal("directory accepted as firmware blob")
	}
}

// A blob whose relative name starts with '-' reaches binwalk as an
// absolute path, never as an option.
func TestExtractFirmwareDashName(t *testing.T) {
	blob, cache := withFakeBinwalk(t, "ok")
	dir := filepath.Dir(blob)
	if err := os.Rename(blob, filepath.Join(dir, "-rf.bin")); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	out, err := ExtractFirmware("-rf.bin", filepath.Join(cache, "x"), ExtractLimits{})
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(out) {
		t.Fatalf("extraction dir %q not absolute", out)
	}
	if _, err := os.Stat(filepath.Join(out, "fw.extracted", "a.bin")); err != nil {
		t.Fatalf("extraction missing: %v", err)
	}
}

// Links in an extraction that point outside it (CVE-2022-4510 style
// traversal, or a symlink carried in a squashfs) are never scanned.
func TestExtractedLinksOutsideNotScanned(t *testing.T) {
	blob, cache := withFakeBinwalk(t, "escape")
	outsideDir := t.TempDir()
	outside := filepath.Join(outsideDir, "host-secret.bin")
	os.WriteFile(outside, []byte("host evilcfg"), 0o644)
	t.Setenv("FAKE_BW_OUTSIDE", outside)

	dir, err := ExtractFirmware(blob, FirmwareDir(cache, blob), ExtractLimits{})
	if err != nil {
		t.Fatal(err)
	}
	rules, _, _, err := CompileDir(testRulesDir(t))
	if err != nil {
		t.Fatal(err)
	}
	findings, _, err := ScanTree(rules, dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 1 || filepath.Base(findings[0].File) != "inside.bin" {
		t.Fatalf("findings = %+v, want only inside.bin", findings)
	}
}

func TestBinwalkVersionGate(t *testing.T) {
	blob, cache := withFakeBinwalk(t, "ok")
	out := FirmwareDir(cache, blob)
	for banner, ok := range map[string]bool{
		"binwalk 3.1.0":           true,
		"Binwalk v2.3.4+dfsg1":    true,
		"Binwalk v2.3.3":          false,
		"Binwalk v2.1.2b":         false,
		"something else entirely": false,
	} {
		t.Setenv("FAKE_BW_BANNER", banner)
		_, err := ExtractFirmware(blob, out, ExtractLimits{})
		if ok && err != nil {
			t.Errorf("%q refused: %v", banner, err)
		}
		if !ok && err == nil {
			t.Errorf("%q accepted", banner)
		}
		if !ok && strings.Contains(banner, "2.") && !strings.Contains(err.Error(), "CVE-2022-4510") {
			t.Errorf("%q: error should name the CVE: %v", banner, err)
		}
	}
}

func TestParseBinwalkVersion(t *testing.T) {
	cases := map[string][3]int{
		"binwalk 3.1.0":                   {3, 1, 0},
		"\nBinwalk v2.3.4\nCraig Heffner": {2, 3, 4},
		"Binwalk v2.4":                    {2, 4, 0},
	}
	for in, want := range cases {
		if got, ok := parseBinwalkVersion(in); !ok || got != want {
			t.Errorf("%q: %v %v, want %v", in, got, ok, want)
		}
	}
	if _, ok := parseBinwalkVersion("usage: foo"); ok {
		t.Error("parsed a version from nothing")
	}
	if versionAtLeast([3]int{2, 3, 3}, minBinwalk) || !versionAtLeast([3]int{2, 3, 4}, minBinwalk) || !versionAtLeast([3]int{3, 0, 0}, minBinwalk) {
		t.Error("versionAtLeast")
	}
}

// Issue #25: the extraction dir name comes from the target's file name and
// is removed before each run, so it must stay one segment under the root.
func TestFirmwareDirStaysInRoot(t *testing.T) {
	root := filepath.Join("work", "cache", "firmware")
	for _, target := range []string{"..", ".", "/", "", "../../etc", "a/../../..", "-rf", ".hidden",
		"fw.bin", "fw image (v2).bin", "..\\..\\x", "a\x00b", "‮evil"} {
		got := FirmwareDir(root, target)
		if filepath.Dir(got) != root {
			t.Errorf("%q -> %q escapes %s", target, got, root)
		}
		base := filepath.Base(got)
		if base == "." || base == ".." || strings.HasPrefix(base, ".") || base == "" {
			t.Errorf("%q -> unsafe name %q", target, base)
		}
	}
}

// With the real binwalk, a gzip that inflates to 64 MiB is stopped by an
// 8 MiB budget.
func TestExtractFirmwareRealGzipBomb(t *testing.T) {
	if _, err := exec.LookPath("binwalk"); err != nil {
		t.Skip("binwalk not installed")
	}
	if err := checkBinwalkVersion(); err != nil {
		t.Skipf("installed binwalk not usable: %v", err)
	}
	d := t.TempDir()
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	zw.Write(make([]byte, 64<<20))
	zw.Close()
	blob := filepath.Join(d, "bomb.bin")
	os.WriteFile(blob, buf.Bytes(), 0o644)

	_, err := ExtractFirmware(blob, FirmwareDir(filepath.Join(d, "cache"), blob),
		ExtractLimits{Timeout: time.Minute, MaxBytes: 8 << 20})
	if err == nil {
		t.Skip("this binwalk did not decompress the gzip; limit not exercised")
	}
	if !errors.Is(err, ErrExtractLimit) {
		t.Fatalf("err = %v, want ErrExtractLimit", err)
	}
}
