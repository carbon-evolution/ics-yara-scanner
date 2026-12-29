// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carbon-evolution/ics-yara-scanner/internal/attack"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// capture runs fn with os.Stdout redirected and returns what it printed.
func capture(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	os.Stdout = w
	done := make(chan string)
	go func() { b, _ := io.ReadAll(r); done <- string(b) }()
	fn()
	w.Close()
	os.Stdout = old
	return <-done
}

func workWithRule(t *testing.T, rule string) string {
	t.Helper()
	work := t.TempDir()
	os.MkdirAll(filepath.Join(work, "rules", "src"), 0o755)
	if err := os.WriteFile(filepath.Join(work, "rules", "src", "r.yar"), []byte(rule), 0o644); err != nil {
		t.Fatal(err)
	}
	return work
}

const evilRule = `rule EvilCfg { strings: $a="evilcfg" condition: $a }`

// Issue #26: exit codes distinguish clean, matches, errors and incomplete.
func TestScanExitCodes(t *testing.T) {
	work := workWithRule(t, evilRule)
	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "a.bin"), []byte("nothing"), 0o644)
	hit := t.TempDir()
	os.WriteFile(filepath.Join(hit, "a.bin"), []byte("xx evilcfg"), 0o644)

	if got := run([]string{"scan", clean}, work); got != exitClean {
		t.Errorf("clean: exit %d", got)
	}
	if got := run([]string{"scan", hit}, work); got != exitMatches {
		t.Errorf("match: exit %d", got)
	}
	if os.Geteuid() != 0 { // root can read mode-000 files
		unread := t.TempDir()
		p := filepath.Join(unread, "locked.bin")
		os.WriteFile(p, []byte("evilcfg"), 0o000)
		if got := run([]string{"scan", unread}, work); got != exitIncomplete {
			t.Errorf("unreadable file, no match: exit %d, want %d", got, exitIncomplete)
		}
	}

	// A file that times out is incomplete, not clean.
	slowWork := workWithRule(t, `rule Slow { condition:
		for all i in (0..filesize) : ( for all j in (0..filesize) : ( uint8(i) != uint8(j) or true ) ) }`)
	slow := t.TempDir()
	os.WriteFile(filepath.Join(slow, "big.bin"), make([]byte, 200_000), 0o644)
	if got := run([]string{"scan", "--timeout", "1s", slow}, slowWork); got != exitIncomplete {
		t.Errorf("timeout: exit %d, want %d", got, exitIncomplete)
	}
}

// Issue #32: a file over --max-size was not looked at, so the scan is not clean.
func TestScanTooLargeIsIncomplete(t *testing.T) {
	work := workWithRule(t, evilRule)
	dir := t.TempDir()
	big := filepath.Join(dir, "big\x1b[2J.img")
	if err := os.WriteFile(big, nil, 0o644); err != nil {
		t.Skipf("filesystem rejects the name: %v", err)
	}
	if err := os.Truncate(big, 2<<20); err != nil {
		t.Fatal(err)
	}
	var code int
	stderr := captureStderr(t, func() { code = run([]string{"scan", "--max-size", "1", dir}, work) })
	if code != exitIncomplete {
		t.Errorf("exit %d, want %d", code, exitIncomplete)
	}
	if !strings.Contains(stderr, `big\x1b[2J.img`) || strings.ContainsRune(stderr, 0x1b) {
		t.Errorf("skipped file not named, or not escaped: %q", stderr)
	}
	// A match elsewhere still counts as a match, and a larger limit scans it all.
	os.WriteFile(filepath.Join(dir, "hit.bin"), []byte("evilcfg"), 0o644)
	if got := run([]string{"scan", "--max-size", "1", dir}, work); got != exitMatches {
		t.Errorf("with a match: exit %d, want %d", got, exitMatches)
	}
	os.Remove(filepath.Join(dir, "hit.bin"))
	if got := run([]string{"scan", "--max-size", "3", dir}, work); got != exitClean {
		t.Errorf("under the limit: exit %d, want %d", got, exitClean)
	}
}

// Issue #26: a report that cannot be written is an error, not a silent skip.
func TestScanReportWriteFailure(t *testing.T) {
	work := workWithRule(t, evilRule)
	hit := t.TempDir()
	os.WriteFile(filepath.Join(hit, "a.bin"), []byte("evilcfg"), 0o644)
	missing := filepath.Join(t.TempDir(), "no", "such", "dir")
	for _, args := range [][]string{
		{"scan", "--json", filepath.Join(missing, "f.json"), hit},
		{"scan", "--csv", filepath.Join(missing, "f.csv"), hit},
		{"scan", "--csv", t.TempDir(), hit}, // a directory
	} {
		if got := run(args, work); got != exitError {
			t.Errorf("%v: exit %d, want %d", args, got, exitError)
		}
	}
	ok := filepath.Join(t.TempDir(), "f.json")
	if got := run([]string{"scan", "--json", ok, hit}, work); got != exitMatches {
		t.Fatalf("writable report: exit %d", got)
	}
	if b, _ := os.ReadFile(ok); !strings.Contains(string(b), "EvilCfg") {
		t.Fatalf("report not written: %s", b)
	}
}

// Issue #26: attacker-chosen file names cannot inject spreadsheet formulas
// into the CSV or escape sequences into the terminal.
func TestScanEscapesHostileNames(t *testing.T) {
	work := workWithRule(t, evilRule)
	target := t.TempDir()
	formula := `=HYPERLINK("http://x","y").bin`
	ansi := "a\x1b[2J\x1b[31mb\nMATCH  Forged /etc/x.bin"
	for _, n := range []string{formula, ansi} {
		if err := os.WriteFile(filepath.Join(target, n), []byte("evilcfg"), 0o644); err != nil {
			t.Skipf("filesystem rejects name %q: %v", n, err)
		}
	}
	csvPath := filepath.Join(t.TempDir(), "f.csv")
	var code int
	out := capture(t, func() { code = run([]string{"scan", "--csv", csvPath, target}, work) })
	if code != exitMatches {
		t.Fatalf("exit %d", code)
	}
	if strings.ContainsRune(out, 0x1b) || strings.Contains(out, "\nMATCH  Forged") {
		t.Fatalf("control characters reached the terminal: %q", out)
	}
	if !strings.Contains(out, `a\x1b[2J\x1b[31mb\x0aMATCH  Forged`) {
		t.Fatalf("escaped name missing: %q", out)
	}
	b, _ := os.ReadFile(csvPath)
	if !strings.Contains(string(b), `'=HYPERLINK(`) {
		t.Fatalf("CSV formula not neutralised:\n%s", b)
	}
}

// Issue #36: technique IDs reach the terminal, both reports and list, but only
// from an index tagged with the current table.
func TestTechniquesAreShown(t *testing.T) {
	work := workWithRule(t, `rule TRITON_ICS_FRAMEWORK { strings: $a="trisis" condition: $a }`)
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "a.bin"), []byte("trisis"), 0o644)
	ids := attack.NewMapper().ForFamily("Triton")
	idx := &index.Index{AttackVersion: attack.Version, Rules: []index.Rule{
		{Name: "TRITON_ICS_FRAMEWORK", Source: "src", Family: "Triton", Attack: ids}}}
	indexPath := filepath.Join(work, "rules", "index.json")
	if err := idx.Save(indexPath); err != nil {
		t.Fatal(err)
	}
	jsonPath, csvPath := filepath.Join(work, "f.json"), filepath.Join(work, "f.csv")
	scan := func() string {
		return capture(t, func() {
			if code := run([]string{"scan", "--json", jsonPath, "--csv", csvPath, target}, work); code != exitMatches {
				t.Errorf("exit %d", code)
			}
		})
	}
	list := func() string { return capture(t, func() { run([]string{"list", "--family", "triton"}, work) }) }

	if out := scan(); !strings.Contains(out, "ATT&CK for ICS, Triton: "+strings.Join(ids, " ")) {
		t.Errorf("terminal:\n%s", out)
	}
	if b, _ := os.ReadFile(jsonPath); !strings.Contains(string(b), `"`+ids[0]+`"`) || !strings.Contains(string(b), `"family": "Triton"`) {
		t.Errorf("JSON:\n%s", b)
	}
	if b, _ := os.ReadFile(csvPath); !strings.Contains(string(b), ",Triton,"+strings.Join(ids, "|")) {
		t.Errorf("CSV:\n%s", b)
	}
	if out := list(); !strings.Contains(out, strings.Join(ids, ",")) {
		t.Errorf("list:\n%s", out)
	}

	idx.AttackVersion = "" // written before #36: its tags are not to be trusted
	if err := idx.Save(indexPath); err != nil {
		t.Fatal(err)
	}
	var out string
	stderr := captureStderr(t, func() { out = scan() + list() })
	if strings.Contains(out, ids[0]) || !strings.Contains(stderr, "run 'icsyara update'") {
		t.Errorf("old index: stdout %q stderr %q", out, stderr)
	}
}

// Issue #27: list --sources shows the recorded upstream revision.
func TestListSourcesShowsCommit(t *testing.T) {
	work := t.TempDir()
	os.MkdirAll(filepath.Join(work, "rules"), 0o755)
	const c = "0123456789abcdef0123456789abcdef01234567"
	idx := &index.Index{
		GeneratedAt: "2026-12-10T00:00:00Z",
		Sources: []index.Source{
			{Name: "good", Kind: "git", URL: "https://example.org/g.git", Ref: "v1", Commit: c, Rules: 1},
			{Name: "web", Kind: "http", URL: "https://example.org/w.yar", ContentSHA256: strings.Repeat("ab", 32)},
			{Name: "bad", Kind: "git", URL: "https://example.org/b.git", Error: "git reset failed\x1b[0m"},
		},
		Rules: []index.Rule{{Name: "R", Source: "good", File: "good/R.yar", BodyHash: "h", Commit: c}},
	}
	if err := idx.Save(filepath.Join(work, "rules", "index.json")); err != nil {
		t.Fatal(err)
	}
	var code int
	out := capture(t, func() { code = run([]string{"list", "--sources"}, work) })
	if code != 0 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{c + " (ref v1)", "sha256:abab", `FAILED: git reset failed\x1b[0m`, "2026-12-10T00:00:00Z"} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if got := revision(idx.Sources[0]); got != c[:12] {
		t.Errorf("revision = %q", got)
	}
}

// A rule file the engine can't use must not turn into a "clean" result (issue
// #43): it is named on stderr and the scan counts as incomplete.
func TestScanReportsUnusableRules(t *testing.T) {
	for name, breakRule := range map[string]func(t *testing.T, path string){
		"does not compile": func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte("rule broken { condition: nosuch }"), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"can't be read": func(t *testing.T, path string) {
			if os.Getuid() == 0 {
				t.Skip("root can read everything")
			}
			if err := os.WriteFile(path, []byte("rule ok2 { condition: false }"), 0o000); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			work := t.TempDir()
			rules := filepath.Join(work, "rules", "src")
			if err := os.MkdirAll(rules, 0o755); err != nil {
				t.Fatal(err)
			}
			good := `rule marker { strings: $a = "EVIL" condition: $a }`
			if err := os.WriteFile(filepath.Join(rules, "good.yar"), []byte(good), 0o644); err != nil {
				t.Fatal(err)
			}
			breakRule(t, filepath.Join(rules, "bad.yar"))
			clean, evil := filepath.Join(work, "clean.bin"), filepath.Join(work, "evil.bin")
			os.WriteFile(clean, []byte("nothing"), 0o644)
			os.WriteFile(evil, []byte("EVIL"), 0o644)

			var code int
			stderr := captureStderr(t, func() { code = cmdScan([]string{clean}, work) })
			if code != exitIncomplete {
				t.Errorf("clean file: exit %d, want %d (incomplete)", code, exitIncomplete)
			}
			if !strings.Contains(stderr, filepath.Join("src", "bad.yar")) {
				t.Errorf("the unusable rule is not named:\n%s", stderr)
			}
			// The other rules still work.
			captureStderr(t, func() { code = cmdScan([]string{evil}, work) })
			if code != exitMatches {
				t.Errorf("matching file: exit %d, want %d", code, exitMatches)
			}
		})
	}
}

// captureStderr returns what fn writes to os.Stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	old := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = old }()
	fn()
	b, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
