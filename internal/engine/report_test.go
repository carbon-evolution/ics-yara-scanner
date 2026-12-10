// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"encoding/csv"
	"encoding/json"
	"strings"
	"testing"
)

func TestWriteJSON(t *testing.T) {
	fs := []Finding{{Rule: "R", File: "/x", SHA256: "deadbeef"}}
	var b strings.Builder
	if err := WriteJSON(&b, fs); err != nil {
		t.Fatal(err)
	}
	var back []Finding
	if err := json.Unmarshal([]byte(b.String()), &back); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(back) != 1 || back[0].Rule != "R" {
		t.Fatalf("round trip: %+v", back)
	}
}

func TestWriteCSVHeader(t *testing.T) {
	var b strings.Builder
	if err := WriteCSV(&b, []Finding{{Rule: "R", File: "/x", SHA256: "d"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "rule,file,strings,sha256") {
		t.Fatalf("missing header: %q", b.String())
	}
}

// Issue #26: names from the scanned target cannot become spreadsheet
// formulas (CWE-1236); JSON keeps them exact.
func TestWriteCSVNeutralisesFormulas(t *testing.T) {
	names := []string{
		`/ews/=HYPERLINK("http://evil","x")`, // not first char: untouched
		`=HYPERLINK("http://evil","x")`,
		"+cmd|' /C calc'!A0",
		"-2+3",
		"@SUM(A1)",
		"\t=1",
		"\r=1",
	}
	var fs []Finding
	for _, n := range names {
		fs = append(fs, Finding{Rule: "R", File: n, SHA256: "d"})
	}
	var b strings.Builder
	if err := WriteCSV(&b, fs); err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(b.String())).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if rows[1][1] != names[0] {
		t.Fatalf("safe cell changed: %q", rows[1][1])
	}
	for i, n := range names[1:] {
		if got := rows[i+2][1]; got != "'"+n {
			t.Errorf("cell %q written as %q", n, got)
		}
	}
	var j strings.Builder
	WriteJSON(&j, fs[1:2])
	if !strings.Contains(j.String(), `"=HYPERLINK(`) {
		t.Fatalf("JSON should keep the exact name: %s", j.String())
	}
}
