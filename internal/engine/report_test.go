// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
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
