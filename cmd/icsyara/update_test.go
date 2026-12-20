// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Issue #39: an update that cannot reach any source is an error and leaves
// the installed rules in place. Port 1 on loopback refuses connections.
func TestUpdateOfflineExitsNonZero(t *testing.T) {
	work := workWithRule(t, evilRule)
	src := "sources:\n  - {name: web, kind: http, url: \"https://127.0.0.1:1/r.yar\", enabled: true}\n"
	if err := os.WriteFile(filepath.Join(work, "sources.yml"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := run([]string{"update"}, work); got != exitError {
		t.Errorf("exit %d, want %d", got, exitError)
	}
	if _, err := os.Stat(filepath.Join(work, "rules", "src", "r.yar")); err != nil {
		t.Errorf("installed rule gone: %v", err)
	}
}
