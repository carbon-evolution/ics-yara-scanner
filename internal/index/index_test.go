// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package index

import (
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	idx := &Index{Rules: []Rule{{
		Name:       "Industroyer_Malware",
		Source:     "eset-malware-ioc",
		File:       "eset-malware-ioc/industroyer.yar",
		Family:     "Industroyer",
		References: []string{"https://example/report"},
		License:    "BSD-2-Clause",
		Attack:     []string{"T0813"},
		BodyHash:   "abc123",
	}}}
	p := filepath.Join(t.TempDir(), "index.json")
	if err := idx.Save(p); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got.Rules) != 1 || got.Rules[0].Name != "Industroyer_Malware" {
		t.Fatalf("round trip mismatch: %+v", got.Rules)
	}
	if got.Rules[0].Attack[0] != "T0813" {
		t.Fatalf("attack not preserved: %+v", got.Rules[0].Attack)
	}
}
