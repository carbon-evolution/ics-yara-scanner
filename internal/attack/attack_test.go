// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package attack

import "testing"

func TestTechniquesForFamily(t *testing.T) {
	m := NewMapper()
	got := m.ForFamily("Industroyer")
	if len(got) == 0 {
		t.Fatal("Industroyer should map to at least one technique")
	}
	for _, id := range got {
		if len(id) < 3 || id[0] != 'T' {
			t.Fatalf("bad technique id: %q", id)
		}
	}
	if len(m.ForFamily("NotARealFamily")) != 0 {
		t.Fatal("unknown family should map to nothing")
	}
}
