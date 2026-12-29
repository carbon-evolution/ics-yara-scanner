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

func TestFamilyOfRule(t *testing.T) {
	m := NewMapper()
	for rule, want := range map[string]string{
		"TRITON_ICS_FRAMEWORK":         "Triton",
		"Triton_trilog":                "Triton",
		"hatman":                       "Triton",
		"hatman_payload":               "Triton",
		"Industroyer_Malware_2":        "Industroyer", // its second rule, not Industroyer2
		"MAL_Industroyer2_Apr22":       "Industroyer2",
		"dragos_crashoverride_hashes":  "Industroyer",
		"Win32OPCHavex":                "Havex",
		"blackenergy3_installer":       "BlackEnergy",
		"StuxNet_Malware_1":            "Stuxnet",
		"MAL_LNX_SSHDOOR_Triton":       "", // an SSH backdoor
		"MAL_ELF_TorchTriton":          "", // a fake PyTorch package
		"mumblehard_packer":            "",
		"apt_Windows_TA410_X4_strings": "",
		"Win32_Ransomware_KillDisk":    "",
	} {
		got := m.FamilyOfRule(rule)
		if got != want {
			t.Errorf("%s: family %q, want %q", rule, got, want)
		}
		if want != "" && len(m.ForFamily(got)) == 0 {
			t.Errorf("%s: family %s has no techniques", rule, got)
		}
	}
}
