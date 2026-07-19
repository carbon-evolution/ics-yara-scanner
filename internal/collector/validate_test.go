// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import "testing"

func TestValidateGoodRule(t *testing.T) {
	if err := Validate(`rule Ok { strings: $a = "hi" condition: $a }`); err != nil {
		t.Fatalf("good rule should validate: %v", err)
	}
}

func TestValidateBrokenRule(t *testing.T) {
	if err := Validate(`rule Bad { condition: $missing }`); err == nil {
		t.Fatal("broken rule should fail validation")
	}
}
