// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package attack maps malware families to ATT&CK-for-ICS technique IDs.
package attack

import "strings"

// familyTechniques is a curated map for the ICS malware families this
// scanner covers. Source: MITRE ATT&CK for ICS software entries.
var familyTechniques = map[string][]string{
	"industroyer":  {"T0827", "T0855", "T0803", "T0804"},
	"industroyer2": {"T0827", "T0855", "T0803"},
	"triton":       {"T0871", "T0821", "T0835", "T0881"},
	"trisis":       {"T0871", "T0821", "T0835", "T0881"},
	"hatman":       {"T0871", "T0821", "T0835"},
	"stuxnet":      {"T0839", "T0831", "T0873", "T0890"},
	"havex":        {"T0888", "T0846", "T0842"},
	"blackenergy":  {"T0817", "T0866", "T0853"},
	"pipedream":    {"T0886", "T0855", "T0821", "T0836"},
	"incontroller": {"T0886", "T0855", "T0821", "T0836"},
}

// Mapper resolves families to techniques.
type Mapper struct{}

// NewMapper constructs a Mapper.
func NewMapper() *Mapper { return &Mapper{} }

// ForFamily returns technique IDs for a family name (case-insensitive),
// or nil if unknown.
func (m *Mapper) ForFamily(family string) []string {
	return familyTechniques[strings.ToLower(strings.TrimSpace(family))]
}
