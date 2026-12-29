// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package attack maps malware families to ATT&CK-for-ICS technique IDs.
package attack

import (
	"regexp"
	"strings"
)

// Version is the ATT&CK for ICS release the technique lists are copied from.
// It is stored in rules/index.json, so IDs from another version of this table
// are not shown as if they were current.
const Version = "19.1"

// familyTechniques lists the techniques MITRE records for each ICS malware
// family this scanner covers: the "uses" relationships of the ATT&CK for ICS
// software entry named in the comment, without revoked or deprecated ones.
var familyTechniques = map[string][]string{
	// S0604
	"industroyer": {"T0800", "T0801", "T0802", "T0806", "T0807", "T0809", "T0813", "T0814", "T0815", "T0816",
		"T0827", "T0829", "T0831", "T0832", "T0837", "T0840", "T0846", "T0846.001", "T0881", "T0884", "T0888",
		"T1691.001", "T1691.002", "T1692.001", "T1695.001"},
	// S1072
	"industroyer2": {"T0801", "T0802", "T0806", "T0836", "T0881", "T0888", "T1692.001"},
	// S1009, also called TRISIS and HatMan
	"triton": {"T0820", "T0821", "T0834", "T0843", "T0845", "T0846.002", "T0849", "T0853", "T0858", "T0868",
		"T0869", "T0871", "T0872", "T0874", "T0880", "T0885", "T0890", "T1693.001"},
	// S0603
	"stuxnet": {"T0801", "T0807", "T0821", "T0831", "T0832", "T0834", "T0835", "T0836", "T0842", "T0843", "T0847",
		"T0849", "T0851", "T0863", "T0866", "T0867", "T0869", "T0873.001", "T0874", "T0877", "T0885", "T0886",
		"T0888", "T0889", "T1694.002"},
	// S0093, listed as Backdoor.Oldrea
	"havex": {"T0802", "T0814", "T0846", "T0861", "T0862", "T0863", "T0865", "T0888"},
	// S0089
	"blackenergy": {"T0859", "T0865", "T0869"},
	// S1045, also called PIPEDREAM
	"incontroller": {"T0809", "T0836", "T0842", "T0843", "T0843.001", "T0845", "T0846", "T0846.001", "T0846.003",
		"T0858", "T0859", "T0861", "T0867", "T0869", "T0884", "T0886", "T0888", "T0890", "T1692.001", "T1694.002"},
}

// ruleFamilies recognises a family by rule name, first match wins. The
// patterns are narrow on purpose: "Triton" alone is also an SSH backdoor and a
// fake PyTorch package, neither of which touches a controller.
var ruleFamilies = []struct {
	name   *regexp.Regexp
	family string
}{
	{regexp.MustCompile(`(?i)industroyer_?v?2(_|$)`), "Industroyer2"},
	{regexp.MustCompile(`(?i)industroyer|crash_?override`), "Industroyer"},
	{regexp.MustCompile(`(?i)^triton_(ics|trilog)|trisis|^hatman(_|$)`), "Triton"},
	{regexp.MustCompile(`(?i)stuxnet`), "Stuxnet"},
	{regexp.MustCompile(`(?i)havex|oldrea`), "Havex"},
	{regexp.MustCompile(`(?i)black_?energy`), "BlackEnergy"},
	{regexp.MustCompile(`(?i)incontroller|pipedream`), "INCONTROLLER"},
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

// FamilyOfRule returns the ICS malware family a rule name stands for, or "".
func (m *Mapper) FamilyOfRule(rule string) string {
	for _, rf := range ruleFamilies {
		if rf.name.MatchString(rule) {
			return rf.family
		}
	}
	return ""
}
