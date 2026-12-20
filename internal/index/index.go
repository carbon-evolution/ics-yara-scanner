// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package index defines the rule inventory metadata written to
// rules/index.json and read back by list and scan.
package index

import (
	"encoding/json"
	"os"
)

// Rule is one validated, deduped YARA rule's metadata.
type Rule struct {
	Name       string   `json:"name"`
	Source     string   `json:"source"`
	File       string   `json:"file"`
	Family     string   `json:"family,omitempty"`
	References []string `json:"references,omitempty"`
	License    string   `json:"license,omitempty"`
	Attack     []string `json:"attack,omitempty"`
	BodyHash   string   `json:"body_hash"`
	Commit     string   `json:"commit,omitempty"`     // upstream commit the rule was read from (git sources)
	Duplicates []string `json:"duplicates,omitempty"` // sources also carrying this rule
}

// Source records where one source's rules came from in this update, so a
// rule set can be reproduced and audited later (issue #27).
type Source struct {
	Name          string `json:"name"`
	Kind          string `json:"kind"`
	URL           string `json:"url"`
	Ref           string `json:"ref,omitempty"`            // pinned ref from sources.yml, if any
	Commit        string `json:"commit,omitempty"`         // git: full commit id fetched
	ContentSHA256 string `json:"content_sha256,omitempty"` // http: SHA-256 of the download
	Rules         int    `json:"rules"`                    // unique rules indexed from this source
	Error         string `json:"error,omitempty"`          // fetch failed: Commit and Rules describe what was kept from the last good update
}

// Index is the whole inventory.
type Index struct {
	GeneratedAt string   `json:"generated_at,omitempty"` // RFC 3339, UTC
	Sources     []Source `json:"sources,omitempty"`
	Rules       []Rule   `json:"rules"`
}

// Save writes the index as pretty JSON.
func (i *Index) Save(path string) error {
	b, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Load reads an index.json.
func Load(path string) (*Index, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var i Index
	if err := json.Unmarshal(b, &i); err != nil {
		return nil, err
	}
	return &i, nil
}
