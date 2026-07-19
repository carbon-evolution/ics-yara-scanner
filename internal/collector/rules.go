// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package collector fetches, validates, dedupes, and indexes YARA rules.
package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// ParsedRule is one rule split out of a source file.
type ParsedRule struct {
	Name string
	Body string // full compilable text incl. any file-level imports
}

var (
	importRe = regexp.MustCompile(`(?m)^\s*import\s+"[^"]+"\s*$`)
	ruleRe   = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)`)
	wsRe     = regexp.MustCompile(`\s+`)
)

// SplitRules extracts each rule as its own compilable unit, prepending any
// file-level imports so a rule can be validated in isolation.
func SplitRules(src string) ([]ParsedRule, error) {
	imports := strings.Join(importRe.FindAllString(src, -1), "\n")
	locs := ruleRe.FindAllStringSubmatchIndex(src, -1)
	if len(locs) == 0 {
		return nil, fmt.Errorf("no rule found")
	}
	var out []ParsedRule
	for _, loc := range locs {
		start := loc[0]
		name := src[loc[2]:loc[3]]
		// Find opening brace after the rule header.
		brace := strings.IndexByte(src[start:], '{')
		if brace < 0 {
			return nil, fmt.Errorf("rule %s: no opening brace", name)
		}
		depth := 0
		end := -1
		for j := start + brace; j < len(src); j++ {
			switch src[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("rule %s: unbalanced braces", name)
		}
		body := strings.TrimSpace(src[start:end])
		if imports != "" {
			body = imports + "\n" + body
		}
		out = append(out, ParsedRule{Name: name, Body: body})
	}
	return out, nil
}

// Hash is a whitespace-insensitive digest of the rule body for dedup.
func (r ParsedRule) Hash() string {
	norm := wsRe.ReplaceAllString(r.Body, " ")
	norm = strings.TrimSpace(norm)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}
