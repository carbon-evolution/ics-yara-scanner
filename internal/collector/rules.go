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
	importRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+"[^"\n]+"[ \t]*\r?$`)
	ruleRe   = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)`)
	wsRe     = regexp.MustCompile(`\s+`)
)

// SplitRules extracts each rule as its own compilable unit, prepending any
// file-level imports so a rule can be validated in isolation.
//
// Rule bodies are delimited by brace matching that ignores braces inside
// text strings, regex literals and comments, so rules such as
// `$a = "${jndi:"` do not unbalance the count. Rule headers and imports that
// sit inside comments or inside another rule are not extracted.
//
// A rule with no closing brace can only be the last one (matching scans to
// the end of the file), so SplitRules then returns the complete rules
// before it together with a non-nil error describing the truncated rule.
func SplitRules(src string) ([]ParsedRule, error) {
	code := codeMask(src)
	var spans []ruleSpan
	var splitErr error // a truncated trailing rule; earlier rules are kept
	for _, loc := range ruleRe.FindAllStringSubmatchIndex(src, -1) {
		kw := firstNonSpace(src, loc[0], loc[1])
		if !code[kw] || (len(spans) > 0 && kw < spans[len(spans)-1].end) {
			continue // header inside a comment, string or a previous rule
		}
		name := src[loc[2]:loc[3]]
		brace := -1
		for j := loc[1]; j < len(src); j++ {
			if code[j] && src[j] == '{' {
				brace = j
				break
			}
		}
		if brace < 0 {
			splitErr = fmt.Errorf("rule %s: no opening brace", name)
			break
		}
		depth, end := 0, -1
		for j := brace; j < len(src) && end < 0; j++ {
			if !code[j] {
				continue
			}
			switch src[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j + 1
				}
			}
		}
		if end < 0 {
			splitErr = fmt.Errorf("rule %s: unbalanced braces", name)
			break
		}
		spans = append(spans, ruleSpan{name, kw, end})
	}
	if len(spans) == 0 {
		if splitErr == nil {
			splitErr = fmt.Errorf("no rule found")
		}
		return nil, splitErr
	}

	// File-level imports: real code, outside every rule body, deduplicated.
	var imports []string
	seen := map[string]bool{}
	for _, loc := range importRe.FindAllStringIndex(src, -1) {
		kw := firstNonSpace(src, loc[0], loc[1])
		if !code[kw] || insideAny(kw, spans) {
			continue
		}
		imp := strings.TrimSpace(src[loc[0]:loc[1]])
		if !seen[imp] {
			seen[imp] = true
			imports = append(imports, imp)
		}
	}
	prefix := strings.Join(imports, "\n")

	out := make([]ParsedRule, 0, len(spans))
	for _, s := range spans {
		body := strings.TrimSpace(src[s.start:s.end])
		if prefix != "" {
			body = prefix + "\n" + body
		}
		out = append(out, ParsedRule{Name: s.name, Body: body})
	}
	return out, splitErr
}

// codeMask reports, per byte of src, whether it is YARA source code (true)
// rather than part of a comment, a "text string" or a /regex/ literal.
// Unterminated strings and regexes end at the end of their line, matching
// YARA, which does not allow them to span lines.
func codeMask(src string) []bool {
	code := make([]bool, len(src))
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			if end := strings.Index(src[i+2:], "*/"); end >= 0 {
				i += 2 + end + 2
			} else {
				i = len(src)
			}
		case c == '"':
			i = skipLiteral(src, i, '"')
		case c == '/' && regexAllowed(src, code, i):
			i = skipLiteral(src, i, '/')
		default:
			code[i] = true
			i++
		}
	}
	return code
}

// skipLiteral returns the index just past the literal that opens at src[i]
// and closes with delim, honouring backslash escapes.
func skipLiteral(src string, i int, delim byte) int {
	for j := i + 1; j < len(src); j++ {
		switch src[j] {
		case '\\':
			if j+1 < len(src) && src[j+1] != '\n' {
				j++
			}
		case '\n':
			return j
		case delim:
			return j + 1
		}
	}
	return len(src)
}

// regexAllowed reports whether a '/' at src[i] opens a regex literal: in
// YARA that is after '=' (string definitions) or the `matches` operator.
func regexAllowed(src string, code []bool, i int) bool {
	j := i - 1
	for j >= 0 && (!code[j] || isSpace(src[j])) {
		j--
	}
	if j < 0 {
		return false
	}
	if src[j] == '=' {
		return true
	}
	const kw = "matches"
	start := j - len(kw) + 1
	return start >= 0 && src[start:j+1] == kw && (start == 0 || !isWord(src[start-1]))
}

func firstNonSpace(src string, from, to int) int {
	for from < to && isSpace(src[from]) {
		from++
	}
	return from
}

// ruleSpan is the byte range [start, end) of one rule in its source file.
type ruleSpan struct {
	name       string
	start, end int
}

func insideAny(pos int, spans []ruleSpan) bool {
	for _, s := range spans {
		if pos >= s.start && pos < s.end {
			return true
		}
	}
	return false
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v'
}

func isWord(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// Hash is a whitespace-insensitive digest of the rule body for dedup.
func (r ParsedRule) Hash() string {
	norm := wsRe.ReplaceAllString(r.Body, " ")
	norm = strings.TrimSpace(norm)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}
