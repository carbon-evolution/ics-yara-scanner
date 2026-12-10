// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Source is one entry in sources.yml.
type Source struct {
	Name     string   `yaml:"name"`
	Kind     string   `yaml:"kind"` // "git" or "http"
	URL      string   `yaml:"url"`
	Paths    []string `yaml:"paths"`
	License  string   `yaml:"license"`
	Families []string `yaml:"families"`
	Enabled  bool     `yaml:"enabled"`
}

type sourcesFile struct {
	Sources []Source `yaml:"sources"`
}

// sourceNameRe limits source names to one safe path segment: they become
// cache/<name> and rules/<name>, and Fetch runs `git reset --hard` there.
var sourceNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// LoadSources reads and validates the sources catalog.
func LoadSources(path string) ([]Source, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	srcs, err := ParseSources(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return srcs, nil
}

// ParseSources parses and validates sources.yml content. Every source needs
// a unique name that is a single safe path segment and a kind of "git" or
// "http"; enabled sources also need a url, and any url given must pass
// ValidateURL.
func ParseSources(b []byte) ([]Source, error) {
	var f sourcesFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i, s := range f.Sources {
		if !sourceNameRe.MatchString(s.Name) {
			return nil, fmt.Errorf("source %d: invalid name %q (want letters, digits, '.', '_', '-')", i+1, s.Name)
		}
		if seen[s.Name] {
			return nil, fmt.Errorf("source %q: duplicate name", s.Name)
		}
		seen[s.Name] = true
		if s.Kind != "git" && s.Kind != "http" {
			return nil, fmt.Errorf("source %q: unknown kind %q (want git or http)", s.Name, s.Kind)
		}
		if s.Enabled && s.URL == "" {
			return nil, fmt.Errorf("source %q: enabled but has no url", s.Name)
		}
		if s.URL != "" {
			if err := ValidateURL(s.URL); err != nil {
				return nil, fmt.Errorf("source %q: %w", s.Name, err)
			}
		}
	}
	return f.Sources, nil
}

// ValidateURL accepts only plain https://host/... URLs. The url is passed to
// git and to the HTTP client, so a leading '-' (read by git as an option,
// CWE-88), other transports (file://, ssh://, ext::), embedded credentials,
// whitespace and control characters are all rejected (issue #24).
func ValidateURL(raw string) error {
	if raw == "" {
		return fmt.Errorf("invalid url: empty")
	}
	if strings.HasPrefix(raw, "-") {
		return fmt.Errorf("invalid url %q: must not start with '-'", raw)
	}
	for _, r := range raw {
		if r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) {
			return fmt.Errorf("invalid url %q: whitespace, control or non-ASCII character", raw)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid url %q: %v", raw, err)
	}
	if u.Scheme != "https" || !strings.HasPrefix(raw, "https://") {
		return fmt.Errorf("invalid url %q: scheme must be https", raw)
	}
	if u.Opaque != "" || u.User != nil {
		return fmt.Errorf("invalid url %q: credentials or opaque form not allowed", raw)
	}
	host := u.Hostname()
	if host == "" || strings.HasPrefix(host, "-") {
		return fmt.Errorf("invalid url %q: missing or invalid host", raw)
	}
	return nil
}

// Enabled returns only sources with enabled: true.
func Enabled(srcs []Source) []Source {
	var out []Source
	for _, s := range srcs {
		if s.Enabled {
			out = append(out, s)
		}
	}
	return out
}
