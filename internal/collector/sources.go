// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"os"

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

// LoadSources parses the sources catalog.
func LoadSources(path string) ([]Source, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f sourcesFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f.Sources, nil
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
