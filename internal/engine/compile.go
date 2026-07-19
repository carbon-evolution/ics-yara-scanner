// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Package engine compiles rules and scans files/firmware with YARA-X.
package engine

import (
	"os"
	"path/filepath"
	"strings"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// CompileDir compiles every *.yar under dir (excluding _broken/) into a
// single YARA-X Rules object, returning it and the count of files added.
func CompileDir(dir string) (*yara_x.Rules, int, error) {
	c, err := yara_x.NewCompiler()
	if err != nil {
		return nil, 0, err
	}
	n := 0
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "_broken" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".yar") && !strings.HasSuffix(p, ".yara") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if aerr := c.AddSource(string(b)); aerr != nil {
			// Already-validated rules shouldn't fail here; skip if they do.
			return nil
		}
		n++
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return c.Build(), n, nil
}
