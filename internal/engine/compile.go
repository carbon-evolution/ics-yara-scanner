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
// skipped lists what could not be read or compiled, as "<path in dir>:
// <reason>": a scan with those rules missing is not a complete one.
//
// Sources often publish different rules under one name. The compiler rejects
// the second of those, so a rejected file is tried again in a namespace of its
// own; only a file that fails there too is skipped.
func CompileDir(dir string) (rules *yara_x.Rules, n int, skipped []string, err error) {
	c, err := yara_x.NewCompiler()
	if err != nil {
		return nil, 0, nil, err
	}
	skip := func(p string, reason error) {
		rel, rerr := filepath.Rel(dir, p)
		if rerr != nil {
			rel = p
		}
		// Compiler errors span several lines; the first says what is wrong.
		msg, _, _ := strings.Cut(reason.Error(), "\n")
		skipped = append(skipped, rel+": "+msg)
	}
	type source struct{ path, text string }
	var retry []source
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			if p != dir { // a missing rules folder is reported as "no rules"
				skip(p, err)
			}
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
			skip(p, rerr)
			return nil
		}
		if aerr := c.AddSource(string(b)); aerr != nil {
			retry = append(retry, source{p, string(b)})
			return nil
		}
		n++
		return nil
	})
	if err != nil {
		return nil, 0, nil, err
	}
	for _, s := range retry {
		c.NewNamespace(s.path)
		if aerr := c.AddSource(s.text); aerr != nil {
			skip(s.path, aerr)
			continue
		}
		n++
	}
	return c.Build(), n, skipped, nil
}
