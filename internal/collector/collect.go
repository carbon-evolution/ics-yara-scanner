// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/carbon-evolution/ics-yara-scanner/internal/attack"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// Result summarizes an update run.
type Result struct {
	Index      *index.Index
	Broken     int
	Duplicates int
	Errors     []string // non-fatal source-level errors (e.g. clone failed)
}

// Collect runs the full pipeline and writes rules/ + index.json under work.
// Source-level failures (a repo that will not clone) are recorded in
// Result.Errors and skipped rather than aborting the whole run.
func Collect(srcs []Source, work string) (*Result, error) {
	cache := filepath.Join(work, "cache")
	rulesDir := filepath.Join(work, "rules")
	brokenDir := filepath.Join(rulesDir, "_broken")
	if err := os.RemoveAll(rulesDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		return nil, err
	}

	mapper := attack.NewMapper()
	res := &Result{Index: &index.Index{}}
	idx := res.Index
	byHash := map[string]int{}     // rule body hash -> position in idx.Rules
	usedNames := map[string]bool{} // dest path guard for name collisions

	for _, s := range Enabled(srcs) {
		dir, err := Fetch(s, cache)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", s.Name, firstLine(err.Error())))
			continue
		}
		files, err := selectFiles(dir, s.Paths)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: walk: %v", s.Name, err))
			continue
		}
		for _, fp := range files {
			raw, err := os.ReadFile(fp)
			if err != nil {
				continue
			}
			parsed, err := SplitRules(string(raw))
			if err != nil && len(parsed) > 0 {
				// Truncated trailing rule: keep the complete rules before it.
				rel, _ := filepath.Rel(dir, fp)
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %s: %v", s.Name, filepath.ToSlash(rel), err))
			}
			if len(parsed) == 0 {
				continue // not a parseable rule file; skip
			}
			for _, pr := range parsed {
				if err := Validate(pr.Body); err != nil {
					quarantine(brokenDir, s.Name, pr.Name, pr.Body, err)
					res.Broken++
					continue
				}
				h := pr.Hash()
				if pos, dup := byHash[h]; dup {
					idx.Rules[pos].Duplicates = append(idx.Rules[pos].Duplicates, s.Name)
					res.Duplicates++
					continue
				}
				dest := uniqueDest(rulesDir, s.Name, pr.Name, usedNames)
				if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(dest, []byte(pr.Body), 0o644); err != nil {
					return nil, err
				}
				rel, _ := filepath.Rel(rulesDir, dest)
				fam := firstFamily(s.Families)
				idx.Rules = append(idx.Rules, index.Rule{
					Name:     pr.Name,
					Source:   s.Name,
					File:     filepath.ToSlash(rel),
					Family:   fam,
					License:  s.License,
					Attack:   mapper.ForFamily(fam),
					BodyHash: h,
				})
				byHash[h] = len(idx.Rules) - 1
			}
		}
	}

	if err := idx.Save(filepath.Join(rulesDir, "index.json")); err != nil {
		return nil, err
	}
	return res, nil
}

// uniqueDest builds rules/<source>/<name>.yar, disambiguating collisions
// (same rule name, different body) with a numeric suffix.
func uniqueDest(rulesDir, source, name string, used map[string]bool) string {
	base := filepath.Join(rulesDir, source, name+".yar")
	if !used[base] {
		used[base] = true
		return base
	}
	for i := 2; ; i++ {
		alt := filepath.Join(rulesDir, source, fmt.Sprintf("%s_%d.yar", name, i))
		if !used[alt] {
			used[alt] = true
			return alt
		}
	}
}

func firstFamily(f []string) string {
	if len(f) > 0 {
		return f[0]
	}
	return ""
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func quarantine(brokenDir, source, name, body string, cause error) {
	d := filepath.Join(brokenDir, source)
	os.MkdirAll(d, 0o755)
	fn := filepath.Join(d, name+".yar")
	for i := 2; fileExists(fn); i++ {
		fn = filepath.Join(d, fmt.Sprintf("%s_%d.yar", name, i))
	}
	os.WriteFile(fn, []byte(body), 0o644)
	os.WriteFile(strings.TrimSuffix(fn, ".yar")+".reason.txt", []byte(firstLine(cause.Error())), 0o644)
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// selectFiles returns files under dir matching any of the glob patterns.
// Patterns support "**" as "any depth" via a simple prefix walk.
func selectFiles(dir string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		patterns = []string{"**/*.yar", "**/*.yara"}
	}
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		for _, pat := range patterns {
			if matchGlob(pat, rel) {
				out = append(out, p)
				return nil
			}
		}
		return nil
	})
	return out, err
}

// matchGlob matches a slash-separated relative path against a pattern,
// segment by segment. A "**" segment matches zero or more whole path
// segments; every other segment uses path.Match semantics. So
// "malware/**/*.yar" only matches files under malware/, "dir/**" matches
// everything under dir/, and "a/**/b/*.yar" matches a/x/y/b/z.yar.
//
// Matching is a dynamic programme over (pattern, path) segment positions,
// so it runs in O(len(pattern) * len(path)) segments even with many "**".
func matchGlob(pattern, name string) bool {
	pat := strings.Split(pattern, "/")
	seg := strings.Split(name, "/")
	// reach[j] is true when the pattern so far can consume exactly seg[:j].
	reach := make([]bool, len(seg)+1)
	reach[0] = true
	for _, p := range pat {
		next := make([]bool, len(seg)+1)
		if p == "**" {
			for j, hit := 0, false; j <= len(seg); j++ {
				hit = hit || reach[j]
				next[j] = hit
			}
		} else {
			for j := 0; j < len(seg); j++ {
				if reach[j] {
					if ok, _ := path.Match(p, seg[j]); ok {
						next[j+1] = true
					}
				}
			}
		}
		reach = next
	}
	return reach[len(seg)]
}
