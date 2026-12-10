// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/carbon-evolution/ics-yara-scanner/internal/attack"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// Result summarizes an update run.
type Result struct {
	Index      *index.Index
	Broken     int
	Duplicates int
	Skipped    int      // matching entries skipped as symlinks / non-regular files
	Errors     []string // non-fatal source-level errors (e.g. clone failed)
}

// fetchSource is Fetch; a variable so tests can run Collect offline.
var fetchSource = Fetch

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
	res := &Result{Index: &index.Index{GeneratedAt: time.Now().UTC().Format(time.RFC3339)}}
	idx := res.Index
	byHash := map[string]int{}     // rule body hash -> position in idx.Rules
	usedNames := map[string]bool{} // dest path guard for name collisions

	for _, s := range Enabled(srcs) {
		prov := index.Source{Name: s.Name, Kind: s.Kind, URL: s.URL, Ref: s.Ref}
		got, err := fetchSource(s, cache)
		if err != nil {
			msg := firstLine(err.Error())
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", s.Name, msg))
			prov.Error = msg
			idx.Sources = append(idx.Sources, prov)
			continue
		}
		prov.Commit, prov.ContentSHA256 = got.Commit, got.ContentSHA256
		dir := got.Dir
		before := len(idx.Rules)
		files, skipped, err := selectFiles(dir, s.Paths)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: walk: %v", s.Name, err))
			prov.Error = "walk: " + firstLine(err.Error())
			idx.Sources = append(idx.Sources, prov)
			continue
		}
		res.Skipped += len(skipped)
		for _, sk := range skipped {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: skipped %s", s.Name, sk))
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
					Commit:   got.Commit,
				})
				byHash[h] = len(idx.Rules) - 1
			}
		}
		prov.Rules = len(idx.Rules) - before
		idx.Sources = append(idx.Sources, prov)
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

// selectFiles returns regular files under dir matching any of the glob
// patterns. Patterns support "**" as "any depth" (see matchGlob).
//
// dir is a clone of an untrusted repository, so a matching entry is kept only
// if it is a regular file and its resolved path stays inside dir: symlinks,
// devices and the like are skipped and reported in skipped as
// "<rel>: <reason>" (CWE-59, issue #23). WalkDir does not descend into
// symlinked directories.
func selectFiles(dir string, patterns []string) (files, skipped []string, err error) {
	if len(patterns) == 0 {
		patterns = []string{"**/*.yar", "**/*.yara"}
	}
	root, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return nil, nil, err
	}
	root, err = filepath.Abs(root)
	if err != nil {
		return nil, nil, err
	}
	// Walk the resolved root: WalkDir does not descend into a root that is
	// itself a symlink. Returned paths keep the caller's dir prefix.
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		matched := false
		for _, pat := range patterns {
			if matchGlob(pat, rel) {
				matched = true
				break
			}
		}
		if !matched {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			skipped = append(skipped, rel+": symlink")
			return nil
		}
		if !d.Type().IsRegular() {
			skipped = append(skipped, rel+": not a regular file")
			return nil
		}
		if !insideRoot(root, p) {
			skipped = append(skipped, rel+": resolves outside the source checkout")
			return nil
		}
		files = append(files, filepath.Join(dir, filepath.FromSlash(rel)))
		return nil
	})
	return files, skipped, err
}

// insideRoot reports whether p, with every symlink resolved, lies under root
// (itself already resolved and absolute).
func insideRoot(root, p string) bool {
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		return false
	}
	real, err = filepath.Abs(real)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(root, real)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel)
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
