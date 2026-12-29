// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// DefaultScanTimeout is the per-file YARA-X timeout when Options.Timeout is
// zero (issue #25).
const DefaultScanTimeout = 60 * time.Second

// ScanTree walks root and scans every regular file under the size cap,
// using a bounded pool of workers, each with its own Scanner (YARA-X
// scanners are not safe for concurrent use). Each file is scanned under
// opt.Timeout; a file that hits it is counted in Stats.Timeouts and its
// partial matches are dropped.
//
// A root that is itself a symlink is followed, since the user named it;
// links inside the tree are not. Pipes, sockets and devices are never opened
// (opening a pipe blocks until a writer appears): inside the tree they count
// as Stats.Skipped, as the root they are an error (issue #40).
func ScanTree(rules *yara_x.Rules, root string, opt Options) ([]Finding, Stats, error) {
	if opt.Workers <= 0 {
		opt.Workers = 4
	}
	if opt.MaxSizeBytes <= 0 {
		opt.MaxSizeBytes = 200 << 20
	}
	if opt.Timeout <= 0 {
		opt.Timeout = DefaultScanTimeout
	}

	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, Stats{}, err
	}
	if info, err := os.Stat(realRoot); err != nil {
		return nil, Stats{}, err
	} else if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, Stats{}, fmt.Errorf("%s is not a regular file or folder", root)
	}

	paths := make(chan string)
	var findings []Finding
	var stats Stats
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := yara_x.NewScanner(rules)
			defer sc.Destroy()
			sc.SetTimeout(opt.Timeout)
			for p := range paths {
				fs, err := scanFile(sc, p)
				mu.Lock()
				if errors.Is(err, yara_x.ErrTimeout) {
					stats.Timeouts++
				} else if err != nil {
					stats.Errors++
				} else {
					stats.Scanned++
					findings = append(findings, fs...)
				}
				mu.Unlock()
			}
		}()
	}

	walkErr := filepath.WalkDir(realRoot, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			mu.Lock()
			stats.Errors++
			mu.Unlock()
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !d.Type().IsRegular() {
			mu.Lock()
			stats.Skipped++
			mu.Unlock()
			return nil
		}
		info, err := d.Info()
		if err != nil {
			mu.Lock()
			stats.Errors++
			mu.Unlock()
			return nil
		}
		// Report paths under the name the user typed, not the link's target.
		rel, err := filepath.Rel(realRoot, p)
		if err != nil {
			return err
		}
		shown := filepath.Join(root, rel)
		if info.Size() > opt.MaxSizeBytes {
			mu.Lock()
			stats.Skipped++
			stats.TooLarge = append(stats.TooLarge, shown)
			mu.Unlock()
			return nil
		}
		paths <- shown
		return nil
	})
	close(paths)
	wg.Wait()
	return findings, stats, walkErr
}

func scanFile(sc *yara_x.Scanner, path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res, err := sc.Scan(data)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	var out []Finding
	byRule := map[string]int{} // rules of one name (see CompileDir) give one finding
	for _, r := range res.MatchingRules() {
		var ids []string
		for _, p := range r.Patterns() {
			if len(p.Matches()) > 0 {
				ids = append(ids, p.Identifier())
			}
		}
		if i, seen := byRule[r.Identifier()]; seen {
			for _, id := range ids {
				if !slices.Contains(out[i].Strings, id) {
					out[i].Strings = append(out[i].Strings, id)
				}
			}
			continue
		}
		byRule[r.Identifier()] = len(out)
		out = append(out, Finding{
			Rule:    r.Identifier(),
			File:    path,
			Strings: ids,
			SHA256:  hash,
		})
	}
	return out, nil
}
