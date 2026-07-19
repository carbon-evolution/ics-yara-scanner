// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// Fetch retrieves a source into cache/<name> and returns the local dir.
// git sources are shallow-cloned (or refreshed if already present); http
// sources download the single URL into the dir.
func Fetch(s Source, cacheRoot string) (string, error) {
	dir := filepath.Join(cacheRoot, s.Name)
	switch s.Kind {
	case "git":
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			// Refresh existing shallow clone to latest default branch.
			cmd := exec.Command("git", "-C", dir, "fetch", "--quiet", "--depth", "1", "origin")
			if out, err := cmd.CombinedOutput(); err != nil {
				return "", fmt.Errorf("git fetch %s: %v\n%s", s.Name, err, out)
			}
			reset := exec.Command("git", "-C", dir, "reset", "--hard", "--quiet", "origin/HEAD")
			reset.Run() // best-effort; some repos lack origin/HEAD ref
			return dir, nil
		}
		cmd := exec.Command("git", "clone", "--quiet", "--depth", "1", s.URL, dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git clone %s: %v\n%s", s.Name, err, out)
		}
		return dir, nil
	case "http":
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return dir, fetchHTTP(s.URL, filepath.Join(dir, filepath.Base(s.URL)))
	default:
		return "", fmt.Errorf("source %s: unknown kind %q", s.Name, s.Kind)
	}
}

func fetchHTTP(url, dest string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}
