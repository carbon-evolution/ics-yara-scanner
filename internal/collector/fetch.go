// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"
)

// Limits for kind: http sources (issue #24). Variables so tests can lower them.
var (
	httpTimeout        = 2 * time.Minute
	maxHTTPBytes int64 = 64 << 20 // 64 MiB is far above any single rule file
)

// gitBase restricts git to the https transport whatever the url says, so
// file://, ssh://, ext:: and friends are refused by git itself as well as by
// ValidateURL. GIT_TERMINAL_PROMPT=0 stops a moved repo from hanging on a
// credential prompt.
var gitBase = []string{"-c", "protocol.allow=never", "-c", "protocol.https.allow=always"}

func gitEnv() []string {
	return append(os.Environ(), "GIT_ALLOW_PROTOCOL=https", "GIT_TERMINAL_PROMPT=0")
}

// gitCloneArgs builds the clone argument vector. "--" ends option parsing so
// a url or dir beginning with '-' can never be read as a git option (CWE-88).
func gitCloneArgs(url, dir string) []string {
	return append(append([]string{}, gitBase...), "clone", "--quiet", "--depth", "1", "--", url, dir)
}

func gitFetchArgs(dir string) []string {
	return append(append([]string{}, gitBase...), "-C", dir, "fetch", "--quiet", "--depth", "1", "--", "origin")
}

func runGit(args []string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Env = gitEnv()
	return cmd.CombinedOutput()
}

// Fetch retrieves a source into cache/<name> and returns the local dir.
// git sources are shallow-cloned (or refreshed if already present); http
// sources download the single URL into the dir.
func Fetch(s Source, cacheRoot string) (string, error) {
	if err := ValidateURL(s.URL); err != nil {
		return "", fmt.Errorf("source %s: %w", s.Name, err)
	}
	dir := filepath.Join(cacheRoot, s.Name)
	switch s.Kind {
	case "git":
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			// Refresh existing shallow clone to latest default branch.
			if out, err := runGit(gitFetchArgs(dir)); err != nil {
				return "", fmt.Errorf("git fetch %s: %v\n%s", s.Name, err, out)
			}
			// best-effort; some repos lack origin/HEAD ref
			runGit(append(append([]string{}, gitBase...), "-C", dir, "reset", "--hard", "--quiet", "origin/HEAD", "--"))
			return dir, nil
		}
		if out, err := runGit(gitCloneArgs(s.URL, dir)); err != nil {
			return "", fmt.Errorf("git clone %s: %v\n%s", s.Name, err, out)
		}
		return dir, nil
	case "http":
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return dir, fetchHTTP(newHTTPClient(), s.URL, filepath.Join(dir, httpFileName(s.URL)), maxHTTPBytes)
	default:
		return "", fmt.Errorf("source %s: unknown kind %q", s.Name, s.Kind)
	}
}

// httpFileName is a fixed name; only the extension follows the url, so the
// default "**/*.yar" / "**/*.yara" globs still select it.
func httpFileName(url string) string {
	if strings.EqualFold(path.Ext(strings.SplitN(url, "?", 2)[0]), ".yara") {
		return "download.yara"
	}
	return "download.yar"
}

// newHTTPClient has an overall timeout and refuses redirects to anything
// that is not https.
func newHTTPClient() *http.Client {
	return &http.Client{
		Timeout: httpTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" {
				return fmt.Errorf("redirect to non-https url %s refused", req.URL.Redacted())
			}
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			return nil
		},
	}
}

// errTooLarge is returned when an http source exceeds the size cap.
var errTooLarge = errors.New("response exceeds size limit")

// fetchHTTP downloads url into dest, reading at most max bytes. The body is
// written to a temp file and renamed into place only when complete, so an
// oversized or failed download leaves no partial file behind.
func fetchHTTP(client *http.Client, url, dest string, max int64) error {
	resp, err := client.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	if resp.ContentLength > max {
		return fmt.Errorf("GET %s: %w (%d > %d bytes)", url, errTooLarge, resp.ContentLength, max)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	n, err := io.Copy(tmp, io.LimitReader(resp.Body, max+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if n > max {
		return fmt.Errorf("GET %s: %w (more than %d bytes)", url, errTooLarge, max)
	}
	return os.Rename(tmp.Name(), dest)
}
