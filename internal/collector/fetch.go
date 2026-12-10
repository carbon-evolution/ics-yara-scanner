// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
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

// gitAllowedProtocols is GIT_ALLOW_PROTOCOL for every git call. A variable
// only so tests can add "file" to use a local upstream.
var gitAllowedProtocols = "https"

func gitEnv() []string {
	return append(os.Environ(), "GIT_ALLOW_PROTOCOL="+gitAllowedProtocols, "GIT_TERMINAL_PROMPT=0")
}

// gitCloneArgs builds the clone argument vector. "--" ends option parsing so
// a url or dir beginning with '-' can never be read as a git option (CWE-88).
func gitCloneArgs(url, dir string) []string {
	return append(append([]string{}, gitBase...), "clone", "--quiet", "--depth", "1", "--", url, dir)
}

// gitFetchArgs fetches ref ("HEAD" for the remote default branch, or a
// branch, tag or full commit id) from origin into FETCH_HEAD.
func gitFetchArgs(dir, ref string) []string {
	return append(append([]string{}, gitBase...), "-C", dir, "fetch", "--quiet", "--depth", "1", "--", "origin", ref)
}

func gitIn(dir string, args ...string) []string {
	return append(append(append([]string{}, gitBase...), "-C", dir), args...)
}

func runGit(args []string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Env = gitEnv()
	return cmd.CombinedOutput()
}

// Fetched describes what Fetch retrieved, for the provenance record in
// index.json (issue #27).
type Fetched struct {
	Dir           string // local checkout or download dir
	Commit        string // git: full commit id checked out
	ContentSHA256 string // http: SHA-256 of the downloaded file
}

// Fetch retrieves a source into cache/<name>. git sources are shallow-cloned,
// or refreshed if already present, and checked out at s.Ref (default: the
// remote's default branch head); the commit id is returned. http sources
// download the single URL and return its SHA-256. Any failed step, including
// the reset of an existing clone, is an error: stale content is never used
// silently.
func Fetch(s Source, cacheRoot string) (Fetched, error) {
	if err := ValidateURL(s.URL); err != nil {
		return Fetched{}, fmt.Errorf("source %s: %w", s.Name, err)
	}
	dir := filepath.Join(cacheRoot, s.Name)
	switch s.Kind {
	case "git":
		commit, err := fetchGit(s.URL, s.Ref, dir)
		if err != nil {
			return Fetched{}, fmt.Errorf("source %s: %w", s.Name, err)
		}
		return Fetched{Dir: dir, Commit: commit}, nil
	case "http":
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Fetched{}, err
		}
		sum, err := fetchHTTP(newHTTPClient(), s.URL, filepath.Join(dir, httpFileName(s.URL)), maxHTTPBytes)
		if err != nil {
			return Fetched{}, err
		}
		return Fetched{Dir: dir, ContentSHA256: sum}, nil
	default:
		return Fetched{}, fmt.Errorf("source %s: unknown kind %q", s.Name, s.Kind)
	}
}

// fetchGit makes dir a shallow checkout of url at ref and returns the commit
// id. An existing clone whose origin is a different url (sources.yml was
// edited) is discarded and cloned again.
func fetchGit(url, ref, dir string) (string, error) {
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		out, err := runGit(gitIn(dir, "remote", "get-url", "origin"))
		if err != nil || strings.TrimSpace(string(out)) != url {
			if err := os.RemoveAll(dir); err != nil {
				return "", err
			}
		}
	}
	fresh := false
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		// No usable clone: clear any leftover of a failed one and clone.
		if err := os.RemoveAll(dir); err != nil {
			return "", err
		}
		if out, err := runGit(gitCloneArgs(url, dir)); err != nil {
			return "", fmt.Errorf("git clone: %v\n%s", err, out)
		}
		fresh = true
	}
	if !fresh || ref != "" {
		if err := checkoutRef(dir, ref); err != nil {
			return "", err
		}
	}
	commit, err := headCommit(dir)
	if err != nil {
		return "", err
	}
	if fullCommitRe.MatchString(ref) && !strings.EqualFold(commit, ref) {
		return "", fmt.Errorf("checked out %s, but ref pins %s", commit, ref)
	}
	return commit, nil
}

// checkoutRef fetches ref (or the remote HEAD) and makes the work tree match
// it exactly: reset --hard, then remove anything untracked.
func checkoutRef(dir, ref string) error {
	if ref == "" {
		ref = "HEAD"
	}
	if out, err := runGit(gitFetchArgs(dir, ref)); err != nil {
		return fmt.Errorf("git fetch %s: %v\n%s", ref, err, out)
	}
	if out, err := runGit(gitIn(dir, "reset", "--hard", "--quiet", "FETCH_HEAD", "--")); err != nil {
		return fmt.Errorf("git reset to %s failed, refusing stale content: %v\n%s", ref, err, out)
	}
	if out, err := runGit(gitIn(dir, "clean", "-ffdxq")); err != nil {
		return fmt.Errorf("git clean: %v\n%s", err, out)
	}
	return nil
}

var fullCommitRe = regexp.MustCompile(`^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$`)

// headCommit returns the full id of the commit checked out in dir.
func headCommit(dir string) (string, error) {
	out, err := runGit(gitIn(dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"))
	c := strings.TrimSpace(string(out))
	if err != nil || !fullCommitRe.MatchString(c) {
		return "", fmt.Errorf("git rev-parse HEAD: %v %s", err, c)
	}
	return strings.ToLower(c), nil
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

// fetchHTTP downloads url into dest, reading at most max bytes, and returns
// the SHA-256 of the body. The body is written to a temp file and renamed
// into place only when complete, so an oversized or failed download leaves
// no partial file behind.
func fetchHTTP(client *http.Client, url, dest string, max int64) (string, error) {
	resp, err := client.Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	if resp.ContentLength > max {
		return "", fmt.Errorf("GET %s: %w (%d > %d bytes)", url, errTooLarge, resp.ContentLength, max)
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".download-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, max+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return "", err
	}
	if n > max {
		return "", fmt.Errorf("GET %s: %w (more than %d bytes)", url, errTooLarge, max)
	}
	if err := os.Rename(tmp.Name(), dest); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
