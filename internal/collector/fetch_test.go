// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Issue #24: every git invocation that takes a url or path ends option
// parsing with "--" first.
func TestGitArgsEndOptions(t *testing.T) {
	args := gitCloneArgs("-u", "-dir")
	n := len(args)
	if args[n-3] != "--" || args[n-2] != "-u" || args[n-1] != "-dir" {
		t.Fatalf("clone args: %q", args)
	}
	f := gitFetchArgs("dir", "-ref")
	if f[len(f)-3] != "--" || f[len(f)-2] != "origin" || f[len(f)-1] != "-ref" {
		t.Fatalf("fetch args: %q", f)
	}
	for _, a := range [][]string{args, f} {
		if !strings.Contains(strings.Join(a, " "), "protocol.allow=never") {
			t.Fatalf("protocol restriction missing: %q", a)
		}
	}
}

func TestFetchRejectsInvalidURL(t *testing.T) {
	cache := t.TempDir()
	for _, u := range []string{"--upload-pack=touch x", "file:///etc", "http://example.org/r.yar", ""} {
		for _, kind := range []string{"git", "http"} {
			if _, err := Fetch(Source{Name: "a", Kind: kind, URL: u}, cache); err == nil {
				t.Errorf("%s %q fetched", kind, u)
			}
		}
	}
	if entries, _ := os.ReadDir(cache); len(entries) != 0 {
		t.Fatalf("rejected fetches left files: %v", entries)
	}
}

// Even if validation were bypassed, a url beginning with '-' reaches git as
// a repository argument, not an option, and non-https transports are off.
func TestGitCloneOptionInjectionInert(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	marker := filepath.Join(dir, "pwned")
	out, err := runGit(gitCloneArgs("--upload-pack=touch "+marker, filepath.Join(dir, "clone")))
	if err == nil {
		t.Fatalf("clone of option-like url succeeded: %s", out)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("--upload-pack was interpreted as an option")
	}

	// A local repository over file:// is refused by the protocol policy.
	src := filepath.Join(dir, "src")
	if out, err := exec.Command("git", "init", "--quiet", src).CombinedOutput(); err != nil {
		t.Skipf("git init: %v %s", err, out)
	}
	if out, err := runGit(gitCloneArgs("file://"+src, filepath.Join(dir, "c2"))); err == nil {
		t.Fatalf("file:// clone allowed: %s", out)
	}
}

func TestFetchHTTP(t *testing.T) {
	body := "rule A { condition: true }"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok.yar":
			w.Write([]byte(body))
		case "/big.yar":
			w.Write([]byte(strings.Repeat("x", 100))) // chunked, no Content-Length
			w.(http.Flusher).Flush()
			w.Write([]byte(strings.Repeat("x", 100)))
		case "/slow.yar":
			time.Sleep(500 * time.Millisecond)
			w.Write([]byte(body))
		case "/redirect":
			http.Redirect(w, r, "http://example.org/x.yar", http.StatusFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	client := func(timeout time.Duration) *http.Client {
		c := newHTTPClient()
		c.Transport = srv.Client().Transport
		c.Timeout = timeout
		return c
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "download.yar")

	sum, err := fetchHTTP(client(5*time.Second), srv.URL+"/ok.yar", dest, 1024)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(dest); string(b) != body {
		t.Fatalf("got %q", b)
	}
	if want := sha256.Sum256([]byte(body)); sum != hex.EncodeToString(want[:]) {
		t.Fatalf("content sha256 = %s", sum)
	}
	os.Remove(dest)

	_, err = fetchHTTP(client(5*time.Second), srv.URL+"/big.yar", dest, 150)
	if !errors.Is(err, errTooLarge) {
		t.Fatalf("size cap: err = %v", err)
	}
	if _, err := fetchHTTP(client(5*time.Second), srv.URL+"/ok.yar", dest, 5); !errors.Is(err, errTooLarge) {
		t.Fatalf("Content-Length cap: err = %v", err)
	}
	if _, err := fetchHTTP(client(100*time.Millisecond), srv.URL+"/slow.yar", dest, 1024); err == nil {
		t.Fatal("timeout not enforced")
	}
	if _, err := fetchHTTP(client(5*time.Second), srv.URL+"/redirect", dest, 1024); err == nil || !strings.Contains(err.Error(), "non-https") {
		t.Fatalf("redirect to http: err = %v", err)
	}
	if _, err := fetchHTTP(client(5*time.Second), srv.URL+"/missing", dest, 1024); err == nil {
		t.Fatal("404 accepted")
	}
	// Failed downloads leave nothing behind.
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("leftover files: %v", entries)
	}
}

func TestHTTPFileName(t *testing.T) {
	cases := map[string]string{
		"https://e.org/x.yar":            "download.yar",
		"https://e.org/x.YARA?y=1":       "download.yara",
		"https://e.org/../../etc/passwd": "download.yar",
		"https://e.org/":                 "download.yar",
	}
	for u, want := range cases {
		if got := httpFileName(u); got != want {
			t.Errorf("%s: %s, want %s", u, got, want)
		}
	}
	if httpTimeout <= 0 || maxHTTPBytes <= 0 {
		t.Fatal("http limits must be set")
	}
}
