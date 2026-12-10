// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// localUpstream lets git use file:// for the duration of a test and returns
// a helper that runs git in a scratch upstream repository. Commits and tags
// are unsigned and use a fixed identity, whatever the user's git config.
func localUpstream(t *testing.T) (repo string, git func(args ...string) string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	oldBase, oldProto := gitBase, gitAllowedProtocols
	gitBase = append(append([]string{}, gitBase...), "-c", "protocol.file.allow=always")
	gitAllowedProtocols = "https:file"
	t.Cleanup(func() { gitBase, gitAllowedProtocols = oldBase, oldProto })

	repo = filepath.Join(t.TempDir(), "upstream")
	git = func(args ...string) string {
		t.Helper()
		full := append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
			"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"}, args...)
		out, err := exec.Command("git", full...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	os.MkdirAll(repo, 0o755)
	git("init", "--quiet")
	return repo, git
}

// Issue #27: the checked-out commit is recorded, a refresh moves to the new
// head, and a ref pins a tag or commit.
func TestFetchGitRecordsCommit(t *testing.T) {
	repo, git := localUpstream(t)
	url := "file://" + repo
	os.WriteFile(filepath.Join(repo, "a.yar"), []byte("rule A { condition: true }"), 0o644)
	git("add", ".")
	git("commit", "--quiet", "-m", "one")
	c1 := git("rev-parse", "HEAD")
	git("tag", "v1")

	dir := filepath.Join(t.TempDir(), "cache", "src")
	got, err := fetchGit(url, "", dir)
	if err != nil || got != c1 {
		t.Fatalf("clone: commit %q err %v, want %s", got, err, c1)
	}

	os.WriteFile(filepath.Join(repo, "b.yar"), []byte("rule B { condition: true }"), 0o644)
	git("add", ".")
	git("commit", "--quiet", "-m", "two")
	c2 := git("rev-parse", "HEAD")
	junk := filepath.Join(dir, "untracked.yar")
	os.WriteFile(junk, []byte("rule Junk { condition: true }"), 0o644)

	if got, err = fetchGit(url, "", dir); err != nil || got != c2 {
		t.Fatalf("refresh: commit %q err %v, want %s", got, err, c2)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.yar")); err != nil {
		t.Fatal("refresh did not update the work tree")
	}
	if _, err := os.Stat(junk); !os.IsNotExist(err) {
		t.Fatal("untracked file survived; work tree must equal the recorded commit")
	}

	for _, ref := range []string{"v1", c1} {
		if got, err = fetchGit(url, ref, dir); err != nil || got != c1 {
			t.Fatalf("ref %s: commit %q err %v, want %s", ref, got, err, c1)
		}
		if _, err := os.Stat(filepath.Join(dir, "b.yar")); !os.IsNotExist(err) {
			t.Fatalf("ref %s: work tree not at the pinned commit", ref)
		}
	}
	// A fresh clone honours the ref too.
	if got, err = fetchGit(url, "v1", filepath.Join(t.TempDir(), "fresh")); err != nil || got != c1 {
		t.Fatalf("fresh pinned clone: %q %v", got, err)
	}
}

// Issue #27: a failed reset used to be ignored, leaving stale content.
func TestFetchGitReportsFailedRefresh(t *testing.T) {
	repo, git := localUpstream(t)
	url := "file://" + repo
	os.WriteFile(filepath.Join(repo, "a.yar"), []byte("rule A { condition: true }"), 0o644)
	git("add", ".")
	git("commit", "--quiet", "-m", "one")
	dir := filepath.Join(t.TempDir(), "src")
	if _, err := fetchGit(url, "", dir); err != nil {
		t.Fatal(err)
	}

	// Fetch succeeds, reset cannot take the index lock.
	lock := filepath.Join(dir, ".git", "index.lock")
	os.WriteFile(lock, nil, 0o644)
	if _, err := fetchGit(url, "", dir); err == nil || !strings.Contains(err.Error(), "git reset") {
		t.Fatalf("failed reset not reported: %v", err)
	}
	os.Remove(lock)

	if _, err := fetchGit(url, "no-such-tag", dir); err == nil || !strings.Contains(err.Error(), "git fetch") {
		t.Fatalf("missing ref not reported: %v", err)
	}

	// Upstream gone: refresh fails loudly.
	os.RemoveAll(repo)
	if _, err := fetchGit(url, "", dir); err == nil {
		t.Fatal("refresh from a missing upstream succeeded")
	}
}

// A cached clone whose origin differs from sources.yml is replaced.
func TestFetchGitReclonesOnURLChange(t *testing.T) {
	repoA, gitA := localUpstream(t)
	os.WriteFile(filepath.Join(repoA, "a.yar"), []byte("rule A { condition: true }"), 0o644)
	gitA("add", ".")
	gitA("commit", "--quiet", "-m", "a")

	repoB := filepath.Join(t.TempDir(), "other")
	os.MkdirAll(repoB, 0o755)
	gitB := func(args ...string) string {
		full := append([]string{"-C", repoB, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)
		out, err := exec.Command("git", full...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	gitB("init", "--quiet")
	os.WriteFile(filepath.Join(repoB, "b.yar"), []byte("rule B { condition: true }"), 0o644)
	gitB("add", ".")
	gitB("commit", "--quiet", "-m", "b")
	cB := gitB("rev-parse", "HEAD")

	dir := filepath.Join(t.TempDir(), "src")
	if _, err := fetchGit("file://"+repoA, "", dir); err != nil {
		t.Fatal(err)
	}
	got, err := fetchGit("file://"+repoB, "", dir)
	if err != nil || got != cB {
		t.Fatalf("after url change: %q %v, want %s", got, err, cB)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.yar")); !os.IsNotExist(err) {
		t.Fatal("content of the old url survived")
	}
}

// Collect records per-source provenance and per-rule commits in index.json,
// and lists sources that failed.
func TestCollectRecordsProvenance(t *testing.T) {
	work := t.TempDir()
	src := filepath.Join(t.TempDir(), "good")
	os.MkdirAll(src, 0o755)
	os.WriteFile(filepath.Join(src, "r.yar"), []byte("rule Good1 { condition: true }\nrule Good2 { condition: false }\n"), 0o644)
	const commit = "0123456789abcdef0123456789abcdef01234567"

	old := fetchSource
	fetchSource = func(s Source, cache string) (Fetched, error) {
		if s.Name == "bad" {
			return Fetched{}, errors.New("git reset to HEAD failed, refusing stale content\nmore")
		}
		return Fetched{Dir: src, Commit: commit}, nil
	}
	t.Cleanup(func() { fetchSource = old })

	res, err := Collect([]Source{
		{Name: "good", Kind: "git", URL: "https://example.org/good.git", Ref: "v1", Enabled: true},
		{Name: "bad", Kind: "git", URL: "https://example.org/bad.git", Enabled: true},
	}, work)
	if err != nil {
		t.Fatal(err)
	}
	idx, err := index.Load(filepath.Join(work, "rules", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	if idx.GeneratedAt == "" || len(idx.Sources) != 2 {
		t.Fatalf("index provenance: %+v", idx)
	}
	g, b := idx.Sources[0], idx.Sources[1]
	if g.Name != "good" || g.Commit != commit || g.Ref != "v1" || g.Rules != 2 || g.Error != "" {
		t.Fatalf("good source: %+v", g)
	}
	if b.Name != "bad" || b.Commit != "" || !strings.Contains(b.Error, "refusing stale content") || strings.Contains(b.Error, "\n") {
		t.Fatalf("bad source: %+v", b)
	}
	for _, r := range idx.Rules {
		if r.Commit != commit {
			t.Fatalf("rule %s commit %q", r.Name, r.Commit)
		}
	}
	if len(res.Errors) != 1 || !strings.HasPrefix(res.Errors[0], "bad: ") {
		t.Fatalf("errors: %q", res.Errors)
	}
	raw, _ := os.ReadFile(filepath.Join(work, "rules", "index.json"))
	var generic map[string]any
	json.Unmarshal(raw, &generic)
	if _, ok := generic["sources"]; !ok || !strings.Contains(string(raw), `"commit": "`+commit) {
		t.Fatalf("index.json lacks provenance:\n%s", raw)
	}
}

func TestParseSourcesRef(t *testing.T) {
	ok := []string{"v1.2.3", "main", "release/2026", "0123456789abcdef0123456789abcdef01234567"}
	bad := []string{"-x", "--upload-pack=x", "a..b", "x.lock", "a b", "a/", "a//b", "@{-1}", "a\x00b", "a.", strings.Repeat("a", 201)}
	doc := func(kind, ref string) []byte {
		b, _ := json.Marshal(map[string]any{"sources": []map[string]any{{
			"name": "s", "kind": kind, "url": "https://example.org/x", "ref": ref, "enabled": true}}})
		return b // JSON is valid YAML
	}
	for _, r := range ok {
		srcs, err := ParseSources(doc("git", r))
		if err != nil || srcs[0].Ref != r {
			t.Errorf("ref %q rejected: %v", r, err)
		}
	}
	for _, r := range bad {
		if _, err := ParseSources(doc("git", r)); err == nil {
			t.Errorf("ref %q accepted", r)
		}
	}
	if _, err := ParseSources(doc("http", "v1")); err == nil {
		t.Error("ref on an http source accepted")
	}
}
