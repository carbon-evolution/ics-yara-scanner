// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package collector

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// offlineSources replaces the network: each named source serves one rule
// until it is listed in down.
func offlineSources(t *testing.T, down map[string]bool) []Source {
	t.Helper()
	root := t.TempDir()
	old := fetchSource
	t.Cleanup(func() { fetchSource = old })
	fetchSource = func(s Source, _ string) (Fetched, error) {
		if down[s.Name] {
			return Fetched{}, errors.New("network is unreachable")
		}
		dir := filepath.Join(root, s.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Fetched{}, err
		}
		body := "rule R_" + s.Name + ` { strings: $a="` + s.Name + `" condition: $a }`
		return Fetched{Dir: dir, Commit: "c-" + s.Name}, os.WriteFile(filepath.Join(dir, "r.yar"), []byte(body), 0o644)
	}
	return []Source{{Name: "a", Kind: "git", Enabled: true}, {Name: "b", Kind: "git", Enabled: true}}
}

func ruleFiles(t *testing.T, work string) []string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(work, "rules", "*", "R_*.yar"))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// Issue #39: an update that fetched nothing must not touch the rule set.
func TestCollectAllSourcesDownKeepsRules(t *testing.T) {
	work, down := t.TempDir(), map[string]bool{}
	srcs := offlineSources(t, down)
	if _, err := Collect(srcs, work); err != nil {
		t.Fatal(err)
	}
	indexPath := filepath.Join(work, "rules", "index.json")
	before, _ := os.ReadFile(indexPath)

	down["a"], down["b"] = true, true
	res, err := Collect(srcs, work)
	if !errors.Is(err, ErrNothingFetched) {
		t.Fatalf("err = %v, want ErrNothingFetched", err)
	}
	if res == nil || len(res.Errors) != 2 {
		t.Fatalf("per-source errors not reported: %+v", res)
	}
	if got := ruleFiles(t, work); len(got) != 2 {
		t.Fatalf("rules left = %v, want both", got)
	}
	if after, _ := os.ReadFile(indexPath); string(after) != string(before) {
		t.Fatal("index.json changed")
	}
}

// Issue #39: one unreachable source keeps its previously installed rules.
func TestCollectKeepsRulesOfFailedSource(t *testing.T) {
	work, down := t.TempDir(), map[string]bool{}
	srcs := offlineSources(t, down)
	if _, err := Collect(srcs, work); err != nil {
		t.Fatal(err)
	}
	down["b"] = true
	res, err := Collect(srcs, work)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Errors) != 1 || len(res.Index.Rules) != 2 || len(ruleFiles(t, work)) != 2 {
		t.Fatalf("errors=%v rules=%+v files=%v", res.Errors, res.Index.Rules, ruleFiles(t, work))
	}
	idx, err := index.Load(filepath.Join(work, "rules", "index.json"))
	if err != nil {
		t.Fatal(err)
	}
	b := idx.Sources[1]
	if b.Name != "b" || b.Error == "" || b.Commit != "c-b" || b.Rules != 1 {
		t.Fatalf("source b = %+v, want the error plus the kept commit and rule count", b)
	}
	if idx.Rules[1].Commit != "c-b" {
		t.Fatalf("kept rule lost its commit: %+v", idx.Rules[1])
	}
}

// Rules dropped upstream still disappear, and no staging folder is left.
func TestCollectReplacesRulesOnSuccess(t *testing.T) {
	work := t.TempDir()
	srcs := offlineSources(t, map[string]bool{})
	if _, err := Collect(srcs, work); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(work, "rules", "a", "stale.yar")
	os.WriteFile(stale, []byte("rule Stale { condition: true }"), 0o644)
	if _, err := Collect(srcs, work); err != nil {
		t.Fatal(err)
	}
	if fileExists(stale) {
		t.Fatal("stale rule survived a successful update")
	}
	for _, d := range []string{stagingDir, previousDir} {
		if fileExists(filepath.Join(work, d)) {
			t.Fatalf("%s left behind", d)
		}
	}
}

// An update killed between the two renames is repaired by the next one.
func TestCollectRecoversInterruptedSwap(t *testing.T) {
	work, down := t.TempDir(), map[string]bool{}
	srcs := offlineSources(t, down)
	if _, err := Collect(srcs, work); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(work, "rules"), filepath.Join(work, previousDir)); err != nil {
		t.Fatal(err)
	}
	down["a"], down["b"] = true, true
	if _, err := Collect(srcs, work); !errors.Is(err, ErrNothingFetched) {
		t.Fatal(err)
	}
	if got := ruleFiles(t, work); len(got) != 2 {
		t.Fatalf("rules = %v, want both restored", got)
	}
}

// Issues #31 and #36: a rule's own name decides its family, a source's family
// only fills the gap, and a source without rules is reported.
func TestCollectTagsRulesAndReportsEmptySource(t *testing.T) {
	root := t.TempDir()
	old := fetchSource
	t.Cleanup(func() { fetchSource = old })
	files := map[string]string{
		"mixed": "rule TRITON_ICS_FRAMEWORK { condition: false }\nrule linux_moose { condition: false }",
		"ics":   `rule loader { strings: $a="x1" condition: $a }`,
		"empty": "",
	}
	fetchSource = func(s Source, _ string) (Fetched, error) {
		dir := filepath.Join(root, s.Name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return Fetched{}, err
		}
		if files[s.Name] == "" {
			return Fetched{Dir: dir}, nil
		}
		return Fetched{Dir: dir}, os.WriteFile(filepath.Join(dir, "r.yar"), []byte(files[s.Name]), 0o644)
	}
	res, err := Collect([]Source{
		{Name: "mixed", Kind: "git", Enabled: true},
		{Name: "ics", Kind: "git", Enabled: true, Families: []string{"Triton"}},
		{Name: "empty", Kind: "git", Enabled: true},
	}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"TRITON_ICS_FRAMEWORK": "Triton", "linux_moose": "", "loader": "Triton"}
	for _, r := range res.Index.Rules {
		if r.Family != want[r.Name] || (len(r.Attack) > 0) != (r.Family != "") {
			t.Errorf("%s: family %q attack %v, want family %q", r.Name, r.Family, r.Attack, want[r.Name])
		}
	}
	if len(res.Index.Rules) != len(want) {
		t.Errorf("%d rules, want %d", len(res.Index.Rules), len(want))
	}
	if len(res.Errors) != 1 || res.Errors[0] != "empty: no YARA rules found in this source" {
		t.Errorf("errors = %q", res.Errors)
	}
}
