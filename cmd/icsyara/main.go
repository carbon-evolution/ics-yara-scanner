// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Command icsyara collects public YARA rules and scans EWS/firmware targets.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/carbon-evolution/ics-yara-scanner/internal/attack"
	"github.com/carbon-evolution/ics-yara-scanner/internal/collector"
	"github.com/carbon-evolution/ics-yara-scanner/internal/engine"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
	"github.com/carbon-evolution/ics-yara-scanner/internal/sanitize"
)

// Exit codes for scan (issue #26). Documented in README.md.
const (
	exitClean      = 0 // every file scanned, no matches
	exitMatches    = 1 // at least one match
	exitError      = 2 // usage, rules, extraction or report-writing error
	exitIncomplete = 3 // no matches, but some files could not be scanned
)

// term escapes attacker-controlled text for the terminal (CWE-150).
var term = sanitize.Terminal

func main() {
	wd, _ := os.Getwd()
	os.Exit(run(os.Args[1:], wd))
}

// run dispatches subcommands; work is the base dir holding rules/ + sources.yml.
func run(args []string, work string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: icsyara <update|list|scan> [args]")
		return 2
	}
	switch args[0] {
	case "update":
		return cmdUpdate(args[1:], work)
	case "list":
		return cmdList(args[1:], work)
	case "scan":
		return cmdScan(args[1:], work)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", args[0])
		return 2
	}
}

func cmdUpdate(args []string, work string) int {
	srcs, err := collector.LoadSources(filepath.Join(work, "sources.yml"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sources: %v\n", err)
		return 2
	}
	fmt.Printf("fetching %d enabled sources...\n", len(collector.Enabled(srcs)))
	res, err := collector.Collect(srcs, work)
	if err != nil {
		if res != nil {
			printSourceErrors(res.Errors)
		}
		fmt.Fprintf(os.Stderr, "update: %v\n", err)
		return 2
	}
	fmt.Println()
	for _, s := range res.Index.Sources {
		fmt.Printf("  %-28s %-14s %6d rules\n", s.Name, revision(s), s.Rules)
	}
	fmt.Printf("\nindexed %d unique rules  (%d duplicates merged, %d quarantined, %d unsafe files skipped)\n",
		len(res.Index.Rules), res.Duplicates, res.Broken, res.Skipped)
	fmt.Println("upstream commits recorded in rules/index.json")
	printSourceErrors(res.Errors)
	return 0
}

func printSourceErrors(errs []string) {
	if len(errs) == 0 {
		return
	}
	fmt.Fprintf(os.Stderr, "\n%d source(s) had problems:\n", len(errs))
	for _, e := range errs {
		fmt.Fprintf(os.Stderr, "  - %s\n", term(e))
	}
}

// revision is a short label for what was fetched from a source: the commit
// (12 hex digits), "sha256:" plus 12 digits for http, or FAILED.
func revision(s index.Source) string {
	switch {
	case s.Error != "":
		return "FAILED"
	case s.Commit != "":
		return s.Commit[:min(12, len(s.Commit))]
	case s.ContentSHA256 != "":
		return "sha256:" + s.ContentSHA256[:min(12, len(s.ContentSHA256))]
	}
	return "-"
}

func cmdList(args []string, work string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	family := fs.String("family", "", "filter by family")
	bySource := fs.Bool("sources", false, "show per-source counts instead of rules")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	idx, err := index.Load(filepath.Join(work, "rules", "index.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "no index; run 'icsyara update' first: %v\n", err)
		return 2
	}
	if *bySource && len(idx.Sources) > 0 {
		for _, s := range idx.Sources {
			fmt.Printf("%6d  %-28s %s\n", s.Rules, s.Name, revisionLong(s))
		}
		fmt.Printf("\n%d rules across %d sources (index generated %s)\n", len(idx.Rules), len(idx.Sources), idx.GeneratedAt)
		return 0
	}
	if *bySource {
		// index.json written before provenance was recorded.
		counts := map[string]int{}
		for _, r := range idx.Rules {
			counts[r.Source]++
		}
		type kv struct {
			k string
			v int
		}
		var rows []kv
		for k, v := range counts {
			rows = append(rows, kv{k, v})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].v > rows[j].v })
		for _, r := range rows {
			fmt.Printf("%6d  %s\n", r.v, r.k)
		}
		fmt.Printf("\n%d rules across %d sources\n", len(idx.Rules), len(rows))
		return 0
	}
	tags := idx.Tags(attack.Version)
	if tags == nil {
		fmt.Fprintln(os.Stderr, oldIndex)
	}
	n := 0
	for _, r := range idx.Rules {
		tag := tags[r.Name]
		if *family != "" && !strings.EqualFold(tag.Family, *family) {
			continue
		}
		line := fmt.Sprintf("%-44s %-14s %-24s %s", r.Name, tag.Family, r.Source, strings.Join(tag.Attack, ","))
		fmt.Println(strings.TrimRight(line, " "))
		n++
	}
	fmt.Printf("\n%d rules\n", n)
	return 0
}

// oldIndex is printed when rules/index.json has no usable technique IDs.
const oldIndex = "ATT&CK for ICS techniques not shown: rules/index.json is missing or from another version; run 'icsyara update'"

// revisionLong is the full recorded revision of a source for list --sources.
func revisionLong(s index.Source) string {
	switch {
	case s.Error != "":
		return "FAILED: " + term(s.Error)
	case s.Commit != "":
		if s.Ref != "" {
			return s.Commit + " (ref " + term(s.Ref) + ")"
		}
		return s.Commit
	case s.ContentSHA256 != "":
		return "sha256:" + s.ContentSHA256
	}
	return "-"
}

func cmdScan(args []string, work string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	firmware := fs.Bool("firmware", false, "extract target with binwalk (2.3.4+) before scanning")
	jsonOut := fs.String("json", "", "write findings JSON to file")
	csvOut := fs.String("csv", "", "write findings CSV to file")
	maxSize := fs.Int64("max-size", 200, "do not scan files larger than N MB; they are listed and make a match-free scan incomplete (exit 3)")
	timeout := fs.Duration("timeout", engine.DefaultScanTimeout, "per-file scan timeout (e.g. 30s, 2m)")
	exTimeout := fs.Duration("extract-timeout", engine.DefaultExtractTimeout, "--firmware: binwalk time limit")
	exMaxSize := fs.Int64("extract-max-size", engine.DefaultExtractMaxBytes>>20, "--firmware: max total MB extracted")
	exMaxFiles := fs.Int("extract-max-files", engine.DefaultExtractMaxFiles, "--firmware: max files extracted")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: icsyara scan [flags] PATH")
		return 2
	}
	target := fs.Arg(0)

	fmt.Fprintln(os.Stderr, "compiling rules...")
	rules, n, unusable, err := engine.CompileDir(filepath.Join(work, "rules"))
	for _, r := range unusable {
		fmt.Fprintf(os.Stderr, "rule not used: %s\n", term(r))
	}
	if err != nil || n == 0 {
		fmt.Fprintf(os.Stderr, "no compiled rules; run 'icsyara update' first (%v)\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "%d rule files compiled\n", n)

	scanRoot := target
	if *firmware {
		outDir := engine.FirmwareDir(filepath.Join(work, "cache", "firmware"), target)
		dir, err := engine.ExtractFirmware(target, outDir, engine.ExtractLimits{
			Timeout:  *exTimeout,
			MaxBytes: *exMaxSize << 20,
			MaxFiles: *exMaxFiles,
		})
		if err != nil {
			if errors.Is(err, engine.ErrExtractLimit) {
				fmt.Fprintf(os.Stderr, "firmware not scanned: %v (partial extraction removed; raise the --extract-* limits if the image is trusted)\n", term(err.Error()))
			} else {
				fmt.Fprintf(os.Stderr, "%s\n", term(err.Error()))
			}
			return exitError
		}
		scanRoot = dir
		fmt.Fprintf(os.Stderr, "extracted firmware to %s\n", term(dir))
	}

	findings, stats, err := engine.ScanTree(rules, scanRoot,
		engine.Options{MaxSizeBytes: *maxSize << 20, Timeout: *timeout})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %s\n", term(err.Error()))
		return exitError
	}

	var tags map[string]index.Tag
	if idx, err := index.Load(filepath.Join(work, "rules", "index.json")); err == nil {
		tags = idx.Tags(attack.Version)
	}
	if tags == nil && len(findings) > 0 {
		fmt.Fprintln(os.Stderr, oldIndex)
	}
	for i := range findings {
		f := &findings[i]
		tag := tags[f.Rule]
		f.Family, f.Attack = tag.Family, tag.Attack
		fmt.Printf("MATCH  %-32s %s\n", term(f.Rule), term(f.File))
		if len(f.Attack) > 0 {
			fmt.Printf("       ATT&CK for ICS, %s: %s\n", term(f.Family), term(strings.Join(f.Attack, " ")))
		}
	}
	fmt.Printf("\nscanned=%d skipped=%d errors=%d timeouts=%d matches=%d\n",
		stats.Scanned, stats.Skipped, stats.Errors, stats.Timeouts, len(findings))

	if *jsonOut != "" {
		if err := writeReport(*jsonOut, func(w io.Writer) error { return engine.WriteJSON(w, findings) }); err != nil {
			fmt.Fprintf(os.Stderr, "writing JSON report: %s\n", term(err.Error()))
			return exitError
		}
	}
	if *csvOut != "" {
		if err := writeReport(*csvOut, func(w io.Writer) error { return engine.WriteCSV(w, findings) }); err != nil {
			fmt.Fprintf(os.Stderr, "writing CSV report: %s\n", term(err.Error()))
			return exitError
		}
	}

	for _, p := range stats.TooLarge {
		fmt.Fprintf(os.Stderr, "not scanned, larger than --max-size: %s\n", term(p))
	}
	if n := len(stats.TooLarge); n > 0 {
		fmt.Fprintf(os.Stderr, "warning: scan incomplete: %d file(s) larger than --max-size were not scanned\n", n)
	}
	if stats.Errors > 0 || stats.Timeouts > 0 {
		fmt.Fprintf(os.Stderr, "warning: scan incomplete: %d file(s) could not be read or scanned and %d timed out\n",
			stats.Errors, stats.Timeouts)
	}
	if len(unusable) > 0 {
		fmt.Fprintf(os.Stderr, "warning: scan incomplete: %d rule file(s) could not be used\n", len(unusable))
	}
	switch {
	case len(findings) > 0:
		return exitMatches
	case stats.Incomplete(), len(unusable) > 0:
		return exitIncomplete
	}
	return exitClean
}

// writeReport creates path, writes it with fn and closes it, returning the
// first error from any step, so a failed report is never mistaken for a
// written one.
func writeReport(path string, fn func(io.Writer) error) (err error) {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}()
	return fn(f)
}
