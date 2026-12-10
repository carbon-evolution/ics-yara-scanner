// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

// Command icsyara collects public YARA rules and scans EWS/firmware targets.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/carbon-evolution/ics-yara-scanner/internal/collector"
	"github.com/carbon-evolution/ics-yara-scanner/internal/engine"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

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
		fmt.Fprintf(os.Stderr, "update: %v\n", err)
		return 2
	}
	fmt.Printf("\nindexed %d unique rules  (%d duplicates merged, %d quarantined, %d unsafe files skipped)\n",
		len(res.Index.Rules), res.Duplicates, res.Broken, res.Skipped)
	if len(res.Errors) > 0 {
		fmt.Fprintf(os.Stderr, "\n%d source(s) had problems:\n", len(res.Errors))
		for _, e := range res.Errors {
			fmt.Fprintf(os.Stderr, "  - %s\n", e)
		}
	}
	return 0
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
	if *bySource {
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
	n := 0
	for _, r := range idx.Rules {
		if *family != "" && r.Family != *family {
			continue
		}
		fmt.Printf("%-44s %-14s %s\n", r.Name, r.Family, r.Source)
		n++
	}
	fmt.Printf("\n%d rules\n", n)
	return 0
}

func cmdScan(args []string, work string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	firmware := fs.Bool("firmware", false, "extract target with binwalk before scanning")
	jsonOut := fs.String("json", "", "write findings JSON to file")
	csvOut := fs.String("csv", "", "write findings CSV to file")
	maxSize := fs.Int64("max-size", 200, "skip files larger than N MB")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: icsyara scan [flags] PATH")
		return 2
	}
	target := fs.Arg(0)

	fmt.Fprintln(os.Stderr, "compiling rules...")
	rules, n, err := engine.CompileDir(filepath.Join(work, "rules"))
	if err != nil || n == 0 {
		fmt.Fprintf(os.Stderr, "no compiled rules; run 'icsyara update' first (%v)\n", err)
		return 2
	}
	fmt.Fprintf(os.Stderr, "%d rule files compiled\n", n)

	scanRoot := target
	if *firmware {
		extractRoot := filepath.Join(work, "cache", "firmware", filepath.Base(target))
		dir, err := engine.ExtractFirmware(target, extractRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		scanRoot = dir
		fmt.Fprintf(os.Stderr, "extracted firmware to %s\n", dir)
	}

	findings, stats, err := engine.ScanTree(rules, scanRoot,
		engine.Options{MaxSizeBytes: *maxSize << 20})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}

	for _, f := range findings {
		fmt.Printf("MATCH  %-32s %s\n", f.Rule, f.File)
	}
	fmt.Printf("\nscanned=%d skipped=%d errors=%d matches=%d\n",
		stats.Scanned, stats.Skipped, stats.Errors, len(findings))

	if *jsonOut != "" {
		if f, err := os.Create(*jsonOut); err == nil {
			engine.WriteJSON(f, findings)
			f.Close()
		}
	}
	if *csvOut != "" {
		if f, err := os.Create(*csvOut); err == nil {
			engine.WriteCSV(f, findings)
			f.Close()
		}
	}

	if len(findings) > 0 {
		return 1
	}
	return 0
}
