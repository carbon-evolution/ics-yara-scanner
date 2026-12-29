// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
	"time"

	"github.com/carbon-evolution/ics-yara-scanner/internal/sanitize"
)

// Finding is one rule match on one file.
type Finding struct {
	Rule    string   `json:"rule"`
	File    string   `json:"file"`
	Strings []string `json:"strings,omitempty"` // matched string identifiers
	SHA256  string   `json:"sha256"`
	Family  string   `json:"family,omitempty"` // ICS malware family, if the rule is for one
	Attack  []string `json:"attack,omitempty"` // ATT&CK for ICS technique IDs of that family
}

// Options configures a scan.
type Options struct {
	MaxSizeBytes int64
	Workers      int
	Timeout      time.Duration // per-file YARA-X timeout; 0 means DefaultScanTimeout
}

// Stats summarizes a scan run.
type Stats struct {
	Scanned  int
	Skipped  int // larger than the size cap, or a pipe, socket or device; not scanned
	Errors   int // could not be read or scanned
	Timeouts int // scan stopped at the per-file timeout

	// TooLarge names the files over the size cap. They are part of Skipped.
	TooLarge []string
}

// Incomplete reports whether some files could not be fully scanned, so an
// empty result must not be read as "clean".
// Pipes, sockets and devices have no content to scan and do not count.
func (s Stats) Incomplete() bool {
	return s.Errors > 0 || s.Timeouts > 0 || len(s.TooLarge) > 0
}

// WriteJSON writes findings as a JSON array.
func WriteJSON(w io.Writer, fs []Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(fs)
}

// WriteCSV writes findings as CSV with a header row. Every cell goes through
// sanitize.CSVCell, so a file name such as "=HYPERLINK(...)" from the scanned
// target is stored as text, not run as a spreadsheet formula (CWE-1236).
func WriteCSV(w io.Writer, fs []Finding) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"rule", "file", "strings", "sha256", "family", "attack"}); err != nil {
		return err
	}
	for _, f := range fs {
		if err := cw.Write([]string{
			sanitize.CSVCell(f.Rule),
			sanitize.CSVCell(f.File),
			sanitize.CSVCell(strings.Join(f.Strings, "|")),
			sanitize.CSVCell(f.SHA256),
			sanitize.CSVCell(f.Family),
			sanitize.CSVCell(strings.Join(f.Attack, "|")),
		}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
