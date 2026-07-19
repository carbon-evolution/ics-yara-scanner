// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// ExtractFirmware runs binwalk to extract a firmware blob into a directory
// under outRoot and returns the extraction directory to be scanned.
// Requires binwalk on PATH.
func ExtractFirmware(blob, outRoot string) (string, error) {
	if _, err := exec.LookPath("binwalk"); err != nil {
		return "", fmt.Errorf("binwalk not found on PATH; install it (brew install binwalk) to use --firmware")
	}
	if err := os.MkdirAll(outRoot, 0o755); err != nil {
		return "", err
	}
	// binwalk 3.x (Rust): --extract carves known signatures, --directory sets
	// the output root, --quiet suppresses the table.
	cmd := exec.Command("binwalk", "--extract", "--quiet",
		"--directory", outRoot, blob)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("binwalk failed: %v\n%s", err, out)
	}
	// binwalk creates an extraction dir under outRoot (name varies by version:
	// "_<basename>.extracted" on 2.x, "extractions/<basename>" on 3.x).
	entries, err := os.ReadDir(outRoot)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".extracted") || strings.HasPrefix(e.Name(), "_") || e.Name() == "extractions" {
			return filepath.Join(outRoot, e.Name()), nil
		}
	}
	// Nothing recognizably extracted: return outRoot so any carved files
	// still get scanned.
	return outRoot, nil
}
