// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Arthur Lin

package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ExtractLimits bounds a binwalk extraction of an untrusted firmware image
// (issue #25). Zero fields take the defaults below.
type ExtractLimits struct {
	Timeout  time.Duration // wall-clock limit for binwalk
	MaxBytes int64         // total bytes written under the extraction dir
	MaxFiles int           // files, directories and links under the extraction dir
}

// Default extraction limits. Firmware for PLCs, HMIs and EWS components is
// rarely above a few hundred MB unpacked; these leave ample headroom while
// stopping a decompression bomb from filling the disk.
const (
	DefaultExtractTimeout        = 10 * time.Minute
	DefaultExtractMaxBytes int64 = 4 << 30 // 4 GiB
	DefaultExtractMaxFiles       = 100_000
)

// ErrExtractLimit is returned (wrapped) when an extraction exceeds its
// time, size or file-count budget.
var ErrExtractLimit = errors.New("firmware extraction limit exceeded")

// extractPoll is how often the extraction dir is measured while binwalk
// runs. A variable so tests can shorten it.
var extractPoll = 200 * time.Millisecond

// minBinwalk is the oldest accepted binwalk: 2.1.2b to 2.3.3 have
// CVE-2022-4510 (path traversal to code execution during extraction).
var minBinwalk = [3]int{2, 3, 4}

func (l ExtractLimits) withDefaults() ExtractLimits {
	if l.Timeout <= 0 {
		l.Timeout = DefaultExtractTimeout
	}
	if l.MaxBytes <= 0 {
		l.MaxBytes = DefaultExtractMaxBytes
	}
	if l.MaxFiles <= 0 {
		l.MaxFiles = DefaultExtractMaxFiles
	}
	return l
}

// FirmwareDir returns the extraction directory for blob under cacheRoot:
// cacheRoot/<safe basename>. The name is reduced to one safe path segment
// so a target such as "..", "/" or "a/../../x" can never point the
// RemoveAll in ExtractFirmware outside cacheRoot.
func FirmwareDir(cacheRoot, blob string) string {
	name := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			return r
		}
		return '_'
	}, filepath.Base(blob))
	name = strings.TrimLeft(name, ".")
	if name == "" {
		name = "firmware"
	}
	return filepath.Join(cacheRoot, name)
}

// ExtractFirmware runs binwalk to extract a firmware blob into outDir and
// returns the directory to scan. outDir is removed first so every run starts
// empty and results from an earlier image with the same name cannot mix in.
// binwalk runs under lim; if it exceeds the time, size or file-count budget
// it is killed, the partial extraction is removed and an error wrapping
// ErrExtractLimit is returned. Requires binwalk >= 2.3.4 on PATH.
func ExtractFirmware(blob, outDir string, lim ExtractLimits) (string, error) {
	lim = lim.withDefaults()
	if _, err := exec.LookPath("binwalk"); err != nil {
		return "", fmt.Errorf("binwalk not found on PATH; install it (brew install binwalk) to use --firmware")
	}
	if err := checkBinwalkVersion(); err != nil {
		return "", err
	}
	var err error
	// Absolute paths start with '/', so neither can be read as a binwalk
	// option (binwalk 2.x does not accept "--" to end options).
	if blob, err = filepath.Abs(blob); err != nil {
		return "", err
	}
	if outDir, err = filepath.Abs(outDir); err != nil {
		return "", err
	}
	st, err := os.Stat(blob)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() {
		return "", fmt.Errorf("%s: firmware target must be a regular file", blob)
	}
	if err := os.RemoveAll(outDir); err != nil {
		return "", err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(context.Background(), lim.Timeout)
	defer cancel()
	// binwalk 2.x and 3.x: --extract carves known signatures, --directory
	// sets the output root, --quiet suppresses the table. Both paths are
	// absolute (see above), so they cannot be read as options.
	cmd := exec.CommandContext(ctx, "binwalk", "--extract", "--quiet", "--directory", outDir, blob)
	killGroup(cmd)
	cmd.WaitDelay = 5 * time.Second // do not hang on pipes held by killed helpers

	// Monitor the extraction dir while binwalk runs; on overrun, record why
	// and cancel (which kills the process group). The monitor is joined
	// before limitErr is read.
	var limitErr error
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	poll := extractPoll
	go func() {
		defer wg.Done()
		t := time.NewTicker(poll)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				if err := checkBudget(outDir, lim); err != nil {
					limitErr = err
					cancel()
					return
				}
			}
		}
	}()
	out, runErr := cmd.CombinedOutput()
	close(done)
	wg.Wait()
	if limitErr == nil && ctx.Err() == context.DeadlineExceeded {
		limitErr = fmt.Errorf("%w: binwalk ran longer than %s", ErrExtractLimit, lim.Timeout)
	}
	if limitErr == nil {
		// Re-measure after binwalk exits: a fast bomb can finish between polls.
		limitErr = checkBudget(outDir, lim)
	}
	if limitErr != nil {
		os.RemoveAll(outDir)
		return "", limitErr
	}
	if runErr != nil {
		return "", fmt.Errorf("binwalk failed: %v\n%s", runErr, out)
	}
	// The directory is fresh, so everything under it came from this blob.
	// binwalk 3.x leaves a symlink to the input there; the scan skips links.
	return outDir, nil
}

// checkBudget measures dir and returns an ErrExtractLimit error once it
// holds more than lim.MaxBytes bytes or lim.MaxFiles entries. It stops
// walking as soon as either limit is passed, so its own cost is bounded.
func checkBudget(dir string, lim ExtractLimits) error {
	var bytes int64
	var files int
	var over error
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == dir {
			return nil // entries vanish while binwalk works; not an error
		}
		files++
		if files > lim.MaxFiles {
			over = fmt.Errorf("%w: more than %d files extracted", ErrExtractLimit, lim.MaxFiles)
			return filepath.SkipAll
		}
		if d.Type().IsRegular() {
			if info, err := d.Info(); err == nil {
				bytes += info.Size()
			}
			if bytes > lim.MaxBytes {
				over = fmt.Errorf("%w: more than %d bytes extracted", ErrExtractLimit, lim.MaxBytes)
				return filepath.SkipAll
			}
		}
		return nil
	})
	return over
}

var binwalkVersionRe = regexp.MustCompile(`(?i)binwalk\s+v?(\d+)\.(\d+)(?:\.(\d+))?`)

// parseBinwalkVersion finds "binwalk 3.1.0" (3.x --version) or
// "Binwalk v2.3.4" (2.x banner) in out.
func parseBinwalkVersion(out string) ([3]int, bool) {
	m := binwalkVersionRe.FindStringSubmatch(out)
	if m == nil {
		return [3]int{}, false
	}
	var v [3]int
	for i := 0; i < 3; i++ {
		if m[i+1] != "" {
			v[i], _ = strconv.Atoi(m[i+1])
		}
	}
	return v, true
}

func versionAtLeast(v, min [3]int) bool {
	for i := 0; i < 3; i++ {
		if v[i] != min[i] {
			return v[i] > min[i]
		}
	}
	return true
}

// checkBinwalkVersion refuses binwalk older than 2.3.4, and any binwalk
// whose version cannot be read (fail safe).
func checkBinwalkVersion() error {
	var outs []string
	for _, args := range [][]string{{"--version"}, {"--help"}} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		out, _ := exec.CommandContext(ctx, "binwalk", args...).CombinedOutput()
		cancel()
		outs = append(outs, string(out))
		if v, ok := parseBinwalkVersion(string(out)); ok {
			if !versionAtLeast(v, minBinwalk) {
				return fmt.Errorf("binwalk %d.%d.%d is too old: versions before 2.3.4 have CVE-2022-4510 (path traversal during extraction); upgrade binwalk", v[0], v[1], v[2])
			}
			return nil
		}
	}
	return fmt.Errorf("cannot determine binwalk version (need 2.3.4 or later); output: %.200q", strings.Join(outs, " | "))
}
