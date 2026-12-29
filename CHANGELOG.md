# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed
- `scan` exits `3` (incomplete) instead of `0` when nothing matched but files
  larger than `--max-size` were left out, and names those files on stderr. A
  script that treats `3` as a failure can raise `--max-size` (#32).
- The CSV report has two more columns at the end, `family` and `attack` (#36).

### Added
- `scan` (terminal, JSON, CSV) and `list` show the ICS malware family and the
  ATT&CK for ICS technique IDs of a rule. Run `icsyara update` first (#36).
- `update` reports an enabled source that has no YARA rules (#31).

### Fixed
- Technique tags. Every ESET rule was tagged as Industroyer although ESET
  publishes no Industroyer rules, while the TRITON and Industroyer rules of
  other sources had no tag. The family now comes from the rule's name (#36).
- The technique lists contained revoked IDs. They now match ATT&CK for ICS
  19.1 (#36).
- `nozomi-tricotools` is off: the repository contains no YARA rules (#31).

## [0.2.0] - 2026-12-20

### Added
- `CONTRIBUTING.md` with development setup and rule-source guidance.
- This `CHANGELOG.md`.
- Go native fuzz targets for the collector (`FuzzSplitRules`,
  `FuzzMatchGlob`, `FuzzParseSources`), with a short fuzz run in CI (#13).
- `sources.yml` validation: unique, single-segment source names, a known
  `kind`, and a `url` for enabled sources (#16).
- Rule provenance: `rules/index.json` records, per source, the upstream
  commit fetched (or the SHA-256 of an `http` download), the rule count and
  any fetch error, and per rule the commit it came from. `update` prints the
  short commit per source; `list --sources` shows the full one (#27).
- `sources.yml` accepts an optional `ref:` (branch, tag or full commit id)
  to pin a git source (#27).
- `scan --timeout` (per-file YARA-X timeout, default 60s) and the firmware
  limits `--extract-timeout`, `--extract-max-size`, `--extract-max-files`
  (#25).
- Exit code `3` for `scan`: no matches, but some files could not be read or
  timed out, so the result is incomplete rather than clean (#26).
- `FuzzSanitize` fuzz target for CSV and terminal escaping, run in CI.

### Security
- `scan` follows a symlink given as the target instead of reporting 0 files
  as clean, skips pipes, sockets and devices instead of blocking on them, and
  exits `2` when the target is missing, dangling or not a file or folder
  (it was `3`, or `0` for a dangling link) (#40).
- Collector skips symlinks and other non-regular files in cloned upstream
  repositories and only reads files that resolve inside the clone, so a
  compromised rule repo can no longer make `update` read local files
  (CWE-59). Skipped entries are counted and listed after `update` (#23).
- `sources.yml` URLs must be `https://` with a host and no credentials,
  leading `-`, whitespace or control characters; git calls end options with
  `--` and are limited to the https transport (CWE-88). `http` sources get a
  2-minute timeout, a 64 MiB size cap, https-only redirects and a fixed file
  name (#24).
- `scan --firmware` extracts into a fresh directory each run, under a
  timeout and a size and file-count budget; an image that exceeds them (a
  decompression bomb) is not scanned, binwalk's process group is killed and
  the partial extraction removed. binwalk older than 2.3.4 (CVE-2022-4510)
  is refused, and the extraction dir name can no longer be steered outside
  `cache/firmware/` by the target's file name (#25).
- CSV reports prefix cells that begin with `=`, `+`, `-`, `@`, tab or CR
  with `'` so file names from the scanned target cannot run as spreadsheet
  formulas (CWE-1236); names printed to the terminal have control and bidi
  characters escaped (CWE-150) (#26).

### Changed
- Building needs the YARA-X C API 1.25 or newer, to match the Go binding (#10, #19).
- `scan` exits `2` when a `--json` or `--csv` report cannot be created,
  written or closed, instead of ignoring the error (#26).
- `update` refreshes a cached clone by fetching the remote HEAD (or `ref:`)
  and resetting to it; a failed fetch, reset or clean is reported as an
  error instead of silently keeping stale content, and a clone whose origin
  no longer matches `sources.yml` is re-cloned (#27).

### Fixed
- Rules that share a name with another rule are used. The compiler rejects the
  second rule of a name, and `scan` dropped it without a word: 907 of 18,280
  rules in a full set. A rule file that still can't be read or compiled is now
  named on stderr, and a scan without matches then exits `3` (incomplete)
  instead of `0` (#43).
- `update` no longer deletes the installed rules when downloads fail. The new
  set is built aside and swapped in at the end, a source that fails keeps its
  previous rules, and if every source fails nothing changes and the exit code
  is `2` (#39).
- Rule splitting ignores braces inside text strings, regexes and comments,
  and skips commented-out rules. Previously 138 of 2,888 upstream rule files
  (e.g. Log4Shell `"${jndi:"` rules, Mandiant `all-yara.yar`) were dropped
  whole. A truncated last rule no longer discards the rules before it (#15).
- `sources.yml` `paths:` globs: `dir/**` no longer panics, and `**` now
  matches whole segments anywhere in a pattern (#14).

## [0.1.0] - 2026-07-19

### Added
- **Collector** (`icsyara update`): fetches YARA rules from 17 public source
  repositories defined in `sources.yml`, splits multi-rule files,
  compile-validates each rule with YARA-X, deduplicates by normalized body
  hash, quarantines rules that fail to compile, and writes `rules/` plus
  `rules/index.json`. Produces ~18,400 unique validated rules.
- **Engine** (`icsyara scan`): concurrent filesystem walk with a per-worker
  YARA-X scanner, configurable size cap, and JSON/CSV output. Exit code
  `0` clean, `1` matches found, `2` error.
- **Firmware mode** (`scan --firmware`): binwalk extraction before scanning so
  packed/compressed contents are matched.
- **Inventory** (`icsyara list`): rule listing with `--family` and `--sources`
  views.
- ATT&CK-for-ICS technique tagging for known ICS malware families.
- Noise control: excludes the Yara-Rules indicator/utility categories
  (`utils/`, `email/`, `crypto/`, `capabilities/`, `antidebug_antivm/`) that
  match legitimate software or arbitrary text.
- Test suite across `internal/` packages, GitHub Actions CI, and a `Makefile`
  that wires up the YARA-X CGO build paths.

### Changed
- Relicensed from MIT to **AGPL-3.0**; added SPDX headers and `NOTICE`.

[Unreleased]: https://github.com/carbon-evolution/ics-yara-scanner/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/carbon-evolution/ics-yara-scanner/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/carbon-evolution/ics-yara-scanner/releases/tag/v0.1.0
