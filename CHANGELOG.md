# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `CONTRIBUTING.md` with development setup and rule-source guidance.
- This `CHANGELOG.md`.
- Go native fuzz targets for the collector (`FuzzSplitRules`,
  `FuzzMatchGlob`, `FuzzParseSources`), with a short fuzz run in CI (#13).
- `sources.yml` validation: unique, single-segment source names, a known
  `kind`, and a `url` for enabled sources (#16).

### Fixed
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

[Unreleased]: https://github.com/carbon-evolution/ics-yara-scanner/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/carbon-evolution/ics-yara-scanner/releases/tag/v0.1.0
