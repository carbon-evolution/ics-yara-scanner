# ICS YARA Scanner — Design Spec

Date: 2026-07-19
Status: Approved by user (ICS-only curated rules; YARA-only scope)

## Purpose

Collect publicly available ICS/OT malware YARA rules from vetted internet
sources into one validated, indexed local rule set, and provide a CLI scan
engine to run that rule set against:

1. **EWS targets** — engineering-workstation filesystems (directories or
   mounted disk images), and
2. **Firmware dumps** — raw binary blobs, auto-extracted with binwalk before
   scanning so packed/compressed contents are actually visible to YARA.

Explicitly **out of scope** (user decision 2026-07-19):

- General/commodity Windows malware rule sets (signature-base full set, etc.)
  — ICS-only curated profile.
- Live PLC diagnostic/fault polling — that belongs in `ot-nmap-blue-team`
  as a possible future extension, not here. YARA cannot read live PLC state.

## Reality constraint

"All possible ICS YARA rules" publicly collectable is roughly **100–300
unique rules** across the named families (TRITON/TRISIS, Industroyer 1/2,
PIPEDREAM/INCONTROLLER, Stuxnet, Havex, BlackEnergy, Fuxnet-era). The best
vendor rules (Dragos, Claroty, Nozomi private feeds) are not public. The
collector is built so new sources are one YAML entry away.

## Architecture

Standalone repo `~/Downloads/Opencode/ics-yara-scanner`, public-friendly
(aggregates public rules; upstream licenses preserved). Python 3.12,
stdlib-first (argparse, no click). Runtime deps: `yara-python`; external
tools: `git` (fetch sources), `binwalk` (firmware extraction, optional at
runtime — only needed for `--firmware`).

Package name: `icsyara`. Single CLI entry point with subcommands:

```
icsyara update            # run collector: fetch → validate → dedupe → index
icsyara list [--family F] # show rule inventory from index.json
icsyara scan PATH [--firmware] [--json OUT] [--csv OUT] [--max-size MB]
```

### Component 1 — Collector (`icsyara/collector/`)

- `sources.yml` — catalog of sources. Each entry: `name`, `kind`
  (git | http), `url`, `paths` (glob filters for .yar/.yara files),
  `license`, `families` hint, `enabled`. Initial candidate sources (exact
  repos verified live during implementation — some move/rename):
  - ESET `eset/malware-ioc` (Industroyer, Industroyer2)
  - TRISIS/TRITON-HATMAN community repo (MDudek-ICS)
  - Nozomi Networks tricotools / labs repos (TRITON)
  - Neo23x0 `signature-base` — **ICS-family files only** (Stuxnet, Havex,
    BlackEnergy, Industroyer, Triton)
  - Yara-Rules/rules — ICS-relevant entries only
  - CISA MAR/advisory-embedded rules (PIPEDREAM/INCONTROLLER era) — fetched
    pages, rules extracted from text
- Pipeline per source: fetch (shallow git clone / HTTP GET into
  `cache/`) → select rule files per path filter → split multi-rule files →
  **compile-validate each rule with yara-python** → quarantine failures to
  `rules/_broken/<source>/` with reason log → dedupe (rule name + normalized
  body hash; first source wins, duplicate recorded in index) → write winners
  to `rules/<source>/<file>.yar`.
- Build `rules/index.json`: per rule — name, source, file, family,
  references/hashes from rule meta, license, ATT&CK-for-ICS technique IDs
  where mappable (lookup table seeded from
  `~/Downloads/Opencode/mitre-attack-ics/ics-attack.json`).
- Collector is idempotent: re-running refreshes cache and rebuilds
  rules/ + index from scratch.

### Component 2 — Scan engine (`icsyara/engine/`)

- Compile all rules from `rules/` once per run (namespace = source) into a
  single yara.Rules object; warn (not fail) if any file no longer compiles.
- Walk target path: files only, skip symlinks, size cap (default 200 MB,
  `--max-size` to change), per-file errors (permissions, IO) logged to
  stderr and skipped — never fatal.
- `--firmware`: require binwalk; extract blob into a temp dir under the
  session scratchpad, scan the extracted tree **and** the raw blob;
  findings report the extracted path so hits are traceable. Missing binwalk
  → one-line install hint, exit 2.
- Findings: rule name, family, source, matched file, matched strings
  (offsets + identifiers, truncated), file sha256.
- Output: console summary table; `--json` / `--csv` write full findings.
  Exit codes: 0 = clean, 1 = matches found, 2 = usage/environment error.

### Testing

pytest, no real malware in repo:
- Collector: fixture sources (dir of good / broken / duplicate rules) →
  validate quarantine, dedupe, index contents.
- Engine: bundled `test_rules/` + synthetic files crafted to match them;
  exit-code behavior; size-cap and error-skip paths.
- Firmware path: tiny fixture blob (e.g. gzip-appended) — binwalk test
  marked skip-if-not-installed.

### Licensing

Rules keep upstream licenses; `license` recorded per rule in index.json;
repo README credits all sources. Scanner code: MIT.
