# ICS YARA Scanner — Design Spec

Date: 2026-07-19
Status: Approved by user (ICS-only curated rules; YARA-only scope; Go + YARA-X)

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
(aggregates public rules; upstream licenses preserved).

**Language: Go** (go1.26). Compiles to a single static binary that can be
copied onto a Windows EWS — the primary deployment target. Concurrent
filesystem walking via goroutines.

**YARA engine: YARA-X** (the Rust rewrite of YARA by the original author),
consumed through the official `github.com/VirusTotal/yara-x/go` bindings.
These bindings require the YARA-X C API shared library (`libyara-x-capi`)
to be installed at build time (CGO). Task 0 installs it via the `yara-x`
Homebrew formula / cargo-built capi.

Go module deps:
- `github.com/VirusTotal/yara-x/go` — scan + compile
- `gopkg.in/yaml.v3` — parse `sources.yml`
- stdlib for everything else (`net/http`, `os/exec` for git+binwalk,
  `flag` for CLI, `encoding/json`, `encoding/csv`, `path/filepath.WalkDir`).

External runtime tools (invoked via `os/exec`): `git` (fetch git sources),
`binwalk` (firmware extraction — optional, only needed for `--firmware`).

Binary name: `icsyara`. Single CLI entry point with subcommands:

```
icsyara update            # run collector: fetch → validate → dedupe → index
icsyara list [--family F] # show rule inventory from index.json
icsyara scan PATH [--firmware] [--json OUT] [--csv OUT] [--max-size MB]
```

Repo layout (Go):

```
cmd/icsyara/main.go        # CLI wiring (flag subcommands)
internal/collector/        # fetch, validate, dedupe, index
internal/engine/           # compile, walk, scan, firmware
internal/index/            # index.json read/write types
internal/attack/           # ATT&CK-for-ICS lookup from mitre json
sources.yml                # source catalog
rules/                     # generated: <source>/*.yar + index.json + _broken/
testdata/                  # fixtures (good/broken/dup rules, synthetic hits)
```

### Component 1 — Collector (`internal/collector/`)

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
- Pipeline per source: fetch (shallow `git clone` via os/exec, or HTTP GET
  into `cache/`) → select rule files per path filter → split multi-rule
  files → **compile-validate each rule with YARA-X** (`yara_x.Compile`) →
  quarantine failures to `rules/_broken/<source>/` with reason log →
  dedupe (rule name + normalized body hash; first source wins, duplicate
  recorded in index) → write winners to `rules/<source>/<file>.yar`.

  Note: YARA-X is stricter than classic YARA; some legacy rules using
  removed features (e.g. certain `import`/deprecated modules) will fail to
  compile and land in `_broken/` — this is expected and logged, not a bug.
- Build `rules/index.json`: per rule — name, source, file, family,
  references/hashes from rule meta, license, ATT&CK-for-ICS technique IDs
  where mappable (lookup table seeded from
  `~/Downloads/Opencode/mitre-attack-ics/ics-attack.json`).
- Collector is idempotent: re-running refreshes cache and rebuilds
  rules/ + index from scratch.

### Component 2 — Scan engine (`internal/engine/`)

- Compile all rules from `rules/` once per run into a single YARA-X
  `Rules` object (source recorded per rule via the index); warn (not fail)
  if any file no longer compiles.
- Walk target path with `filepath.WalkDir`: files only, skip symlinks,
  size cap (default 200 MB, `--max-size` to change), bounded worker-pool of
  goroutines for concurrent scanning; per-file errors (permissions, IO)
  logged to stderr and skipped — never fatal. A YARA-X `Scanner` is not
  goroutine-safe, so each worker gets its own `Scanner` built from the
  shared compiled `Rules`.
- `--firmware`: require binwalk; extract blob into a temp dir under the
  session scratchpad, scan the extracted tree **and** the raw blob;
  findings report the extracted path so hits are traceable. Missing binwalk
  → one-line install hint, exit 2.
- Findings: rule name, family, source, matched file, matched strings
  (offsets + identifiers, truncated), file sha256.
- Output: console summary table; `--json` / `--csv` write full findings.
  Exit codes: 0 = clean, 1 = matches found, 2 = usage/environment error.

### Testing

Go `testing` package (`go test ./...`), no real malware in repo:
- Collector: fixture sources under `testdata/` (dirs of good / broken /
  duplicate rules) → validate quarantine, dedupe, index contents.
- Engine: bundled test rules + synthetic files crafted to match them;
  exit-code behavior; size-cap and error-skip paths.
- Firmware path: tiny fixture blob (e.g. gzip-appended) — binwalk test
  guarded by `exec.LookPath("binwalk")`, `t.Skip` if not installed.
- CI: GitHub Actions installs Go + YARA-X capi + binwalk, runs
  `go vet ./...` and `go test ./...`.

### Licensing

Rules keep upstream licenses; `license` recorded per rule in index.json;
repo README credits all sources. Scanner code: MIT.
