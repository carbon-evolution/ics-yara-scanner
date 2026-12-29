<p align="center">
  <img src="assets/logo.svg" alt="icsyara" width="620">
</p>

<p align="center">
  <img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License: AGPL-3.0">
  <img src="https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg?logo=go&logoColor=white" alt="Go 1.24+">
  <img src="https://img.shields.io/badge/engine-YARA--X-3fb950.svg" alt="Engine: YARA-X">
  <img src="https://img.shields.io/badge/rules-18k%2B-e0b83a.svg" alt="18k+ rules">
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg" alt="Platform">
  <br>
  <a href="https://github.com/carbon-evolution/ics-yara-scanner/actions/workflows/ci.yml"><img src="https://github.com/carbon-evolution/ics-yara-scanner/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/carbon-evolution/ics-yara-scanner/security/code-scanning"><img src="https://github.com/carbon-evolution/ics-yara-scanner/actions/workflows/github-code-scanning/codeql/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/carbon-evolution/ics-yara-scanner"><img src="https://api.scorecard.dev/projects/github.com/carbon-evolution/ics-yara-scanner/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://www.bestpractices.dev/projects/17876"><img src="https://www.bestpractices.dev/projects/17876/badge" alt="OpenSSF Best Practices"></a>
</p>

# icsyara

Aggregates public YARA rules from many upstream repositories into one
validated, deduplicated local rule set, and scans **engineering
workstations (EWS)** and **firmware dumps** for malware using the
[YARA-X](https://github.com/VirusTotal/yara-x) engine.

Built for OT/ICS incident response, but the rule set is broad
general-malware coverage — an EWS is a Windows box, and commodity
ransomware/RATs are the more likely find there. ICS malware families
(Industroyer, TRITON/TRISIS, Stuxnet, Havex, BlackEnergy) are included and
tagged with ATT&CK-for-ICS techniques.

## How it works

<p align="center">
  <img src="docs/img/scan-pipeline-detailed.png" alt="ICS YARA Scanner pipeline: public repos (sources.yml: signature-base, Yara-Rules, Elastic, ESET, …) → git clone → fetch/cache → split multi-rule files → compile-validate with YARA-X (broken → rules/_broken/; ok → dedupe by body hash → rules/ + index.json); EWS filesystem and firmware .bin (binwalk extract) feed → compile all rules → concurrent scan" width="900">
</p>

The picture still counts Nozomi's repository, which is switched off because it has no YARA rules: `update` now
reads 16 repositories.

The **collector** (`icsyara update`) builds the rule set; the **engine**
(`icsyara scan`) uses it. They share nothing but the `rules/` directory, so
you refresh rules on one schedule and scan on another.

### Network diagram

![icsyara network diagram: GitHub rule repos, the update, list and scan commands, rule files, index, YARA-X, binwalk, scan targets and reports](docs/img/network-diagram.png)

icsyara is a command-line tool and opens no ports. Only `icsyara update` uses the internet: it clones the rule
repositories, checks each rule with YARA-X, and writes the rule files and `rules/index.json`. `icsyara list` reads the
index; `icsyara scan` reads the rule files and scans a folder, or a firmware image unpacked by `binwalk`. ATT&CK for ICS
technique IDs are stored in the index and shown next to a match.

## What it does

- **`icsyara update`** — clones every source in `sources.yml`, splits
  multi-rule files, **compile-validates each rule with YARA-X** (broken
  rules quarantined to `rules/_broken/`), dedupes across sources, and
  writes `rules/` plus `rules/index.json`. The upstream commit fetched for
  each source (or the SHA-256 of an `http` download) is printed and recorded
  in `index.json`, per source and per rule; a source whose fetch or refresh
  fails is reported and listed there with its error, and keeps the rules it
  had. The new set replaces the old one only at the end; if every source
  fails, `rules/` is left unchanged and the command exits `2`.
- **`icsyara list [--family F] [--sources]`** — the rule inventory, with
  the malware family and technique IDs of ICS rules;
  `--sources` shows rule counts and the recorded commit per source.
- **`icsyara scan PATH [--firmware] [--json f] [--csv f] [--max-size MB] [--timeout 60s]`**
  — walks a directory/EWS mount concurrently and reports rule matches.
  Each file is scanned with a per-file timeout (`--timeout`, default `60s`,
  whole seconds). `--firmware` runs `binwalk` to extract a packed blob into
  a fresh `cache/firmware/<name>/` first, then scans the extracted tree.
  Extraction is limited by `--extract-timeout` (default `10m`),
  `--extract-max-size` (MB, default `4096`) and `--extract-max-files`
  (default `100000`); an image that exceeds a limit is not scanned, the
  partial extraction is removed and the command exits `2`.

  | Exit code | Meaning |
  |---|---|
  | `0` | clean: every file was scanned and nothing matched |
  | `1` | at least one match |
  | `2` | error: usage, a `PATH` that does not exist or is a pipe or device, rules, firmware extraction, or a `--json`/`--csv` report that could not be written |
  | `3` | incomplete: no matches, but some files could not be read, hit the timeout or are larger than `--max-size`, or some rules could not be used (they are named on stderr), so this is **not** a clean result |

  If `PATH` is a symlink it is followed; links inside it are not. Files
  larger than `--max-size` (default `200`) are not scanned: each one is named
  on stderr. Pipes, sockets and devices are never opened. Both are counted as
  `skipped` in the summary, but only the large files make a scan incomplete.

  A match on a rule for an ICS malware family also shows the family and its
  ATT&CK for ICS technique IDs, in the terminal, the JSON (`family`,
  `attack`) and the last two CSV columns. The family comes from the rule's
  name. The IDs are what MITRE records for that malware (ATT&CK for ICS
  19.1): what it is known to do, not what was seen on the scanned machine.
  Run `icsyara update` once after upgrading; an older index has no usable IDs.

  CSV cells that begin with `=`, `+`, `-`, `@`, tab or CR are prefixed with
  `'` so spreadsheets show them as text; JSON keeps exact names. File names
  printed to the terminal have control and bidi characters escaped.

## Prerequisites

### System tools

| Tool | Why it's needed | Minimum |
|------|-----------------|---------|
| **Go toolchain** | builds the program (uses CGO) | 1.24+ (developed on 1.26) |
| **YARA-X C API** (`libyara_x_capi`) | the scanning/validation engine; CGO links to it | 1.25+ (matches the `yara-x/go` binding in go.mod) |
| **C compiler** (clang/gcc) | CGO needs it to link the YARA-X library | any recent |
| **pkg-config** | tells the Go build where the YARA-X library lives | any |
| **git** | `icsyara update` clones the rule-source repos | any |
| **binwalk** | firmware extraction — only for `scan --firmware` | 2.3.4+ or 3.x (older 2.x has CVE-2022-4510; `scan --firmware` refuses it) |

### Install the prerequisites

**macOS (Homebrew):**
```bash
brew install go yara-x binwalk pkg-config
# yara-x ships libyara_x_capi + header + pkg-config file automatically
```

**Linux (Debian/Ubuntu):**
```bash
sudo apt-get update && sudo apt-get install -y golang git pkg-config binwalk build-essential
# YARA-X capi is not packaged; build it once with cargo (needs the Rust toolchain):
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # if you don't have cargo
cargo install --git https://github.com/VirusTotal/yara-x yara-x-capi --root /usr/local
```

### Go module dependencies (fetched automatically by `go build`)

| Module | Purpose |
|--------|---------|
| `github.com/VirusTotal/yara-x/go` | official YARA-X Go bindings (compile + scan) |
| `gopkg.in/yaml.v3` | parses `sources.yml` |
| `github.com/stretchr/testify`, `google.golang.org/protobuf` | pulled in transitively (tests / bindings) |

Everything else is the Go standard library. Exact pinned versions live in
`go.mod` / `go.sum`.

## Build & run

The `Makefile` sets `PKG_CONFIG_PATH`/`DYLD_LIBRARY_PATH` for the Homebrew
YARA-X automatically:

```bash
make build            # -> ./icsyara
make update           # fetch + validate + index all sources (~45s, ~18k rules)
./icsyara list --sources
./icsyara scan /path/to/ews/mount --json findings.json
./icsyara scan --firmware device_firmware.bin
```

If building without `make`, export the paths yourself:

```bash
export PKG_CONFIG_PATH="$(brew --prefix)/lib/pkgconfig:$PKG_CONFIG_PATH"
export DYLD_LIBRARY_PATH="$(brew --prefix)/lib:$DYLD_LIBRARY_PATH"
go build -o icsyara ./cmd/icsyara
```

## Rule sources & false positives

A typical `icsyara update` yields about 23,000 unique validated rules. Where they
came from on 29 December 2026:

```mermaid
pie showData
    title Rules by source (unique, after validation + dedup)
    "Yara-Rules project" : 12372
    "signature-base" : 5319
    "Elastic protections" : 3154
    "ReversingLabs" : 1240
    "Mandiant" : 349
    "bartblaze / citizenlab / others" : 508
    "ESET, MDudek (TRITON)" : 86
```

Sources are listed in `sources.yml` (signature-base, Yara-Rules,
Elastic protections-artifacts, ReversingLabs, Mandiant, ESET and more).
81 rules are tagged with an ICS malware family, most of them from
signature-base and Yara-Rules. The maximal public set is large and some upstream rules are noisy;
the Yara-Rules `utils/`, `email/`, `crypto/`, `capabilities/`, and
`antidebug_antivm/` categories (pure indicator/building-block rules that
match any text or legitimate software) are deliberately excluded. Add or
disable sources by editing `sources.yml` and re-running `icsyara update`.

`rules/` and `cache/` are regenerated by `update` and are gitignored — the
repo stores no rule bodies, only the source catalog. Each rule's upstream
license and commit are recorded in `index.json`, so the rule set behind an
incident report can be traced and rebuilt.

By default each git source follows its default branch. To pin one, add a
`ref:` (branch, tag or full commit id) to its `sources.yml` entry:

```yaml
  - name: signature-base
    kind: git
    url: https://github.com/Neo23x0/signature-base.git
    ref: 0123456789abcdef0123456789abcdef01234567   # pinned commit
```

## Scope note

YARA scans **bytes at rest** — files on an EWS or inside a firmware dump.
It cannot read a running PLC's live fault/diagnostic state; that is a
protocol-level task (S7/Modbus/CIP) handled by the companion
`ot-nmap-blue-team` toolkit, not this tool.

## OpenSSF Best Practices

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17876/badge)](https://www.bestpractices.dev/projects/17876)

This project **meets the passing level** of the
[OpenSSF Best Practices Badge](https://www.bestpractices.dev/projects/17876) (awarded 2026-12-09): all passing criteria are answered with evidence
from this repository. In short: an OSI-approved license, public version control, documented build and tests run
in CI on every pull request, a test policy, a private vulnerability-reporting process ([SECURITY.md](SECURITY.md)),
CodeQL static analysis, dependency and secret scanning with no open alerts, and dynamic analysis
(Go native fuzzing in CI).

Project documents: [code of conduct](CODE_OF_CONDUCT.md) · [governance](GOVERNANCE.md) ·
[contributing](CONTRIBUTING.md) · [security policy](SECURITY.md) · [assurance case](docs/ASSURANCE.md).

<details>
<summary><b>Silver and gold: what they require and where this project stands</b></summary>

The next levels build on passing. Full criteria: [silver](https://www.bestpractices.dev/projects/17876/silver) · [gold](https://www.bestpractices.dev/projects/17876/gold).

**Silver**

| Requirement | Status |
|---|---|
| Code of conduct ([CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)) | ✅ In place |
| Governance document, roles and responsibilities ([GOVERNANCE.md](GOVERNANCE.md)) | ✅ In place |
| Access continuity documented ([GOVERNANCE.md](GOVERNANCE.md#access-continuity)); bus factor 1, so not yet assured | 🟡 Partly |
| DCO or CLA for contributions | ⬜ To do |
| Bus factor of 2 or more (more than one person able to carry on the project) | ⬜ To do |
| Documentation: quick start | ✅ In place |
| Documentation: architecture | 🟡 Partly |
| Documentation: roadmap for the next year | ⬜ To do |
| Documentation: security requirements and an assurance case (threat model and why it holds) ([docs/ASSURANCE.md](docs/ASSURANCE.md)) | ✅ In place |
| Coding standards documented and enforced by tools in CI | ✅ In place |
| Dependencies listed, monitored (Dependabot) and easy to update | ✅ In place |
| Private vulnerability reporting; credit for reporters; documented response process | 🟡 Partly |
| Automated integration tests in CI; tests added for new features | ✅ In place |
| Statement coverage of 80% or more (measured in CI on every push and PR) | ⬜ To do (measured: 76.9%) |
| Signed releases | ⬜ To do |
| Input validation of untrusted input; hardening (e.g. security headers) | 🟡 Partly |

**Gold**

| Requirement | Status |
|---|---|
| Two or more unassociated significant contributors; bus factor of 2 or more | ⬜ To do |
| Every change reviewed by a second person, with documented review standards | ⬜ To do |
| Copyright and SPDX license notice in every source file | ⬜ To do |
| Reproducible builds | ⬜ To do |
| Statement coverage of 90% and branch coverage of 80% | ⬜ To do |
| Independent security review in the last 5 years | ⬜ To do |
| Two-factor authentication required for maintainers | 🟡 Partly |
| Continuous integration and dynamic analysis with assertions | ✅ In place |
| Hardened project site (HTTPS, security headers) | ✅ In place (GitHub) |

</details>

## License

The scanner's own source code is licensed under the **GNU Affero General
Public License v3.0** (AGPL-3.0). See [`LICENSE`](LICENSE). In short: it is
free software — you may use, study, modify, and redistribute it, but any
distributed or network-served modified version must also make its source
available under the same license.

**Aggregated YARA rules are NOT covered by this license.** They are fetched
at runtime from third-party repositories and each rule retains its own
upstream license (recorded per rule in `rules/index.json`; the repo-level
license is set in `sources.yml`). This project does not redistribute any
rule bodies — `rules/` and `cache/` are generated locally and gitignored.
If you redistribute a generated rule set, you must comply with each upstream
rule's license (GPL-2.0, BSD, MIT, Elastic-2.0, Detection-Rule-License, etc.).
See [`NOTICE`](NOTICE) for the source/licence attribution list.

    icsyara — public YARA rule aggregator and EWS/firmware scanner
    Copyright (C) 2026 Arthur Lin

    This program is free software: you can redistribute it and/or modify it
    under the terms of the GNU Affero General Public License as published by
    the Free Software Foundation, either version 3 of the License, or (at your
    option) any later version. This program is distributed WITHOUT ANY
    WARRANTY; see the GNU AGPL for details <https://www.gnu.org/licenses/>.
