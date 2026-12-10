# Security assurance case

This document explains what icsyara must protect, what it treats as untrusted, how the code counters the relevant
weaknesses, and what is **not** covered yet. Every claim links to the code that implements it; line links refer to
the commit that added this file. Report problems privately as described in [SECURITY.md](../SECURITY.md).

## 1. What icsyara does (scope)

- `icsyara update` reads [`sources.yml`](../sources.yml), shallow-clones each third-party rule repository into
  `cache/<name>`, splits every rule file into single rules, compile-validates each rule with YARA-X, dedupes them by
  body hash and writes `rules/` plus `rules/index.json` ([`collect.go`](../internal/collector/collect.go)).
- `icsyara scan PATH` compiles `rules/` and scans every regular file under `PATH` (an EWS mount or a firmware tree)
  ([`scan.go`](../internal/engine/scan.go)). With `--firmware` it first runs `binwalk` to extract a blob
  ([`firmware.go`](../internal/engine/firmware.go)).
- It is a local command-line tool. It opens no network port, serves no HTTP, stores no credentials and never writes
  to the scan target.

## 2. Threat model

### Assets

| Asset | Why it matters |
|---|---|
| The analyst's workstation (files, credentials, shell) | icsyara runs with the analyst's privileges, often next to incident evidence. |
| Integrity of scan results | A missed match (false "clean", exit code `0`) or a forged one misleads incident response. |
| The evidence under scan | Must not be modified; must not leak into the rule set or the repository. |
| The generated rule set (`rules/`, `index.json`) | Decides what gets detected; licences are tracked per rule. |

### Actors

- **Analyst / operator** (trusted): runs the CLI, chooses the target, the work directory and `sources.yml`.
- **Upstream rule maintainers** (semi-trusted): control the content of the 17 git repositories in `sources.yml`. A
  repository can be compromised, taken over after a rename, or simply contain broken rules.
- **Attacker who controls the scanned bytes** (untrusted): the malware on an EWS, or whoever built a firmware image.
  They choose file names, file contents, sizes, archive layout and symlinks, and may target the scanner itself.
- **Contributors** (untrusted until reviewed): can propose changes to `sources.yml` and code through pull requests.

### Trust boundaries and entry points

| # | Entry point | Crosses from | Handled in |
|---|---|---|---|
| E1 | `sources.yml` names, kinds, URLs, globs | repository / operator | [`sources.go`](../internal/collector/sources.go) |
| E2 | `git clone` / `git fetch` of upstream repos (network) | third-party hosts | [`fetch.go`](../internal/collector/fetch.go#L51-L81) |
| E3 | Rule files inside cloned repos (text) | upstream maintainers | [`rules.go`](../internal/collector/rules.go), [`validate.go`](../internal/collector/validate.go) |
| E4 | Files under the scan target (bytes, names, symlinks) | attacker | [`scan.go`](../internal/engine/scan.go) |
| E5 | Firmware blob passed to `binwalk`, and what it extracts | attacker | [`firmware.go`](../internal/engine/firmware.go) |
| E6 | Report files (`--json`, `--csv`) opened later by people and tools | icsyara to analyst | [`report.go`](../internal/engine/report.go) |

## 3. Secure design principles applied (Saltzer & Schroeder)

| Principle | How it is applied |
|---|---|
| Economy of mechanism | About 1,100 lines of non-test Go in four small packages; parsing and matching are delegated to YARA-X rather than reimplemented. The rule splitter is one linear lexer ([`codeMask`](../internal/collector/rules.go#L118-L143)). |
| Fail-safe defaults | A rule that does not compile under strict YARA-X is quarantined to `rules/_broken/`, never used ([`collect.go`](../internal/collector/collect.go#L77-L81)); `_broken/` is skipped when compiling for a scan ([`compile.go`](../internal/engine/compile.go#L27-L31)). Unknown source kinds and invalid names are rejected ([`sources.go`](../internal/collector/sources.go#L53-L79)), and source URLs must be plain `https://` ([`ValidateURL`](../internal/collector/sources.go#L82-L113)). Oversized files are skipped by default (200 MB, [`scan.go`](../internal/engine/scan.go#L23-L25)). |
| Complete mediation | Every rule from every source goes through the same split, validate and dedupe path ([`collect.go`](../internal/collector/collect.go#L52-L107)); every scanned file goes through the same walk filter (symlink and size checks, [`scan.go`](../internal/engine/scan.go#L52-L76)). |
| Least privilege | No elevated privileges needed; scan targets are opened read-only ([`scan.go`](../internal/engine/scan.go#L84)). CI runs with `permissions: contents: read` ([`ci.yml`](../.github/workflows/ci.yml)). |
| Separation of privilege / of duties | `update` and `scan` share nothing but `rules/`, so untrusted network content and untrusted evidence never meet in the same step ([`main.go`](../cmd/icsyara/main.go#L30-L40)). |
| Least common mechanism | Each scan worker owns its own YARA-X scanner ([`scan.go`](../internal/engine/scan.go#L33-L49)); shared counters are mutex-protected. |
| Open design | Source, rule catalogue and this threat model are public; no security depends on secrecy. |
| Psychological acceptability | Safe behaviour needs no flags: validation, quarantine, size cap and symlink skipping are always on. |

## 4. How common weaknesses are countered

| Weakness (CWE / OWASP 2021) | Where it could arise | Countermeasure |
|---|---|---|
| CWE-22 Path traversal / A01 | Source names become `cache/<name>` and `rules/<name>`, and `git reset --hard` runs there | Names must be one safe path segment, unique ([`sourceNameRe`](../internal/collector/sources.go#L29-L31), fixed in #17); fuzzed by `FuzzParseSources` ([`fuzz_test.go`](../internal/collector/fuzz_test.go#L98)). Rule names that become file names are limited to `[A-Za-z_]\w*` by [`ruleRe`](../internal/collector/rules.go#L23). |
| CWE-78 OS command injection / A03 | `git` and `binwalk` subprocesses | Both run through `exec.Command` with an argument vector, never a shell ([`fetch.go`](../internal/collector/fetch.go#L25-L49), [`firmware.go`](../internal/engine/firmware.go#L26-L27)). |
| CWE-88 Argument injection / A03 | `sources.yml` URLs passed to `git clone` | `ValidateURL` rejects anything but `https://host/...` (leading `-`, other schemes, credentials, whitespace and control characters) when `sources.yml` is parsed and again in `Fetch`; every git call ends options with `--` and runs with `protocol.allow=never`, `protocol.https.allow=always` and `GIT_ALLOW_PROTOCOL=https` ([`fetch.go`](../internal/collector/fetch.go#L25-L49), fixed in #24); fuzzed by `FuzzParseSources`. |
| CWE-94 / CWE-98 Code or file inclusion via rules | A malicious rule could try `include "/etc/..."` to read local files at compile time | `SplitRules` extracts only `rule` blocks and `import` lines, so `include` directives are dropped before validation ([`rules.go`](../internal/collector/rules.go#L87-L111)). YARA-X itself is memory-safe Rust. |
| CWE-20 Improper input validation / A03 | Rule text from 17 repos | Each rule compiled in isolation with YARA-X before use ([`validate.go`](../internal/collector/validate.go)); splitter lexes strings, regexes and comments so braces inside literals do not mis-split rules; fuzzed by `FuzzSplitRules`. |
| CWE-1333 / CWE-407 Algorithmic complexity | Glob patterns in `sources.yml` | `matchGlob` is a linear dynamic programme after the fuzzer found exponential blow-up ([`rules.go`](../internal/collector/rules.go#L182-L215)); fuzzed by `FuzzMatchGlob`. |
| CWE-59 Link following | Symlinks in the scan target or in a binwalk extraction pointing outside it | Scan walk skips symlinks and `WalkDir` never descends into symlinked directories ([`scan.go`](../internal/engine/scan.go#L59)). The collector keeps only regular files whose resolved path stays inside the clone, and reports skipped entries ([`selectFiles`](../internal/collector/collect.go#L162-L232), fixed in #23). |
| CWE-400 / CWE-409 Resource exhaustion, archive bombs | Huge files, decompression bombs | Per-file size cap before reading ([`scan.go`](../internal/engine/scan.go#L69-L74)); bounded worker pool (4). `http` sources have a client timeout and a 64 MiB download cap ([`fetch.go`](../internal/collector/fetch.go#L19-L23)). Extraction size is not capped: see R4. |
| CWE-362 Data races | Concurrent scanning | Results and stats are appended under a mutex; scanners are per-goroutine; `go test` covers `ScanTree`. |
| A06 Vulnerable and outdated components | Go modules, YARA-X, Actions | Dependabot for `gomod` and `github-actions` ([`dependabot.yml`](../.github/dependabot.yml)); YARA-X C API built in CI from a pinned tag with `--locked`; Actions pinned by commit SHA. |
| A08 Software and data integrity | Upstream rules change without review | Every rule is re-validated and its upstream licence recorded per rule in `index.json`; body hashes dedupe and make changes diffable. Content is not pinned: see R3. |
| A09 Logging and monitoring | Silent failures | Source-level failures (clone errors, truncated rule files) are collected and printed at the end of `update` ([`main.go`](../cmd/icsyara/main.go#L57-L62)); quarantined rules keep a `.reason.txt`. |

Assurance activities: unit tests for every package, three Go fuzz targets run on every push
([`ci.yml`](../.github/workflows/ci.yml)), statement coverage printed in CI, `go vet`, CodeQL with extended queries,
Dependabot, secret scanning with push protection, and OpenSSF Scorecard.

## 5. Known gaps and residual risks

These are real gaps found while writing this document. R1 to R6 are tracked as GitHub issues #23 to #27; R1 and R2 are fixed.

- **R1. Fixed: collector followed symlinks in upstream repositories (CWE-59).** ([#23](https://github.com/carbon-evolution/ics-yara-scanner/issues/23))
  `selectFiles` used to accept any non-directory entry matching the globs, and `os.ReadFile` followed symlinks, so a
  compromised upstream repo could commit `yara/x.yar -> ~/some/local/file`. It now keeps only regular files whose
  `EvalSymlinks` path stays inside the clone; matching symlinks and other non-regular entries are skipped, counted in
  `Result.Skipped` and listed at the end of `update` ([`collect.go`](../internal/collector/collect.go#L162-L232)).
  Tests: `TestSelectFilesSkipsSymlinks` (file and directory links out of the clone, relative and absolute).
  Remaining: a local attacker who can swap a file for a symlink between the walk and the read (TOCTOU) is out of
  scope, as they already control the work directory.
- **R2. Fixed: `sources.yml` URLs were not validated.** ([#24](https://github.com/carbon-evolution/ics-yara-scanner/issues/24))
  `ParseSources` now calls `ValidateURL` on every url (enabled or not): `https://` with a host only, no leading `-`,
  no credentials, no whitespace, control or non-ASCII characters ([`sources.go`](../internal/collector/sources.go#L82-L113)).
  `Fetch` re-validates, puts `--` before the url and directory in every git call, and restricts git to the https
  transport. `http` sources use a client with a 2-minute timeout, refuse redirects to non-https, cap the body at
  64 MiB with `io.LimitReader` (oversized downloads fail with a clear error and leave no file) and are saved under a
  fixed name (`download.yar`) ([`fetch.go`](../internal/collector/fetch.go#L83-L144)). Tests: `TestValidateURL`,
  `TestGitCloneOptionInjectionInert`, `TestFetchHTTP`, and `FuzzParseSources` now asserts every accepted url is
  https with a host and never starts with `-`.
- **R3. Upstream content is not pinned.** ([#27](https://github.com/carbon-evolution/ics-yara-scanner/issues/27)) Each `update` takes the default branch head of every source; a failed
  `git reset --hard origin/HEAD` is ignored and leaves stale content ([`fetch.go`](../internal/collector/fetch.go#L64-L67)).
  YARA-X validation stops malformed rules but cannot detect a well-formed rule written to cause false negatives or
  floods of false positives.
- **R4. Firmware extraction has no resource limits.** ([#25](https://github.com/carbon-evolution/ics-yara-scanner/issues/25)) `binwalk` runs with no time, size or file-count limit, so an
  archive bomb can fill the disk ([`firmware.go`](../internal/engine/firmware.go#L26-L30)). The extraction directory
  under `cache/firmware/<basename>` is reused between runs and the first directory matching the heuristic is scanned,
  so stale results from an earlier image with the same name can be mixed in. binwalk 2.1.2b to 2.3.3 had a path
  traversal leading to code execution (CVE-2022-4510); the README accepts "2.x", so the minimum should be 2.3.4.
- **R5. Report integrity.** ([#26](https://github.com/carbon-evolution/ics-yara-scanner/issues/26)) Errors opening or writing `--json` / `--csv` output are ignored
  ([`main.go`](../cmd/icsyara/main.go#L158-L169)), and a scan with read errors but no matches exits `0` ("clean").
  File names from the scanned target go into the CSV unescaped, so a name starting with `=`, `+`, `-` or `@` becomes
  a spreadsheet formula when opened (CWE-1236, [`report.go`](../internal/engine/report.go#L47-L49)); names are also
  printed to the terminal without stripping control characters (CWE-150).
- **R6. No per-scan timeout.** ([#25](https://github.com/carbon-evolution/ics-yara-scanner/issues/25)) No YARA-X scan timeout is set, so a pathological rule or file can stall a worker.
- **R7. Coverage.** Statement coverage is 43.8% (the CLI in `cmd/icsyara` and the fetch paths are untested); see the
  README table.
- **R8. Single maintainer.** Bus factor 1 and no second reviewer; see [GOVERNANCE.md](../GOVERNANCE.md).

Out of scope: an attacker who already controls the analyst's account or the work directory, and vulnerabilities
inside YARA-X or binwalk themselves (tracked upstream; kept current by Dependabot and the pinned build).
