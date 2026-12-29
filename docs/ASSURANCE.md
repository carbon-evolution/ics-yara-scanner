# Security assurance case

This document explains what icsyara must protect, what it treats as untrusted, how the code counters the relevant
weaknesses, and what is **not** covered yet. Every claim links to the code that implements it; line links refer to
the commit that last updated this file. Report problems privately as described in [SECURITY.md](../SECURITY.md).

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
| E2 | `git clone` / `git fetch` of upstream repos (network) | third-party hosts | [`fetch.go`](../internal/collector/fetch.go#L74-L171) |
| E3 | Rule files inside cloned repos (text) | upstream maintainers | [`rules.go`](../internal/collector/rules.go), [`validate.go`](../internal/collector/validate.go) |
| E4 | Files under the scan target (bytes, names, symlinks) | attacker | [`scan.go`](../internal/engine/scan.go) |
| E5 | Firmware blob passed to `binwalk`, and what it extracts | attacker | [`firmware.go`](../internal/engine/firmware.go) |
| E6 | Report files (`--json`, `--csv`) opened later by people and tools | icsyara to analyst | [`report.go`](../internal/engine/report.go), [`sanitize.go`](../internal/sanitize/sanitize.go) |
| E7 | Terminal output of names from E3 to E5 | icsyara to analyst | [`sanitize.go`](../internal/sanitize/sanitize.go), [`main.go`](../cmd/icsyara/main.go) |

## 3. Secure design principles applied (Saltzer & Schroeder)

| Principle | How it is applied |
|---|---|
| Economy of mechanism | About 1,100 lines of non-test Go in four small packages; parsing and matching are delegated to YARA-X rather than reimplemented. The rule splitter is one linear lexer ([`codeMask`](../internal/collector/rules.go#L118-L143)). |
| Fail-safe defaults | A rule that does not compile under strict YARA-X is quarantined to `rules/_broken/`, never used ([`collect.go`](../internal/collector/collect.go#L89-L93)); `_broken/` is skipped when compiling for a scan ([`compile.go`](../internal/engine/compile.go#L27-L31)). Unknown source kinds and invalid names are rejected ([`sources.go`](../internal/collector/sources.go#L65-L101)), and source URLs must be plain `https://` ([`ValidateURL`](../internal/collector/sources.go#L103-L133)). Oversized files are skipped by default (200 MB, [`scan.go`](../internal/engine/scan.go#L31-L33)), every file has a scan timeout, firmware extraction has time, size and file-count limits, binwalk older than 2.3.4 is refused, and an incomplete scan never exits `0` ("clean"). |
| Complete mediation | Every rule from every source goes through the same split, validate and dedupe path ([`collect.go`](../internal/collector/collect.go#L50-L124)); every scanned file goes through the same walk filter (symlink and size checks, [`scan.go`](../internal/engine/scan.go#L67-L91)). |
| Least privilege | No elevated privileges needed; scan targets are opened read-only ([`scan.go`](../internal/engine/scan.go#L99)). CI runs with `permissions: contents: read` ([`ci.yml`](../.github/workflows/ci.yml)). |
| Separation of privilege / of duties | `update` and `scan` share nothing but `rules/`, so untrusted network content and untrusted evidence never meet in the same step ([`main.go`](../cmd/icsyara/main.go#L39-L55)). |
| Least common mechanism | Each scan worker owns its own YARA-X scanner ([`scan.go`](../internal/engine/scan.go#L45-L65)); shared counters are mutex-protected. |
| Open design | Source, rule catalogue and this threat model are public; no security depends on secrecy. |
| Psychological acceptability | Safe behaviour needs no flags: validation, quarantine, size cap, symlink skipping, scan and extraction limits, CSV and terminal escaping and commit recording are always on. |

## 4. How common weaknesses are countered

| Weakness (CWE / OWASP 2021) | Where it could arise | Countermeasure |
|---|---|---|
| CWE-22 Path traversal / A01 | Source names become `cache/<name>` and `rules/<name>`, and `git reset --hard` runs there | Names must be one safe path segment, unique ([`sourceNameRe`](../internal/collector/sources.go#L33-L35), fixed in #17); fuzzed by `FuzzParseSources` ([`fuzz_test.go`](../internal/collector/fuzz_test.go#L98)). Rule names that become file names are limited to `[A-Za-z_]\w*` by [`ruleRe`](../internal/collector/rules.go#L23). The firmware extraction dir name is reduced to one safe segment, so a target named `..` or `/` cannot make the pre-run `RemoveAll` leave `cache/firmware/` ([`FirmwareDir`](../internal/engine/firmware.go#L63-L80), #25). Pinned `ref:` values are restricted by [`ValidRef`](../internal/collector/sources.go#L37-L46). |
| CWE-78 OS command injection / A03 | `git` and `binwalk` subprocesses | Both run through `exec.Command` with an argument vector, never a shell (binwalk gets absolute paths, so a target named `-x` cannot become an option) ([`fetch.go`](../internal/collector/fetch.go#L28-L62), [`firmware.go`](../internal/engine/firmware.go#L121-L124)). |
| CWE-88 Argument injection / A03 | `sources.yml` URLs passed to `git clone` | `ValidateURL` rejects anything but `https://host/...` (leading `-`, other schemes, credentials, whitespace and control characters) when `sources.yml` is parsed and again in `Fetch`; every git call ends options with `--` and runs with `protocol.allow=never`, `protocol.https.allow=always` and `GIT_ALLOW_PROTOCOL=https` ([`fetch.go`](../internal/collector/fetch.go#L28-L62), fixed in #24); fuzzed by `FuzzParseSources`. |
| CWE-94 / CWE-98 Code or file inclusion via rules | A malicious rule could try `include "/etc/..."` to read local files at compile time | `SplitRules` extracts only `rule` blocks and `import` lines, so `include` directives are dropped before validation ([`rules.go`](../internal/collector/rules.go#L87-L111)). YARA-X itself is memory-safe Rust. |
| CWE-20 Improper input validation / A03 | Rule text from 17 repos | Each rule compiled in isolation with YARA-X before use ([`validate.go`](../internal/collector/validate.go)); splitter lexes strings, regexes and comments so braces inside literals do not mis-split rules; fuzzed by `FuzzSplitRules`. |
| CWE-1333 / CWE-407 Algorithmic complexity | Glob patterns in `sources.yml` | `matchGlob` is a linear dynamic programme after the fuzzer found exponential blow-up ([`rules.go`](../internal/collector/rules.go#L182-L215)); fuzzed by `FuzzMatchGlob`. |
| CWE-59 Link following | Symlinks in the scan target or in a binwalk extraction pointing outside it | Scan walk skips symlinks below the target, and follows only the target path itself because the user named it (tested on an extraction with links out of it, `TestExtractedLinksOutsideNotScanned`) and `WalkDir` never descends into symlinked directories ([`scan.go`](../internal/engine/scan.go#L74)). The collector keeps only regular files whose resolved path stays inside the clone, and reports skipped entries ([`selectFiles`](../internal/collector/collect.go#L187-L233), fixed in #23). |
| CWE-400 / CWE-409 Resource exhaustion, archive bombs | Huge files, decompression bombs, pathological rule/file pairs | Per-file size cap before reading ([`scan.go`](../internal/engine/scan.go#L84-L89)); bounded worker pool (4); per-file YARA-X timeout, counted in `Stats.Timeouts` ([`scan.go`](../internal/engine/scan.go#L45-L65)). binwalk runs with a timeout and a total-bytes and file-count budget, its process group is killed on overrun and the partial extraction removed ([`firmware.go`](../internal/engine/firmware.go#L82-L203), #25). `http` sources have a client timeout and a 64 MiB download cap ([`fetch.go`](../internal/collector/fetch.go#L22-L26)). |
| CWE-1236 CSV formula injection | File names from the scanned target in `--csv` reports | Every CSV cell starting with `=`, `+`, `-`, `@`, tab or CR is prefixed with `'` (OWASP guidance) ([`CSVCell`](../internal/sanitize/sanitize.go#L16-L30), [`WriteCSV`](../internal/engine/report.go#L50-L70), #26); fuzzed by `FuzzSanitize`. |
| CWE-150 / CWE-117 Escape sequences in output | File names and upstream paths printed to the terminal | Control characters (C0, C1, ESC, CR, LF, DEL), bidi overrides and invalid UTF-8 are written as `\xNN` / `\uNNNN` ([`Terminal`](../internal/sanitize/sanitize.go#L32-L58), #26), so a name cannot clear the screen or forge a `MATCH` line; fuzzed by `FuzzSanitize`. |
| CWE-362 Data races | Concurrent scanning | Results and stats are appended under a mutex; scanners are per-goroutine; `go test` covers `ScanTree`. |
| A06 Vulnerable and outdated components | Go modules, YARA-X, Actions | Dependabot for `gomod` and `github-actions` ([`dependabot.yml`](../.github/dependabot.yml)); YARA-X C API built in CI from a pinned tag with `--locked`; Actions pinned by commit SHA. |
| A08 Software and data integrity | Upstream rules change without review | Every rule is re-validated and its upstream licence and commit recorded per rule in `index.json`, with the commit (or `http` SHA-256) per source; a `ref:` can pin a source to a tag or commit, and a failed refresh is an error, never stale content ([`fetch.go`](../internal/collector/fetch.go#L104-L170), #27). Body hashes dedupe and make changes diffable. See R3 for what remains. |
| A09 Logging and monitoring | Silent failures | Source-level failures (clone, fetch or reset errors, truncated rule files) are collected and printed at the end of `update` ([`main.go`](../cmd/icsyara/main.go#L76-L81)) and recorded per source in `index.json`; quarantined rules keep a `.reason.txt`. `scan` exits `2` when a report cannot be written and `3` when files could not be scanned, and prints the counts ([`main.go`](../cmd/icsyara/main.go#L224-L267), #26). |

Assurance activities: unit tests for every package, four Go fuzz targets run on every push
([`ci.yml`](../.github/workflows/ci.yml)), statement coverage printed in CI, `go vet`, CodeQL with extended queries,
Dependabot, secret scanning with push protection, and OpenSSF Scorecard.

## 5. Known gaps and residual risks

These are real gaps found while writing this document. R1 to R6 were tracked as GitHub issues #23 to #27 and are fixed; what remains of each is noted.

- **R1. Fixed: collector followed symlinks in upstream repositories (CWE-59).** ([#23](https://github.com/carbon-evolution/ics-yara-scanner/issues/23))
  `selectFiles` used to accept any non-directory entry matching the globs, and `os.ReadFile` followed symlinks, so a
  compromised upstream repo could commit `yara/x.yar -> ~/some/local/file`. It now keeps only regular files whose
  `EvalSymlinks` path stays inside the clone; matching symlinks and other non-regular entries are skipped, counted in
  `Result.Skipped` and listed at the end of `update` ([`collect.go`](../internal/collector/collect.go#L187-L233)).
  Tests: `TestSelectFilesSkipsSymlinks` (file and directory links out of the clone, relative and absolute).
  Remaining: a local attacker who can swap a file for a symlink between the walk and the read (TOCTOU) is out of
  scope, as they already control the work directory.
- **R2. Fixed: `sources.yml` URLs were not validated.** ([#24](https://github.com/carbon-evolution/ics-yara-scanner/issues/24))
  `ParseSources` now calls `ValidateURL` on every url (enabled or not): `https://` with a host only, no leading `-`,
  no credentials, no whitespace, control or non-ASCII characters ([`sources.go`](../internal/collector/sources.go#L103-L133)).
  `Fetch` re-validates, puts `--` before the url and directory in every git call, and restricts git to the https
  transport. `http` sources use a client with a 2-minute timeout, refuse redirects to non-https, cap the body at
  64 MiB with `io.LimitReader` (oversized downloads fail with a clear error and leave no file) and are saved under a
  fixed name (`download.yar`) ([`fetch.go`](../internal/collector/fetch.go#L173-L237)). Tests: `TestValidateURL`,
  `TestGitCloneOptionInjectionInert`, `TestFetchHTTP`, and `FuzzParseSources` now asserts every accepted url is
  https with a host and never starts with `-`.
- **R3. Fixed: upstream commits were not recorded.** ([#27](https://github.com/carbon-evolution/ics-yara-scanner/issues/27))
  `Fetch` now returns the full commit id checked out (`git rev-parse HEAD`) or the SHA-256 of an `http` download,
  and `Collect` writes it to `index.json` per source (`sources[]`: url, ref, commit or `content_sha256`, rule count,
  error) and per rule (`commit`), with a `generated_at` timestamp. `update` prints the short commit per source and
  `list --sources` the full one. A refresh fetches `origin <ref or HEAD>`, resets to `FETCH_HEAD` and runs
  `git clean -ffdx`, so the work tree equals the recorded commit; a failed fetch, reset or clean is an error in
  `Result.Errors` and in the source's `error` field, never silently stale content. A cached clone whose origin no
  longer matches `sources.yml` is re-cloned. An optional `ref:` (branch, tag or full commit id, validated by
  `ValidRef`) pins a source; a full-id pin is verified after checkout ([`fetch.go`](../internal/collector/fetch.go#L104-L170)).
  Tests: `TestFetchGitRecordsCommit`, `TestFetchGitReportsFailedRefresh` (held `index.lock` makes the reset fail),
  `TestFetchGitReclonesOnURLChange`, `TestCollectRecordsProvenance`, `TestParseSourcesRef`; `FuzzParseSources`
  asserts accepted refs are git-only and never option-like.
  Remaining: sources still follow their default branch unless pinned, and YARA-X validation cannot detect a
  well-formed rule written to cause false negatives or floods of false positives; the record makes such a change
  traceable after the fact, not preventable.
- **R4. Fixed: firmware extraction had no resource limits.** ([#25](https://github.com/carbon-evolution/ics-yara-scanner/issues/25))
  `ExtractFirmware` removes and recreates `cache/firmware/<safe name>/` before every run and scans that whole fresh
  directory, so an earlier image's output cannot mix in. binwalk runs in its own process group under a timeout
  (`--extract-timeout`, default 10 min); the extraction directory is measured every 200 ms and once more after
  binwalk exits, and more than `--extract-max-size` (default 4096 MB) or `--extract-max-files` (default 100,000)
  kills the group, removes the partial output and exits `2` with the reason. binwalk older than 2.3.4
  (CVE-2022-4510) or of unreadable version is refused, and the README minimum is 2.3.4
  ([`firmware.go`](../internal/engine/firmware.go#L82-L249)). Tests: `TestExtractFirmwareLimits` (running bomb,
  bomb that finishes between polls, file-count bomb, hang), `TestExtractFirmwareRealGzipBomb` (real binwalk, 64 MiB
  gzip against an 8 MiB budget), `TestExtractFirmwareFreshDirAndFailure`, `TestFirmwareDirStaysInRoot`,
  `TestExtractedLinksOutsideNotScanned`, `TestBinwalkVersionGate`.
  Remaining: the size budget is polled, so a very fast bomb can overshoot it by what binwalk writes in one interval
  before it is killed; files binwalk itself writes outside the output directory (a binwalk bug such as
  CVE-2022-4510) cannot be detected by icsyara, only avoided by the version floor.
- **R5. Fixed: report integrity.** ([#26](https://github.com/carbon-evolution/ics-yara-scanner/issues/26))
  Creating, writing or closing a `--json` / `--csv` report is checked; any failure prints the error and exits `2`.
  A scan with read errors or timeouts and no matches exits `3` ("incomplete", documented in the README) instead of
  `0`, with a warning; matches still exit `1`. CSV cells are neutralised against formula injection (CWE-1236) and
  every name printed to the terminal is escaped (CWE-150) by the new [`sanitize`](../internal/sanitize/sanitize.go)
  package; JSON keeps exact names. Tests: `TestScanExitCodes`, `TestScanReportWriteFailure`,
  `TestScanEscapesHostileNames`, `TestWriteCSVNeutralisesFormulas`, `TestCSVCell`, `TestTerminal`, `FuzzSanitize`.
  Files over `--max-size` are named on stderr and also make a match-free scan exit `3`
  ([#32](https://github.com/carbon-evolution/ics-yara-scanner/issues/32), `TestScanTooLargeIsIncomplete`).
- **R6. Fixed: no per-scan timeout.** ([#25](https://github.com/carbon-evolution/ics-yara-scanner/issues/25))
  Each worker's scanner has a YARA-X timeout (`--timeout`, default 60 s; YARA-X rounds up to whole seconds). A file
  that hits it is counted in `Stats.Timeouts`, printed as `timeouts=N` and makes a match-free scan exit `3`
  ([`scan.go`](../internal/engine/scan.go#L45-L65)). Tests: `TestScanTreeTimeout`, `TestScanExitCodes`.
- **R7. Coverage.** Statement coverage is 76.9% (the CLI in `cmd/icsyara` is at 47.9%: `update` and the network fetch paths are not exercised offline); see the
  README table.
- **R8. Single maintainer.** Bus factor 1 and no second reviewer; see [GOVERNANCE.md](../GOVERNANCE.md).

Out of scope: an attacker who already controls the analyst's account or the work directory, and vulnerabilities
inside YARA-X or binwalk themselves (tracked upstream; kept current by Dependabot and the pinned build).
