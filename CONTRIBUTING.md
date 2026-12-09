# Contributing to icsyara

Thanks for your interest in improving icsyara! This project aggregates public
YARA rules and scans EWS filesystems and firmware dumps with the YARA-X
engine. Contributions of all sizes are welcome.

## Ground rules

- Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md)
  (Contributor Covenant 2.1). How decisions are made, who the maintainer is
  and how to become one are in [`GOVERNANCE.md`](GOVERNANCE.md).
- By contributing, you agree your changes are licensed under the project's
  **AGPL-3.0** (see [`LICENSE`](LICENSE)).
- Do **not** commit rule bodies, firmware samples, or scan evidence — the
  `rules/`, `cache/`, `*.bin`, and `findings.*` paths are gitignored on
  purpose. The rule set is reproducible via `icsyara update`.
- Keep the scanner's scope to **bytes at rest** (files, firmware). Live PLC
  protocol interaction is intentionally out of scope.

## Development setup

See [`README.md`](README.md#prerequisites) for the full prerequisites. In short:

```bash
brew install go yara-x binwalk pkg-config    # macOS
make build                                   # sets CGO paths, builds ./icsyara
make test                                    # go test ./...
make vet                                     # go vet ./...
```

## Making a change

1. Fork and branch from `main` (e.g. `git checkout -b feat/my-change`).
2. Write a test first where it makes sense — every package under `internal/`
   has table-driven tests to follow as examples.
3. Run `gofmt -w`, `go vet ./...`, and `go test ./...` before pushing.
   Code that parses untrusted input (rule files, `sources.yml`) has Go fuzz
   targets in `internal/collector/fuzz_test.go`. When you change it, run the
   relevant target for a while, e.g.
   `go test -run='^$' -fuzz='^FuzzSplitRules$' -fuzztime=60s ./internal/collector`,
   and commit any crasher the fuzzer writes under `testdata/fuzz/`.
4. Open a pull request describing **what** changed and **why**, referencing
   its issue (`Fixes #N`). CI must pass; it also prints the total statement
   coverage (`go test -coverprofile=coverage.out ./...` then
   `go tool cover -func=coverage.out | tail -1` to see it locally).

## Adding a rule source

Edit [`sources.yml`](sources.yml) and add an entry with `name`, `kind`
(`git`/`http`), `url`, `paths` (glob filters), `license`, and `enabled`. Run
`icsyara update` locally and confirm the source produces validated rules
without flooding scans with false positives. Add the source and its license
to [`NOTICE`](NOTICE).

## Reporting issues

Open a GitHub issue with the command you ran, what you expected, and what
happened. For a scan false positive, include the rule name and (a redacted
description of) the file it matched — never attach malware or sensitive data.
