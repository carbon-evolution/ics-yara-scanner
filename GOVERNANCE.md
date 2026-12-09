# Governance

icsyara is a small, single-maintainer open-source project. This page says who decides what, how changes get in, and
what happens if the maintainer becomes unavailable.

## Maintainer

| Name | GitHub | Role |
|---|---|---|
| Arthur Lin | [`carbon-evolution`](https://github.com/carbon-evolution) | Maintainer and owner |

## Roles and responsibilities

**Maintainer**

- Sets direction and scope (bytes at rest on EWS and firmware; no live PLC interaction).
- Triages issues, reviews and merges pull requests, and decides which rule sources go into `sources.yml`.
- Handles vulnerability and conduct reports privately ([SECURITY.md](SECURITY.md),
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- Keeps CI, branch protection, dependency updates (Dependabot) and code scanning healthy.

**Contributor** (anyone who opens an issue or pull request)

- Follows [CONTRIBUTING.md](CONTRIBUTING.md) and the [code of conduct](CODE_OF_CONDUCT.md).
- Adds or updates tests with code changes, and fuzzes the parsers they touch.
- Never commits rule bodies, firmware samples or scan evidence.
- Reports security problems privately, never in a public issue.

## How decisions are made

1. **Issue first.** Any non-trivial change starts as a GitHub issue that states the problem and a "Done when" list.
   Discussion happens there, in public.
2. **Pull requests into `main` only.** Nobody pushes to `main` directly; every change is a pull request that
   references its issue (`Fixes #N`).
3. **CI must pass.** `go vet`, `go test` (with coverage), the short fuzz run and CodeQL must be green before merge.
4. **Signed commits.** `main` requires signed commits.
5. **The maintainer decides.** With one maintainer, the maintainer has the final say. Disagreements are discussed in
   the issue or PR and the reasoning for the decision is written down there.

## Becoming a maintainer

A contributor who has made sustained, good-quality contributions (code, reviews, rule-source curation) over several
months and has shown good judgement on security-sensitive changes can be invited by the existing maintainer, or can
ask. A new maintainer gets write access to the repository, is listed in the table above, and is expected to enable
two-factor authentication and commit signing. Adding a maintainer is itself a pull request that changes this file.

## Access continuity

- The project lives entirely in the GitHub repository `carbon-evolution/ics-yara-scanner`, under one personal account.
  That account is the **single point of control**: repository settings, branch protection, secrets and security
  advisories.
- **The bus factor is 1 today.** If the maintainer is unavailable, nobody else can merge pull requests, change
  settings or publish advisories. The code, history and issues stay public, and the AGPL-3.0 licence lets anyone fork
  and carry on.
- **What would change it:** a second maintainer with admin rights on the repository (or moving the repository to a
  GitHub organisation with at least two owners), both with two-factor authentication, plus a short handover note on
  where the CI and code-scanning configuration lives. Until then this remains a known gap.
