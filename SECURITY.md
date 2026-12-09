# Security policy

## Responsible use

icsyara is a defensive tool. It reads files at rest on an engineering workstation or inside a firmware dump and
matches them against public YARA rules; it does not connect to PLCs, probe networks or modify the files it scans.
Scan only systems and images you are authorised to examine, and handle any malware it finds under your incident
response procedures.

Rule bodies are downloaded by `icsyara update` from the public repositories in `sources.yml`. Each rule is compiled
and validated with YARA-X before use, and rules that fail strict compilation are quarantined. The repository itself
stores no rule bodies, only the source catalog.

## Reporting a vulnerability

Please **do not** report security issues in public issues, discussions or pull requests.

Report them privately through GitHub: **[Report a vulnerability](https://github.com/carbon-evolution/ics-yara-scanner/security/advisories/new)**
(Security → Advisories → *Report a vulnerability*). Include:

- a description of the issue and its impact (for example a crafted file or firmware image that crashes or misleads
  the scanner, or a rule source that can inject content),
- steps to reproduce, with a sample if you can share one safely,
- the commit you tested.

What to expect:

- acknowledgement within **3 business days**,
- an initial assessment within **7 days**,
- a fix or mitigation plan, coordinated disclosure, and credit in the advisory if you want it.

Supported versions: `main`.

## Assurance case

[docs/ASSURANCE.md](docs/ASSURANCE.md) describes the threat model (untrusted upstream rule repositories, untrusted
EWS and firmware content), the secure design principles applied, how common weaknesses are countered, and the known
gaps that are still open.

## Hardening in place

- CI runs `go vet`, `go test` (printing statement coverage) and short fuzz runs on every push and pull request, against the YARA-X C API built from a pinned
  release tag with its lockfile.
- GitHub Actions are pinned to commit SHAs and run with a read-only token.
- CodeQL (extended queries), Dependabot, secret scanning with push protection and OpenSSF Scorecard run on the
  repository.
