# ICS YARA Scanner Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A Go CLI (`icsyara`) that collects public ICS malware YARA rules into a validated, indexed local rule set and scans EWS filesystems and firmware dumps with the YARA-X engine.

**Architecture:** Two subsystems in one binary. The *collector* (`icsyara update`) fetches rules from a `sources.yml` catalog, compile-validates each with YARA-X, dedupes, and writes `rules/<source>/*.yar` + `rules/index.json`. The *engine* (`icsyara scan`) compiles the rule set once, walks a target path concurrently, matches each file, and (with `--firmware`) shells out to binwalk to extract blobs first. Output is a console summary plus optional JSON/CSV; exit code signals matches.

**Tech Stack:** Go 1.26, YARA-X via `github.com/VirusTotal/yara-x/go` (CGO, needs `libyara-x-capi`), `gopkg.in/yaml.v3`, stdlib (`flag`, `net/http`, `os/exec`, `filepath.WalkDir`, `encoding/json`, `encoding/csv`). External tools: `git`, `binwalk`.

**Reference:** Design spec at `docs/superpowers/specs/2026-07-19-ics-yara-scanner-design.md`.

---

## File Structure

```
go.mod  go.sum
cmd/icsyara/main.go            # subcommand dispatch: update | list | scan
internal/index/index.go        # Rule + Index structs, load/save index.json
internal/attack/attack.go      # ATT&CK-for-ICS technique lookup
internal/collector/sources.go  # sources.yml parsing (Source struct)
internal/collector/fetch.go    # git/http fetch into cache/
internal/collector/rules.go    # split multi-rule files, normalize, hash
internal/collector/validate.go # YARA-X compile-validate one rule
internal/collector/collect.go  # orchestrates fetch→validate→dedupe→index
internal/engine/compile.go     # compile rules/ dir into yara-x Rules
internal/engine/scan.go        # concurrent WalkDir + per-file scan
internal/engine/firmware.go    # binwalk extraction wrapper
internal/engine/report.go      # Finding struct, console/json/csv output
sources.yml                    # source catalog
rules/                         # generated at runtime
testdata/                      # fixtures
.github/workflows/ci.yml       # CI
README.md
LICENSE                        # MIT
```

---

### Task 0: Environment setup & scaffold

**Files:**
- Create: `go.mod`, `.gitignore`, `LICENSE`, `README.md` (stub)

- [ ] **Step 1: Install YARA-X C API and binwalk**

Run:
```bash
brew install yara-x binwalk
pkg-config --exists yara_x_capi && echo "capi OK" || echo "capi MISSING"
```
Expected: both install; `capi OK`. If `yara-x` formula lacks the capi, build it:
```bash
cargo install --git https://github.com/VirusTotal/yara-x yara-x-capi 2>/dev/null || \
  echo "fallback: build capi from source per go-yara-x README"
```
If `capi MISSING`, follow `github.com/VirusTotal/yara-x/go` README (it can
vendor a prebuilt capi) before continuing.

- [ ] **Step 2: Init Go module**

Run:
```bash
cd ~/Downloads/Opencode/ics-yara-scanner
go mod init github.com/carbon-evolution/ics-yara-scanner
```
Expected: `go.mod` created with `go 1.26`.

- [ ] **Step 3: Add .gitignore, LICENSE, README stub**

`.gitignore`:
```
/rules/
/cache/
/icsyara
*.test
```

`LICENSE`: standard MIT text, author "Arthur Lin", year 2026.

`README.md`:
```markdown
# icsyara

Collects public ICS/OT malware YARA rules and scans EWS filesystems and
firmware dumps using the YARA-X engine.

## Build
    go build -o icsyara ./cmd/icsyara

## Use
    ./icsyara update            # fetch + validate + index rules
    ./icsyara list              # show rule inventory
    ./icsyara scan PATH         # scan a directory/file
    ./icsyara scan --firmware fw.bin

Requires: git, and binwalk for --firmware. See docs/superpowers/specs/.
```

- [ ] **Step 4: Verify Go bindings resolve**

Create a throwaway `cmd/icsyara/main.go`:
```go
package main

import (
	"fmt"

	yara_x "github.com/VirusTotal/yara-x/go"
)

func main() {
	r, err := yara_x.Compile(`rule t { strings: $a = "hi" condition: $a }`)
	if err != nil {
		panic(err)
	}
	s := yara_x.NewScanner(r)
	res, _ := s.Scan([]byte("say hi there"))
	fmt.Println("matches:", len(res.MatchingRules()))
}
```
Run:
```bash
go mod tidy && go run ./cmd/icsyara
```
Expected: `matches: 1`. This proves CGO + capi linkage works before any
real code. If it fails to link, fix the capi install from Step 1 now.

- [ ] **Step 5: Commit**

```bash
git add go.mod go.sum .gitignore LICENSE README.md cmd/icsyara/main.go
git commit -m "chore: scaffold Go module and verify YARA-X bindings"
```

---

### Task 1: Index types (`internal/index`)

**Files:**
- Create: `internal/index/index.go`
- Test: `internal/index/index_test.go`

- [ ] **Step 1: Write the failing test**

`internal/index/index_test.go`:
```go
package index

import (
	"path/filepath"
	"testing"
)

func TestSaveLoadRoundTrip(t *testing.T) {
	idx := &Index{Rules: []Rule{{
		Name:       "Industroyer_Malware",
		Source:     "eset-malware-ioc",
		File:       "eset-malware-ioc/industroyer.yar",
		Family:     "Industroyer",
		References: []string{"https://example/report"},
		License:    "BSD-2-Clause",
		Attack:     []string{"T0813"},
		BodyHash:   "abc123",
	}}}
	p := filepath.Join(t.TempDir(), "index.json")
	if err := idx.Save(p); err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(got.Rules) != 1 || got.Rules[0].Name != "Industroyer_Malware" {
		t.Fatalf("round trip mismatch: %+v", got.Rules)
	}
	if got.Rules[0].Attack[0] != "T0813" {
		t.Fatalf("attack not preserved: %+v", got.Rules[0].Attack)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/index/`
Expected: FAIL — undefined `Index`, `Rule`, `Load`.

- [ ] **Step 3: Write minimal implementation**

`internal/index/index.go`:
```go
// Package index defines the rule inventory metadata written to
// rules/index.json and read back by list and scan.
package index

import (
	"encoding/json"
	"os"
)

// Rule is one validated, deduped YARA rule's metadata.
type Rule struct {
	Name       string   `json:"name"`
	Source     string   `json:"source"`
	File       string   `json:"file"`
	Family     string   `json:"family,omitempty"`
	References []string `json:"references,omitempty"`
	License    string   `json:"license,omitempty"`
	Attack     []string `json:"attack,omitempty"`
	BodyHash   string   `json:"body_hash"`
	Duplicates []string `json:"duplicates,omitempty"` // sources also carrying this rule
}

// Index is the whole inventory.
type Index struct {
	Rules []Rule `json:"rules"`
}

// Save writes the index as pretty JSON.
func (i *Index) Save(path string) error {
	b, err := json.MarshalIndent(i, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Load reads an index.json.
func Load(path string) (*Index, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var i Index
	if err := json.Unmarshal(b, &i); err != nil {
		return nil, err
	}
	return &i, nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/index/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/index/
git commit -m "feat: rule index types with json round trip"
```

---

### Task 2: Rule parsing & normalization (`internal/collector/rules.go`)

Splits multi-rule `.yar` files into individual rules and produces a stable
hash for dedup. We do lightweight brace-balanced splitting (not a full YARA
parser): scan for `rule <ident>` at top level and capture through the
matching closing brace.

**Files:**
- Create: `internal/collector/rules.go`
- Test: `internal/collector/rules_test.go`

- [ ] **Step 1: Write the failing test**

`internal/collector/rules_test.go`:
```go
package collector

import "testing"

func TestSplitRules(t *testing.T) {
	src := `
import "pe"
rule Alpha {
    strings: $a = "x"
    condition: $a
}
rule Beta { condition: true }
`
	rules, err := SplitRules(src)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(rules) != 2 {
		t.Fatalf("want 2 rules got %d: %+v", len(rules), rules)
	}
	if rules[0].Name != "Alpha" || rules[1].Name != "Beta" {
		t.Fatalf("names: %s %s", rules[0].Name, rules[1].Name)
	}
	// Imports must be preserved on each split rule so it compiles alone.
	if !contains(rules[0].Body, `import "pe"`) {
		t.Fatalf("import not prepended: %s", rules[0].Body)
	}
}

func TestNormalizedHashStableAcrossWhitespace(t *testing.T) {
	a, _ := SplitRules("rule R {\n condition: true\n}")
	b, _ := SplitRules("rule R {   condition:   true }")
	if a[0].Hash() != b[0].Hash() {
		t.Fatalf("hash should ignore whitespace: %s vs %s", a[0].Hash(), b[0].Hash())
	}
}

func contains(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})()
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/collector/ -run 'SplitRules|Normalized'`
Expected: FAIL — undefined `SplitRules`, `ParsedRule`.

- [ ] **Step 3: Write minimal implementation**

`internal/collector/rules.go`:
```go
// Package collector fetches, validates, dedupes, and indexes YARA rules.
package collector

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// ParsedRule is one rule split out of a source file.
type ParsedRule struct {
	Name string
	Body string // full compilable text incl. any file-level imports
}

var (
	importRe = regexp.MustCompile(`(?m)^\s*import\s+"[^"]+"\s*$`)
	ruleRe   = regexp.MustCompile(`(?m)^\s*(?:private\s+|global\s+)*rule\s+([A-Za-z_]\w*)`)
	wsRe     = regexp.MustCompile(`\s+`)
)

// SplitRules extracts each rule as its own compilable unit, prepending any
// file-level imports so a rule can be validated in isolation.
func SplitRules(src string) ([]ParsedRule, error) {
	imports := strings.Join(importRe.FindAllString(src, -1), "\n")
	locs := ruleRe.FindAllStringSubmatchIndex(src, -1)
	if len(locs) == 0 {
		return nil, fmt.Errorf("no rule found")
	}
	var out []ParsedRule
	for i, loc := range locs {
		start := loc[0]
		name := src[loc[2]:loc[3]]
		// Find opening brace after the rule header.
		brace := strings.IndexByte(src[start:], '{')
		if brace < 0 {
			return nil, fmt.Errorf("rule %s: no opening brace", name)
		}
		depth := 0
		end := -1
		for j := start + brace; j < len(src); j++ {
			switch src[j] {
			case '{':
				depth++
			case '}':
				depth--
				if depth == 0 {
					end = j + 1
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			return nil, fmt.Errorf("rule %s: unbalanced braces", name)
		}
		_ = i
		body := strings.TrimSpace(src[start:end])
		if imports != "" {
			body = imports + "\n" + body
		}
		out = append(out, ParsedRule{Name: name, Body: body})
	}
	return out, nil
}

// Hash is a whitespace-insensitive digest of the rule body for dedup.
func (r ParsedRule) Hash() string {
	norm := wsRe.ReplaceAllString(r.Body, " ")
	norm = strings.TrimSpace(norm)
	sum := sha256.Sum256([]byte(norm))
	return hex.EncodeToString(sum[:])
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/collector/ -run 'SplitRules|Normalized'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/collector/rules.go internal/collector/rules_test.go
git commit -m "feat: split multi-rule files and hash for dedup"
```

---

### Task 3: YARA-X validation (`internal/collector/validate.go`)

**Files:**
- Create: `internal/collector/validate.go`
- Test: `internal/collector/validate_test.go`

- [ ] **Step 1: Write the failing test**

`internal/collector/validate_test.go`:
```go
package collector

import "testing"

func TestValidateGoodRule(t *testing.T) {
	if err := Validate(`rule Ok { strings: $a = "hi" condition: $a }`); err != nil {
		t.Fatalf("good rule should validate: %v", err)
	}
}

func TestValidateBrokenRule(t *testing.T) {
	if err := Validate(`rule Bad { condition: $missing }`); err == nil {
		t.Fatal("broken rule should fail validation")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/collector/ -run Validate`
Expected: FAIL — undefined `Validate`.

- [ ] **Step 3: Write minimal implementation**

`internal/collector/validate.go`:
```go
package collector

import (
	yara_x "github.com/VirusTotal/yara-x/go"
)

// Validate compiles a single rule with YARA-X, returning the compile error
// if the rule is not accepted by the (strict) YARA-X compiler.
func Validate(ruleText string) error {
	_, err := yara_x.Compile(ruleText)
	return err
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/collector/ -run Validate`
Expected: PASS (both cases).

- [ ] **Step 5: Commit**

```bash
git add internal/collector/validate.go internal/collector/validate_test.go
git commit -m "feat: validate rules with YARA-X compiler"
```

---

### Task 4: Sources catalog parsing (`internal/collector/sources.go` + `sources.yml`)

**Files:**
- Create: `internal/collector/sources.go`, `sources.yml`
- Test: `internal/collector/sources_test.go`

- [ ] **Step 1: Write the failing test**

`internal/collector/sources_test.go`:
```go
package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSources(t *testing.T) {
	yml := `
sources:
  - name: eset-malware-ioc
    kind: git
    url: https://github.com/eset/malware-ioc.git
    paths:
      - "**/*.yar"
    license: BSD-2-Clause
    families: [Industroyer]
    enabled: true
  - name: disabled-one
    kind: git
    url: https://example/x.git
    enabled: false
`
	p := filepath.Join(t.TempDir(), "sources.yml")
	os.WriteFile(p, []byte(yml), 0o644)

	srcs, err := LoadSources(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(srcs) != 2 {
		t.Fatalf("want 2 got %d", len(srcs))
	}
	enabled := Enabled(srcs)
	if len(enabled) != 1 || enabled[0].Name != "eset-malware-ioc" {
		t.Fatalf("enabled filter wrong: %+v", enabled)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/collector/ -run Sources`
Expected: FAIL — undefined `LoadSources`, `Enabled`, `Source`.

- [ ] **Step 3: Write minimal implementation**

`internal/collector/sources.go`:
```go
package collector

import (
	"os"

	"gopkg.in/yaml.v3"
)

// Source is one entry in sources.yml.
type Source struct {
	Name     string   `yaml:"name"`
	Kind     string   `yaml:"kind"` // "git" or "http"
	URL      string   `yaml:"url"`
	Paths    []string `yaml:"paths"`
	License  string   `yaml:"license"`
	Families []string `yaml:"families"`
	Enabled  bool     `yaml:"enabled"`
}

type sourcesFile struct {
	Sources []Source `yaml:"sources"`
}

// LoadSources parses the sources catalog.
func LoadSources(path string) ([]Source, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f sourcesFile
	if err := yaml.Unmarshal(b, &f); err != nil {
		return nil, err
	}
	return f.Sources, nil
}

// Enabled returns only sources with enabled: true.
func Enabled(srcs []Source) []Source {
	var out []Source
	for _, s := range srcs {
		if s.Enabled {
			out = append(out, s)
		}
	}
	return out
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/collector/ -run Sources`
Expected: PASS.

- [ ] **Step 5: Write the real `sources.yml`**

`sources.yml` (repos verified live in Task 8; start with these, disable any
that 404 during Task 8 rather than deleting):
```yaml
# ICS/OT malware YARA rule sources. ICS-only curated set.
# license field records the upstream license for index.json.
sources:
  - name: eset-malware-ioc
    kind: git
    url: https://github.com/eset/malware-ioc.git
    paths: ["**/*.yar", "**/*.yara"]
    license: BSD-2-Clause
    families: [Industroyer, Industroyer2]
    enabled: true

  - name: nozomi-tricotools
    kind: git
    url: https://github.com/NozomiNetworks/tricotools.git
    paths: ["**/*.yar", "**/*.yara"]
    license: GPL-3.0
    families: [Triton, Trisis]
    enabled: true

  - name: mdudek-ics
    kind: git
    url: https://github.com/MDudek-ICS/TRISIS-TRITON-HATMAN.git
    paths: ["**/*.yar", "**/*.yara"]
    license: unknown
    families: [Triton, Trisis, Hatman]
    enabled: true

  - name: signature-base-ics
    kind: git
    url: https://github.com/Neo23x0/signature-base.git
    # Only ICS-family rule files are kept; the path filter narrows to
    # the known ICS-related filenames to honor the ICS-only scope.
    paths:
      - "yara/gen_stuxnet*.yar"
      - "yara/apt_industroyer*.yar"
      - "yara/apt_triton*.yar"
      - "yara/apt_havex*.yar"
      - "yara/apt_blackenergy*.yar"
      - "yara/*ics*.yar"
      - "yara/*scada*.yar"
    license: Detection-Rule-License-1.1
    families: [Stuxnet, Industroyer, Triton, Havex, BlackEnergy]
    enabled: true

  - name: yara-rules-ics
    kind: git
    url: https://github.com/Yara-Rules/rules.git
    paths:
      - "malware/*STUXNET*.yar"
      - "malware/*INDUSTROYER*.yar"
      - "malware/*HAVEX*.yar"
      - "malware/*BlackEnergy*.yar"
    license: GPL-2.0
    families: [Stuxnet, Industroyer, Havex, BlackEnergy]
    enabled: true
```

- [ ] **Step 6: Commit**

```bash
git add internal/collector/sources.go internal/collector/sources_test.go sources.yml
git commit -m "feat: sources.yml catalog and parser"
```

---

### Task 5: ATT&CK-for-ICS lookup (`internal/attack`)

Maps malware family / rule-name keywords to ATT&CK-for-ICS technique IDs
using the local MITRE bundle. Best-effort tagging; empty when no match.

**Files:**
- Create: `internal/attack/attack.go`
- Test: `internal/attack/attack_test.go`

- [ ] **Step 1: Write the failing test**

`internal/attack/attack_test.go`:
```go
package attack

import "testing"

func TestTechniquesForFamily(t *testing.T) {
	m := NewMapper()
	got := m.ForFamily("Industroyer")
	if len(got) == 0 {
		t.Fatal("Industroyer should map to at least one technique")
	}
	for _, id := range got {
		if len(id) < 3 || id[0] != 'T' {
			t.Fatalf("bad technique id: %q", id)
		}
	}
	if len(m.ForFamily("NotARealFamily")) != 0 {
		t.Fatal("unknown family should map to nothing")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/attack/`
Expected: FAIL — undefined `NewMapper`.

- [ ] **Step 3: Write minimal implementation**

Curated static map (family → known ATT&CK-for-ICS software techniques).
This avoids parsing the 2000-object MITRE JSON at runtime while staying
accurate for the small ICS family set. Technique IDs are from the
ATT&CK-for-ICS software pages.

`internal/attack/attack.go`:
```go
// Package attack maps malware families to ATT&CK-for-ICS technique IDs.
package attack

import "strings"

// familyTechniques is a curated map for the ICS malware families this
// scanner covers. Source: MITRE ATT&CK for ICS software entries.
var familyTechniques = map[string][]string{
	"industroyer":  {"T0827", "T0855", "T0803", "T0804"},
	"industroyer2": {"T0827", "T0855", "T0803"},
	"triton":       {"T0871", "T0821", "T0835", "T0881"},
	"trisis":       {"T0871", "T0821", "T0835", "T0881"},
	"hatman":       {"T0871", "T0821", "T0835"},
	"stuxnet":      {"T0839", "T0831", "T0873", "T0890"},
	"havex":        {"T0888", "T0846", "T0842"},
	"blackenergy":  {"T0817", "T0866", "T0853"},
	"pipedream":    {"T0886", "T0855", "T0821", "T0836"},
	"incontroller": {"T0886", "T0855", "T0821", "T0836"},
}

// Mapper resolves families to techniques.
type Mapper struct{}

// NewMapper constructs a Mapper.
func NewMapper() *Mapper { return &Mapper{} }

// ForFamily returns technique IDs for a family name (case-insensitive),
// or nil if unknown.
func (m *Mapper) ForFamily(family string) []string {
	return familyTechniques[strings.ToLower(strings.TrimSpace(family))]
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/attack/`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/attack/
git commit -m "feat: ATT&CK-for-ICS family technique mapper"
```

---

### Task 6: Fetch sources (`internal/collector/fetch.go`)

**Files:**
- Create: `internal/collector/fetch.go`
- Test: `internal/collector/fetch_test.go`

- [ ] **Step 1: Write the failing test**

Uses a local git repo as the "remote" so the test needs no network.

`internal/collector/fetch_test.go`:
```go
package collector

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestFetchGitLocal(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	// Build a throwaway upstream repo with one rule file.
	up := t.TempDir()
	writeFile(t, filepath.Join(up, "r.yar"), "rule X { condition: true }")
	run(t, up, "git", "init", "-q")
	run(t, up, "git", "add", ".")
	run(t, up, "git", "-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-qm", "init")

	cache := t.TempDir()
	dir, err := Fetch(Source{Name: "local", Kind: "git", URL: up}, cache)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "r.yar")); err != nil {
		t.Fatalf("rule file not fetched: %v", err)
	}
}

func writeFile(t *testing.T, p, s string) {
	t.Helper()
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}
func run(t *testing.T, dir string, name string, args ...string) {
	t.Helper()
	c := exec.Command(name, args...)
	c.Dir = dir
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v\n%s", name, args, err, out)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/collector/ -run FetchGitLocal`
Expected: FAIL — undefined `Fetch`.

- [ ] **Step 3: Write minimal implementation**

`internal/collector/fetch.go`:
```go
package collector

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
)

// Fetch retrieves a source into cache/<name> and returns the local dir.
// git sources are shallow-cloned (or pulled if already present); http
// sources download the single URL into the dir.
func Fetch(s Source, cacheRoot string) (string, error) {
	dir := filepath.Join(cacheRoot, s.Name)
	switch s.Kind {
	case "git":
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			cmd := exec.Command("git", "-C", dir, "pull", "--quiet", "--depth", "1")
			if out, err := cmd.CombinedOutput(); err != nil {
				return "", fmt.Errorf("git pull %s: %v\n%s", s.Name, err, out)
			}
			return dir, nil
		}
		cmd := exec.Command("git", "clone", "--quiet", "--depth", "1", s.URL, dir)
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("git clone %s: %v\n%s", s.Name, err, out)
		}
		return dir, nil
	case "http":
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", err
		}
		return dir, fetchHTTP(s.URL, filepath.Join(dir, filepath.Base(s.URL)))
	default:
		return "", fmt.Errorf("source %s: unknown kind %q", s.Name, s.Kind)
	}
}

func fetchHTTP(url, dest string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", url, resp.Status)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = io.Copy(f, resp.Body)
	return err
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/collector/ -run FetchGitLocal`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/collector/fetch.go internal/collector/fetch_test.go
git commit -m "feat: git/http source fetch into cache"
```

---

### Task 7: Collect orchestration (`internal/collector/collect.go`)

Ties together fetch → file selection → split → validate → dedupe → write →
index. This is the body of `icsyara update`.

**Files:**
- Create: `internal/collector/collect.go`
- Test: `internal/collector/collect_test.go`

- [ ] **Step 1: Write the failing test**

Drives the whole pipeline against two local git "remotes": one with a good
rule + a duplicate of it, one with a broken rule.

`internal/collector/collect_test.go`:
```go
package collector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCollectValidatesDedupesIndexes(t *testing.T) {
	mkRepo := func(files map[string]string) string {
		d := t.TempDir()
		for name, body := range files {
			writeFile(t, filepath.Join(d, name), body)
		}
		run(t, d, "git", "init", "-q")
		run(t, d, "git", "add", ".")
		run(t, d, "git", "-c", "user.email=a@b.c", "-c", "user.name=t", "commit", "-qm", "i")
		return d
	}

	good := `rule GoodOne { strings: $a = "evilcfg" condition: $a }`
	repoA := mkRepo(map[string]string{"a.yar": good})
	repoB := mkRepo(map[string]string{
		"b.yar":      good,                              // duplicate of GoodOne
		"broken.yar": `rule Bad { condition: $nope }`,   // fails YARA-X
	})

	srcs := []Source{
		{Name: "a", Kind: "git", URL: repoA, Paths: []string{"**/*.yar"}, License: "MIT", Families: []string{"Stuxnet"}, Enabled: true},
		{Name: "b", Kind: "git", URL: repoB, Paths: []string{"**/*.yar"}, License: "MIT", Enabled: true},
	}

	work := t.TempDir()
	res, err := Collect(srcs, work)
	if err != nil {
		t.Fatalf("collect: %v", err)
	}

	// One unique rule survives; duplicate recorded, broken quarantined.
	if res.Index == nil || len(res.Index.Rules) != 1 {
		t.Fatalf("want 1 indexed rule, got %+v", res.Index)
	}
	r := res.Index.Rules[0]
	if r.Name != "GoodOne" || r.Source != "a" {
		t.Fatalf("first source should win: %+v", r)
	}
	if len(r.Duplicates) != 1 || r.Duplicates[0] != "b" {
		t.Fatalf("duplicate not recorded: %+v", r.Duplicates)
	}
	if len(r.Attack) == 0 {
		t.Fatalf("Stuxnet family should get attack ids: %+v", r)
	}
	if res.Broken != 1 {
		t.Fatalf("want 1 broken, got %d", res.Broken)
	}
	// Written rule file exists under rules/a/.
	if _, err := os.Stat(filepath.Join(work, "rules", "a", "GoodOne.yar")); err != nil {
		t.Fatalf("winning rule not written: %v", err)
	}
	// Broken quarantined.
	if _, err := os.Stat(filepath.Join(work, "rules", "_broken", "b")); err != nil {
		t.Fatalf("broken not quarantined: %v", err)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/collector/ -run Collect`
Expected: FAIL — undefined `Collect`, `Result`.

- [ ] **Step 3: Write minimal implementation**

`internal/collector/collect.go`:
```go
package collector

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/carbon-evolution/ics-yara-scanner/internal/attack"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

// Result summarizes an update run.
type Result struct {
	Index  *index.Index
	Broken int
}

// Collect runs the full pipeline and writes rules/ + index.json under work.
func Collect(srcs []Source, work string) (*Result, error) {
	cache := filepath.Join(work, "cache")
	rulesDir := filepath.Join(work, "rules")
	brokenDir := filepath.Join(rulesDir, "_broken")
	if err := os.RemoveAll(rulesDir); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(brokenDir, 0o755); err != nil {
		return nil, err
	}

	mapper := attack.NewMapper()
	idx := &index.Index{}
	byHash := map[string]int{} // hash -> position in idx.Rules
	broken := 0

	for _, s := range Enabled(srcs) {
		dir, err := Fetch(s, cache)
		if err != nil {
			return nil, err
		}
		files, err := selectFiles(dir, s.Paths)
		if err != nil {
			return nil, err
		}
		for _, fp := range files {
			raw, err := os.ReadFile(fp)
			if err != nil {
				return nil, err
			}
			parsed, err := SplitRules(string(raw))
			if err != nil {
				continue // not a parseable rule file; skip
			}
			for _, pr := range parsed {
				if err := Validate(pr.Body); err != nil {
					quarantine(brokenDir, s.Name, pr.Name, pr.Body, err)
					broken++
					continue
				}
				h := pr.Hash()
				if pos, dup := byHash[h]; dup {
					idx.Rules[pos].Duplicates = append(idx.Rules[pos].Duplicates, s.Name)
					continue
				}
				dest := filepath.Join(rulesDir, s.Name, pr.Name+".yar")
				if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
					return nil, err
				}
				if err := os.WriteFile(dest, []byte(pr.Body), 0o644); err != nil {
					return nil, err
				}
				fam := firstFamily(s.Families)
				idx.Rules = append(idx.Rules, index.Rule{
					Name:     pr.Name,
					Source:   s.Name,
					File:     filepath.ToSlash(filepath.Join(s.Name, pr.Name+".yar")),
					Family:   fam,
					License:  s.License,
					Attack:   mapper.ForFamily(fam),
					BodyHash: h,
				})
				byHash[h] = len(idx.Rules) - 1
			}
		}
	}

	if err := idx.Save(filepath.Join(rulesDir, "index.json")); err != nil {
		return nil, err
	}
	return &Result{Index: idx, Broken: broken}, nil
}

func firstFamily(f []string) string {
	if len(f) > 0 {
		return f[0]
	}
	return ""
}

func quarantine(brokenDir, source, name, body string, cause error) {
	d := filepath.Join(brokenDir, source)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, name+".yar"), []byte(body), 0o644)
	os.WriteFile(filepath.Join(d, name+".reason.txt"), []byte(cause.Error()), 0o644)
}

// selectFiles returns files under dir matching any of the glob patterns.
// Patterns support "**" as "any depth" via a simple prefix walk.
func selectFiles(dir string, patterns []string) ([]string, error) {
	if len(patterns) == 0 {
		patterns = []string{"**/*.yar", "**/*.yara"}
	}
	var out []string
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		for _, pat := range patterns {
			if matchGlob(pat, rel) {
				out = append(out, p)
				return nil
			}
		}
		return nil
	})
	return out, err
}

// matchGlob supports "**" (any number of path segments) plus standard
// path.Match semantics on each remaining segment.
func matchGlob(pattern, name string) bool {
	if strings.Contains(pattern, "**") {
		parts := strings.SplitN(pattern, "**/", 2)
		suffix := parts[len(parts)-1]
		base := filepath.Base(name)
		if ok, _ := filepath.Match(suffix, base); ok {
			return true
		}
		if ok, _ := filepath.Match(suffix, name); ok {
			return true
		}
		return false
	}
	ok, _ := filepath.Match(pattern, name)
	return ok
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/collector/ -run Collect`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/collector/collect.go internal/collector/collect_test.go
git commit -m "feat: collector orchestration with dedupe and quarantine"
```

---

### Task 8: Verify real sources & first live update

Not TDD — a live integration checkpoint. Confirms the real `sources.yml`
repos exist and produce a non-empty rule set.

- [ ] **Step 1: Build the binary (partial — collector only via a temp main)**

At this point `cmd/icsyara/main.go` is still the Task 0 throwaway. Add a
temporary update path so we can run it (this gets replaced properly in
Task 12). Simplest: run the collector from a small Go test-like script:
```bash
cat > /tmp/upd.go <<'EOF'
package main
import (
  "fmt"; "os"
  "github.com/carbon-evolution/ics-yara-scanner/internal/collector"
)
func main(){
  s,err:=collector.LoadSources("sources.yml"); if err!=nil{panic(err)}
  r,err:=collector.Collect(s,"."); if err!=nil{panic(err)}
  fmt.Println("indexed:",len(r.Index.Rules),"broken:",r.Broken)
  if len(r.Index.Rules)==0 { os.Exit(1) }
}
EOF
go run /tmp/upd.go
```
Expected: `indexed: N broken: M` with N > 0. Network required.

- [ ] **Step 2: Triage each source**

For any source that errored on clone (404/moved) or produced 0 rules after
its path filter, either correct the `url`/`paths` in `sources.yml` or set
`enabled: false` with a `# 404 2026-07-19` comment. Re-run Step 1 until
N is a healthy count (expect roughly 50–250 rules depending on what
compiles under strict YARA-X).

- [ ] **Step 3: Sanity-check the index**

Run:
```bash
python3 -c "import json;d=json.load(open('rules/index.json'));print(len(d['rules']),'rules');import collections;print(collections.Counter(r.get('family','?') for r in d['rules']))"
```
Expected: rule count and a family breakdown covering multiple ICS families.

- [ ] **Step 4: Commit the finalized sources.yml**

```bash
rm /tmp/upd.go
git add sources.yml
git commit -m "chore: verify and finalize live ICS rule sources"
```
Note: `rules/` and `cache/` are gitignored — the rule set is regenerated
by `icsyara update`, not committed.

---

### Task 9: Rule compilation for scanning (`internal/engine/compile.go`)

**Files:**
- Create: `internal/engine/compile.go`
- Test: `internal/engine/compile_test.go`

- [ ] **Step 1: Write the failing test**

`internal/engine/compile_test.go`:
```go
package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompileDir(t *testing.T) {
	d := t.TempDir()
	rd := filepath.Join(d, "src")
	os.MkdirAll(rd, 0o755)
	os.WriteFile(filepath.Join(rd, "a.yar"), []byte(`rule Hit { strings: $a="evilcfg" condition: $a }`), 0o644)
	// _broken must be ignored by the compiler walk.
	os.MkdirAll(filepath.Join(d, "_broken"), 0o755)
	os.WriteFile(filepath.Join(d, "_broken", "x.yar"), []byte(`rule Bad { condition: $nope }`), 0o644)

	rules, n, err := CompileDir(d)
	if err != nil {
		t.Fatalf("compile: %v", err)
	}
	if n != 1 {
		t.Fatalf("want 1 rule compiled, got %d", n)
	}
	if rules == nil {
		t.Fatal("nil rules")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/engine/ -run CompileDir`
Expected: FAIL — undefined `CompileDir`.

- [ ] **Step 3: Write minimal implementation**

`internal/engine/compile.go`:
```go
// Package engine compiles rules and scans files/firmware with YARA-X.
package engine

import (
	"os"
	"path/filepath"
	"strings"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// CompileDir compiles every *.yar under dir (excluding _broken/) into a
// single YARA-X Rules object, returning it and the count of files added.
func CompileDir(dir string) (*yara_x.Rules, int, error) {
	c, err := yara_x.NewCompiler()
	if err != nil {
		return nil, 0, err
	}
	n := 0
	err = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == "_broken" {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".yar") && !strings.HasSuffix(p, ".yara") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if aerr := c.AddSource(string(b)); aerr != nil {
			// Already-validated rules shouldn't fail here; skip if they do.
			return nil
		}
		n++
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return c.Build(), n, nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/engine/ -run CompileDir`
Expected: PASS.

Note: confirm the exact bindings API (`NewCompiler`, `AddSource`, `Build`)
against the installed `go-yara-x` version during Step 3; adjust method
names if the version differs, keeping the same behavior.

- [ ] **Step 5: Commit**

```bash
git add internal/engine/compile.go internal/engine/compile_test.go
git commit -m "feat: compile rules directory for scanning"
```

---

### Task 10: File scanning with report types (`internal/engine/report.go` + `scan.go`)

**Files:**
- Create: `internal/engine/report.go`, `internal/engine/scan.go`
- Test: `internal/engine/scan_test.go`

- [ ] **Step 1: Write the failing test**

`internal/engine/scan_test.go`:
```go
package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func testRules(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "r.yar"),
		[]byte(`rule EvilCfg { strings: $a="evilcfg" condition: $a }`), 0o644)
	return d
}

func TestScanTreeFindsMatchAndSkipsLarge(t *testing.T) {
	rules, _, err := CompileDir(testRules(t))
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "hit.bin"), []byte("xx evilcfg xx"), 0o644)
	os.WriteFile(filepath.Join(target, "clean.bin"), []byte("nothing here"), 0o644)
	// Oversized file must be skipped, not matched.
	big := append([]byte("evilcfg"), make([]byte, 50)...)
	os.WriteFile(filepath.Join(target, "big.bin"), big, 0o644)

	findings, stats, err := ScanTree(rules, target, Options{MaxSizeBytes: 20, Workers: 2})
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("want 1 finding, got %d: %+v", len(findings), findings)
	}
	if findings[0].Rule != "EvilCfg" || filepath.Base(findings[0].File) != "hit.bin" {
		t.Fatalf("wrong finding: %+v", findings[0])
	}
	if stats.Skipped < 1 {
		t.Fatalf("oversized file should be counted skipped: %+v", stats)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/engine/ -run ScanTree`
Expected: FAIL — undefined `ScanTree`, `Options`, `Finding`, `Stats`.

- [ ] **Step 3: Write minimal implementation**

`internal/engine/report.go`:
```go
package engine

// Finding is one rule match on one file.
type Finding struct {
	Rule    string   `json:"rule"`
	File    string   `json:"file"`
	Strings []string `json:"strings,omitempty"` // matched string identifiers
	SHA256  string   `json:"sha256"`
}

// Options configures a scan.
type Options struct {
	MaxSizeBytes int64
	Workers      int
}

// Stats summarizes a scan run.
type Stats struct {
	Scanned int
	Skipped int
	Errors  int
}
```

`internal/engine/scan.go`:
```go
package engine

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sync"

	yara_x "github.com/VirusTotal/yara-x/go"
)

// ScanTree walks root and scans every regular file under the size cap,
// using a bounded pool of workers, each with its own Scanner.
func ScanTree(rules *yara_x.Rules, root string, opt Options) ([]Finding, Stats, error) {
	if opt.Workers <= 0 {
		opt.Workers = 4
	}
	if opt.MaxSizeBytes <= 0 {
		opt.MaxSizeBytes = 200 << 20
	}

	paths := make(chan string)
	var findings []Finding
	var stats Stats
	var mu sync.Mutex
	var wg sync.WaitGroup

	for i := 0; i < opt.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := yara_x.NewScanner(rules)
			for p := range paths {
				fs, err := scanFile(sc, p)
				mu.Lock()
				if err != nil {
					stats.Errors++
				} else {
					stats.Scanned++
					findings = append(findings, fs...)
				}
				mu.Unlock()
			}
		}()
	}

	walkErr := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			mu.Lock()
			stats.Errors++
			mu.Unlock()
			return nil
		}
		if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			mu.Lock()
			stats.Errors++
			mu.Unlock()
			return nil
		}
		if info.Size() > opt.MaxSizeBytes {
			mu.Lock()
			stats.Skipped++
			mu.Unlock()
			return nil
		}
		paths <- p
		return nil
	})
	close(paths)
	wg.Wait()
	return findings, stats, walkErr
}

func scanFile(sc *yara_x.Scanner, path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	res, err := sc.Scan(data)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])
	var out []Finding
	for _, r := range res.MatchingRules() {
		var ids []string
		for _, p := range r.Patterns() {
			if len(p.Matches()) > 0 {
				ids = append(ids, p.Identifier())
			}
		}
		out = append(out, Finding{
			Rule:    r.Identifier(),
			File:    path,
			Strings: ids,
			SHA256:  hash,
		})
	}
	return out, nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/engine/ -run ScanTree`
Expected: PASS.

Note: verify `MatchingRules()`, `Patterns()`, `Matches()`, `Identifier()`
against the installed bindings; adjust names if the version differs.

- [ ] **Step 5: Commit**

```bash
git add internal/engine/report.go internal/engine/scan.go internal/engine/scan_test.go
git commit -m "feat: concurrent file tree scanning with findings"
```

---

### Task 11: Output rendering (`internal/engine/report.go` additions)

**Files:**
- Modify: `internal/engine/report.go`
- Test: `internal/engine/report_test.go`

- [ ] **Step 1: Write the failing test**

`internal/engine/report_test.go`:
```go
package engine

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestWriteJSON(t *testing.T) {
	fs := []Finding{{Rule: "R", File: "/x", SHA256: "deadbeef"}}
	var b strings.Builder
	if err := WriteJSON(&b, fs); err != nil {
		t.Fatal(err)
	}
	var back []Finding
	if err := json.Unmarshal([]byte(b.String()), &back); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	if len(back) != 1 || back[0].Rule != "R" {
		t.Fatalf("round trip: %+v", back)
	}
}

func TestWriteCSVHeader(t *testing.T) {
	var b strings.Builder
	if err := WriteCSV(&b, []Finding{{Rule: "R", File: "/x", SHA256: "d"}}); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "rule,file,strings,sha256") {
		t.Fatalf("missing header: %q", b.String())
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/engine/ -run 'WriteJSON|WriteCSV'`
Expected: FAIL — undefined `WriteJSON`, `WriteCSV`.

- [ ] **Step 3: Write minimal implementation**

Append to `internal/engine/report.go`:
```go
import (
	"encoding/csv"
	"encoding/json"
	"io"
	"strings"
)

// WriteJSON writes findings as a JSON array.
func WriteJSON(w io.Writer, fs []Finding) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(fs)
}

// WriteCSV writes findings as CSV with a header row.
func WriteCSV(w io.Writer, fs []Finding) error {
	cw := csv.NewWriter(w)
	if err := cw.Write([]string{"rule", "file", "strings", "sha256"}); err != nil {
		return err
	}
	for _, f := range fs {
		if err := cw.Write([]string{f.Rule, f.File, strings.Join(f.Strings, "|"), f.SHA256}); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}
```
(Merge these imports into the existing `report.go` import block — do not
create a second import statement.)

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/engine/ -run 'WriteJSON|WriteCSV'`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/engine/report.go internal/engine/report_test.go
git commit -m "feat: JSON and CSV finding output"
```

---

### Task 12: Firmware extraction (`internal/engine/firmware.go`)

**Files:**
- Create: `internal/engine/firmware.go`
- Test: `internal/engine/firmware_test.go`

- [ ] **Step 1: Write the failing test**

`internal/engine/firmware_test.go`:
```go
package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestExtractFirmwareSkipsWithoutBinwalk(t *testing.T) {
	if _, err := exec.LookPath("binwalk"); err == nil {
		t.Skip("binwalk installed; this test covers the missing-tool path")
	}
	_, err := ExtractFirmware("whatever.bin", t.TempDir())
	if err == nil {
		t.Fatal("expected error when binwalk missing")
	}
}

func TestExtractFirmwareRealBinwalk(t *testing.T) {
	if _, err := exec.LookPath("binwalk"); err != nil {
		t.Skip("binwalk not installed")
	}
	// A gzip stream appended after filler is a classic firmware pattern.
	blob := filepath.Join(t.TempDir(), "fw.bin")
	gz := gzipBytes(t, []byte("evilcfg inside firmware"))
	os.WriteFile(blob, append([]byte("PADDINGPADDING"), gz...), 0o644)

	out, err := ExtractFirmware(blob, t.TempDir())
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatalf("extraction dir missing: %v", err)
	}
}
```
Add helper `gzipBytes` in the same file:
```go
func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf strings.Builder
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return []byte(buf.String())
}
```
(imports: `compress/gzip`, `strings`.)

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./internal/engine/ -run ExtractFirmware`
Expected: FAIL — undefined `ExtractFirmware`.

- [ ] **Step 3: Write minimal implementation**

`internal/engine/firmware.go`:
```go
package engine

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// ExtractFirmware runs binwalk to extract a firmware blob into a directory
// under outRoot and returns the extraction directory to be scanned.
// Requires binwalk on PATH.
func ExtractFirmware(blob, outRoot string) (string, error) {
	if _, err := exec.LookPath("binwalk"); err != nil {
		return "", fmt.Errorf("binwalk not found on PATH; install it (brew install binwalk) to use --firmware")
	}
	if err := os.MkdirAll(outRoot, 0o755); err != nil {
		return "", err
	}
	// binwalk -e extracts; --directory sets output root; -q quiet.
	// --run-as=root avoids the refuse-to-extract-as-root guard in CI.
	cmd := exec.Command("binwalk", "--extract", "--quiet",
		"--directory", outRoot, blob)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("binwalk failed: %v\n%s", err, out)
	}
	// binwalk creates _<basename>.extracted under outRoot.
	entries, err := os.ReadDir(outRoot)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() && filepath.Ext(e.Name()) == ".extracted" ||
			(e.IsDir() && len(e.Name()) > 0 && e.Name()[0] == '_') {
			return filepath.Join(outRoot, e.Name()), nil
		}
	}
	// Nothing extracted: return outRoot so the raw-blob scan still runs.
	return outRoot, nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./internal/engine/ -run ExtractFirmware`
Expected: PASS (one case runs, the other skips depending on binwalk).

- [ ] **Step 5: Commit**

```bash
git add internal/engine/firmware.go internal/engine/firmware_test.go
git commit -m "feat: binwalk firmware extraction wrapper"
```

---

### Task 13: CLI wiring (`cmd/icsyara/main.go`)

Replace the Task 0 throwaway with real subcommand dispatch.

**Files:**
- Modify: `cmd/icsyara/main.go`
- Test: `cmd/icsyara/main_test.go`

- [ ] **Step 1: Write the failing test**

`cmd/icsyara/main_test.go`:
```go
package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunListReadsIndex(t *testing.T) {
	work := t.TempDir()
	os.MkdirAll(filepath.Join(work, "rules"), 0o755)
	os.WriteFile(filepath.Join(work, "rules", "index.json"),
		[]byte(`{"rules":[{"name":"R","source":"s","file":"s/R.yar","family":"Stuxnet","body_hash":"h"}]}`), 0o644)

	code := run([]string{"list"}, work)
	if code != 0 {
		t.Fatalf("list exit=%d want 0", code)
	}
}

func TestRunScanExitCodeOnMatch(t *testing.T) {
	work := t.TempDir()
	rd := filepath.Join(work, "rules", "s")
	os.MkdirAll(rd, 0o755)
	os.WriteFile(filepath.Join(rd, "R.yar"),
		[]byte(`rule R { strings: $a="evilcfg" condition: $a }`), 0o644)

	target := t.TempDir()
	os.WriteFile(filepath.Join(target, "f.bin"), []byte("evilcfg"), 0o644)

	if code := run([]string{"scan", target}, work); code != 1 {
		t.Fatalf("scan with match should exit 1, got %d", code)
	}

	clean := t.TempDir()
	os.WriteFile(filepath.Join(clean, "f.bin"), []byte("clean"), 0o644)
	if code := run([]string{"scan", clean}, work); code != 0 {
		t.Fatalf("clean scan should exit 0, got %d", code)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./cmd/icsyara/`
Expected: FAIL — `run` not defined (throwaway main has none).

- [ ] **Step 3: Write minimal implementation**

`cmd/icsyara/main.go`:
```go
// Command icsyara collects ICS YARA rules and scans EWS/firmware targets.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/carbon-evolution/ics-yara-scanner/internal/collector"
	"github.com/carbon-evolution/ics-yara-scanner/internal/engine"
	"github.com/carbon-evolution/ics-yara-scanner/internal/index"
)

func main() {
	wd, _ := os.Getwd()
	os.Exit(run(os.Args[1:], wd))
}

// run dispatches subcommands; work is the base dir holding rules/ + sources.yml.
func run(args []string, work string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: icsyara <update|list|scan> [args]")
		return 2
	}
	switch args[0] {
	case "update":
		return cmdUpdate(args[1:], work)
	case "list":
		return cmdList(args[1:], work)
	case "scan":
		return cmdScan(args[1:], work)
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n", args[0])
		return 2
	}
}

func cmdUpdate(args []string, work string) int {
	srcs, err := collector.LoadSources(filepath.Join(work, "sources.yml"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "sources: %v\n", err)
		return 2
	}
	res, err := collector.Collect(srcs, work)
	if err != nil {
		fmt.Fprintf(os.Stderr, "update: %v\n", err)
		return 2
	}
	fmt.Printf("indexed %d rules (%d quarantined)\n", len(res.Index.Rules), res.Broken)
	return 0
}

func cmdList(args []string, work string) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	family := fs.String("family", "", "filter by family")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	idx, err := index.Load(filepath.Join(work, "rules", "index.json"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "no index; run 'icsyara update' first: %v\n", err)
		return 2
	}
	n := 0
	for _, r := range idx.Rules {
		if *family != "" && r.Family != *family {
			continue
		}
		fmt.Printf("%-40s %-14s %s\n", r.Name, r.Family, r.Source)
		n++
	}
	fmt.Printf("\n%d rules\n", n)
	return 0
}

func cmdScan(args []string, work string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	firmware := fs.Bool("firmware", false, "extract target with binwalk before scanning")
	jsonOut := fs.String("json", "", "write findings JSON to file")
	csvOut := fs.String("csv", "", "write findings CSV to file")
	maxSize := fs.Int64("max-size", 200, "skip files larger than N MB")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: icsyara scan [flags] PATH")
		return 2
	}
	target := fs.Arg(0)

	rules, n, err := engine.CompileDir(filepath.Join(work, "rules"))
	if err != nil || n == 0 {
		fmt.Fprintf(os.Stderr, "no compiled rules; run 'icsyara update' first (%v)\n", err)
		return 2
	}

	scanRoot := target
	if *firmware {
		extractRoot := filepath.Join(work, "cache", "firmware", filepath.Base(target))
		dir, err := engine.ExtractFirmware(target, extractRoot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "%v\n", err)
			return 2
		}
		scanRoot = dir
	}

	findings, stats, err := engine.ScanTree(rules, scanRoot,
		engine.Options{MaxSizeBytes: *maxSize << 20})
	if err != nil {
		fmt.Fprintf(os.Stderr, "scan: %v\n", err)
		return 2
	}

	for _, f := range findings {
		fmt.Printf("MATCH  %-30s %s\n", f.Rule, f.File)
	}
	fmt.Printf("\nscanned=%d skipped=%d errors=%d matches=%d\n",
		stats.Scanned, stats.Skipped, stats.Errors, len(findings))

	if *jsonOut != "" {
		if f, err := os.Create(*jsonOut); err == nil {
			engine.WriteJSON(f, findings)
			f.Close()
		}
	}
	if *csvOut != "" {
		if f, err := os.Create(*csvOut); err == nil {
			engine.WriteCSV(f, findings)
			f.Close()
		}
	}

	if len(findings) > 0 {
		return 1
	}
	return 0
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test ./cmd/icsyara/`
Expected: PASS.

- [ ] **Step 5: Full build + vet + all tests**

Run:
```bash
go build -o icsyara ./cmd/icsyara && go vet ./... && go test ./...
```
Expected: build succeeds, vet clean, all tests PASS.

- [ ] **Step 6: Commit**

```bash
git add cmd/icsyara/main.go cmd/icsyara/main_test.go
git commit -m "feat: CLI subcommand dispatch (update/list/scan)"
```

---

### Task 14: End-to-end smoke test on real rules

Not TDD — validates the whole tool against the live rule set.

- [ ] **Step 1: Update rules for real**

Run: `./icsyara update`
Expected: `indexed N rules (M quarantined)` with N > 0.

- [ ] **Step 2: List**

Run: `./icsyara list | tail -5` and `./icsyara list --family Industroyer`
Expected: rule inventory prints; family filter narrows results.

- [ ] **Step 3: Scan a crafted positive**

Create a file containing a string one of the collected rules matches (pick a
distinctive string from `rules/`), then:
```bash
mkdir -p /tmp/ews-test && printf 'benign file' > /tmp/ews-test/a.txt
./icsyara scan /tmp/ews-test; echo "exit=$?"
```
Expected: `exit=0` on the clean dir. Then drop a file with a known rule
string in and confirm `exit=1` + a MATCH line.

- [ ] **Step 4: Firmware path (if binwalk present)**

```bash
./icsyara scan --firmware /path/to/any/firmware.bin; echo "exit=$?"
```
Expected: extraction runs, scan completes, sensible exit code. If no
firmware handy, gzip a text file and point at it to confirm the pipeline
runs without error.

- [ ] **Step 5: Commit any fixes surfaced**

```bash
git add -A && git commit -m "fix: e2e smoke test corrections" || echo "nothing to commit"
```

---

### Task 15: CI workflow

**Files:**
- Create: `.github/workflows/ci.yml`

- [ ] **Step 1: Write the workflow**

`.github/workflows/ci.yml`:
```yaml
name: ci
on: [push, pull_request]
jobs:
  build-test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-go@v5
        with:
          go-version: "1.26"
      - name: Install Rust (for YARA-X capi)
        uses: dtolnay/rust-toolchain@stable
      - name: Install YARA-X C API
        run: cargo install --git https://github.com/VirusTotal/yara-x yara-x-capi --root /usr/local
      - name: Install binwalk
        run: sudo apt-get update && sudo apt-get install -y binwalk
      - name: Vet
        run: go vet ./...
      - name: Test
        run: go test ./...
```

- [ ] **Step 2: Verify locally that vet+test pass**

Run: `go vet ./... && go test ./...`
Expected: clean.

- [ ] **Step 3: Commit**

```bash
git add .github/workflows/ci.yml
git commit -m "ci: build, vet, and test with YARA-X + binwalk"
```

- [ ] **Step 4: (Optional) push to GitHub**

Only if the user wants a remote. Ask before creating a repo. If yes:
```bash
gh repo create carbon-evolution/ics-yara-scanner --private --source=. --push
```

---

## Notes for the implementer

- **Bindings API drift:** `go-yara-x` method names (`Compile`, `NewCompiler`,
  `AddSource`, `Build`, `NewScanner`, `Scan`, `MatchingRules`, `Patterns`,
  `Matches`, `Identifier`) are the current API but may differ by version.
  Task 0 Step 4 is the canary — if it compiles and prints `matches: 1`, the
  API is as assumed. If a later task hits an unknown method, check the
  installed version's godoc and adjust names only (behavior stays the same).
- **Strict YARA-X:** expect some legacy rules to quarantine in `_broken/`.
  That is correct behavior, not a defect. A healthy run still yields a
  useful ICS rule set.
- **No real malware in the repo.** All tests use synthetic strings
  (`evilcfg`) that trip purpose-built test rules.
- **rules/ and cache/ are gitignored** — the rule set is reproducible via
  `icsyara update`, never committed.
