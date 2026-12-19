// Package archtest enforces the codebase shape with tests, not by memory (T79): package dependency rules
// (via `go list`), error discipline, and a file-size report. A rule that is red on main is a finding to fix or
// to baseline explicitly below with a reason — never silence.
package archtest

import (
	"bytes"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const module = "github.com/mzpworkspace/securenetes/"

type listing struct {
	ImportPath string
	Imports    []string
}

// listPackages runs `go list -json ./...` and maps import path -> direct imports (non-test).
func listPackages(t *testing.T) map[string][]string {
	t.Helper()
	cmd := exec.Command("go", "list", "-json", "./...")
	cmd.Dir = "../.."
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list: %v\n%s", err, errBuf.String())
	}
	imports := map[string][]string{}
	dec := json.NewDecoder(&out)
	for dec.More() {
		var p listing
		if err := dec.Decode(&p); err != nil {
			t.Fatal(err)
		}
		imports[p.ImportPath] = p.Imports
	}
	if len(imports) == 0 {
		t.Fatal("go list returned no packages")
	}
	return imports
}

func importers(imports map[string][]string, target string) []string {
	var out []string
	for p, ims := range imports {
		for _, im := range ims {
			if im == target {
				out = append(out, p)
			}
		}
	}
	return out
}

// internal/rules is pure logic over already-loaded documents: it must never reach the network itself.
func TestRulesImportNoNetworkPackages(t *testing.T) {
	forbidden := map[string]bool{
		"net": true, "net/http": true, "net/url": true, "net/rpc": true, "net/smtp": true, "crypto/tls": true,
	}
	for _, im := range listPackages(t)[module+"internal/rules"] {
		if forbidden[im] || strings.HasPrefix(im, "golang.org/x/net/") {
			t.Errorf("internal/rules imports %s: rules work on loaded documents, never on the network", im)
		}
	}
}

// Domain packs (the collector/scanner packs wired around internal/pack) import the core
// (rules/k8s/graph and the shared knowledge packages) but never each other.
var packPkgs = []string{
	module + "internal/aws",
	module + "internal/cicd",
	module + "internal/deps",
	module + "internal/heal",
	module + "internal/host",
	module + "internal/scanners",
}

var corePkgs = map[string]bool{
	module + "internal/rules": true,
	module + "internal/k8s":   true,
	module + "internal/graph": true,
}

func TestPacksImportCoreNeverEachOther(t *testing.T) {
	imports := listPackages(t)
	packSet := map[string]bool{}
	for _, p := range packPkgs {
		packSet[p] = true
	}
	for _, p := range packPkgs {
		ims, ok := imports[p]
		if !ok {
			t.Fatalf("pack %s not in go list output", p)
		}
		core := false
		for _, im := range ims {
			if packSet[im] && im != p {
				t.Errorf("%s imports pack %s: packs import the core, never each other", p, im)
			}
			if corePkgs[im] {
				core = true
			}
		}
		if !core {
			t.Errorf("%s imports no core package (rules/k8s/graph)", p)
		}
	}
}

// internal/billing is the hosted server's own package: only the server binary (cmd/securenetes, which runs
// the billing service) may import it. The MCP subset of this rule (core never imports internal/mcp, except
// the one wiring file in cmd) is enforced at file level by internal/mcp/boundary_test.go.
func TestBillingOnlyImportedByServerBinary(t *testing.T) {
	for _, p := range importers(listPackages(t), module+"internal/billing") {
		if p != module+"cmd/securenetes" {
			t.Errorf("%s imports internal/billing: only the server binary (cmd/securenetes) may", p)
		}
	}
}

func TestCoreNeverImportsMCP(t *testing.T) {
	for _, p := range importers(listPackages(t), module+"internal/mcp") {
		if p != module+"cmd/securenetes" {
			t.Errorf("%s imports internal/mcp: the core never depends on the MCP group (see internal/mcp/boundary_test.go)", p)
		}
	}
}

// cmd/ holds the command wiring of the one binary: orchestration lives there, reusable business logic does
// not. Mechanically: the main package exports nothing for other packages to call.
func TestCmdExposesNoLogic(t *testing.T) {
	dir := "../../cmd/securenetes"
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			switch x := d.(type) {
			case *ast.FuncDecl:
				// Methods are exempt: they implement standard interfaces (error, flag.Value) on cmd's own
				// unexported types — wiring, not exposed logic.
				if x.Name.IsExported() && x.Recv == nil {
					t.Errorf("%s: exported func %s in cmd: business logic belongs in internal/, cmd only wires", name, x.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range x.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							t.Errorf("%s: exported type %s in cmd", name, s.Name.Name)
						}
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								t.Errorf("%s: exported var/const %s in cmd", name, n.Name)
							}
						}
					}
				}
			}
		}
	}
}

// Error discipline: no swallowed errors, no empty error branches, no panics outside main and tests.
// The only tolerated panics are the fail-fast ones listed here, each with its reason: an embedded asset that
// cannot be missing (a build error), or a crypto/rand failure where falling back would mean predictable
// ids, keys or canaries.
var panicExemptions = map[string]bool{
	"internal/billing/dashboard.go|panic(\"billing: embedded dashboard file missing: \" + p) // a build error, caught by every test": true,
	"internal/billing/dashboard.go|panic(\"billing: embedded dashboard page missing\")":                                              true,
	"internal/billing/service.go|panic(err) // never fall back to predictable ids or keys":                                           true,
	"internal/billing/service.go|panic(err) // never fall back to a predictable key":                                                 true,
	"internal/billing/team.go|panic(err)":                                                                       true,
	"internal/intel/intel.go|panic(\"intel data: \" + err.Error())":                                             true,
	"internal/intel/intel.go|panic(err.Error())":                                                                true,
	"internal/mcp/bundle.go|panic(err) // embedded at build time: cannot be missing":                            true,
	"internal/prove/prove.go|panic(err) // never fall back to predictable canaries, passwords or network names": true,
}

var (
	swallowedErrRe = regexp.MustCompile(`(^|[[:space:]])_ = err([[:space:]]|$)`)
	emptyErrIfRe   = regexp.MustCompile(`if err != nil \{\s*\}`)
)

func TestErrorDiscipline(t *testing.T) {
	root := "../.."
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, "internal/") && !strings.HasPrefix(rel, "cmd/") && !strings.HasPrefix(rel, "pkg/") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		content := string(b)
		for i, line := range strings.Split(content, "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(line, "panic(") && !strings.HasPrefix(rel, "cmd/securenetes/") &&
				!panicExemptions[rel+"|"+trimmed] {
				t.Errorf("%s:%d: panic outside main: %s (fail with an error, or use an exempted fail-fast)", rel, i+1, trimmed)
			}
			if swallowedErrRe.MatchString(line) {
				t.Errorf("%s:%d: error swallowed with _ = err: %s", rel, i+1, trimmed)
			}
		}
		if loc := emptyErrIfRe.FindStringIndex(content); loc != nil {
			t.Errorf("%s: empty if err != nil {} branch", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// LargeFiles lists the non-test files over 1,000 lines. Baseline entries are known; a new one means split the
// file along a real seam instead of growing a monolith. Baseline: cmd/securenetes/on.go (1,007 lines at the
// T79 baseline) is the `on` orchestration command; splitting it is its own task, not this gate's.
var largeFileBaseline = map[string]bool{
	"cmd/securenetes/on.go": true,
}

func TestNoNewLargeFiles(t *testing.T) {
	root := "../.."
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		rel, rerr := filepath.Rel(root, p)
		if rerr != nil {
			return rerr
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, "internal/") && !strings.HasPrefix(rel, "cmd/") && !strings.HasPrefix(rel, "pkg/") {
			return nil
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		if n := bytes.Count(b, []byte("\n")); n > 1000 {
			if largeFileBaseline[rel] {
				t.Logf("large file (baseline): %s: %d lines", rel, n)
			} else {
				t.Errorf("%s: %d lines over the 1,000-line soft ceiling: split along a real seam or baseline it here with a reason", rel, n)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
