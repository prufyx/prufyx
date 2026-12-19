// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const hvCheckerImport = "github.com/prufyx/prufyx/cli/internal/maintainer/hoprecord"

// hvFiles are the source files of the verify command and the registry reader:
// every non-test file named hopverify*.go or hopregistry*.go. None may be named
// hopwriter*.go, so the writer's import test never has to read them.
func hvFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pat := range []string{"hopverify*.go", "hopregistry*.go"} {
		m, err := filepath.Glob(pat)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range m {
			if !strings.HasSuffix(f, "_test.go") {
				files = append(files, f)
			}
		}
	}
	if len(files) == 0 {
		t.Fatal("the verify command has no source file yet: hopverify*.go and hopregistry*.go are missing")
	}
	return files
}

// ---- 8 (condition 1): imports and calls of the verify files ----

func TestHopVerifyFilesImportOnlyTheStandardLibraryAndTheChecker(t *testing.T) {
	forbidden := map[string]bool{"os/exec": true, "plugin": true, "syscall": true, "unsafe": true, "os/signal": true, "os/user": true, "log": true}
	checker := false
	for _, f := range hvFiles(t) {
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			p := strings.Trim(imp.Path.Value, `"`)
			first := strings.Split(p, "/")[0]
			switch {
			case p == hvCheckerImport:
				checker = true
			case strings.Contains(first, ".") || forbidden[p] || first == "net":
				t.Errorf("%s imports %s", f, p)
			}
		}
	}
	if !checker {
		t.Error("no verify file imports the record checker")
	}
}

// The verify files read local files and nothing else: no network, no process,
// no git, no clock, no environment, no write to disk, and no call of the
// writer's record builder or sealer.
func TestHopVerifyFilesOnlyReadAndNeverCallTheWriter(t *testing.T) {
	banned := map[string][]string{
		"time": {"Now", "Since", "Until", "Sleep", "After", "Tick", "NewTimer", "NewTicker", "AfterFunc"},
		"os": {"Getenv", "LookupEnv", "Environ", "Setenv", "Unsetenv", "Clearenv", "Getwd", "Executable", "UserHomeDir", "WriteFile", "Create", "CreateTemp",
			"OpenFile", "Rename", "Remove", "RemoveAll", "Mkdir", "MkdirAll", "MkdirTemp", "Symlink", "Link", "Chmod", "Chown", "Truncate", "StartProcess"},
	}
	idents := map[string]bool{"buildHopRecord": true, "hwSeal": true, "hwWriteFile": true, "hwRecord": true, "cmdRecord": true}
	called := false
	for _, f := range hvFiles(t) {
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(parsed, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.Ident:
				if idents[x.Name] {
					t.Errorf("%s uses %s", f, x.Name)
				}
			case *ast.SelectorExpr:
				if pkg, ok := x.X.(*ast.Ident); ok {
					for _, name := range banned[pkg.Name] {
						if x.Sel.Name == name {
							t.Errorf("%s uses %s.%s", f, pkg.Name, name)
						}
					}
					if pkg.Name == "hoprecord" && x.Sel.Name == "Verify" {
						called = true
					}
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING {
					if s := strings.Trim(x.Value, "`\""); len(s) > 1 && (strings.HasPrefix(s, "/") || strings.HasPrefix(s, "~") || strings.HasPrefix(s, "./")) {
						t.Errorf("%s holds the path-like text %s: the command has no default ledger path", f, x.Value)
					}
				}
			}
			return true
		})
	}
	if !called {
		t.Error("no verify file calls hoprecord.Verify")
	}
}

// ---- 8: both golden directories are the ones on main ----

func TestHopGoldenDirectoriesAreUnchanged(t *testing.T) {
	want := map[string]string{
		"pins.json":         "571ab200efd69f7ace1a84310d4cec0ecbcf7648add0dd9947ec6cdc49b8aaad",
		"record-digest.txt": "9cbf53c9f3d95371347fbb795b6487d826853af354849d8803ec28efa81991d7",
		"record.json":       "eea5b3b8d3a8aececfa09f16573e539cabb3f2c0c513a2cb24dd7880b248dc39",
		"run-a.json":        "3d1cf3c663e191bc17f937738098ccd45d08d5d68a12db017ab53fbc6d15f3d9",
		"run-b.json":        "65230f6ae51b86474d53b65a8867e3a16b99197d2ed80707a4ee32a9dabfa36b",
	}
	for _, dir := range []string{"testdata/golden-hop-v1", "../../maintainer/hoprecord/testdata/golden-hop-v1"} {
		ents, err := os.ReadDir(dir)
		if err != nil || len(ents) != len(want) {
			t.Fatalf("%s: %d entries, want %d: %v", dir, len(ents), len(want), err)
		}
		for name, sum := range want {
			b, err := os.ReadFile(filepath.Join(dir, name))
			if err != nil || hwHexOf(b) != sum {
				t.Errorf("%s/%s differs from main: %v", dir, name, err)
			}
		}
	}
}

// ---- 9: the words of the docs of the command ----

var hvAllowedPhrase = regexp.MustCompile(`(?i)not a proof of two machines`)

// The words the owner has not released for this binding stay out of every
// source and comment of the verify files: independent (but for the checker's
// own reason code), proof (but in the one sentence that denies it), two boxes.
func TestHopVerifyDocsHaveNoClaimWords(t *testing.T) {
	banned := []*regexp.Regexp{regexp.MustCompile(`(?i)independen`), regexp.MustCompile(`(?i)\bproof\b`), regexp.MustCompile(`(?i)two boxes`)}
	for _, f := range hvFiles(t) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := strings.NewReplacer("runs-not-independent", "", "ReasonNotIndependent", "").Replace(string(b))
		text = hvAllowedPhrase.ReplaceAllString(text, "")
		for _, w := range banned {
			if loc := w.FindStringIndex(text); loc != nil {
				t.Errorf("%s holds %q", f, text[loc[0]:loc[1]])
			}
		}
	}
}
