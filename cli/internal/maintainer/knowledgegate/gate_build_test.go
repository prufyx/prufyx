// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// gateImportClosure is every package directory of the cli module the gate
// binary imports, read from the source files of all build constraints.
func gateImportClosure(t *testing.T) []string {
	t.Helper()
	const module = "github.com/prufyx/prufyx/cli/"
	seen := map[string]bool{}
	var walk func(dir string)
	walk = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		abs := filepath.Join(repoRoot, filepath.FromSlash(dir))
		entries, err := os.ReadDir(abs)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(abs, name), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range file.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if rest, ok := strings.CutPrefix(p, module); ok {
					walk("cli/" + rest)
				}
			}
		}
	}
	walk("cli/cmd/prufyx-maintainer")
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func TestGateBuildDirsCoverTheGateBinary(t *testing.T) {
	t.Parallel()
	closure := gateImportClosure(t)
	listed := map[string]bool{}
	for _, d := range gateBuildDirs {
		listed[d] = true
	}
	in := map[string]bool{}
	for _, d := range closure {
		in[d] = true
		if !listed[d] {
			t.Errorf("%s is built into the gate and not on gateBuildDirs", d)
		}
	}
	for _, d := range gateBuildDirs {
		if !in[d] {
			t.Errorf("%s is on gateBuildDirs and not built into the gate", d)
		}
	}
}

func TestGateListHoldsBotAndGateCode(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, p := range []string{
		"cli/internal/maintainer/botsigner/signer.go", "cli/internal/maintainer/botsigner/signer_test.go", "cli/cmd/prufyx-bot-signer/main.go",
		"tools/bot-signer/gen-key.sh", "tools/bot-signer/README.md",
		"cli/internal/extract/canonical.go", "cli/internal/strictjson/strictjson.go", "cli/internal/constraintengine/engine.go",
		"cli/internal/lineattest/x.go", "cli/internal/extract/crdschema/extra.syso", "cli/internal/validation/fast_amd64.s",
		"cli/cmd/prufyx-maintainer/main.go",
	} {
		if !l.gatePath(p) {
			t.Errorf("%s is not a gate path", p)
		}
		if botGatePathAllowed(p) {
			t.Errorf("%s counts as data", p)
		}
	}
	// Data and tests of the built packages stay outside, as does code no gate
	// is built from.
	for _, p := range []string{
		"cli/internal/cncfcheck/data/rules.json", "cli/internal/projectcheck/data/projects.json", "cli/internal/cncfcheck/x_test.go",
		"cli/internal/localcollector/x.go", path.Join("cli", "internal", "onecommand", "x.go"), "docs/x.md",
	} {
		if l.gatePath(p) {
			t.Errorf("%s is a gate path", p)
		}
	}
}
