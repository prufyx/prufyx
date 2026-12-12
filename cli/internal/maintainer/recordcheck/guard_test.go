// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func goFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no go files: %v", err)
	}
	return files
}

// The checker imports the standard library only: nothing of the decision
// engine, the knowledge gate, the evaluator or any other package of this
// repository, so it cannot call them or feed them a record.
func TestPackageImportsOnlyTheStandardLibrary(t *testing.T) {
	for _, name := range goFiles(t) {
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range f.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			first := strings.SplitN(p, "/", 2)[0]
			if strings.Contains(first, ".") || strings.Contains(p, "prufyx") || strings.Contains(p, "internal") {
				t.Errorf("%s imports %s", name, p)
			}
			for _, banned := range []string{"engine", "constraintengine", "knowledgegate", "validation", "decision", "reducer"} {
				if strings.Contains(strings.ToLower(p), banned) {
					t.Errorf("%s imports %s", name, p)
				}
			}
		}
	}
}

// No identifier of the package names a decision input, a tests-required flag
// or a blocker: the code has no way to produce one.
func TestPackageHasNoDecisionIdentifiers(t *testing.T) {
	banned := []string{"decisioninput", "testsrequired", "testrecords", "blocker", "grade", "exitcode", "headline"}
	for _, name := range goFiles(t) {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			id, ok := n.(*ast.Ident)
			if !ok {
				return true
			}
			low := strings.ToLower(id.Name)
			for _, b := range banned {
				// MaxBlockers and HoldBlocker are the cap on blockers (zero) and
				// its HOLD code; they are constants, not a place to put one.
				if strings.Contains(low, b) && id.Name != "MaxBlockers" && id.Name != "HoldBlocker" && id.Name != "blockers" {
					t.Errorf("%s: identifier %s", name, id.Name)
				}
			}
			return true
		})
	}
}

func TestRecordHasNoDecisionField(t *testing.T) {
	var walk func(rt reflect.Type, path string, names *[]string)
	walk = func(rt reflect.Type, path string, names *[]string) {
		for rt.Kind() == reflect.Slice || rt.Kind() == reflect.Ptr {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < rt.NumField(); i++ {
			tag := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
			if tag == "" || tag == "-" {
				t.Fatalf("%s.%s has no json name", path, rt.Field(i).Name)
			}
			if forbiddenKeys[strings.ToLower(tag)] {
				t.Errorf("%s.%s is a decision-carrying name", path, tag)
			}
			*names = append(*names, path+"."+tag)
			walk(rt.Field(i).Type, path+"."+tag, names)
		}
	}
	var names []string
	walk(reflect.TypeOf(Record{}), "", &names)
	want := ".schema .family .backend .state .pair .pair.project .pair.from .pair.to .claimListSha256 .subjects .subjects.repo " +
		".subjects.fromCommit .subjects.toCommit .subjects.manifestSha256 .subjects.nodeImageDigests .tooling .tooling.prufyxSha256 " +
		".tooling.kindVersion .tooling.kindSha256 .tooling.clusterConfigSha256 .tooling.harnessSha256 .tooling.projectionVersion " +
		".lines .lines.line .lines.serverVersion .controls .controls.kind .controls.line .controls.state .totals .totals.confirmed " +
		".totals.high .totals.medium .resultsSha256 .fidelityBudget .fidelityBudget.reproduced .fidelityBudget.approximated " +
		".fidelityBudget.stubbed .fidelityBudget.omitted .scope .verdicts .verdicts.id .verdicts.kind .verdicts.verdict " +
		".verdicts.nodeImageDigest .attempts .timestamps .timestamps.firstRunGeneratedAt .timestamps.secondRunGeneratedAt .recordDigest"
	if got := strings.Join(names, " "); got != want {
		t.Fatalf("record schema changed; a new field needs a new owner decision:\n%s", got)
	}
}

// Nothing outside this package imports it: wiring can only arrive together with
// a visible change of this test.
func TestNoOtherPackageImportsTheChecker(t *testing.T) {
	const root = "../../.."
	self, _ := filepath.Abs(".")
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if abs, _ := filepath.Abs(p); abs == self {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, perr := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if perr != nil {
			return nil
		}
		for _, imp := range f.Imports {
			if strings.HasSuffix(strings.Trim(imp.Path.Value, `"`), "/maintainer/recordcheck") {
				t.Errorf("%s imports the checker", p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The package must not write files, run programs or open sockets.
func TestPackageDoesNoIO(t *testing.T) {
	for _, name := range goFiles(t) {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		b, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"\"os\"", "\"os/exec\"", "\"net\"", "\"net/http\"", "\"io/ioutil\""} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", name, bad)
			}
		}
	}
}
