// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The only way to the grace is the flag of "gate verify": the flag sets one
// Options field, nothing else in the package writes it, and nothing outside
// onboarding_pair.go names the lenient rule. Without the wiring the flag would
// parse and do nothing, which a fixture source cannot show (it counts no
// requests, so the command never reaches the dry run).
func TestSignedPairGraceIsSetOnlyByTheVerifyFlag(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var writes, bound, lenient []string
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "SignedPairGrace" {
					writes = append(writes, name+": key "+types.ExprString(x.Value))
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "SignedPairGrace" {
						writes = append(writes, name+": "+types.ExprString(l)+" = "+types.ExprString(x.Rhs[min(i, len(x.Rhs)-1)]))
					}
				}
			case *ast.CallExpr:
				if len(x.Args) > 1 && types.ExprString(x.Args[0]) == "&signedPairGrace" {
					bound = append(bound, name+": "+types.ExprString(x.Fun)+" "+types.ExprString(x.Args[1]))
				}
			case *ast.Ident:
				if x.Name == "pairSignedOneNewer" && name != "onboarding_pair.go" {
					lenient = append(lenient, name)
				}
			}
			return true
		})
	}
	slices.Sort(writes)
	want := []string{"cli.go: key signedPairGrace", "gate.go: r.SignedPairGrace = onboarding.grace"}
	if !slices.Equal(writes, want) {
		t.Fatalf("writes of SignedPairGrace: %q, want %q", writes, want)
	}
	if want := []string{`cli.go: f.BoolVar "signed-pair-grace"`}; !slices.Equal(bound, want) {
		t.Fatalf("flag binding: %q, want %q", bound, want)
	}
	if len(lenient) != 0 {
		t.Fatalf("the lenient rule is named in %q", lenient)
	}
}

// The workflow gives the flag on a pull request only, in one guarded place
// before the gate runs.
func TestSignedPairGraceWorkflow(t *testing.T) {
	t.Parallel()
	const flag = "--signed-pair-grace"
	const begin, end = "# signed-pair-grace:begin", "# signed-pair-grace:end"
	text := workflowText(t)
	from, to := strings.Index(text, begin), strings.Index(text, end)
	if strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 || from > to {
		t.Fatal("want exactly one guarded block")
	}
	if at := strings.Index(text, flag); strings.Count(text, flag) != 1 || at < from || at > to {
		t.Fatal("the flag is not exactly once, inside the guard")
	}
	if run := strings.Index(text, `"${RUNNER_TEMP}/prufyx-maintainer" "${args[@]}"`); run < to {
		t.Fatal("the guard does not come before the gate invocation")
	}
	for event, want := range map[string]bool{"pull_request_target": true, "merge_group": false, "schedule": false, "workflow_dispatch": false, "pull_request": false, "": false} {
		cmd := exec.Command("bash", "-c", "set -euo pipefail\nargs=(gate verify)\n"+text[from:to]+"\nprintf '%s\\n' \"${args[@]}\"\n")
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GITHUB_EVENT_NAME=" + event}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%q: %v %s", event, err, out)
		}
		got := strings.Fields(string(out))
		if has := len(got) == 3 && got[2] == flag; has != want || (!want && len(got) != 2) {
			t.Fatalf("%q: arguments %q", event, got)
		}
	}
}
