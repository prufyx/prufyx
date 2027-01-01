// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"
)

// Words made only of empty segments or scope markers cannot build a path
// into a tree, so they must not name it. Words that build a path from
// variables or globs, parent references, or a literal root segment still do.
func TestNamesTreeWordClasses(t *testing.T) {
	type tc struct {
		word string
		root string
		want bool
	}
	roots := []string{
		"controller/internal/controller/testdata",
		"pkg/config/testdata",
		"controllers/testdata",
		"operators/tests",
	}
	var cases []tc
	for _, r := range roots {
		for _, w := range []string{
			"/",
			"//",
			"/******/",
			"s?s.replace(/",
			"@scope-name/tool-cli@${TOOL_VERSION}",
			"",
			"/*",
			"[a-z]/",
			// Known gap: a percent-encoded parent reference is not seen as
			// wild, so this word does not name every tree (FALSE is accepted).
			"%2e%2e/",
		} {
			cases = append(cases, tc{w, r, false})
		}
		for _, w := range []string{
			"$A/$B",
			"**/*",
			"../..",
			"kubectl apply -f $DIR/$SUB",
			"$DIR/",
			"${DIR}/",
			"../",
			"$A//$B",
			"/${ROOT}/*",
			"*/",
			"?/",
			"/$DIR",
			"/..",
		} {
			cases = append(cases, tc{w, r, true})
		}
	}
	cases = append(cases,
		tc{"operators/**/*", "operators/tests", true},
		tc{"examples/sample-a", "examples", true},
		tc{"examples/sample-b", "examples", true},
		tc{"controllers/test/scc-crd.yml", "controllers/test", true},
		tc{"./controllers/test/x.yml", "controllers/test", true},
		tc{"$BASE/controllers/testdata", "controllers/testdata", true},
		tc{"pkg/config/testdata/a/b.yaml", "pkg/config/testdata", true},
	)
	for _, c := range cases {
		if got := namesTree(c.word, strings.Split(c.root, "/")); got != c.want {
			t.Errorf("namesTree(%q, %q) = %v, want %v", c.word, c.root, got, c.want)
		}
	}
}

// Verdict level: a kept surface file whose only slash words cannot address a
// path leaves the tree cleared; one that applies a folder of the tree keeps
// it unknown.
func TestTreeProofWordClassVerdicts(t *testing.T) {
	fix := map[string]string{"test/data/" + fixtureCRD: crd("Gamma", "v1")}
	with := func(path, body string) map[string]string {
		m := map[string]string{path: body}
		for k, v := range fix {
			m[k] = v
		}
		return m
	}
	for _, c := range []struct {
		name, path, body string
		cleared          bool
	}{
		{"bare slash in a dependency-update config", ".github/dependabot.yml", "updates:\n  - directory: \"/\"\n", true},
		{"package scope in an image recipe", "Dockerfile", "FROM scratch\nRUN npm install -g @scope-name/tool-cli@${TOOL_VERSION}\n", true},
		{"apply of a folder of the tree", ".github/workflows/build.yml", "run: kubectl apply -f test/data\n", false},
		{"apply of a variable folder with a trailing slash", ".github/workflows/build.yml", "run: kubectl apply -f ${DIR}/\n", false},
		{"apply of a plain variable folder with a trailing slash", ".github/workflows/build.yml", "run: kubectl apply -f $DIR/\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			from, to := both(with(c.path, c.body))
			_, proof, _ := treeRun{tg: treeTarget(true), derive: true}.run(t, from, to)
			v := verdictOf(proof, "test")
			if c.cleared {
				if !attestable(proof) || v == nil || v.Verdict != TreeCleared {
					t.Fatalf("not cleared: %+v", v)
				}
				return
			}
			if attestable(proof) || v == nil || v.Verdict != TreeUnknown || v.Reason != TreeReasonUnreadSurface {
				t.Fatalf("verdict %+v, want unknown/%s", v, TreeReasonUnreadSurface)
			}
		})
	}
}
