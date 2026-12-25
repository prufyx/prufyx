// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestOwnWords(t *testing.T) {
	for in, want := range map[string]string{
		"no definition is read (--renders-include-crds is not given)": "no definition is read",
		"a (--rendered-for X.Y, or --plain-files)\nnext: render":      "a\nnext: render",
		"a\nnext: add --renders-include-crds":                         "a\nnext: " + ownStep,
		"make --old again with --old-again x\nif BLOCKED: put back":   ownStep + "\nif BLOCKED: put back",
		"remove --web.enable-admin-api from the args":                 "remove --web.enable-admin-api from the args",
		"add --cluster-matches-old":                                   "add --cluster-matches-old",
		// A flag both forms have stays.
		"--fail-on cannot lower this":                       "--fail-on cannot lower this",
		"a\nnext: add it to the --option-records directory": "a\nnext: " + ownStep,
	} {
		if got := ownWords(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The comparison's advice to look at the reader's two renders is not given to
// who gave none, and a note on the two renders made here stays.
func TestOwnWordsNamesNoRendersTheUserDidNotGive(t *testing.T) {
	const look = "compare your two renders of the old version (diff OLDFILE OLDAGAINFILE)"
	for in, want := range map[string]string{
		look + ", fix the image that differs and render again":                                  ownStep,
		"a\nnext: " + look + "; render all sides":                                               "a\nnext: " + ownStep,
		"written differently by the two renders of the installed version, and are not compared": "written differently by the two renders of the installed version, and are not compared",
	} {
		if got := ownWords(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// Every flag only the form over two renders has is rewritten, also one a
// comparison of today does not name.
func TestOwnWordsKnowsEveryRendersFlag(t *testing.T) {
	for _, flag := range []string{"--old", "--new", "--old-again", "--new-again", "--plain-files", "--rendered-for", "--renders-include-crds", "--option-records", "--kubernetes-not-stated"} {
		if got := ownWords("add " + flag); got != ownStep {
			t.Errorf("%s stays: %q", flag, got)
		}
	}
}

// Every flag the comparison names in its own sentences is one of check-change,
// one of a tool the user runs, or one that is rewritten.
func TestEveryFlagOfTheComparisonIsKnown(t *testing.T) {
	known := map[string]bool{
		"--to": true, "--from": true, "--distribution": true, "--cluster-matches-old": true, "--redact": true, "--fail-on": true,
		// The --config.file flag of a program in a render.
		"--config": true,
		// The form of an option of a program in a render.
		"--name": true,
		// helm and kubectl.
		"--server-side": true, "--kube-version": true, "--include-crds": true, "--is-upgrade": true, "--version": true, "--namespace": true, "--cascade": true,
	}
	flag := regexp.MustCompile(`--[a-z][a-z-]*`)
	quoted := regexp.MustCompile(`"(?:[^"\\\n]|\\.)*"`)
	files, err := filepath.Glob(filepath.Join("..", "rendercompare", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatal("no source to read")
	}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range quoted.FindAllString(string(raw), -1) {
			for _, found := range flag.FindAllString(text, -1) {
				if !known[found] && !foreign.MatchString(found) {
					t.Errorf("%s names %s", filepath.Base(file), found)
				}
			}
		}
	}
}
