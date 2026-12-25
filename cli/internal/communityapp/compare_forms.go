// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"slices"
	"strings"
)

// compare has two forms: one over two renders, answered here, and one over two
// folders of a repository, answered by package checkchange. Their flags do not
// mix.

// CompareFoldersUsage is the usage of the form over two folders.
const CompareFoldersUsage = "Usage: prufyx " + compareCommand + " --before DIR --after DIR [--to kubernetes=X.Y.Z]\n" +
	"  declarations:    [--from kubernetes=X.Y.Z] [--distribution NAME] [--cluster-matches-old]\n" +
	"  repository:      [--config FILE] [--repository-url URL] [--branch NAME]\n" +
	"  report:          [--format text|markdown|json] [--redact] [--fail-on blocked|unknown|none]"

// rendersFlags are the flags only the form over two renders has.
var rendersFlags = []string{"old", "new", "old-again", "new-again", "plain-files", "rendered-for",
	"renders-include-crds", "option-records", "kubernetes-not-stated", "project-image"}

// foldersFlags are the flags only the form over two folders has.
var foldersFlags = []string{"before", "after", "config", "repository-url", "branch"}

// compareSwitches take no value, in either form.
var compareSwitches = []string{"plain-files", "renders-include-crds", "kubernetes-not-stated", "cluster-matches-old", "redact"}

// compareShared are the flags both forms have.
var compareShared = []string{"to", "from", "distribution", "cluster-matches-old", "redact", "format", "fail-on"}

// CompareForm reads which form the arguments after "compare" ask for. mixed is
// set, and nothing may run, when they hold flags of both. It names only flags
// that were given, never a value.
func CompareForm(args []string) (folders bool, mixed string) {
	if !compareEnabled {
		return false, ""
	}
	var renders, folder string
	for i := 0; i < len(args); i++ {
		if args[i] == "--" {
			break
		}
		if !strings.HasPrefix(args[i], "-") {
			continue
		}
		name, _, joined := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-"), "=")
		onlyRenders, onlyFolders := slices.Contains(rendersFlags, name), slices.Contains(foldersFlags, name)
		if onlyRenders && renders == "" {
			renders = name
		}
		if onlyFolders && folder == "" {
			folder = name
		}
		// The next argument is the value, whatever it looks like.
		if !joined && (onlyRenders || onlyFolders || slices.Contains(compareShared, name)) && !slices.Contains(compareSwitches, name) {
			i++
		}
	}
	if renders != "" && folder != "" {
		mixed = "--" + renders + " belongs to compare over two renders and --" + folder +
			" to compare over two folders of a repository: the two forms cannot be mixed"
	}
	return folder != "", mixed
}
