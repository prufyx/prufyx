// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the pinned files: what a build must hold unchanged is taken from the
// gate's own rule, so no gate file can be left out of a list kept here.

import (
	"os"
	"path/filepath"
	"testing"
)

// repoDir is the repository root, seen from this package.
const repoDir = "../../../.."

// filesUnder lists the regular files of a directory of this working tree, as
// repository paths.
func filesUnder(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(repoDir, filepath.FromSlash(dir)), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type().IsRegular() {
			rel, rerr := filepath.Rel(repoDir, p)
			if rerr != nil {
				return rerr
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil || len(out) == 0 {
		t.Fatalf("%s: %d files, %v", dir, len(out), err)
	}
	return out
}

// Every file of the gate package, every workflow and script, the module files,
// and the signer's own sources are pinned. The directories are read here, so a
// new file is covered or this test fails.
func TestPinnedCoversEveryGateFileAndSignerSource(t *testing.T) {
	for _, dir := range []string{
		"cli/internal/maintainer/knowledgegate",
		".github/workflows",
		"scripts",
		"cli/internal/maintainer/botsigner",
		"cli/internal/strictjson",
	} {
		for _, f := range filesUnder(t, dir) {
			if !Pinned(f) {
				t.Errorf("%s is not pinned", f)
			}
		}
	}
	for _, f := range []string{"cli/go.mod", "cli/go.sum", "cli/cmd/prufyx-bot-signer/main.go"} {
		if !Pinned(f) {
			t.Errorf("%s is not pinned", f)
		}
	}
	for _, f := range pinnedRequired {
		if !Pinned(f) {
			t.Errorf("required %s is not pinned", f)
		}
		if _, err := os.Stat(filepath.Join(repoDir, filepath.FromSlash(f))); err != nil {
			t.Errorf("required %s: %v", f, err)
		}
	}
	for _, f := range []string{"cli/knowledge/onboarding/ob-20261220-2.json", "README.md", "cli/internal/maintainer/botsignerx/a.go"} {
		if Pinned(f) {
			t.Errorf("%s is pinned", f)
		}
	}
}

// A pinned entry that is not a plain file is refused, also when both commits
// hold the same one.
func TestPinnedEqualRefusesALink(t *testing.T) {
	r := newGitRemote(t, gitRemoteOpts{})
	if err := os.Symlink("onboarding_gate.go", filepath.Join(r.url, filepath.FromSlash(kgDir+"zz_link.go"))); err != nil {
		t.Fatal(err)
	}
	gitRun(t, r.url, "add", "-A")
	gitRun(t, r.url, "commit", "-q", "-m", "a link")
	linked := gitRun(t, r.url, "rev-parse", "HEAD")
	s := r.source(t)
	f, err := s.Fetch(gitBranch)
	if err != nil {
		t.Fatal(err)
	}
	if f.Base != linked {
		t.Fatalf("fetched base %s, want %s", f.Base, linked)
	}
	if ok, err := s.PinnedEqual(linked, f.Base); err == nil || ok {
		t.Fatalf("a pinned link: ok=%v err=%v, want an error", ok, err)
	}
}
