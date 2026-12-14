package rangepropose

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// cloneInto puts a copy of the fixture clone where the tool looks for
// owner/repo below a clone directory.
func cloneInto(t *testing.T, clone, dir, repo string) string {
	t.Helper()
	dest := CloneDirPath(dir, repo)
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, dir, "clone", "--bare", "--quiet", clone, dest)
	return dest
}

func derivedOptions(t *testing.T, f *fixture, clone string, withClone func(dir string, dest string)) Options {
	t.Helper()
	o := options(t, clone, standardRule(f))
	o.Config = Config{}
	o.CloneDir = t.TempDir()
	if withClone != nil {
		dest := cloneInto(t, clone, o.CloneDir, "acme/demo")
		withClone(o.CloneDir, dest)
	}
	return o
}

func TestDerivedProjectEntry(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()

	t.Run("derived from the cited repository and the anchor tags", func(t *testing.T) {
		o := derivedOptions(t, f, clone, func(string, string) {})
		rep := run(t, o)
		wantProposal(t, rep)
		if len(rep.Derived) != 1 || rep.Derived[0].Repo != "acme/demo" || rep.Derived[0].TagPrefix != "v" || rep.Derived[0].Project != "demo" {
			t.Fatalf("derived: %s", marshal(t, rep.Derived))
		}
		if !strings.Contains(Summary(rep), "derived-project demo repo acme/demo tag-prefix \"v\"") {
			t.Fatalf("summary: %s", Summary(rep))
		}
	})

	t.Run("the projects file wins and nothing is derived", func(t *testing.T) {
		o := derivedOptions(t, f, clone, func(string, string) {})
		o.Config = config(clone)
		rep := run(t, o)
		wantProposal(t, rep)
		if len(rep.Derived) != 0 {
			t.Fatalf("derived: %s", marshal(t, rep.Derived))
		}
	})

	t.Run("no clone of the cited repository", func(t *testing.T) {
		o := derivedOptions(t, f, clone, nil)
		r := wantRefused(t, run(t, o), CodeRepoNotProvided)
		if !strings.Contains(r.Detail, "no clone of a cited repository in the clone directory: acme/demo") {
			t.Fatalf("detail: %s", r.Detail)
		}
	})

	t.Run("the anchor tags are missing from the clone", func(t *testing.T) {
		o := derivedOptions(t, f, clone, func(_ string, dest string) {
			for _, tag := range strings.Fields(git(t, dest, "tag", "--list")) {
				git(t, dest, "tag", "-d", tag)
			}
		})
		o.Config = Config{}
		rep := run(t, o)
		wantRefused(t, rep, CodeRepoNotProvided)
		if len(rep.Derived) != 0 {
			t.Fatalf("derived: %s", marshal(t, rep.Derived))
		}
	})

	t.Run("a clone directory is optional", func(t *testing.T) {
		o := derivedOptions(t, f, clone, nil)
		o.CloneDir = ""
		r := wantRefused(t, run(t, o), CodeRepoNotProvided)
		if r.Detail != "the projects file has no entry for this project" {
			t.Fatalf("detail: %s", r.Detail)
		}
	})
}
