// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/releasedocs"
)

const rpMarkers = "<!-- release-notes:begin -->\n\n<!-- release-notes:end -->\n"

func rpExit(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := run(append([]string{"release-prepare"}, args...), &out, &errOut)
	if err == nil {
		return 0, out.String()
	}
	var ce *commandError
	if !errors.As(err, &ce) {
		t.Fatalf("not a command error: %v", err)
	}
	return ce.code, ce.message
}

func rpArgs(root, version, previous string) []string {
	return []string{"--repo", root, "--version", version, "--previous", previous, "--date", "2030-01-02"}
}

func rpGit(t *testing.T, root string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)...)
	cmd.Env = releasedocs.GitEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func rpWrite(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rpRead(t *testing.T, root, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// rpTree is every file and directory of the tree except .git, with its bytes
// and mode.
func rpTree(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == ".git" && d.IsDir() {
			return filepath.SkipDir
		}
		st, err := os.Lstat(p)
		if err != nil {
			return err
		}
		v := st.Mode().String()
		if st.Mode().IsRegular() {
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			v += " " + string(b)
		}
		out[p] = v
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func rpSame(t *testing.T, before, after map[string]string) {
	t.Helper()
	for p, v := range before {
		if got, ok := after[p]; !ok || got != v {
			t.Errorf("%s was changed or removed", p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s was left behind", p)
		}
	}
}

func rpRefused(t *testing.T, root, version, previous string, code int, contains string) {
	t.Helper()
	before := rpTree(t, root)
	got, msg := rpExit(t, rpArgs(root, version, previous)...)
	if got != code || !strings.Contains(msg, contains) {
		t.Errorf("exit %d (%s), want %d containing %q", got, msg, code, contains)
	}
	rpSame(t, before, rpTree(t, root))
}

// rpSmall is the smallest repository the preconditions accept.
func rpSmall(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	script, err := os.ReadFile("../../../scripts/changelog-assemble.sh")
	if err != nil {
		t.Fatal(err)
	}
	rpWrite(t, root, "scripts/changelog-assemble.sh", string(script))
	rpWrite(t, root, "CHANGELOG.md", "# Changelog\n\n## [Unreleased]\n\n"+rpMarkers+"\n## [1.0.0] - 2029-01-01\n\n- First.\n")
	rpWrite(t, root, "README.md", "# x\n")
	rpWrite(t, root, "cli/docs/generated/coverage-counts.json", "{}\n")
	rpWrite(t, root, "cli/docs/release-notes-v1.0.0.md", "# v1.0.0\n")
	rpWrite(t, root, "changelog.d/README.md", "# fragments\n")
	rpWrite(t, root, "changelog.d/one.md", "### Fixed\n\n- A fix.\n")
	layoutFiles(t, root)
	rpGit(t, root, "init", "-q", "-b", "main")
	rpCommit(t, root)
	rpGit(t, root, "tag", "v1.0.0")
	return root
}

// layoutFiles creates every file with a generated block, so that the command
// can snapshot it.
func layoutFiles(t *testing.T, root string) {
	t.Helper()
	for _, rel := range releasePrepareBlockPaths() {
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			rpWrite(t, root, rel, "block\n")
		}
	}
}

func rpCommit(t *testing.T, root string) {
	t.Helper()
	rpGit(t, root, "add", "-A", "-f")
	rpGit(t, root, "commit", "-q", "--allow-empty", "-m", "c")
}

func TestReleasePrepareRefusesBadUsage(t *testing.T) {
	root := t.TempDir()
	cases := [][]string{
		{},
		{"--repo", root},
		rpArgs(root, "1.1.0", "v1.0.0"),
		rpArgs(root, "v1.1", "v1.0.0"),
		rpArgs(root, "v01.1.0", "v1.0.0"),
		rpArgs(root, "v1.1.0+build", "v1.0.0"),
		rpArgs(root, "v1.1.0/..", "v1.0.0"),
		rpArgs(root, "v1.1.0", "1.0.0"),
		rpArgs(root, "v1.0.0", "v1.0.0"),
		{"--repo", root, "--version", "v1.1.0", "--previous", "v1.0.0"},
		{"--repo", root, "--version", "v1.1.0", "--previous", "v1.0.0", "--date", "2030-13-01"},
		{"--repo", root, "--version", "v1.1.0", "--previous", "v1.0.0", "--date", "today"},
		append(rpArgs(root, "v1.1.0", "v1.0.0"), "extra"),
		append(rpArgs(root, "v1.1.0", "v1.0.0"), "--sign"),
	}
	for _, args := range cases {
		if code, msg := rpExit(t, args...); code != 2 || !strings.Contains(msg, "release-prepare:") {
			t.Errorf("%v: exit %d (%s), want 2", args, code, msg)
		}
	}
}

func TestReleasePrepareRefusesOnDoubtAndWritesNothing(t *testing.T) {
	const changelog = "CHANGELOG.md"
	edit := func(old, new string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			s := rpRead(t, root, changelog)
			if !strings.Contains(s, old) {
				t.Fatalf("no %q to replace", old)
			}
			rpWrite(t, root, changelog, strings.Replace(s, old, new, 1))
			rpCommit(t, root)
		}
	}
	file := func(rel, content string) func(*testing.T, string) {
		return func(t *testing.T, root string) {
			rpWrite(t, root, rel, content)
			rpCommit(t, root)
		}
	}
	cases := []struct {
		name     string
		break_   func(*testing.T, string)
		previous string
		contains string
	}{
		{"missing previous tag", func(t *testing.T, root string) { rpGit(t, root, "tag", "-d", "v1.0.0") }, "v1.0.0", "previous tag"},
		{"previous is not the last release", func(t *testing.T, root string) { rpGit(t, root, "tag", "v0.9.0") }, "v0.9.0", "0.9.0"},
		{"the version is tagged", func(t *testing.T, root string) { rpGit(t, root, "tag", "v1.1.0") }, "v1.0.0", "already tagged"},
		{"notes exist", file("cli/docs/release-notes-v1.1.0.md", "# v1.1.0\n\n"+rpMarkers), "v1.0.0", "already exists"},
		{"the entry exists", edit("## [1.0.0]", "## [1.1.0] - 2029-02-02\n\n## [1.0.0]"), "v1.0.0", "[1.1.0]"},
		{"the unreleased block has text", edit("begin -->\n\n", "begin -->\ntext\n"), "v1.0.0", "marker"},
		{"no markers", edit(rpMarkers, ""), "v1.0.0", "marker"},
		{"two marker pairs", edit(rpMarkers, rpMarkers+rpMarkers), "v1.0.0", "marker"},
		{"no unreleased heading", edit("## [Unreleased]", "## [Next]"), "v1.0.0", "[Unreleased]"},
		{"carriage returns", edit("- First.", "- First.\r"), "v1.0.0", "carriage"},
		{"previous has no counts", func(t *testing.T, root string) {
			rpGit(t, root, "rm", "-q", "--cached", "cli/docs/generated/coverage-counts.json")
			rpGit(t, root, "commit", "-q", "-m", "c")
			rpGit(t, root, "tag", "-f", "v1.0.0")
			rpCommit(t, root)
		}, "v1.0.0", "counts"},
		{"dirty tree", func(t *testing.T, root string) { rpWrite(t, root, "stray.txt", "x") }, "v1.0.0", "not clean"},
		{"bad fragment", file("changelog.d/two.md", "no heading\n"), "v1.0.0", "changelog.d"},
		{"linked changelog", func(t *testing.T, root string) {
			p := filepath.Join(root, changelog)
			target := filepath.Join(root, "real.md")
			if err := os.Rename(p, target); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real.md", p); err != nil {
				t.Fatal(err)
			}
			rpCommit(t, root)
		}, "v1.0.0", "regular file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := rpSmall(t)
			tc.break_(t, root)
			rpRefused(t, root, "v1.1.0", tc.previous, 2, tc.contains)
		})
	}
}

func TestReleasePrepareRefusesASubdirectory(t *testing.T) {
	root := rpSmall(t)
	rpRefused(t, filepath.Join(root, "cli"), "v1.1.0", "v1.0.0", 2, "top level")
}

// A generator that refuses after the changelog was assembled leaves the tree
// as it was, fragments included.
func TestReleasePrepareRestoresWhenRegenerationRefuses(t *testing.T) {
	root := rpSmall(t)
	rpWrite(t, root, "cli/docs/release-notes-v1.0.5.md", "# v1.0.5\n")
	rpCommit(t, root)
	rpRefused(t, root, "v1.1.0", "v1.0.0", releasedocs.CodeTag, "more than one notes file")
}

// The notes file does not exist yet, so its parent is what has to be refused
// when it is a link: nothing may be written through it.
func TestReleasePrepareRefusesALinkedNotesDirectory(t *testing.T) {
	root := rpSmall(t)
	outside := filepath.Join(t.TempDir(), "docs")
	docs := filepath.Join(root, "cli", "docs")
	if err := os.Rename(docs, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, docs); err != nil {
		t.Fatal(err)
	}
	rpCommit(t, root)
	before := rpTree(t, outside)
	rpRefused(t, root, "v1.1.0", "v1.0.0", 2, "cli/docs/release-notes-v1.1.0.md: its directory")
	rpSame(t, before, rpTree(t, outside))
}

func TestReleasePrepareMergeHeadings(t *testing.T) {
	// A heading inside a fence is example text, whatever the fence is made
	// of, and a shorter or different fence does not close it.
	for _, fence := range [][2]string{
		{"```", "```"},
		{"~~~", "~~~"},
		{"````\n```", "```\n````"},
		{"~~~~\n~~~", "~~~\n~~~~~"},
		{"```sh\n~~~", "```"},
	} {
		example := "- Example:\n" + fence[0] + "\n### Fixed\n" + fence[1]
		got, err := mergeHeadings("\n### Fixed\n\n- One.\n\n### Added\n\n" + example + "\n\n### Fixed\n\n- Two.\n")
		want := "\n### Fixed\n\n- One.\n- Two.\n\n### Added\n\n" + example + "\n"
		if err != nil || got != want {
			t.Errorf("fence %q: %v\n got %q\nwant %q", fence[0], err, got, want)
		}
	}
	for _, open := range []string{"```", "~~~", "````\n```"} {
		if _, err := mergeHeadings("\n### Fixed\n\n" + open + "\n- One.\n"); err == nil {
			t.Errorf("the unclosed fence %q passed", open)
		}
	}
	// Backticks around inline code at the start of a line open nothing.
	if _, err := mergeHeadings("\n### Fixed\n\n- One:\n```x``` is inline.\n"); err != nil {
		t.Errorf("inline code: %v", err)
	}
}

// rpCopy is this source tree as a repository whose last release is tagged,
// with a hand-written Unreleased text and the given fragments.
func rpCopy(t *testing.T, fragments map[string]string) (root, previous string) {
	t.Helper()
	root = t.TempDir()
	src := "../../.."
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if d.Name() == ".git" {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(root, rel), 0o755)
		}
		if !d.Type().IsRegular() || (filepath.Dir(rel) == "changelog.d" && d.Name() != "README.md") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(root, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	changelog := rpRead(t, root, "CHANGELOG.md")
	released := regexp.MustCompile(`(?m)^## \[([0-9][^\]]*)\]`).FindStringSubmatchIndex(changelog)
	unreleased := strings.Index(changelog, "## [Unreleased]")
	if released == nil || unreleased < 0 {
		t.Fatal("the CHANGELOG has no Unreleased or released heading")
	}
	previous = "v" + changelog[released[2]:released[3]]
	rpWrite(t, root, "CHANGELOG.md", changelog[:unreleased]+"## [Unreleased]\n\n"+rpMarkers+"\n### Fixed\n\n- Hand written fix.\n\n"+changelog[released[0]:])
	rpGit(t, root, "init", "-q", "-b", "main")
	rpCommit(t, root)
	rpGit(t, root, "tag", previous)
	notes, err := filepath.Glob(filepath.Join(root, "cli", "docs", "release-notes-*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range notes {
		tag := strings.TrimSuffix(strings.TrimPrefix(filepath.Base(p), "release-notes-"), ".md")
		if tag != previous {
			rpGit(t, root, "tag", tag)
		}
	}
	for name, body := range fragments {
		rpWrite(t, root, "changelog.d/"+name, body)
	}
	rpCommit(t, root)
	return root, previous
}

func TestReleasePrepareLeavesOnlyTheSignature(t *testing.T) {
	root, previous := rpCopy(t, map[string]string{
		"aa-fix.md":   "### Fixed\n\n- Fragment fix.\n",
		"bb-added.md": "### Added\n\n- Fragment feature.\n",
	})
	// The tree is clean, so this is the file the previous tag committed.
	want := sha256.Sum256([]byte(rpRead(t, root, "cli/docs/generated/coverage-counts.json")))
	// Nothing may be written outside the tree: the system temporary
	// directory does not exist.
	t.Setenv("TMPDIR", filepath.Join(root, "..", "no-such-directory"))
	mode, err := os.Lstat(filepath.Join(root, "CHANGELOG.md"))
	if err != nil {
		t.Fatal(err)
	}

	code, out := rpExit(t, rpArgs(root, "v99.0.0-beta.0", previous)...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if !strings.Contains(out, hex.EncodeToString(want[:])) || !strings.Contains(out, "by hand") {
		t.Errorf("the output lacks the previous counts digest or the hand steps:\n%s", out)
	}

	notes := rpRead(t, root, "cli/docs/release-notes-v99.0.0-beta.0.md")
	for _, s := range []string{"# Prufyx Community v99.0.0-beta.0\n", "Changes from `" + previous + "` (", "to `v99.0.0-beta.0` (", "\n### Summary\n", hex.EncodeToString(want[:])} {
		if !strings.Contains(notes, s) {
			t.Errorf("the notes lack %q", s)
		}
	}

	cl := rpRead(t, root, "CHANGELOG.md")
	start := strings.Index(cl, "## [Unreleased]\n\n"+rpMarkers+"\n## [99.0.0-beta.0] - 2030-01-02\n\n<!-- release-notes:begin -->\n")
	end := strings.Index(cl, "## ["+previous[1:]+"]")
	if start < 0 || end < start {
		t.Fatalf("the headings are wrong:\n%.600s", cl)
	}
	entry := cl[strings.Index(cl, "## [99.0.0-beta.0]"):end]
	if !strings.HasSuffix(entry, "\n\n") || strings.HasSuffix(entry, "\n\n\n") {
		t.Errorf("the entry must end with one blank line: %q", entry[len(entry)-40:])
	}
	if !strings.Contains(out, "vendor and model name list was NOT checked") {
		t.Errorf("the output lacks the notice of release-docs check:\n%s", out)
	}
	for _, s := range []string{"\n### Added\n", "\n### Fixed\n"} {
		if strings.Count(entry, s) != 1 {
			t.Errorf("%q appears %d times", s, strings.Count(entry, s))
		}
	}
	if !strings.Contains(entry, "- Fragment fix.\n- Hand written fix.\n") || !strings.Contains(entry, "- Fragment feature.") {
		t.Errorf("the headings were not merged:\n%s", entry[strings.Index(entry, "release-notes:end"):])
	}
	left, err := filepath.Glob(filepath.Join(root, "changelog.d", "*.md"))
	if err != nil || len(left) != 1 {
		t.Errorf("fragments left: %v", left)
	}
	if st, err := os.Lstat(filepath.Join(root, "CHANGELOG.md")); err != nil || st.Mode() != mode.Mode() {
		t.Errorf("the CHANGELOG mode changed: %v", st.Mode())
	}
	if status := rpGit(t, root, "status", "--porcelain", "--untracked-files=all"); strings.Contains(status, ".release-prepare") || strings.Contains(status, ".regen-") {
		t.Errorf("temporary files left: %s", status)
	}
	if tags := rpGit(t, root, "tag", "--list", "v99*"); tags != "" {
		t.Errorf("a tag was created: %s", tags)
	}
	if code, msg := docsExit(t, "check", "--root", root, "--mode", "unreleased"); code != 0 {
		t.Errorf("release-docs check: %d %s", code, msg)
	}

	// A second run refuses and changes nothing.
	rpRefused(t, root, "v99.0.0-beta.0", previous, 2, "already exists")
}

// Text that the release docs gate would refuse later is refused now, and the
// tree stays as it was.
func TestReleasePrepareRestoresWhenTheCheckFails(t *testing.T) {
	root, previous := rpCopy(t, map[string]string{"aa.md": "### Added\n\n- Adds 7 projects.\n"})
	rpRefused(t, root, "v99.0.0-beta.0", previous, releasedocs.CodeProse, "a number outside")
}
