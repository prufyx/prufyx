// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the real RefSource: every call works on the one fresh object store
// the fetch made, and a pinned path that is missing is a refusal. The remote is
// a local repository; nothing here reaches a network.

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const kgDir = "cli/internal/maintainer/knowledgegate/"

// allPinned is the ten-file list the supervisor must pin; the fixture and the
// calls use it so that the RefSource is tested apart from the list itself.
var allPinned = []string{
	kgDir + "onboarding_binding.go", kgDir + "onboarding_ready.go", kgDir + "onboarding_bot.go", kgDir + "onboarding_supervised.go",
	kgDir + "onboarding_supervised_linux.go", kgDir + "onboarding_supervised_unix.go",
	kgDir + "onboarding_ready_unix.go", kgDir + "onboarding_ready_other.go", kgDir + "onboarding_supervised_nonunix.go", kgDir + "onboarding_supervised_other.go",
}

const (
	gitKeysPath = "cli/knowledge/trust/web-approval-keys.json"
	gitObDir    = "cli/knowledge/onboarding"
)

func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/local/bin", "HOME=" + dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid",
		"GIT_AUTHOR_DATE=2026-12-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-12-01T00:00:00Z",
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func gitWrite(t *testing.T, dir, rel, content string) {
	t.Helper()
	p := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

type gitRemote struct {
	url      string
	build    string // commit with every pinned file (the build revision)
	base     string // tip of main
	head     string // tip of the batch branch
	keysFile string
}

// gitRemoteOpts shapes the pinned files of the remote.
type gitRemoteOpts struct {
	omitAtBuild  string // pinned path left out of the build revision
	deleteInMain string // pinned path deleted on main after the build revision
	addInMain    string // pinned path first added on main (use with omitAtBuild)
	modifyInMain string // pinned path changed on main
}

func newGitRemote(t *testing.T, o gitRemoteOpts) gitRemote {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	dir := t.TempDir()
	gitRun(t, dir, "init", "-q", "-b", "main")
	r := gitRemote{url: dir, keysFile: "{\"keys\":[]}\n"}
	for _, p := range allPinned {
		if p != o.omitAtBuild {
			gitWrite(t, dir, p, "v1 "+p+"\n")
		}
	}
	gitWrite(t, dir, gitKeysPath, r.keysFile)
	gitWrite(t, dir, gitObDir+"/ob-20261219-1.json", "{}\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "build revision")
	r.build = gitRun(t, dir, "rev-parse", "HEAD")
	if o.deleteInMain != "" {
		gitRun(t, dir, "rm", "-q", o.deleteInMain)
	}
	if o.addInMain != "" {
		gitWrite(t, dir, o.addInMain, "v2 "+o.addInMain+"\n")
	}
	if o.modifyInMain != "" {
		gitWrite(t, dir, o.modifyInMain, "v2 "+o.modifyInMain+"\n")
	}
	gitWrite(t, dir, "cli/knowledge/other.json", "{}\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "main moves")
	r.base = gitRun(t, dir, "rev-parse", "HEAD")
	gitRun(t, dir, "checkout", "-q", "-b", "factory/onboarding/ob-20261220-2")
	gitWrite(t, dir, "cli/knowledge/proj-01/a.json", "{}\n")
	gitRun(t, dir, "add", "-A")
	gitRun(t, dir, "commit", "-q", "-m", "data")
	r.head = gitRun(t, dir, "rev-parse", "HEAD")
	gitRun(t, dir, "checkout", "-q", "main")
	return r
}

func (r gitRemote) source(t *testing.T) *GitRefSource {
	t.Helper()
	s := NewGitRefSource(GitRefConfig{URL: r.url, Git: "git", SpoolRoot: t.TempDir(), KeysPath: gitKeysPath, OnboardingDir: gitObDir})
	t.Cleanup(func() { s.Close() })
	return s
}

const gitBranch = "factory/onboarding/ob-20261220-2"

func TestSupervisorRefSourceFetchesOneFreshStore(t *testing.T) {
	r := newGitRemote(t, gitRemoteOpts{})
	s := r.source(t)
	f, err := s.Fetch(gitBranch)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if f.Base != r.base || f.Head != r.head {
		t.Fatalf("fetched base %q head %q, want %q %q", f.Base, f.Head, r.base, r.head)
	}
	if string(f.KeysFile) != r.keysFile {
		t.Fatalf("keys file at base: %q", f.KeysFile)
	}
	if len(f.BaseBatchFiles) != 1 || f.BaseBatchFiles[0] != "ob-20261219-1.json" || len(f.HeadBatchFiles) != 1 {
		t.Fatalf("batch file names: base %v head %v", f.BaseBatchFiles, f.HeadBatchFiles)
	}
	dir := s.GitDir()
	if dir == "" || !strings.HasPrefix(dir, s.cfg.SpoolRoot+string(filepath.Separator)) {
		t.Fatalf("git dir %q is not inside the spool root %q", dir, s.cfg.SpoolRoot)
	}
	// The fixed refs hold what Fetch returned.
	if got := gitRun(t, dir, "--git-dir", dir, "rev-parse", "refs/admission/base^{commit}"); got != r.base {
		t.Fatalf("refs/admission/base is %q", got)
	}
	if got := gitRun(t, dir, "--git-dir", dir, "rev-parse", "refs/admission/head^{commit}"); got != r.head {
		t.Fatalf("refs/admission/head is %q", got)
	}
	// A second fetch makes a new store and removes the old one.
	f2, err := s.Fetch(gitBranch)
	if err != nil || f2.Base != r.base {
		t.Fatalf("second fetch: %v", err)
	}
	if s.GitDir() == dir {
		t.Fatal("a second fetch must use a fresh store")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("the first store still exists")
	}
	cur := s.GitDir()
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	if _, err := os.Stat(cur); err == nil {
		t.Fatal("Close must remove the store")
	}
	if _, err := s.IsAncestor(r.build, r.base); err == nil {
		t.Fatal("IsAncestor after Close must fail")
	}
}

func TestSupervisorRefSourceCallsUseTheFetchStoreOnly(t *testing.T) {
	r := newGitRemote(t, gitRemoteOpts{})
	s := r.source(t)

	// Before any fetch there is no store.
	if ok, err := s.IsAncestor(r.build, r.base); err == nil || ok {
		t.Fatalf("IsAncestor before Fetch: ok=%v err=%v, want an error", ok, err)
	}
	if ok, err := s.BlobsEqual(r.build, r.base, allPinned); err == nil || ok {
		t.Fatalf("BlobsEqual before Fetch: ok=%v err=%v, want an error", ok, err)
	}

	// The caller's own repository holds a commit the fetched store does not.
	// It is reachable through GIT_DIR and through the working directory, and
	// must never be consulted.
	mine := t.TempDir()
	gitRun(t, mine, "init", "-q", "-b", "main")
	gitWrite(t, mine, "x", "own\n")
	gitRun(t, mine, "add", "-A")
	gitRun(t, mine, "commit", "-q", "-m", "own")
	foreign := gitRun(t, mine, "rev-parse", "HEAD")
	t.Setenv("GIT_DIR", filepath.Join(mine, ".git"))
	t.Setenv("GIT_OBJECT_DIRECTORY", filepath.Join(mine, ".git", "objects"))
	t.Chdir(mine)

	f, err := s.Fetch(gitBranch)
	if err != nil {
		t.Fatalf("fetch: %v", err)
	}
	if ok, err := s.IsAncestor(r.build, f.Base); err != nil || !ok {
		t.Fatalf("build revision must be an ancestor of base in the fetched store: ok=%v err=%v", ok, err)
	}
	if ok, err := s.IsAncestor(f.Head, r.build); err != nil || ok {
		t.Fatalf("head is not an ancestor of the build revision: ok=%v err=%v", ok, err)
	}
	if ok, err := s.IsAncestor(foreign, f.Base); err == nil && ok {
		t.Fatal("a commit of the caller's repository was found as an ancestor")
	}
	if ok, err := s.BlobsEqual(foreign, f.Base, allPinned); err == nil && ok {
		t.Fatal("blobs of the caller's repository were compared")
	}
	if ok, err := s.BlobsEqual(r.build, f.Base, allPinned); err != nil || !ok {
		t.Fatalf("identical pinned blobs: ok=%v err=%v", ok, err)
	}

	// Revisions and paths are never taken as options or as refs.
	for _, bad := range []string{"main", "--upload-pack=x", "HEAD", "", strings.Repeat("A", 40), r.build + "\n"} {
		if ok, err := s.IsAncestor(bad, f.Base); err == nil || ok {
			t.Fatalf("IsAncestor(%q): ok=%v err=%v, want an error", bad, ok, err)
		}
	}
	for _, bad := range []string{"-x", "../x", "/etc/passwd", "a/../b", "", "a\nb"} {
		if ok, err := s.BlobsEqual(r.build, f.Base, []string{bad}); err == nil || ok {
			t.Fatalf("BlobsEqual path %q: ok=%v err=%v, want an error", bad, ok, err)
		}
	}
}

func TestSupervisorRefSourceBlobsEqualRefusesMissingAndChangedPaths(t *testing.T) {
	const reader = "cli/internal/maintainer/knowledgegate/onboarding_ready_unix.go"
	cases := []struct {
		name string
		opts gitRemoteOpts
	}{
		{"changed on main", gitRemoteOpts{modifyInMain: reader}},
		{"deleted on main", gitRemoteOpts{deleteInMain: reader}},
		{"missing at the build revision, added on main", gitRemoteOpts{omitAtBuild: reader, addInMain: reader}},
		{"missing at both", gitRemoteOpts{omitAtBuild: reader}},
	}
	// Control: identical trees are equal, so each refusal below comes from the path.
	rc := newGitRemote(t, gitRemoteOpts{})
	sc := rc.source(t)
	fc, err := sc.Fetch(gitBranch)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := sc.BlobsEqual(rc.build, fc.Base, allPinned); err != nil || !ok {
		t.Fatalf("control: ok=%v err=%v", ok, err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newGitRemote(t, c.opts)
			s := r.source(t)
			f, err := s.Fetch(gitBranch)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := s.BlobsEqual(r.build, f.Base, allPinned); err == nil && ok {
				t.Fatal("equal reported although a pinned path differs or is missing")
			}
		})
	}
}

func TestSupervisorRefSourceFetchFailureLeavesNoStore(t *testing.T) {
	r := newGitRemote(t, gitRemoteOpts{})
	root := t.TempDir()
	s := NewGitRefSource(GitRefConfig{URL: r.url, Git: "git", SpoolRoot: root, KeysPath: gitKeysPath, OnboardingDir: gitObDir})
	if _, err := r.source(t).Fetch(gitBranch); err != nil {
		t.Fatalf("control: the branch exists and must fetch: %v", err)
	}
	if _, err := s.Fetch("factory/onboarding/ob-20261299-9"); err == nil {
		t.Fatal("a missing branch must fail the fetch")
	}
	ents, _ := os.ReadDir(root)
	if len(ents) != 0 || s.GitDir() != "" {
		t.Fatalf("a failed fetch left %d entries and git dir %q", len(ents), s.GitDir())
	}
	// A branch name that is not the pattern is never handed to git.
	for _, bad := range []string{"main", "--upload-pack=x", "factory/onboarding/ob-1", "factory/onboarding/ob-20261220-2\n"} {
		if _, err := s.Fetch(bad); err == nil {
			t.Fatalf("Fetch(%q) must fail", bad)
		}
	}
}
