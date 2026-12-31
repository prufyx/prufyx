// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testParentSHA = "1111111111111111111111111111111111111111"
	testOtherSHA  = "2222222222222222222222222222222222222222"
)

// A rule, line attestation or member approval of a bot names the pull request
// and the unsigned head, and the gate compares both.
func TestBotHeadBinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		mut        func(o *Options)
	}{
		{"bound", "", nil},
		{"head commit not read", "could not read the head commit", func(o *Options) { o.HeadCommit = nil }},
		{"another pull request", "not for this pull request", func(o *Options) { o.CandidateID = "pr-41" }},
		{"no pull request", "no reference", func(o *Options) { o.CandidateID = "" }},
		{"another parent", "not for this pull request at the unsigned head", func(o *Options) { o.HeadCommit.Parents = []string{testOtherSHA} }},
		{"a merge", "exactly one parent", func(o *Options) { o.HeadCommit.Parents = []string{testParentSHA, testOtherSHA} }},
		{"data beside the approval", "may add only the approval", func(o *Options) {
			o.HeadCommit.Changes = append(o.HeadCommit.Changes, HeadCommitChange{Status: "M", Mode: "100644", Path: "cli/internal/cncfcheck/data/rules.json"})
		}},
		{"a ledger entry modified", "may add only the approval", func(o *Options) {
			for i, c := range o.HeadCommit.Changes {
				if strings.Contains(c.Path, "/"+BotLedgerDir+"/") {
					o.HeadCommit.Changes[i].Status = "M"
				}
			}
		}},
		{"approval from an earlier commit", "does not arrive in the approval commit", func(o *Options) {
			var kept []HeadCommitChange
			for _, c := range o.HeadCommit.Changes {
				if strings.Contains(c.Path, "/"+BotLedgerDir+"/") {
					kept = append(kept, c)
				}
			}
			o.HeadCommit.Changes = kept
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newBotRuleRun(t)
			f.both(f.head, f.bot, f.record(botA))
			opts := f.options()
			if tc.mut != nil {
				tc.mut(&opts)
			}
			r := runGate(t, opts)
			if tc.want == "" {
				// The approval itself is in order; the reviewed rule it names
				// is refused elsewhere (TestBotApprovalRefusesReviewedRule).
				if c, ok := check(r, CheckBotApprovals); !ok || !c.OK {
					t.Fatalf("bot approvals check %+v", c)
				}
				return
			}
			requireFail(t, r, tc.want)
		})
	}
}

func TestReadHeadCommit(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	write := func(name, content string) { writeFile(t, filepath.Join(dir, name), []byte(content)) }
	git("init", "-q", "-b", "main")
	write("a.txt", "a\n")
	git("add", "-A")
	git("commit", "-qm", "one")
	first := git("rev-parse", "HEAD")
	write("a.txt", "b\n")
	write("new file\tx.json", "{}\n")
	git("add", "-A")
	git("commit", "-qm", "two")
	second := git("rev-parse", "HEAD")
	gitDir := filepath.Join(dir, ".git")
	c, err := ReadHeadCommit(t.Context(), gitDir, second)
	if err != nil {
		t.Fatal(err)
	}
	want := []HeadCommitChange{{"M", "100644", "a.txt"}, {"A", "100644", "new file\tx.json"}}
	if c.SHA != second || len(c.Parents) != 1 || c.Parents[0] != first || len(c.Changes) != 2 || c.Changes[0] != want[0] || c.Changes[1] != want[1] {
		t.Fatalf("read %+v", c)
	}
	// A replace ref must not rewrite what the commit is.
	git("replace", second, first)
	if c, err = ReadHeadCommit(t.Context(), gitDir, second); err != nil || len(c.Parents) != 1 || c.Parents[0] != first {
		t.Fatalf("with a replace ref: %+v, %v", c, err)
	}
	git("replace", "-d", second)
	git("checkout", "-qb", "side", first)
	write("s.txt", "s\n")
	git("add", "-A")
	git("commit", "-qm", "side")
	git("merge", "-q", "--no-ff", "--no-edit", "main")
	merge := git("rev-parse", "HEAD")
	if c, err = ReadHeadCommit(t.Context(), gitDir, merge); err != nil || len(c.Parents) != 2 || c.Changes != nil {
		t.Fatalf("merge: %+v, %v", c, err)
	}
	for name, call := range map[string][2]string{
		"no store": {"", second}, "missing commit": {gitDir, testOtherSHA}, "short id": {gitDir, second[:12]}, "a ref name": {gitDir, "main"},
	} {
		if _, err := ReadHeadCommit(t.Context(), call[0], call[1]); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	for name, raw := range map[string]string{"no terminator": ":1 2 3 4 A\x00p", "no path": ":1 2 3 4 A\x00", "bad record": "A\x00p\x00"} {
		if _, err := parseDiffTree([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}
