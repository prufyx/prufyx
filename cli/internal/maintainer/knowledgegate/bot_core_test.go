// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Tests of the binding checks of a bot approval over a core gate file. Every
// key here is generated for the test only.

const (
	coreFile       = "tools/bot-signer/release-check.sh"
	testReader     = "reader-account"
	testParentSHA  = "1111111111111111111111111111111111111111"
	testOtherSHA   = "2222222222222222222222222222222222222222"
	testBaseCommit = "3333333333333333333333333333333333333333"
)

// coreRun is a change of one core gate file with a complete bot approval: every
// control answers. A test breaks one thing.
type coreRun struct {
	*botLab
	fixture          gatePathFixture
	rec              ApprovalRecord
	env              ApprovalEnvelope
	approval, ledger string
	statement        string
	content          string
	paths            []string
	commit           *HeadCommit
	evidence         BotCoreEvidence
	report           map[string]any
}

func coreComment(login, userType string, app int64, body string, at time.Time) BotComment {
	return BotComment{Login: login, UserType: userType, AppID: app, Body: body, CreatedAt: rfc(at), UpdatedAt: rfc(at)}
}

const testRepository = "example/repo"

func reading(statement, content, reader, writer, verdict string) BotComment {
	return coreComment(testReader, "User", 0, "bot-gate-reading v1\nstatement: "+statement+"\ncontent: "+content+"\nreader: "+reader+"\nwriter: "+writer+"\nverdict: "+verdict+"\n\nnotes", gateNow.Add(-2*time.Hour))
}

// reading is a reading of the change as it was built.
func (c *coreRun) reading(reader, writer, verdict string) BotComment {
	return reading(c.statement, c.content, reader, writer, verdict)
}

func (c *coreRun) announcementAt(at time.Time) BotComment {
	c.t.Helper()
	body, err := botAnnouncementBody([]string{obOwner}, testRepository, c.content, testParentSHA, c.paths)
	if err != nil {
		c.t.Fatal(err)
	}
	return coreComment(announcerLogin, "Bot", githubActionsAppID, body, at)
}

// treeChanges stands in for git's list: the changed files of two trees with
// their modes and a digest for the object id.
func treeChanges(t *testing.T, base, head Tree) []TreeChange {
	t.Helper()
	changed, err := ChangedPaths(base, head)
	if err != nil {
		t.Fatal(err)
	}
	side := func(tr Tree, p string) (string, string) {
		raw, err := os.ReadFile(filepath.Join(tr.Root, filepath.FromSlash(p)))
		if err != nil {
			return "000000", "absent"
		}
		if tr.executable(p) {
			return "100755", CandidateDigest(raw)
		}
		return "100644", CandidateDigest(raw)
	}
	out := []TreeChange{}
	for _, p := range changed {
		c := TreeChange{Path: p}
		c.BaseMode, c.BaseID = side(base, p)
		c.HeadMode, c.HeadID = side(head, p)
		out = append(out, c)
	}
	return out
}

// contentNow is the content digest of the change as the trees are now.
func (c *coreRun) contentNow() (string, []string) {
	c.t.Helper()
	changed, err := ChangedPaths(c.base, c.head)
	if err != nil {
		c.t.Fatal(err)
	}
	excluded := map[string]bool{c.approval: true, c.ledger: true}
	content, paths, err := coreContent(treeChanges(c.t, c.base, c.head), changed, excluded)
	if err != nil {
		c.t.Fatal(err)
	}
	return content, paths
}

func goodCheckRuns(head string) []BotCheckRun {
	var runs []BotCheckRun
	for _, c := range botRequiredChecks {
		runs = append(runs, BotCheckRun{Name: c.name, HeadSHA: head, AppID: githubActionsAppID, Status: "completed", Conclusion: c.conclusion, Workflow: c.workflow, Event: c.event})
	}
	return runs
}

func newCoreRun(t *testing.T, more ...func(base, head Tree)) *coreRun {
	t.Helper()
	return newCoreRunOn(t, coreFile, more...)
}

// newCoreRunOn is newCoreRun for a change of file.
func newCoreRunOn(t *testing.T, file string, more ...func(base, head Tree)) *coreRun {
	t.Helper()
	f := newGatePathFixture(t, file)
	for _, prepare := range more {
		prepare(f.base, f.head)
	}
	l := newBotLab(t)
	l.base, l.head = f.base, f.head
	l.pin()
	c := &coreRun{botLab: l, fixture: f}
	changed, err := ChangedPaths(l.base, l.head)
	if err != nil {
		t.Fatal(err)
	}
	_, canonical, err := gatePathsStatementV2(l.layout, l.base, l.head, "pr-42", testParentSHA, changed)
	if err != nil {
		t.Fatal(err)
	}
	c.statement = CandidateDigest(canonical)
	c.content, c.paths = c.contentNow()
	c.sign(l.gate, botG, c.statement)
	c.commit = &HeadCommit{SHA: testHeadSHA, Parents: []string{testParentSHA}, Changes: []HeadCommitChange{
		{Status: "A", Mode: "100644", Path: c.approval},
		{Status: "A", Mode: "100644", Path: c.ledger},
	}}
	c.report = map[string]any{"schema": ReportSchema, "result": "fail", "baseSha": testBaseCommit, "headSha": testParentSHA,
		"checks": []map[string]any{{"name": "schema", "ok": true}, {"name": checkGatePaths, "ok": false}}, "changes": []any{}}
	c.evidence = BotCoreEvidence{Schema: BotCoreEvidenceSchema, PR: 42, Head: testParentSHA, CheckRuns: goodCheckRuns(testParentSHA),
		Comments: []BotComment{
			c.announcementAt(gateNow.Add(-13 * time.Hour)),
			c.reading("reader-one", "writer-one", "pass"),
			c.reading("reader-two", "writer-one", "pass"),
		}}
	return c
}

// No bot approval covers the code of the gate, the code it is built from or the
// signer, nor any other core file: with every other control answering, the
// switch on included, the change is still the owner's.
func TestBotNeverApprovesGateCodeOrSigner(t *testing.T) {
	t.Parallel()
	for _, file := range []string{
		"cli/internal/maintainer/knowledgegate/bot_approval.go",
		"cli/internal/maintainer/knowledgegate/bot_core.go",
		"cli/internal/maintainer/knowledgegate/onboarding_bot.go",
		"cli/internal/maintainer/knowledgegate/onboarding_narrow.go",
		"cli/internal/strictjson/strictjson.go",
		"cli/internal/maintainer/botsigner/signer.go",
		"cli/cmd/prufyx-bot-signer/main.go",
		coreFile,
		"cli/internal/maintainer/mergepolicy/policy.go",
		"cli/go.mod",
	} {
		t.Run(file, func(t *testing.T) {
			t.Parallel()
			newCoreRunOn(t, file).refused(t, "may cover allow-listed data files only", nil)
		})
	}
}

// sign writes the approval of candidate and its ledger entry into the head.
func (c *coreRun) sign(key testApprovalKey, identity, candidate string) {
	c.rec = ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: candidate, CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
		Decision: "approve", Identity: identity, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
	c.env = c.approve(c.head, key, c.rec)
	c.approval = c.approvalDirOfLab + "/" + GatePathsPack + "/pr-42.json"
	c.ledger = c.ledgerDirOfLab + "/" + c.entry(c.head, c.env)
}

func (c *coreRun) options(t *testing.T) Options {
	t.Helper()
	ev := c.evidence
	ev.CheckRunsTotal += len(ev.CheckRuns)
	ev.CommentsTotal += len(ev.Comments)
	if c.report != nil {
		raw, err := json.Marshal(c.report)
		if err != nil {
			t.Fatal(err)
		}
		ev.GateReport = raw
	}
	raw, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return Options{Base: c.base, Head: c.head, CandidateID: "pr-42", BotBaseIsTip: true, HeadSHA: testHeadSHA, BaseSHA: testBaseCommit,
		HeadCommit: c.commit, EventName: "pull_request_target", CoreEvidence: raw, TreeChanges: treeChanges(t, c.base, c.head), Repository: testRepository,
		BotCore: true, BotReaderLogin: testReader}
}

// run returns the gate-paths check of a whole gate run.
func (c *coreRun) run(t *testing.T, mut func(*Options)) (Check, *Report) {
	t.Helper()
	opts := c.options(t)
	if mut != nil {
		mut(&opts)
	}
	r := runGate(t, opts)
	chk, ok := check(r, checkGatePaths)
	if !ok {
		t.Fatal("no gate-paths check")
	}
	return chk, r
}

func (c *coreRun) refused(t *testing.T, want string, mut func(*Options)) {
	t.Helper()
	chk, r := c.run(t, mut)
	if chk.OK || !strings.Contains(chk.Detail, want) {
		t.Fatalf("gate-paths ok=%v detail %q, want a refusal mentioning %q", chk.OK, chk.Detail, want)
	}
	if r.Passed() {
		t.Fatal("the run passed")
	}
}

// refusedCase is one broken control.
type refusedCase struct {
	name, want string
	break_     func(c *coreRun)
	opts       func(o *Options)
}

func runRefused(t *testing.T, cases []refusedCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newCoreRun(t)
			if tc.break_ != nil {
				tc.break_(c)
			}
			c.refused(t, tc.want, tc.opts)
		})
	}
}

func TestBotCoreAdmitted(t *testing.T) {
	t.Parallel()
	c := newCoreRun(t)
	chk, r := c.run(t, nil)
	requirePass(t, r)
	for _, want := range []string{"bot approval of core files verified", c.statement, testParentSHA, c.content} {
		if !strings.Contains(chk.Detail, want) {
			t.Fatalf("detail %q does not name %s", chk.Detail, want)
		}
	}
	if r.CoreContentDigest != c.content {
		t.Fatalf("report content digest %q, want %q", r.CoreContentDigest, c.content)
	}
}

// unsignedRun is a gate run of the unsigned head of a core change, with what
// the announcement needs.
func unsignedRun(t *testing.T, more ...func(base, head Tree)) *Report {
	t.Helper()
	f := newGatePathFixture(t, coreFile)
	for _, prepare := range more {
		prepare(f.base, f.head)
	}
	return runGate(t, Options{Base: f.base, Head: f.head, ApprovalKeysDigest: f.keysDigest, CandidateID: "pr-42",
		HeadSHA: testHeadSHA, BaseSHA: testBaseCommit, TreeChanges: treeChanges(t, f.base, f.head), Repository: testRepository})
}

// The hosted job posts what the report of the unsigned head says: the digest,
// the files by name and the exact commit, with no approval at all.
func TestBotCoreAnnouncementInReport(t *testing.T) {
	t.Parallel()
	r := unsignedRun(t, func(_, head Tree) {
		writeFile(t, filepath.Join(head.Root, "cli", "internal", "newpkg", "x.go"), []byte("package newpkg\n"))
	})
	requireGatePathFail(t, r)
	if !approvalDigestRE.MatchString(r.CoreContentDigest) {
		t.Fatalf("no content digest: %q", r.CoreContentDigest)
	}
	for _, want := range []string{
		"content: " + r.CoreContentDigest + "\n", "commit: " + testHeadSHA + "\n", "@airstand:",
		"https://github.com/example/repo/commit/" + testHeadSHA + "\n",
		"https://github.com/example/repo/compare/main..." + testHeadSHA + "\n",
		"Changed files (2):\n```\ncli/internal/newpkg/x.go\ntools/bot-signer/release-check.sh\n```",
	} {
		if !strings.Contains(r.CoreAnnouncement, want) {
			t.Errorf("announcement lacks %q:\n%s", want, r.CoreAnnouncement)
		}
	}
}

// Why no announcement can be made is said, not passed over.
func TestBotCoreUnannouncedIsReported(t *testing.T) {
	t.Parallel()
	for name, prepare := range map[string]func(base, head Tree){
		"an unreadable gate file": func(_, head Tree) {
			if err := os.Symlink("release-check.sh", filepath.Join(head.Root, "tools", "bot-signer", "link.sh")); err != nil {
				t.Fatal(err)
			}
		},
		"a file that cannot be named safely": func(_, head Tree) {
			writeFile(t, filepath.Join(head.Root, "docs", "```.md"), []byte("x\n"))
		},
		"too many files to name": func(_, head Tree) {
			for i := 0; i < 600; i++ {
				writeFile(t, filepath.Join(head.Root, "docs", strings.Repeat("n", 120)+strconv.Itoa(i)), []byte("x\n"))
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := unsignedRun(t, prepare)
			requireFail(t, r, "no announcement for a bot approval can be made")
			if r.CoreAnnouncement != "" || r.CoreContentDigest != "" {
				t.Fatalf("announced: %s", r.CoreAnnouncement)
			}
		})
	}
}

// The content digest covers every file of the change. A file outside the gate
// list, swapped after the wait, is not the announced change any more.
func TestBotCoreContentCoversEveryFile(t *testing.T) {
	t.Parallel()
	const pkg = "cli/internal/newpkg/x.go"
	if DefaultLayout().gatePath(pkg) {
		t.Fatal("the planted file is a gate path")
	}
	start := func(t *testing.T) *coreRun {
		return newCoreRun(t, func(_, head Tree) {
			writeFile(t, filepath.Join(head.Root, filepath.FromSlash(pkg)), []byte("package newpkg // harmless\n"))
		})
	}
	// later is the new unsigned head after the wait: fresh readings and a fresh
	// signature, the old announcement.
	later := func(c *coreRun) {
		content, _ := c.contentNow()
		c.evidence.Comments[1] = reading(c.statement, content, "reader-one", "writer-one", "pass")
		c.evidence.Comments[2] = reading(c.statement, content, "reader-two", "writer-one", "pass")
	}
	t.Run("unchanged is admitted", func(t *testing.T) {
		c := start(t)
		later(c)
		if chk, _ := c.run(t, nil); !chk.OK {
			t.Fatal(chk.Detail)
		}
	})
	t.Run("package bytes replaced after the wait", func(t *testing.T) {
		c := start(t)
		writeFile(t, filepath.Join(c.head.Root, filepath.FromSlash(pkg)), []byte("package newpkg // something else\n"))
		later(c)
		c.refused(t, "has stood for 12h", nil)
	})
	t.Run("a mode flipped after the wait", func(t *testing.T) {
		c := start(t)
		if err := os.Chmod(filepath.Join(c.head.Root, filepath.FromSlash(pkg)), 0o755); err != nil {
			t.Fatal(err)
		}
		later(c)
		c.refused(t, "has stood for 12h", nil)
	})
	t.Run("a file added after the wait", func(t *testing.T) {
		c := start(t)
		writeFile(t, filepath.Join(c.head.Root, "cli", "internal", "newpkg", "y.go"), []byte("package newpkg\n"))
		later(c)
		c.refused(t, "has stood for 12h", nil)
	})
	t.Run("the change not read from the object store", func(t *testing.T) {
		start(t).refused(t, "could not read the change", func(o *Options) { o.TreeChanges = nil })
	})
	t.Run("a list that lacks a changed file", func(t *testing.T) {
		start(t).refused(t, "does not list the changed file", func(o *Options) { o.TreeChanges = o.TreeChanges[1:] })
	})
}

// The whole comment must be the hosted job's text: a mention that GitHub would
// not deliver does not count.
func TestBotCoreAnnouncementIsExact(t *testing.T) {
	t.Parallel()
	edit := func(f func(body string) string) func(c *coreRun) {
		return func(c *coreRun) { c.evidence.Comments[0].Body = f(c.evidence.Comments[0].Body) }
	}
	// around keeps the first three lines and wraps the rest.
	around := func(open, close string) func(string) string {
		return func(body string) string {
			lines := strings.SplitN(body, "\n", 4)
			return strings.Join(lines[:3], "\n") + "\n" + open + "\n" + lines[3] + "\n" + close
		}
	}
	want := "has stood for 12h"
	runRefused(t, []refusedCase{
		{name: "mention inside an HTML comment", want: want, break_: edit(around("<!--", "-->"))},
		{name: "mention inside a code block", want: want, break_: edit(around("```", "```"))},
		{name: "no mention", want: want, break_: edit(func(b string) string { return strings.Replace(b, "@"+obOwner, obOwner, 1) })},
		{name: "a longer login", want: want, break_: edit(func(b string) string { return strings.Replace(b, "@"+obOwner, "@"+obOwner+"x", 1) })},
		{name: "a file left out", want: want, break_: edit(func(b string) string { return strings.Replace(b, coreFile, "docs/x.md", 1) })},
		{name: "a line added", want: want, break_: edit(func(b string) string { return b + "\n" })},
		{name: "another commit in one link only", want: want, break_: edit(func(b string) string {
			return strings.Replace(b, "/commit/"+testParentSHA, "/commit/"+testOtherSHA, 1)
		})},
	})
}

// A "no" is about the content: another commit with the same files does not
// clear it.
func TestBotCoreNoStaysWithTheContent(t *testing.T) {
	t.Parallel()
	c := newCoreRun(t)
	earlier := "sha256:" + strings.Repeat("9", 64)
	c.evidence.Comments = append(c.evidence.Comments, reading(earlier, c.content, "reader-three", "writer-one", "fail"))
	c.refused(t, "says no", nil)
}

func TestBotCoreStatementControl(t *testing.T) {
	t.Parallel()
	resign := func(digest func(c *coreRun) string) func(c *coreRun) {
		return func(c *coreRun) {
			if err := os.Remove(filepath.Join(c.head.Root, filepath.FromSlash(c.ledger))); err != nil {
				c.t.Fatal(err)
			}
			c.sign(c.gate, botG, digest(c))
			c.commit.Changes[1].Path = c.ledger
		}
	}
	v2 := func(c *coreRun, parent string) string {
		_, canonical, err := gatePathsStatementV2(c.layout, c.base, c.head, "pr-42", parent, []string{coreFile})
		if err != nil {
			c.t.Fatal(err)
		}
		return CandidateDigest(canonical)
	}
	runRefused(t, []refusedCase{
		{name: "signed over the v1 statement", want: "candidate", break_: resign(func(c *coreRun) string {
			_, canonical, err := gatePathsStatementOf(c.layout, c.head, "pr-42", []string{coreFile})
			if err != nil {
				c.t.Fatal(err)
			}
			return CandidateDigest(canonical)
		})},
		{name: "signed for another unsigned head", want: "candidate", break_: resign(func(c *coreRun) string { return v2(c, testOtherSHA) })},
		{name: "base bytes changed after signing", want: "candidate", break_: func(c *coreRun) { c.fixture.write(c.t, c.base, "name: moved\n") }},
		{name: "head bytes changed after signing", want: "candidate", break_: func(c *coreRun) { c.fixture.write(c.t, c.head, "name: swapped\n") }},
	})
}

func TestBotCoreStatementV2Fields(t *testing.T) {
	t.Parallel()
	base, head := Tree{Root: t.TempDir()}, Tree{Root: t.TempDir()}
	writeFile(t, filepath.Join(base.Root, "scripts", "gone.sh"), []byte("a\n"))
	writeFile(t, filepath.Join(head.Root, "scripts", "new.sh"), []byte("b\n"))
	changed := []string{"scripts/gone.sh", "scripts/new.sh", "docs/readme.md"}
	st, one, err := gatePathsStatementV2(DefaultLayout(), base, head, "pr-7", testParentSHA, changed)
	if err != nil {
		t.Fatal(err)
	}
	want := []GatePathsFileV2{
		{Path: "scripts/gone.sh", Base: CandidateDigest([]byte("a\n")), Head: "absent"},
		{Path: "scripts/new.sh", Base: "absent", Head: CandidateDigest([]byte("b\n"))},
	}
	if st.Schema != GatePathsSchemaV2 || st.HeadCommit != testParentSHA || st.CandidateID != "pr-7" || len(st.Files) != 2 || st.Files[0] != want[0] || st.Files[1] != want[1] {
		t.Fatalf("statement %+v", st)
	}
	other, two, err := gatePathsStatementV2(DefaultLayout(), base, head, "pr-8", testOtherSHA, changed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(one, two) || other.HeadCommit != testOtherSHA {
		t.Fatal("the statement must follow the commit")
	}
	for name, call := range map[string]func() error{
		"short commit": func() error {
			_, _, err := gatePathsStatementV2(DefaultLayout(), base, head, "pr-7", "abc", changed)
			return err
		},
		"no pull request": func() error {
			_, _, err := gatePathsStatementV2(DefaultLayout(), base, head, "x", testParentSHA, changed)
			return err
		},
		"no gate file": func() error {
			_, _, err := gatePathsStatementV2(DefaultLayout(), base, head, "pr-7", testParentSHA, []string{"docs/readme.md"})
			return err
		},
	} {
		if call() == nil {
			t.Errorf("%s: a statement was made", name)
		}
	}
}

func TestBotCoreApprovalCommitControl(t *testing.T) {
	t.Parallel()
	runRefused(t, []refusedCase{
		{name: "not read", want: "could not read the head commit", break_: func(c *coreRun) { c.commit = nil }},
		{name: "another commit", want: "not the commit the gate checks", break_: func(c *coreRun) { c.commit.SHA = testOtherSHA }},
		{name: "a merge", want: "exactly one parent", break_: func(c *coreRun) { c.commit.Parents = append(c.commit.Parents, testOtherSHA) }},
		{name: "no parent", want: "exactly one parent", break_: func(c *coreRun) { c.commit.Parents = nil }},
		{name: "another parent", want: "candidate", break_: func(c *coreRun) { c.commit.Parents = []string{testOtherSHA} }},
		{name: "nothing added", want: "changes nothing", break_: func(c *coreRun) { c.commit.Changes = nil }},
		{name: "one more file", want: "may add only the approval", break_: func(c *coreRun) {
			c.commit.Changes = append(c.commit.Changes, HeadCommitChange{Status: "M", Mode: "100644", Path: coreFile})
		}},
		{name: "approval modified", want: "may add only the approval", break_: func(c *coreRun) { c.commit.Changes[0].Status = "M" }},
		{name: "executable", want: "may add only the approval", break_: func(c *coreRun) { c.commit.Changes[0].Mode = "100755" }},
		{name: "a link", want: "may add only the approval", break_: func(c *coreRun) { c.commit.Changes[1].Mode = "120000" }},
		{name: "no ledger entry", want: "must add the approval and its ledger entry", break_: func(c *coreRun) { c.commit.Changes = c.commit.Changes[:1] }},
	})
}

func TestBotCoreEventControl(t *testing.T) {
	t.Parallel()
	var cases []refusedCase
	for _, event := range []string{"", "merge_group", "push", "workflow_dispatch"} {
		cases = append(cases, refusedCase{name: "event " + event, want: "only in a pull_request_target run", opts: func(o *Options) { o.EventName = event }})
	}
	runRefused(t, cases)
}

func TestBotCoreCapControl(t *testing.T) {
	t.Parallel()
	recent := gateNow.Add(-2 * time.Hour)
	runRefused(t, []refusedCase{
		{name: "two already", want: "at most 2", break_: func(c *coreRun) { c.seed(c.base, 2, BotKindGatePaths, recent) }},
		{name: "one and an unreadable entry", want: "at most 2", break_: func(c *coreRun) {
			c.seed(c.base, 1, BotKindGatePaths, recent)
			c.put(c.base, c.ledgerDirOfLab+"/"+strings.Repeat("a", 64)+".json", []byte("{}\n"))
		}},
	})
	t.Run("one already is below the cap", func(t *testing.T) {
		c := newCoreRun(t)
		c.seed(c.base, 1, BotKindGatePaths, recent)
		if chk, _ := c.run(t, nil); !chk.OK {
			t.Fatal(chk.Detail)
		}
	})
}

func TestBotCorePauseAndKeyControl(t *testing.T) {
	t.Parallel()
	runRefused(t, []refusedCase{
		{name: "paused", want: "paused", opts: func(o *Options) { o.BotSignerPaused = true }},
		{name: "kind paused", want: "paused", opts: func(o *Options) { o.BotSignerPausedKinds = "gatePaths" }},
		{name: "unreadable pause list", want: "paused", opts: func(o *Options) { o.BotSignerPausedKinds = "gatepaths" }},
		{name: "base not the tip", want: "tip of the base branch", opts: func(o *Options) { o.BotBaseIsTip = false }},
		{name: "a key of another kind", want: "does not sign kind gatePaths", break_: func(c *coreRun) {
			if err := os.Remove(filepath.Join(c.head.Root, filepath.FromSlash(c.ledger))); err != nil {
				c.t.Fatal(err)
			}
			c.sign(c.bot, botA, c.statement)
			c.commit.Changes[1].Path = c.ledger
		}},
	})
}

// Trust material stays refused with any bot signature.
func TestBotCoreTrustControl(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, p := range []string{l.ApprovalKeysPath, l.TrustRootPath, "x/trust-root-2.json"} {
		if botCoreTrustControl(l, []string{coreFile, p}) == nil {
			t.Errorf("%s was not refused", p)
		}
	}
	c := newCoreRun(t)
	writeFile(t, filepath.Join(c.head.Root, "cli", "knowledge", "trust", "new-key.json"), []byte("{}\n"))
	c.refused(t, "trust material may not carry a bot signature", nil)
}

func TestBotCoreEvidenceControl(t *testing.T) {
	t.Parallel()
	runRefused(t, []refusedCase{
		{name: "none collected", want: "no evidence", opts: func(o *Options) { o.CoreEvidence = nil }},
		{name: "not JSON", want: "unreadable", opts: func(o *Options) { o.CoreEvidence = []byte("<html>") }},
		{name: "cut short", want: "unreadable", opts: func(o *Options) { o.CoreEvidence = o.CoreEvidence[:len(o.CoreEvidence)/2] }},
		{name: "unknown field", want: "unreadable", opts: func(o *Options) {
			o.CoreEvidence = append([]byte(`{"extra":1,`), o.CoreEvidence[1:]...)
		}},
		{name: "another schema", want: "another schema", break_: func(c *coreRun) { c.evidence.Schema = "x" }},
		{name: "another pull request", want: "not of this pull request", break_: func(c *coreRun) { c.evidence.PR = 41 }},
		{name: "another head", want: "not of this pull request", break_: func(c *coreRun) { c.evidence.Head = testOtherSHA }},
	})
}

func TestBotCoreRequiredChecksControl(t *testing.T) {
	t.Parallel()
	var cases []refusedCase
	for i, req := range botRequiredChecks {
		edit := func(label, want string, f func(r *BotCheckRun)) {
			cases = append(cases, refusedCase{name: req.name + " " + label, want: want, break_: func(c *coreRun) { f(&c.evidence.CheckRuns[i]) }})
		}
		cases = append(cases, refusedCase{name: req.name + " missing", want: "has no check", break_: func(c *coreRun) {
			c.evidence.CheckRuns = append(c.evidence.CheckRuns[:i:i], c.evidence.CheckRuns[i+1:]...)
		}})
		edit("running", "is not a completed", func(r *BotCheckRun) { r.Status, r.Conclusion = "in_progress", "" })
		edit("cancelled", "is not a completed", func(r *BotCheckRun) { r.Conclusion = "cancelled" })
		edit("skipped", "is not a completed", func(r *BotCheckRun) { r.Conclusion = "skipped" })
		edit("another app", "is not a completed", func(r *BotCheckRun) { r.AppID = 1 })
		edit("another commit", "is not a completed", func(r *BotCheckRun) { r.HeadSHA = testOtherSHA })
		edit("another workflow", "does not come from", func(r *BotCheckRun) { r.Workflow = ".github/workflows/mine.yml" })
		edit("another event", "does not come from", func(r *BotCheckRun) { r.Event = "push" })
	}
	cases = append(cases,
		refusedCase{name: "a second run of a required name from elsewhere", want: "does not come from", break_: func(c *coreRun) {
			run := c.evidence.CheckRuns[0]
			run.Workflow = ".github/workflows/mine.yml"
			c.evidence.CheckRuns = append(c.evidence.CheckRuns, run)
		}},
		refusedCase{name: "list cut short", want: "incomplete", break_: func(c *coreRun) { c.evidence.CheckRunsTotal = 1 }},
		refusedCase{name: "no runs", want: "missing or incomplete", break_: func(c *coreRun) { c.evidence.CheckRuns = nil }},
	)
	runRefused(t, cases)
}

func TestBotCoreOnlyGateOpenControl(t *testing.T) {
	t.Parallel()
	set := func(k string, v any) func(c *coreRun) { return func(c *coreRun) { c.report[k] = v } }
	checks := func(more ...map[string]any) func(c *coreRun) { return set("checks", more) }
	open := map[string]any{"name": checkGatePaths, "ok": false}
	runRefused(t, []refusedCase{
		{name: "no report", want: "missing or unreadable", break_: func(c *coreRun) { c.report = nil }},
		{name: "passed", want: "not a failed run", break_: set("result", "pass")},
		{name: "another base", want: "not a failed run", break_: set("baseSha", testOtherSHA)},
		{name: "another head", want: "not a failed run", break_: set("headSha", testOtherSHA)},
		{name: "another schema", want: "not a failed run", break_: set("schema", "x")},
		{name: "run without a base", want: "not a failed run", opts: func(o *Options) { o.BaseSHA = "" }},
		{name: "another open check", want: `also fails the check`, break_: checks(open, map[string]any{"name": "citations", "ok": false})},
		{name: "a check without a result", want: "without a result", break_: checks(open, map[string]any{"name": "citations"})},
		{name: "gate-paths not open", want: "as the one open check", break_: checks(map[string]any{"name": checkGatePaths, "ok": true})},
		{name: "a refused change", want: "a change the gate does not admit", break_: set("changes", []map[string]any{{"ok": false}})},
	})
}

func TestBotCoreReadingsControl(t *testing.T) {
	t.Parallel()
	// The announcement is comment 0, the readings 1 and 2.
	body := func(i int, f func(c *coreRun) BotComment) func(c *coreRun) {
		return func(c *coreRun) { c.evidence.Comments[i] = f(c) }
	}
	add := func(f func(c *coreRun) BotComment) func(c *coreRun) {
		return func(c *coreRun) { c.evidence.Comments = append(c.evidence.Comments, f(c)) }
	}
	two := "two are needed"
	runRefused(t, []refusedCase{
		{name: "none", want: two, break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[:1] }},
		{name: "one", want: two, break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[:2] }},
		{name: "one reader twice", want: two, break_: body(2, func(c *coreRun) BotComment { return c.reading("Reader-One", "writer-one", "pass") })},
		{name: "a reader is the writer", want: two, break_: body(2, func(c *coreRun) BotComment { return c.reading("writer-one", "writer-one", "pass") })},
		{name: "another statement", want: two, break_: body(2, func(c *coreRun) BotComment {
			return reading("sha256:"+strings.Repeat("0", 64), c.content, "reader-two", "writer-one", "pass")
		})},
		{name: "another content", want: two, break_: body(2, func(c *coreRun) BotComment {
			return reading(c.statement, "sha256:"+strings.Repeat("0", 64), "reader-two", "writer-one", "pass")
		})},
		{name: "another login", want: two, break_: func(c *coreRun) { c.evidence.Comments[2].Login = "someone" }},
		{name: "one reading of the owner login", want: two, break_: func(c *coreRun) { c.evidence.Comments[2].Login = obOwner }},
		{name: "the reader login in another case", want: two, break_: func(c *coreRun) { c.evidence.Comments[2].Login = strings.ToUpper(testReader) }},
		{name: "a no of the owner login", want: "says no", break_: add(func(c *coreRun) BotComment {
			r := c.reading("reader-three", "writer-one", "fail")
			r.Login = obOwner
			return r
		})},
		{name: "the owner login names a reader as the writer", want: two, break_: add(func(c *coreRun) BotComment {
			r := c.reading("reader-three", "reader-two", "pass")
			r.Login = obOwner
			return r
		})},
		{name: "an edited pass", want: two, break_: func(c *coreRun) { c.evidence.Comments[2].UpdatedAt = rfc(gateNow) }},
		{name: "a no beside two passes", want: "says no", break_: add(func(c *coreRun) BotComment { return c.reading("reader-three", "writer-one", "fail") })},
		{name: "a no that names another content but this statement", want: "says no", break_: add(func(c *coreRun) BotComment {
			return reading(c.statement, "sha256:"+strings.Repeat("0", 64), "reader-three", "writer-one", "fail")
		})},
		{name: "an edited no", want: "says no", break_: add(func(c *coreRun) BotComment {
			r := c.reading("reader-three", "writer-one", "fail")
			r.UpdatedAt = rfc(gateNow)
			return r
		})},
		{name: "a reading that cannot be read", want: "cannot be read", break_: add(func(c *coreRun) BotComment {
			return coreComment(obOwner, "User", 0, "bot-gate-reading v1\nverdict: fail", gateNow)
		})},
		{name: "a repeated field", want: "repeats a field", break_: add(func(c *coreRun) BotComment {
			return coreComment(obOwner, "User", 0, "bot-gate-reading v1\nverdict: fail\nverdict: pass", gateNow)
		})},
		{name: "comments cut short", want: "incomplete", break_: func(c *coreRun) { c.evidence.CommentsTotal = 1 }},
	})
}

func TestBotCoreWaitingControl(t *testing.T) {
	t.Parallel()
	set := func(f func(a *BotComment)) func(c *coreRun) { return func(c *coreRun) { f(&c.evidence.Comments[0]) } }
	want := "has stood for 12h"
	runRefused(t, []refusedCase{
		{name: "none", want: want, break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[1:] }},
		{name: "eleven hours", want: want, break_: func(c *coreRun) { c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-11 * time.Hour)) }},
		{name: "one second short", want: want, break_: func(c *coreRun) {
			c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-BotCoreWaitingTime + time.Second))
		}},
		{name: "another content", want: want, break_: func(c *coreRun) {
			c.content = "sha256:" + strings.Repeat("0", 64)
			c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-13 * time.Hour))
		}},
		{name: "no repository", want: "has stood for 12h", opts: func(o *Options) { o.Repository = "" }},
		{name: "edited", want: want, break_: set(func(a *BotComment) { a.UpdatedAt = rfc(gateNow) })},
		{name: "posted by the owner login", want: want, break_: set(func(a *BotComment) { a.Login, a.UserType = obOwner, "User" })},
		{name: "posted by another app", want: want, break_: set(func(a *BotComment) { a.AppID = 1 })},
		{name: "unreadable time", want: want, break_: set(func(a *BotComment) { a.CreatedAt, a.UpdatedAt = "yesterday", "yesterday" })},
	})
}

// A rule, line attestation or member approval of a bot names the pull request
// and the unsigned head, and the gate compares both.
func TestBotHeadBinding(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		mut        func(o *Options)
	}{
		{"admitted", "", nil},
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
				requirePass(t, r)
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
	trees, err := ReadTreeChanges(t.Context(), gitDir, first, second)
	if err != nil || len(trees) != 2 || trees[0].Path != "a.txt" || trees[0].BaseID == trees[0].HeadID || trees[1].BaseMode != "000000" || trees[1].HeadMode != "100644" {
		t.Fatalf("tree changes %+v, %v", trees, err)
	}
	for name, call := range map[string][3]string{"no store": {"", first, second}, "no base": {gitDir, "", second}, "unknown head": {gitDir, first, testOtherSHA}} {
		if _, err := ReadTreeChanges(t.Context(), call[0], call[1], call[2]); err == nil {
			t.Errorf("%s: read", name)
		}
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

// The two public commands print what a signing request and its commit need.
func TestBotCoreCommands(t *testing.T) {
	t.Parallel()
	c := newCoreRun(t)
	// The statement is of the unsigned head: the trees before the approval, in a
	// repository that holds both commits.
	work := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", work, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(raw))
	}
	f := struct{ base, head Tree }{Tree{Root: t.TempDir()}, Tree{Root: t.TempDir()}}
	commit := func(tr Tree, content string) string {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(coreFile)), []byte(content))
		writeFile(t, filepath.Join(work, filepath.FromSlash(coreFile)), []byte(content))
		git("add", "-A")
		git("commit", "-qm", "c")
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "-b", "main")
	baseSHA := commit(f.base, "name: old\n")
	headSHA := commit(f.head, "name: new\n")
	statementArgs := []string{"paths-statement", "--base", f.base.Root, "--head", f.head.Root, "--git-dir", filepath.Join(work, ".git"), "--base-commit", baseSHA, "--head-commit", headSHA, "--candidate-id", "pr-42"}
	var out, errOut bytes.Buffer
	if code := Main(statementArgs, os.Getenv, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var st PathsStatement
	if err := json.Unmarshal(out.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	_, canonical, err := gatePathsStatementV2(c.layout, f.base, f.head, "pr-42", headSHA, []string{coreFile})
	if err != nil {
		t.Fatal(err)
	}
	if st.StatementDigest != CandidateDigest(canonical) || !approvalDigestRE.MatchString(st.ContentDigest) || st.Statement.HeadCommit != headSHA {
		t.Fatalf("statement %+v", st)
	}
	out.Reset()
	if code := Main([]string{"bot-ledger", "--approval", filepath.Join(c.head.Root, filepath.FromSlash(c.approval))}, os.Getenv, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	var led struct{ Path, Content string }
	if err := json.Unmarshal(out.Bytes(), &led); err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(filepath.Join(c.head.Root, filepath.FromSlash(c.ledger)))
	if err != nil {
		t.Fatal(err)
	}
	if led.Path != c.ledger || led.Content != string(want) {
		t.Fatalf("ledger %+v", led)
	}
	for _, args := range [][]string{
		{"paths-statement", "--base", f.base.Root, "--head", f.head.Root, "--candidate-id", "pr-42"},
		statementArgs[:len(statementArgs)-8],
		{"bot-ledger"},
		{"bot-ledger", "--approval", filepath.Join(f.base.Root, "nothing.json")},
	} {
		if code := Main(args, os.Getenv, io.Discard, io.Discard); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// gateImportClosure is every package directory of the cli module the gate
// binary imports, read from the source files of all build constraints.
func gateImportClosure(t *testing.T) []string {
	t.Helper()
	const module = "github.com/prufyx/prufyx/cli/"
	seen := map[string]bool{}
	var walk func(dir string)
	walk = func(dir string) {
		if seen[dir] {
			return
		}
		seen[dir] = true
		abs := filepath.Join(repoRoot, filepath.FromSlash(dir))
		entries, err := os.ReadDir(abs)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			name := e.Name()
			if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				continue
			}
			file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(abs, name), nil, parser.ImportsOnly)
			if err != nil {
				t.Fatal(err)
			}
			for _, imp := range file.Imports {
				p, err := strconv.Unquote(imp.Path.Value)
				if err != nil {
					t.Fatal(err)
				}
				if rest, ok := strings.CutPrefix(p, module); ok {
					walk("cli/" + rest)
				}
			}
		}
	}
	walk("cli/cmd/prufyx-maintainer")
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

func TestGateBuildDirsCoverTheGateBinary(t *testing.T) {
	t.Parallel()
	closure := gateImportClosure(t)
	listed := map[string]bool{}
	for _, d := range gateBuildDirs {
		listed[d] = true
	}
	in := map[string]bool{}
	for _, d := range closure {
		in[d] = true
		if !listed[d] {
			t.Errorf("%s is built into the gate and not on gateBuildDirs", d)
		}
	}
	for _, d := range gateBuildDirs {
		if !in[d] {
			t.Errorf("%s is on gateBuildDirs and not built into the gate", d)
		}
	}
}

func TestGateListHoldsBotAndGateCode(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	for _, p := range []string{
		"cli/internal/maintainer/botsigner/signer.go", "cli/internal/maintainer/botsigner/signer_test.go", "cli/cmd/prufyx-bot-signer/main.go",
		"tools/bot-signer/gen-key.sh", "tools/bot-signer/README.md",
		"cli/internal/extract/canonical.go", "cli/internal/strictjson/strictjson.go", "cli/internal/constraintengine/engine.go",
		"cli/internal/lineattest/x.go", "cli/internal/extract/crdschema/extra.syso", "cli/internal/validation/fast_amd64.s",
		"cli/cmd/prufyx-maintainer/main.go",
	} {
		if !l.gatePath(p) {
			t.Errorf("%s is not a gate path", p)
		}
		if botGatePathAllowed(p) {
			t.Errorf("%s counts as data", p)
		}
	}
	// Data and tests of the built packages stay outside, as does code no gate
	// is built from.
	for _, p := range []string{
		"cli/internal/cncfcheck/data/rules.json", "cli/internal/projectcheck/data/projects.json", "cli/internal/cncfcheck/x_test.go",
		"cli/internal/localcollector/x.go", path.Join("cli", "internal", "onecommand", "x.go"), "docs/x.md",
	} {
		if l.gatePath(p) {
			t.Errorf("%s is a gate path", p)
		}
	}
}
