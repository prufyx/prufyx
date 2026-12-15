// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The bot gatePaths approval of the repository authority file: valid only when
// the head APPENDS rows (every base row byte-identical, each new slug without a
// base row and without a bound base pin entry, at most botAuthorityRowsCap new
// rows). Every other change of the file needs the owner key.

// botRowsCase is one change of the authority file, signed by a bot key.
type botRowsCase struct {
	// baseAuth and headAuth are the files of the trees (nil: no file).
	baseAuth, headAuth []byte
	// basePinBound and headPinBound bind the first entry of the pin the trees
	// hold (see pinSlugs) to a repository in the base or the head tree.
	basePinBound, headPinBound bool
	// wrongKind signs with the key of the rule kinds instead of the gatePaths key.
	wrongKind bool
	// alsoChanged is another file changed in the head before the approval is
	// signed, so the approval binds it as well.
	alsoChanged string
	// afterSign edits the head after the approval was written.
	afterSign func(t *testing.T, l *botLab)
}

func (c botRowsCase) run(t *testing.T) *Report {
	t.Helper()
	l := newBotLab(t)
	l.base, l.head = trees(t)
	if c.baseAuth != nil {
		writeFile(t, filepath.Join(l.base.Root, filepath.FromSlash(authPath)), c.baseAuth)
	}
	if c.headAuth != nil {
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(authPath)), c.headAuth)
	}
	if c.alsoChanged != "" {
		writeFile(t, filepath.Join(l.base.Root, filepath.FromSlash(c.alsoChanged)), []byte("old\n"))
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(c.alsoChanged)), []byte("new\n"))
	}
	if c.basePinBound {
		bindFirstPinEntry(t, l.base)
	}
	if c.headPinBound {
		bindFirstPinEntry(t, l.head)
	}
	l.pin()
	subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	identity, signer := botG, l.gate
	if c.wrongKind {
		identity, signer = botA, l.bot
	}
	rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
		Decision: "approve", Identity: identity, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
	l.both(l.head, signer, rec)
	if c.afterSign != nil {
		c.afterSign(t, l)
	}
	return runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
}

func (c botRowsCase) mustFail(t *testing.T, want string) {
	t.Helper()
	r := c.run(t)
	requireGatePathFail(t, r)
	requireFail(t, r, want)
}

// pinSlugs are the slugs of the pin the test trees start from, ascending.
func pinSlugs(t *testing.T) []string {
	t.Helper()
	f := readPin(t, copyKnowledge(t))
	slugs := make([]string, 0, len(f.Projects))
	for s := range f.Projects {
		slugs = append(slugs, s)
	}
	sort.Strings(slugs)
	if len(slugs) < 2 {
		t.Fatal("the pin of the test trees holds fewer than two projects")
	}
	return slugs
}

// bindFirstPinEntry binds the first entry of the tree's pin to a repository.
func bindFirstPinEntry(t *testing.T, tr Tree) {
	t.Helper()
	f := readPin(t, tr)
	first := pinSlugs(t)[0]
	p := f.Projects[first]
	p.Repository = "o/" + first
	f.Projects[first] = p
	writePin(t, tr, f)
}

// sortedAuthFile is authFile of rows put in ascending slug order.
func sortedAuthFile(rows ...authRow) []byte {
	sort.Slice(rows, func(i, j int) bool { return rows[i].Slug < rows[j].Slug })
	return authFile(rows...)
}

func manyRows(n int) []authRow {
	rows := make([]authRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, rowOf(fmt.Sprintf("p%03d", i), fmt.Sprintf("o/p%03d", i)))
	}
	return rows
}

func TestBotRowsCapIsNamed(t *testing.T) {
	t.Parallel()
	if botAuthorityRowsCap != 20 {
		t.Fatalf("the per-change row cap is %d, the design states 20", botAuthorityRowsCap)
	}
}

func TestBotMayAppendAuthorityRows(t *testing.T) {
	t.Parallel()
	t.Run("the file is on the bot allow-list", func(t *testing.T) {
		if !botGatePathAllowed(authPath) {
			t.Fatal("the authority file is not bot-signable")
		}
		if !botGatePathAllowed("cli/internal/cncfcheck/data/cncf-subprojects.json") {
			t.Fatal("the sub-projects file left the allow-list")
		}
	})
	t.Run("rows appended to an existing file", func(t *testing.T) {
		requirePass(t, botRowsCase{
			baseAuth: authFile(rowOf("beta", "o/beta")),
			headAuth: authFile(rowOf("beta", "o/beta"), rowOf("delta", "o/delta"), rowOf("zeta", "o/zeta")),
		}.run(t))
	})
	t.Run("a row sorted between two base rows", func(t *testing.T) {
		requirePass(t, botRowsCase{
			baseAuth: authFile(rowOf("beta", "o/beta"), rowOf("zeta", "o/zeta")),
			headAuth: authFile(rowOf("beta", "o/beta"), rowOf("delta", "o/delta"), rowOf("zeta", "o/zeta")),
		}.run(t))
	})
	t.Run("a first file from no base file", func(t *testing.T) {
		requirePass(t, botRowsCase{headAuth: authFile(rowOf("delta", "o/delta"))}.run(t))
	})
	t.Run("a row for an unbound pin entry", func(t *testing.T) {
		s := pinSlugs(t)
		requirePass(t, botRowsCase{
			basePinBound: true,
			headPinBound: true,
			baseAuth:     authFile(rowOf("a-base", "o/a-base")),
			headAuth:     sortedAuthFile(rowOf("a-base", "o/a-base"), rowOf(s[1], "p/"+s[1])),
		}.run(t))
	})
	t.Run("exactly the cap", func(t *testing.T) {
		requirePass(t, botRowsCase{headAuth: authFile(manyRows(botAuthorityRowsCap)...)}.run(t))
	})
	t.Run("the cap counts new rows, not base rows", func(t *testing.T) {
		base := manyRows(botAuthorityRowsCap + 5)
		head := append(append([]authRow{}, base...), rowOf("q-extra", "o/q-extra"))
		requirePass(t, botRowsCase{baseAuth: authFile(base...), headAuth: authFile(head...)}.run(t))
	})
}

func TestBotRowsRefusesReplacedRow(t *testing.T) {
	t.Parallel()
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(rowOf("beta", "evil/beta"), rowOf("delta", "o/delta")),
	}.mustFail(t, "replaced by the change")
}

func TestBotRowsRefusesChangedProvenanceOfARow(t *testing.T) {
	t.Parallel()
	changed := rowOf("beta", "o/beta")
	changed.Source = "another-source"
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(changed, rowOf("delta", "o/delta")),
	}.mustFail(t, "replaced by the change")
}

func TestBotRowsRefusesRemovedRow(t *testing.T) {
	t.Parallel()
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta"), rowOf("gamma", "o/gamma")),
		headAuth: authFile(rowOf("gamma", "o/gamma"), rowOf("zeta", "o/zeta")),
	}.mustFail(t, "removed by the change")
}

func TestBotRowsRefusesDeletedFile(t *testing.T) {
	t.Parallel()
	botRowsCase{baseAuth: authFile(rowOf("beta", "o/beta"))}.mustFail(t, "removed by the change")
}

func TestBotRowsRefusesRowForSlugWithBaseRow(t *testing.T) {
	t.Parallel()
	// The head repeats the slug of a base row with another repository next to
	// the base row: the file is not strictly valid.
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(rowOf("beta", "o/beta"), rowOf("beta", "evil/beta")),
	}.mustFail(t, "listed more than once")
}

func TestBotRowsRefusesRowForSlugWithBoundPinEntry(t *testing.T) {
	t.Parallel()
	s := pinSlugs(t)
	botRowsCase{
		basePinBound: true,
		headPinBound: true,
		baseAuth:     authFile(rowOf("a-base", "o/a-base")),
		headAuth:     sortedAuthFile(rowOf("a-base", "o/a-base"), rowOf(s[0], "evil/"+s[0])),
	}.mustFail(t, "bound in the base pin")
}

func TestBotRowsHeadOnlyForgedBaseIsIgnored(t *testing.T) {
	t.Parallel()
	// The head pin drops the binding in the same change: the base pin decides.
	s := pinSlugs(t)
	botRowsCase{
		basePinBound: true,
		headAuth:     authFile(rowOf(s[0], "evil/"+s[0])),
	}.mustFail(t, "bound in the base pin")
	// The head file restates a base row it does not hold byte for byte.
	restated := rowOf("beta", "o/beta")
	restated.SourceDigest = "sha256:" + strings.Repeat("b", 64)
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(restated),
	}.mustFail(t, "replaced by the change")
}

func TestBotRowsRefusesOverTheCap(t *testing.T) {
	t.Parallel()
	botRowsCase{headAuth: authFile(manyRows(botAuthorityRowsCap + 1)...)}.mustFail(t, "more than")
}

func TestBotRowsRefusesNonCanonicalFile(t *testing.T) {
	t.Parallel()
	canon := string(authFile(rowOf("beta", "o/beta"), rowOf("delta", "o/delta")))
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: []byte(strings.ReplaceAll(canon, "  ", "    ")),
	}.mustFail(t, "not in canonical form")
}

func TestBotRowsRefusesDuplicateSlug(t *testing.T) {
	t.Parallel()
	botRowsCase{
		headAuth: authFile(rowOf("delta", "o/delta"), rowOf("delta", "p/delta")),
	}.mustFail(t, "listed more than once")
}

func TestBotRowsRefusesUnsortedRows(t *testing.T) {
	t.Parallel()
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(rowOf("delta", "o/delta"), rowOf("beta", "o/beta")),
	}.mustFail(t, "ascending order")
}

func TestBotRowsRefusesNotOnePlainGitHubURL(t *testing.T) {
	t.Parallel()
	for _, url := range []string{
		"https://github.com/o",
		"https://gitlab.com/o/delta",
		"https://github.com/o/delta.git",
		"https://github.com/o/delta/tree/main",
	} {
		botRowsCase{headAuth: authFile(authRowOf("delta", url))}.mustFail(t, "plain GitHub repository URL")
	}
}

func TestBotRowsRefusesInvalidBaseFile(t *testing.T) {
	t.Parallel()
	botRowsCase{
		baseAuth: []byte("{}\n"),
		headAuth: authFile(rowOf("delta", "o/delta")),
	}.mustFail(t, "base authority file")
}

func TestBotRowsRefusesChangeThatAppendsNoRow(t *testing.T) {
	t.Parallel()
	botRowsCase{headAuth: authFile()}.mustFail(t, "appends no row")
}

func TestBotRowsApprovalOfTheWrongKind(t *testing.T) {
	t.Parallel()
	// A clean append, signed by the key of the rule kinds.
	botRowsCase{headAuth: authFile(rowOf("delta", "o/delta")), wrongKind: true}.mustFail(t, checkGatePaths)
}

func TestBotRowsFileChangedWithACoreGateFileAfterSigning(t *testing.T) {
	t.Parallel()
	botRowsCase{
		headAuth: authFile(rowOf("delta", "o/delta")),
		afterSign: func(t *testing.T, l *botLab) {
			writeFile(t, filepath.Join(l.head.Root, ".github/workflows/ci.yml"), []byte("name: added after signing\n"))
		},
	}.mustFail(t, "allow-listed data files only")
}

func TestBotRowsFileSignedTogetherWithACoreGateFile(t *testing.T) {
	t.Parallel()
	botRowsCase{
		headAuth:    authFile(rowOf("delta", "o/delta")),
		alsoChanged: ".github/workflows/ci.yml",
	}.mustFail(t, "allow-listed data files only")
}

func TestBotRowsFileSignedTogetherWithTheOtherAllowListedFile(t *testing.T) {
	t.Parallel()
	// Both files are bot-signable alone; one bot approval does not cover both.
	botRowsCase{
		headAuth:    authFile(rowOf("delta", "o/delta")),
		alsoChanged: "cli/internal/cncfcheck/data/cncf-subprojects.json",
	}.mustFail(t, "authority file alone")
}

func TestBotRowsOwnerApprovalStillCoversEveryChangeOfTheFile(t *testing.T) {
	t.Parallel()
	f := newGatePathFixture(t, authPath)
	f.write(t, f.base, string(authFile(rowOf("beta", "o/beta"))))
	f.write(t, f.head, string(authFile(rowOf("beta", "evil/beta"))))
	f.sign(t, "pr-42")
	requirePass(t, f.run(t, "pr-42"))
}

func TestBotSubprojectsRouteIsUnchanged(t *testing.T) {
	t.Parallel()
	// The data file of the existing route is admitted as before, whatever the
	// change of its content; the row rule never reads it.
	const dataFile = "cli/internal/cncfcheck/data/cncf-subprojects.json"
	l := newBotLab(t)
	f := newGatePathFixture(t, dataFile)
	l.base, l.head = f.base, f.head
	l.pin()
	subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
		Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
	l.both(l.head, l.gate, rec)
	requirePass(t, runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true}))
}
