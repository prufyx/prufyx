// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

// The bot gatePaths approval of the repository authority file: valid only when
// the head APPENDS rows (every base row byte-identical, each new slug an unbound
// entry of the base pin that the base landscape does not list, a source from the
// code-pinned list, a repository that no base row, no bound base entry and no
// project of the base landscape names, at most botAuthorityRowsCap new rows).
// Every other change of the file needs the owner key.

// botRowsCase is one change of the authority file, signed by a bot key.
type botRowsCase struct {
	// baseAuth and headAuth are the files of the trees (nil: no file).
	baseAuth, headAuth []byte
	// basePinBound and headPinBound bind the first free entry of the pin the
	// trees hold (see botFreeSlugs) to a repository in the base or the head tree.
	basePinBound, headPinBound bool
	// baseLandscape and headLandscape are slugs given a row in the landscape of
	// the base or the head tree (a slug twice: listed twice).
	baseLandscape, headLandscape []string
	// wrongKind signs with the key of the rule kinds instead of the gatePaths key.
	wrongKind bool
	// owner signs with the owner key (identity obOwner) instead of a bot key.
	owner bool
	// alsoChanged is another file changed in the head before the approval is
	// signed, so the approval binds it as well.
	alsoChanged string
	// afterSign edits the head after the approval was written.
	afterSign func(t *testing.T, l *botLab)
}

// trees writes the case's base and head.
func (c botRowsCase) trees(t *testing.T) *botLab {
	t.Helper()
	l := newBotLab(t)
	l.base, l.head = trees(t)
	addBotFreeEntries(t, l.base)
	addBotFreeEntries(t, l.head)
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
	addLandscapeRows(t, l.base, c.baseLandscape...)
	addLandscapeRows(t, l.head, c.headLandscape...)
	if c.basePinBound {
		bindFirstPinEntry(t, l.base)
	}
	if c.headPinBound {
		bindFirstPinEntry(t, l.head)
	}
	return l
}

func (c botRowsCase) run(t *testing.T) *Report {
	t.Helper()
	l := c.trees(t)
	l.pin()
	subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	identity, signer := botG, l.gate
	if c.wrongKind {
		identity, signer = botA, l.bot
	}
	if c.owner {
		identity, signer = obOwner, l.owner
	}
	rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
		Decision: "approve", Identity: identity, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
	if c.owner {
		l.approve(l.head, signer, rec)
	} else {
		l.both(l.head, signer, rec)
	}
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

// aloneRefusal is what a bot approval of a change of the authority file and the
// landscape meets: the landscape is a gate file of its own.
const aloneRefusal = "covers the repository authority file alone"

// ruleWithHeadLandscapeChanged is for a case whose landscape differs between
// base and head: the gate refuses the two files before the row rule, so the
// rule is asked directly what it makes of the same trees. An empty want means
// the rule accepts the rows.
func (c botRowsCase) ruleWithHeadLandscapeChanged(t *testing.T, want string) {
	t.Helper()
	c.mustFail(t, aloneRefusal)
	l := c.trees(t)
	_, err := botAuthorityRowsRule(l.base, l.head)
	switch {
	case want == "" && err != nil:
		t.Fatalf("the row rule refused: %v", err)
	case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
		t.Fatalf("the row rule said %v, want %q", err, want)
	}
}

// botFreeCount is the number of free entries the lab writes into its trees: the
// cap tests need one more than the cap, two more are kept for the tests that
// bind one and name another.
const botFreeCount = botAuthorityRowsCap + 2

// botFreeSlugs are the slugs of the entries the lab writes into both of its
// trees (see addBotFreeEntries): carry no repository and are not listed by the
// landscape, so a bot row may name them. They are typed here and written by the
// lab, never taken from the shipped pin, so the number the cap tests need does
// not depend on how many shipped entries are unbound at the time (the re-pin
// binds some of them). They sort ascending and between "a-base" and "zzz-base".
func botFreeSlugs(t *testing.T) []string {
	t.Helper()
	free := make([]string, botFreeCount)
	for i := range free {
		free[i] = fmt.Sprintf("free-pin-%03d", i)
	}
	return free
}

// addBotFreeEntries writes the free entries into the tree's pin, each a copy of
// the first shipped entry without its repository, and fails if the tree's pin
// or landscape already names one of them.
func addBotFreeEntries(t *testing.T, tr Tree) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Projects []struct {
			Slug string `json:"slug"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, p := range doc.Projects {
		listed[p.Slug] = true
	}
	f := readPin(t, tr)
	var shipped []string
	for s := range f.Projects {
		shipped = append(shipped, s)
	}
	if len(shipped) == 0 {
		t.Fatal("the pin of the test trees holds no project")
	}
	sort.Strings(shipped)
	entry := f.Projects[shipped[0]]
	entry.Repository = ""
	for _, s := range botFreeSlugs(t) {
		if _, held := f.Projects[s]; held || listed[s] {
			t.Fatalf("the free slug %s is already an entry of the pin or a row of the landscape of the test tree", s)
		}
		f.Projects[s] = entry
	}
	writePin(t, tr, f)
	// The entries move the numbers the generated blocks (the README's) are made
	// of: the blocks are regenerated in the tree, so the gate meets them as the
	// pin leaves them, in the base and in the head alike.
	for _, g := range DefaultLayout().GeneratedBlocks {
		want, err := g.Want(tr, tr, defaultOnboardingLayout())
		if err != nil {
			t.Fatalf("regenerate %s: %v", g.Path, err)
		}
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(g.Path)), want)
	}
}

// addLandscapeRows gives each slug a row in the tree's landscape (a slug twice
// gives two rows).
func addLandscapeRows(t *testing.T, tr Tree, slugs ...string) {
	t.Helper()
	if len(slugs) == 0 {
		return
	}
	path := filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(doc["projects"], &rows); err != nil {
		t.Fatal(err)
	}
	for _, s := range slugs {
		row, err := json.Marshal(map[string]string{"slug": s, "name": s, "repositoryURL": "https://github.com/land/" + s, "cncfStage": "sandbox"})
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	if doc["projects"], err = json.Marshal(rows); err != nil {
		t.Fatal(err)
	}
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, append(out, '\n'))
}

// bindFirstPinEntry binds the first free entry of the tree's pin to a repository.
func bindFirstPinEntry(t *testing.T, tr Tree) {
	t.Helper()
	f := readPin(t, tr)
	first := botFreeSlugs(t)[0]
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

// manyRows are n rows for the first n free pin entries, each its own repository.
func manyRows(t *testing.T, n int) []authRow {
	t.Helper()
	rows := make([]authRow, 0, n)
	for _, s := range botFreeSlugs(t)[:n] {
		rows = append(rows, rowOf(s, "o/"+s))
	}
	return rows
}

// fillerRows are n base rows for slugs the pin does not hold.
func fillerRows(n int) []authRow {
	rows := make([]authRow, 0, n)
	for i := 0; i < n; i++ {
		rows = append(rows, rowOf(fmt.Sprintf("p%03d", i), fmt.Sprintf("o/p%03d", i)))
	}
	return rows
}

func TestBotRowsCapIsNamed(t *testing.T) {
	t.Parallel()
	if botAuthorityRowsCap != 20 {
		t.Fatalf("the per-change row cap is %d, the documentation states 20", botAuthorityRowsCap)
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
		f := botFreeSlugs(t)
		requirePass(t, botRowsCase{
			baseAuth: authFile(rowOf("beta", "o/beta")),
			headAuth: sortedAuthFile(rowOf("beta", "o/beta"), rowOf(f[0], "o/"+f[0]), rowOf(f[1], "o/"+f[1])),
		}.run(t))
	})
	t.Run("a row sorted between two base rows", func(t *testing.T) {
		f := botFreeSlugs(t)
		if f[0] <= "a-base" || f[0] >= "zzz-base" {
			t.Fatalf("the free slug %s does not sort between the base rows", f[0])
		}
		requirePass(t, botRowsCase{
			baseAuth: authFile(rowOf("a-base", "o/a-base"), rowOf("zzz-base", "o/zzz-base")),
			headAuth: authFile(rowOf("a-base", "o/a-base"), rowOf(f[0], "o/"+f[0]), rowOf("zzz-base", "o/zzz-base")),
		}.run(t))
	})
	t.Run("a first file from no base file", func(t *testing.T) {
		f := botFreeSlugs(t)
		requirePass(t, botRowsCase{headAuth: authFile(rowOf(f[0], "o/"+f[0]))}.run(t))
	})
	t.Run("a row for an unbound pin entry", func(t *testing.T) {
		f := botFreeSlugs(t)
		requirePass(t, botRowsCase{
			basePinBound: true,
			headPinBound: true,
			baseAuth:     authFile(rowOf("a-base", "o/a-base")),
			headAuth:     sortedAuthFile(rowOf("a-base", "o/a-base"), rowOf(f[1], "p/"+f[1])),
		}.run(t))
	})
	t.Run("exactly the cap", func(t *testing.T) {
		requirePass(t, botRowsCase{headAuth: authFile(manyRows(t, botAuthorityRowsCap)...)}.run(t))
	})
	t.Run("the cap counts new rows, not base rows", func(t *testing.T) {
		f := botFreeSlugs(t)
		base := fillerRows(botAuthorityRowsCap + 5)
		head := append(append([]authRow{}, base...), rowOf(f[0], "o/"+f[0]))
		requirePass(t, botRowsCase{baseAuth: sortedAuthFile(base...), headAuth: sortedAuthFile(head...)}.run(t))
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
	s := botFreeSlugs(t)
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
	s := botFreeSlugs(t)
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

// A new row names no repository that the base landscape resolves for another
// slug: that repository is a project's already, and only the owner may point a
// second project at it. The base landscape alone decides; the head's is never
// read.
func TestBotRowsRefusesARepositoryTheBaseLandscapeResolvesForAnotherSlug(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	// addLandscapeRows gives beta the repository land/beta.
	botRowsCase{
		baseLandscape: []string{"beta"},
		headLandscape: []string{"beta"},
		headAuth:      authFile(rowOf(f[1], "land/beta")),
	}.mustFail(t, "is already named by the base landscape row of beta")
	// The landscape row exists in the base alone and the head drops it.
	botRowsCase{
		baseLandscape: []string{"beta"},
		headAuth:      authFile(rowOf(f[1], "land/beta")),
	}.ruleWithHeadLandscapeChanged(t, "is already named by the base landscape row of beta")
	// The other spelling of the same repository (case): the code compares keys.
	botRowsCase{
		baseLandscape: []string{"beta"},
		headLandscape: []string{"beta"},
		headAuth:      authFile(rowOf(f[1], "Land/Beta")),
	}.mustFail(t, "is already named by the base landscape row of beta")
	// A repository no slug of the base landscape resolves to is free to name.
	// (The whole gate refuses trees with an added landscape row by its CNCF
	// check, so only the row rule's verdict is read.)
	r := botRowsCase{
		baseLandscape: []string{"beta"},
		headLandscape: []string{"beta"},
		headAuth:      authFile(rowOf(f[1], "land/gamma")),
	}.run(t)
	if c, ok := check(r, checkGatePaths); !ok || !c.OK {
		t.Fatalf("the row rule refused a free repository: %+v", c)
	}
}

func TestBotRowsRefusesOverTheCap(t *testing.T) {
	t.Parallel()
	botRowsCase{headAuth: authFile(manyRows(t, botAuthorityRowsCap+1)...)}.mustFail(t, "more than")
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
		"https://github.com/o/delta.",
		"https://github.com/o./delta",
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
	f := botFreeSlugs(t)
	botRowsCase{headAuth: authFile(rowOf(f[0], "o/"+f[0])), wrongKind: true}.mustFail(t, checkGatePaths)
}

func TestBotRowsFileChangedWithACoreGateFileAfterSigning(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		headAuth: authFile(rowOf(f[0], "o/"+f[0])),
		afterSign: func(t *testing.T, l *botLab) {
			writeFile(t, filepath.Join(l.head.Root, ".github/workflows/ci.yml"), []byte("name: added after signing\n"))
		},
	}.mustFail(t, "authority file alone")
}

func TestBotRowsFileSignedTogetherWithACoreGateFile(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		headAuth:    authFile(rowOf(f[0], "o/"+f[0])),
		alsoChanged: ".github/workflows/ci.yml",
	}.mustFail(t, "authority file alone")
}

func TestBotRowsFileSignedTogetherWithTheOtherAllowListedFile(t *testing.T) {
	t.Parallel()
	// Both files are bot-signable alone; one bot approval does not cover both.
	f := botFreeSlugs(t)
	botRowsCase{
		headAuth:    authFile(rowOf(f[0], "o/"+f[0])),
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
	r := runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
	requirePass(t, r)
	if d := gatePathsDetail(t, r); !strings.Contains(d, "bot approval verified") || strings.Contains(d, "owner approval verified") {
		t.Fatalf("a bot approval of the sub-projects file is not worded as the bot's: %s", d)
	}
}
