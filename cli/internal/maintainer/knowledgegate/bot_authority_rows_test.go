// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// Every change of the repository authority file needs the owner key: a bot
// signature of one is refused, whatever the change.

// botRowsCase is one change of the authority file, signed by the gate-paths bot
// key or by the owner.
type botRowsCase struct {
	// baseAuth and headAuth are the files of the trees (nil: no file).
	baseAuth, headAuth []byte
	// basePinBound and headPinBound bind the first free entry of the pin the
	// trees hold (see botFreeSlugs) to a repository in the base or the head tree.
	basePinBound, headPinBound bool
	// baseLandscape and headLandscape are slugs given a row in the landscape of
	// the base or the head tree (a slug twice: listed twice).
	baseLandscape, headLandscape []string
	// owner signs with the owner key (identity obOwner) instead of a bot key.
	owner bool
	// alsoChanged is another file changed in the head before the approval is
	// signed, so the approval binds it as well.
	alsoChanged string
	// baseUnpinned is a free entry taken out of the base tree's pin.
	baseUnpinned string
}

// trees writes the base and head of the case.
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
	if c.baseUnpinned != "" {
		f := readPin(t, l.base)
		delete(f.Projects, c.baseUnpinned)
		writePin(t, l.base, f)
	}
	l.pin()
	return l
}

func (c botRowsCase) run(t *testing.T) *Report {
	t.Helper()
	l := c.trees(t)
	subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	identity, signer := botG, l.gate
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
	return runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
}

func (c botRowsCase) mustFail(t *testing.T, want string) {
	t.Helper()
	r := c.run(t)
	requireGatePathFail(t, r)
	requireFail(t, r, want)
}

// botFreeCount is the number of free entries the lab writes into its trees: the
// cap tests need one more than the cap, two more are kept for the tests that
// bind one and name another.
const botFreeCount = projectRegistryRowsCap + 2

// botFreeSlugs are the slugs of the entries the lab writes into both of its
// trees (see addBotFreeEntries): carry no repository and are not listed by the
// landscape, so a row may name them. They are typed here and written by the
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

func TestRegistryRowsCapIsNamed(t *testing.T) {
	t.Parallel()
	if projectRegistryRowsCap != 20 {
		t.Fatalf("the per-change row cap is %d, the documentation states 20", projectRegistryRowsCap)
	}
}

// Appending, replacing, removing a row and deleting the file: no bot signature
// covers any of them (appending: TestBotSignsNoGateFile).
func TestBotRowsRefusesEveryOtherChange(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]botRowsCase{
		"replaced row": {baseAuth: authFile(rowOf("beta", "o/beta")), headAuth: authFile(rowOf("beta", "evil/beta"))},
		"removed row": {
			baseAuth: authFile(rowOf("beta", "o/beta"), rowOf("gamma", "o/gamma")),
			headAuth: authFile(rowOf("gamma", "o/gamma")),
		},
		"deleted file": {baseAuth: authFile(rowOf("beta", "o/beta"))},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c.mustFail(t, noBotGatePaths)
		})
	}
}

func TestBotRowsOwnerApprovalStillCoversEveryChangeOfTheFile(t *testing.T) {
	t.Parallel()
	f := newGatePathFixture(t, authPath)
	f.write(t, f.base, string(authFile(rowOf("beta", "o/beta"))))
	f.write(t, f.head, string(authFile(rowOf("beta", "evil/beta"))))
	f.sign(t, "pr-42")
	requirePass(t, f.run(t, "pr-42"))
}
