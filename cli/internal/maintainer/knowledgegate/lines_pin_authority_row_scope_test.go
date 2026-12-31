// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"strings"
	"testing"
)

// The scope of a bot row. A bot approval of the authority file appends a row only
// for a slug that is an UNBOUND entry of the BASE pin and that the BASE landscape
// does not list, with a source from the list pinned in code and a repository no
// base row and no bound base entry names. Every other row is the owner's. Each
// refusal below has its own text; each acceptance path has its negative.

func TestBotRowsScopeAcceptsAnUnboundEntryTheLandscapeDoesNotResolve(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	// The positive control of the cases below: only what each case changes differs.
	requirePass(t, botRowsCase{headAuth: authFile(rowOf(f[1], "o/"+f[1]))}.run(t))
	// A landscape row that only the head holds changes nothing for the row rule,
	// which reads the base landscape alone. The gate refuses the change all the
	// same: the landscape file is a gate file and no bot's.
	c := botRowsCase{
		headLandscape: []string{f[1]},
		headAuth:      authFile(rowOf(f[1], "o/"+f[1])),
	}
	l := c.trees(t)
	if _, err := botAuthorityRowsRule(l.base, l.head); err != nil {
		t.Fatalf("the row rule refused a row the base landscape does not list: %v", err)
	}
	c.mustFail(t, "allow-listed data files only, not "+pinLandscapePath)
}

func TestBotRowsScopeRefusesASlugTheBaseLandscapeResolves(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		baseLandscape: []string{f[1]},
		headLandscape: []string{f[1]},
		headAuth:      authFile(rowOf(f[1], "evil/"+f[1])),
	}.mustFail(t, "is resolved by the base landscape")
	// The head's pin and landscape are never consulted: the landscape row exists
	// in the base alone and the head drops it.
	botRowsCase{
		baseLandscape: []string{f[1]},
		headAuth:      authFile(rowOf(f[1], "evil/"+f[1])),
	}.mustFailRule(t, "is resolved by the base landscape")
}

func TestBotRowsScopeRefusesASlugTheBaseLandscapeListsWithoutOneRepository(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	// Listed twice: the landscape names no one repository for it, but it speaks
	// about the project, so a bot row may not.
	// The landscape is the same on both sides: the gate itself reports the rule.
	botRowsCase{
		baseLandscape: []string{f[1], f[1]},
		headLandscape: []string{f[1], f[1]},
		headAuth:      authFile(rowOf(f[1], "evil/"+f[1])),
	}.mustFail(t, "is listed in the base landscape without one GitHub repository")
	botRowsCase{
		baseLandscape: []string{f[1], f[1]},
		headAuth:      authFile(rowOf(f[1], "evil/"+f[1])),
	}.mustFailRule(t, "is listed in the base landscape without one GitHub repository")
}

func TestBotRowsScopeRefusesASlugTheBasePinDoesNotHold(t *testing.T) {
	t.Parallel()
	// Nothing in the pin of the trees is called like this: a row placed in advance.
	botRowsCase{headAuth: authFile(rowOf("not-in-the-pin", "o/not-in-the-pin"))}.mustFail(t, "is not an entry of the base pin")
	// A row written under a repository's own name, where the project goes by
	// another slug, names no entry of the pin either.
	botRowsCase{headAuth: authFile(rowOf("cloud-on-k8s", "elastic/cloud-on-k8s"))}.mustFail(t, "is not an entry of the base pin")
}

func TestBotRowsScopeRefusesAnEntryOnlyTheHeadPinHolds(t *testing.T) {
	t.Parallel()
	// The head pin holds an entry the base pin does not: head-only data admits nothing.
	f := botFreeSlugs(t)
	botRowsCase{
		headAuth: authFile(rowOf(f[1], "o/"+f[1])),
		afterSign: func(t *testing.T, l *botLab) {
			base := readPin(t, l.base)
			delete(base.Projects, f[1])
			writePin(t, l.base, base)
		},
	}.mustFail(t, "is not an entry of the base pin")
}

// The list of source tokens a bot row may carry is pinned in code: a token
// outside it is refused, whatever it spells, and the one token of the list is
// accepted.
func TestBotRowsScopeRefusesASourceNotOnTheCodePinnedList(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	for _, source := range []string{"unknown-source", "intake-request", "owner", "x"} {
		row := rowOf(f[1], "o/"+f[1])
		row.Source = source
		botRowsCase{headAuth: authFile(row)}.mustFail(t, "is not on the list of sources a bot row may carry")
	}
	// The one token of the list (testRowSource) is accepted.
	requirePass(t, botRowsCase{headAuth: authFile(rowOf(f[1], "o/"+f[1]))}.run(t))
}

func TestBotRowsRepositoryRefusesARepositoryABaseRowNames(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	// The other spelling of the same repository (case): the code compares keys.
	botRowsCase{
		baseAuth: authFile(rowOf("beta", "o/shared")),
		headAuth: sortedAuthFile(rowOf("beta", "o/shared"), rowOf(f[1], "O/Shared")),
	}.mustFail(t, "is already named by the base row of")
}

func TestBotRowsRepositoryRefusesARepositoryABoundBasePinEntryNames(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	// The base pin binds f[0] to o/<f[0]>; a new row for another slug names it.
	botRowsCase{
		basePinBound: true,
		headPinBound: true,
		headAuth:     authFile(rowOf(f[1], "O/"+f[0])),
	}.mustFail(t, "is already named by the bound base pin entry of")
}

func TestBotRowsRepositoryRefusesTwoNewRowsOnOneRepository(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		headAuth: sortedAuthFile(rowOf(f[0], "o/same"), rowOf(f[1], "O/Same")),
	}.mustFail(t, "is named by more than one new row")
}

func TestBotRowsRepositoryTwoNewRowsOnTwoRepositoriesPass(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	requirePass(t, botRowsCase{
		headAuth: sortedAuthFile(rowOf(f[0], "o/one"), rowOf(f[1], "o/two")),
	}.run(t))
}

// The pass line of a gate-paths approval says who approved. A bot-signed
// approval of the authority file is no "owner approval", and names each appended
// slug with its repository, so an admission leaves a trace in the gate output.
func TestBotRowsPassLineSaysBotAndNamesTheAppendedRows(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	r := botRowsCase{
		headAuth: sortedAuthFile(rowOf(f[0], "o/"+f[0]), rowOf(f[1], "p/"+f[1])),
	}.run(t)
	requirePass(t, r)
	detail := gatePathsDetail(t, r)
	if strings.Contains(detail, "owner approval verified") {
		t.Fatalf("a bot approval is worded as the owner's: %s", detail)
	}
	if !strings.Contains(detail, "bot approval verified") {
		t.Fatalf("the pass line does not say it was a bot approval: %s", detail)
	}
	for slug, repo := range map[string]string{f[0]: "o/" + f[0], f[1]: "p/" + f[1]} {
		if want := slug + " (https://github.com/" + repo + ")"; !strings.Contains(detail, want) {
			t.Fatalf("the pass line does not name the appended row %q: %s", want, detail)
		}
	}
}

func TestOwnerApprovalPassLineStaysTheOwners(t *testing.T) {
	t.Parallel()
	f := newGatePathFixture(t, authPath)
	f.write(t, f.base, string(authFile(rowOf("beta", "o/beta"))))
	f.write(t, f.head, string(authFile(rowOf("beta", "evil/beta"))))
	f.sign(t, "pr-42")
	r := f.run(t, "pr-42")
	requirePass(t, r)
	detail := gatePathsDetail(t, r)
	if !strings.Contains(detail, "owner approval verified") || strings.Contains(detail, "bot approval") {
		t.Fatalf("an owner approval is not worded as the owner's: %s", detail)
	}
}

func gatePathsDetail(t *testing.T, r *Report) string {
	t.Helper()
	for _, c := range r.Checks {
		if c.Name == checkGatePaths {
			return c.Detail
		}
	}
	t.Fatal("the report has no gate-paths check")
	return ""
}
