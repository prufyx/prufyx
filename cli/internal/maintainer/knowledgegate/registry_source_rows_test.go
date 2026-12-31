// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import "testing"

// A second source token for the rows of the repository authority file,
// `project-registry`. The token is typed here as a literal, not read from the
// code. Only the owner signs a row; the rule that holds the rows of the token
// is a guard against a mistake, not a boundary: an owner row may carry any other
// token and the rule never reads it.

const testRegistrySource = "project-registry"

func regRow(slug, repo string) authRow {
	r := rowOf(slug, repo)
	r.Source = testRegistrySource
	return r
}

func regRows(rows []authRow) []authRow {
	out := make([]authRow, len(rows))
	for i, r := range rows {
		out[i] = regRow(r.Slug, r.RepositoryURL[len("https://github.com/"):])
	}
	return out
}

func TestRegistryRowSignedByABotIsRefused(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{headAuth: authFile(regRow(f[0], "o/"+f[0]))}.mustFail(t, noBotGatePaths)
}

func TestRegistryRowsOwnerSignedAppend(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	t.Run("an append to an existing file", func(t *testing.T) {
		requirePass(t, botRowsCase{
			owner:    true,
			baseAuth: authFile(regRow("a-base", "o/a-base")),
			headAuth: sortedAuthFile(regRow("a-base", "o/a-base"), regRow(f[0], "o/"+f[0]), regRow(f[1], "o/"+f[1])),
		}.run(t))
	})
	t.Run("exactly the cap", func(t *testing.T) {
		requirePass(t, botRowsCase{owner: true, headAuth: authFile(regRows(manyRows(t, projectRegistryRowsCap))...)}.run(t))
	})
	t.Run("the cap counts new rows, not base rows", func(t *testing.T) {
		base := regRow("a-base", "o/a-base")
		rows := append([]authRow{base}, regRows(manyRows(t, projectRegistryRowsCap))...)
		requirePass(t, botRowsCase{owner: true, baseAuth: authFile(base), headAuth: sortedAuthFile(rows...)}.run(t))
	})
}

func TestRegistryRowsOwnerSignedOverTheCapIsRefused(t *testing.T) {
	t.Parallel()
	botRowsCase{
		owner:    true,
		headAuth: authFile(regRows(manyRows(t, projectRegistryRowsCap+1))...),
	}.mustFail(t, "a project-registry batch appends 21 rows, more than the cap of 20")
}

func TestRegistryRowNeverReplacesARow(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf(f[0], "o/old")),
		headAuth: authFile(regRow(f[0], "o/new")),
	}.mustFail(t, "a project-registry row may not replace the base row of "+f[0])
	// The same slug and the same repository under the new token is a replacement too.
	botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf(f[0], "o/"+f[0])),
		headAuth: authFile(regRow(f[0], "o/"+f[0])),
	}.mustFail(t, "a project-registry row may not replace the base row of "+f[0])
}

func TestRegistryRowRefusesARepositoryAnotherSlugNames(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	t.Run("a base row", func(t *testing.T) {
		botRowsCase{
			owner:    true,
			baseAuth: authFile(rowOf("a-base", "o/a-base")),
			headAuth: sortedAuthFile(rowOf("a-base", "o/a-base"), regRow(f[0], "o/a-base")),
		}.mustFail(t, "a project-registry row may not name the repository github.com/o/a-base")
	})
	t.Run("a bound entry of the base pin", func(t *testing.T) {
		botRowsCase{
			owner:        true,
			basePinBound: true,
			headPinBound: true,
			headAuth:     authFile(regRow(f[1], "o/"+f[0])),
		}.mustFail(t, "a project-registry row may not name the repository github.com/o/"+f[0])
	})
	t.Run("a project of the base landscape", func(t *testing.T) {
		botRowsCase{
			owner:         true,
			baseLandscape: []string{"lands"},
			headLandscape: []string{"lands"},
			headAuth:      authFile(regRow(f[0], "land/lands")),
		}.mustFail(t, "a project-registry row may not name the repository github.com/land/lands")
	})
	t.Run("the same repository in other letter case", func(t *testing.T) {
		botRowsCase{
			owner:    true,
			baseAuth: authFile(rowOf("a-base", "o/shared")),
			headAuth: sortedAuthFile(rowOf("a-base", "o/shared"), regRow(f[0], "O/Shared")),
		}.mustFail(t, "a project-registry row may not name the repository")
	})
	t.Run("another new row", func(t *testing.T) {
		botRowsCase{
			owner:    true,
			headAuth: authFile(regRow(f[0], "o/same"), regRow(f[1], "o/same")),
		}.mustFail(t, "named by more than one project-registry row")
	})
}

func TestRegistryRowKeepsTheRowScopeOfASlug(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	t.Run("a bound entry of the base pin", func(t *testing.T) {
		botRowsCase{
			owner:        true,
			basePinBound: true,
			headPinBound: true,
			headAuth:     authFile(regRow(f[0], "o/other")),
		}.mustFail(t, "a project-registry row: slug "+f[0]+" is bound in the base pin")
	})
	t.Run("not an entry of the base pin", func(t *testing.T) {
		botRowsCase{
			owner:    true,
			headAuth: authFile(regRow("zzz-not-pinned", "o/zzz")),
		}.mustFail(t, "a project-registry row: slug zzz-not-pinned is not an entry of the base pin")
	})
	t.Run("resolved by the base landscape", func(t *testing.T) {
		botRowsCase{
			owner:         true,
			baseLandscape: []string{f[0]},
			headLandscape: []string{f[0]},
			headAuth:      authFile(regRow(f[0], "o/"+f[0])),
		}.mustFail(t, "a project-registry row: slug "+f[0]+" is resolved by the base landscape")
	})
	t.Run("listed by the base landscape without one repository", func(t *testing.T) {
		botRowsCase{
			owner:         true,
			baseLandscape: []string{f[0], f[0]},
			headLandscape: []string{f[0], f[0]},
			headAuth:      authFile(regRow(f[0], "o/"+f[0])),
		}.mustFail(t, "a project-registry row: slug "+f[0]+" is listed in the base landscape")
	})
}

func TestRegistryBatchIsTheFileAlone(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		owner:       true,
		headAuth:    authFile(regRow(f[0], "o/"+f[0])),
		alsoChanged: ".github/workflows/ci.yml",
	}.mustFail(t, "a project-registry batch covers the repository authority file alone")
}

func TestRegistryBatchCarriesNoRowOfAnotherSource(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		owner:    true,
		headAuth: authFile(regRow(f[0], "o/"+f[0]), rowOf(f[1], "o/"+f[1])),
	}.mustFail(t, "a project-registry batch appends no row of another source")
}

func TestRegistryBatchOnlyAppends(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(rowOf("beta", "evil/beta"), regRow(f[0], "o/"+f[0])),
	}.mustFail(t, "a project-registry batch only appends: the base row of beta is changed or removed")
	botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf("beta", "o/beta")),
		headAuth: authFile(regRow(f[0], "o/"+f[0])),
	}.mustFail(t, "a project-registry batch only appends: the base row of beta is changed or removed")
}

func TestRegistryRowNeedsAValidBaseFile(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	botRowsCase{
		owner:    true,
		baseAuth: []byte("{}\n"),
		headAuth: authFile(regRow(f[0], "o/"+f[0])),
	}.mustFail(t, "the base authority file is not valid, so no project-registry row may be appended")
}

// The rule reads rows of its own token only: an owner row of any other token is
// held to nothing beyond the owner's signature, as before.
func TestOwnerRowsOfOtherTokensAreNotHeldToTheRegistryRule(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	other := rowOf(f[1], "o/a-base")
	other.Source = "hand-made"
	requirePass(t, botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf("a-base", "o/a-base")),
		headAuth: sortedAuthFile(rowOf("a-base", "o/a-base"), rowOf(f[0], "o/a-base"), other),
	}.run(t))
	requirePass(t, botRowsCase{
		owner:    true,
		baseAuth: authFile(rowOf(f[0], "o/old")),
		headAuth: authFile(rowOf(f[0], "o/new")),
	}.run(t))
}
