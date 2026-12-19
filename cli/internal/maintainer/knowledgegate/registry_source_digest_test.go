// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// The digest definition of the docs (cli/docs/coverage-report.md): "sha256:" and
// the lower-case hex SHA-256 of the preimage; import-catalogue: the entry as
// compact JSON; project-registry: that entry, one line feed, the forty
// lower-case hex characters of the commit. The gate checks the form of the
// digest only, never the preimage, so the definition is pinned here by a helper.
func definedDigest(preimage string) string {
	sum := sha256.Sum256([]byte(preimage))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func TestSourceDigestDefinitionMatchesTheDocs(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	entry := `{"name":"alpha","repo":"o/alpha"}`
	commit := strings.Repeat("0123456789abcdef", 2) + "01234567"
	if len(commit) != 40 {
		t.Fatalf("commit is %d characters", len(commit))
	}
	cat := definedDigest(entry)
	reg := definedDigest(entry + "\n" + commit)
	if cat == reg || !authorityDigestRE.MatchString(cat) || !authorityDigestRE.MatchString(reg) {
		t.Fatalf("digests %s and %s are not two distinct well-formed digests", cat, reg)
	}
	a := rowOf(f[0], "o/"+f[0])
	a.SourceDigest = cat
	b := regRow(f[1], "o/"+f[1])
	b.SourceDigest = reg
	// A project-registry batch carries no row of another token, so each token
	// passes in a batch of its own.
	requirePass(t, botRowsCase{owner: true, headAuth: authFile(a)}.run(t))
	requirePass(t, botRowsCase{owner: true, headAuth: authFile(b)}.run(t))
}

func TestRowDigestOfTheWrongFormIsRefused(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	good := definedDigest("x")
	for name, d := range map[string]string{
		"upper-case hex": "sha256:" + strings.ToUpper(strings.TrimPrefix(good, "sha256:")),
		"no prefix":      strings.TrimPrefix(good, "sha256:"),
		"short":          good[:len(good)-1],
		"trailing line":  good + "\n",
	} {
		t.Run(name, func(t *testing.T) {
			r := regRow(f[0], "o/"+f[0])
			r.SourceDigest = d
			botRowsCase{owner: true, headAuth: authFile(r)}.mustFail(t, f[0]+": the source digest is not sha256:<64 hex>")
		})
	}
}

func TestRegistryRuleReadsAHeadFileThatDoesNotParse(t *testing.T) {
	t.Parallel()
	botRowsCase{
		owner:    true,
		headAuth: []byte(`{"rows": [{"source": "project-registry"` + "\n"),
	}.mustFail(t, "the head authority file is not valid, so no project-registry row can be judged")
}

// An oversize head file never reaches the rule: the loader of the files refuses
// it first, so the "unreadable" branch of the rule is a second guard.
func TestRegistryRuleHeadFileTooLargeIsRefusedByTheLoader(t *testing.T) {
	t.Parallel()
	r := botRowsCase{
		owner:    true,
		headAuth: []byte(strings.Repeat(" ", MaxFileBytes+1)),
	}.run(t)
	requireFail(t, r, "exceeds")
}

// A token of another case or with a space is no project-registry token: the
// rule never fires; the form check of the file (a lower-case token) refuses it.
func TestRegistryTokenOfAnotherFormIsNotTheToken(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	for _, tok := range []string{"Project-Registry", " project-registry", "project-registry "} {
		r := rowOf(f[0], "o/"+f[0])
		r.Source = tok
		requireFail(t, botRowsCase{owner: true, headAuth: authFile(r)}.run(t), f[0]+": the source is not a token")
	}
}
