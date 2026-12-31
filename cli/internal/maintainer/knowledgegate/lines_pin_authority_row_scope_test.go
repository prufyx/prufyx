// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"strings"
	"testing"
)

// The row scope reads the base pin and the base landscape alone: what only the
// head holds or drops changes nothing, the owner's signature included.
func TestRegistryRowScopeReadsTheBaseAlone(t *testing.T) {
	t.Parallel()
	f := botFreeSlugs(t)
	t.Run("the head drops the landscape row", func(t *testing.T) {
		t.Parallel()
		botRowsCase{
			owner:         true,
			baseLandscape: []string{f[1]},
			headAuth:      authFile(regRow(f[1], "o/"+f[1])),
		}.mustFail(t, "a project-registry row: slug "+f[1]+" is resolved by the base landscape")
	})
	t.Run("only the head pin holds the entry", func(t *testing.T) {
		t.Parallel()
		botRowsCase{
			owner:        true,
			baseUnpinned: f[1],
			headAuth:     authFile(regRow(f[1], "o/"+f[1])),
		}.mustFail(t, "a project-registry row: slug "+f[1]+" is not an entry of the base pin")
	})
}

// The pass line of a gate-paths approval says the owner approved.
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
