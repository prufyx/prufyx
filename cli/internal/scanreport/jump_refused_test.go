// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"strings"
	"testing"
)

// The sentence of a refused step survives a partial change-list explanation.
func TestJumpLinesKeepRefusalInPartialScope(t *testing.T) {
	const sentence = "The direct step is not allowed."
	for _, status := range []string{JumpHopUndecided, JumpHopAttention, JumpHopBlocked} {
		hop := JumpHop{Index: 1, From: "1.0.0", To: "1.1.0", Status: status, ObjectSetDigest: "d", Entries: []string{"e"}, RuleIDs: []string{"r"}}
		j := NewJump([]JumpHop{hop}, "d", nil, nil)
		j.Scope = ChangeListPartialScope
		j.Refuse(sentence)
		lines := JumpLines("x", "1.0.0", "1.1.0", j)
		if got := strings.Count(strings.Join(lines, "\n"), sentence); got != 1 {
			t.Errorf("%s: sentence printed %d times: %q", status, got, lines)
		}
		if !strings.Contains(lines[0], "partial listed-entry explanation") {
			t.Errorf("%s: first line %q", status, lines[0])
		}
	}
}
