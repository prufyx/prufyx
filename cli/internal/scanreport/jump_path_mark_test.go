// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"strings"
	"testing"
)

// A hop row that says PASS in a jump that rests on custom-resource versions
// alone says so too; other rows, and unmarked jumps, do not.
func TestJumpHopRowsSayThePathIsNotChecked(t *testing.T) {
	t.Parallel()
	hops := []JumpHop{
		{Index: 1, From: "1.0.0", To: "1.1", Status: JumpHopPass},
		{Index: 2, From: "1.1", To: "1.2.0", Status: JumpHopUndecided},
	}
	for _, marked := range []bool{true, false} {
		scope := JumpScope
		if marked {
			scope = MarkPathNotChecked(scope)
		}
		lines := JumpLines("kubemod", "1.0.0", "1.2.0", Jump{Status: JumpUnknown, Scope: scope, Hops: hops})
		var rows []string
		for _, line := range lines {
			if strings.HasPrefix(line, "  hop ") {
				rows = append(rows, line)
			}
		}
		if len(rows) != 2 {
			t.Fatalf("rows %q", rows)
		}
		if got := strings.HasSuffix(rows[0], "; "+PathNotChecked); got != marked {
			t.Errorf("marked %v: PASS row %q", marked, rows[0])
		}
		if strings.Contains(rows[1], PathNotChecked) {
			t.Errorf("marked %v: undecided row %q", marked, rows[1])
		}
	}
}
