// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport

import (
	"strings"
	"testing"
)

// The repository of a lines entry is "owner/name". Each part begins with a
// letter or a digit and ends with a letter, a digit, an underscore or a hyphen:
// a part that is a dot or two, or that runs out into dots, is no GitHub name.
func TestValidRepositoryPartsAreNoDots(t *testing.T) {
	t.Parallel()
	for _, good := range []string{"o/a", "o/alpha", "kubernetes-sigs/metrics-server", "elastic/cloud-on-k8s", "o/a.b.c", "o/a_b-c", "a1/x2"} {
		if !ValidRepository(good) {
			t.Errorf("%q is refused, want admitted", good)
		}
	}
	for _, bad := range []string{".", "..", "o/.", "o/..", "./o", "../o", "o/a.", "o/a..", "a../b", "a./b", "o/.a", ".o/a", "o/"} {
		if ValidRepository(bad) {
			t.Errorf("%q is admitted, want refused", bad)
		}
	}
}

// A snapshot entry carries the same form and no other.
func TestLinesRepositoryMemberRefusesDots(t *testing.T) {
	t.Parallel()
	file := func(repo string) []byte {
		return []byte(`{"schema":"` + LinesSchema + `","capturedOn":"2026-12-10","projects":{"alpha":{"repository":"` + repo + `","lines":["1.0"]}}}`)
	}
	for _, good := range []string{"o/alpha", "elastic/cloud-on-k8s"} {
		if _, err := ParseLines(file(good)); err != nil {
			t.Errorf("%q: %v", good, err)
		}
	}
	for _, bad := range []string{"o/alpha.", "o./alpha", "o/.", "o/.."} {
		if _, err := ParseLines(file(bad)); err == nil || !strings.Contains(err.Error(), "repository") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
