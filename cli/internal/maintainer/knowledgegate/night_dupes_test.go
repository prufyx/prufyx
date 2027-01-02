// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

const nightC4 = "4444444444444444444444444444444444444444"

func nightWithExtras(t *testing.T, from, to []lineattest.Release) lineattest.LineAttestation {
	t.Helper()
	d := nightClone(t, nightRecord())
	d.Releases.From = append(d.Releases.From, from...)
	d.Releases.To = append(d.Releases.To, to...)
	for i, r := range append(append([]lineattest.Release{}, from...), to...) {
		d.Evidence.Sources = append(d.Evidence.Sources, nightExtraSource("crds-extra-"+string(rune('a'+i)), r.Commit))
	}
	return d
}

// An extra version that occurs twice, in one list or in both, is not one new
// release: the class refuses it.
func TestClassifyAttestationRefusesARepeatedExtraVersion(t *testing.T) {
	t.Parallel()
	for name, d := range map[string]lineattest.LineAttestation{
		"the same new version in both lists": nightWithExtras(t,
			[]lineattest.Release{{Version: "1.23.1", Commit: nightC3}},
			[]lineattest.Release{{Version: "1.23.1", Commit: nightC4}}),
		"two extras of one version in from": nightWithExtras(t,
			[]lineattest.Release{{Version: "1.22.1", Commit: nightC3}, {Version: "1.22.1", Commit: nightC4}}, nil),
		"two extras of one version in to": nightWithExtras(t,
			nil, []lineattest.Release{{Version: "1.23.1", Commit: nightC3}, {Version: "1.23.1", Commit: nightC4}}),
	} {
		t.Run(name, func(t *testing.T) {
			if class, _, _ := classifyAttestation(nightRecord(), d); class != "" {
				t.Fatalf("classed %q", class)
			}
		})
	}

	// A to extra that names a recorded from release is not greater than the
	// greatest recorded to release.
	d := nightWithExtras(t, nil, []lineattest.Release{{Version: "1.22.0", Commit: nightC3}})
	if class, _, _ := classifyAttestation(nightRecord(), d); class != "" {
		t.Fatalf("a to extra that names a recorded from release: %q", class)
	}
}

func TestClassifyAttestationStillAcceptsDistinctExtras(t *testing.T) {
	t.Parallel()
	for name, d := range map[string]lineattest.LineAttestation{
		"from only": nightWithExtras(t, []lineattest.Release{{Version: "1.22.1", Commit: nightC3}}, nil),
		"to only":   nightWithExtras(t, nil, []lineattest.Release{{Version: "1.23.1", Commit: nightC3}}),
		"both lists, other versions": nightWithExtras(t,
			[]lineattest.Release{{Version: "1.22.1", Commit: nightC3}},
			[]lineattest.Release{{Version: "1.23.1", Commit: nightC4}}),
		"two distinct extras in one list": nightWithExtras(t, nil,
			[]lineattest.Release{{Version: "1.23.1", Commit: nightC3}, {Version: "1.23.2", Commit: nightC4}}),
	} {
		t.Run(name, func(t *testing.T) {
			if class, _, differing := classifyAttestation(nightRecord(), d); class != nightNewerReleases {
				t.Fatalf("classed %q, differing %q", class, differing)
			}
		})
	}
}
