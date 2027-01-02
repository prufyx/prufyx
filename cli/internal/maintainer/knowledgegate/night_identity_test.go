// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

func nightProfile(version, commit string) lineattest.InstallProfile {
	return lineattest.InstallProfile{Version: version, Commit: commit, ID: "default", Artifacts: []lineattest.InstallArtifact{}, Served: []string{}}
}

func nightExtraSource(id, commit string) constraintengine.SourceEvidence {
	return constraintengine.SourceEvidence{ID: id, URL: "https://example.test/blob/" + commit + "/a.yaml", Revision: commit, ContentDigest: "sha256:" + strings.Repeat("e", 64), StartLine: 1, EndLine: 9}
}

// A release extra in one list is told apart from a recorded release of the
// other list by its version, not only by its place in a list: the class is
// refused when an extra version equals any recorded version.
func TestClassifyAttestationRefusesAnExtraThatNamesARecordedRelease(t *testing.T) {
	t.Parallel()

	// The from list gains 1.23.0, the version of the recorded to release,
	// and the recorded to release gains an install profile: the profile
	// must not be hidden with the extra.
	withProfile := nightClone(t, nightRecord())
	withProfile.Releases.From = append(withProfile.Releases.From, lineattest.Release{Version: "1.23.0", Commit: nightC3})
	withProfile.Evidence.Sources = append(withProfile.Evidence.Sources, nightExtraSource("crds-extra", nightC3))
	withProfile.InstallProfiles = []lineattest.InstallProfile{nightProfile("1.23.0", nightC2)}
	if class, _, differing := classifyAttestation(nightRecord(), withProfile); class != "" || differing == "" {
		t.Fatalf("a hidden install profile: class %q, differing %q", class, differing)
	}

	// The same collision with nothing else changed is refused too.
	plain := nightClone(t, nightRecord())
	plain.Releases.From = append(plain.Releases.From, lineattest.Release{Version: "1.23.0", Commit: nightC3})
	plain.Evidence.Sources = append(plain.Evidence.Sources, nightExtraSource("crds-extra", nightC3))
	if class, _, _ := classifyAttestation(nightRecord(), plain); class != "" {
		t.Fatalf("an extra that names a recorded release: %q", class)
	}
}

// The install profile of a genuine extra in the from list goes with it.
func TestClassifyAttestationRemovesTheProfileOfAFromListExtra(t *testing.T) {
	t.Parallel()
	d := nightClone(t, nightRecord())
	d.Releases.From = append(d.Releases.From, lineattest.Release{Version: "1.22.1", Commit: nightC3})
	d.Evidence.Sources = append(d.Evidence.Sources, nightExtraSource("crds-extra", nightC3))
	d.InstallProfiles = []lineattest.InstallProfile{nightProfile("1.22.1", nightC3)}
	if class, text, _ := classifyAttestation(nightRecord(), d); class != nightNewerReleases || !strings.Contains(text, "1.22.1") {
		t.Fatalf("%q %q", class, text)
	}
}

// A recorded list with an entry that is not a final release is not judged:
// the order of such a version against the extras is not defined.
func TestClassifyAttestationRefusesARecordedNonFinalRelease(t *testing.T) {
	t.Parallel()
	for name, side := range map[string]string{"to": "to", "from": "from"} {
		t.Run(name, func(t *testing.T) {
			rec := nightClone(t, nightRecord())
			d := nightClone(t, nightRecord())
			if side == "to" {
				rec.Releases.To = []lineattest.Release{{Version: "1.23.0-rc.1", Commit: nightC2}}
				d.Releases.To = []lineattest.Release{{Version: "1.23.0-rc.1", Commit: nightC2}, {Version: "1.23.1", Commit: nightC3}}
			} else {
				rec.Releases.From = []lineattest.Release{{Version: "1.22.0-rc.1", Commit: nightC1}}
				d.Releases.From = []lineattest.Release{{Version: "1.22.0-rc.1", Commit: nightC1}, {Version: "1.22.1", Commit: nightC3}}
			}
			d.Evidence.Sources = append(d.Evidence.Sources, nightExtraSource("crds-extra", nightC3))
			if class, _, _ := classifyAttestation(rec, d); class != "" {
				t.Fatalf("a recorded prerelease with a valid extra: %q", class)
			}
		})
	}
}
