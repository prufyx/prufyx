package rangepropose

import (
	"strings"
	"testing"
)

// Tag spellings that are not final releases but are known: more pre-release
// labels, a dotted separator, build markers and a labelled namespaced tag. A
// line holding one is read as before; any other spelling still refuses.
func TestKnownNonFinalTagShapesDoNotRefuse(t *testing.T) {
	f := newFixture(t, standard())
	for _, name := range []string{"v1.5.2.rc", "v1.5.2-rc.1", "v1.5.2-pre.1", "v1.5.2-preview.0", "v1.5.2.preview1",
		"v1.5.2+git", "v1.5.2_plus_git", "chart/ghcr-1.5.2", "api/v1.5.2.rc"} {
		t.Run(strings.ReplaceAll(name, "/", " "), func(t *testing.T) {
			clone := f.bare()
			git(t, clone, "tag", name, f.commits["v1.5.1"])
			wantProposal(t, run(t, options(t, clone, standardRule(f))))
		})
	}
}

func TestBuildMarkersAreCountedAsEvidenceNotReleases(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	git(t, clone, "tag", "v1.5.2+git", f.commits["v1.5.1"])
	git(t, clone, "tag", "v1.5.3_plus_git", f.commits["v1.5.1"])
	p := wantProposal(t, run(t, options(t, clone, standardRule(f))))
	var markers int
	for _, ts := range p.Evaluated.TagSets {
		markers += ts.MarkerCount
		if ts.MarkerCount != 0 && ts.MarkerDigest == "" {
			t.Fatalf("marker count without digest: %s", marshal(t, ts))
		}
		if strings.HasSuffix(ts.HighestTag, "git") {
			t.Fatalf("a marker became a release: %s", ts.HighestTag)
		}
	}
	if markers != 2 {
		t.Fatalf("markers counted: %d in %s", markers, marshal(t, p.Evaluated.TagSets))
	}
}

func TestOtherNonFinalSpellingsStillRefuse(t *testing.T) {
	f := newFixture(t, standard())
	for _, name := range []string{"v1.5.2-foo", "v1.5.2+", "v1.5.2.x", "v1.5.2.1", "v1.5.2-rc.12345", "v1.5.2+git+git",
		"chart/ghcr-1.5.2/x", "v1.5.2-preview.1-hotfix", "v1.5.2_plus_"} {
		t.Run(strings.ReplaceAll(name, "/", " "), func(t *testing.T) {
			clone := f.bare()
			git(t, clone, "tag", name, f.commits["v1.5.1"])
			wantRefused(t, run(t, options(t, clone, standardRule(f))), CodeTagUnrecognised)
		})
	}
}
