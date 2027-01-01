// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// A patch release takes the source profile already reviewed for its line. The
// pin only names which digest the release must reproduce: the bytes are still
// read and compared at that commit.
func TestAntreaPatchReleasePins(t *testing.T) {
	repo := extract.RepoRef{Key: "github.com/antrea-io/antrea"}
	for _, tc := range []struct {
		name, commit, reviewed string
	}{
		{"v2.6.4", "736848a786eb9ee0145c44bd3e93133b019d8966", "08603530d80943f0b2f816a807c5242f633f0372"}, // as v2.6.3
		{"v2.7.1", "76366fea4e2ca975f0dc2bc20118017d4c29ddfc", "e59003c2c1b13a961ff58a6d7b8f1133049d0bf0"}, // as v2.7.0
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, want := antreaModePins[tc.commit], antreaModePins[tc.reviewed]; want == "" || got != want {
				t.Fatalf("pin %q, want the reviewed profile %q", got, want)
			}
			// Other bytes at the pinned commit stay refused.
			entries := []extract.TreeEntry{{Path: "multicluster/config", Mode: "040000", Type: "tree", SHA: tc.commit}}
			proof, err := readAntreaModes(nil, repo, tc.commit, entries)
			if proof != nil || err == nil || !strings.Contains(err.Error(), "differ from the reviewed source profile") {
				t.Fatalf("accepted an unreviewed source: %v, %v", proof, err)
			}
		})
	}
	// A release without a pin stays refused (v2.8.0).
	proof, err := readAntreaModes(nil, repo, "3dfc370ebc51f051fd7adbaddb6e047edab2aa3f", nil)
	if proof != nil || err == nil || !strings.Contains(err.Error(), "does not cover commit") {
		t.Fatalf("accepted an unpinned commit: %v, %v", proof, err)
	}
}
