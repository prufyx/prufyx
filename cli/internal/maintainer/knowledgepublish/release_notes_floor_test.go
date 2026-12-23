// SPDX-License-Identifier: AGPL-3.0-only

package knowledgepublish

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
)

// The target-set admission shared by prepare, finalize and the rotated package
// refuses a set that carries a release notes section under an index without
// the client floor, whatever the section holds; the check has no replaceable
// seam. The same set without the section is admitted.
func TestAdmitTargetSet_RefusesReleaseNotesWithoutFloor(t *testing.T) {
	index, projects := embeddedProjectTargets(t, "63")
	if _, ok := cncfcheck.ExternalIndexMinClient(index); ok {
		t.Fatal("the unpinned embedded index names a client floor; the test needs one without")
	}
	if _, err := admitTargetSet(index, projects); err != nil {
		t.Fatalf("the control set is refused: %v", err)
	}
	for name, section := range map[string]any{"unreadable": "unreadable", "empty list": []any{}, "a list": []any{map[string]any{}}} {
		var project map[string]any
		if err := json.Unmarshal(projects[0].Raw, &project); err != nil {
			t.Fatal(err)
		}
		pack, _ := project["pack"].(map[string]any)
		if pack == nil {
			t.Fatal("project target has no pack")
		}
		pack[cncfcheckNotesMember] = section
		carrier, err := json.Marshal(project)
		if err != nil {
			t.Fatal(err)
		}
		set := append([]Target(nil), projects...)
		set[0] = Target{Path: set[0].Path, Raw: carrier}
		if _, err := admitTargetSet(index, set); !errors.Is(err, ErrRejected) {
			t.Errorf("%s: a set with the section and no floor was admitted: %v", name, err)
		} else if !strings.Contains(err.Error(), "release notes") {
			t.Errorf("%s: refused by another check: %v", name, err)
		}
	}
}

const cncfcheckNotesMember = "releaseNotes"
