// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package scanconfig

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/communityidentity"
)

// Two spellings of one listed project, given two different versions, are
// refused in whichever order the two keys are read: the row spelled in lower
// case or in mixed case, the other spelling sorting before or after it, under
// `current` and under `target`. Equal versions stay accepted and are held once,
// under the row's spelling; the first version is never silently replaced.
// parseVersions is called itself, because Parse also refuses any two keys that
// differ only in case before it gets there (checked below).
func TestParseVersionsRefusesTwoSpellingsOfAListedProjectWithTwoVersions(t *testing.T) {
	for _, row := range []string{"kube/state-metrics", "Kube/State-Metrics"} {
		repository := "https://github.com/" + row
		list, err := communityidentity.NewList([]communityidentity.Identity{{
			Slug: "kube-state-metrics", Repository: repository, RepositoryID: 11, License: "Apache-2.0",
			LicenseSource: repository + "/blob/" + strings.Repeat("a", 40) + "/LICENSE",
		}})
		if err != nil {
			t.Fatal(err)
		}
		restore := communityidentity.Use(list)
		for _, other := range []string{"KUBE/STATE-METRICS", "Kube/state-metrics", "kube/state-metrics", "Kube/State-Metrics"} {
			if other == row {
				continue
			}
			for _, side := range []string{"current", "target"} {
				name := fmt.Sprintf("row %s, other %s, %s", row, other, side)
				if _, err := parseVersions(map[string]any{row: "2.10.0", other: "2.11.0"}, side); !errors.Is(err, ErrConfig) {
					t.Errorf("%s: two versions accepted: %v", name, err)
				}
				versions, err := parseVersions(map[string]any{row: "2.10.0", other: "2.10.0"}, side)
				if err != nil {
					t.Errorf("%s: equal versions refused: %v", name, err)
				} else if len(versions) != 1 || versions[row] != "2.10.0" {
					t.Errorf("%s: held %v, want one entry under the row's spelling", name, versions)
				}
				// A whole configuration never reaches that point with two
				// spellings: the keys that differ only in case are refused.
				text := head + side + ": {" + row + ": 2.10.0, " + other + ": 2.10.0}\n"
				if _, err := Parse([]byte(text)); !errors.Is(err, ErrConfig) {
					t.Errorf("%s: two spellings in a configuration accepted: %v", name, err)
				}
			}
		}
		// A name with a non-ASCII letter that folds onto an ASCII one is no
		// spelling of the row: it names no project.
		for _, name := range []string{"\u212a" + row[1:], row[:len(row)-1] + "\u017f"} {
			if _, err := Parse([]byte(head + "current: {" + name + ": 2.10.0}\n")); !errors.Is(err, ErrConfig) {
				t.Errorf("row %s: the name %q was accepted: %v", row, name, err)
			}
		}
		restore()
	}
}
