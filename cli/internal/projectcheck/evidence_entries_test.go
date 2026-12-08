// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"fmt"
	"sort"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

// TestEmbeddedKnowledgeEntriesMatchAge: the entries carry exactly the end
// dates EmbeddedKnowledgeAge reports, each with a rule id and an origin.
func TestEmbeddedKnowledgeEntriesMatchAge(t *testing.T) {
	entries, err := EmbeddedKnowledgeEntries()
	if err != nil {
		t.Fatal(err)
	}
	sources, err := EmbeddedKnowledgeAge()
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, s := range sources {
		for _, end := range s.Expiries {
			want = append(want, end.Format(time.RFC3339))
		}
	}
	for _, e := range entries {
		got = append(got, e.ValidUntil.Format(time.RFC3339))
		if e.Kind != knowledgeage.KindProjectRule || e.ID == "" {
			t.Fatalf("entry %+v", e)
		}
		switch e.Origin {
		case knowledgeage.OriginMechanical, knowledgeage.OriginReviewed, knowledgeage.OriginUnknown:
		default:
			t.Fatalf("origin %q", e.Origin)
		}
	}
	sort.Strings(want)
	sort.Strings(got)
	if len(got) == 0 || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("entries hold %d end dates, the age %d, or they differ", len(got), len(want))
	}
}
