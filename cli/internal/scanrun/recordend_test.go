// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

type guardKnowledge struct {
	Knowledge
	sources []knowledgeage.Source
	err     error
}

func (k guardKnowledge) Store() *StoreInfo                         { return nil }
func (k guardKnowledge) GuardEnds() ([]knowledgeage.Source, error) { return k.sources, k.err }

// A --now in the past gets a gap, so no PASS, when a record that keeps an end
// has ended since, and when the ends cannot be read.
func TestScanPinnedNowGuard(t *testing.T) {
	wall := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	past := wall.AddDate(0, -1, 0)
	ended := []knowledgeage.Source{{ID: "records", Expiries: []time.Time{wall.AddDate(0, 0, -1)}}}
	current := []knowledgeage.Source{{ID: "records", Expiries: []time.Time{wall.AddDate(0, 0, 1)}}}
	for _, test := range []struct {
		name      string
		knowledge guardKnowledge
		pinned    time.Time
		key       scanreport.GapKey
	}{
		{"ended since", guardKnowledge{sources: ended}, past, scanreport.GapPinnedNowStale},
		{"unreadable", guardKnowledge{err: errors.New("x")}, past, scanreport.GapPinnedNowUnreadable},
		{"current", guardKnowledge{sources: current}, past, ""},
		{"unreadable at the real time", guardKnowledge{err: errors.New("x")}, wall, ""},
		{"unreadable without --now", guardKnowledge{err: errors.New("x")}, time.Time{}, ""},
	} {
		warning, gap := pinnedNowExpiry(test.knowledge, test.pinned, wall)
		if test.key == "" {
			if gap != nil || warning != "" {
				t.Errorf("%s: %q %+v", test.name, warning, gap)
			}
			continue
		}
		if gap == nil || warning == "" || gap.Reason != scanreport.ReasonEvidenceExpired {
			t.Errorf("%s: %q %+v", test.name, warning, gap)
			continue
		}
		want := scanreport.NewGap("knowledge", nil, test.key, test.pinned.Format(time.RFC3339), wall.Format("2006-01-02"), 1)
		if test.key == scanreport.GapPinnedNowUnreadable {
			want = scanreport.NewGap("knowledge", nil, test.key, test.pinned.Format(time.RFC3339))
		}
		if gap.Detail != want.Detail {
			t.Errorf("%s: %q, want %q", test.name, gap.Detail, want.Detail)
		}
	}
}

// The embedded knowledge's guard ends hold the chart and image tables too.
func TestEmbeddedGuardEndsIncludeIdentityTables(t *testing.T) {
	embedded, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	sources, err := embedded.GuardEnds()
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, source := range sources {
		found[source.ID] += len(source.Expiries)
	}
	for _, id := range []string{"embedded", "embedded-chart-identity", "embedded-image-identity"} {
		if found[id] == 0 {
			t.Errorf("no ends for %s: %v", id, found)
		}
	}
}
