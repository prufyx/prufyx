// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// seenEntries is how many component options were seen refused.
const seenEntries = 134

// TestSeenEntriesAreComplete: every row marked seen holds the message word for
// word, the accepting and refusing releases around its own release, the date
// and an upstream source.
func TestSeenEntriesAreComplete(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	total, once := 0, map[string]bool{}
	for _, row := range rows {
		if row.Carrier == "feature-gate" {
			continue // removed_gates_test.go
		}
		for _, s := range row.Seen {
			total++
			id := s.Component + " --" + s.Name
			if once[id] {
				t.Errorf("%s: seen twice", id)
			}
			once[id] = true
			if !s.complete(row) || s.Message == "" || !strings.HasSuffix(strings.TrimSuffix(s.Message, `"`), "unknown flag: --"+s.Name) {
				t.Errorf("%s: incomplete: %+v (release %s)", id, s, row.Release)
			}
			release := "1." + strconv.FormatUint(row.minor, 10)
			title, fix, seen := scanreport.RemovedFlagText(s.Component, s.Name, release, s.Accepted, s.Refused, s.Date, s.Message, row.Source)
			for _, text := range []string{title, fix, seen} {
				if len(text) > scanreport.MaxText {
					t.Errorf("%s: %d bytes: %s", id, len(text), text)
				}
			}
		}
	}
	if total != seenEntries {
		t.Errorf("%d entries, want %d", total, seenEntries)
	}
}

// TestIncompleteSeenEntryNeverBlocks: an entry that lacks any part, or that
// disagrees with its row, is not used.
func TestIncompleteSeenEntryNeverBlocks(t *testing.T) {
	t.Parallel()
	good := seenRefusal{Component: "kubelet", Name: "x", Message: "unknown flag: --x", Accepted: "1.23.17", Refused: "1.24.0", Date: "2026-12-24"}
	row := removedRow{Carrier: "flag", Components: []string{"kubelet"}, Names: []string{"x"}, Source: "https://kubernetes.io/docs/", Release: "1.24", minor: 24}
	row.Seen = []seenRefusal{good}
	if row.seenFor("kubelet", "x") == nil {
		t.Fatal("the complete entry is not used")
	}
	for name, change := range map[string]func(*seenRefusal, *removedRow){
		"no message":            func(s *seenRefusal, _ *removedRow) { s.Message = "" },
		"message of another":    func(s *seenRefusal, _ *removedRow) { s.Message = "unknown flag: --y" },
		"no accepting release":  func(s *seenRefusal, _ *removedRow) { s.Accepted = "" },
		"no refusing release":   func(s *seenRefusal, _ *removedRow) { s.Refused = "" },
		"a line, not a release": func(s *seenRefusal, _ *removedRow) { s.Refused = "1.24" },
		"no date":               func(s *seenRefusal, _ *removedRow) { s.Date = "" },
		"gone before the row":   func(s *seenRefusal, _ *removedRow) { s.Accepted, s.Refused = "1.22.0", "1.23.0" },
		"refused after the row": func(s *seenRefusal, _ *removedRow) { s.Refused = "1.25.0" },
		"accepted on the row":   func(s *seenRefusal, _ *removedRow) { s.Accepted = "1.24.0" },
		"another component":     func(s *seenRefusal, _ *removedRow) { s.Component = "kube-proxy" },
		"no source":             func(_ *seenRefusal, r *removedRow) { r.Source = "" },
		"not a flag row":        func(_ *seenRefusal, r *removedRow) { r.Carrier = "flag-value" },
	} {
		s, r := good, row
		change(&s, &r)
		r.Seen = []seenRefusal{s}
		if r.seenFor(s.Component, s.Name) != nil {
			t.Errorf("%s: used", name)
		}
	}
}

// TestEverySeenEntryBlocks: each entry, given to its component on its command
// line, blocks the step over its release, and no step below it.
func TestEverySeenEntryBlocks(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Carrier == "feature-gate" {
			continue // removed_gates_test.go
		}
		for _, s := range row.Seen {
			release := "1." + strconv.FormatUint(row.minor, 10)
			before := "1." + strconv.FormatUint(row.minor-1, 10)
			t.Run(fmt.Sprintf("%s/%s/%s", release, s.Component, s.Name), func(t *testing.T) {
				t.Parallel()
				image := "registry.k8s.io/" + s.Component + ":v" + s.Accepted
				_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, image, s.Component, "--"+s.Name+"=x")})
				result := mustScan(t, nil, kubernetesPair(paths, s.Accepted, release+".0")...)
				found := removedFindings(result.Report)
				if result.Exit != scanreport.ExitBlocked || len(found) != 1 || !strings.Contains(found[0].Computed, s.Message) {
					t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
				}
				below := mustScan(t, nil, kubernetesPair(paths, before+".0", before+".99")...)
				if found := removedFindings(below.Report); len(found) != 0 {
					t.Errorf("below the release: %+v", found)
				}
			})
		}
	}
}
