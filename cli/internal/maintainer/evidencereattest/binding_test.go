// SPDX-License-Identifier: AGPL-3.0-only

package evidencereattest

import (
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
)

func TestPrepareRefusesUnboundLatestResolution(t *testing.T) {
	for _, schema := range []string{evidencerepin.SchemaV1, evidencerepin.Schema} {
		for name, mutate := range map[string]func(*evidencerepin.Worklist){
			"error status":       func(w *evidencerepin.Worklist) { w.Repos[0].Status = "PENDING_ERROR" },
			"rate limit":         func(w *evidencerepin.Worklist) { w.Repos[0].Status = "PENDING_RATE_LIMITED" },
			"unknown status":     func(w *evidencerepin.Worklist) { w.Repos[0].Status = "unexpected" },
			"ambiguous latest":   func(w *evidencerepin.Worklist) { w.Repos[0].Status = "PENDING_AMBIGUOUS_LATEST" },
			"different commit":   func(w *evidencerepin.Worklist) { w.Repos[0].CurrentCommit = strings.Repeat("d", 40) },
			"different tag":      func(w *evidencerepin.Worklist) { w.Repos[0].CurrentTag = "v1.2.4" },
			"legacy missing tag": func(w *evidencerepin.Worklist) { w.Citations[0].BaselineTag = "" },
			"future time":        func(w *evidencerepin.Worklist) { w.Repos[0].ResolvedAt = rfc3339(baseNow.Add(time.Hour)) },
			"invalid time":       func(w *evidencerepin.Worklist) { w.Repos[0].ResolvedAt = "invalid" },
		} {
			t.Run(schema+"/"+name, func(t *testing.T) {
				const packPath = "/p/rules.json"
				wl, pack := buildWorklistAndPack(t, packPath, baseNow, []ruleSpec{freshSpec("rule-a", "proj-a", baseNow)})
				wl.Schema = schema
				mutate(&wl)
				assertOnlyExclusion(t, prepareSingle(t, wl, pack, packPath), "rule-a", reasonStaleBaseline)
			})
		}
	}
}
