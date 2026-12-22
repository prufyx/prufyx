// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport_test

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/releasenotes"
)

// The headline is in the README block, and the block check refuses a README
// whose headline was edited by hand.
func TestHeadlineHandEditRefused(t *testing.T) {
	read := func(path string) []byte {
		t.Helper()
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	inventory := []byte(`{"counts":{"cncfSourceRules":1,"cncfRuleProjects":1,"cncfSourceRulesWithdrawn":0,"communityProjectSourceRules":1,"communityProjectRuleProjects":1,"executableProjects":1,"selectedSourceProjects":1,"selectedSourceOnlyProjects":0}}`)
	r, err := coveragereport.Compute(coveragereport.Input{Pack: read("testdata/pack-cncf-2026-09-13.4-reduced.json"), Lines: read("testdata/lines-2026-10-08.json"), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	block, err := coveragereport.RenderREADMEBlock(r, inventory, now)
	if err != nil {
		t.Fatal(err)
	}
	const mark = "\nProjects with a row: "
	if !strings.Contains(block, mark) || !strings.Contains(block, " CNCF: ") || !strings.Contains(block, " Community: ") {
		t.Fatalf("no headline in the block:\n%s", block)
	}
	counts, err := coveragereport.ReadmeCountsJSON(r, inventory, block)
	if err != nil {
		t.Fatal(err)
	}
	readme := func(b string) []byte {
		return []byte(coveragereport.READMEBegin + "\n" + b + coveragereport.READMEEnd + "\n")
	}
	if _, err := releasenotes.LoadCounts(counts, readme(block)); err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(block, mark, mark+"9", 1)
	if _, err := releasenotes.LoadCounts(counts, readme(edited)); err == nil {
		t.Fatal("a hand-edited headline passed the block check")
	}
}
