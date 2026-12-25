// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// The reviewed chart-source table is renewed by a pull request that a person
// checks: no gate re-derives it and no signature covers it. The knowledge
// gate keeps such a pull request out of automatic merging only because the
// table is not among the paths an automatically mergeable change may touch.
// This test stays outside the gate package on purpose, so a layout edit that
// adds the table also has to change a test that is not part of that edit.

const chartSourcesRepoPath = "cli/internal/chartidentity/data/chart-sources.json"

// unattendedRoutes names every layout entry that would let an automatically
// mergeable change carry rel: an AutoMergePaths entry that equals it or
// prefixes it, and a generated block of that file. It is deliberately wider
// than the gate's own rule (an entry without a trailing slash is a prefix
// here), so it can only fail earlier than the gate would merge.
func unattendedRoutes(autoMergePaths, blockPaths []string, rel string) []string {
	var out []string
	for _, entry := range autoMergePaths {
		if strings.HasPrefix(rel, entry) {
			out = append(out, "AutoMergePaths "+entry)
		}
	}
	for _, path := range blockPaths {
		if path == rel {
			out = append(out, "GeneratedBlocks "+path)
		}
	}
	return out
}

func TestChartSourceTableIsNeverAutoMerged(t *testing.T) {
	// The path under test is the table the binary embeds. A move or rename of
	// the table fails here instead of leaving the check on a dead path.
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", filepath.FromSlash(chartSourcesRepoPath)))
	if err != nil {
		t.Fatalf("the chart-source table is not at %s: %v", chartSourcesRepoPath, err)
	}
	onDisk, err := chartidentity.ParseSources(raw)
	if err != nil {
		t.Fatalf("ParseSources: %v", err)
	}
	embedded, _, err := chartidentity.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	diskBytes, err := onDisk.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	embeddedBytes, err := embedded.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(diskBytes, embeddedBytes) {
		t.Fatalf("%s is not the embedded chart-source table", chartSourcesRepoPath)
	}

	layout := knowledgegate.DefaultLayout()
	if len(layout.AutoMergePaths) == 0 || len(layout.Packs) == 0 {
		t.Fatal("the layout is empty; this test would pass without checking anything")
	}
	var blocks []string
	for _, b := range layout.GeneratedBlocks {
		blocks = append(blocks, b.Path)
	}
	// Positive control: a file the automation does merge is reported.
	if got := unattendedRoutes(layout.AutoMergePaths, blocks, layout.Packs[0].Path); len(got) == 0 {
		t.Fatalf("no route found for the rule pack %s; the check has lost its meaning", layout.Packs[0].Path)
	}
	if got := unattendedRoutes(layout.AutoMergePaths, blocks, chartSourcesRepoPath); len(got) != 0 {
		t.Fatalf("%s can be merged unattended through %q; it must join a signed statement or a gate re-derivation first", chartSourcesRepoPath, got)
	}
}

func TestUnattendedRoutesReportsEveryWayIn(t *testing.T) {
	const dir = "cli/internal/chartidentity/data/"
	for name, c := range map[string]struct {
		auto, blocks []string
		want         bool
	}{
		"exact path":             {auto: []string{chartSourcesRepoPath}, want: true},
		"its directory":          {auto: []string{dir}, want: true},
		"a parent directory":     {auto: []string{"cli/internal/"}, want: true},
		"directory, no slash":    {auto: []string{"cli/internal/chartidentity"}, want: true},
		"empty entry":            {auto: []string{""}, want: true},
		"a generated block":      {blocks: []string{chartSourcesRepoPath}, want: true},
		"a sibling file":         {auto: []string{dir + "chart-app-versions.json"}},
		"another directory":      {auto: []string{"cli/knowledge/approvals/"}, blocks: []string{"README.md"}},
		"a longer name":          {auto: []string{chartSourcesRepoPath + ".bak"}},
		"nothing auto-mergeable": {},
	} {
		if got := unattendedRoutes(c.auto, c.blocks, chartSourcesRepoPath); (len(got) != 0) != c.want {
			t.Errorf("%s: got %q, want a route: %v", name, got, c.want)
		}
	}
}
