// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// The tag names and commits below are the upstream ones of the two cited
// repositories (git ls-remote, 2026-12-25). Tags and commits marked
// "invented", the file contents and the pinned lines are synthetic. Each
// refusal has a control that differs only in the tag shape and renews, so the
// refusal cannot come from the fixture being unusable.

const (
	shapeESOAppCommit  = "9d17906e8e4c5532ffe513f72273df03b7b07bc6" // v2.12.0
	shapeOtel1750      = "82f1d69f0bf3eadc2ebf2fb7eb80a4ba83b88712" // 0.175.0
	shapeInventedPatch = "5555555555555555555555555555555555555555" // invented

	shapeESORepo  = "external-secrets/external-secrets"
	shapeOtelRepo = "open-telemetry/opentelemetry-helm-charts"

	shapeESOPath  = "deploy/charts/external-secrets/README.md"
	shapeOtelPath = "charts/opentelemetry-collector/README.md"
)

type shapeTag struct{ name, commit string }

// renewShape renews the one fixture row of chart against a repository that
// publishes exactly tags as releases. Every commit serves the same bytes, so
// only the tag shape decides. It returns the row and whether the table bytes
// are unchanged.
func renewShape(t *testing.T, chart, sourceID, repo, path string, tags []shapeTag, lines PinnedLines, truncated bool) (ChartSourceResult, bool) {
	t.Helper()
	body := []byte(strings.Repeat("cited line\n", 30))
	table := chartTableWithDigests(t, map[string]string{sourceID: sourcecorpus.SHA(body)}, func(tab *chartidentity.SourceTable) {
		for _, r := range tab.Records {
			if r.Chart == chart {
				tab.Records = []chartidentity.SourceRecord{r}
				return
			}
		}
		t.Fatalf("fixture has no row for chart %q", chart)
	})

	api := newChartAPI()
	listing := RefListing{Tags: map[string]TagRef{}, Heads: map[string]string{}}
	var releases []map[string]any
	for i, tag := range tags {
		releases = append(releases, map[string]any{"id": len(tags) - i, "tag_name": tag.name, "draft": false})
		serveTag(api, repo, tag.name, tag.commit)
		listing.Tags[tag.name] = TagRef{Object: tag.commit, Commit: tag.commit}
	}
	raw, err := json.Marshal(releases)
	if err != nil {
		t.Fatal(err)
	}
	serveReleases(api, repo, string(raw))
	if truncated {
		// Every page the scan reads is full: the list never ends within it.
		for page := 1; page <= maxReleasePages; page++ {
			full := append([]map[string]any(nil), releases...)
			for i := len(full); i < releasePageSize; i++ {
				full = append(full, map[string]any{"tag_name": fmt.Sprintf("other-chart-%d.0.%d", page, i)})
			}
			pageRaw, err := json.Marshal(full[:releasePageSize])
			if err != nil {
				t.Fatal(err)
			}
			serveStatus(api, fmt.Sprintf("/repos/%s/releases?per_page=%d&page=%d", repo, releasePageSize, page), 200, string(pageRaw))
		}
	}

	owner, name, _ := strings.Cut(repo, "/")
	blobs := fakeBlobFetcher{}
	for _, tag := range tags {
		blobs[blobPath(owner, name, tag.commit, path)] = okBlob(body)
	}
	refs := chartTestRefs{listings: map[string]RefListing{repo: listing}}
	next, wl, err := RenewChartSources(context.Background(), "chart-sources.json", table, lines, withGitRefs{APIFetcher: api, refs: refs}, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
	if err != nil {
		t.Fatalf("RenewChartSources: %v", err)
	}
	return findChartRow(t, wl, chart), bytes.Equal(next, table)
}

func requireNotRenewed(t *testing.T, row ChartSourceResult, unchanged bool, reason, detail string) {
	t.Helper()
	if row.Renewed || !unchanged {
		t.Fatalf("the row must not renew: %+v", row)
	}
	if row.Reason != reason || !strings.Contains(row.Detail, detail) {
		t.Fatalf("expected %s (%q), got %+v", reason, detail, row)
	}
}

func requireRenewedTo(t *testing.T, row ChartSourceResult, unchanged bool, commit string) {
	t.Helper()
	if !row.Renewed || unchanged || len(row.Sources) != 1 || row.Sources[0].NewCommit != commit {
		t.Fatalf("control must renew to %s: %+v", commit, row)
	}
}

// external-secrets cites the commit of the chart tag helm-chart-2.12.0; the
// application tag v2.12.0 of the same numeric line is another commit.
func TestRenewChartSourcesRealShapeExternalSecrets(t *testing.T) {
	lines := PinnedLines{"external-secrets": {"2.12"}}
	chartTag := shapeTag{"helm-chart-2.12.0", chartPinESO}
	appTag := shapeTag{"v2.12.0", shapeESOAppCommit}
	renew := func(t *testing.T, tags ...shapeTag) (ChartSourceResult, bool) {
		return renewShape(t, "external-secrets", "external-secrets-chart-readme", shapeESORepo, shapeESOPath, tags, lines, false)
	}

	t.Run("the upstream tags", func(t *testing.T) {
		row, unchanged := renew(t, appTag, chartTag)
		requireNotRenewed(t, row, unchanged, ChartReasonReleaseLineUnresolved, "more than one tag prefix")
	})
	t.Run("a later chart patch beside the app tag", func(t *testing.T) {
		row, unchanged := renew(t, shapeTag{"helm-chart-2.12.1", shapeInventedPatch}, appTag, chartTag)
		requireNotRenewed(t, row, unchanged, ChartReasonReleaseLineUnresolved, "more than one tag prefix")
	})
	t.Run("control: chart tags only", func(t *testing.T) {
		row, unchanged := renew(t, shapeTag{"helm-chart-2.12.1", shapeInventedPatch}, chartTag)
		requireRenewedTo(t, row, unchanged, shapeInventedPatch)
	})
}

// The collector chart is cited at its own chart version, 0.175.1, while the
// pinned lines of the project are application lines that end earlier.
func TestRenewChartSourcesRealShapeCollectorChart(t *testing.T) {
	appLines := PinnedLines{"opentelemetry": {"0.163", "0.164"}}
	chartLine := PinnedLines{"opentelemetry": {"0.175"}}
	upstream := []shapeTag{
		{"opentelemetry-collector-0.175.1", chartPinOtel},
		{"opentelemetry-collector-0.175.0", shapeOtel1750},
	}
	later := append([]shapeTag{{"opentelemetry-collector-0.175.2", shapeInventedPatch}}, upstream...)
	renew := func(t *testing.T, tags []shapeTag, lines PinnedLines, truncated bool) (ChartSourceResult, bool) {
		return renewShape(t, "opentelemetry-collector", "opentelemetry-collector-chart-readme", shapeOtelRepo, shapeOtelPath, tags, lines, truncated)
	}

	t.Run("the upstream tags against the project lines", func(t *testing.T) {
		row, unchanged := renew(t, upstream, appLines, false)
		requireNotRenewed(t, row, unchanged, ChartReasonReleaseLineUnresolved, "no published release tag on a pinned release line")
	})
	t.Run("a later chart patch outside the project lines", func(t *testing.T) {
		row, unchanged := renew(t, later, appLines, false)
		requireNotRenewed(t, row, unchanged, ChartReasonReleaseLineUnresolved, "no published release tag on a pinned release line")
	})
	t.Run("more releases than the scan covers", func(t *testing.T) {
		row, unchanged := renew(t, later, chartLine, true)
		requireNotRenewed(t, row, unchanged, ChartReasonReleaseLineUnresolved, "more releases than the line scan covers")
	})
	t.Run("no later patch even on the chart line", func(t *testing.T) {
		row, unchanged := renew(t, upstream, chartLine, false)
		requireNotRenewed(t, row, unchanged, ChartReasonNoNewerCommit, "no newer commit")
	})
	t.Run("control: later patch on a pinned line", func(t *testing.T) {
		row, unchanged := renew(t, later, chartLine, false)
		requireRenewedTo(t, row, unchanged, shapeInventedPatch)
	})
}
