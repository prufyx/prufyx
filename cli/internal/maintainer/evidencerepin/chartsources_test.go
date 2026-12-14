// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/extract/helmvalues"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

const (
	chartPinCertManager = "922a06aa49ee4bb802db268ef72a174af70edd32"
	chartPinIstio       = "190ae921b848ec010b8be4457533837ed8fce258"
	chartPinESO         = "b426d3970e01ddda11b7e9ff242fe48b1e57d764"
	chartPinKeda        = "8b3a8837a62fa9e726f01b95990de3ec9a19a8f2"
	chartPinMetalLB     = "791dfcc63ced7a6b3e869131eae75e645150fff0"
	chartPinOtel        = "50a037d3be20ccdd781355dd4a7096a6976a2153"

	chartNewCommitCertManager = "1111111111111111111111111111111111111111"
	chartNewCommitIstio       = "2222222222222222222222222222222222222222"
)

func chartTestNow() func() time.Time {
	return func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }
}

func readChartFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{"testdata", "chartsources"}, parts...)...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return raw
}

func chartTableWithDigests(t *testing.T, digests map[string]string, mut func(*chartidentity.SourceTable)) []byte {
	t.Helper()
	table, err := chartidentity.ParseSources(readChartFixture(t, "chart-sources.json"))
	if err != nil {
		t.Fatalf("parse fixture chart-sources.json: %v", err)
	}
	for i := range table.Records {
		for j := range table.Records[i].Evidence.Sources {
			if d, ok := digests[table.Records[i].Evidence.Sources[j].ID]; ok {
				table.Records[i].Evidence.Sources[j].ContentDigest = d
			}
		}
	}
	if mut != nil {
		mut(table)
	}
	raw, err := table.Marshal()
	if err != nil {
		t.Fatalf("marshal fixture chart-sources: %v", err)
	}
	return raw
}

func apiResp(status int, body string) struct {
	body   []byte
	status int
} {
	return struct {
		body   []byte
		status int
	}{body: []byte(body), status: status}
}

type chartTestRefs struct {
	listings map[string]RefListing
	errs     map[string]error
}

func (r chartTestRefs) GitRefs(_ context.Context, owner, repo string) (RefListing, error) {
	key := owner + "/" + repo
	if err, ok := r.errs[key]; ok {
		return RefListing{}, err
	}
	if listing, ok := r.listings[key]; ok {
		return listing, nil
	}
	return RefListing{Tags: map[string]TagRef{}, Heads: map[string]string{}}, nil
}

func assertTableMatchesHelmTargets(t *testing.T, table *chartidentity.SourceTable) {
	t.Helper()
	rows := map[string]chartidentity.SourceRecord{}
	for _, r := range table.Records {
		rows[r.RepoURL+" "+r.Chart] = r
	}
	for _, tg := range helmvalues.Targets {
		if tg.AnchorMapping != nil {
			if _, ok := rows[tg.Chart.Source+" "+tg.Chart.Name]; ok {
				t.Fatalf("%s: mapped target unexpectedly has a chart-source row", tg.Project)
			}
			continue
		}
		r, ok := rows[tg.Chart.Source+" "+tg.Chart.Name]
		if !ok {
			t.Fatalf("%s: missing chart-source row for %s %s", tg.Project, tg.Chart.Source, tg.Chart.Name)
		}
		if r.Component != tg.Component || r.Project != tg.Project || r.Evidence.State != chartidentity.StateActive {
			t.Fatalf("%s: chart-source row drifted from helm.values target: %+v", tg.Project, r)
		}
		delete(rows, tg.Chart.Source+" "+tg.Chart.Name)
	}
	if len(rows) != 0 {
		t.Fatalf("chart-source rows without a helm.values target: %v", rows)
	}
}

func findChartRow(t *testing.T, wl *ChartSourceWorklist, chart string) ChartSourceResult {
	t.Helper()
	for _, r := range wl.Rows {
		if r.Chart == chart {
			return r
		}
	}
	t.Fatalf("chart-source worklist missing row for chart %q", chart)
	return ChartSourceResult{}
}

// TestChartSourceFixtureMatchesEmbeddedAndHelmTargets keeps the fixture copy of
// the six rows, the embedded chart-source table and the Helm values target table
// in step.
func TestChartSourceFixtureMatchesEmbeddedAndHelmTargets(t *testing.T) {
	fixtureRaw := readChartFixture(t, "chart-sources.json")
	fixture, err := chartidentity.ParseSources(fixtureRaw)
	if err != nil {
		t.Fatalf("ParseSources(fixture): %v", err)
	}
	embedded, _, err := chartidentity.LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	if len(fixture.Records) != 6 || len(fixture.Records) != len(embedded.Records) {
		t.Fatalf("expected 6 chart-source rows matching embedded table, got fixture=%d embedded=%d", len(fixture.Records), len(embedded.Records))
	}
	for i := range fixture.Records {
		f, e := fixture.Records[i], embedded.Records[i]
		if f.RepoURL != e.RepoURL || f.Chart != e.Chart || f.Component != e.Component || f.Project != e.Project {
			t.Fatalf("row %d identity mismatch: fixture=%+v embedded=%+v", i, f, e)
		}
		if len(f.Evidence.Sources) != len(e.Evidence.Sources) {
			t.Fatalf("row %d source count mismatch", i)
		}
		for j := range f.Evidence.Sources {
			if f.Evidence.Sources[j].ID != e.Evidence.Sources[j].ID ||
				f.Evidence.Sources[j].StartLine != e.Evidence.Sources[j].StartLine ||
				f.Evidence.Sources[j].EndLine != e.Evidence.Sources[j].EndLine {
				t.Fatalf("row %d source %d mismatch: fixture=%+v embedded=%+v", i, j, f.Evidence.Sources[j], e.Evidence.Sources[j])
			}
		}
	}
	assertTableMatchesHelmTargets(t, fixture)
	assertTableMatchesHelmTargets(t, embedded)
}

// TestRenewChartSourcesIdenticalAtNewerCommit checks both FILE_IDENTICAL and
// SPAN_IDENTICAL renewals on the fixture tree where cited spans are identical
// at newer patch commits of the same pinned release lines.
func TestRenewChartSourcesIdenticalAtNewerCommit(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	istioOld := readChartFixture(t, "identical", "old", "istio.txt")
	istioNew := readChartFixture(t, "identical", "new", "istio.txt")

	tableRaw := chartTableWithDigests(t, map[string]string{
		"cert-manager-chart-readme":  sourcecorpus.SHA(cmOld),
		"istio-gateway-chart-readme": sourcecorpus.SHA(istioOld),
	}, nil)
	pinnedLinesRaw := readChartFixture(t, "pinned-lines.json")

	api := &fakeAPIFetcher{responses: map[string]struct {
		body   []byte
		status int
	}{
		"/repos/cert-manager/cert-manager/releases?per_page=10":                 apiResp(200, `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1":                 apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2":                 apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
		"/repos/istio/istio/releases?per_page=10":                               apiResp(200, `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`),
		"/repos/istio/istio/git/ref/tags/1.28.1":                                apiResp(200, `{"object":{"sha":"`+chartPinIstio+`","type":"commit"}}`),
		"/repos/istio/istio/git/ref/tags/1.28.2":                                apiResp(200, `{"object":{"sha":"`+chartNewCommitIstio+`","type":"commit"}}`),
		"/repos/external-secrets/external-secrets/releases?per_page=10":         apiResp(200, `[{"id":1,"tag_name":"v2.6.0","draft":false}]`),
		"/repos/external-secrets/external-secrets/git/ref/tags/v2.6.0":          apiResp(200, `{"object":{"sha":"`+chartPinESO+`","type":"commit"}}`),
		"/repos/kedacore/charts/releases?per_page=10":                           apiResp(200, `[]`),
		"/repos/metallb/metallb/releases?per_page=10":                           apiResp(200, `[{"id":1,"tag_name":"v0.15.0","draft":false}]`),
		"/repos/metallb/metallb/git/ref/tags/v0.15.0":                           apiResp(200, `{"object":{"sha":"`+chartPinMetalLB+`","type":"commit"}}`),
		"/repos/open-telemetry/opentelemetry-helm-charts/releases?per_page=10": apiResp(200, `[]`),
	}}
	blobs := fakeBlobFetcher{
		"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/README.template.md":       {Kind: "HTTP_200", StatusCode: 200, Body: cmOld},
		"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/README.template.md": {Kind: "HTTP_200", StatusCode: 200, Body: cmNew},
		"/istio/istio/" + chartNewCommitIstio + "/manifests/charts/gateway/README.md":                                {Kind: "HTTP_200", StatusCode: 200, Body: istioNew},
	}

	nextRaw, wl, err := RenewChartSources(context.Background(), "cli/internal/chartidentity/data/chart-sources.json", tableRaw, pinnedLinesRaw, api, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
	if err != nil {
		t.Fatalf("RenewChartSources: %v", err)
	}
	if wl.TotalRows != 6 || wl.RenewedRows != 2 || wl.NotRenewedRows != 4 {
		t.Fatalf("unexpected counts: %+v", wl)
	}

	cmRow := findChartRow(t, wl, "cert-manager")
	if !cmRow.Renewed || cmRow.NewReviewedAt != "2026-12-14T12:00:00Z" || cmRow.NewValidUntil != "2027-03-14T12:00:00Z" {
		t.Fatalf("cert-manager row not renewed as expected: %+v", cmRow)
	}
	if len(cmRow.Sources) != 1 || cmRow.Sources[0].Class != ClassSpanIdentical || cmRow.Sources[0].NewCommit != chartNewCommitCertManager || cmRow.Sources[0].NewDigest != sourcecorpus.SHA(cmNew) || cmRow.Sources[0].BaselineLine != "1.19" || cmRow.Sources[0].PinnedTag != "v1.19.1" || cmRow.Sources[0].BaselineTag != "v1.19.2" {
		t.Fatalf("cert-manager source result unexpected: %+v", cmRow.Sources)
	}

	istioRow := findChartRow(t, wl, "gateway")
	if !istioRow.Renewed || len(istioRow.Sources) != 1 || istioRow.Sources[0].Class != ClassFileIdentical || istioRow.Sources[0].NewCommit != chartNewCommitIstio || istioRow.Sources[0].NewDigest != sourcecorpus.SHA(istioNew) {
		t.Fatalf("istio row not renewed as expected: %+v", istioRow)
	}

	nextTable, err := chartidentity.ParseSources(nextRaw)
	if err != nil {
		t.Fatalf("renewed table rejected by chartidentity.ParseSources: %v", err)
	}
	if len(nextTable.Records) != 6 {
		t.Fatalf("expected 6 rows after renewal, got %d", len(nextTable.Records))
	}
	// Loader parity: the renewed table stays in step with helmvalues.Targets.
	assertTableMatchesHelmTargets(t, nextTable)

	origTable, err := chartidentity.ParseSources(tableRaw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range nextTable.Records {
		got, orig := nextTable.Records[i], origTable.Records[i]
		if got.RepoURL != orig.RepoURL || got.Chart != orig.Chart || got.Component != orig.Component || got.Project != orig.Project || got.Evidence.State != orig.Evidence.State {
			t.Fatalf("row %d identity or state mutated", i)
		}
		switch got.Chart {
		case "cert-manager":
			s := got.Evidence.Sources[0]
			if s.Revision != chartNewCommitCertManager || s.ContentDigest != sourcecorpus.SHA(cmNew) || !strings.Contains(s.URL, "/blob/"+chartNewCommitCertManager+"/") {
				t.Fatalf("cert-manager source not updated: %+v", s)
			}
			if s.StartLine != orig.Evidence.Sources[0].StartLine || s.EndLine != orig.Evidence.Sources[0].EndLine {
				t.Fatalf("cert-manager line span changed: %+v", s)
			}
			if got.Evidence.ReviewedAt != "2026-12-14T12:00:00Z" || got.Evidence.ValidUntil != "2027-03-14T12:00:00Z" {
				t.Fatalf("cert-manager dates unexpected: %+v", got.Evidence)
			}
		case "gateway":
			s := got.Evidence.Sources[0]
			if s.Revision != chartNewCommitIstio || s.ContentDigest != sourcecorpus.SHA(istioNew) || !strings.Contains(s.URL, "/blob/"+chartNewCommitIstio+"/") {
				t.Fatalf("istio source not updated: %+v", s)
			}
			if s.StartLine != orig.Evidence.Sources[0].StartLine || s.EndLine != orig.Evidence.Sources[0].EndLine {
				t.Fatalf("istio line span changed: %+v", s)
			}
		default:
			// Untouched rows must keep their original revisions, digests and dates.
			if got.Evidence.ReviewedAt != orig.Evidence.ReviewedAt || got.Evidence.ValidUntil != orig.Evidence.ValidUntil || got.Evidence.Sources[0] != orig.Evidence.Sources[0] {
				t.Fatalf("non-renewed row %s was modified: got=%+v orig=%+v", got.Chart, got, orig)
			}
		}
	}
}

// TestRenewChartSourcesSpanDiffersNotRenewed verifies CONTENT_CHANGED,
// SPAN_MOVED, PATH_GONE and CORPUS_DIGEST_MISMATCH never renew a row and name
// each row in the worklist.
func TestRenewChartSourcesSpanDiffersNotRenewed(t *testing.T) {
	cmOld := readChartFixture(t, "differs", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "differs", "new", "cert-manager.txt")
	istioOld := readChartFixture(t, "differs", "old", "istio.txt")
	istioNew := readChartFixture(t, "differs", "new", "istio.txt")

	tableRaw := chartTableWithDigests(t, map[string]string{
		"cert-manager-chart-readme":  sourcecorpus.SHA(cmOld),
		"istio-gateway-chart-readme": sourcecorpus.SHA(istioOld),
	}, nil)
	pinnedLinesRaw := readChartFixture(t, "pinned-lines.json")

	api := &fakeAPIFetcher{responses: map[string]struct {
		body   []byte
		status int
	}{
		"/repos/cert-manager/cert-manager/releases?per_page=10":                 apiResp(200, `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1":                 apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2":                 apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
		"/repos/istio/istio/releases?per_page=10":                               apiResp(200, `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`),
		"/repos/istio/istio/git/ref/tags/1.28.1":                                apiResp(200, `{"object":{"sha":"`+chartPinIstio+`","type":"commit"}}`),
		"/repos/istio/istio/git/ref/tags/1.28.2":                                apiResp(200, `{"object":{"sha":"`+chartNewCommitIstio+`","type":"commit"}}`),
		"/repos/external-secrets/external-secrets/releases?per_page=10":         apiResp(200, `[{"id":2,"tag_name":"v2.6.1","draft":false},{"id":1,"tag_name":"v2.6.0","draft":false}]`),
		"/repos/external-secrets/external-secrets/git/ref/tags/v2.6.0":          apiResp(200, `{"object":{"sha":"`+chartPinESO+`","type":"commit"}}`),
		"/repos/external-secrets/external-secrets/git/ref/tags/v2.6.1":          apiResp(200, `{"object":{"sha":"4444444444444444444444444444444444444444","type":"commit"}}`),
		"/repos/metallb/metallb/releases?per_page=10":                           apiResp(200, `[{"id":2,"tag_name":"v0.15.1","draft":false},{"id":1,"tag_name":"v0.15.0","draft":false}]`),
		"/repos/metallb/metallb/git/ref/tags/v0.15.0":                           apiResp(200, `{"object":{"sha":"`+chartPinMetalLB+`","type":"commit"}}`),
		"/repos/metallb/metallb/git/ref/tags/v0.15.1":                           apiResp(200, `{"object":{"sha":"3333333333333333333333333333333333333333","type":"commit"}}`),
		"/repos/kedacore/charts/releases?per_page=10":                           apiResp(200, `[]`),
		"/repos/open-telemetry/opentelemetry-helm-charts/releases?per_page=10": apiResp(200, `[]`),
	}}
	blobs := fakeBlobFetcher{
		"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/README.template.md":       {Kind: "HTTP_200", StatusCode: 200, Body: cmOld},
		"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/README.template.md": {Kind: "HTTP_200", StatusCode: 200, Body: cmNew},
		"/istio/istio/" + chartPinIstio + "/manifests/charts/gateway/README.md":                                      {Kind: "HTTP_200", StatusCode: 200, Body: istioOld},
		"/istio/istio/" + chartNewCommitIstio + "/manifests/charts/gateway/README.md":                                {Kind: "HTTP_200", StatusCode: 200, Body: istioNew},
		// external-secrets: PATH_GONE (404 at new commit, absent from map).
		// metallb: CORPUS_DIGEST_MISMATCH (old blob does not hash to recorded digest).
		"/metallb/metallb/3333333333333333333333333333333333333333/website/content/installation/_index.md": {Kind: "HTTP_200", StatusCode: 200, Body: []byte("changed")},
		"/metallb/metallb/" + chartPinMetalLB + "/website/content/installation/_index.md":                  {Kind: "HTTP_200", StatusCode: 200, Body: []byte("wrong-old-bytes")},
	}

	nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", tableRaw, pinnedLinesRaw, api, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
	if err != nil {
		t.Fatalf("RenewChartSources: %v", err)
	}
	if wl.RenewedRows != 0 || wl.NotRenewedRows != 6 {
		t.Fatalf("expected 0 renewed rows, got %+v", wl)
	}
	if !bytes.Equal(nextRaw, tableRaw) {
		t.Fatal("table bytes changed when no row was renewed")
	}
	if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonSpanChanged || r.Sources[0].Class != ClassContentChanged {
		t.Fatalf("cert-manager expected CONTENT_CHANGED: %+v", r)
	}
	if r := findChartRow(t, wl, "gateway"); r.Renewed || r.Reason != ChartReasonSpanChanged || r.Sources[0].Class != ClassSpanMoved {
		t.Fatalf("istio expected SPAN_MOVED not renewed: %+v", r)
	}
	if r := findChartRow(t, wl, "external-secrets"); r.Renewed || r.Reason != ChartReasonSpanChanged || r.Sources[0].Class != ClassPathGone {
		t.Fatalf("external-secrets expected PATH_GONE: %+v", r)
	}
	if r := findChartRow(t, wl, "metallb"); r.Renewed || r.Reason != ChartReasonCorpusDigestMismatch || r.Sources[0].Class != ClassCorpusDigestMismatch {
		t.Fatalf("metallb expected CORPUS_DIGEST_MISMATCH: %+v", r)
	}
}

// TestRenewChartSourcesNoNewerCommitNotRenewed verifies that a release line
// with no newer commit (NO_NEW_RELEASE) is never renewed by time alone.
func TestRenewChartSourcesNoNewerCommitNotRenewed(t *testing.T) {
	cmOld := readChartFixture(t, "no_newer", "old", "cert-manager.txt")
	tableRaw := chartTableWithDigests(t, map[string]string{
		"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
	}, nil)
	pinnedLinesRaw := readChartFixture(t, "pinned-lines.json")

	api := &fakeAPIFetcher{responses: map[string]struct {
		body   []byte
		status int
	}{
		"/repos/cert-manager/cert-manager/releases?per_page=10":                                       apiResp(200, `[{"id":1,"tag_name":"v1.19.1","draft":false}]`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1":                                       apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
		"/repos/istio/istio/releases?per_page=10":                                                     apiResp(200, `[{"id":1,"tag_name":"1.28.1","draft":false}]`),
		"/repos/istio/istio/git/ref/tags/1.28.1":                                                      apiResp(200, `{"object":{"sha":"`+chartPinIstio+`","type":"commit"}}`),
		"/repos/external-secrets/external-secrets/releases?per_page=10":                               apiResp(200, `[{"id":1,"tag_name":"v2.6.0","draft":false}]`),
		"/repos/external-secrets/external-secrets/git/ref/tags/v2.6.0":                                apiResp(200, `{"object":{"sha":"`+chartPinESO+`","type":"commit"}}`),
		"/repos/kedacore/charts/releases?per_page=10":                                                 apiResp(200, `[{"id":1,"tag_name":"v2.17.0","draft":false}]`),
		"/repos/kedacore/charts/git/ref/tags/v2.17.0":                                                 apiResp(200, `{"object":{"sha":"`+chartPinKeda+`","type":"commit"}}`),
		"/repos/metallb/metallb/releases?per_page=10":                                                 apiResp(200, `[{"id":1,"tag_name":"v0.15.0","draft":false}]`),
		"/repos/metallb/metallb/git/ref/tags/v0.15.0":                                                 apiResp(200, `{"object":{"sha":"`+chartPinMetalLB+`","type":"commit"}}`),
		"/repos/open-telemetry/opentelemetry-helm-charts/releases?per_page=10":                        apiResp(200, `[{"id":1,"tag_name":"opentelemetry-collector-0.130.0","draft":false}]`),
		"/repos/open-telemetry/opentelemetry-helm-charts/git/ref/tags/opentelemetry-collector-0.130.0": apiResp(200, `{"object":{"sha":"`+chartPinOtel+`","type":"commit"}}`),
	}}

	nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", tableRaw, pinnedLinesRaw, api, fakeBlobFetcher{}, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
	if err != nil {
		t.Fatalf("RenewChartSources: %v", err)
	}
	if wl.RenewedRows != 0 || wl.NotRenewedRows != 6 {
		t.Fatalf("no row may be renewed by time alone: %+v", wl)
	}
	if !bytes.Equal(nextRaw, tableRaw) {
		t.Fatal("table bytes changed when no line had a newer commit")
	}
	for _, r := range wl.Rows {
		if r.Renewed || r.Reason != ChartReasonNoNewerCommit || len(r.Sources) != 1 || r.Sources[0].Class != ClassNoNewRelease {
			t.Fatalf("expected NO_NEW_RELEASE / %s for %s, got %+v", ChartReasonNoNewerCommit, r.Chart, r)
		}
	}
}

// TestRenewChartSourcesNegativePaths exercises every fail-closed refusal path:
// withdrawn rows, missing pinned release lines, untagged commits, repos without
// releases, ambiguous prefixes, latest baseline, partial multi-source failure,
// non-advancing validity window, corpus-digest tainting and GitRefSource cross-line ambiguity.
func TestRenewChartSourcesNegativePaths(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	istioOld := readChartFixture(t, "identical", "old", "istio.txt")
	istioNew := readChartFixture(t, "identical", "new", "istio.txt")

	baseAPI := func() *fakeAPIFetcher {
		return &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(200, `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1": apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2": apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
			"/repos/istio/istio/releases?per_page=10":               apiResp(200, `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`),
			"/repos/istio/istio/git/ref/tags/1.28.1":                apiResp(200, `{"object":{"sha":"`+chartPinIstio+`","type":"commit"}}`),
			"/repos/istio/istio/git/ref/tags/1.28.2":                apiResp(200, `{"object":{"sha":"`+chartNewCommitIstio+`","type":"commit"}}`),
		}}
	}
	baseBlobs := fakeBlobFetcher{
		"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/README.template.md":       {Kind: "HTTP_200", StatusCode: 200, Body: cmOld},
		"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/README.template.md": {Kind: "HTTP_200", StatusCode: 200, Body: cmNew},
		"/istio/istio/" + chartPinIstio + "/manifests/charts/gateway/README.md":                                      {Kind: "HTTP_200", StatusCode: 200, Body: istioOld},
		"/istio/istio/" + chartNewCommitIstio + "/manifests/charts/gateway/README.md":                                {Kind: "HTTP_200", StatusCode: 200, Body: istioNew},
	}
	pinnedLinesRaw := readChartFixture(t, "pinned-lines.json")

	t.Run("withdrawn record never renewed", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6] // cert-manager only
			tab.Records[0].Evidence.State = chartidentity.StateWithdrawn
		})
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, baseAPI(), baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("withdrawn row must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonWithdrawn {
			t.Fatalf("expected %s, got %+v", ChartReasonWithdrawn, r)
		}
	})

	t.Run("project missing from pinned release lines", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		linesWithoutCM := []byte(`{"schema":"prufyx.io/coverage-lines/v1","capturedOn":"2026-12-12","projects":{"istio":{"lines":["1.28"]}}}`)
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, linesWithoutCM, baseAPI(), baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("project absent from pinned lines must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonNoPinnedLines {
			t.Fatalf("expected %s, got %+v", ChartReasonNoPinnedLines, r)
		}
	})

	t.Run("latest baseline never renews chart sources", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, baseAPI(), baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeLatest)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("latest baseline must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonLatestBaseline {
			t.Fatalf("expected %s, got %+v", ChartReasonLatestBaseline, r)
		}
	})

	t.Run("untagged commit or line outside pinned lines", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		api := &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			// Commit is tagged on 1.17, which is NOT in pinned-lines.json (1.18, 1.19).
			"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(200, `[{"id":2,"tag_name":"v1.17.2","draft":false},{"id":1,"tag_name":"v1.17.1","draft":false}]`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.17.1": apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.17.2": apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
		}}
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, api, baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("commit outside pinned lines must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("expected %s, got %+v", ChartReasonReleaseLineUnresolved, r)
		}
	})

	t.Run("repository without github releases", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		api := &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(200, `[]`),
		}}
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, api, baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonNoReleases || r.Sources[0].Class != ClassNoReleaseBaseline {
			t.Fatalf("expected %s, got %+v", ChartReasonNoReleases, r)
		}
	})

	t.Run("ambiguous release line with two tag prefixes", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		api := &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			"/repos/cert-manager/cert-manager/releases?per_page=10":     apiResp(200, `[{"id":3,"tag_name":"chart-v1.19.2","draft":false},{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1":     apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2":     apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/chart-v1.19.2": apiResp(200, `{"object":{"sha":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa9","type":"commit"}}`),
		}}
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, api, baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("ambiguous line must not renew: %+v", r)
		}
	})

	t.Run("multi-source record is atomic", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
			tab.Records[0].Evidence.Sources = append(tab.Records[0].Evidence.Sources, chartidentity.Source{
				ID:            "cert-manager-second-doc",
				URL:           "https://github.com/cert-manager/cert-manager/blob/" + chartPinCertManager + "/deploy/charts/cert-manager/MISSING.md",
				Revision:      chartPinCertManager,
				ContentDigest: sourcecorpus.SHA(cmOld),
				StartLine:     1,
				EndLine:       1,
			})
		})
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, baseAPI(), baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("multi-source row with one failing source must not partially renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || len(r.Sources) != 2 {
			t.Fatalf("expected 2 sources and Renewed=false: %+v", r)
		}
	})

	t.Run("non-advancing validUntil is refused", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		// At 2026-10-11T00:00:00Z, now+90d == 2027-01-09T00:00:00Z, not strictly later.
		sameDay := func() time.Time { return time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC) }
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, baseAPI(), baseBlobs, sameDay, DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("renewal that does not move validUntil later must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonNotLaterThanCurrent {
			t.Fatalf("expected %s, got %+v", ChartReasonNotLaterThanCurrent, r)
		}
	})

	t.Run("corpus digest mismatch taints repository across rows", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			cm := tab.Records[5]
			second := cm
			second.Chart = "cert-manager-second"
			second.Evidence.Sources = []chartidentity.Source{{
				ID:            "cert-manager-bad-digest",
				URL:           "https://github.com/cert-manager/cert-manager/blob/" + chartPinCertManager + "/deploy/charts/cert-manager/BAD.md",
				Revision:      chartPinCertManager,
				ContentDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000001",
				StartLine:     1,
				EndLine:       1,
			}}
			tab.Records = []chartidentity.SourceRecord{cm, second}
		})
		blobs := fakeBlobFetcher{
			"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/README.template.md":       {Kind: "HTTP_200", StatusCode: 200, Body: cmOld},
			"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/README.template.md": {Kind: "HTTP_200", StatusCode: 200, Body: cmNew},
			"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/BAD.md":                   {Kind: "HTTP_200", StatusCode: 200, Body: []byte("mismatched")},
			"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/BAD.md":             {Kind: "HTTP_200", StatusCode: 200, Body: []byte("newer")},
		}
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, baseAPI(), blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("tainted project/repo must block sibling row renewal: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonCorpusDigestMismatch {
			t.Fatalf("expected %s taint on sibling row, got %+v", ChartReasonCorpusDigestMismatch, r)
		}
	})

	t.Run("git refs cross-line ambiguity refused", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		api := &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(200, `[{"id":3,"tag_name":"v1.19.2","draft":false},{"id":2,"tag_name":"v1.19.1","draft":false},{"id":1,"tag_name":"v1.18.9","draft":false}]`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1": apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.18.9": apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
			"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2": apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
		}}
		refs := chartTestRefs{listings: map[string]RefListing{
			"cert-manager/cert-manager": {Tags: map[string]TagRef{
				"v1.19.1": {Object: chartPinCertManager, Commit: chartPinCertManager},
				"v1.18.9": {Object: chartPinCertManager, Commit: chartPinCertManager},
				"v1.19.2": {Object: chartNewCommitCertManager, Commit: chartNewCommitCertManager},
			}},
		}}
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, withGitRefs{APIFetcher: api, refs: refs}, baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("commit tagged on two lines must not renew: %+v", r)
		}
	})

	t.Run("rate limit stays pending and does not renew", func(t *testing.T) {
		raw := chartTableWithDigests(t, map[string]string{
			"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
		}, func(tab *chartidentity.SourceTable) {
			tab.Records = tab.Records[5:6]
		})
		api := &fakeAPIFetcher{responses: map[string]struct {
			body   []byte
			status int
		}{
			"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(429, `{"message":"API rate limit exceeded"}`),
		}}
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, pinnedLinesRaw, api, baseBlobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonPending || r.Sources[0].Class != ClassPending {
			t.Fatalf("rate-limited repo must stay pending: %+v", r)
		}
	})
}

// TestRunWithChartSourcesPreservesRulePackOutput checks CLI flag handling,
// output file writing and that existing rule-pack worklist fields keep their
// exact outcome when --chart-sources is added.
func TestRunWithChartSourcesPreservesRulePackOutput(t *testing.T) {
	dir := t.TempDir()
	ruleBody := []byte("alpha\nbeta\ngamma")
	packPath := filepath.Join(dir, "rules.json")
	packRaw := rulePackJSON(t, ruleEntry("argo-cd", "argo-cd.rule-1",
		source("argo-cd-v2.10.0", "argoproj", "argo-cd", commitA, "VERSION", sourcecorpus.SHA(ruleBody), 1, 2)))
	if err := os.WriteFile(packPath, packRaw, 0o644); err != nil {
		t.Fatal(err)
	}

	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	chartInPath := filepath.Join(dir, "chart-sources.json")
	chartRaw := chartTableWithDigests(t, map[string]string{
		"cert-manager-chart-readme": sourcecorpus.SHA(cmOld),
	}, func(tab *chartidentity.SourceTable) {
		tab.Records = tab.Records[5:6]
	})
	if err := os.WriteFile(chartInPath, chartRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	pinnedPath := filepath.Join(dir, "pinned-lines.json")
	if err := os.WriteFile(pinnedPath, readChartFixture(t, "pinned-lines.json"), 0o644); err != nil {
		t.Fatal(err)
	}

	api := &fakeAPIFetcher{responses: map[string]struct {
		body   []byte
		status int
	}{
		"/repos/argoproj/argo-cd/releases?per_page=10":          apiResp(200, `[{"id":2,"tag_name":"v2.10.1","draft":false},{"id":1,"tag_name":"v2.10.0","draft":false}]`),
		"/repos/argoproj/argo-cd/git/ref/tags/v2.10.0":          apiResp(200, `{"object":{"sha":"`+commitA+`","type":"commit"}}`),
		"/repos/argoproj/argo-cd/git/ref/tags/v2.10.1":          apiResp(200, `{"object":{"sha":"`+commitB+`","type":"commit"}}`),
		"/repos/cert-manager/cert-manager/releases?per_page=10": apiResp(200, `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1": apiResp(200, `{"object":{"sha":"`+chartPinCertManager+`","type":"commit"}}`),
		"/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2": apiResp(200, `{"object":{"sha":"`+chartNewCommitCertManager+`","type":"commit"}}`),
	}}
	blobs := fakeBlobFetcher{
		"/argoproj/argo-cd/" + commitB + "/VERSION":                                                                  {Kind: "HTTP_200", StatusCode: 200, Body: ruleBody},
		"/cert-manager/cert-manager/" + chartPinCertManager + "/deploy/charts/cert-manager/README.template.md":       {Kind: "HTTP_200", StatusCode: 200, Body: cmOld},
		"/cert-manager/cert-manager/" + chartNewCommitCertManager + "/deploy/charts/cert-manager/README.template.md": {Kind: "HTTP_200", StatusCode: 200, Body: cmNew},
	}

	outBase := filepath.Join(dir, "worklist-base.json")
	var stdout, stderr bytes.Buffer
	code := RunWith(context.Background(), []string{
		"repin", "--rules", packPath, "--baseline", BaselineModeReleaseLine, "--output", outBase,
	}, &stdout, &stderr, Deps{API: api, Blobs: blobs, Now: chartTestNow()})
	if code != 0 {
		t.Fatalf("baseline RunWith failed (%d): %s", code, stderr.String())
	}

	outWithCharts := filepath.Join(dir, "worklist-charts.json")
	chartOutPath := filepath.Join(dir, "chart-sources.next.json")
	stdout.Reset()
	stderr.Reset()
	code = RunWith(context.Background(), []string{
		"repin", "--rules", packPath,
		"--chart-sources", chartInPath, "--chart-sources-out", chartOutPath,
		"--pinned-lines", pinnedPath,
		"--baseline", BaselineModeReleaseLine, "--output", outWithCharts,
	}, &stdout, &stderr, Deps{API: api, Blobs: blobs, Now: chartTestNow()})
	if code != 0 {
		t.Fatalf("chart-sources RunWith failed (%d): %s", code, stderr.String())
	}

	var baseWL, chartsWL Worklist
	rawBase, err := os.ReadFile(outBase)
	if err != nil {
		t.Fatal(err)
	}
	rawCharts, err := os.ReadFile(outWithCharts)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawBase, &baseWL); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rawCharts, &chartsWL); err != nil {
		t.Fatal(err)
	}
	if baseWL.ChartSources != nil {
		t.Fatal("worklist without --chart-sources must omit chartSources")
	}
	if chartsWL.ChartSources == nil || chartsWL.ChartSources.RenewedRows != 1 {
		t.Fatalf("expected 1 renewed chart-source row in worklist, got %+v", chartsWL.ChartSources)
	}
	// Strip chartSources and compare the entire rule-pack worklist byte-for-byte.
	chartsWL.ChartSources = nil
	b1, _ := json.Marshal(baseWL)
	b2, _ := json.Marshal(chartsWL)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("rule-pack worklist changed when --chart-sources was added:\nbase=%s\nwith=%s", b1, b2)
	}

	// Input chart-sources file must never be edited in place.
	stillOrig, err := os.ReadFile(chartInPath)
	if err != nil || !bytes.Equal(stillOrig, chartRaw) {
		t.Fatal("input --chart-sources file was modified")
	}
	nextRaw, err := os.ReadFile(chartOutPath)
	if err != nil {
		t.Fatal(err)
	}
	nextTable, err := chartidentity.ParseSources(nextRaw)
	if err != nil {
		t.Fatalf("output chart-sources table invalid: %v", err)
	}
	if nextTable.Records[0].Evidence.Sources[0].Revision != chartNewCommitCertManager {
		t.Fatalf("output chart-sources table not renewed: %+v", nextTable.Records[0])
	}

	// Invalid flag combinations fail closed with exit 2.
	badArgs := [][]string{
		{"repin", "--rules", packPath, "--chart-sources-out", chartOutPath, "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartInPath, "--pinned-lines", pinnedPath, "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--pinned-lines", pinnedPath, "--pinned-only", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartOutPath, "--pinned-lines", pinnedPath, "--project", "argo-cd", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartOutPath, "--pinned-lines", pinnedPath, "--limit", "1", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--output", outWithCharts},
	}
	for _, args := range badArgs {
		stdout.Reset()
		stderr.Reset()
		if got := RunWith(context.Background(), args, &stdout, &stderr, Deps{API: api, Blobs: blobs, Now: chartTestNow()}); got != 2 {
			t.Errorf("args %v: expected exit 2, got %d (stderr=%q)", args, got, stderr.String())
		}
	}
}

// TestEvidenceRenewalWorkflowCarriesChartSources pins that the weekly renewal
// workflow hands the chart-source table to evidence repin, includes a changed
// table in the prepared artifact covered by PREPARED_SHA256, and adds it to
// the pull request tree only when changed.
func TestEvidenceRenewalWorkflowCarriesChartSources(t *testing.T) {
	wfPath := filepath.Join("..", "..", "..", "..", ".github", "workflows", "evidence-renewal.yml")
	raw, err := os.ReadFile(wfPath)
	if err != nil {
		t.Fatalf("read workflow %s: %v", wfPath, err)
	}
	text := string(raw)
	for _, want := range []string{
		"--chart-sources cli/internal/chartidentity/data/chart-sources.json",
		`--chart-sources-out "${RUNNER_TEMP}/chart-sources.next.json"`,
		`cp "${RUNNER_TEMP}/chart-sources.next.json" "${bundle}/files/chart-sources.next.json"`,
		`add "cli/internal/chartidentity/data/chart-sources.json" "${prepared}/chart-sources.next.json"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("evidence-renewal.yml missing %q", want)
		}
	}
	copyIdx := strings.Index(text, `cp "${RUNNER_TEMP}/chart-sources.next.json" "${bundle}/files/chart-sources.next.json"`)
	digestIdx := strings.Index(text, `digest="$(cd "${bundle}/files" && sha256sum -- * | sha256sum | cut -d' ' -f1)"`)
	if copyIdx < 0 || digestIdx < 0 || copyIdx > digestIdx {
		t.Fatal("chart-sources.next.json must be copied into ${bundle}/files before PREPARED_SHA256 is computed")
	}
}

