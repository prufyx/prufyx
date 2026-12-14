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
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecapture"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// This file stays inside package evidencerepin and imports nothing that
// reaches evidencerepin again (helmvalues, coveragereport: both import it
// through extract and factorymirror). The tests that read the Helm values
// target table live in the external package, chartsources_parity_test.go.

const (
	chartPinCertManager = "922a06aa49ee4bb802db268ef72a174af70edd32"
	chartPinIstio       = "190ae921b848ec010b8be4457533837ed8fce258"
	chartPinESO         = "b426d3970e01ddda11b7e9ff242fe48b1e57d764"
	chartPinKeda        = "8b3a8837a62fa9e726f01b95990de3ec9a19a8f2"
	chartPinMetalLB     = "791dfcc63ced7a6b3e869131eae75e645150fff0"
	chartPinOtel        = "50a037d3be20ccdd781355dd4a7096a6976a2153"

	chartNewCommitCertManager = "1111111111111111111111111111111111111111"
	chartNewCommitIstio       = "2222222222222222222222222222222222222222"

	chartCMReadme = "deploy/charts/cert-manager/README.template.md"
	chartIstioReq = "manifests/charts/gateway/README.md"
)

func chartTestNow() func() time.Time {
	return func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }
}

// chartPinnedLines mirrors testdata/chartsources/pinned-lines.json.
func chartPinnedLines() PinnedLines {
	lines := PinnedLines{}
	lines["cert-manager"] = []string{"1.18", "1.19"}
	lines["external-secrets"] = []string{"2.6"}
	lines["istio"] = []string{"1.28"}
	lines["keda"] = []string{"2.17"}
	lines["metallb"] = []string{"0.15"}
	lines["opentelemetry"] = []string{"0.130"}
	return lines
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

// certManagerOnly keeps the cert-manager row of the six-row fixture.
func certManagerOnly(tab *chartidentity.SourceTable) {
	tab.Records = tab.Records[5:6]
}

func certManagerTable(t *testing.T, cmOld []byte) []byte {
	t.Helper()
	return chartTableWithDigests(t, map[string]string{"cert-manager-chart-readme": sourcecorpus.SHA(cmOld)}, certManagerOnly)
}

// newChartAPI is a fake GitHub API with the single-page release fixtures the
// chart-source tests need, registered imperatively so no literal needs alignment.
func newChartAPI() *fakeAPIFetcher {
	return &fakeAPIFetcher{responses: map[string]struct {
		body   []byte
		status int
	}{}}
}

// apiResp is one canned response of the fake GitHub API.
func apiResp(status int, body string) struct {
	body   []byte
	status int
} {
	return struct {
		body   []byte
		status int
	}{body: []byte(body), status: status}
}

// serveReleases registers a one-page release list under the fake's legacy key.
func serveReleases(api *fakeAPIFetcher, repo, body string) {
	serveStatus(api, "/repos/"+repo+"/releases?per_page=10", 200, body)
}

// serveStatus registers an exact path with a status and a body.
func serveStatus(api *fakeAPIFetcher, path string, status int, body string) {
	api.responses[path] = apiResp(status, body)
}

// serveTag registers a lightweight tag that resolves to commit.
func serveTag(api *fakeAPIFetcher, repo, tag, commit string) {
	serveStatus(api, "/repos/"+repo+"/git/ref/tags/"+tag, 200, `{"object":{"sha":"`+commit+`","type":"commit"}}`)
}

// serveCertManagerLine serves releases v1.19.1 (the pinned commit) and
// v1.19.2 (the newer commit) of cert-manager.
func serveCertManagerLine(api *fakeAPIFetcher) {
	serveReleases(api, "cert-manager/cert-manager", `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`)
	serveTag(api, "cert-manager/cert-manager", "v1.19.1", chartPinCertManager)
	serveTag(api, "cert-manager/cert-manager", "v1.19.2", chartNewCommitCertManager)
}

func okBlob(body []byte) sourcecapture.FetchResult {
	return sourcecapture.FetchResult{Kind: "HTTP_200", StatusCode: 200, Body: body}
}

func blobPath(owner, repo, commit, path string) string {
	return "/" + owner + "/" + repo + "/" + commit + "/" + path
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

// TestRenewChartSourcesIdenticalAtNewerCommit checks both FILE_IDENTICAL and
// SPAN_IDENTICAL renewals on the fixture tree where cited spans are identical
// at newer patch commits of the same pinned release lines.
func TestRenewChartSourcesIdenticalAtNewerCommit(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	istioOld := readChartFixture(t, "identical", "old", "istio.txt")
	istioNew := readChartFixture(t, "identical", "new", "istio.txt")

	digests := map[string]string{}
	digests["cert-manager-chart-readme"] = sourcecorpus.SHA(cmOld)
	digests["istio-gateway-chart-readme"] = sourcecorpus.SHA(istioOld)
	tableRaw := chartTableWithDigests(t, digests, nil)

	api := newChartAPI()
	serveCertManagerLine(api)
	serveReleases(api, "istio/istio", `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`)
	serveTag(api, "istio/istio", "1.28.1", chartPinIstio)
	serveTag(api, "istio/istio", "1.28.2", chartNewCommitIstio)
	serveReleases(api, "external-secrets/external-secrets", `[{"id":1,"tag_name":"v2.6.0","draft":false}]`)
	serveTag(api, "external-secrets/external-secrets", "v2.6.0", chartPinESO)
	serveReleases(api, "kedacore/charts", `[]`)
	serveReleases(api, "metallb/metallb", `[{"id":1,"tag_name":"v0.15.0","draft":false}]`)
	serveTag(api, "metallb/metallb", "v0.15.0", chartPinMetalLB)
	serveReleases(api, "open-telemetry/opentelemetry-helm-charts", `[]`)
	blobs := fakeBlobFetcher{}
	blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
	blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(cmNew)
	blobs[blobPath("istio", "istio", chartNewCommitIstio, chartIstioReq)] = okBlob(istioNew)

	nextRaw, wl, err := RenewChartSources(context.Background(), "cli/internal/chartidentity/data/chart-sources.json", tableRaw, chartPinnedLines(), api, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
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
			// Untouched rows keep their original revisions, digests and dates.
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

	digests := map[string]string{}
	digests["cert-manager-chart-readme"] = sourcecorpus.SHA(cmOld)
	digests["istio-gateway-chart-readme"] = sourcecorpus.SHA(istioOld)
	tableRaw := chartTableWithDigests(t, digests, nil)

	api := newChartAPI()
	serveCertManagerLine(api)
	serveReleases(api, "istio/istio", `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`)
	serveTag(api, "istio/istio", "1.28.1", chartPinIstio)
	serveTag(api, "istio/istio", "1.28.2", chartNewCommitIstio)
	// external-secrets: PATH_GONE (nothing served at the newer commit).
	serveReleases(api, "external-secrets/external-secrets", `[{"id":2,"tag_name":"v2.6.1","draft":false},{"id":1,"tag_name":"v2.6.0","draft":false}]`)
	serveTag(api, "external-secrets/external-secrets", "v2.6.0", chartPinESO)
	serveTag(api, "external-secrets/external-secrets", "v2.6.1", "4444444444444444444444444444444444444444")
	// metallb: CORPUS_DIGEST_MISMATCH (the old blob does not hash to the recorded digest).
	serveReleases(api, "metallb/metallb", `[{"id":2,"tag_name":"v0.15.1","draft":false},{"id":1,"tag_name":"v0.15.0","draft":false}]`)
	serveTag(api, "metallb/metallb", "v0.15.0", chartPinMetalLB)
	serveTag(api, "metallb/metallb", "v0.15.1", "3333333333333333333333333333333333333333")
	serveReleases(api, "kedacore/charts", `[]`)
	serveReleases(api, "open-telemetry/opentelemetry-helm-charts", `[]`)
	blobs := fakeBlobFetcher{}
	blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
	blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(cmNew)
	blobs[blobPath("istio", "istio", chartPinIstio, chartIstioReq)] = okBlob(istioOld)
	blobs[blobPath("istio", "istio", chartNewCommitIstio, chartIstioReq)] = okBlob(istioNew)
	blobs[blobPath("metallb", "metallb", "3333333333333333333333333333333333333333", "website/content/installation/_index.md")] = okBlob([]byte("changed"))
	blobs[blobPath("metallb", "metallb", chartPinMetalLB, "website/content/installation/_index.md")] = okBlob([]byte("wrong-old-bytes"))

	nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", tableRaw, chartPinnedLines(), api, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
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
	tableRaw := chartTableWithDigests(t, map[string]string{"cert-manager-chart-readme": sourcecorpus.SHA(cmOld)}, nil)

	api := newChartAPI()
	serveReleases(api, "cert-manager/cert-manager", `[{"id":1,"tag_name":"v1.19.1","draft":false}]`)
	serveTag(api, "cert-manager/cert-manager", "v1.19.1", chartPinCertManager)
	serveReleases(api, "istio/istio", `[{"id":1,"tag_name":"1.28.1","draft":false}]`)
	serveTag(api, "istio/istio", "1.28.1", chartPinIstio)
	serveReleases(api, "external-secrets/external-secrets", `[{"id":1,"tag_name":"v2.6.0","draft":false}]`)
	serveTag(api, "external-secrets/external-secrets", "v2.6.0", chartPinESO)
	serveReleases(api, "kedacore/charts", `[{"id":1,"tag_name":"v2.17.0","draft":false}]`)
	serveTag(api, "kedacore/charts", "v2.17.0", chartPinKeda)
	serveReleases(api, "metallb/metallb", `[{"id":1,"tag_name":"v0.15.0","draft":false}]`)
	serveTag(api, "metallb/metallb", "v0.15.0", chartPinMetalLB)
	serveReleases(api, "open-telemetry/opentelemetry-helm-charts", `[{"id":1,"tag_name":"opentelemetry-collector-0.130.0","draft":false}]`)
	serveTag(api, "open-telemetry/opentelemetry-helm-charts", "opentelemetry-collector-0.130.0", chartPinOtel)

	nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", tableRaw, chartPinnedLines(), api, fakeBlobFetcher{}, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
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

func chartSource(id, url, revision, digest string, start, end int) chartidentity.Source {
	return chartidentity.Source{ID: id, URL: url, Revision: revision, ContentDigest: digest, StartLine: start, EndLine: end}
}

// TestRenewChartSourcesSpanOutOfBoundsTaintsOnlyRow verifies that an
// out-of-bounds span over a digest-correct file reports SPAN_OUT_OF_BOUNDS,
// renews nothing for that row and leaves a sibling row of the same project
// and repository free to renew.
func TestRenewChartSourcesSpanOutOfBoundsTaintsOnlyRow(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	shortOld := []byte("line 1\nline 2\n")
	shortNew := []byte("line 1 changed\nline 2\n")
	shortPath := "deploy/charts/cert-manager/SHORT.md"

	// A sibling row cites a two-line file at lines 10-12, which do not exist.
	twoRows := func(tab *chartidentity.SourceTable) {
		cm := tab.Records[5]
		oob := cm
		oob.Chart = "cert-manager-oob"
		oob.Evidence.Sources = []chartidentity.Source{chartSource("cert-manager-short-doc",
			"https://github.com/cert-manager/cert-manager/blob/"+chartPinCertManager+"/"+shortPath,
			chartPinCertManager, sourcecorpus.SHA(shortOld), 10, 12)}
		tab.Records = []chartidentity.SourceRecord{cm, oob}
	}
	digests := map[string]string{}
	digests["cert-manager-chart-readme"] = sourcecorpus.SHA(cmOld)
	raw := chartTableWithDigests(t, digests, twoRows)
	api := newChartAPI()
	serveCertManagerLine(api)

	renew := func(blobs fakeBlobFetcher) *ChartSourceWorklist {
		blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
		blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(cmNew)
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, chartPinnedLines(), api, blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		return wl
	}

	t.Run("identical file, span out of bounds", func(t *testing.T) {
		blobs := fakeBlobFetcher{}
		blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, shortPath)] = okBlob(shortOld)
		wl := renew(blobs)
		if wl.RenewedRows != 1 || wl.NotRenewedRows != 1 {
			t.Fatalf("only the out-of-bounds row may fail; the sibling must renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); !r.Renewed {
			t.Fatalf("a sibling row is not tainted by an out-of-bounds span: %+v", r)
		}
		if r := findChartRow(t, wl, "cert-manager-oob"); r.Renewed || r.Reason != ChartReasonSpanOutOfBounds || r.Sources[0].Class != ClassFileIdentical || r.Sources[0].Detail == "" {
			t.Fatalf("expected %s on a FILE_IDENTICAL row whose span is out of bounds, got %+v", ChartReasonSpanOutOfBounds, r)
		}
	})

	t.Run("changed file, span out of bounds at the pinned commit", func(t *testing.T) {
		blobs := fakeBlobFetcher{}
		blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, shortPath)] = okBlob(shortOld)
		blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, shortPath)] = okBlob(shortNew)
		wl := renew(blobs)
		if wl.RenewedRows != 1 || wl.NotRenewedRows != 1 {
			t.Fatalf("only the out-of-bounds row may fail; the sibling must renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); !r.Renewed {
			t.Fatalf("a sibling row is not tainted by an out-of-bounds span: %+v", r)
		}
		if r := findChartRow(t, wl, "cert-manager-oob"); r.Renewed || r.Reason != ChartReasonSpanOutOfBounds || r.Detail != "span out of bounds at the pinned commit" {
			t.Fatalf("expected %s naming the pinned commit, got %+v", ChartReasonSpanOutOfBounds, r)
		}
	})
}

// TestRenewChartSourcesNegativePaths exercises every fail-closed refusal path:
// withdrawn rows, missing pinned release lines, untagged commits, repos without
// releases, ambiguous prefixes, latest baseline, partial multi-source failure,
// non-advancing validity window, corpus-digest tainting and GitRefSource
// cross-line ambiguity.
func TestRenewChartSourcesNegativePaths(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readChartFixture(t, "identical", "new", "cert-manager.txt")
	raw := certManagerTable(t, cmOld)
	lines := chartPinnedLines()

	baseAPI := func() *fakeAPIFetcher {
		api := newChartAPI()
		serveCertManagerLine(api)
		return api
	}
	baseBlobs := func() fakeBlobFetcher {
		blobs := fakeBlobFetcher{}
		blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
		blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(cmNew)
		return blobs
	}

	t.Run("withdrawn record never renewed", func(t *testing.T) {
		withdrawn := chartTableWithDigests(t, map[string]string{"cert-manager-chart-readme": sourcecorpus.SHA(cmOld)}, func(tab *chartidentity.SourceTable) {
			certManagerOnly(tab)
			tab.Records[0].Evidence.State = chartidentity.StateWithdrawn
		})
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", withdrawn, lines, baseAPI(), baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, withdrawn) {
			t.Fatalf("withdrawn row must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonWithdrawn {
			t.Fatalf("expected %s, got %+v", ChartReasonWithdrawn, r)
		}
	})

	t.Run("project missing from pinned release lines", func(t *testing.T) {
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, PinnedLines{"istio": {"1.28"}}, baseAPI(), baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("a project absent from the pinned lines must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonNoPinnedLines {
			t.Fatalf("expected %s, got %+v", ChartReasonNoPinnedLines, r)
		}
	})

	t.Run("latest baseline never renews chart sources", func(t *testing.T) {
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, baseAPI(), baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeLatest)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("the latest baseline must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonLatestBaseline {
			t.Fatalf("expected %s, got %+v", ChartReasonLatestBaseline, r)
		}
	})

	t.Run("untagged commit or line outside pinned lines", func(t *testing.T) {
		api := newChartAPI()
		// The commit is tagged on 1.17, which the pinned lines do not hold (1.18, 1.19).
		serveReleases(api, "cert-manager/cert-manager", `[{"id":2,"tag_name":"v1.17.2","draft":false},{"id":1,"tag_name":"v1.17.1","draft":false}]`)
		serveTag(api, "cert-manager/cert-manager", "v1.17.1", chartPinCertManager)
		serveTag(api, "cert-manager/cert-manager", "v1.17.2", chartNewCommitCertManager)
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, api, baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("a commit outside the pinned lines must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("expected %s, got %+v", ChartReasonReleaseLineUnresolved, r)
		}
	})

	t.Run("repository without github releases", func(t *testing.T) {
		api := newChartAPI()
		serveReleases(api, "cert-manager/cert-manager", `[]`)
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, api, baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonNoReleases || r.Sources[0].Class != ClassNoReleaseBaseline {
			t.Fatalf("expected %s, got %+v", ChartReasonNoReleases, r)
		}
	})

	t.Run("ambiguous release line with two tag prefixes", func(t *testing.T) {
		api := newChartAPI()
		serveReleases(api, "cert-manager/cert-manager", `[{"id":3,"tag_name":"chart-v1.19.2","draft":false},{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`)
		serveTag(api, "cert-manager/cert-manager", "v1.19.1", chartPinCertManager)
		serveTag(api, "cert-manager/cert-manager", "v1.19.2", chartNewCommitCertManager)
		serveTag(api, "cert-manager/cert-manager", "chart-v1.19.2", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa9")
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, api, baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("an ambiguous line must not renew: %+v", r)
		}
	})

	t.Run("multi-source record is atomic", func(t *testing.T) {
		twoSources := chartTableWithDigests(t, map[string]string{"cert-manager-chart-readme": sourcecorpus.SHA(cmOld)}, func(tab *chartidentity.SourceTable) {
			certManagerOnly(tab)
			tab.Records[0].Evidence.Sources = append(tab.Records[0].Evidence.Sources, chartSource("cert-manager-second-doc",
				"https://github.com/cert-manager/cert-manager/blob/"+chartPinCertManager+"/deploy/charts/cert-manager/MISSING.md",
				chartPinCertManager, sourcecorpus.SHA(cmOld), 1, 1))
		})
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", twoSources, lines, baseAPI(), baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, twoSources) {
			t.Fatalf("a row with one failing source must not renew in part: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || len(r.Sources) != 2 {
			t.Fatalf("expected two sources and no renewal: %+v", r)
		}
	})

	t.Run("non-advancing validUntil is refused", func(t *testing.T) {
		// At 2026-10-11T00:00:00Z, now+90d equals the row's validUntil: not strictly later.
		sameDay := func() time.Time { return time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC) }
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, baseAPI(), baseBlobs(), sameDay, DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, raw) {
			t.Fatalf("a renewal that does not move validUntil later must not renew: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Reason != ChartReasonNotLaterThanCurrent {
			t.Fatalf("expected %s, got %+v", ChartReasonNotLaterThanCurrent, r)
		}
	})

	t.Run("corpus digest mismatch taints repository across rows", func(t *testing.T) {
		twoRows := chartTableWithDigests(t, map[string]string{"cert-manager-chart-readme": sourcecorpus.SHA(cmOld)}, func(tab *chartidentity.SourceTable) {
			cm := tab.Records[5]
			second := cm
			second.Chart = "cert-manager-second"
			second.Evidence.Sources = []chartidentity.Source{chartSource("cert-manager-bad-digest",
				"https://github.com/cert-manager/cert-manager/blob/"+chartPinCertManager+"/deploy/charts/cert-manager/BAD.md",
				chartPinCertManager, "sha256:0000000000000000000000000000000000000000000000000000000000000001", 1, 1)}
			tab.Records = []chartidentity.SourceRecord{cm, second}
		})
		blobs := baseBlobs()
		blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, "deploy/charts/cert-manager/BAD.md")] = okBlob([]byte("mismatched"))
		blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, "deploy/charts/cert-manager/BAD.md")] = okBlob([]byte("newer"))
		nextRaw, wl, err := RenewChartSources(context.Background(), "chart-sources.json", twoRows, lines, baseAPI(), blobs, chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if wl.RenewedRows != 0 || !bytes.Equal(nextRaw, twoRows) {
			t.Fatalf("a tainted project or repository must block the sibling row: %+v", wl)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonCorpusDigestMismatch {
			t.Fatalf("expected %s on the sibling row, got %+v", ChartReasonCorpusDigestMismatch, r)
		}
	})

	t.Run("git refs cross-line ambiguity refused", func(t *testing.T) {
		api := newChartAPI()
		serveReleases(api, "cert-manager/cert-manager", `[{"id":3,"tag_name":"v1.19.2","draft":false},{"id":2,"tag_name":"v1.19.1","draft":false},{"id":1,"tag_name":"v1.18.9","draft":false}]`)
		serveTag(api, "cert-manager/cert-manager", "v1.19.1", chartPinCertManager)
		serveTag(api, "cert-manager/cert-manager", "v1.18.9", chartPinCertManager)
		serveTag(api, "cert-manager/cert-manager", "v1.19.2", chartNewCommitCertManager)
		// The ref listing shows the pinned commit tagged on two lines, 1.18 and 1.19.
		listing := RefListing{Tags: map[string]TagRef{}, Heads: map[string]string{}}
		listing.Tags["v1.19.1"] = TagRef{Object: chartPinCertManager, Commit: chartPinCertManager}
		listing.Tags["v1.18.9"] = TagRef{Object: chartPinCertManager, Commit: chartPinCertManager}
		listing.Tags["v1.19.2"] = TagRef{Object: chartNewCommitCertManager, Commit: chartNewCommitCertManager}
		refs := chartTestRefs{listings: map[string]RefListing{"cert-manager/cert-manager": listing}}
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, withGitRefs{APIFetcher: api, refs: refs}, baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonReleaseLineUnresolved {
			t.Fatalf("a commit tagged on two lines must not renew: %+v", r)
		}
	})

	t.Run("rate limit stays pending and does not renew", func(t *testing.T) {
		api := newChartAPI()
		serveStatus(api, "/repos/cert-manager/cert-manager/releases?per_page=10", 429, `{"message":"API rate limit exceeded"}`)
		_, wl, err := RenewChartSources(context.Background(), "chart-sources.json", raw, lines, api, baseBlobs(), chartTestNow(), DefaultMaxAge, BaselineModeReleaseLine)
		if err != nil {
			t.Fatal(err)
		}
		if r := findChartRow(t, wl, "cert-manager"); r.Renewed || r.Reason != ChartReasonPending || r.Sources[0].Class != ClassPending {
			t.Fatalf("a rate-limited repository must stay pending: %+v", r)
		}
	})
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

// testLinesProject and testLinesFile decode the members of a pinned-lines
// snapshot the command tests need; the strict parser is the caller's.
type testLinesProject struct {
	Lines []string `json:"lines"`
}

type testLinesFile struct {
	Projects map[string]testLinesProject `json:"projects"`
}

func testPinnedLines(raw []byte) (PinnedLines, error) {
	var file testLinesFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, err
	}
	lines := PinnedLines{}
	for slug, project := range file.Projects {
		lines[slug] = project.Lines
	}
	return lines, nil
}

// TestRunWithChartSourcesPreservesRulePackOutput checks CLI flag handling,
// output file writing and that the rule-pack worklist keeps its exact bytes
// when --chart-sources is added.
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
	chartRaw := certManagerTable(t, cmOld)
	if err := os.WriteFile(chartInPath, chartRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	pinnedPath := filepath.Join(dir, "pinned-lines.json")
	if err := os.WriteFile(pinnedPath, readChartFixture(t, "pinned-lines.json"), 0o644); err != nil {
		t.Fatal(err)
	}

	api := newChartAPI()
	serveReleases(api, "argoproj/argo-cd", `[{"id":2,"tag_name":"v2.10.1","draft":false},{"id":1,"tag_name":"v2.10.0","draft":false}]`)
	serveTag(api, "argoproj/argo-cd", "v2.10.0", commitA)
	serveTag(api, "argoproj/argo-cd", "v2.10.1", commitB)
	serveCertManagerLine(api)
	blobs := fakeBlobFetcher{}
	blobs[blobPath("argoproj", "argo-cd", commitB, "VERSION")] = okBlob(ruleBody)
	blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
	blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(cmNew)
	deps := func() Deps {
		return Deps{API: api, Blobs: blobs, Now: chartTestNow(), ParsePinnedLines: testPinnedLines}
	}

	outBase := filepath.Join(dir, "worklist-base.json")
	var stdout, stderr bytes.Buffer
	code := RunWith(context.Background(), []string{
		"repin", "--rules", packPath, "--baseline", BaselineModeReleaseLine, "--output", outBase,
	}, &stdout, &stderr, deps())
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
	}, &stdout, &stderr, deps())
	if code != 0 {
		t.Fatalf("chart-sources RunWith failed (%d): %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "chart-sources: 1 rows, 1 renewed, 0 not renewed") {
		t.Fatalf("the summary line must report the chart-source counts: %q", stdout.String())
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
		t.Fatal("a worklist built without --chart-sources must omit chartSources")
	}
	if chartsWL.ChartSources == nil || chartsWL.ChartSources.RenewedRows != 1 {
		t.Fatalf("expected one renewed chart-source row in the worklist, got %+v", chartsWL.ChartSources)
	}
	chartsWL.ChartSources = nil
	b1, _ := json.Marshal(baseWL)
	b2, _ := json.Marshal(chartsWL)
	if !bytes.Equal(b1, b2) {
		t.Fatalf("the rule-pack worklist changed when --chart-sources was added:\nbase=%s\nwith=%s", b1, b2)
	}

	stillOrig, err := os.ReadFile(chartInPath)
	if err != nil || !bytes.Equal(stillOrig, chartRaw) {
		t.Fatal("the input --chart-sources file was modified")
	}
	nextRaw, err := os.ReadFile(chartOutPath)
	if err != nil {
		t.Fatal(err)
	}
	nextTable, err := chartidentity.ParseSources(nextRaw)
	if err != nil {
		t.Fatalf("the output chart-source table is invalid: %v", err)
	}
	if nextTable.Records[0].Evidence.Sources[0].Revision != chartNewCommitCertManager {
		t.Fatalf("the output chart-source table was not renewed: %+v", nextTable.Records[0])
	}

	// The default pinned-lines path of Deps serves --chart-sources without --pinned-lines.
	withDefault := deps()
	withDefault.DefaultPinnedLines = pinnedPath
	stdout.Reset()
	stderr.Reset()
	code = RunWith(context.Background(), []string{
		"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartOutPath, "--output", outWithCharts,
	}, &stdout, &stderr, withDefault)
	if code != 0 {
		t.Fatalf("RunWith with the default pinned lines failed (%d): %s", code, stderr.String())
	}

	// Without a pinned-lines parser the option is refused, never ignored.
	noParser := deps()
	noParser.ParsePinnedLines = nil
	stdout.Reset()
	stderr.Reset()
	if got := RunWith(context.Background(), []string{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--pinned-lines", pinnedPath, "--output", outWithCharts}, &stdout, &stderr, noParser); got != 2 {
		t.Fatalf("--chart-sources without a parser must exit 2, got %d", got)
	}

	badArgs := [][]string{
		{"repin", "--rules", packPath, "--chart-sources-out", chartOutPath, "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartInPath, "--pinned-lines", pinnedPath, "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--pinned-lines", pinnedPath, "--pinned-only", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartOutPath, "--pinned-lines", pinnedPath, "--project", "argo-cd", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--chart-sources-out", chartOutPath, "--pinned-lines", pinnedPath, "--limit", "1", "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--output", outWithCharts},
		{"repin", "--rules", packPath, "--chart-sources", chartInPath, "--pinned-lines", filepath.Join(dir, "missing.json"), "--output", outWithCharts},
	}
	for _, args := range badArgs {
		stdout.Reset()
		stderr.Reset()
		if got := RunWith(context.Background(), args, &stdout, &stderr, deps()); got != 2 {
			t.Errorf("args %v: expected exit 2, got %d (stderr=%q)", args, got, stderr.String())
		}
	}
}

// stubChartMirror is an offline MirrorSource that holds refs, releases and
// status for its repositories but only the blobs it is given.
type stubChartMirror struct {
	blobs    map[string][]byte
	tags     map[string]map[string]string
	releases map[string]MirrorReleases
	status   map[string]MirrorRepoStatus
}

func newStubChartMirror() *stubChartMirror {
	return &stubChartMirror{
		blobs:    map[string][]byte{},
		tags:     map[string]map[string]string{},
		releases: map[string]MirrorReleases{},
		status:   map[string]MirrorRepoStatus{},
	}
}

func (m *stubChartMirror) Tags(owner, repo string) (map[string]string, error) {
	if tags, ok := m.tags[owner+"/"+repo]; ok {
		return tags, nil
	}
	return nil, ErrMirrorNotMirrored
}

func (m *stubChartMirror) Releases(owner, repo string) (MirrorReleases, error) {
	if releases, ok := m.releases[owner+"/"+repo]; ok {
		return releases, nil
	}
	return MirrorReleases{}, ErrMirrorReleasesUnusable
}

func (m *stubChartMirror) Read(owner, repo, commit, path string) ([]byte, error) {
	if data, ok := m.blobs[owner+"/"+repo+"/"+commit+"/"+path]; ok {
		return data, nil
	}
	return nil, ErrMirrorBlobNotLocal
}

func (m *stubChartMirror) RepoStatus(owner, repo string) (MirrorRepoStatus, error) {
	if status, ok := m.status[owner+"/"+repo]; ok {
		return status, nil
	}
	return MirrorRepoStatus{}, ErrMirrorNotMirrored
}

func (m *stubChartMirror) Index() MirrorIndex {
	return MirrorIndex{UpdatedAt: "2026-12-14T12:00:00Z", Digest: "sha256:0000000000000000000000000000000000000000000000000000000000000001"}
}

// TestRunWithMirrorChartSourcesListsMissingBlobsInWants verifies that, with
// --source mirror, a chart-source blob the mirror does not hold is written to
// --wants-out together with its pinned file, so one mirror refresh fetches
// everything the run lacked.
func TestRunWithMirrorChartSourcesListsMissingBlobsInWants(t *testing.T) {
	dir := t.TempDir()
	ruleBody := []byte("alpha\nbeta\ngamma")
	packPath := filepath.Join(dir, "rules.json")
	packRaw := rulePackJSON(t, ruleEntry("argo-cd", "argo-cd.rule-1",
		source("argo-cd-v2.10.0", "argoproj", "argo-cd", commitA, "VERSION", sourcecorpus.SHA(ruleBody), 1, 2)))
	if err := os.WriteFile(packPath, packRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	chartInPath := filepath.Join(dir, "chart-sources.json")
	if err := os.WriteFile(chartInPath, certManagerTable(t, cmOld), 0o644); err != nil {
		t.Fatal(err)
	}
	pinnedPath := filepath.Join(dir, "pinned-lines.json")
	if err := os.WriteFile(pinnedPath, readChartFixture(t, "pinned-lines.json"), 0o644); err != nil {
		t.Fatal(err)
	}

	stamp := "2026-12-14T11:00:00Z"
	mirror := newStubChartMirror()
	mirror.tags["argoproj/argo-cd"] = map[string]string{"v2.10.0": commitA, "v2.10.1": commitB}
	mirror.tags["cert-manager/cert-manager"] = map[string]string{"v1.19.1": chartPinCertManager, "v1.19.2": chartNewCommitCertManager}
	mirror.releases["argoproj/argo-cd"] = MirrorReleases{Items: []MirrorRelease{{ID: 2, Tag: "v2.10.1"}, {ID: 1, Tag: "v2.10.0"}}}
	mirror.releases["cert-manager/cert-manager"] = MirrorReleases{Items: []MirrorRelease{{ID: 2, Tag: "v1.19.2"}, {ID: 1, Tag: "v1.19.1"}}}
	mirror.status["argoproj/argo-cd"] = MirrorRepoStatus{Status: "ok", LastCheckedAt: stamp, ReleasesFetchedAt: stamp}
	mirror.status["cert-manager/cert-manager"] = MirrorRepoStatus{Status: "ok", LastCheckedAt: stamp, ReleasesFetchedAt: stamp}
	// The rule pack's file is in the mirror; the chart-source files are not.
	mirror.blobs["argoproj/argo-cd/"+commitB+"/VERSION"] = ruleBody

	outWL := filepath.Join(dir, "worklist.json")
	wantsPath := filepath.Join(dir, "wants.json")
	var stdout, stderr bytes.Buffer
	deps := Deps{Now: chartTestNow(), ParsePinnedLines: testPinnedLines}
	deps.OpenMirror = func(string) (MirrorSource, error) { return mirror, nil }
	code := RunWith(context.Background(), []string{
		"repin", "--source", SourceMirror, "--mirror-state", dir,
		"--rules", packPath,
		"--chart-sources", chartInPath, "--pinned-lines", pinnedPath,
		"--wants-out", wantsPath, "--fail-on-missing",
		"--baseline", BaselineModeReleaseLine, "--output", outWL,
	}, &stdout, &stderr, deps)
	if code != 3 {
		t.Fatalf("--fail-on-missing must exit 3 for the missing chart-source files, got %d (stderr=%q)", code, stderr.String())
	}

	rawWants, err := os.ReadFile(wantsPath)
	if err != nil {
		t.Fatal(err)
	}
	var wants MirrorWants
	if err := json.Unmarshal(rawWants, &wants); err != nil {
		t.Fatalf("decode wants: %v", err)
	}
	seen := map[string]bool{}
	for _, want := range wants.Wants {
		for _, p := range want.Paths {
			seen[want.Repo+"@"+want.Commit+":"+p] = true
		}
	}
	const repo = "github.com/cert-manager/cert-manager"
	for _, commit := range []string{chartNewCommitCertManager, chartPinCertManager} {
		key := repo + "@" + commit + ":" + chartCMReadme
		if !seen[key] {
			t.Errorf("the mirror miss %s is not in the wants file: %+v", key, wants.Wants)
		}
	}
	if len(wants.Wants) != 2 || len(seen) != 2 {
		t.Fatalf("only the two chart-source files may be wanted: %+v", wants.Wants)
	}

	rawWL, err := os.ReadFile(outWL)
	if err != nil {
		t.Fatal(err)
	}
	var wl Worklist
	if err := json.Unmarshal(rawWL, &wl); err != nil {
		t.Fatal(err)
	}
	if wl.ChartSources == nil || wl.ChartSources.RenewedRows != 0 {
		t.Fatalf("a file missing from the mirror must renew nothing: %+v", wl.ChartSources)
	}
	if r := findChartRow(t, wl.ChartSources, "cert-manager"); r.Reason != ChartReasonPending || r.Sources[0].Class != ClassPending || !strings.Contains(r.Sources[0].Detail, "wants") {
		t.Fatalf("expected %s naming the wants for the missing mirror file, got %+v", ChartReasonPending, r)
	}
	if !strings.Contains(stdout.String(), "2 file(s) are not in the mirror") {
		t.Fatalf("the summary must count the chart-source misses: %q", stdout.String())
	}
}

// TestEvidenceRenewalWorkflowCarriesChartSources pins that the weekly renewal
// workflow hands the chart-source table to evidence repin and copies a renewed
// table into the prepared bundle before the digest is computed.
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
