// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// runChartReport runs repin over an empty-drift rule pack and the given
// chart-source table (nil omits --chart-sources) and returns stdout.
func runChartReport(t *testing.T, tableRaw []byte, api *fakeAPIFetcher, blobs fakeBlobFetcher) string {
	t.Helper()
	dir := t.TempDir()
	body := []byte("alpha\nbeta\ngamma")
	packPath := filepath.Join(dir, "rules.json")
	packRaw := rulePackJSON(t, ruleEntry("argo-cd", "argo-cd.rule-1",
		source("argo-cd-v2.10.0", "argoproj", "argo-cd", commitA, "VERSION", sourcecorpus.SHA(body), 1, 2)))
	if err := os.WriteFile(packPath, packRaw, 0o644); err != nil {
		t.Fatal(err)
	}
	serveReleases(api, "argoproj/argo-cd", `[{"id":1,"tag_name":"v2.10.0","draft":false}]`)
	serveTag(api, "argoproj/argo-cd", "v2.10.0", commitA)
	blobs[blobPath("argoproj", "argo-cd", commitA, "VERSION")] = okBlob(body)

	args := []string{"repin", "--rules", packPath, "--output", filepath.Join(dir, "worklist.json")}
	if tableRaw != nil {
		tablePath := filepath.Join(dir, "chart-sources.json")
		if err := os.WriteFile(tablePath, tableRaw, 0o644); err != nil {
			t.Fatal(err)
		}
		pinnedPath := filepath.Join(dir, "pinned-lines.json")
		if err := os.WriteFile(pinnedPath, readChartFixture(t, "pinned-lines.json"), 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, "--chart-sources", tablePath, "--pinned-lines", pinnedPath)
	}
	var stdout, stderr bytes.Buffer
	deps := Deps{API: api, Blobs: blobs, Now: chartTestNow(), ParsePinnedLines: testPinnedLines}
	if code := RunWith(context.Background(), args, &stdout, &stderr, deps); code != 0 {
		t.Fatalf("RunWith failed (%d): %s", code, stderr.String())
	}
	return stdout.String()
}

func notRenewedLines(stdout string) []string {
	var lines []string
	for _, line := range strings.Split(stdout, "\n") {
		if strings.HasPrefix(line, "evidence repin: chart-source not renewed: ") {
			lines = append(lines, line)
		}
	}
	return lines
}

// TestRunNamesEveryChartSourceRowNotRenewed: the run log names each row that
// was not renewed, with its reason and end date, and names no renewed row.
func TestRunNamesEveryChartSourceRowNotRenewed(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	istioOld := readChartFixture(t, "identical", "old", "istio.txt")
	tableRaw := chartTableWithDigests(t, map[string]string{
		"cert-manager-chart-readme":  sourcecorpus.SHA(cmOld),
		"istio-gateway-chart-readme": sourcecorpus.SHA(istioOld),
	}, nil)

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
	blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(readChartFixture(t, "identical", "new", "cert-manager.txt"))
	blobs[blobPath("istio", "istio", chartNewCommitIstio, chartIstioReq)] = okBlob(readChartFixture(t, "identical", "new", "istio.txt"))

	stdout := runChartReport(t, tableRaw, api, blobs)
	if !strings.Contains(stdout, "chart-sources: 6 rows, 2 renewed, 4 not renewed") {
		t.Fatalf("unexpected counts: %q", stdout)
	}
	const prefix, until = "evidence repin: chart-source not renewed: ", ", valid until 2027-01-09T00:00:00Z"
	want := []string{
		prefix + "https://charts.external-secrets.io external-secrets: " + ChartReasonNoNewerCommit + until,
		prefix + "https://kedacore.github.io/charts keda: " + ChartReasonNoReleases + until,
		prefix + "https://metallb.github.io/metallb metallb: " + ChartReasonNoNewerCommit + until,
		prefix + "https://open-telemetry.github.io/opentelemetry-helm-charts opentelemetry-collector: " + ChartReasonNoReleases + until,
	}
	if got := notRenewedLines(stdout); !slices.Equal(got, want) {
		t.Fatalf("not-renewed rows:\n got %q\nwant %q", got, want)
	}
}

// TestRunNamesNoChartSourceRowWhenNoneIsLeft: a fully renewed table and a run
// without --chart-sources print no not-renewed line.
func TestRunNamesNoChartSourceRowWhenNoneIsLeft(t *testing.T) {
	cmOld := readChartFixture(t, "identical", "old", "cert-manager.txt")
	api := newChartAPI()
	serveCertManagerLine(api)
	blobs := fakeBlobFetcher{}
	blobs[blobPath("cert-manager", "cert-manager", chartPinCertManager, chartCMReadme)] = okBlob(cmOld)
	blobs[blobPath("cert-manager", "cert-manager", chartNewCommitCertManager, chartCMReadme)] = okBlob(readChartFixture(t, "identical", "new", "cert-manager.txt"))

	stdout := runChartReport(t, certManagerTable(t, cmOld), api, blobs)
	if !strings.Contains(stdout, "chart-sources: 1 rows, 1 renewed, 0 not renewed") || len(notRenewedLines(stdout)) != 0 {
		t.Fatalf("a renewed row must not be listed: %q", stdout)
	}
	if stdout := runChartReport(t, nil, api, blobs); strings.Contains(stdout, "chart-source") {
		t.Fatalf("a run without --chart-sources must say nothing about chart sources: %q", stdout)
	}
}

// TestRunNamesWithdrawnAndUnevaluatedChartSourceRows: rows skipped before any
// upstream read are named too.
func TestRunNamesWithdrawnAndUnevaluatedChartSourceRows(t *testing.T) {
	tableRaw := chartTableWithDigests(t, nil, func(tab *chartidentity.SourceTable) {
		certManagerOnly(tab)
		tab.Records[0].Evidence.State = chartidentity.StateWithdrawn
	})
	want := []string{"evidence repin: chart-source not renewed: oci://quay.io/jetstack/charts cert-manager: " + ChartReasonWithdrawn + ", valid until 2027-01-09T00:00:00Z"}
	if got := notRenewedLines(runChartReport(t, tableRaw, newChartAPI(), fakeBlobFetcher{})); !slices.Equal(got, want) {
		t.Fatalf("withdrawn row:\n got %q\nwant %q", got, want)
	}
}
