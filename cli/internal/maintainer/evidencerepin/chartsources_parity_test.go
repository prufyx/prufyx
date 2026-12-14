// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/extract/helmvalues"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencerepin"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecapture"
	"github.com/prufyx/prufyx/cli/internal/maintainer/sourcecorpus"
)

// These tests live in the external test package (evidencerepin_test) because
// extract/helmvalues and maintainer/coveragereport both import extract, which
// imports maintainer/factorymirror, which imports evidencerepin.

type parityAPI struct {
	responses map[string]string
}

func (a parityAPI) Fetch(_ context.Context, path string) ([]byte, int, error) {
	if body, ok := a.responses[path]; ok {
		return []byte(body), 200, nil
	}
	if i := strings.Index(path, "/releases?per_page=20&page="); i >= 0 {
		base, page := path[:i], path[i+len("/releases?per_page=20&page="):]
		if body, ok := a.responses[base+"/releases"]; ok {
			if page == "1" {
				return []byte(body), 200, nil
			}
			return []byte("[]"), 200, nil
		}
	}
	return nil, 404, nil
}

type parityBlobs map[string][]byte

func (b parityBlobs) Fetch(_ context.Context, path string) sourcecapture.FetchResult {
	if data, ok := b[path]; ok {
		return sourcecapture.FetchResult{Kind: "HTTP_200", StatusCode: 200, Body: data}
	}
	return sourcecapture.FetchResult{Kind: "HTTP_STATUS", StatusCode: 404}
}

func readParityFixture(t *testing.T, parts ...string) []byte {
	t.Helper()
	path := filepath.Join(append([]string{"testdata", "chartsources"}, parts...)...)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture %s: %v", path, err)
	}
	return raw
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

// TestChartSourceFixtureMatchesEmbeddedAndHelmTargets keeps the fixture copy of
// the six rows, the embedded chart-source table and the Helm values target
// table in step before any renewal.
func TestChartSourceFixtureMatchesEmbeddedAndHelmTargets(t *testing.T) {
	fixtureRaw := readParityFixture(t, "chart-sources.json")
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

// TestRenewedChartSourcesStayInStepWithHelmTargets renews rows of the six-row
// table using coveragereport.ParseLines (the same parser the CLI wires) and
// asserts that the renewed table loads cleanly and keeps every row in step
// with helmvalues.Targets.
func TestRenewedChartSourcesStayInStepWithHelmTargets(t *testing.T) {
	const (
		pinCM     = "922a06aa49ee4bb802db268ef72a174af70edd32"
		pinIstio  = "190ae921b848ec010b8be4457533837ed8fce258"
		newCM     = "1111111111111111111111111111111111111111"
		newIstio  = "2222222222222222222222222222222222222222"
		cmPath    = "deploy/charts/cert-manager/README.template.md"
		istioPath = "manifests/charts/gateway/README.md"
	)

	cmOld := readParityFixture(t, "identical", "old", "cert-manager.txt")
	cmNew := readParityFixture(t, "identical", "new", "cert-manager.txt")
	istioOld := readParityFixture(t, "identical", "old", "istio.txt")
	istioNew := readParityFixture(t, "identical", "new", "istio.txt")

	table, err := chartidentity.ParseSources(readParityFixture(t, "chart-sources.json"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range table.Records {
		for j := range table.Records[i].Evidence.Sources {
			switch table.Records[i].Evidence.Sources[j].ID {
			case "cert-manager-chart-readme":
				table.Records[i].Evidence.Sources[j].ContentDigest = sourcecorpus.SHA(cmOld)
			case "istio-gateway-chart-readme":
				table.Records[i].Evidence.Sources[j].ContentDigest = sourcecorpus.SHA(istioOld)
			}
		}
	}
	tableRaw, err := table.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	parsedLines, err := coveragereport.ParseLines(readParityFixture(t, "pinned-lines.json"))
	if err != nil {
		t.Fatalf("coveragereport.ParseLines(fixture): %v", err)
	}
	pinned := evidencerepin.PinnedLines{}
	for slug, proj := range parsedLines.Projects {
		pinned[slug] = proj.Lines
	}

	resp := map[string]string{}
	resp["/repos/cert-manager/cert-manager/releases"] = `[{"id":2,"tag_name":"v1.19.2","draft":false},{"id":1,"tag_name":"v1.19.1","draft":false}]`
	resp["/repos/cert-manager/cert-manager/git/ref/tags/v1.19.1"] = `{"object":{"sha":"` + pinCM + `","type":"commit"}}`
	resp["/repos/cert-manager/cert-manager/git/ref/tags/v1.19.2"] = `{"object":{"sha":"` + newCM + `","type":"commit"}}`
	resp["/repos/istio/istio/releases"] = `[{"id":2,"tag_name":"1.28.2","draft":false},{"id":1,"tag_name":"1.28.1","draft":false}]`
	resp["/repos/istio/istio/git/ref/tags/1.28.1"] = `{"object":{"sha":"` + pinIstio + `","type":"commit"}}`
	resp["/repos/istio/istio/git/ref/tags/1.28.2"] = `{"object":{"sha":"` + newIstio + `","type":"commit"}}`
	resp["/repos/external-secrets/external-secrets/releases"] = `[]`
	resp["/repos/kedacore/charts/releases"] = `[]`
	resp["/repos/metallb/metallb/releases"] = `[]`
	resp["/repos/open-telemetry/opentelemetry-helm-charts/releases"] = `[]`

	blobs := parityBlobs{}
	blobs["/cert-manager/cert-manager/"+pinCM+"/"+cmPath] = cmOld
	blobs["/cert-manager/cert-manager/"+newCM+"/"+cmPath] = cmNew
	blobs["/istio/istio/"+newIstio+"/"+istioPath] = istioNew

	now := func() time.Time { return time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC) }
	nextRaw, wl, err := evidencerepin.RenewChartSources(context.Background(), "cli/internal/chartidentity/data/chart-sources.json", tableRaw, pinned, parityAPI{responses: resp}, blobs, now, evidencerepin.DefaultMaxAge, evidencerepin.BaselineModeReleaseLine)
	if err != nil {
		t.Fatalf("RenewChartSources: %v", err)
	}
	if wl.TotalRows != 6 || wl.RenewedRows != 2 || wl.NotRenewedRows != 4 {
		t.Fatalf("unexpected renewal counts: %+v", wl)
	}

	nextTable, err := chartidentity.ParseSources(nextRaw)
	if err != nil {
		t.Fatalf("renewed table rejected by chartidentity.ParseSources: %v", err)
	}
	assertTableMatchesHelmTargets(t, nextTable)
}
