// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
)

// The file is parsed once however many entries it holds, and entries that give
// the same input are evaluated once. This test is not parallel: it reads a
// counter of the package.
func TestPromInputsOfManyEntries(t *testing.T) {
	const entries = 2000
	var file strings.Builder
	file.WriteString("remote_write:\n")
	for i := range entries {
		fmt.Fprintf(&file, "- name: a%d\n  url: http://r.example\n", i)
	}
	file.WriteString("- name: other\n  enable_http2: true\nscrape_configs:\n")
	for i := range entries {
		fmt.Fprintf(&file, "- job_name: j%d\n  scrape_classic_histograms: true\n", i)
	}
	raw := []byte(file.String())
	sections, ok := cncfprepare.SplitPrometheusConfig(raw)
	if !ok || len(sections.RemoteWriteNames) != entries+1 || len(sections.ScrapeConfigs) != entries {
		t.Fatalf("%v %d %d", ok, len(sections.RemoteWriteNames), len(sections.ScrapeConfigs))
	}
	before := cncfprepare.PrometheusRemoteWriteParses.Load()
	inputs, _ := promInputs(cncfprepare.PrometheusRemoteWriteHTTP2UnsatisfiedFact, raw, sections,
		cncfprepare.PrometheusRemoteWriteHTTP2From, cncfprepare.PrometheusRemoteWriteHTTP2To)
	if got := cncfprepare.PrometheusRemoteWriteParses.Load() - before; got != 1 {
		t.Errorf("parses: %d", got)
	}
	// Omitted and true, each with the need for HTTP/2 and without it.
	if len(inputs) < 2 || len(inputs) > 4 {
		t.Errorf("remote write inputs: %d", len(inputs))
	}
	inputs, _ = promInputs(cncfprepare.PrometheusScrapeKeyFact, raw, sections,
		cncfprepare.PrometheusRemoteWriteHTTP2From, cncfprepare.PrometheusRemoteWriteHTTP2To)
	if len(inputs) != 1 {
		t.Errorf("scrape inputs: %d", len(inputs))
	}
}
