// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "testing"

// The published 2.55.1 -> 3.14.0 scrape key and Alertmanager rules need their
// pair admitted by the preparers; neighbouring pairs stay outside.
func TestPreparePrometheusAdmits2551To3140(t *testing.T) {
	scrape, err := PreparePrometheusScrapeConfig([]byte("job_name: j\nscrape_classic_histograms: true\n"), "j", "2.55.1", PrometheusLatestTo, true, true)
	if err != nil || scrape.State != StatePrepared || scrape.Reason != ReasonPrometheusOldKeyPresent {
		t.Fatalf("scrape=%#v err=%v", scrape, err)
	}
	alert, err := PreparePrometheusAlertmanagerConfig([]byte("api_version: v1\nscheme: http\n"), "2.55.1", PrometheusLatestTo, true, true)
	if err != nil || alert.State != StatePrepared || alert.Reason != ReasonPrometheusAlertmanagerAPIV1Present {
		t.Fatalf("alert=%#v err=%v", alert, err)
	}
	for _, pair := range [][2]string{{"2.55.0", PrometheusLatestTo}, {"2.55.1", "3.13.3"}, {"2.55.1", "3.14.1"}} {
		scrape, err := PreparePrometheusScrapeConfig([]byte("job_name: j\nscrape_classic_histograms: true\n"), "j", pair[0], pair[1], true, true)
		if err != nil || scrape.State != StateUnknown {
			t.Fatalf("pair=%v scrape=%#v err=%v", pair, scrape, err)
		}
	}
}
