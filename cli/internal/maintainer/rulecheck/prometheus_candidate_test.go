// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"strings"
	"testing"
)

const (
	promCandidateFile = "prometheus-hetzner-hcloud-datacenter-label-drop-3-13-0-to-3-14-0.json"
	promPurl          = "pkg:github/prometheus/prometheus"
	promHcloudSD      = "component.prometheus.hetzner_hcloud_sd_present"
	promLabelRef      = "component.prometheus.hetzner_datacenter_label_referenced"
	promRuleID        = "prometheus.hetzner-hcloud-datacenter-label-dropped.3-13-0-to-3-14-0"
)

// promStatus evaluates the Hetzner label rule. A nil pointer leaves that fact
// out of the declaration.
func promStatus(t *testing.T, side, from, to string, scope, label *bool) string {
	t.Helper()
	var parts []string
	if scope != nil {
		parts = append(parts, depthBool(promHcloudSD, *scope))
	}
	if label != nil {
		parts = append(parts, depthBool(promLabelRef, *label))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{promPurl, from, ""})
	prop := depthSide(depthComponent{promPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{promPurl, from, facts})
		prop = depthSide(depthComponent{promPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, promCandidateFile, promRuleID), cur, prop).Status
}

func TestPrometheusCandidateValidates(t *testing.T) { depthValidates(t, promCandidateFile) }

func TestPrometheusHetznerRulePositiveBlocked(t *testing.T) {
	yes := true
	if got := promStatus(t, "proposed", "3.13.0", "3.14.0", &yes, &yes); got != "BLOCKED" {
		t.Fatalf("status=%s", got)
	}
}

func TestPrometheusHetznerRuleNegativePass(t *testing.T) {
	yes, no := true, false
	if got := promStatus(t, "proposed", "3.13.0", "3.14.0", &yes, &no); got != "PASS" {
		t.Fatalf("status=%s", got)
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestPrometheusHetznerRuleNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for name, tc := range map[string]struct {
		side, from, to string
		scope, label   *bool
	}{
		"no hcloud job, label declared anyway":     {"proposed", "3.13.0", "3.14.0", &no, &yes},
		"no hcloud job, label not referenced":      {"proposed", "3.13.0", "3.14.0", &no, &no},
		"scope fact missing, label referenced":     {"proposed", "3.13.0", "3.14.0", nil, &yes},
		"scope fact missing, label not referenced": {"proposed", "3.13.0", "3.14.0", nil, &no},
		"label fact missing":                       {"proposed", "3.13.0", "3.14.0", &yes, nil},
		"both facts missing":                       {"proposed", "3.13.0", "3.14.0", nil, nil},
		"previous hop, blocked values":             {"proposed", "3.12.0", "3.13.0", &yes, &yes},
		"previous hop, negative values":            {"proposed", "3.12.0", "3.13.0", &yes, &no},
		"next hop, blocked values":                 {"proposed", "3.14.0", "3.15.0", &yes, &yes},
		"next hop, negative values":                {"proposed", "3.14.0", "3.15.0", &yes, &no},
		"skipped hop":                              {"proposed", "3.13.0", "3.15.0", &yes, &yes},
		"target patch, blocked values":             {"proposed", "3.13.0", "3.14.1", &yes, &yes},
		"target patch, negative values":            {"proposed", "3.13.0", "3.14.1", &yes, &no},
		"source patch, blocked values":             {"proposed", "3.13.1", "3.14.0", &yes, &yes},
		"facts only on the current side, blocked":  {"current", "3.13.0", "3.14.0", &yes, &yes},
		"facts only on the current side, negative": {"current", "3.13.0", "3.14.0", &yes, &no},
	} {
		if got := promStatus(t, tc.side, tc.from, tc.to, tc.scope, tc.label); got == "BLOCKED" || got == "PASS" {
			t.Fatalf("%s: status=%s", name, got)
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestPrometheusHetznerRuleUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, facts := range []string{
		depthFacts(depthBool(promHcloudSD, true), `{"id":"`+promLabelRef+`","state":"unsupported"}`),
		depthFacts(`{"id":"`+promHcloudSD+`","state":"unsupported"}`, depthBool(promLabelRef, true)),
	} {
		cur := depthSide(depthComponent{promPurl, "3.13.0", ""})
		prop := depthSide(depthComponent{promPurl, "3.14.0", facts})
		got := depthEngine(t, depthEntry(t, promCandidateFile, promRuleID), cur, prop).Status
		if got == "BLOCKED" || got == "PASS" {
			t.Fatalf("status=%s", got)
		}
	}
}

func TestPrometheusCandidateEvidenceAndWording(t *testing.T) {
	entry := depthEntry(t, promCandidateFile, promRuleID)
	depthPinned(t, entry, "bbec65ff1057604d88d9bcd114cb48f9fa469a42")
	for _, want := range []string{"declared by the caller", "PASS means only that the declared facts show no known issue; nothing is claimed beyond what the source says"} {
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("description lost %q", want)
		}
	}
	if !strings.Contains(string(entry.Rule), "2026-12-11T12:00:00Z") || !strings.Contains(string(entry.Rule), "2027-03-11T12:00:00Z") {
		t.Fatal("review window changed")
	}
}

// The candidate must carry no vendor or model name; the deny-list is built
// from pieces so this file carries none of the words.
func TestPrometheusCandidateCarriesNoVendorOrModelName(t *testing.T) {
	var denied []string
	for _, p := range [][]string{{"cla", "ude"}, {"co", "dex"}, {"anthr", "opic"}, {"open", "ai"}, {"g", "pt"}, {"fa", "ble"}, {"as", "tra"}, {"son", "net"}, {"op", "us"}, {"hai", "ku"}} {
		denied = append(denied, strings.Join(p, ""))
	}
	raw, _ := depthEntries(t, promCandidateFile)
	text := strings.ToLower(string(raw))
	for _, word := range denied {
		if strings.Contains(text, word) {
			t.Fatalf("candidate carries a denied name")
		}
	}
}
