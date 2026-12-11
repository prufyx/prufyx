// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	ingressNginxDeepFile = "ingress-nginx-release-notes-predicates-1-8-0-to-1-12-0.json"
	ingressNginxDeepPurl = "pkg:github/kubernetes/ingress-nginx"

	ingressNginxDeepFactAjpBackendProtocolUsed              = "component.ingress_nginx.ajp_backend_protocol_used"
	ingressNginxDeepFactAllowCrossNamespaceResourcesEnabled = "component.ingress_nginx.allow_cross_namespace_resources_enabled"
	ingressNginxDeepFactAllowSnippetAnnotationsEnabled      = "component.ingress_nginx.allow_snippet_annotations_enabled"
	ingressNginxDeepFactChrootImageUsed                     = "component.ingress_nginx.chroot_image_used"
	ingressNginxDeepFactCrossNamespaceResourceReferenceUsed = "component.ingress_nginx.cross_namespace_resource_reference_used"
	ingressNginxDeepFactEnableMetricsArgSet                 = "component.ingress_nginx.enable_metrics_arg_set"
	ingressNginxDeepFactGlobalRateLimitOptionSet            = "component.ingress_nginx.global_rate_limit_option_set"
	ingressNginxDeepFactLegacyGeoipEnabled                  = "component.ingress_nginx.legacy_geoip_enabled"
	ingressNginxDeepFactLuaPluginsConfigured                = "component.ingress_nginx.lua_plugins_configured"
	ingressNginxDeepFactMetricsScrapeDeclared               = "component.ingress_nginx.metrics_scrape_declared"
	ingressNginxDeepFactOpentracingOrZipkinConfigured       = "component.ingress_nginx.opentracing_or_zipkin_configured"
	ingressNginxDeepFactRemovedLatencyMetricReferenced      = "component.ingress_nginx.removed_latency_metric_referenced"
	ingressNginxDeepFactSnippetAnnotationUsed               = "component.ingress_nginx.snippet_annotation_used"

	ingressNginxDeepID1  = "ingress-nginx.ajp-backend-protocol-removed.1-8-0-to-1-9-0"
	ingressNginxDeepID2  = "ingress-nginx.user-snippets-disabled-by-default.1-8-0-to-1-9-0"
	ingressNginxDeepID3  = "ingress-nginx.opentracing-zipkin-dropped.1-9-0-to-1-10-0"
	ingressNginxDeepID4  = "ingress-nginx.legacy-geoip-dropped.1-9-0-to-1-10-0"
	ingressNginxDeepID5  = "ingress-nginx.chroot-image-unsupported.1-9-0-to-1-10-0"
	ingressNginxDeepID6  = "ingress-nginx.global-rate-limit-removed.1-11-0-to-1-12-0"
	ingressNginxDeepID7  = "ingress-nginx.lua-plugins-removed.1-11-0-to-1-12-0"
	ingressNginxDeepID8  = "ingress-nginx.metrics-disabled-by-default.1-11-0-to-1-12-0"
	ingressNginxDeepID9  = "ingress-nginx.cross-namespace-resources-disabled-by-default.1-11-0-to-1-12-0"
	ingressNginxDeepID10 = "ingress-nginx.upstream-latency-metric-removed.1-11-0-to-1-12-0"

	ingressNginxDeepRev      = "dbb11b92ddb77bee9c35e462479129354c84f939"
	ingressNginxDeepDigCl110 = "cc7d1eb644dc64949433de78fe30dc99d291a5e2102b57fd39d71c976f6af87e"
	ingressNginxDeepDigCl112 = "6ca39f3352fed0ac15e1e211b92934e63fb4332e0a702132c7937b0d0919e143"
	ingressNginxDeepDigCl19  = "8785326c585cfdd4c8ed0c943f2d8332d8f02cc477dda7cb385a9a300494f565"
	ingressNginxDeepDigCm    = "f0bbf0b57bc10fa4549069426fd30b8d55412643831ab5bb646df0de677606de"
)

// ingressNginxDeepRule is one candidate rule: an optional guard fact read with the
// value true, and one condition fact whose blockValue blocks.
type ingressNginxDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string
}

var ingressNginxDeepRules = []ingressNginxDeepRule{
	{ingressNginxDeepID1, "", ingressNginxDeepFactAjpBackendProtocolUsed, true, "1.8.0", "1.9.0", "1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.10.0"},
	{ingressNginxDeepID2, ingressNginxDeepFactSnippetAnnotationUsed, ingressNginxDeepFactAllowSnippetAnnotationsEnabled, false, "1.8.0", "1.9.0", "1.7.0", "1.8.0", "1.9.0", "1.10.0", "1.10.0"},
	{ingressNginxDeepID3, "", ingressNginxDeepFactOpentracingOrZipkinConfigured, true, "1.9.0", "1.10.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.11.0"},
	{ingressNginxDeepID4, "", ingressNginxDeepFactLegacyGeoipEnabled, true, "1.9.0", "1.10.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.11.0"},
	{ingressNginxDeepID5, "", ingressNginxDeepFactChrootImageUsed, true, "1.9.0", "1.10.0", "1.8.0", "1.9.0", "1.10.0", "1.11.0", "1.11.0"},
	{ingressNginxDeepID6, "", ingressNginxDeepFactGlobalRateLimitOptionSet, true, "1.11.0", "1.12.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.13.0"},
	{ingressNginxDeepID7, "", ingressNginxDeepFactLuaPluginsConfigured, true, "1.11.0", "1.12.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.13.0"},
	{ingressNginxDeepID8, ingressNginxDeepFactMetricsScrapeDeclared, ingressNginxDeepFactEnableMetricsArgSet, false, "1.11.0", "1.12.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.13.0"},
	{ingressNginxDeepID9, ingressNginxDeepFactCrossNamespaceResourceReferenceUsed, ingressNginxDeepFactAllowCrossNamespaceResourcesEnabled, false, "1.11.0", "1.12.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.13.0"},
	{ingressNginxDeepID10, "", ingressNginxDeepFactRemovedLatencyMetricReferenced, true, "1.11.0", "1.12.0", "1.10.0", "1.11.0", "1.12.0", "1.13.0", "1.13.0"},
}

// ingressNginxDeepNearMiss is one input that must stay unresolved. A nil pointer
// leaves that fact out of the declaration.
type ingressNginxDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// ingressNginxDeepStatus evaluates one rule. A guard is declared only when the rule
// has one.
func ingressNginxDeepStatus(t *testing.T, r ingressNginxDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{ingressNginxDeepPurl, from, ""})
	prop := depthSide(depthComponent{ingressNginxDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{ingressNginxDeepPurl, from, facts})
		prop = depthSide(depthComponent{ingressNginxDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, ingressNginxDeepFile, r.id), cur, prop).Status
}

func TestIngressNginxDeepCandidateValidates(t *testing.T) { depthValidates(t, ingressNginxDeepFile) }

func TestIngressNginxDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range ingressNginxDeepRules {
		block := r.blockValue
		if got := ingressNginxDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestIngressNginxDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range ingressNginxDeepRules {
		ok := !r.blockValue
		if got := ingressNginxDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestIngressNginxDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range ingressNginxDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []ingressNginxDeepNearMiss{
			{"previous hop, blocking value", "proposed", r.prevFrom, r.prevTo, &yes, &block},
			{"previous hop, negative value", "proposed", r.prevFrom, r.prevTo, &yes, &ok},
			{"next hop, blocking value", "proposed", r.nextFrom, r.nextTo, &yes, &block},
			{"next hop, negative value", "proposed", r.nextFrom, r.nextTo, &yes, &ok},
			{"skipped hop, blocking value", "proposed", r.from, r.skipTo, &yes, &block},
			{"skipped hop, negative value", "proposed", r.from, r.skipTo, &yes, &ok},
			{"target patch, blocking value", "proposed", r.from, depthPatch(r.to), &yes, &block},
			{"target patch, negative value", "proposed", r.from, depthPatch(r.to), &yes, &ok},
			{"source patch, blocking value", "proposed", depthPatch(r.from), r.to, &yes, &block},
			{"source patch, negative value", "proposed", depthPatch(r.from), r.to, &yes, &ok},
			{"condition fact missing", "proposed", r.from, r.to, &yes, nil},
			{"facts only on the current side, blocking value", "current", r.from, r.to, &yes, &block},
			{"facts only on the current side, negative value", "current", r.from, r.to, &yes, &ok},
		}
		if r.guard != "" {
			cases = append(cases,
				ingressNginxDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				ingressNginxDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				ingressNginxDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				ingressNginxDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				ingressNginxDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := ingressNginxDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestIngressNginxDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range ingressNginxDeepRules {
		unsupported := func(id string) string { return `{"id":"` + id + `","state":"unsupported"}` }
		var sets []string
		sets = append(sets, depthFacts(unsupported(r.fact)))
		if r.guard != "" {
			sets = append(sets,
				depthFacts(depthBool(r.guard, true), unsupported(r.fact)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, r.blockValue)),
				depthFacts(unsupported(r.guard), depthBool(r.fact, !r.blockValue)),
			)
		}
		for _, facts := range sets {
			cur := depthSide(depthComponent{ingressNginxDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{ingressNginxDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, ingressNginxDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestIngressNginxDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, ingressNginxDeepFile,
		map[string][]string{
			ingressNginxDeepID1:  {ingressNginxDeepRev, ingressNginxDeepDigCl19},
			ingressNginxDeepID2:  {ingressNginxDeepRev, ingressNginxDeepDigCl19, ingressNginxDeepDigCm},
			ingressNginxDeepID3:  {ingressNginxDeepRev, ingressNginxDeepDigCl110},
			ingressNginxDeepID4:  {ingressNginxDeepRev, ingressNginxDeepDigCl110},
			ingressNginxDeepID5:  {ingressNginxDeepRev, ingressNginxDeepDigCl110},
			ingressNginxDeepID6:  {ingressNginxDeepRev, ingressNginxDeepDigCl112},
			ingressNginxDeepID7:  {ingressNginxDeepRev, ingressNginxDeepDigCl112},
			ingressNginxDeepID8:  {ingressNginxDeepRev, ingressNginxDeepDigCl112},
			ingressNginxDeepID9:  {ingressNginxDeepRev, ingressNginxDeepDigCl112, ingressNginxDeepDigCm},
			ingressNginxDeepID10: {ingressNginxDeepRev, ingressNginxDeepDigCl112},
		},
		map[string]string{
			ingressNginxDeepID1:  "Deprecate and remove AJP support (#10158)",
			ingressNginxDeepID2:  "Disable user snippets per default (#10393)",
			ingressNginxDeepID3:  "This version dropped Opentracing and zipkin modules, just Opentelemetry is supported",
			ingressNginxDeepID4:  "This version dropped support for GeoIP (legacy). Only GeoIP2 is supported",
			ingressNginxDeepID5:  "This version does not support chroot image, this will be fixed on a future minor patch release",
			ingressNginxDeepID6:  "Remove global-rate-limit feature (#11851)",
			ingressNginxDeepID7:  "Remove 3rd party lua plugin support (#11821)",
			ingressNginxDeepID8:  "`--enable-metrics` gets disabled by default",
			ingressNginxDeepID9:  "`allow-cross-namespace-resources` gets disabled by default",
			ingressNginxDeepID10: "This metric has already been deprecated and is now getting removed.",
		})
}

// Where the effect depends on state the engine does not see, the text says
// that BLOCKED is a reason to look.
func TestIngressNginxDeepScopeStatements(t *testing.T) {
	for _, r := range ingressNginxDeepRules {
		entry := depthEntry(t, ingressNginxDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads proposed-side bool facts of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestIngressNginxDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, ingressNginxDeepFile)
	if len(entries) != len(ingressNginxDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(ingressNginxDeepRules))
	}
	for _, r := range ingressNginxDeepRules {
		entry := depthEntry(t, ingressNginxDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					ID       string `json:"id"`
					URL      string `json:"url"`
					Revision string `json:"revision"`
					Digest   string `json:"contentDigest"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != ingressNginxDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		wantFacts := 1
		if r.guard != "" {
			wantFacts = 2
		}
		if len(entry.RequiredFacts) != wantFacts {
			t.Fatalf("%s: %d required facts, want %d", r.id, len(entry.RequiredFacts), wantFacts)
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != ingressNginxDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
			if fact.ID != r.fact && fact.ID != r.guard {
				t.Fatalf("%s: unexpected fact %s", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.Revision != ingressNginxDeepRev || !strings.HasPrefix(source.URL, "https://github.com/kubernetes/ingress-nginx/blob/"+ingressNginxDeepRev+"/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestIngressNginxDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, ingressNginxDeepFile)
}
