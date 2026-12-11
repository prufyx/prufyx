// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import "testing"

const (
	istioCandidateFile = "istio-upgrade-notes-predicates-1-27-to-1-30.json"
	istioPurl          = "pkg:github/istio/istio"
	gatewayAPIPurl     = "pkg:github/kubernetes-sigs/gateway-api"
	istioProviders     = "component.istio.lightstep_or_opencensus_provider_present"
	istioBackendTLS    = "component.istio.backendtlspolicy_v1alpha3_present"
	istioTLSRoute      = "component.istio.gateway_api_tlsroute_or_referencegrant_present"
	istioProvidersID   = "istio.lightstep-opencensus-providers-removed.1-26-0-to-1-27-0"
	istioBackendTLSID  = "istio.backendtlspolicy-v1alpha3-removed.1-27-0-to-1-28-0"
	istioGatewayID     = "istio.gateway-api-crds-1-5-required.1-29-0-to-1-30-0"
)

// istioBoolStatus evaluates one of the two bool-fact removal rules.
func istioBoolStatus(t *testing.T, id, fact, side, from, to string, value *bool) string {
	t.Helper()
	facts := ""
	if value != nil {
		facts = depthBool(fact, *value)
	}
	cur := depthSide(depthComponent{istioPurl, from, ""})
	prop := depthSide(depthComponent{istioPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{istioPurl, from, facts})
		prop = depthSide(depthComponent{istioPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, istioCandidateFile, id), cur, prop).Status
}

func TestIstioCandidateValidates(t *testing.T) { depthValidates(t, istioCandidateFile) }

var istioBoolRules = []struct{ id, fact, from, to, prevFrom, prevTo, nextFrom, nextTo string }{
	{istioProvidersID, istioProviders, "1.26.0", "1.27.0", "1.25.0", "1.26.0", "1.27.0", "1.28.0"},
	{istioBackendTLSID, istioBackendTLS, "1.27.0", "1.28.0", "1.26.0", "1.27.0", "1.28.0", "1.29.0"},
}

func TestIstioCandidateBoolRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range istioBoolRules {
		if got := istioBoolStatus(t, r.id, r.fact, "proposed", r.from, r.to, &yes); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestIstioCandidateBoolRulesNegativePass(t *testing.T) {
	no := false
	for _, r := range istioBoolRules {
		if got := istioBoolStatus(t, r.id, r.fact, "proposed", r.from, r.to, &no); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestIstioCandidateBoolRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range istioBoolRules {
		for name, tc := range map[string]struct {
			side, from, to string
			value          *bool
		}{
			"previous hop, blocked value":         {"proposed", r.prevFrom, r.prevTo, &yes},
			"previous hop, negative value":        {"proposed", r.prevFrom, r.prevTo, &no},
			"next hop, blocked value":             {"proposed", r.nextFrom, r.nextTo, &yes},
			"next hop, negative value":            {"proposed", r.nextFrom, r.nextTo, &no},
			"target patch, blocked value":         {"proposed", r.from, r.to[:len(r.to)-1] + "1", &yes},
			"target patch, negative value":        {"proposed", r.from, r.to[:len(r.to)-1] + "1", &no},
			"source patch, blocked value":         {"proposed", r.from[:len(r.from)-1] + "1", r.to, &yes},
			"fact missing":                        {"proposed", r.from, r.to, nil},
			"fact only on the current side (yes)": {"current", r.from, r.to, &yes},
			"fact only on the current side (no)":  {"current", r.from, r.to, &no},
		} {
			if got := istioBoolStatus(t, r.id, r.fact, tc.side, tc.from, tc.to, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, name, got)
			}
		}
	}
}

// istioGatewayStatus evaluates the Gateway API lower-bound rule. guard nil
// leaves the scope fact out; gateway "" leaves the Gateway API component out.
func istioGatewayStatus(t *testing.T, side, from, to string, guard *bool, gateway string) string {
	t.Helper()
	facts := ""
	if guard != nil {
		facts = depthBool(istioTLSRoute, *guard)
	}
	withGateway := func(c depthComponent) string {
		if gateway == "" {
			return depthSide(c)
		}
		return depthSide(c, depthComponent{gatewayAPIPurl, gateway, ""})
	}
	cur := depthSide(depthComponent{istioPurl, from, ""})
	prop := withGateway(depthComponent{istioPurl, to, facts})
	if side == "current" {
		cur = withGateway(depthComponent{istioPurl, from, facts})
		prop = depthSide(depthComponent{istioPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, istioCandidateFile, istioGatewayID), cur, prop).Status
}

func TestIstioGatewayRulePositiveBlocked(t *testing.T) {
	yes := true
	for _, v := range []string{"1.4.1", "1.0.0", "1.4.99"} {
		if got := istioGatewayStatus(t, "proposed", "1.29.0", "1.30.0", &yes, v); got != "BLOCKED" {
			t.Fatalf("gateway-api %s: status=%s", v, got)
		}
	}
}

func TestIstioGatewayRuleNegativePass(t *testing.T) {
	yes := true
	for _, v := range []string{"1.5.0", "1.5.1"} {
		if got := istioGatewayStatus(t, "proposed", "1.29.0", "1.30.0", &yes, v); got != "PASS" {
			t.Fatalf("gateway-api %s: status=%s", v, got)
		}
	}
}

func TestIstioGatewayRuleNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for name, tc := range map[string]struct {
		side, from, to string
		guard          *bool
		gateway        string
	}{
		"scope fact false, old gateway-api":   {"proposed", "1.29.0", "1.30.0", &no, "1.4.1"},
		"scope fact false, new gateway-api":   {"proposed", "1.29.0", "1.30.0", &no, "1.5.1"},
		"scope fact missing, old gateway-api": {"proposed", "1.29.0", "1.30.0", nil, "1.4.1"},
		"gateway-api not declared":            {"proposed", "1.29.0", "1.30.0", &yes, ""},
		"previous hop, old gateway-api":       {"proposed", "1.28.0", "1.29.0", &yes, "1.4.1"},
		"previous hop, new gateway-api":       {"proposed", "1.28.0", "1.29.0", &yes, "1.5.1"},
		"next hop, old gateway-api":           {"proposed", "1.30.0", "1.31.0", &yes, "1.4.1"},
		"target patch, old gateway-api":       {"proposed", "1.29.0", "1.30.1", &yes, "1.4.1"},
		"source patch, old gateway-api":       {"proposed", "1.29.1", "1.30.0", &yes, "1.4.1"},
		"facts only on the current side":      {"current", "1.29.0", "1.30.0", &yes, "1.4.1"},
	} {
		if got := istioGatewayStatus(t, tc.side, tc.from, tc.to, tc.guard, tc.gateway); got == "BLOCKED" || got == "PASS" {
			t.Fatalf("%s: status=%s", name, got)
		}
	}
}

func TestIstioCandidateEvidenceAndWording(t *testing.T) {
	depthPinned(t, depthEntry(t, istioCandidateFile, istioProvidersID), "315487e71035a9ad8045f05ec314b5c9cf061a35")
	depthPinned(t, depthEntry(t, istioCandidateFile, istioBackendTLSID), "ce91f4d106204cee0e2d552da3692eda98d4e98f")
	depthPinned(t, depthEntry(t, istioCandidateFile, istioGatewayID), "c9976158cad45e79d5afb31b995bfdd255a8be0d")
}
