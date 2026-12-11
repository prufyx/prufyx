// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"encoding/json"
	"strings"
	"testing"
)

const (
	certManagerDeepFile = "cert-manager-release-notes-predicates-1-17-0-to-1-21-0.json"
	certManagerDeepPurl = "pkg:github/cert-manager/cert-manager"

	certManagerDeepSARefFact   = "component.cert_manager.service_account_ref_names_controller_service_account"
	certManagerDeepSARBACFact  = "component.cert_manager.controller_service_account_token_create_rbac_present"
	certManagerDeepPortFact    = "component.cert_manager.metrics_service_port_name_old_referenced"
	certManagerDeepRenewFact   = "component.cert_manager.certificate_renewal_policy_disabled_present"
	certManagerDeepMultiFact   = "component.cert_manager.http01_ingress_solver_multiple_selection_options_set"
	certManagerDeepIngressFact = "component.cert_manager.http01_ingress_solver_present"
	certManagerDeepNginxFact   = "component.cert_manager.ingress_nginx_strict_path_validation_active"
	certManagerDeepIssuerFact  = "component.cert_manager.certificate_issuer_ref_kind_or_group_omitted"

	certManagerDeepSARBACID = "cert-manager.controller-sa-token-rbac-removed.1-20-0-to-1-21-0"
	certManagerDeepPortID   = "cert-manager.metrics-service-port-name-renamed.1-20-0-to-1-21-0"
	certManagerDeepRenewID  = "cert-manager.renewal-policy-disabled-controller-panic.1-20-0-to-1-21-0"
	certManagerDeepMultiID  = "cert-manager.http01-multiple-ingress-options-rejected.1-18-0-to-1-19-0"
	certManagerDeepNginxID  = "cert-manager.http01-exact-path-type-ingress-nginx-strict-validation.1-17-0-to-1-18-0"
	certManagerDeepIssuerID = "cert-manager.issuerref-kind-group-omitted-renewed.1-18-0-to-1-19-0"

	certManagerDeepRev    = "b1953e8656dda86881310c4a067ad87e4ddcc1dd"
	certManagerDeepUpg    = "fd8b2fb1b228ca8c926bcde9e9d63dabc2614b29cc8c76ce49547ed5b248736b"
	certManagerDeepRN21   = "94e036ecb27a589f80e853c6c5ca7b56e6e534d49a39d9bffe689af459008555"
	certManagerDeepRN19   = "cec3a371b616ccf43cb187f6f7c5da3f5c25fba763e247a68d69af8d0a4262a7"
	certManagerDeepRN18   = "2d13485df448ff795f93c41ad450763a8da3e545cfd547c85aed67626912c52a"
	certManagerDeepLookup = "reason to look, not proof"
)

// certManagerDeepRule is one candidate rule: an optional guard fact read with
// the value true, and one condition fact whose blockValue blocks.
type certManagerDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string
}

var certManagerDeepRules = []certManagerDeepRule{
	{certManagerDeepSARBACID, certManagerDeepSARefFact, certManagerDeepSARBACFact, false, "1.20.0", "1.21.0", "1.19.0", "1.20.0", "1.21.0", "1.22.0", "1.22.0"},
	{certManagerDeepPortID, "", certManagerDeepPortFact, true, "1.20.0", "1.21.0", "1.19.0", "1.20.0", "1.21.0", "1.22.0", "1.22.0"},
	{certManagerDeepRenewID, "", certManagerDeepRenewFact, true, "1.20.0", "1.21.0", "1.19.0", "1.20.0", "1.21.0", "1.22.0", "1.22.0"},
	{certManagerDeepMultiID, "", certManagerDeepMultiFact, true, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
	{certManagerDeepNginxID, certManagerDeepIngressFact, certManagerDeepNginxFact, true, "1.17.0", "1.18.0", "1.16.0", "1.17.0", "1.18.0", "1.19.0", "1.19.0"},
	{certManagerDeepIssuerID, "", certManagerDeepIssuerFact, true, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
}

// certManagerDeepNearMiss is one input that must stay unresolved. A nil
// pointer leaves that fact out of the declaration.
type certManagerDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// certManagerDeepStatus evaluates one rule. A guard is declared only when the
// rule has one.
func certManagerDeepStatus(t *testing.T, r certManagerDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{certManagerDeepPurl, from, ""})
	prop := depthSide(depthComponent{certManagerDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{certManagerDeepPurl, from, facts})
		prop = depthSide(depthComponent{certManagerDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, certManagerDeepFile, r.id), cur, prop).Status
}

func TestCertManagerDeepCandidateValidates(t *testing.T) { depthValidates(t, certManagerDeepFile) }

func TestCertManagerDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range certManagerDeepRules {
		block := r.blockValue
		if got := certManagerDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestCertManagerDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range certManagerDeepRules {
		ok := !r.blockValue
		if got := certManagerDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestCertManagerDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range certManagerDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []certManagerDeepNearMiss{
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
				certManagerDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				certManagerDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				certManagerDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				certManagerDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				certManagerDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := certManagerDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestCertManagerDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range certManagerDeepRules {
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
			cur := depthSide(depthComponent{certManagerDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{certManagerDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, certManagerDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestCertManagerDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, certManagerDeepFile,
		map[string][]string{
			certManagerDeepSARBACID: {certManagerDeepRev, certManagerDeepUpg, certManagerDeepRN21},
			certManagerDeepPortID:   {certManagerDeepRev, certManagerDeepUpg, certManagerDeepRN21},
			certManagerDeepRenewID:  {certManagerDeepRev, certManagerDeepRN21},
			certManagerDeepMultiID:  {certManagerDeepRev, certManagerDeepRN19},
			certManagerDeepNginxID:  {certManagerDeepRev, certManagerDeepRN18},
			certManagerDeepIssuerID: {certManagerDeepRev, certManagerDeepRN19},
		},
		map[string]string{
			certManagerDeepSARBACID: "you must now either create your own `Role`/`RoleBinding` granting `serviceaccounts/token: create`",
			certManagerDeepPortID:   "The controller Service metrics port has been renamed from `tcp-prometheus-servicemonitor` to `http-metrics`",
			certManagerDeepRenewID:  "Avoid controller panic if a Certificate sets spec.renewal.policy=Disabled",
			certManagerDeepMultiID:  "Enforced ACME HTTP-01 solver validation to properly reject configurations when multiple ingress options (`class`, `ingressClassName`, `name`) are specified simultaneously",
			certManagerDeepNginxID:  "This change is incompatible with certain versions and configurations of the `ingress-nginx` Ingress controller",
			certManagerDeepIssuerID: "There is a bug in `v1.19.0` which may cause certificates to be re-issued unnecessarily",
		})
}

// Where the effect depends on state the engine does not see, the text says
// that BLOCKED is a reason to look.
func TestCertManagerDeepScopeStatements(t *testing.T) {
	for _, id := range []string{certManagerDeepSARBACID, certManagerDeepNginxID, certManagerDeepIssuerID} {
		if !strings.Contains(depthEntry(t, certManagerDeepFile, id).Description, certManagerDeepLookup) {
			t.Fatalf("%s: description lost the scope statement", id)
		}
	}
	entry := depthEntry(t, certManagerDeepFile, certManagerDeepPortID)
	if !strings.Contains(entry.Description, "shipped cert-manager values check") {
		t.Fatal("description lost the pointer to the shipped values check")
	}
}

// Each rule names its hop exactly, reads proposed-side bool facts of its own
// component and cites a pinned file of the documentation repository.
func TestCertManagerDeepRulesNameTheirHopAndFacts(t *testing.T) {
	_, entries := depthEntries(t, certManagerDeepFile)
	if len(entries) != len(certManagerDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(certManagerDeepRules))
	}
	for _, r := range certManagerDeepRules {
		entry := depthEntry(t, certManagerDeepFile, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Evidence struct {
				Sources []struct {
					URL      string `json:"url"`
					Revision string `json:"revision"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != certManagerDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != certManagerDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if len(body.Evidence.Sources) == 0 {
			t.Fatalf("%s: no sources", r.id)
		}
		for _, source := range body.Evidence.Sources {
			if source.Revision != certManagerDeepRev || !strings.HasPrefix(source.URL, "https://github.com/cert-manager/website/blob/"+certManagerDeepRev+"/content/docs/releases/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
		}
	}
}

func TestCertManagerDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, certManagerDeepFile)
}
