// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"strings"
	"testing"
)

const (
	daprCandidateFile = "dapr-release-notes-predicates-1-14-0-to-1-19-0.json"
	daprPurl          = "pkg:github/dapr/dapr"

	daprScheduler = "component.dapr.scheduler_service_present"
	daprActors    = "component.dapr.actor_state_store_component_present"
	daprCRDsFirst = "component.dapr.helm_upgrade_crds_applied_first"
	daprRequires  = "component.dapr.workflow_access_policy_requires_field_present"
	daprSolaceTLS = "component.dapr.solace_amqp_tls_settings_on_plain_url_present"

	daprSchedulerID = "dapr.scheduler-data-directory-removed.1-14-0-to-1-15-0"
	daprActorsID    = "dapr.actor-statestore-reminders-need-migration.1-14-0-to-1-15-0"
	daprRequiresID  = "dapr.workflow-access-policy-requires-dropped-without-crd-update.1-18-0-to-1-19-0"
	daprSolaceID    = "dapr.solace-amqp-tls-settings-rejected-on-plain-url.1-18-0-to-1-19-0"

	daprRev = "5d28ef822fca8c2d104d0ee33d8b64c0c4c47bb4"
)

var daprSingleRules = []depthSingleRule{
	{daprCandidateFile, daprPurl, daprSchedulerID, daprScheduler, "1.14.0", "1.15.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.16.0"},
	{daprCandidateFile, daprPurl, daprActorsID, daprActors, "1.14.0", "1.15.0", "1.13.0", "1.14.0", "1.15.0", "1.16.0", "1.16.0"},
	{daprCandidateFile, daprPurl, daprSolaceID, daprSolaceTLS, "1.18.0", "1.19.0", "1.17.0", "1.18.0", "1.19.0", "1.20.0", "1.20.0"},
}

func TestDaprCandidateValidates(t *testing.T) { depthValidates(t, daprCandidateFile) }

func TestDaprSingleFactRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, daprSingleRules) }

func TestDaprSingleFactRulesNegativePass(t *testing.T) { depthSingleNegative(t, daprSingleRules) }

func TestDaprSingleFactRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, daprSingleRules)
}

func TestDaprSingleFactRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, daprSingleRules)
}

// daprRequiresStatus evaluates the WorkflowAccessPolicy rule. A nil pointer
// leaves that fact out of the declaration.
func daprRequiresStatus(t *testing.T, side, from, to string, crds, requires *bool) string {
	t.Helper()
	var parts []string
	if crds != nil {
		parts = append(parts, depthBool(daprCRDsFirst, *crds))
	}
	if requires != nil {
		parts = append(parts, depthBool(daprRequires, *requires))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{daprPurl, from, ""})
	prop := depthSide(depthComponent{daprPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{daprPurl, from, facts})
		prop = depthSide(depthComponent{daprPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, daprCandidateFile, daprRequiresID), cur, prop).Status
}

func TestDaprRequiresRulePositiveBlocked(t *testing.T) {
	yes, no := true, false
	if got := daprRequiresStatus(t, "proposed", "1.18.0", "1.19.0", &no, &yes); got != "BLOCKED" {
		t.Fatalf("status=%s", got)
	}
}

func TestDaprRequiresRuleNegativePass(t *testing.T) {
	no := false
	if got := daprRequiresStatus(t, "proposed", "1.18.0", "1.19.0", &no, &no); got != "PASS" {
		t.Fatalf("status=%s", got)
	}
}

func TestDaprRequiresRuleNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		name           string
		side, from, to string
		crds, requires *bool
	}{
		{"CRDs applied first, requires present", "proposed", "1.18.0", "1.19.0", &yes, &yes},
		{"CRDs applied first, no requires", "proposed", "1.18.0", "1.19.0", &yes, &no},
		{"CRD fact missing, requires present", "proposed", "1.18.0", "1.19.0", nil, &yes},
		{"CRD fact missing, no requires", "proposed", "1.18.0", "1.19.0", nil, &no},
		{"requires fact missing", "proposed", "1.18.0", "1.19.0", &no, nil},
		{"both facts missing", "proposed", "1.18.0", "1.19.0", nil, nil},
		{"previous hop, blocked values", "proposed", "1.17.0", "1.18.0", &no, &yes},
		{"previous hop, negative values", "proposed", "1.17.0", "1.18.0", &no, &no},
		{"next hop, blocked values", "proposed", "1.19.0", "1.20.0", &no, &yes},
		{"next hop, negative values", "proposed", "1.19.0", "1.20.0", &no, &no},
		{"skipped hop, blocked values", "proposed", "1.18.0", "1.20.0", &no, &yes},
		{"skipped hop, negative values", "proposed", "1.18.0", "1.20.0", &no, &no},
		{"target patch, blocked values", "proposed", "1.18.0", "1.19.1", &no, &yes},
		{"target patch, negative values", "proposed", "1.18.0", "1.19.1", &no, &no},
		{"source patch, blocked values", "proposed", "1.18.1", "1.19.0", &no, &yes},
		{"source patch, negative values", "proposed", "1.18.1", "1.19.0", &no, &no},
		{"facts only on the current side, blocked", "current", "1.18.0", "1.19.0", &no, &yes},
		{"facts only on the current side, negative", "current", "1.18.0", "1.19.0", &no, &no},
	} {
		if got := daprRequiresStatus(t, tc.side, tc.from, tc.to, tc.crds, tc.requires); got == "BLOCKED" || got == "PASS" {
			t.Fatalf("%s: status=%s", tc.name, got)
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestDaprRequiresRuleUnsupportedFactStaysUnresolved(t *testing.T) {
	no := false
	for _, facts := range []string{
		depthFacts(depthBool(daprCRDsFirst, no), `{"id":"`+daprRequires+`","state":"unsupported"}`),
		depthFacts(`{"id":"`+daprCRDsFirst+`","state":"unsupported"}`, depthBool(daprRequires, true)),
	} {
		cur := depthSide(depthComponent{daprPurl, "1.18.0", ""})
		prop := depthSide(depthComponent{daprPurl, "1.19.0", facts})
		if got := depthEngine(t, depthEntry(t, daprCandidateFile, daprRequiresID), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
			t.Fatalf("status=%s", got)
		}
	}
}

func TestDaprCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, daprCandidateFile,
		map[string][]string{
			daprSchedulerID: {daprRev, "f9f8b1cfc9f962eeed131b5117d8ece76984cdd4760b42620c00a0dcc8fee3c6"},
			daprActorsID:    {daprRev, "f9f8b1cfc9f962eeed131b5117d8ece76984cdd4760b42620c00a0dcc8fee3c6"},
			daprRequiresID:  {daprRev, "0d93e161e30f73ec7b3f26f104234390dd93551a0b33ae4f1148cd737d581779"},
			daprSolaceID:    {daprRev, "0d93e161e30f73ec7b3f26f104234390dd93551a0b33ae4f1148cd737d581779"},
		},
		map[string]string{
			daprSchedulerID: "the existing data directory will be removed, resulting in the loss of all jobs",
			daprActorsID:    "Migration is required from an existing statestore-backed reminder system.",
			daprRequiresID:  "helm upgrade does not update CRDs",
			daprSolaceID:    "are now rejected when the component initializes",
		})
}

// The CRD rule must say that its guard is a statement about the upgrade plan.
func TestDaprRequiresRuleStatesGuardIsAPlanStatement(t *testing.T) {
	entry := depthEntry(t, daprCandidateFile, daprRequiresID)
	for _, want := range []string{"the caller's statement about its own upgrade plan", "not read from the manifests"} {
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("description lost %q", want)
		}
	}
}

func TestDaprCandidateCarriesNoVendorOrModelName(t *testing.T) { depthNoDeniedNames(t, daprCandidateFile) }
