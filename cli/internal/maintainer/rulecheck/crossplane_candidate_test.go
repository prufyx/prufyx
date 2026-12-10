// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import "testing"

const (
	xpCandidateFile = "crossplane-v2-removed-features-1-20-0-to-2-0-0.json"
	xpPurl          = "pkg:github/crossplane/crossplane"
	xpControllerCfg = "component.crossplane.controller_config_present"
	xpNoRegistry    = "component.crossplane.package_reference_without_registry_host_present"
	xpControllerID  = "crossplane.controllerconfig-type-removed.1-20-0-to-2-0-0"
	xpRegistryID    = "crossplane.package-reference-without-registry-host.1-20-0-to-2-0-0"
	xpDocsRevision  = "765bcaa5c27c2a4b280a4c0d4030907e95bbbbb8"
)

func xpEval(t *testing.T, id, fact, side, from, to string, value *bool) string {
	t.Helper()
	facts := ""
	if value != nil {
		facts = depthBool(fact, *value)
	}
	withFacts := depthComponent{xpPurl, to, facts}
	without := depthComponent{xpPurl, to, ""}
	cur := depthSide(depthComponent{xpPurl, from, ""})
	prop := depthSide(withFacts)
	if side == "current" {
		cur = depthSide(depthComponent{xpPurl, from, facts})
		prop = depthSide(without)
	}
	return depthEngine(t, depthEntry(t, xpCandidateFile, id), cur, prop).Status
}

func TestCrossplaneCandidateValidates(t *testing.T) { depthValidates(t, xpCandidateFile) }

func TestCrossplaneCandidatePositiveBlocked(t *testing.T) {
	yes := true
	for id, fact := range map[string]string{xpControllerID: xpControllerCfg, xpRegistryID: xpNoRegistry} {
		if got := xpEval(t, id, fact, "proposed", "1.20.0", "2.0.0", &yes); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", id, got)
		}
	}
}

func TestCrossplaneCandidateNegativePass(t *testing.T) {
	no := false
	for id, fact := range map[string]string{xpControllerID: xpControllerCfg, xpRegistryID: xpNoRegistry} {
		if got := xpEval(t, id, fact, "proposed", "1.20.0", "2.0.0", &no); got != "PASS" {
			t.Fatalf("%s: status=%s", id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestCrossplaneCandidateNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for id, fact := range map[string]string{xpControllerID: xpControllerCfg, xpRegistryID: xpNoRegistry} {
		for name, tc := range map[string]struct {
			side, from, to string
			value          *bool
		}{
			"previous hop 1.19 to 1.20 blocked value":  {"proposed", "1.19.0", "1.20.0", &yes},
			"previous hop 1.19 to 1.20 negative value": {"proposed", "1.19.0", "1.20.0", &no},
			"next hop 2.0 to 2.1 blocked value":        {"proposed", "2.0.0", "2.1.0", &yes},
			"next hop 2.0 to 2.1 negative value":       {"proposed", "2.0.0", "2.1.0", &no},
			"target patch":                             {"proposed", "1.20.0", "2.0.1", &yes},
			"source patch":                             {"proposed", "1.20.1", "2.0.0", &yes},
			"target patch negative value":              {"proposed", "1.20.0", "2.0.1", &no},
			"fact missing":                             {"proposed", "1.20.0", "2.0.0", nil},
			"fact only on the current side, blocked":   {"current", "1.20.0", "2.0.0", &yes},
			"fact only on the current side, negative":  {"current", "1.20.0", "2.0.0", &no},
			"skipped hop 1.20 to 2.1":                  {"proposed", "1.20.0", "2.1.0", &yes},
		} {
			if got := xpEval(t, id, fact, tc.side, tc.from, tc.to, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", id, name, got)
			}
		}
	}
}

func TestCrossplaneCandidateEvidenceAndWording(t *testing.T) {
	for _, id := range []string{xpControllerID, xpRegistryID} {
		depthPinned(t, depthEntry(t, xpCandidateFile, id), xpDocsRevision)
	}
}
