// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	contourDeepFile = "contour-changelog-predicates-1-28-0-to-1-31-0.json"
	contourDeepPurl = "pkg:github/projectcontour/contour"
	contourDeepRev  = "33ed744ca805265a65760e145ec158bd40f92187"

	contourDeepDig129 = "cfe6f3a3dbce07cf91aa32b277561d0edaad49e06c4d521150604cac6837d470"
	contourDeepDig130 = "b923cb93120f07a859b0d822834fa6218ab3a357c2c51cf48fbb9f96a37d35a9"
	contourDeepDig131 = "33e36a3f6f88d78e51c061021648887bd54983341233ceb3ca3b78ab7b0da9bf"

	contourDeepID1 = "contour.gateway-controller-name-removed.1-28-0-to-1-29-0"
	contourDeepID2 = "contour.gateway-api-v1beta1-no-longer-informed.1-28-0-to-1-29-0"
	contourDeepID3 = "contour.backendtlspolicy-v1alpha2-uninstall.1-29-0-to-1-30-0"
	contourDeepID4 = "contour.xds-server-type-fields-removed.1-30-0-to-1-31-0"
	contourDeepID5 = "contour.endpoints-api-opt-out-flag-removed.1-30-0-to-1-31-0"

	contourDeepFact1 = "component.contour.gateway_controller_name_configured"
	contourDeepFact2 = "component.contour.gateway_api_core_crds_lack_v1"
	contourDeepFact3 = "component.contour.backendtlspolicy_v1alpha2_declared"
	contourDeepFact4 = "component.contour.xds_server_type_configured"
	contourDeepFact5 = "component.contour.endpoint_slices_opt_out_declared"
)

// contourDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var contourDeepRules = []depthSingleRule{
	{file: contourDeepFile, purl: contourDeepPurl, id: contourDeepID1, fact: contourDeepFact1, from: "1.28.0", to: "1.29.0", prevFrom: "1.27.0", prevTo: "1.28.0", nextFrom: "1.29.0", nextTo: "1.30.0", skipTo: "1.30.0"},
	{file: contourDeepFile, purl: contourDeepPurl, id: contourDeepID2, fact: contourDeepFact2, from: "1.28.0", to: "1.29.0", prevFrom: "1.27.0", prevTo: "1.28.0", nextFrom: "1.29.0", nextTo: "1.30.0", skipTo: "1.30.0"},
	{file: contourDeepFile, purl: contourDeepPurl, id: contourDeepID3, fact: contourDeepFact3, from: "1.29.0", to: "1.30.0", prevFrom: "1.28.0", prevTo: "1.29.0", nextFrom: "1.30.0", nextTo: "1.31.0", skipTo: "1.31.0"},
	{file: contourDeepFile, purl: contourDeepPurl, id: contourDeepID4, fact: contourDeepFact4, from: "1.30.0", to: "1.31.0", prevFrom: "1.29.0", prevTo: "1.30.0", nextFrom: "1.31.0", nextTo: "1.32.0", skipTo: "1.32.0"},
	{file: contourDeepFile, purl: contourDeepPurl, id: contourDeepID5, fact: contourDeepFact5, from: "1.30.0", to: "1.31.0", prevFrom: "1.29.0", prevTo: "1.30.0", nextFrom: "1.31.0", nextTo: "1.32.0", skipTo: "1.32.0"},
}

func TestContourDeepCandidateValidates(t *testing.T) { depthValidates(t, contourDeepFile) }

func TestContourDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, contourDeepRules) }

func TestContourDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, contourDeepRules) }

// Near misses: none of these may be read as a block or as a pass.
func TestContourDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, contourDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestContourDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, contourDeepRules)
}

func TestContourDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, contourDeepFile,
		map[string][]string{
			contourDeepID1: {contourDeepRev, contourDeepDig129},
			contourDeepID2: {contourDeepRev, contourDeepDig129},
			contourDeepID3: {contourDeepRev, contourDeepDig130},
			contourDeepID4: {contourDeepRev, contourDeepDig131, contourDeepDig129},
			contourDeepID5: {contourDeepRev, contourDeepDig131, contourDeepDig129},
		},
		map[string]string{
			contourDeepID1: "Contour can no longer be configured with a GatewayClass controller name (gateway.controllerName in the config file or ContourConfiguration CRD), as the config field has been removed.",
			contourDeepID2: "Contour no longer informs on v1beta1 resources that have graduated to v1.",
			contourDeepID3: "This will require any existing users of this policy to uninstall the v1alpha2 version before installing this newer version.",
			contourDeepID4: "Since there is now only one supported xDS server, the config fields for selecting an xDS server implementation have been removed.",
			contourDeepID5: "the remaining Endpoint handling code, along with the associated `useEndpointSlices` feature flag, has been removed.",
		})
}

// The text says that BLOCKED is a reason to look and that the engine reads
// only the declared input.
func TestContourDeepScopeStatements(t *testing.T) {
	for _, r := range contourDeepRules {
		entry := depthEntry(t, contourDeepFile, r.id)
		if !strings.Contains(entry.Description, "BLOCKED is a reason to look, not proof") {
			t.Fatalf("%s: description lost the scope statement", r.id)
		}
		if !strings.Contains(entry.Description, "the engine does not read the cluster") {
			t.Fatalf("%s: description lost the declared-input statement", r.id)
		}
	}
}

// Each rule names its hop exactly, reads one proposed-side bool fact of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites pinned files of the upstream repository only.
func TestContourDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, contourDeepFile)
	if len(entries) != len(contourDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(contourDeepRules))
	}
	for _, r := range contourDeepRules {
		entry := depthEntry(t, contourDeepFile, r.id)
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
		if body.Subject.Component != contourDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != contourDeepPurl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if source.Revision != contourDeepRev || !strings.HasPrefix(source.URL, "https://github.com/projectcontour/contour/blob/"+contourDeepRev+"/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestContourDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, contourDeepFile)
}
