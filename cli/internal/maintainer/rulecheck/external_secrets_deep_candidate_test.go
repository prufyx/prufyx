// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	externalSecretsDeepFile = "external-secrets-v1beta1-removal-predicates-0-16-0-to-3-0-0.json"
	externalSecretsDeepPurl = "pkg:github/external-secrets/external-secrets"

	externalSecretsDeepFactAlibabaOrDevice42ProviderDeclared = "component.external_secrets.alibaba_or_device42_provider_declared"
	externalSecretsDeepFactCrdStoredVersionsListV1beta1      = "component.external_secrets.crd_stored_versions_list_v1beta1"
	externalSecretsDeepFactServingV1beta1HelmValueEnabled    = "component.external_secrets.serving_v1beta1_helm_value_enabled"
	externalSecretsDeepFactV1beta1ManifestPresent            = "component.external_secrets.v1beta1_manifest_present"

	externalSecretsDeepID1 = "external-secrets.served-v1beta1-value-chart-install-fails.2-14-0-to-3-0-0"
	externalSecretsDeepID2 = "external-secrets.v1beta1-requests-fail.2-14-0-to-3-0-0"
	externalSecretsDeepID3 = "external-secrets.alibaba-device42-providers-absent-in-v1.2-14-0-to-3-0-0"
	externalSecretsDeepID4 = "external-secrets.stored-versions-v1beta1-crd-refused.2-14-0-to-3-0-0"
	externalSecretsDeepID5 = "external-secrets.v1beta1-no-longer-served.0-16-0-to-0-17-0"

	esoDeepRev    = "70e1d9d72aa1fe6a12493124b603077b6dc0021f"
	esoDeepDigMig = "f65b6cec5d199779c86565669b85a39891f3e5afbdb87c8ffa37eaa3e5bd28e5"
)

// externalSecretsDeepRule is one candidate rule: an optional guard fact read with the
// value true, and one condition fact whose blockValue blocks.
type externalSecretsDeepRule struct {
	id, guard, fact string
	blockValue      bool

	from, to, prevFrom, prevTo, nextFrom, nextTo, skipTo string
}

var externalSecretsDeepRules = []externalSecretsDeepRule{
	{externalSecretsDeepID1, "", externalSecretsDeepFactServingV1beta1HelmValueEnabled, true, "2.14.0", "3.0.0", "2.13.0", "2.14.0", "3.0.0", "3.1.0", "3.1.0"},
	{externalSecretsDeepID2, "", externalSecretsDeepFactV1beta1ManifestPresent, true, "2.14.0", "3.0.0", "2.13.0", "2.14.0", "3.0.0", "3.1.0", "3.1.0"},
	{externalSecretsDeepID3, "", externalSecretsDeepFactAlibabaOrDevice42ProviderDeclared, true, "2.14.0", "3.0.0", "2.13.0", "2.14.0", "3.0.0", "3.1.0", "3.1.0"},
	{externalSecretsDeepID4, "", externalSecretsDeepFactCrdStoredVersionsListV1beta1, true, "2.14.0", "3.0.0", "2.13.0", "2.14.0", "3.0.0", "3.1.0", "3.1.0"},
	{externalSecretsDeepID5, "", externalSecretsDeepFactV1beta1ManifestPresent, true, "0.16.0", "0.17.0", "0.15.0", "0.16.0", "0.17.0", "0.18.0", "0.18.0"},
}

// externalSecretsDeepNearMiss is one input that must stay unresolved. A nil pointer
// leaves that fact out of the declaration.
type externalSecretsDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// externalSecretsDeepStatus evaluates one rule. A guard is declared only when the rule
// has one.
func externalSecretsDeepStatus(t *testing.T, r externalSecretsDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{externalSecretsDeepPurl, from, ""})
	prop := depthSide(depthComponent{externalSecretsDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{externalSecretsDeepPurl, from, facts})
		prop = depthSide(depthComponent{externalSecretsDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, externalSecretsDeepFile, r.id), cur, prop).Status
}

func TestExternalSecretsDeepCandidateValidates(t *testing.T) {
	depthValidates(t, externalSecretsDeepFile)
}

func TestExternalSecretsDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range externalSecretsDeepRules {
		block := r.blockValue
		if got := externalSecretsDeepStatus(t, r, "proposed", r.from, r.to, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestExternalSecretsDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range externalSecretsDeepRules {
		ok := !r.blockValue
		if got := externalSecretsDeepStatus(t, r, "proposed", r.from, r.to, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestExternalSecretsDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range externalSecretsDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []externalSecretsDeepNearMiss{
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
				externalSecretsDeepNearMiss{"guard false, blocking value", "proposed", r.from, r.to, &no, &block},
				externalSecretsDeepNearMiss{"guard false, negative value", "proposed", r.from, r.to, &no, &ok},
				externalSecretsDeepNearMiss{"guard missing, blocking value", "proposed", r.from, r.to, nil, &block},
				externalSecretsDeepNearMiss{"guard missing, negative value", "proposed", r.from, r.to, nil, &ok},
				externalSecretsDeepNearMiss{"guard only", "proposed", r.from, r.to, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := externalSecretsDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestExternalSecretsDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range externalSecretsDeepRules {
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
			cur := depthSide(depthComponent{externalSecretsDeepPurl, r.from, ""})
			prop := depthSide(depthComponent{externalSecretsDeepPurl, r.to, facts})
			if got := depthEngine(t, depthEntry(t, externalSecretsDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestExternalSecretsDeepCandidateEvidenceAndWording(t *testing.T) {
	depthWording(t, externalSecretsDeepFile,
		map[string][]string{
			externalSecretsDeepID1: {esoDeepRev, esoDeepDigMig},
			externalSecretsDeepID2: {esoDeepRev, esoDeepDigMig},
			externalSecretsDeepID3: {esoDeepRev, esoDeepDigMig},
			externalSecretsDeepID4: {esoDeepRev, esoDeepDigMig},
			externalSecretsDeepID5: {esoDeepRev, esoDeepDigMig},
		},
		map[string]string{
			externalSecretsDeepID1: "the 3.0 chart fails to install while that value is still `true`",
			externalSecretsDeepID2: "Every request that names `v1beta1` fails",
			externalSecretsDeepID3: "the `alibaba` and `device42` providers of `SecretStore` and `ClusterSecretStore` do not exist in `v1`",
			externalSecretsDeepID4: "The API server refuses a CRD that drops a version listed in `status.storedVersions`",
			externalSecretsDeepID5: "`v1beta1` is deprecated and no longer served.",
		})
}

// Where the effect depends on state the engine does not see, the text says
// that BLOCKED is a reason to look.
func TestExternalSecretsDeepScopeStatements(t *testing.T) {
	for _, r := range externalSecretsDeepRules {
		entry := depthEntry(t, externalSecretsDeepFile, r.id)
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
func TestExternalSecretsDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, externalSecretsDeepFile)
	if len(entries) != len(externalSecretsDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(externalSecretsDeepRules))
	}
	for _, r := range externalSecretsDeepRules {
		entry := depthEntry(t, externalSecretsDeepFile, r.id)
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
		if body.Subject.Component != externalSecretsDeepPurl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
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
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != externalSecretsDeepPurl {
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
			if source.Revision != esoDeepRev || !strings.HasPrefix(source.URL, "https://github.com/external-secrets/external-secrets/blob/"+esoDeepRev+"/") {
				t.Fatalf("%s: source %s is not pinned", r.id, source.URL)
			}
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestExternalSecretsDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, externalSecretsDeepFile)
}
