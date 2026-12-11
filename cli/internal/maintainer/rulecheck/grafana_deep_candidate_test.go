// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

const (
	grfDeepFile = "grafana-upgrade-guide-predicates-12-4-0-to-13-0-0.json"
	grfDeepPurl = "pkg:github/grafana/grafana"
	grfDeepRev  = "752e3462ff71a43a5c1fb62d00a482fa2dc0ee6a"
	grfDeepDig  = "3b325a90c6b0bc149feec34a09de7f83c92e08cee0e5ff0a85c369006bd2c59c"

	grfDeepID1 = "grafana.image-renderer-plugin-support-removed.12-4-0-to-13-0-0"
	grfDeepID2 = "grafana.grafana-cli-and-grafana-server-commands-removed.12-4-0-to-13-0-0"
	grfDeepID3 = "grafana.datasource-numeric-id-apis-disabled-by-default.12-4-0-to-13-0-0"
	grfDeepID4 = "grafana.legacy-alertmanager-config-endpoints-removed.12-4-0-to-13-0-0"
	grfDeepID5 = "grafana.git-sync-migration-may-lose-dashboards.12-4-0-to-13-0-0"
	grfDeepID6 = "grafana.rbac-custom-roles-with-deprecated-permissions.12-4-0-to-13-0-0"
	grfDeepID7 = "grafana.image-renderer-jwt-auth-needs-renderer-token.12-4-0-to-13-0-0"

	grfDeepFactPlugin   = "component.grafana.image_renderer_plugin_in_use"
	grfDeepFactCmd      = "component.grafana.cli_or_server_command_in_automation"
	grfDeepFactIDUsed   = "component.grafana.datasource_numeric_id_api_used"
	grfDeepFactIDToggle = "component.grafana.datasource_legacy_id_api_toggle_enabled"
	grfDeepFactEndpoint = "component.grafana.removed_alertmanager_config_endpoint_called"
	grfDeepFactGitSync  = "component.grafana.git_sync_feature_flags_all_enabled"
	grfDeepFactRole     = "component.grafana.custom_role_holds_deprecated_permission"
	grfDeepFactJwtScope = "component.grafana.image_renderer_jwt_auth_applies"
	grfDeepFactJwtSet   = "component.grafana.renderer_token_set_non_default"

	grfDeepLookup = "BLOCKED is a reason to look, not proof"
)

// grfDeepRule is one candidate rule: an optional guard fact read with the value
// true, and one condition fact whose blockValue blocks. All rules share one hop.
type grfDeepRule struct {
	id, guard, fact string
	blockValue      bool
}

const (
	grfDeepFrom     = "12.4.0"
	grfDeepTo       = "13.0.0"
	grfDeepPrevFrom = "12.3.0"
	grfDeepPrevTo   = "12.4.0"
	grfDeepNextFrom = "13.0.0"
	grfDeepNextTo   = "13.1.0"
	grfDeepSkipTo   = "13.1.0"
)

var grfDeepRules = []grfDeepRule{
	{grfDeepID1, "", grfDeepFactPlugin, true},
	{grfDeepID2, "", grfDeepFactCmd, true},
	{grfDeepID3, grfDeepFactIDUsed, grfDeepFactIDToggle, false},
	{grfDeepID4, "", grfDeepFactEndpoint, true},
	{grfDeepID5, "", grfDeepFactGitSync, true},
	{grfDeepID6, "", grfDeepFactRole, true},
	{grfDeepID7, grfDeepFactJwtScope, grfDeepFactJwtSet, false},
}

// grfDeepNearMiss is one input that must stay unresolved. A nil pointer leaves
// that fact out of the declaration.
type grfDeepNearMiss struct {
	name, side, from, to string
	guard, value         *bool
}

// grfDeepStatus evaluates one rule. A guard is declared only when the rule has
// one.
func grfDeepStatus(t *testing.T, r grfDeepRule, side, from, to string, guard, value *bool) string {
	t.Helper()
	var parts []string
	if guard != nil && r.guard != "" {
		parts = append(parts, depthBool(r.guard, *guard))
	}
	if value != nil {
		parts = append(parts, depthBool(r.fact, *value))
	}
	facts := depthFacts(parts...)
	cur := depthSide(depthComponent{grfDeepPurl, from, ""})
	prop := depthSide(depthComponent{grfDeepPurl, to, facts})
	if side == "current" {
		cur = depthSide(depthComponent{grfDeepPurl, from, facts})
		prop = depthSide(depthComponent{grfDeepPurl, to, ""})
	}
	return depthEngine(t, depthEntry(t, grfDeepFile, r.id), cur, prop).Status
}

func TestGrafanaDeepCandidateValidates(t *testing.T) { depthValidates(t, grfDeepFile) }

func TestGrafanaDeepRulesPositiveBlocked(t *testing.T) {
	yes := true
	for _, r := range grfDeepRules {
		block := r.blockValue
		if got := grfDeepStatus(t, r, "proposed", grfDeepFrom, grfDeepTo, &yes, &block); got != "BLOCKED" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

func TestGrafanaDeepRulesNegativePass(t *testing.T) {
	yes := true
	for _, r := range grfDeepRules {
		ok := !r.blockValue
		if got := grfDeepStatus(t, r, "proposed", grfDeepFrom, grfDeepTo, &yes, &ok); got != "PASS" {
			t.Fatalf("%s: status=%s", r.id, got)
		}
	}
}

// Near misses: none of these may be read as a block or as a pass.
func TestGrafanaDeepRulesNearMissesStayUnresolved(t *testing.T) {
	yes, no := true, false
	for _, r := range grfDeepRules {
		block, ok := r.blockValue, !r.blockValue
		cases := []grfDeepNearMiss{
			{"previous hop, blocking value", "proposed", grfDeepPrevFrom, grfDeepPrevTo, &yes, &block},
			{"previous hop, negative value", "proposed", grfDeepPrevFrom, grfDeepPrevTo, &yes, &ok},
			{"next hop, blocking value", "proposed", grfDeepNextFrom, grfDeepNextTo, &yes, &block},
			{"next hop, negative value", "proposed", grfDeepNextFrom, grfDeepNextTo, &yes, &ok},
			{"skipped hop, blocking value", "proposed", grfDeepFrom, grfDeepSkipTo, &yes, &block},
			{"skipped hop, negative value", "proposed", grfDeepFrom, grfDeepSkipTo, &yes, &ok},
			{"target patch, blocking value", "proposed", grfDeepFrom, depthPatch(grfDeepTo), &yes, &block},
			{"target patch, negative value", "proposed", grfDeepFrom, depthPatch(grfDeepTo), &yes, &ok},
			{"source patch, blocking value", "proposed", depthPatch(grfDeepFrom), grfDeepTo, &yes, &block},
			{"source patch, negative value", "proposed", depthPatch(grfDeepFrom), grfDeepTo, &yes, &ok},
			{"condition fact missing", "proposed", grfDeepFrom, grfDeepTo, &yes, nil},
			{"facts only on the current side, blocking value", "current", grfDeepFrom, grfDeepTo, &yes, &block},
			{"facts only on the current side, negative value", "current", grfDeepFrom, grfDeepTo, &yes, &ok},
		}
		if r.guard != "" {
			cases = append(cases,
				grfDeepNearMiss{"guard false, blocking value", "proposed", grfDeepFrom, grfDeepTo, &no, &block},
				grfDeepNearMiss{"guard false, negative value", "proposed", grfDeepFrom, grfDeepTo, &no, &ok},
				grfDeepNearMiss{"guard missing, blocking value", "proposed", grfDeepFrom, grfDeepTo, nil, &block},
				grfDeepNearMiss{"guard missing, negative value", "proposed", grfDeepFrom, grfDeepTo, nil, &ok},
				grfDeepNearMiss{"guard only", "proposed", grfDeepFrom, grfDeepTo, &yes, nil},
			)
		}
		for _, tc := range cases {
			if got := grfDeepStatus(t, r, tc.side, tc.from, tc.to, tc.guard, tc.value); got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s %s: status=%s", r.id, tc.name, got)
			}
		}
	}
}

// A declared fact of the wrong kind of state is never read as a value.
func TestGrafanaDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	for _, r := range grfDeepRules {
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
			cur := depthSide(depthComponent{grfDeepPurl, grfDeepFrom, ""})
			prop := depthSide(depthComponent{grfDeepPurl, grfDeepTo, facts})
			if got := depthEngine(t, depthEntry(t, grfDeepFile, r.id), cur, prop).Status; got == "BLOCKED" || got == "PASS" {
				t.Fatalf("%s: status=%s", r.id, got)
			}
		}
	}
}

func TestGrafanaDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	for _, r := range grfDeepRules {
		pins[r.id] = []string{grfDeepRev, grfDeepDig}
	}
	depthWording(t, grfDeepFile, pins,
		map[string]string{
			grfDeepID1: "After upgrading, the plugin no longer works for rendering screenshots or scheduled reports.",
			grfDeepID2: "The `grafana-cli` and `grafana-server` commands, deprecated since Grafana v10.0, are removed in Grafana v13.0.",
			grfDeepID3: "In Grafana 13, they're disabled by default.",
			grfDeepID4: "`POST /api/alertmanager/grafana/config/api/v1/receivers/test` is removed.",
			grfDeepID5: "A migration bug in Grafana v13.0.0 might cause dashboards and folders to be lost or reverted when upgrading from Grafana v12.x.x with Git Sync enabled.",
			grfDeepID6: "Roles that contain deprecated permissions may fail during create, update, delete, or assignment operations.",
			grfDeepID7: "you must set a `[rendering]renderer_token` in your Grafana configuration file to a value that isn't empty or the default value (`-`)",
		})
}

// Where the effect depends on state the engine does not see, the text says
// that BLOCKED is a reason to look and that the engine reads only the declared
// input; the cited file is named as a file of the Grafana repository.
func TestGrafanaDeepScopeStatements(t *testing.T) {
	for _, r := range grfDeepRules {
		entry := depthEntry(t, grfDeepFile, r.id)
		for _, want := range []string{grfDeepLookup, "the engine does not read the cluster", "in the Grafana repository"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
	}
	// A default change with no stated failure says so.
	if !strings.Contains(depthEntry(t, grfDeepFile, grfDeepID3).Description, "a default change with no stated failure") {
		t.Fatal("datasource id rule lost the no-stated-failure statement")
	}
	// The data-loss rule blocks only the exact target the text names.
	if !strings.Contains(depthEntry(t, grfDeepFile, grfDeepID5).Description, "it blocks the exact target 13.0.0 only") {
		t.Fatal("Git Sync rule lost the exact-target statement")
	}
}

// Each guarded rule defines its guard from the cited text only: the guard fact
// is a proposed bool fact of the component and the rule applies only when it is true.
func TestGrafanaDeepGuardsAreDeclaredFacts(t *testing.T) {
	for _, r := range grfDeepRules {
		entry := depthEntry(t, grfDeepFile, r.id)
		var body struct {
			AppliesWhen []struct {
				Side      string `json:"side"`
				Component string `json:"component"`
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"appliesWhen"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		if r.guard == "" {
			if len(body.AppliesWhen) != 0 || len(entry.RequiredFacts) != 1 {
				t.Fatalf("%s: unguarded rule carries a guard or extra facts", r.id)
			}
			continue
		}
		if len(body.AppliesWhen) != 1 || len(entry.RequiredFacts) != 2 {
			t.Fatalf("%s: guarded rule has %d guards and %d facts", r.id, len(body.AppliesWhen), len(entry.RequiredFacts))
		}
		g := body.AppliesWhen[0]
		if g.Side != "proposed" || g.Component != grfDeepPurl || g.FactID != r.guard || !g.BoolValue {
			t.Fatalf("%s: guard %+v", r.id, g)
		}
	}
}

// Each rule names its hop exactly, reads proposed-side bool facts of its own
// component, lists its sources in strictly ascending byte order of id, and
// cites the pinned upgrade guide of the Grafana repository only.
func TestGrafanaDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	_, entries := depthEntries(t, grfDeepFile)
	if len(entries) != len(grfDeepRules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(grfDeepRules))
	}
	for _, r := range grfDeepRules {
		entry := depthEntry(t, grfDeepFile, r.id)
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
		hop := strings.ReplaceAll(grfDeepFrom, ".", "-") + "-to-" + strings.ReplaceAll(grfDeepTo, ".", "-")
		if body.Subject.Component != grfDeepPurl || body.Subject.From != grfDeepFrom || body.Subject.To != grfDeepTo || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != grfDeepPurl {
				t.Fatalf("%s: fact %s is not a proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			want := "https://github.com/grafana/grafana/blob/" + grfDeepRev + "/docs/sources/upgrade-guide/upgrade-v13/upgrade-v13.0/index.md"
			if source.Revision != grfDeepRev || source.URL != want {
				t.Fatalf("%s: source %s is not the pinned upgrade guide", r.id, source.URL)
			}
			if source.Digest != "sha256:"+grfDeepDig {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
		}
	}
}

func TestGrafanaDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, grfDeepFile)
}
