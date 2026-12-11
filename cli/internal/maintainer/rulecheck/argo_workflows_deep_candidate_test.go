// SPDX-License-Identifier: AGPL-3.0-only

package rulecheck

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	argoWfDeepFile = "argo-workflows-upgrade-notes-predicates-3-5-0-to-4-1-0.json"
	argoWfDeepPurl = "pkg:github/argoproj/argo-workflows"

	// Commits of the tags at which each upgrade guide is read: the target
	// version of the hop each rule names.
	argoWfDeepRev36 = "b26ed4aa4dee395844531efa4a76a022183bec22"
	argoWfDeepRev40 = "a8bff4a72130bc1a13d95c6f73ff3fafec880287"
	argoWfDeepRev41 = "e5ed20d5cb54d4708d5aeb29148b3e49922f795c"

	argoWfDeepDig36 = "f56dfdc66915a7e80c345b86834a2c0ffefad891e44563ec4c61ee8199967778"
	argoWfDeepDig40 = "ec88a514a35eb121a555e4b2b893ab6e644c361d770813e6c56460fa5a7e3832"
	argoWfDeepDig41 = "9451c2c8974803b47c892a12d3d657761c3557b5201b240a502801546be73a89"

	argoWfDeepIDEnv   = "argo-workflows.server-env-vars-allowed-link-protocol-base-href-removed.3-5-0-to-3-6-0"
	argoWfDeepIDRBAC  = "argo-workflows.emissary-rbac-required-legacy-pod-patch-removed.3-5-0-to-3-6-0"
	argoWfDeepIDTmpl  = "argo-workflows.argo-template-env-removed-from-main-container.3-5-0-to-3-6-0"
	argoWfDeepIDColon = "argo-workflows.custom-metric-colon-name-not-allowed.3-5-0-to-3-6-0"
	argoWfDeepIDRedef = "argo-workflows.custom-metric-redefined-with-other-type-not-allowed.3-5-0-to-3-6-0"
	argoWfDeepIDTLS   = "argo-workflows.metrics-endpoint-tls-default-on.3-5-0-to-3-6-0"
	argoWfDeepIDCron  = "argo-workflows.cronworkflow-schedule-field-removed.3-7-0-to-4-0-0"
	argoWfDeepIDPrio  = "argo-workflows.workflow-pod-priority-field-removed.3-7-0-to-4-0-0"
	argoWfDeepIDMutex = "argo-workflows.workflow-mutex-field-removed.3-7-0-to-4-0-0"
	argoWfDeepIDSema  = "argo-workflows.workflow-semaphore-field-removed.3-7-0-to-4-0-0"
	argoWfDeepIDInf   = "argo-workflows.informer-write-back-env-removed.4-0-0-to-4-1-0"
)

// argoWfDeepRules is one table of candidate rules: each reads one caller-declared
// bool fact on the proposed side, with no guard, and blocks on true.
var argoWfDeepRules = []depthSingleRule{
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDEnv, fact: "component.argo-workflows.server_sets_removed_env_vars", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDRBAC, fact: "component.argo-workflows.workflow_sa_lacks_workflowtaskresults_create_patch", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDTmpl, fact: "component.argo-workflows.main_container_reads_argo_template", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDColon, fact: "component.argo-workflows.custom_metric_name_or_label_has_colon", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDRedef, fact: "component.argo-workflows.custom_metric_redefined_with_other_type", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDTLS, fact: "component.argo-workflows.metrics_scraped_plain_without_secure_false", from: "3.5.0", to: "3.6.0", prevFrom: "3.4.0", prevTo: "3.5.0", nextFrom: "3.6.0", nextTo: "3.7.0", skipTo: "3.7.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDCron, fact: "component.argo-workflows.cronworkflow_uses_schedule_field", from: "3.7.0", to: "4.0.0", prevFrom: "3.6.0", prevTo: "3.7.0", nextFrom: "4.0.0", nextTo: "4.1.0", skipTo: "4.1.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDPrio, fact: "component.argo-workflows.workflow_uses_pod_priority", from: "3.7.0", to: "4.0.0", prevFrom: "3.6.0", prevTo: "3.7.0", nextFrom: "4.0.0", nextTo: "4.1.0", skipTo: "4.1.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDMutex, fact: "component.argo-workflows.workflow_uses_mutex", from: "3.7.0", to: "4.0.0", prevFrom: "3.6.0", prevTo: "3.7.0", nextFrom: "4.0.0", nextTo: "4.1.0", skipTo: "4.1.0"},
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDSema, fact: "component.argo-workflows.workflow_uses_semaphore", from: "3.7.0", to: "4.0.0", prevFrom: "3.6.0", prevTo: "3.7.0", nextFrom: "4.0.0", nextTo: "4.1.0", skipTo: "4.1.0"},
	// 4.2 is not catalogued, so the near-miss hops after 4.1.0 stay inside the
	// catalogued 4.1 line.
	{file: argoWfDeepFile, purl: argoWfDeepPurl, id: argoWfDeepIDInf, fact: "component.argo-workflows.controller_sets_informer_write_back", from: "4.0.0", to: "4.1.0", prevFrom: "3.7.0", prevTo: "4.0.0", nextFrom: "4.1.0", nextTo: "4.1.6", skipTo: "4.1.6"},
}

func TestArgoWfDeepCandidateValidates(t *testing.T) { depthValidates(t, argoWfDeepFile) }

func TestArgoWfDeepRulesPositiveBlocked(t *testing.T) { depthSinglePositive(t, argoWfDeepRules) }

func TestArgoWfDeepRulesNegativePass(t *testing.T) { depthSingleNegative(t, argoWfDeepRules) }

// Near misses: previous and next hop, skipped hop, patches, fact missing or on
// the current side only: none may be read as a block or as a pass.
func TestArgoWfDeepRulesNearMissesStayUnresolved(t *testing.T) {
	depthSingleNearMisses(t, argoWfDeepRules)
}

// A declared fact of the wrong kind of state is never read as a value.
func TestArgoWfDeepRulesUnsupportedFactStaysUnresolved(t *testing.T) {
	depthSingleUnsupported(t, argoWfDeepRules)
}

func TestArgoWfDeepCandidateEvidenceAndWording(t *testing.T) {
	pins := map[string][]string{}
	for _, id := range []string{argoWfDeepIDEnv, argoWfDeepIDRBAC, argoWfDeepIDTmpl, argoWfDeepIDColon, argoWfDeepIDRedef, argoWfDeepIDTLS} {
		pins[id] = []string{argoWfDeepRev36, argoWfDeepDig36}
	}
	for _, id := range []string{argoWfDeepIDCron, argoWfDeepIDPrio, argoWfDeepIDMutex, argoWfDeepIDSema} {
		pins[id] = []string{argoWfDeepRev40, argoWfDeepDig40}
	}
	pins[argoWfDeepIDInf] = []string{argoWfDeepRev41, argoWfDeepDig41}
	depthWording(t, argoWfDeepFile, pins, map[string]string{
		argoWfDeepIDEnv:   "`ALLOWED_LINK_PROTOCOL` and `BASE_HREF` have been removed as redundant.",
		argoWfDeepIDRBAC:  "For the Emissary executor to work properly, you must set up RBAC.",
		argoWfDeepIDTmpl:  "is no longer available inside the `main` container of your workflow pods",
		argoWfDeepIDColon: "This prevents the use of `:`, which was usable in earlier versions of workflows",
		argoWfDeepIDRedef: "will no-longer work in 3.6, and custom metrics may not be redefined.",
		argoWfDeepIDTLS:   "The Prometheus `/metrics` endpoint now has TLS enabled by default.",
		argoWfDeepIDCron:  "`schedule` in CronWorkflows, `podPriority`, `mutex` and `semaphore` in Workflows and WorkflowTemplates.",
		argoWfDeepIDPrio:  "`schedule` in CronWorkflows, `podPriority`, `mutex` and `semaphore` in Workflows and WorkflowTemplates.",
		argoWfDeepIDMutex: "`schedule` in CronWorkflows, `podPriority`, `mutex` and `semaphore` in Workflows and WorkflowTemplates.",
		argoWfDeepIDSema:  "`schedule` in CronWorkflows, `podPriority`, `mutex` and `semaphore` in Workflows and WorkflowTemplates.",
		argoWfDeepIDInf:   "The `INFORMER_WRITE_BACK` environment variable has been removed.",
	})
}

// Every rule says that BLOCKED is a reason to look, that the engine reads only
// the declared input, and which tag of the upstream repository the guide is read
// at; the guide is read at the target version of the hop, so no later-revision
// statement is needed.
func TestArgoWfDeepScopeStatements(t *testing.T) {
	for _, r := range argoWfDeepRules {
		entry := depthEntry(t, argoWfDeepFile, r.id)
		for _, want := range []string{"BLOCKED is a reason to look, not proof", "the engine does not read the cluster", "the target version of this hop"} {
			if !strings.Contains(entry.Description, want) {
				t.Fatalf("%s: description lost %q", r.id, want)
			}
		}
	}
}

// Statements about what is outside the claim, per rule.
func TestArgoWfDeepOutsideTheClaimStatements(t *testing.T) {
	for id, want := range map[string]string{
		argoWfDeepIDEnv:  "`--basehref` flag and `ARGO_BASEHREF` spelling change (covered by a separate published rule)",
		argoWfDeepIDRBAC: "Other permissions a workflow needs for its own work, which the page says depend on the workflow",
		argoWfDeepIDTmpl: "init or wait containers, which the note does not mention",
		argoWfDeepIDTLS:  "the note states no failure for a plain HTTP scraper",
		argoWfDeepIDCron: "The replacement `schedules` and how to migrate to it, which the deprecations page describes",
		argoWfDeepIDPrio: "The replacement `podPriorityClassName` and how to migrate to it, which the deprecations page describes",
		argoWfDeepIDInf:  "the note states no failure",
	} {
		entry := depthEntry(t, argoWfDeepFile, id)
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("%s: description lost %q", id, want)
		}
	}
}

// argoWfDeepStructure checks each rule of one candidate file: its hop is named
// exactly in the subject and the id, it reads one proposed-side bool fact of its
// own component, its sources are in strictly ascending byte order of id, unique
// and at most eight, and each cites a pinned file of the upstream repository.
func argoWfDeepStructure(t *testing.T, file, purl, repoURL string, rules []depthSingleRule, revisions map[string][]string) {
	t.Helper()
	_, entries := depthEntries(t, file)
	if len(entries) != len(rules) {
		t.Fatalf("entries=%d rules=%d", len(entries), len(rules))
	}
	seenIDs, seenFacts := map[string]bool{}, map[string]bool{}
	for _, r := range rules {
		if seenIDs[r.id] || seenFacts[r.fact] {
			t.Fatalf("%s: duplicate rule or fact id", r.id)
		}
		seenIDs[r.id], seenFacts[r.fact] = true, true
		entry := depthEntry(t, file, r.id)
		var body struct {
			Subject struct {
				Component string `json:"component"`
				From      string `json:"from"`
				To        string `json:"to"`
			} `json:"subject"`
			Operator  string `json:"operator"`
			Condition struct {
				Side      string `json:"side"`
				Component string `json:"component"`
				FactID    string `json:"factId"`
				BoolValue bool   `json:"boolValue"`
			} `json:"condition"`
			Evidence struct {
				State   string `json:"state"`
				Sources []struct {
					ID       string `json:"id"`
					URL      string `json:"url"`
					Revision string `json:"revision"`
					Digest   string `json:"contentDigest"`
					Start    int    `json:"startLine"`
					End      int    `json:"endLine"`
				} `json:"sources"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(entry.Rule, &body); err != nil {
			t.Fatal(err)
		}
		hop := strings.ReplaceAll(r.from, ".", "-") + "-to-" + strings.ReplaceAll(r.to, ".", "-")
		if body.Subject.Component != purl || body.Subject.From != r.from || body.Subject.To != r.to || !strings.HasSuffix(r.id, hop) {
			t.Fatalf("%s: subject %+v", r.id, body.Subject)
		}
		if body.Operator != "forbid_predicate_value" || body.Evidence.State != "active" {
			t.Fatalf("%s: operator %q state %q", r.id, body.Operator, body.Evidence.State)
		}
		if body.Condition.Side != "proposed" || body.Condition.Component != purl || body.Condition.FactID != r.fact || !body.Condition.BoolValue {
			t.Fatalf("%s: condition %+v", r.id, body.Condition)
		}
		if len(entry.RequiredFacts) != 1 {
			t.Fatalf("%s: %d required facts, want 1", r.id, len(entry.RequiredFacts))
		}
		for _, fact := range entry.RequiredFacts {
			if fact.Side != "proposed" || fact.Type != "bool" || fact.Component != purl || fact.ID != r.fact {
				t.Fatalf("%s: fact %s is not the proposed bool fact of the component", r.id, fact.ID)
			}
		}
		if n := len(body.Evidence.Sources); n < 1 || n > 8 {
			t.Fatalf("%s: %d sources", r.id, n)
		}
		want := map[string]bool{}
		for _, rev := range revisions[r.id] {
			want[rev] = true
		}
		used := map[string]bool{}
		for i, source := range body.Evidence.Sources {
			if i > 0 && bytes.Compare([]byte(body.Evidence.Sources[i-1].ID), []byte(source.ID)) >= 0 {
				t.Fatalf("%s: sources are not in strictly ascending id order at %s", r.id, source.ID)
			}
			if !want[source.Revision] || !strings.HasPrefix(source.URL, repoURL+"/blob/"+source.Revision+"/docs/") {
				t.Fatalf("%s: source %s is not pinned to an expected revision", r.id, source.URL)
			}
			used[source.Revision] = true
			if !strings.HasPrefix(source.Digest, "sha256:") || len(source.Digest) != len("sha256:")+64 {
				t.Fatalf("%s: source %s digest %q", r.id, source.ID, source.Digest)
			}
			if source.Start < 1 || source.End < source.Start {
				t.Fatalf("%s: source %s line range %d-%d", r.id, source.ID, source.Start, source.End)
			}
		}
		if len(used) != len(want) {
			t.Fatalf("%s: sources do not cover the expected revisions", r.id)
		}
	}
}

func TestArgoWfDeepRulesNameTheirHopFactsAndSortedSources(t *testing.T) {
	revisions := map[string][]string{}
	for _, r := range argoWfDeepRules {
		switch r.to {
		case "3.6.0":
			revisions[r.id] = []string{argoWfDeepRev36}
		case "4.0.0":
			revisions[r.id] = []string{argoWfDeepRev40}
		case "4.1.0":
			revisions[r.id] = []string{argoWfDeepRev41}
		}
	}
	argoWfDeepStructure(t, argoWfDeepFile, argoWfDeepPurl, "https://github.com/argoproj/argo-workflows", argoWfDeepRules, revisions)
}

// argoWfDeepCatalogued fails when a version used by a rule or a near-miss test is
// not a catalogued release of the project: no hop names a version outside the
// catalogue.
func argoWfDeepCatalogued(t *testing.T, project string, rules []depthSingleRule) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "coveragereport", "data", "coverage-lines.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Projects map[string]struct {
			Releases map[string][]string `json:"releases"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, versions := range doc.Projects[project].Releases {
		for _, v := range versions {
			known[v] = true
		}
	}
	if len(known) == 0 {
		t.Fatalf("project %s is not catalogued", project)
	}
	for _, r := range rules {
		for _, v := range []string{r.from, r.to, r.prevFrom, r.prevTo, r.nextFrom, r.nextTo, r.skipTo} {
			if !known[v] {
				t.Fatalf("%s: version %s is not in the catalogue of %s", r.id, v, project)
			}
		}
	}
}

func TestArgoWfDeepHopsStayInsideTheCatalogue(t *testing.T) {
	argoWfDeepCatalogued(t, "argo-workflows", argoWfDeepRules)
}

func TestArgoWfDeepCandidateCarriesNoVendorOrModelName(t *testing.T) {
	depthNoDeniedNames(t, argoWfDeepFile)
}

// The RBAC rule defines its fact from the workflow RBAC page of the same tag: the
// page names the rule the executor needs, and the rule cites it as a source.
func TestArgoWfDeepRBACRuleCitesTheRBACPage(t *testing.T) {
	entry := depthEntry(t, argoWfDeepFile, argoWfDeepIDRBAC)
	text := string(entry.Rule)
	for _, want := range []string{"/docs/workflow-rbac.md", "052c1a45adc79fda2f445eec3b9891ca0950fa53481164e81fd8be64f81c4d72"} {
		if !strings.Contains(text, want) {
			t.Fatalf("RBAC rule lost %q", want)
		}
	}
	for _, want := range []string{"The minimum for the executor to function", "workflowtaskresults", "argoproj.io", "`create` and `patch`"} {
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("RBAC rule description lost %q", want)
		}
	}
	if strings.Contains(entry.Description, "not read here") {
		t.Fatal("RBAC rule must not rest on an unread page")
	}
}

// The mutex and semaphore facts name the singular synchronization field and leave
// the plural form outside the claim.
func TestArgoWfDeepSynchronizationFactsNameTheSingularField(t *testing.T) {
	for id, want := range map[string][]string{
		argoWfDeepIDMutex: {"synchronization.mutex", "`mutexes`"},
		argoWfDeepIDSema:  {"synchronization.semaphore", "`semaphores`"},
	} {
		entry := depthEntry(t, argoWfDeepFile, id)
		for _, w := range want {
			if !strings.Contains(entry.RequiredFacts[0].Description, w) {
				t.Fatalf("%s: lost %q", id, w)
			}
		}
	}
}

// The four 4.0 rules cite the deprecations page of the target tag, which names
// each field and its replacement, ahead of the upgrade guide in id order.
func TestArgoWfDeepRemovedFieldRulesCiteTheDeprecationsPage(t *testing.T) {
	for id, want := range map[string]string{
		argoWfDeepIDCron:  "The spec field `schedule` which takes a single value is replaced by `schedules` which takes a list.",
		argoWfDeepIDPrio:  "The Workflow spec field `podPriority` which takes a numeric value is deprecated and `podPriorityClassName` should be used instead.",
		argoWfDeepIDMutex: "The synchronization field `mutex` which takes a single value is replaced by `mutexes` which takes a list.",
		argoWfDeepIDSema:  "The synchronization field `semaphore` which takes a single value is replaced by `semaphores` which takes a list.",
	} {
		entry := depthEntry(t, argoWfDeepFile, id)
		text := string(entry.Rule)
		for _, w := range []string{"/blob/" + argoWfDeepRev40 + "/docs/deprecations.md", "b42fc578326c4ce46f6ce774d7583738e3fba60715af76d5d797766036ee7af6"} {
			if !strings.Contains(text, w) {
				t.Fatalf("%s: lost %q", id, w)
			}
		}
		if !strings.Contains(entry.Description, want) {
			t.Fatalf("%s: description lost the deprecations quote", id)
		}
		if strings.Contains(entry.Description, "not read here") || strings.Contains(entry.Description, "not cited as a source") {
			t.Fatalf("%s: description still calls the deprecations page unread", id)
		}
	}
}

// The ARGO_TEMPLATE source range holds both quoted phrases of the description.
func TestArgoWfDeepTemplateSourceRangeCoversTheSecondQuote(t *testing.T) {
	entry := depthEntry(t, argoWfDeepFile, argoWfDeepIDTmpl)
	if !strings.Contains(string(entry.Rule), `"startLine": 153`) || !strings.Contains(string(entry.Rule), `"endLine": 156`) {
		t.Fatal("ARGO_TEMPLATE source range is not 153-156")
	}
}
