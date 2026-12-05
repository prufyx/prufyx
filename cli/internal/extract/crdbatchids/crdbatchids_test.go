// SPDX-License-Identifier: AGPL-3.0-only

package crdbatchids

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The batch statement itself: 13 rules over three projects, every id naming
// its kind and project, and the five withdrawn Strimzi lines.
func TestBatchStatement(t *testing.T) {
	perProject := map[string]int{}
	seen := map[string]bool{}
	for _, r := range Rules() {
		if seen[r.ID] || !strings.HasPrefix(r.ID, r.Project+Marker) || len(r.Members) == 0 {
			t.Fatalf("rule %+v", r)
		}
		seen[r.ID] = true
		perProject[r.Project]++
	}
	if len(IDs()) != 13 || perProject["crossplane"] != 2 || perProject["kyverno"] != 1 || perProject["strimzi"] != 10 || len(perProject) != 3 {
		t.Fatalf("batch %d rules %v", len(IDs()), perProject)
	}
	const strimzi = "pkg:github/strimzi/strimzi-kafka-operator"
	if want := []Line{{strimzi, "0.50"}, {strimzi, "0.51"}, {strimzi, "1.1"}, {strimzi, "1.2"}, {strimzi, "1.3"}}; !reflect.DeepEqual(WithdrawnLines(), want) {
		t.Fatalf("withdrawn lines %v", WithdrawnLines())
	}
}

// The shipped pack holds the whole batch or none of it, as Holds reads it.
func TestShippedPackHoldsAllOrNone(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "cncfcheck", "data", "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	held, err := Holds(raw)
	if err != nil {
		t.Fatal(err)
	}
	if held != Shipped() {
		t.Fatalf("Holds = %v, Shipped() = %v", held, Shipped())
	}
	for _, project := range []string{"crossplane", "kyverno", "strimzi", "argo-cd"} {
		if want := len(ProjectRules(project)); held && Count(project) != want || !held && Count(project) != 0 {
			t.Fatalf("Count(%s) = %d", project, Count(project))
		}
	}
}

func entryOf(r Rule, members []string) string {
	quoted, _ := json.Marshal(members)
	return fmt.Sprintf(`{"project":%q,"rule":{"id":%q,"operator":"forbid_set_member","subject":{"component":%q,"from":%q,"to":%q},"setCondition":{"side":"proposed","component":%q,"factId":%q,"members":%s}}}`,
		r.Project, r.ID, r.Component, r.From, r.To, r.Component, r.FactID(), quoted)
}

func lineOf(l Line, ruleIDs string) string {
	return fmt.Sprintf(`{"component":%q,"line":%q,"factFamily":%q,"ruleIds":%s}`, l.Component, l.Line, FactFamily, ruleIDs)
}

func packOf(entries, lines []string) []byte {
	return []byte(`{"entries":[` + strings.Join(entries, ",") + `],"lineAttestations":[` + strings.Join(lines, ",") + `]}`)
}

// Holds accepts exactly the empty and the complete batch of rules, and refuses
// every partial or altered one.
func TestHoldsRefusesPartialAndAlteredBatches(t *testing.T) {
	var all []string
	for _, r := range Rules() {
		all = append(all, entryOf(r, r.Members))
	}
	quiet := []string{lineOf(Line{"pkg:github/dapr/dapr", "1.14"}, "[]")}
	other := `{"project":"argo-cd","rule":{"id":"argo-cd.other-rule","operator":"forbid_enum_value"}}`
	if held, err := Holds(packOf([]string{other}, nil)); err != nil || held {
		t.Fatalf("no batch: %v %v", held, err)
	}
	if held, err := Holds(packOf(append([]string{other}, all...), nil)); err != nil || !held {
		t.Fatalf("whole batch: %v %v", held, err)
	}
	if held, err := Holds(packOf(all, quiet)); err != nil || !held {
		t.Fatalf("whole batch beside a quiet line: %v %v", held, err)
	}
	first := Rules()[0]
	altered := append([]string{entryOf(first, append(first.Members, "x.example/v1/Extra"))}, all[1:]...)
	for name, pack := range map[string][]byte{
		"one rule missing":                         packOf(all[1:], quiet),
		"one rule only":                            packOf(all[:1], nil),
		"altered members":                          packOf(altered, quiet),
		"foreign crd rule shapeless":               packOf(append(all, `{"project":"keda","rule":{"id":"keda.crd-version-removal.x"}}`), quiet),
		"foreign crd rule of another project's id": packOf(append(all, foreignEntry("keda", "cilium.crd-version-removal.x", "pkg:github/keda/keda", "component.keda.custom_resource_versions_set", "proposed")), quiet),
		"foreign crd rule on the current side":     packOf(append(all, foreignEntry("keda", "keda.crd-version-removal.x", "pkg:github/keda/keda", "component.keda.custom_resource_versions_set", "current")), quiet),
		"foreign crd rule over another fact":       packOf(append(all, foreignEntry("keda", "keda.crd-version-removal.x", "pkg:github/keda/keda", "component.other.custom_resource_versions_set", "proposed")), quiet),
		"withdrawn line with a rule":               packOf(all, []string{lineOf(WithdrawnLines()[0], `["`+first.ID+`"]`)}),
		"withdrawn line without ids":               packOf(all, []string{lineOf(WithdrawnLines()[0], "null")}),
		"line without ids":                         packOf(all, []string{lineOf(Line{"pkg:github/dapr/dapr", "1.14"}, "null")}),
		"repeated line":                            packOf(all, append(quiet, quiet[0])),
		"foreign line with a rule":                 packOf(all, append(quiet, lineOf(Line{Component: "pkg:github/dapr/dapr", Line: "1.14"}, `["`+first.ID+`"]`))),
		"foreign repeated line":                    packOf(all, append(quiet, lineOf(Line{Component: "pkg:github/dapr/dapr", Line: "1.14"}, "[]"), lineOf(Line{Component: "pkg:github/dapr/dapr", Line: "1.14"}, "[]"))),
	} {
		if _, err := Holds(pack); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A pack that carries any withdrawn line attestation is refused, whether the
// batch's rules are in it or not, alone or beside accepted lines.
func TestHoldsRefusesWithdrawnLines(t *testing.T) {
	var all, every []string
	for _, r := range Rules() {
		all = append(all, entryOf(r, r.Members))
	}
	accepted := lineOf(Line{"pkg:github/dapr/dapr", "1.14"}, "[]")
	for _, l := range WithdrawnLines() {
		quiet := lineOf(l, "[]")
		every = append(every, quiet)
		for name, pack := range map[string][]byte{
			"with the rules":        packOf(all, []string{quiet}),
			"without the rules":     packOf(nil, []string{quiet}),
			"beside accepted lines": packOf(all, []string{accepted, quiet}),
		} {
			if _, err := Holds(pack); err == nil {
				t.Errorf("withdrawn line %s %s %s: accepted", l.Component, l.Line, name)
			}
		}
	}
	for name, pack := range map[string][]byte{"with the rules": packOf(all, every), "without the rules": packOf(nil, every)} {
		if _, err := Holds(pack); err == nil {
			t.Errorf("every withdrawn line %s: accepted", name)
		}
	}
}

// Quiet lines that are not withdrawn are accepted whatever they are (the
// factory's onboarding ships new ones), with the batch whole and with none of
// it; they never count towards the batch.
func TestHoldsAcceptsForeignQuietLines(t *testing.T) {
	var all []string
	for _, r := range Rules() {
		all = append(all, entryOf(r, r.Members))
	}
	foreign := []Line{{"pkg:github/dapr/dapr", "1.14"}, {"pkg:github/tektoncd/pipeline", "1.13"}, {"pkg:github/strimzi/strimzi-kafka-operator", "0.49"}}
	var extra []string
	for _, l := range foreign {
		extra = append(extra, lineOf(l, "[]"))
	}
	held, others, err := holds(packOf(all, extra))
	if err != nil || !held || len(others) != len(foreign) {
		t.Fatalf("whole batch with foreign lines: %v %v %v", held, others, err)
	}
	held, others, err = holds(packOf(nil, extra))
	if err != nil || held || len(others) != len(foreign) {
		t.Fatalf("no batch with foreign lines: %v %v %v", held, others, err)
	}
	// Foreign lines never make up for a missing batch rule.
	if _, err := Holds(packOf(all[1:], extra)); err == nil {
		t.Fatal("a partial batch beside foreign lines accepted")
	}
}

func foreignEntry(project, id, component, factID, side string) string {
	return fmt.Sprintf(`{"project":%q,"rule":{"id":%q,"operator":"forbid_set_member","subject":{"component":%q,"from":"1.0.0","to":"2.0.0"},"setCondition":{"side":%q,"component":%q,"factId":%q,"members":["x.example/v1/X"]}}}`,
		project, id, component, side, component, factID)
}

// A mechanical custom-resource version-removal rule of another project (the
// factory's daily export adds them) is accepted beside the whole batch and
// beside none of it, and never counts towards the batch.
func TestHoldsAcceptsForeignMechanicalRules(t *testing.T) {
	var all []string
	for _, r := range Rules() {
		all = append(all, entryOf(r, r.Members))
	}
	foreign := foreignEntry("cilium", "cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0", "pkg:github/cilium/cilium", "component.cilium.custom_resource_versions_set", "proposed")
	if held, err := Holds(packOf(append([]string{foreign}, all...), nil)); err != nil || !held {
		t.Fatalf("whole batch with a foreign rule: %v %v", held, err)
	}
	if held, err := Holds(packOf([]string{foreign}, nil)); err != nil || held {
		t.Fatalf("no batch with a foreign rule: %v %v", held, err)
	}
	// A foreign rule never completes a partial batch.
	if _, err := Holds(packOf(append([]string{foreign}, all[1:]...), nil)); err == nil {
		t.Fatal("a foreign rule made up for a missing batch rule")
	}
}

// mechEntry is a mechanical rule of another project with its evidence, as the
// factory ships it: from 1.5.0 to 1.6.0 of the project.
func mechEntry(project, slug, basis, extractor string) string {
	return mechEntryState(project, slug, basis, extractor, "active")
}

func mechEntryState(project, slug, basis, extractor, state string) string {
	component := "pkg:github/" + project + "/" + project
	id := project + Marker + slug + ".1-5-0-to-1-6-0"
	return fmt.Sprintf(`{"project":%q,"rule":{"id":%q,"operator":"forbid_set_member","subject":{"component":%q,"from":"1.5.0","to":"1.6.0"},"evidence":{"basis":%q,"state":%q,"extractor":{"id":%q}},"setCondition":{"side":"proposed","component":%q,"factId":"component.%s.custom_resource_versions_set","members":["x.example/v1/X"]}}}`,
		project, id, component, basis, state, extractor, component, project)
}

// A line may list rules only when they are known mechanical rules of the line,
// exactly; a withdrawn line is refused even so; the batch's rules stay all or
// none.
func TestHoldsForeignLinesWithKnownMechanicalRules(t *testing.T) {
	var all []string
	for _, r := range Rules() {
		all = append(all, entryOf(r, r.Members))
	}
	const comp = "pkg:github/openyurt/openyurt"
	idA := "openyurt" + Marker + "a.1-5-0-to-1-6-0"
	idB := "openyurt" + Marker + "b.1-5-0-to-1-6-0"
	mech := func(slug string) string {
		return mechEntry("openyurt", slug, "mechanical", "crd.version-removal.openyurt")
	}
	line := func(l string, ids ...string) string {
		if ids == nil {
			ids = []string{}
		}
		quoted, _ := json.Marshal(ids)
		return lineOf(Line{comp, l}, string(quoted))
	}
	type tc struct {
		name    string
		entries []string
		lines   []string
		ok      bool
	}
	cases := []tc{
		{"quiet foreign line", []string{mech("a")}, []string{line("1.4")}, true},
		{"known rule", []string{mech("a")}, []string{line("1.6", idA)}, true},
		{"known rules, complete list", []string{mech("a"), mech("b")}, []string{line("1.6", idA, idB)}, true},
		{"incomplete list", []string{mech("a"), mech("b")}, []string{line("1.6", idA)}, false},
		{"rule listed twice", []string{mech("a")}, []string{line("1.6", idA, idA)}, false},
		{"unknown rule id", []string{mech("a")}, []string{line("1.6", "openyurt"+Marker+"zzz.1-5-0-to-1-6-0")}, false},
		{"id of a non-crd rule", []string{mech("a"), `{"project":"openyurt","rule":{"id":"openyurt.other","operator":"forbid_enum_value"}}`}, []string{line("1.6", "openyurt.other")}, false},
		{"no rule in the pack", nil, []string{line("1.6", idA)}, false},
		{"another line of the same project", []string{mech("a")}, []string{line("1.7", idA)}, false},
		{"rule of another project", []string{mechEntry("keda", "a", "mechanical", "crd.version-removal.keda")}, []string{line("1.6", "keda"+Marker+"a.1-5-0-to-1-6-0")}, false},
		{"rule of another component", []string{mech("a"), mechEntry("keda", "a", "mechanical", "crd.version-removal.keda")}, []string{line("1.6", idA, "keda"+Marker+"a.1-5-0-to-1-6-0")}, false},
		{"rule not mechanical", []string{mechEntry("openyurt", "a", "reviewed", "crd.version-removal.openyurt")}, []string{line("1.6", idA)}, false},
		{"rule of another extractor", []string{mechEntry("openyurt", "a", "mechanical", "crd.version-removal.keda")}, []string{line("1.6", idA)}, false},
		{"rule without extractor", []string{`{"project":"openyurt","rule":{"id":"` + idA + `","operator":"forbid_set_member","subject":{"component":"` + comp + `","from":"1.5.0","to":"1.6.0"},"setCondition":{"side":"proposed","component":"` + comp + `","factId":"component.openyurt.custom_resource_versions_set","members":["x.example/v1/X"]}}}`}, []string{line("1.6", idA)}, false},
		{"line without ids", []string{mech("a")}, []string{lineOf(Line{comp, "1.6"}, "null")}, false},
		{"withdrawn rule listed", []string{mechEntryState("openyurt", "a", "mechanical", "crd.version-removal.openyurt", "withdrawn")}, []string{line("1.6", idA)}, true},
		{"withdrawn rule left out", []string{mechEntryState("openyurt", "a", "mechanical", "crd.version-removal.openyurt", "withdrawn")}, []string{line("1.6")}, false},
		{"rule id repeated in the pack", []string{mech("a"), mech("a")}, []string{line("1.6", idA)}, false},
		{"quiet line but a rule of the line exists", []string{mech("a")}, []string{line("1.6")}, false},
	}
	for _, c := range cases {
		// Without the batch, and with the whole batch beside it: the same
		// verdict; a foreign line never changes which of the two the pack is.
		held, err := Holds(packOf(c.entries, c.lines))
		if (err == nil) != c.ok || held {
			t.Errorf("%s (no batch): held=%v err=%v, want ok=%v", c.name, held, err, c.ok)
		}
		held, err = Holds(packOf(append(append([]string(nil), all...), c.entries...), c.lines))
		if (err == nil) != c.ok || (c.ok && !held) {
			t.Errorf("%s (whole batch): held=%v err=%v, want ok=%v", c.name, held, err, c.ok)
		}
	}
	// A withdrawn line is refused when it lists a known rule too.
	known := mech("a")
	if _, err := Holds(packOf(append([]string{known}, all...), []string{lineOf(WithdrawnLines()[0], `["`+idA+`"]`)})); err == nil {
		t.Error("a withdrawn line listing a known rule accepted")
	}
	// All or none still holds with a foreign line with rules in the pack.
	if _, err := Holds(packOf(append([]string{known}, all[1:]...), []string{line("1.6", idA)})); err == nil {
		t.Error("partial batch beside a foreign rule line accepted")
	}
	if _, err := Holds(packOf(append([]string{known}, all...), []string{lineOf(WithdrawnLines()[0], "[]"), line("1.6", idA)})); err == nil {
		t.Error("a withdrawn line beside a foreign rule line accepted")
	}
	// The line is counted among the other lines, not the batch's.
	held, others, err := holds(packOf([]string{known}, []string{line("1.6", idA)}))
	if err != nil || held || len(others) != 1 {
		t.Errorf("foreign line with a rule: %v %v %v", held, others, err)
	}
}

// A foreign rule of a hyphenated project reads the fact id its extractor
// emits (the target's fact project, dashes as underscores); the shape check
// stays strict about everything else.
func TestHoldsForeignMechanicalRuleOfHyphenatedProject(t *testing.T) {
	const id = "percona-server-mysql-operator.crd-version-removal.perconaservermysqlbackups-ps-percona-com.0-11-0-to-0-12-0"
	const comp = "pkg:github/percona/percona-server-mysql-operator"
	cases := []struct {
		name, project, id, fact, side string
		ok                            bool
	}{
		{"extractor fact id", "percona-server-mysql-operator", id, "component.percona_server_mysql_operator.custom_resource_versions_set", "proposed", true},
		{"slug as is", "percona-server-mysql-operator", id, "component.percona-server-mysql-operator.custom_resource_versions_set", "proposed", false},
		{"another project's fact", "percona-server-mysql-operator", id, "component.cilium.custom_resource_versions_set", "proposed", false},
		{"current side", "percona-server-mysql-operator", id, "component.percona_server_mysql_operator.custom_resource_versions_set", "current", false},
	}
	for _, c := range cases {
		held, err := Holds(packOf([]string{foreignEntry(c.project, c.id, comp, c.fact, c.side)}, nil))
		if c.ok && (err != nil || held) {
			t.Errorf("%s: want accepted and no batch, got %v %v", c.name, held, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}
