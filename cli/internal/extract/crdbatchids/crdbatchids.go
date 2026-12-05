// SPDX-License-Identifier: AGPL-3.0-only

// Package crdbatchids names, for tests only, the second batch of mechanical
// custom-resource version-removal rules (crd.version-removal extractors):
// 13 rules for Crossplane, Kyverno and Strimzi. The shipped pack holds all
// of the batch's rules or none of them; other custom-resource version-removal
// rules (the factory's mechanical ones) may sit beside them. The batch also
// came with five quiet Strimzi line attestations. Those are withdrawn
// (WithdrawnLines): the current extractor no longer supports them, so a pack
// that carries one is refused, and an upgrade to such a line is UNKNOWN, never
// PASS. Attesting one of them again means removing it from that list in the
// same change. Tests whose expectations depend on the batch (rule counts,
// claim counts, route outcomes) state both cases through this package, so
// that they pass before and after the data change and stay exact in each. The
// package is a leaf (it imports nothing of this module) so that any package's
// tests can use it. No production code imports it.
package crdbatchids

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Marker is the part of every custom-resource version-removal rule id that
// names the rule kind.
const Marker = ".crd-version-removal."

// FactFamily is the line attestation family of the batch.
const FactFamily = "crd.custom_resource_versions"

// Rule is one rule of the batch as the batch states it: a forbid_set_member
// rule over the project's custom-resource version set on the proposed side.
type Rule struct {
	ID        string
	Project   string
	Component string
	From, To  string
	Members   []string
}

// FactID is the set fact the rule reads.
func (r Rule) FactID() string {
	return FactID(r.Project)
}

var rules = []Rule{
	{"crossplane.crd-version-removal.compositionrevisions-apiextensions-crossplane-io.1-20-0-to-2-0-0", "crossplane", "pkg:github/crossplane/crossplane", "1.20.0", "2.0.0", []string{"apiextensions.crossplane.io/v1beta1/CompositionRevision"}},
	{"crossplane.crd-version-removal.environmentconfigs-apiextensions-crossplane-io.1-20-0-to-2-0-0", "crossplane", "pkg:github/crossplane/crossplane", "1.20.0", "2.0.0", []string{"apiextensions.crossplane.io/v1alpha1/EnvironmentConfig"}},
	{"kyverno.crd-version-removal.updaterequests-kyverno-io.1-15-0-to-1-16-0", "kyverno", "pkg:github/kyverno/kyverno", "1.15.0", "1.16.0", []string{"kyverno.io/v1beta1/UpdateRequest"}},
	{"strimzi.crd-version-removal.kafkabridges-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaBridge"}},
	{"strimzi.crd-version-removal.kafkaconnectors-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaConnector"}},
	{"strimzi.crd-version-removal.kafkaconnects-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaConnect"}},
	{"strimzi.crd-version-removal.kafkamirrormaker2s-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaMirrorMaker2"}},
	{"strimzi.crd-version-removal.kafkanodepools-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaNodePool"}},
	{"strimzi.crd-version-removal.kafkarebalances-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/KafkaRebalance"}},
	{"strimzi.crd-version-removal.kafkas-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1beta2/Kafka"}},
	{"strimzi.crd-version-removal.kafkatopics-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1alpha1/KafkaTopic", "kafka.strimzi.io/v1beta1/KafkaTopic", "kafka.strimzi.io/v1beta2/KafkaTopic"}},
	{"strimzi.crd-version-removal.kafkausers-kafka-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"kafka.strimzi.io/v1alpha1/KafkaUser", "kafka.strimzi.io/v1beta1/KafkaUser", "kafka.strimzi.io/v1beta2/KafkaUser"}},
	{"strimzi.crd-version-removal.strimzipodsets-core-strimzi-io.0-51-0-to-1-0-0", "strimzi", "pkg:github/strimzi/strimzi-kafka-operator", "0.51.0", "1.0.0", []string{"core.strimzi.io/v1beta2/StrimziPodSet"}},
}

// Line names one line attestation of the family by component and line.
type Line struct {
	Component string
	Line      string
}

// withdrawnLines are the batch's former quiet line attestations. The shipped
// pack must not carry any of them.
var withdrawnLines = []Line{
	{"pkg:github/strimzi/strimzi-kafka-operator", "0.50"},
	{"pkg:github/strimzi/strimzi-kafka-operator", "0.51"},
	{"pkg:github/strimzi/strimzi-kafka-operator", "1.1"},
	{"pkg:github/strimzi/strimzi-kafka-operator", "1.2"},
	{"pkg:github/strimzi/strimzi-kafka-operator", "1.3"},
}

// Rules returns the batch's rules in id order.
func Rules() []Rule {
	out := make([]Rule, len(rules))
	for i, r := range rules {
		r.Members = append([]string(nil), r.Members...)
		out[i] = r
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// IDs returns the batch's rule ids in ascending order.
func IDs() []string {
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	sort.Strings(ids)
	return ids
}

// ProjectRules returns the batch's rules of one project, in id order.
func ProjectRules(project string) []Rule {
	var out []Rule
	for _, r := range Rules() {
		if r.Project == project {
			out = append(out, r)
		}
	}
	return out
}

// WithdrawnLines returns the batch's withdrawn line attestations.
func WithdrawnLines() []Line { return append([]Line(nil), withdrawnLines...) }

// ShippedLines returns every custom-resource-family line attestation the
// shipped pack carries once the batch is shipped (the quiet lines the pack
// holds and the lines that list known mechanical rules, whatever project they
// belong to), ordered by component and line; none before.
func ShippedLines() []Line {
	if !Shipped() {
		return nil
	}
	out := append([]Line(nil), shippedOthers...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Component != out[j].Component {
			return out[i].Component < out[j].Component
		}
		return out[i].Line < out[j].Line
	})
	return out
}

var (
	shippedOnce sync.Once
	shipped     bool
	shippedErr  error
	// shippedOthers are the lines of the family the shipped pack holds.
	shippedOthers []Line
	// shippedForeign are the ids of the custom-resource version-removal
	// rules of the shipped pack that are not the batch's.
	shippedForeign []string
)

// Shipped reports whether the shipped rule pack (cncfcheck/data/rules.json,
// read from this source tree) holds the batch. It panics when the pack holds
// part of it, a rule that differs from the batch's statement, or another
// custom-resource version-removal rule: that is a data error, not a state a
// test can be written for.
func Shipped() bool {
	shippedOnce.Do(func() {
		raw, err := shippedPack()
		if err != nil {
			shippedErr = err
			return
		}
		shipped, shippedOthers, shippedErr = holds(raw)
		if shippedErr == nil {
			shippedForeign = ForeignIDs(raw)
		}
	})
	if shippedErr != nil {
		panic("crdbatchids: " + shippedErr.Error())
	}
	return shipped
}

// Foreign returns, in ascending order, the ids of the custom-resource
// version-removal rules the shipped pack holds that are not the batch's: the
// factory's mechanical rules for other projects. Tests that pin what the pack
// holds count them beside the batch instead of stating each.
func Foreign() []string {
	Shipped()
	return append([]string(nil), shippedForeign...)
}

// IsForeign reports whether id is one of Foreign.
func IsForeign(id string) bool {
	for _, f := range Foreign() {
		if f == id {
			return true
		}
	}
	return false
}

// ForeignComponents returns the components (subject components) of the
// custom-resource version-removal rules of pack that are not the batch's.
func ForeignComponents(pack []byte) map[string]bool {
	var p struct {
		Entries []struct {
			Rule struct {
				ID      string  `json:"id"`
				Subject subject `json:"subject"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(pack, &p); err != nil {
		return nil
	}
	inBatch := map[string]bool{}
	for _, r := range rules {
		inBatch[r.ID] = true
	}
	out := map[string]bool{}
	for _, e := range p.Entries {
		if id := e.Rule.ID; strings.Contains(id, Marker) && !inBatch[id] {
			out[e.Rule.Subject.Component] = true
		}
	}
	return out
}

// ForeignIDs returns, in ascending order, the ids of the custom-resource
// version-removal rules of pack that are not the batch's. It does not check
// them: Holds does.
func ForeignIDs(pack []byte) []string {
	var p struct {
		Entries []struct {
			Rule struct {
				ID string `json:"id"`
			} `json:"rule"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(pack, &p); err != nil {
		return nil
	}
	inBatch := map[string]bool{}
	for _, r := range rules {
		inBatch[r.ID] = true
	}
	var out []string
	for _, e := range p.Entries {
		if id := e.Rule.ID; strings.Contains(id, Marker) && !inBatch[id] {
			out = append(out, id)
		}
	}
	sort.Strings(out)
	return out
}

// Count is the number of the batch's rules of project the shipped pack
// holds: all of them once the batch is shipped, none before.
func Count(project string) int {
	if !Shipped() {
		return 0
	}
	return len(ProjectRules(project))
}

// setCondition is a rule's set condition.
type setCondition struct {
	Side      string   `json:"side"`
	Component string   `json:"component"`
	FactID    string   `json:"factId"`
	Members   []string `json:"members"`
}

// subject is a rule's subject: component and release pair.
type subject struct {
	Component string `json:"component"`
	From      string `json:"from"`
	To        string `json:"to"`
}

// Holds reports whether pack holds the batch's rules (true) or none of them
// (false). It is an error when the pack:
//   - holds part of the batch's rules, or a batch rule that differs from its
//     statement here (project, operator, subject, set condition);
//   - holds a withdrawn line attestation of the batch (WithdrawnLines);
//   - repeats a rule id or a line attestation of the family;
//   - holds a custom-resource version-removal rule outside the batch that is
//     not shaped like its project's mechanical rule;
//   - holds a line attestation of the family that lists rules without being
//     a line of known mechanical rules, or a quiet line that leaves out such
//     a rule (see foreignLineError; withdrawn rules count, as they do for
//     the pack's own line check).
//
// Well-shaped foreign rules are accepted and never count as the batch. Lines
// of the family that are not withdrawn are accepted whatever project they
// belong to when they are quiet or list their known rules exactly: other
// changes ship them (and the factory's onboarding adds more), so no list of
// them is kept here.
func Holds(pack []byte) (bool, error) {
	held, _, err := holds(pack)
	return held, err
}

// holds is Holds that also returns the pack's lines of the family.
func holds(pack []byte) (bool, []Line, error) {
	var p struct {
		Entries []struct {
			Project string `json:"project"`
			Rule    struct {
				ID           string        `json:"id"`
				Operator     string        `json:"operator"`
				Subject      subject       `json:"subject"`
				SetCondition *setCondition `json:"setCondition"`
				Evidence     struct {
					Basis     string `json:"basis"`
					Extractor *struct {
						ID string `json:"id"`
					} `json:"extractor"`
				} `json:"evidence"`
			} `json:"rule"`
		} `json:"entries"`
		LineAttestations []struct {
			Component  string    `json:"component"`
			Line       string    `json:"line"`
			FactFamily string    `json:"factFamily"`
			RuleIDs    *[]string `json:"ruleIds"`
		} `json:"lineAttestations"`
	}
	if err := json.Unmarshal(pack, &p); err != nil {
		return false, nil, err
	}
	byID := map[string]Rule{}
	for _, r := range rules {
		byID[r.ID] = r
	}
	held := 0
	// known are the shipped pack's well-shaped mechanical rules that are not
	// the batch's, by id: the only rules a foreign line may list.
	known := map[string]knownRule{}
	seenIDs := map[string]bool{}
	for _, entry := range p.Entries {
		got := entry.Rule
		if seenIDs[got.ID] {
			return false, nil, fmt.Errorf("the pack repeats the rule id %s", got.ID)
		}
		seenIDs[got.ID] = true
		want, ok := byID[got.ID]
		if !ok {
			if strings.Contains(got.ID, Marker) {
				if err := foreignRuleError(entry.Project, got.ID, got.Operator, got.Subject, got.SetCondition); err != nil {
					return false, nil, err
				}
				k := knownRule{project: entry.Project, subject: got.Subject, basis: got.Evidence.Basis}
				if got.Evidence.Extractor != nil {
					k.extractor = got.Evidence.Extractor.ID
				}
				known[got.ID] = k
			}
			continue
		}
		held++
		set := got.SetCondition
		// The subject is compared as a whole: this is the batch's statement
		// of its rule, not transition matching.
		if entry.Project != want.Project || got.Operator != "forbid_set_member" || got.Subject != (subject{want.Component, want.From, want.To}) ||
			set == nil || set.Side != "proposed" || set.Component != want.Component || set.FactID != want.FactID() || strings.Join(set.Members, "\n") != strings.Join(want.Members, "\n") {
			return false, nil, fmt.Errorf("the pack's rule %s differs from the batch's statement of it", got.ID)
		}
	}
	withdrawn := map[Line]bool{}
	for _, l := range withdrawnLines {
		withdrawn[l] = true
	}
	var others []Line
	seen := map[Line]bool{}
	for _, a := range p.LineAttestations {
		if a.FactFamily != FactFamily {
			continue
		}
		l := Line{a.Component, a.Line}
		if withdrawn[l] {
			return false, nil, fmt.Errorf("the pack carries the withdrawn %s line attestation %s %s", FactFamily, a.Component, a.Line)
		}
		if seen[l] {
			return false, nil, fmt.Errorf("the pack's %s line attestation %s %s is repeated", FactFamily, a.Component, a.Line)
		}
		seen[l] = true
		if a.RuleIDs == nil {
			return false, nil, fmt.Errorf("the pack's %s line attestation %s %s is not a quiet line", FactFamily, a.Component, a.Line)
		}
		// Quiet or not, a line is consistent with the pack's known mechanical
		// rules for its component and line.
		if err := foreignLineError(a.Component, a.Line, *a.RuleIDs, known); err != nil {
			return false, nil, err
		}
		others = append(others, l)
	}
	switch held {
	case 0:
		return false, others, nil
	case len(rules):
		return true, others, nil
	}
	return false, nil, fmt.Errorf("the pack holds %d of the batch's %d rules, want all or none", held, len(rules))
}

// knownRule is what holds keeps of a mechanical rule that is not the batch's.
type knownRule struct {
	project, extractor, basis string
	subject                   subject
}

// lineOfRelease is the major.minor line of a release version ("1.6.0" is
// "1.6"); empty when the version has no such form.
func lineOfRelease(version string) string {
	parts := strings.Split(version, ".")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	return parts[0] + "." + parts[1]
}

// foreignLineError checks a line attestation of the family against the
// mechanical rules that are not the batch's. A line that lists rules is
// accepted only when every listed
// rule is a known mechanical rule and the list is complete: a known
// mechanical rule is a rule of the pack, not the batch's, whose id names its
// own project, that is shaped as foreignRuleError requires, whose evidence
// basis is "mechanical" with the extractor id "crd.version-removal.<project>",
// whose subject component is the line's component and whose target release
// is on the line. The line lists each such rule of its component and
// line exactly once and no other rule. Anything else is an error.
func foreignLineError(component, line string, ids []string, known map[string]knownRule) error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("the pack's %s line attestation %s %s lists rules but is not a line of known mechanical rules: %s", FactFamily, component, line, fmt.Sprintf(format, args...))
	}
	listed := map[string]bool{}
	for _, id := range ids {
		if listed[id] {
			return bad("rule %s is listed twice", id)
		}
		listed[id] = true
		k, ok := known[id]
		switch {
		case !ok:
			return bad("rule %s is not a custom-resource version-removal rule of the pack outside the batch", id)
		case k.basis != "mechanical" || k.extractor != "crd.version-removal."+k.project:
			return bad("rule %s is not a mechanical rule of extractor crd.version-removal.%s", id, k.project)
		case k.subject.Component != component || lineOfRelease(k.subject.To) != line || line == "":
			return bad("rule %s is not a rule of this component and line", id)
		}
	}
	for id, k := range known {
		if k.subject.Component == component && line != "" && lineOfRelease(k.subject.To) == line && !listed[id] {
			return bad("rule %s of this component and line is not listed", id)
		}
	}
	return nil
}

// FactID is the set fact a project's mechanical rules read: the project slug
// with dashes as underscores, as the extractors emit it (a test in
// extract/crdversions holds this equal to every target's own fact id).
func FactID(project string) string {
	return "component." + strings.ReplaceAll(project, "-", "_") + ".custom_resource_versions_set"
}

// foreignRuleError checks a custom-resource version-removal rule that is not
// of the batch (also one of a batch project that the batch does not state). The factory's mechanical extractors add such rules for other
// projects (one per removed custom-resource version), so the pack may carry
// any number of them; they are never counted as the batch. They must have the
// shape the extractors give them: an id that names the rule's own project, a
// forbid_set_member over that project's custom-resource version set on the
// proposed side, and at least one member. Anything else is a data error.
func foreignRuleError(project, id, operator string, sub subject, set *setCondition) error {
	if project == "" || !strings.HasPrefix(id, project+Marker) || operator != "forbid_set_member" || set == nil ||
		set.Side != "proposed" || set.Component != sub.Component || set.FactID != FactID(project) || len(set.Members) == 0 {
		return fmt.Errorf("the pack's custom-resource version-removal rule %s is not of the batch and not shaped like a mechanical rule", id)
	}
	return nil
}

func shippedPack() ([]byte, error) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return nil, fmt.Errorf("cannot locate the source tree")
	}
	return os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "cncfcheck", "data", "rules.json"))
}
