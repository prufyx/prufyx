// SPDX-License-Identifier: AGPL-3.0-only

package coveragereport_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/communityapp"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// A step counts as decided only when the program answers it with what a user
// has. This test asks the program about every step the count calls decided (A
// or B), at the newest releases the count is measured on. It gives "scan" small
// manifests written here: one custom resource of the project, or a workload,
// with the ordinary declarations. It supplies no release's published install
// file, no upstream source file and nothing taken from a line review's
// artifacts. A step that gets no answer from these fails here, unless it is
// named in answeredByDeclaration.

const answeredRoot = "../../../.."

// answeredDeployment is an ordinary workload manifest.
const answeredDeployment = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: default
spec:
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: registry.example/web:1
`

type asker struct {
	now      string
	releases map[string]map[string][]string // project -> line -> releases
	atts     []lineattest.LineAttestation
	rules    map[string][]map[string]any // project -> pack entries
}

func readRepo(t *testing.T, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(answeredRoot, filepath.FromSlash(path)))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func newAsker(t *testing.T, now string) *asker {
	t.Helper()
	a := &asker{now: now, releases: map[string]map[string][]string{}, rules: map[string][]map[string]any{}}
	lines, err := coveragereport.ParseLines(readRepo(t, coveragereport.PinnedLinesPath))
	if err != nil {
		t.Fatal(err)
	}
	additions, err := coveragereport.ParseAdditions(readRepo(t, coveragereport.PinnedAdditionsPath))
	if err != nil {
		t.Fatal(err)
	}
	for slug, p := range lines.Projects {
		a.releases[slug] = p.Releases
	}
	for slug, e := range additions.Additions {
		a.releases[slug] = e.ProjectLines.Releases
	}
	pack, err := cncfcheck.EmbeddedRulePack()
	if err != nil {
		t.Fatal(err)
	}
	section, present, err := lineattest.PackSection(pack)
	if err != nil || !present {
		t.Fatalf("pack attestations: present=%v err=%v", present, err)
	}
	if a.atts, err = lineattest.Parse(section); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Entries []map[string]any `json:"entries"`
	}
	if err := json.Unmarshal(pack, &doc); err != nil {
		t.Fatal(err)
	}
	for _, e := range doc.Entries {
		project, _ := e["project"].(string)
		a.rules[project] = append(a.rules[project], e)
	}
	return a
}

func versionLess(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(as) && i < len(bs); i++ {
		x, errX := strconv.Atoi(as[i])
		y, errY := strconv.Atoi(bs[i])
		if errX != nil || errY != nil {
			return as[i] < bs[i]
		}
		if x != y {
			return x < y
		}
	}
	return len(as) < len(bs)
}

func newestOf(versions []string, line string) string {
	if len(versions) == 0 {
		return line + ".0"
	}
	v := slices.Clone(versions)
	sort.Slice(v, func(i, j int) bool { return versionLess(v[i], v[j]) })
	return v[len(v)-1]
}

// versions is the release pair a step is asked at: the newest releases a line
// review names, else the newest release of each line.
func (a *asker) versions(project, from, to string) (string, string) {
	old := newestOf(a.releases[project][from], from)
	new := newestOf(a.releases[project][to], to)
	p, ok := customresources.ProjectFor(project)
	if !ok {
		return old, new
	}
	for _, att := range a.atts {
		if att.Component != p.Component || att.Line != to || att.FactFamily != lineattest.FamilyCustomResourceVersions || att.Releases == nil {
			continue
		}
		var f, t []string
		for _, r := range att.Releases.From {
			f = append(f, r.Version)
		}
		for _, r := range att.Releases.To {
			t = append(t, r.Version)
		}
		return newestOf(f, from), newestOf(t, to)
	}
	return old, new
}

// run asks the program and returns its JSON report, or nil when it refused.
func run(t *testing.T, args []string) map[string]any {
	t.Helper()
	var stdout, stderr bytes.Buffer
	communityapp.Run(context.Background(), args, &stdout, &stderr, "test")
	var doc map[string]any
	if json.Unmarshal(stdout.Bytes(), &doc) != nil {
		t.Logf("refused: %.300s", stderr.String())
		return nil
	}
	return doc
}

func writeInput(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// otherFamily is the report's name for a rule outside every attestable family.
const otherFamily = "other"

// decidingRules are the ids of the project's rules in one of the families.
func (a *asker) decidingRules(t *testing.T, project string, families []string) map[string]bool {
	t.Helper()
	out := map[string]bool{}
	for _, entry := range a.rules[project] {
		raw, err := json.Marshal(entry["rule"])
		if err != nil {
			t.Fatal(err)
		}
		scope, err := lineattest.ScopeOf(raw)
		if err != nil {
			t.Fatal(err)
		}
		other := len(scope.Families) == 0 && slices.Contains(families, otherFamily)
		if other || slices.ContainsFunc(scope.Families, func(f string) bool { return slices.Contains(families, f) }) {
			out[scope.ID] = true
		}
	}
	return out
}

// scan asks "scan" about the manifests and reports whether the step gets an
// answer from what decides it. An attested step (A) needs PASS or BLOCKED in
// one of its families; a served-API hop carries one family, named by its
// attestation, and the hop status COVERED or BLOCKED is that family's answer.
// A rule-bounded step (B) may also be answered by a pass or finding of a rule
// of one of its families.
func (a *asker) scan(t *testing.T, project, status, old, new string, families []string, manifests []string, declarations ...string) bool {
	t.Helper()
	dir := t.TempDir()
	for i, m := range manifests {
		writeInput(t, dir, fmt.Sprintf("m%02d.yaml", i), m)
	}
	args := append([]string{"scan", dir, "--from", project + "=" + old, "--to", project + "=" + new,
		"--resource-scope-complete", "--now", a.now, "--format", "json"}, declarations...)
	doc := run(t, args)
	type ruled struct {
		Component string `json:"component"`
		RuleID    string `json:"ruleId"`
	}
	var report struct {
		Passes   []ruled `json:"passes"`
		Findings []ruled `json:"findings"`
		Paths    []struct {
			Component string `json:"component"`
			Hops      []struct {
				Status      string `json:"status"`
				Attestation struct {
					Family string `json:"family"`
				} `json:"attestation"`
				Families []struct {
					Family string `json:"family"`
					Status string `json:"status"`
				} `json:"families"`
			} `json:"hops"`
		} `json:"paths"`
	}
	raw, err := json.Marshal(doc)
	if err != nil || json.Unmarshal(raw, &report) != nil {
		return false
	}
	for _, p := range report.Paths {
		if p.Component != project {
			continue
		}
		for _, h := range p.Hops {
			served := h.Attestation.Family == coveragereport.FamilyServedAPI && slices.Contains(families, coveragereport.FamilyServedAPI)
			if served && (h.Status == "COVERED" || h.Status == "BLOCKED") {
				return true
			}
			for _, f := range h.Families {
				if slices.Contains(families, f.Family) && (f.Status == "PASS" || f.Status == "BLOCKED") {
					return true
				}
			}
		}
	}
	if status == coveragereport.StatusB {
		rules := a.decidingRules(t, project, families)
		for _, r := range append(report.Passes, report.Findings...) {
			if r.Component == project && rules[r.RuleID] {
				return true
			}
		}
	}
	t.Logf("%s %s -> %s: no PASS or BLOCKED: %.2000s", project, old, new, raw)
	return false
}

var setMember = regexp.MustCompile(`"([a-z0-9.-]+)/(v[0-9][a-z0-9]*)/([A-Z][A-Za-z0-9]*)"`)

var sourcePlural = regexp.MustCompile(`_([a-z0-9]+)\.ya?ml`)

// objects are the manifests of one custom resource of the project's own API
// group: the first kind the table or its source file names, and each resource
// of the project's groups that a rule of the project names.
func (a *asker) objects(t *testing.T, project string, p customresources.Project) []string {
	t.Helper()
	const plain = "apiVersion: %s/%s\nkind: %s\nmetadata:\n  name: example\n  namespace: default\n"
	group := p.Groups[0]
	kind := "Example"
	if len(group.Kinds) > 0 {
		kind = group.Kinds[0]
	} else if m := sourcePlural.FindStringSubmatch(group.Source); m != nil {
		plural := m[1]
		switch {
		case strings.HasSuffix(plural, "ies"):
			plural = strings.TrimSuffix(plural, "ies") + "y"
		case strings.HasSuffix(plural, "sses"), strings.HasSuffix(plural, "xes"):
			plural = strings.TrimSuffix(plural, "es")
		default:
			plural = strings.TrimSuffix(plural, "s")
		}
		if plural != "" && plural != "_" {
			kind = strings.ToUpper(plural[:1]) + plural[1:]
		}
	}
	if project == "gateway-api" {
		kind = "HTTPRoute"
	}
	out := []string{fmt.Sprintf(plain, group.Name, "v1", kind)}
	rules, err := json.Marshal(a.rules[project])
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, m := range setMember.FindAllStringSubmatch(string(rules), -1) {
		own := slices.ContainsFunc(p.Groups, func(g customresources.Group) bool { return g.Name == m[1] })
		if own && !seen[m[0]] {
			seen[m[0]] = true
			out = append(out, fmt.Sprintf(plain, m[1], m[2], m[3]))
		}
	}
	return out
}

// declared asks "check cncf" with the declaration a user writes for each rule
// of the project: the two versions and the facts the rule reads, once with the
// triggering and once with the other value.
func (a *asker) declared(t *testing.T, project, old, new string) bool {
	t.Helper()
	dir := t.TempDir()
	for _, entry := range a.rules[project] {
		for _, flip := range []bool{false, true} {
			raw, err := json.Marshal(declaration(entry, old, new, flip))
			if err != nil {
				t.Fatal(err)
			}
			path := writeInput(t, dir, "input.json", string(raw))
			if hasDecision(run(t, []string{"check", "cncf", "--project", project, "--input", path, "--now", a.now, "--format", "json"})) {
				return true
			}
		}
	}
	return false
}

func hasDecision(node any) bool {
	switch v := node.(type) {
	case map[string]any:
		if id, _ := v["ruleId"].(string); id != "" && (v["status"] == "PASS" || v["status"] == "BLOCKED") {
			return true
		}
		for _, c := range v {
			if hasDecision(c) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(v, hasDecision)
	}
	return false
}

func obj(v any) map[string]any { m, _ := v.(map[string]any); return m }
func arr(v any) []any          { a, _ := v.([]any); return a }
func str(v any) string         { s, _ := v.(string); return s }

func declaration(entry map[string]any, old, new string, flip bool) map[string]any {
	rule := obj(entry["rule"])
	component := str(obj(rule["subject"])["component"])
	sides := map[string]map[string]map[string]any{}
	item := func(side, name, version string) map[string]any {
		if sides[side] == nil {
			sides[side] = map[string]map[string]any{}
		}
		if sides[side][name] == nil {
			sides[side][name] = map[string]any{"component": name, "version": version, "facts": []any{}}
		}
		return sides[side][name]
	}
	item("current", component, old)
	item("proposed", component, new)
	addFact := func(side, name string, fact map[string]any) {
		c := item(side, name, "1.0.0")
		c["facts"] = append(arr(c["facts"]), fact)
	}
	conditions := arr(rule["appliesWhen"])
	if c := obj(rule["condition"]); c != nil {
		changed := map[string]any{}
		for k, v := range c {
			changed[k] = v
		}
		if flip {
			if b, ok := c["boolValue"].(bool); ok {
				changed["boolValue"] = !b
			} else {
				for _, r := range arr(entry["requiredFacts"]) {
					if str(obj(r)["id"]) != str(c["factId"]) {
						continue
					}
					for _, token := range arr(obj(r)["enumTokens"]) {
						if str(token) != str(c["enumValue"]) {
							changed["enumValue"] = token
							break
						}
					}
				}
			}
		}
		conditions = append(slices.Clone(conditions), changed)
	}
	for _, raw := range conditions {
		c := obj(raw)
		fact := map[string]any{"id": c["factId"], "state": "declared"}
		for _, k := range []string{"boolValue", "enumValue"} {
			if v, ok := c[k]; ok {
				fact[k] = v
			}
		}
		addFact(str(c["side"]), str(c["component"]), fact)
	}
	if c := obj(rule["setCondition"]); c != nil {
		members := []string{}
		if !flip {
			for _, m := range arr(c["members"]) {
				members = append(members, str(m))
			}
			sort.Strings(members)
		}
		addFact(str(c["side"]), component, map[string]any{"id": c["factId"], "state": "declared",
			"setValue": map[string]any{"complete": true, "members": members}})
	}
	if d := obj(rule["dependency"]); d != nil {
		it := item(str(d["side"]), str(d["component"]), str(d["version"]))
		it["version"] = d["version"]
	}
	doc := map[string]any{"schema": "prufyx.io/operator-declared-constraint-input/v1alpha1", "authority": "OPERATOR_DECLARED_MINIMIZED"}
	for _, side := range []string{"current", "proposed"} {
		names := make([]string, 0, len(sides[side]))
		for n := range sides[side] {
			names = append(names, n)
		}
		sort.Strings(names)
		components := []any{}
		for _, n := range names {
			facts := arr(sides[side][n]["facts"])
			sort.SliceStable(facts, func(i, j int) bool { return str(obj(facts[i])["id"]) < str(obj(facts[j])["id"]) })
			components = append(components, sides[side][n])
		}
		doc[side] = map[string]any{"components": components}
	}
	return doc
}

// answeredByDeclaration is the exception class "answered by declaration":
// counted steps that "scan" does not answer from the manifests asked here and
// that "check cncf" answers from a fact the caller declares by hand. Whether
// they stay counted is an open question. The list is exact: a step outside it
// that "scan" does not answer fails, and so does a listed step that is no
// longer counted, that "scan" answers or that "check cncf" does not answer.
var answeredByDeclaration = map[string]bool{
	"envoy/1.35-1.36": true, "envoy/1.36-1.37": true, "envoy/1.37-1.38": true, "envoy/1.39-1.40": true,
	"falco/0.41-0.42": true, "falco/0.42-0.43": true, "falco/0.43-0.44": true, "falco/0.44-0.45": true,
	"harbor/2.11-2.12": true, "harbor/2.12-2.13": true, "harbor/2.13-2.14": true,
	"nats/2.11-2.12": true, "nats/2.14-2.15": true,
}

// fromManifests asks "scan" about one step: for the served-API family with a
// workload and its declarations; otherwise with each custom resource of the
// project, where it has any, and for the other families also with a workload
// and with one that runs an image named after the project.
func (a *asker) fromManifests(t *testing.T, project, status, from, to string, families []string) bool {
	t.Helper()
	old, new := a.versions(project, from, to)
	if slices.Equal(families, []string{coveragereport.FamilyServedAPI}) {
		return a.scan(t, project, status, old, new, families, []string{answeredDeployment},
			"--distribution", "official_upstream", "--target-api-apply-required",
			"--kubelet-version-min", old, "--kubelet-version-max", old)
	}
	var manifests []string
	if p, ok := customresources.ProjectFor(project); ok {
		manifests = a.objects(t, project, p)
	}
	if !slices.Contains(families, lineattest.FamilyCustomResourceVersions) {
		image := "docker.io/library/" + project + ":" + old
		manifests = append(manifests, answeredDeployment, strings.Replace(answeredDeployment, "registry.example/web:1", image, 1))
	}
	for _, m := range manifests {
		if a.scan(t, project, status, old, new, families, []string{m}) {
			return true
		}
	}
	return false
}

func TestEveryDecidedStepIsAnsweredFromUserInput(t *testing.T) {
	raw, err := knowledgegate.ReadmeCounts(answeredRoot)
	if err != nil {
		t.Fatal(err)
	}
	var counts struct {
		Report coveragereport.Report `json:"report"`
	}
	if err := json.Unmarshal(raw, &counts); err != nil {
		t.Fatal(err)
	}
	a := newAsker(t, counts.Report.Now)
	asked := map[bool]int{} // community -> steps
	seen := map[string]bool{}
	for _, p := range counts.Report.Projects {
		for _, pair := range p.Pairs {
			if pair.Status != coveragereport.StatusA && pair.Status != coveragereport.StatusB {
				continue
			}
			asked[p.Catalog == coveragereport.CatalogCommunity]++
			step := p.Project + "/" + pair.From + "-" + pair.To
			listed := answeredByDeclaration[step]
			seen[step] = true
			t.Run(step, func(t *testing.T) {
				manifests := a.fromManifests(t, p.Project, pair.Status, pair.From, pair.To, pair.Families)
				switch {
				case manifests && listed:
					t.Error("answered from manifests: take it out of answeredByDeclaration")
				case manifests:
				case !listed:
					t.Errorf("counted as decided (%s, %v), but the program gives no PASS or BLOCKED from manifests and ordinary declarations: it must not be counted", pair.Status, pair.Families)
				default:
					old, new := a.versions(p.Project, pair.From, pair.To)
					if !a.declared(t, p.Project, old, new) {
						t.Error("listed as answered by declaration, but check cncf gives no PASS or BLOCKED")
					}
				}
			})
		}
	}
	for step := range answeredByDeclaration {
		if !seen[step] {
			t.Errorf("%s is listed as answered by declaration but is not counted", step)
		}
	}
	if asked[false] == 0 || asked[true] == 0 {
		t.Fatalf("no step asked in a group: CNCF %d, community %d", asked[false], asked[true])
	}
	t.Logf("asked %d CNCF and %d community steps", asked[false], asked[true])
}

// The check above must be able to fail. These steps have a current line
// review that matches only the exact upstream CRD source files of a profile: a
// custom resource, alone or beside a small CRD file written here, gets no
// answer and the step is not counted. No release's published install file is
// supplied, so this test says nothing about what that file gets.
func TestProfileBoundStepsAreNotAnsweredFromUserInput(t *testing.T) {
	raw, err := knowledgegate.ReadmeCounts(answeredRoot)
	if err != nil {
		t.Fatal(err)
	}
	var counts struct {
		Report coveragereport.Report `json:"report"`
	}
	if err := json.Unmarshal(raw, &counts); err != nil {
		t.Fatal(err)
	}
	a := newAsker(t, counts.Report.Now)
	p, ok := customresources.ProjectFor("gateway-api")
	if !ok {
		t.Fatal("gateway-api is not in the custom-resource table")
	}
	const joined = "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata:\n  name: httproutes.gateway.networking.k8s.io\nspec:\n  group: gateway.networking.k8s.io\n  names: {kind: HTTPRoute, plural: httproutes}\n  scope: Namespaced\n  versions:\n  - name: v1\n    served: true\n    storage: true\n    schema:\n      openAPIV3Schema: {type: object}\n"
	seen := 0
	for _, att := range a.atts {
		if att.InstallProfiles == nil || att.Component != p.Component {
			continue
		}
		seen++
		major, minor, ok := strings.Cut(att.Line, ".")
		n, err := strconv.Atoi(minor)
		if !ok || err != nil || n == 0 {
			t.Fatalf("unexpected line %q", att.Line)
		}
		from := major + "." + strconv.Itoa(n-1)
		old, new := a.versions("gateway-api", from, att.Line)
		object := a.objects(t, "gateway-api", p)[0]
		for _, manifests := range [][]string{{object}, {object, joined}} {
			if a.scan(t, "gateway-api", coveragereport.StatusA, old, new, []string{att.FactFamily}, manifests) {
				t.Errorf("%s -> %s is answered from user input: count it again", from, att.Line)
			}
		}
		for _, proj := range counts.Report.Projects {
			for _, pair := range proj.Pairs {
				if proj.Project == "gateway-api" && pair.From == from && pair.To == att.Line && pair.Status != coveragereport.StatusG {
					t.Errorf("%s -> %s is counted as %s", from, att.Line, pair.Status)
				}
			}
		}
	}
	if seen == 0 {
		t.Fatal("no profile-bound review is left: remove this test")
	}
}
