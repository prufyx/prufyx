// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const listedConfigMap = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: default}\n"

// listedGap returns the COMPONENT_NOT_COVERED gap of a component.
func listedGap(report scanreport.Report, slug string) (scanreport.Gap, bool) {
	for _, gap := range report.Gaps {
		if gap.Component == slug && gap.Reason == scanreport.ReasonComponentNotCovered {
			return gap, true
		}
	}
	return scanreport.Gap{}, false
}

// requireSetAside holds what a listed name without scan knowledge must give:
// the component is UNKNOWN with a COMPONENT_NOT_COVERED gap, nothing is
// decided from it, and the call is never a PASS.
func requireSetAside(t *testing.T, result Result, slug string) scanreport.Gap {
	t.Helper()
	report := result.Report
	gap, found := listedGap(report, slug)
	if !found {
		t.Fatalf("no COMPONENT_NOT_COVERED gap for %s: %v", slug, gapReasons(report))
	}
	if report.Verdict == scanreport.VerdictPass || result.Exit == scanreport.ExitPass {
		t.Fatalf("a call that names %s is a PASS: verdict %s exit %d", slug, report.Verdict, result.Exit)
	}
	for _, finding := range report.Findings {
		if finding.Component == slug {
			t.Fatalf("a finding came from %s without knowledge: %+v", slug, finding)
		}
	}
	for _, pass := range report.Passes {
		if pass.Component == slug {
			t.Fatalf("a pass came from %s without knowledge: %+v", slug, pass)
		}
	}
	for _, component := range report.Inventory {
		if component.Name == slug && component.Covered {
			t.Fatalf("%s is reported as covered", slug)
		}
	}
	return gap
}

// A name that Prufyx lists but scan has no knowledge for is UNKNOWN with a
// gap, not a refusal of the call. Exit 11.
func TestScanListedNameWithoutKnowledgeIsUnknown(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for _, slug := range []string{"traefik", "calico", "metrics-server", "loki", "grafana", "prometheus-operator", "cluster-api"} {
		result, err := scan(t, knowledge, args(paths, "--from", slug+"=1.0.1", "--to", slug+"=1.0.2")...)
		if err != nil {
			t.Fatalf("%s: refused: %v", slug, err)
		}
		checkInvariants(t, result.Report)
		gap := requireSetAside(t, result, slug)
		if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
			t.Fatalf("%s: exit %d verdict %s", slug, result.Exit, result.Report.Verdict)
		}
		if !strings.Contains(gap.Detail, "scan has no knowledge about "+slug) || !strings.Contains(gap.Detail, "from 1.0.1 to 1.0.2") || !strings.Contains(gap.Action, "release notes") {
			t.Fatalf("%s: gap %+v", slug, gap)
		}
	}
	// A target alone is enough, and a chart hop is set aside the same way.
	result := mustScan(t, knowledge, args(paths, "--to", "traefik=3.8.2")...)
	requireSetAside(t, result, "traefik")
	result = mustScan(t, knowledge, args(paths, "--chart", "traefik=traefik", "--from", "traefik=43.2.0", "--to", "traefik=43.3.0")...)
	requireSetAside(t, result, "traefik")
}

// Every other component is evaluated exactly as without the unknown name.
func TestScanListedNameLeavesOtherComponentsUntouched(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for name, manifest := range map[string]string{"blocked": cronjobV1beta1, "clean": cronjobV1} {
		_, paths := files(t, map[string]string{"applyset.yaml": manifest})
		plain := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--kubelet-version-min", "1.24.17")...)
		with := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--kubelet-version-min", "1.24.17", "--from", "traefik=3.8.1", "--to", "traefik=3.8.2")...)
		requireSetAside(t, with, "traefik")
		// The served list is named only where a PASS rests on it (Finalize), so
		// it is the one member that differs once the call is no longer a PASS.
		plainPaths, withPaths := slices.Clone(plain.Report.Paths), slices.Clone(with.Report.Paths)
		for i := range plainPaths {
			plainPaths[i].ServedList = nil
		}
		for i := range withPaths {
			withPaths[i].ServedList = nil
		}
		if !reflect.DeepEqual(plain.Report.Findings, with.Report.Findings) || !reflect.DeepEqual(plain.Report.Passes, with.Report.Passes) || !reflect.DeepEqual(plainPaths, withPaths) {
			t.Fatalf("%s: the Kubernetes answer changed with traefik named", name)
		}
		if name == "blocked" && (with.Exit != scanreport.ExitBlocked || len(with.Report.Findings) == 0) {
			t.Fatalf("blocked: exit %d findings %d", with.Exit, len(with.Report.Findings))
		}
		if name == "clean" {
			if plain.Exit != scanreport.ExitPass {
				t.Fatalf("control: Kubernetes alone exit %d", plain.Exit)
			}
			if with.Exit != scanreport.ExitUnknown || with.Report.Verdict != scanreport.VerdictUnknown {
				t.Fatalf("Kubernetes with traefik: exit %d verdict %s, want UNKNOWN", with.Exit, with.Report.Verdict)
			}
		}
		var rest []string
		for _, gap := range with.Report.Gaps {
			if gap.Component != "traefik" {
				rest = append(rest, gap.Reason)
			}
		}
		var base []string
		for _, gap := range plain.Report.Gaps {
			base = append(base, gap.Reason)
		}
		if strings.Join(rest, ",") != strings.Join(base, ",") {
			t.Fatalf("%s: gaps of the other components changed: %v vs %v", name, rest, base)
		}
	}
}

// A name in none of the lists stays refused, with the closest names; a listed
// name never gets "closest" advice.
func TestScanUnlistedNameStaysRefused(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for _, slug := range []string{"cillium", "authentik", "kube-prometheus-stack"} {
		for name, extra := range map[string][]string{
			"to":    {"--to", slug + "=1.0.0"},
			"from":  {"--from", slug + "=1.0.0", "--to", "kubernetes=1.30.4"},
			"mixed": {"--from", "traefik=1.0.0", "--to", "traefik=1.0.1", "--to", slug + "=1.0.0"},
		} {
			_, err := scan(t, knowledge, args(paths, extra...)...)
			if !isUsage(err) || !strings.HasPrefix(err.Error(), "unknown component \""+slug+"\"") {
				t.Fatalf("%s %s: %v, want the refusal of an unknown component", slug, name, err)
			}
		}
	}
	if _, err := scan(t, knowledge, args(paths, "--to", "cillium=1.0.0")...); err == nil || !strings.Contains(err.Error(), "cilium") {
		t.Fatalf("closest names are gone: %v", err)
	}
	// loki is listed: no "closest: youki".
	if _, err := scan(t, knowledge, args(paths, "--to", "loki=3.6.20")...); err != nil {
		t.Fatalf("loki: %v", err)
	}
}

// loki and grafana have a separate check route: the next step names it as a
// separate check and never says it covers this upgrade. A name without one gets
// no such sentence.
func TestScanSeparateProjectCheckIsNamedAsSeparate(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for _, slug := range []string{"loki", "grafana"} {
		result := mustScan(t, knowledge, args(paths, "--from", slug+"=1.0.0", "--to", slug+"=1.0.1")...)
		gap := requireSetAside(t, result, slug)
		want := "prufyx check project --project " + slug + " --help"
		if !strings.Contains(gap.Action, want) || !strings.Contains(gap.Action, "separate") {
			t.Fatalf("%s: action %q", slug, gap.Action)
		}
		lower := strings.ToLower(gap.Detail + " " + gap.Action)
		for _, claim := range []string{"covers this upgrade", "checks this upgrade", "decides this upgrade"} {
			if strings.Contains(lower, claim) {
				t.Fatalf("%s: the next step claims coverage (%q): %q", slug, claim, gap.Action)
			}
		}
	}
	result := mustScan(t, knowledge, args(paths, "--from", "traefik=3.8.1", "--to", "traefik=3.8.2")...)
	gap := requireSetAside(t, result, "traefik")
	if strings.Contains(gap.Action, "check project") {
		t.Fatalf("traefik has no project check: %q", gap.Action)
	}
}

var passFlagHint = regexp.MustCompile(`--(from|to) ([a-z0-9][a-z0-9-]*)=<[^>]*>`)

// hintsOf lists the flags every sentence of a report asks the user to pass.
func hintsOf(report scanreport.Report) map[string]bool {
	var sentences []string
	for _, cr := range report.CustomResources {
		sentences = append(sentences, cr.Next)
	}
	for _, gap := range report.Gaps {
		sentences = append(sentences, gap.Detail, gap.Action)
	}
	sentences = append(sentences, report.Notes...)
	out := map[string]bool{}
	for _, sentence := range sentences {
		for _, match := range passFlagHint.FindAllStringSubmatch(sentence, -1) {
			out[match[1]+" "+match[2]] = true
		}
	}
	return out
}

// No sentence that scan prints sends the user to a command that scan refuses.
// For every group of the custom-resource table: scan an object of the group,
// do what the report says to pass, and the scan is not refused.
func TestScanNeverPointsToARefusedCommand(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	followed, groups := 0, 0
	for _, project := range customresources.Projects() {
		for _, group := range project.Groups {
			kind := "Example"
			if len(group.Kinds) > 0 {
				kind = group.Kinds[0]
			}
			groups++
			manifest := fmt.Sprintf("apiVersion: %s/v1\nkind: %s\nmetadata: {name: a, namespace: default}\n", group.Name, kind)
			_, paths := files(t, map[string]string{"a.yaml": manifest})
			base := args(paths, "--from", "kubernetes=1.29.0", "--to", "kubernetes=1.30.4")
			label := project.Slug + " " + group.Name
			result, err := scan(t, knowledge, base...)
			if err != nil {
				t.Fatalf("%s: the first scan is refused: %v", label, err)
			}
			extra := []string{}
			seen := map[string]bool{}
			for round := 0; round < 3; round++ {
				hints := hintsOf(result.Report)
				var fresh []string
				for hint := range hints {
					if !seen[hint] {
						fresh = append(fresh, hint)
					}
				}
				if len(fresh) == 0 {
					break
				}
				sort.Strings(fresh)
				for _, hint := range fresh {
					seen[hint] = true
					flag, slug, _ := strings.Cut(hint, " ")
					value := "1.2.0"
					if flag == "to" {
						value = "1.3.0"
					}
					extra = append(extra, "--"+flag, slug+"="+value)
					followed++
				}
				result, err = scan(t, knowledge, append(append([]string{}, base...), extra...)...)
				if err != nil {
					t.Fatalf("%s: following %v is refused: %v", label, extra, err)
				}
			}
		}
	}
	if groups == 0 || followed == 0 {
		t.Fatalf("nothing was followed: %d groups, %d hints", groups, followed)
	}
}

// A community project scan has no knowledge for never tells the user to pass
// versions: the next step says scan has nothing for it.
func TestScanCustomResourceOfAProjectWithoutKnowledgeSaysSo(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	manifest := "apiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: app, namespace: monitoring}\n"
	_, paths := files(t, map[string]string{"a.yaml": manifest})
	result := mustScan(t, knowledge, args(paths, "--from", "kubernetes=1.29.0", "--to", "kubernetes=1.30.4")...)
	if len(result.Report.CustomResources) != 1 {
		t.Fatalf("custom resources: %+v", result.Report.CustomResources)
	}
	next := result.Report.CustomResources[0].Next
	if strings.Contains(next, "pass --from") || !strings.Contains(next, "prometheus-operator") {
		t.Fatalf("next step: %q", next)
	}
	if result.Report.CustomResources[0].Status != scanreport.CRStatusNotEvaluated {
		t.Fatalf("custom resource: %+v", result.Report.CustomResources[0])
	}
}

// Every format shows the component as UNKNOWN, --redact still works, and the
// closed list of reasons is unchanged.
func TestScanListedNameInEveryFormat(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	result := mustScan(t, knowledge, args(paths, "--from", "traefik=3.8.1", "--to", "traefik=3.8.2")...)
	requireSetAside(t, result, "traefik")
	for _, format := range scanreport.Formats() {
		out, err := scanreport.Render(result.Report, format, scanreport.RenderOptions{})
		if err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		text := string(out)
		if !strings.Contains(text, "traefik") || !strings.Contains(text, "UNKNOWN") && format != "csv" && format != "sarif" {
			t.Fatalf("%s: %s", format, text)
		}
		// JSON and SARIF carry the reason; the CSV row is a GAP row of the project.
		if !strings.Contains(text, scanreport.ReasonComponentNotCovered) && (format == "json" || format == "sarif") {
			t.Fatalf("%s does not carry the reason: %s", format, text)
		}
		if format == "csv" && !strings.Contains(text, "GAP,,traefik,") {
			t.Fatalf("csv has no GAP row of traefik: %s", text)
		}
		if strings.Contains(text, "NO BLOCKERS FOUND") {
			t.Fatalf("%s reads as a pass: %s", format, text)
		}
	}
	redacted := mustScan(t, knowledge, args(paths, "--redact", "--from", "traefik=3.8.1", "--to", "traefik=3.8.2")...)
	requireSetAside(t, redacted, "traefik")
	if strings.Contains(string(jsonOf(t, redacted.Report)), paths[0]) {
		t.Fatal("--redact left the input path in the report")
	}
	// The reason is one of the closed list; no other reason was added for it.
	gap, _ := listedGap(result.Report, "traefik")
	if !slices.Contains(scanreport.GapReasons(), gap.Reason) || gap.Reason != "COMPONENT_NOT_COVERED" {
		t.Fatalf("reason %q", gap.Reason)
	}
}

// The exit code rules of --fail-on are as documented: the same as for any
// other component scan does not evaluate, and never a PASS verdict.
func TestScanListedNameFailOnRules(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"applyset.yaml": cronjobV1})
	for _, policy := range []string{FailOnUnknown, FailOnBlocked, FailOnNone} {
		listed := []string{"--fail-on", policy, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--from", "traefik=3.8.1", "--to", "traefik=3.8.2"}
		reference := []string{"--fail-on", policy, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--from", "etcd=3.5.17", "--to", "etcd=3.5.18"}
		for name, extra := range map[string][]string{"listed": listed, "reference": reference} {
			request, err := ParseArgs(append(append([]string{}, paths...), args(nil, extra...)...))
			if err != nil {
				t.Fatal(err)
			}
			result := mustScan(t, knowledge, append(append([]string{}, paths...), args(nil, extra...)...)...)
			if result.Report.Verdict != scanreport.VerdictUnknown {
				t.Fatalf("%s %s: verdict %s", policy, name, result.Report.Verdict)
			}
			want := map[string]int{FailOnUnknown: scanreport.ExitUnknown, FailOnBlocked: scanreport.ExitPass, FailOnNone: scanreport.ExitPass}[policy]
			if got := request.ExitCode(result.Report, result.Exit); got != want {
				t.Fatalf("%s %s: exit %d, want %d", policy, name, got, want)
			}
		}
	}
}

// The text a user reads for the calls of the report (run with -v to see it).
func TestScanListedNameHumanText(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	kps := "apiVersion: monitoring.coreos.com/v1\nkind: Prometheus\nmetadata: {name: kps, namespace: monitoring}\n---\napiVersion: monitoring.coreos.com/v1\nkind: ServiceMonitor\nmetadata: {name: app, namespace: monitoring}\n"
	cases := []struct {
		name  string
		input string
		extra []string
		want  []string
	}{
		{"traefik alone", listedConfigMap, []string{"--from", "traefik=3.8.1", "--to", "traefik=3.8.2"},
			[]string{"UNKNOWN: nothing could be evaluated; 1 area was not checked", "scan has no knowledge about traefik yet, so nothing about this upgrade from 3.8.1 to 3.8.2 was checked", "read its release notes by hand"}},
		{"kubernetes with traefik", cronjobV1, []string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--from", "traefik=3.8.1", "--to", "traefik=3.8.2"},
			[]string{"UNKNOWN: ", "scan has no knowledge about traefik yet"}},
		{"loki", listedConfigMap, []string{"--from", "loki=3.6.18", "--to", "loki=3.6.20"},
			[]string{"scan has no knowledge about loki yet", "prufyx check project --project loki --help"}},
		{"prometheus-operator", kps, []string{"--to", "prometheus-operator=0.96.0"},
			[]string{"scan has no knowledge about prometheus-operator yet"}},
		{"custom resources of prometheus-operator", kps, []string{"--to", "kubernetes=1.30.4", "--from", "kubernetes=1.29.0"},
			[]string{"scan has no knowledge about prometheus-operator yet, so this object is not checked"}},
	}
	for _, test := range cases {
		_, paths := files(t, map[string]string{"a.yaml": test.input})
		result := mustScan(t, knowledge, args(paths, test.extra...)...)
		out, err := scanreport.Render(result.Report, "human", scanreport.RenderOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("=== %s (exit %d)\n%s", test.name, result.Exit, out)
		// The last case names no unknown component: its objects are only listed,
		// as before this change, so the Kubernetes answer may pass the scope.
		if test.name != "custom resources of prometheus-operator" && result.Exit == scanreport.ExitPass || result.Exit == scanreport.ExitBlocked {
			t.Fatalf("%s: exit %d", test.name, result.Exit)
		}
		for _, want := range test.want {
			if !strings.Contains(string(out), want) {
				t.Errorf("%s: the text does not say %q", test.name, want)
			}
		}
	}
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	_, err := scan(t, knowledge, args(paths, "--to", "cillium=1.20.6")...)
	t.Logf("=== cillium\n%v", err)
}

// Plan sets aside every name the catalog does not hold, as before, and the
// report of the plan route carries no gap for it.
func TestPlanRouteStillSetsAsideListedNames(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": cronjobV1})
	request, err := ParseArgs(append(append([]string{}, paths...), args(nil, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--to", "traefik=3.8.2", "--to", "loki=3.6.20", "--to", "cillium=1.0.0")...))
	if err != nil {
		t.Fatal(err)
	}
	result, err := Run(request, Options{Knowledge: knowledge, Build: &testBuild, SkipUnknown: true, Clock: nil})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range result.Unknown {
		got[u.Component] = u.Reason
	}
	want := map[string]string{"traefik": UnknownNotInCatalog, "loki": UnknownNotInCatalog, "cillium": UnknownNotInCatalog}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan unknowns %v, want %v", got, want)
	}
	for _, slug := range []string{"traefik", "loki", "cillium"} {
		if _, found := listedGap(result.Report, slug); found {
			t.Fatalf("the plan report carries a gap for %s", slug)
		}
	}
}

// A listed name given only as a current version, with no target at all, is
// still refused: no target was asked for.
func TestScanListedNameWithOnlyFromIsRefused(t *testing.T) {
	t.Parallel()
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
	for _, slug := range []string{"traefik", "loki", "calico"} {
		result, err := scan(t, knowledge, args(paths, "--from", slug+"=1.0.1")...)
		if !isUsage(err) {
			t.Fatalf("%s: %v (exit %d), want the refusal of a call with no target", slug, err, result.Exit)
		}
	}
}

// A listed name with a knowledge database that holds nothing for it is set
// aside the same way, in both layouts: UNKNOWN with the gap, never a PASS.
func TestScanListedNameWithKnowledgeDatabaseIsUnknown(t *testing.T) {
	t.Parallel()
	for _, layout := range storeLayouts {
		t.Run(layout, func(t *testing.T) {
			fixture := newStoreFixture(t, layout)
			fixture.importPack(nil, "5")
			_, paths := files(t, map[string]string{"a.yaml": listedConfigMap})
			request, err := ParseArgs(append(append([]string{}, paths...), "--to", "traefik=3.8.2", "--knowledge-db", fixture.store))
			if err != nil {
				t.Fatal(err)
			}
			result, err := Run(request, Options{Build: &testBuild})
			if err != nil {
				t.Fatalf("traefik with a knowledge database: %v", err)
			}
			requireSetAside(t, result, "traefik")
			if result.Exit != scanreport.ExitUnknown || result.Report.Verdict != scanreport.VerdictUnknown {
				t.Fatalf("exit %d verdict %s", result.Exit, result.Report.Verdict)
			}
		})
	}
}
