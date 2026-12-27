// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	oldCron     = "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: nightly}\nspec: {schedule: \"0 2 * * *\"}\n"
	servedCron  = "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: nightly}\nspec: {schedule: \"0 2 * * *\"}\n"
	deletePatch = "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: nightly, $patch: delete}\n"
	schedule    = "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: nightly}\nspec: {suspend: true}\n"
	jsonPatch   = "- {op: replace, path: /apiVersion, value: batch/v1}\n"
)

func patchScan(t *testing.T, knowledge Knowledge, contents map[string]string, extra ...string) Result {
	t.Helper()
	dir, _ := files(t, contents)
	var result Result
	inDir(t, dir, func() {
		command := args([]string{"."}, append([]string{"--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--kubelet-version-min", "1.24.17"}, extra...)...)
		result = mustScan(t, knowledge, command...)
	})
	return result
}

func patchedGaps(report scanreport.Report) []scanreport.Gap {
	var out []scanreport.Gap
	for _, gap := range report.Gaps {
		if strings.Contains(gap.Detail, "a patch or a patched object") {
			out = append(out, gap)
		}
	}
	return out
}

// TestScanPatchIsNotAnAppliedObject: an old API version that is a patch, or
// that a patch or kustomization touches, is UNKNOWN and names the files.
func TestScanPatchIsNotAnAppliedObject(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	if result := patchScan(t, knowledge, map[string]string{"cronjob.yaml": oldCron}); result.Exit != scanreport.ExitBlocked {
		t.Fatalf("baseline: exit %d", result.Exit)
	}
	res := "resources: [cronjob.yaml]\n"
	target := res + "patches:\n- path: p.yaml\n  target: {kind: CronJob, name: nightly}\n"
	nsCron := strings.Replace(oldCron, "{name: nightly}", "{name: nightly, namespace: a}", 1)
	overlay := func(extra map[string]string) map[string]string {
		out := map[string]string{"base/cronjob.yaml": oldCron, "base/kustomization.yaml": res}
		for file, content := range extra {
			out[file] = content
		}
		return out
	}
	byName := "patches:\n- path: p.yaml\n  target: {kind: CronJob, name: nightly}\n"
	flux := func(path string) string {
		return "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps}\nspec:\n" + path + "  patches:\n  - patch: '" +
			strings.TrimSpace(jsonPatch) + "'\n    target: {kind: CronJob, name: night.*}\n"
	}
	for name, c := range map[string]struct {
		contents map[string]string
		named    []string
	}{
		"target of an overlay over a base": {overlay(map[string]string{"over/kustomization.yaml": "resources: [../base]\n" + byName}),
			[]string{"base/cronjob.yaml", "over/kustomization.yaml"}},
		"patch of a component": {overlay(map[string]string{"over/kustomization.yaml": "resources: [../base]\ncomponents: [../comp]\n",
			"comp/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1alpha1\nkind: Component\n" + byName}),
			[]string{"base/cronjob.yaml", "comp/kustomization.yaml"}},
		"listed delete patch of an overlay": {overlay(map[string]string{"over/kustomization.yaml": "bases: [../base]\npatches: [{path: delete.yaml}]\n", "over/delete.yaml": deletePatch}),
			[]string{"base/cronjob.yaml", "over/delete.yaml"}},
		"namespace on one side":         {map[string]string{"cronjob.yaml": nsCron, "kustomization.yaml": target}, []string{"cronjob.yaml", "kustomization.yaml"}},
		"same namespace and group":      {map[string]string{"cronjob.yaml": nsCron, "kustomization.yaml": res + "patches:\n- path: p.yaml\n  target: {group: batch, kind: CronJob, namespace: a}\n"}, []string{"cronjob.yaml", "kustomization.yaml"}},
		"label selector that can match": {map[string]string{"cronjob.yaml": strings.Replace(oldCron, "{name: nightly}", "{name: nightly, labels: {app: web}}", 1), "kustomization.yaml": res + "patches:\n- path: p.yaml\n  target: {kind: CronJob, labelSelector: app=web}\n"}, []string{"cronjob.yaml", "kustomization.yaml"}},
		"flux path without a kustomization": {map[string]string{"apps/cronjob.yaml": oldCron, "flux.yaml": flux("  path: ./apps\n")},
			[]string{"apps/cronjob.yaml", "flux.yaml"}},
		"flux path to a kustomization": {overlay(map[string]string{"over/kustomization.yaml": "resources: [../base]\n", "flux.yaml": flux("  path: ./over\n")}),
			[]string{"base/cronjob.yaml", "flux.yaml"}},
		"delete patch and kustomization": {map[string]string{"cronjob.yaml": oldCron, "delete.yaml": deletePatch, "kustomization.yaml": "resources: [cronjob.yaml]\npatches: [{path: delete.yaml}]\n"}, []string{"cronjob.yaml", "delete.yaml"}},
		"delete patch alone":             {map[string]string{"cronjob.yaml": oldCron, "delete.yaml": deletePatch}, []string{"cronjob.yaml", "delete.yaml"}},
		"delete patch with no base":      {map[string]string{"base.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n", "delete.yaml": deletePatch}, []string{"delete.yaml"}},
		"old patch of a served base":     {map[string]string{"cronjob.yaml": servedCron, "delete.yaml": deletePatch}, []string{"delete.yaml"}},
		"listed strategic merge file":    {map[string]string{"cronjob.yaml": oldCron, "p.yaml": schedule, "kustomization.yaml": res + "patchesStrategicMerge: [p.yaml]\n"}, []string{"cronjob.yaml", "p.yaml"}},
		"target of a JSON patch":         {map[string]string{"cronjob.yaml": oldCron, "p.yaml": jsonPatch, "kustomization.yaml": target}, []string{"cronjob.yaml", "kustomization.yaml"}},
		"target without a name":          {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + "patchesJson6902:\n- path: p.yaml\n  target: {kind: CronJob}\n"}, []string{"cronjob.yaml", "kustomization.yaml"}},
		"inline patch": {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + "patches:\n- patch: |\n    apiVersion: batch/v1beta1\n    kind: CronJob\n    metadata: {name: nightly}\n"},
			[]string{"cronjob.yaml", "kustomization.yaml"}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, failOn := range [][]string{nil, {"--fail-on", "blocked"}} {
				result := patchScan(t, knowledge, c.contents, failOn...)
				gaps := patchedGaps(result.Report)
				if result.Report.Verdict != scanreport.VerdictUnknown || result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 || len(gaps) != 1 {
					t.Fatalf("%v: exit %d verdict %s findings %+v gaps %v", failOn, result.Exit, result.Report.Verdict, result.Report.Findings, gapReasons(result.Report))
				}
				if gaps[0].Reason != scanreport.ReasonAPIVersionNotServed {
					t.Fatalf("gap %+v", gaps[0])
				}
				for _, file := range c.named {
					if !strings.Contains(gaps[0].Detail, `"`+file+`"`) {
						t.Fatalf("gap %q does not name %s", gaps[0].Detail, file)
					}
				}
				if len(result.Report.Passes) != 0 && result.Report.Paths[0].Hops[0].Status == scanreport.HopCovered {
					t.Fatalf("hop reads covered: %+v", result.Report.Paths[0].Hops[0])
				}
			}
		})
	}
}

// TestScanUntouchedOldAPIStaysBlocked: a patch of another object, or a
// kustomization that does not list the file, takes no block away.
func TestScanUntouchedOldAPIStaysBlocked(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	other := strings.ReplaceAll(oldCron, "nightly", "weekly")
	res := "resources: [cronjob.yaml]\n"
	patch := func(target string) string { return "patches:\n- path: p.yaml\n  target: " + target + "\n" }
	nsCron := strings.Replace(oldCron, "{name: nightly}", "{name: nightly, namespace: a}", 1)
	flux := func(path string) string {
		return "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: apps}\nspec:\n" + path + "  patches:\n  - patch: '" +
			strings.TrimSpace(jsonPatch) + "'\n    target: {kind: CronJob}\n"
	}
	// away is a kustomization of another directory with one old-API free base.
	away := func(rest string) map[string]string {
		return map[string]string{"app/cronjob.yaml": oldCron, "other/c.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\n",
			"other/kustomization.yaml": "resources: [c.yaml]\n" + rest}
	}
	listed := away("patches: [{path: delete.yaml}]\n")
	listed["other/delete.yaml"] = deletePatch
	for name, c := range map[string]struct {
		contents map[string]string
		blocked  string
	}{
		"second object":             {map[string]string{"cronjob.yaml": oldCron, "delete.yaml": deletePatch, "other.yaml": other}, "other.yaml"},
		"target another":            {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{kind: CronJob, name: weekly}")}, "cronjob.yaml"},
		"target other kind":         {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{kind: Job}")}, "cronjob.yaml"},
		"target by label alone":     {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{labelSelector: app=web}")}, "cronjob.yaml"},
		"label that cannot match":   {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{kind: CronJob, labelSelector: app=web}")}, "cronjob.yaml"},
		"other target namespace":    {map[string]string{"cronjob.yaml": nsCron, "kustomization.yaml": res + patch("{kind: CronJob, namespace: b}")}, "cronjob.yaml"},
		"other target group":        {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{group: example.org, kind: CronJob}")}, "cronjob.yaml"},
		"other patch namespace":     {map[string]string{"cronjob.yaml": nsCron, "delete.yaml": strings.Replace(deletePatch, "name: nightly", "name: nightly, namespace: b", 1)}, "cronjob.yaml"},
		"other patch group":         {map[string]string{"cronjob.yaml": oldCron, "delete.yaml": strings.Replace(deletePatch, "batch/v1beta1", "example.org/v1", 1)}, "cronjob.yaml"},
		"other directory":           {map[string]string{"cronjob.yaml": oldCron, "sub/kustomization.yaml": "patchesStrategicMerge: [cronjob.yaml]\n"}, "cronjob.yaml"},
		"kustomization only":        {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res}, "cronjob.yaml"},
		"kind target elsewhere":     {away(patch("{kind: CronJob}")), "app/cronjob.yaml"},
		"any name elsewhere":        {away(patch("{name: '.*'}")), "app/cronjob.yaml"},
		"inline patch elsewhere":    {away("patches:\n- patch: |\n    apiVersion: batch/v1beta1\n    kind: CronJob\n    metadata: {name: nightly}\n"), "app/cronjob.yaml"},
		"delete patch elsewhere":    {map[string]string{"app/cronjob.yaml": oldCron, "other/delete.yaml": deletePatch}, "app/cronjob.yaml"},
		"listed patch elsewhere":    {listed, "app/cronjob.yaml"},
		"base listed as patch":      {away("patchesStrategicMerge: [../app/cronjob.yaml]\n"), "app/cronjob.yaml"},
		"resource listed as patch":  {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + "patches: [{path: cronjob.yaml, target: {kind: Job}}]\n"}, "cronjob.yaml"},
		"remote resource":           {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": "resources: ['https://example.org/app//base?ref=v1']\n" + patch("{kind: CronJob}")}, "cronjob.yaml"},
		"resource not in the input": {map[string]string{"app/cronjob.yaml": oldCron, "other/kustomization.yaml": "resources: [../gone]\n" + patch("{kind: CronJob}")}, "app/cronjob.yaml"},
		"flux other path":           {map[string]string{"app/cronjob.yaml": oldCron, "flux.yaml": flux("  path: ./other\n")}, "app/cronjob.yaml"},
		"flux without a path":       {map[string]string{"app/cronjob.yaml": oldCron, "flux.yaml": flux("")}, "app/cronjob.yaml"},
		"flux root path":            {map[string]string{"app/cronjob.yaml": oldCron, "flux.yaml": flux("  path: ./\n")}, "app/cronjob.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			result := patchScan(t, knowledge, c.contents)
			findings := result.Report.Findings
			if result.Exit != scanreport.ExitBlocked || len(findings) != 1 || len(findings[0].Locations) != 1 || findings[0].Locations[0].File != c.blocked {
				t.Fatalf("exit %d findings %+v gaps %v", result.Exit, findings, gapReasons(result.Report))
			}
		})
	}
}

// TestScanPatchThatSelectsNothingDoesNotReach: kustomize selects an object
// only when its namespace equals the one a target or a patch document states,
// and reads a label selector only as equalities; a file that a kustomization
// lists as a resource and as a patch is merged onto itself. Such an object is
// applied as written, so a removed API version in it still blocks.
func TestScanPatchThatSelectsNothingDoesNotReach(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	res := "resources: [cronjob.yaml]\n"
	patch := func(target string) string { return "patches:\n- path: p.yaml\n  target: " + target + "\n" }
	labelled := strings.Replace(oldCron, "{name: nightly}", "{name: nightly, labels: {app: web}}", 1)
	// nsSchedule is a patch document at a served version that states a namespace.
	nsSchedule := "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: nightly, namespace: a}\nspec: {suspend: true}\n"
	for name, c := range map[string]struct {
		contents map[string]string
		blocked  string
	}{
		"target states a namespace": {map[string]string{"cronjob.yaml": oldCron, "p.yaml": jsonPatch, "kustomization.yaml": res + patch("{kind: CronJob, name: nightly, namespace: a}")}, "cronjob.yaml"},
		"patch states a namespace":  {map[string]string{"cronjob.yaml": oldCron, "p.yaml": nsSchedule, "kustomization.yaml": res + "patchesStrategicMerge: [p.yaml]\n"}, "cronjob.yaml"},
		"label notin":               {map[string]string{"cronjob.yaml": labelled, "kustomization.yaml": res + patch("{kind: CronJob, labelSelector: 'app notin (web)'}")}, "cronjob.yaml"},
		"label in":                  {map[string]string{"cronjob.yaml": labelled, "kustomization.yaml": res + patch("{kind: CronJob, labelSelector: 'app in (a)'}")}, "cronjob.yaml"},
		"label not set":             {map[string]string{"cronjob.yaml": labelled, "kustomization.yaml": res + patch("{kind: CronJob, labelSelector: '!app'}")}, "cronjob.yaml"},
		"label set":                 {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + patch("{kind: CronJob, labelSelector: 'app'}")}, "cronjob.yaml"},
		"file its own patch":        {map[string]string{"cronjob.yaml": oldCron, "kustomization.yaml": res + "patchesStrategicMerge: [cronjob.yaml]\n"}, "cronjob.yaml"},
	} {
		t.Run(name, func(t *testing.T) {
			result := patchScan(t, knowledge, c.contents)
			findings := result.Report.Findings
			if result.Exit != scanreport.ExitBlocked || len(patchedGaps(result.Report)) != 0 || len(findings) != 1 || len(findings[0].Locations) != 1 || findings[0].Locations[0].File != c.blocked {
				t.Fatalf("exit %d findings %+v gaps %v", result.Exit, findings, gapReasons(result.Report))
			}
		})
	}
}

// TestPatchTargetStatedNamespaceOrGroupSelectsEqualValue: a namespace or a
// group that a target states selects only an equal value, and an empty
// selector selects everything. No reviewed removal is of the core group, so
// an object of it is checked here and not through a scan.
func TestPatchTargetStatedNamespaceOrGroupSelectsEqualValue(t *testing.T) {
	reaches := func(string) bool { return true }
	core := intake.Document{APIVersion: "v1", Kind: "ConfigMap", Name: "c"}
	cron := intake.Document{APIVersion: "batch/v1beta1", Kind: "CronJob", Name: "nightly"}
	namespaced := cron
	namespaced.Namespace = "a"
	for _, c := range []struct {
		name     string
		target   patchTarget
		document intake.Document
		want     bool
	}{
		{"stated namespace, object without one", patchTarget{kind: "CronJob", name: "nightly", namespace: "a", reaches: reaches}, cron, false},
		{"equal namespace", patchTarget{kind: "CronJob", name: "nightly", namespace: "a", reaches: reaches}, namespaced, true},
		{"no namespace stated", patchTarget{kind: "CronJob", name: "nightly", reaches: reaches}, cron, true},
		{"stated group, object of the core group", patchTarget{kind: "ConfigMap", name: "c", group: "batch", reaches: reaches}, core, false},
		{"equal group", patchTarget{kind: "CronJob", name: "nightly", group: "batch", reaches: reaches}, cron, true},
	} {
		if got := c.target.selects(c.document); got != c.want {
			t.Errorf("%s: selects %v, want %v", c.name, got, c.want)
		}
	}
}

// TestScanPatchedObjectHeadline: the first line of a report whose unserved
// objects are a patch or are patched says to render the manifests, never to
// migrate them, and the exit stays 11 under --fail-on blocked.
func TestScanPatchedObjectHeadline(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	result := patchScan(t, knowledge, map[string]string{"cronjob.yaml": oldCron, "delete.yaml": deletePatch})
	if result.Exit != scanreport.ExitUnknown || len(patchedGaps(result.Report)) != 1 {
		t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
	}
	if headline := result.Report.Headline; !strings.Contains(headline, "render the manifests") || strings.Contains(headline, "migrate them") {
		t.Errorf("headline %q", headline)
	}
	if code := (Request{FailOn: FailOnBlocked}).ExitCode(result.Report, result.Exit); code != scanreport.ExitUnknown {
		t.Errorf("--fail-on blocked: exit %d", code)
	}
}
