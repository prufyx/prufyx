// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const projectFileConfig = "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\ninputs: [rendered/]\ncurrent: {kubernetes: 1.24.17}\ntarget: {kubernetes: 1.30.4}\ndeclarations:\n  kubernetes:\n    distribution: official_upstream\n    resourceScopeComplete: true\n    targetApplyRequired: true\n"

const projectFileDocument = "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nrepository: example/operator\nproducts:\n  - name: operator\n    tagPrefix: v\notherTags: [nightly-]\n"

// TestScanSkipsProjectFile: a maintainer's .prufyx-project.yaml found among
// the inputs is listed as omitted and not evaluated. The match is per
// document: the other documents of the same file are still read.
func TestScanSkipsProjectFile(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	cases := []struct {
		name    string
		extra   string
		omitted int
		read    int
	}{
		{"alone", projectFileDocument, 1, 2},
		{"with a manifest in the same file", projectFileDocument + "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: other\n  namespace: default\n", 1, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir, _ := files(t, map[string]string{"prufyx.yaml": projectFileConfig, "rendered/applyset.yaml": cronjobV1, "rendered/.prufyx-project.yaml": c.extra})
			inDir(t, dir, func() {
				result := mustScan(t, knowledge, "--now", testNow)
				if result.Exit != scanreport.ExitUnknown || len(kubeletUndeclared(t, result.Report, longSteps...).Gaps) != 0 || len(result.Report.Findings) != 0 {
					t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
				}
				if len(result.Report.Omitted) != c.omitted || result.Report.Omitted[0].Reason != "CONFIG_DOCUMENT" || result.Report.Summary.DocumentsRead != c.read {
					t.Fatalf("omitted %+v read %d", result.Report.Omitted, result.Report.Summary.DocumentsRead)
				}
			})
		})
	}
}

// A removed API in a later document of the same file still blocks.
func TestScanProjectFileHidesNothingElse(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	dir, _ := files(t, map[string]string{"prufyx.yaml": projectFileConfig, "rendered/.prufyx-project.yaml": projectFileDocument + "---\n" + cronjobV1beta1})
	inDir(t, dir, func() {
		result := mustScan(t, knowledge, "--now", testNow)
		if result.Exit != scanreport.ExitBlocked {
			t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
		}
	})
}

// A document with a key outside the schema is not a project file: it is read,
// and objects under its items are never passed over.
func TestScanProjectFileIdentityHidesNoItems(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	hidden := "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSources\nitems:\n  - apiVersion: batch/v1beta1\n    kind: CronJob\n    metadata: {name: hidden, namespace: default}\n"
	inList := "apiVersion: v1\nkind: List\nitems:\n  - apiVersion: prufyx.io/v1alpha1\n    kind: ProjectSources\n    items:\n      - apiVersion: batch/v1beta1\n        kind: CronJob\n        metadata: {name: hidden, namespace: default}\n"
	for name, inputs := range map[string]map[string]string{
		"its own file":           {"rendered/applyset.yaml": cronjobV1, "rendered/.prufyx-project.yaml": hidden},
		"after a manifest":       {"rendered/applyset.yaml": cronjobV1 + "---\n" + hidden},
		"an item of a core list": {"rendered/applyset.yaml": cronjobV1, "rendered/list.yaml": inList},
	} {
		t.Run(name, func(t *testing.T) {
			inputs["prufyx.yaml"] = projectFileConfig
			dir, _ := files(t, inputs)
			inDir(t, dir, func() {
				result := mustScan(t, knowledge, "--now", testNow)
				if result.Exit == scanreport.ExitPass || len(result.Report.Omitted) != 0 {
					t.Fatalf("exit %d omitted %+v gaps %v", result.Exit, result.Report.Omitted, gapReasons(result.Report))
				}
			})
		})
	}
}

// A List item is never omitted: the list's pagination mark, which says that
// objects are missing, is held by its items.
func TestScanProjectFileItemKeepsListMark(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for name, list := range map[string]string{
		"core list":  "apiVersion: v1\nkind: List\nmetadata: {remainingItemCount: 5}\nitems:\n  - {apiVersion: prufyx.io/v1alpha1, kind: ProjectSources}\n",
		"typed list": "apiVersion: prufyx.io/v1alpha1\nkind: ProjectSourcesList\nmetadata: {remainingItemCount: 5}\nitems:\n  - {}\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir, _ := files(t, map[string]string{"prufyx.yaml": projectFileConfig, "rendered/applyset.yaml": cronjobV1, "rendered/list.yaml": list})
			inDir(t, dir, func() {
				result := mustScan(t, knowledge, "--now", testNow)
				if result.Exit == scanreport.ExitPass || len(result.Report.Omitted) != 0 {
					t.Fatalf("exit %d omitted %+v gaps %v", result.Exit, result.Report.Omitted, gapReasons(result.Report))
				}
			})
		})
	}
}

// Only that version and kind is skipped: any other identity is read as before.
func TestScanSkipsOnlyTheExactProjectFileIdentity(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	for _, identity := range []string{
		"apiVersion: prufyx.io/v1beta1\nkind: ProjectSources\n",
		"apiVersion: prufyx.io/v1alpha1\nkind: ProjectSource\n",
		"apiVersion: example.io/v1alpha1\nkind: ProjectSources\n",
	} {
		dir, _ := files(t, map[string]string{"prufyx.yaml": projectFileConfig, "rendered/applyset.yaml": cronjobV1, "rendered/x.yaml": identity + "metadata:\n  name: x\n"})
		inDir(t, dir, func() {
			result := mustScan(t, knowledge, "--now", testNow)
			if len(result.Report.Omitted) != 0 || result.Report.Summary.DocumentsRead != 3 {
				t.Fatalf("%q: omitted %+v read %d", identity, result.Report.Omitted, result.Report.Summary.DocumentsRead)
			}
		})
	}
}
