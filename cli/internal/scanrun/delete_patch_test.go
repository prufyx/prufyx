// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestScanDeletedByKustomizationIsNotBlocked: an object that the kustomization
// deletes is not applied, so it does not block; the answer stays UNKNOWN. Where
// the object can still be applied, it blocks.
func TestScanDeletedByKustomizationIsNotBlocked(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	const (
		old    = "apiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: nightly-report}\n"
		remove = old + "$patch: delete\n"
		head   = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [cronjob.yaml]\n"
	)
	scan := func(t *testing.T, contents map[string]string) Result {
		t.Helper()
		dir, _ := files(t, contents)
		var result Result
		inDir(t, dir, func() {
			result = mustScan(t, knowledge, args([]string{"."}, "--from", "kubernetes=1.24.17", "--to", "kubernetes=1.25.3", "--kubelet-version-min", "1.24.17")...)
		})
		return result
	}
	for name, kustomization := range map[string]string{
		"patches":               head + "patches: [{path: delete.yaml}]\n",
		"patchesStrategicMerge": head + "patchesStrategicMerge: [delete.yaml]\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := scan(t, map[string]string{"cronjob.yaml": old, "delete.yaml": remove, "kustomization.yaml": kustomization})
			if result.Exit != scanreport.ExitUnknown || len(result.Report.Findings) != 0 || len(unrenderedGaps(result.Report)) != 1 {
				t.Fatalf("exit %d gaps %v findings %d", result.Exit, gapReasons(result.Report), len(result.Report.Findings))
			}
		})
	}
	for name, contents := range map[string]map[string]string{
		"no patch":                    {"cronjob.yaml": old, "kustomization.yaml": head},
		"delete file nothing names":   {"cronjob.yaml": old, "delete.yaml": remove, "kustomization.yaml": head},
		"patch with a target":         {"cronjob.yaml": old, "delete.yaml": remove, "kustomization.yaml": head + "patches: [{path: delete.yaml, target: {kind: CronJob}}]\n"},
		"another object beside it":    {"cronjob.yaml": old + "---\napiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: weekly}\n", "delete.yaml": remove, "kustomization.yaml": head + "patches: [{path: delete.yaml}]\n"},
		"a second kustomization not read": {"cronjob.yaml": old, "delete.yaml": remove, "kustomization.yaml": head + "patches: [{path: delete.yaml}]\n", "other/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: ${NS}\nresources: [../cronjob.yaml]\n"},
		"a second kustomization keeps":    {"cronjob.yaml": old, "delete.yaml": remove, "kustomization.yaml": head + "patches: [{path: delete.yaml}]\n", "other/kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [../cronjob.yaml]\n"},
	} {
		t.Run(name, func(t *testing.T) {
			if result := scan(t, contents); result.Exit != scanreport.ExitBlocked {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}
