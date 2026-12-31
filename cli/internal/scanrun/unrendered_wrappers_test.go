// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestScanEveryCarrierOfObjectsHoldsThePass: a removed API carried inside an
// object that applies it is not seen, so the object keeps the scan from
// passing and its file is named.
func TestScanEveryCarrierOfObjectsHoldsThePass(t *testing.T) {
	knowledge := newKnowledge(t, knowledgeOptions{lines: allLines, policy: "current"})
	const inner = "apiVersion: batch/v1beta1, kind: CronJob, metadata: {name: nightly}"
	for name, object := range map[string]string{
		"ManifestWork":           "apiVersion: work.open-cluster-management.io/v1\nkind: ManifestWork\nmetadata: {name: w}\nspec:\n  workload:\n    manifests:\n    - {" + inner + "}\n",
		"ManifestWorkReplicaSet": "apiVersion: work.open-cluster-management.io/v1alpha1\nkind: ManifestWorkReplicaSet\nmetadata: {name: w}\n",
		"AddOnTemplate":          "apiVersion: addon.open-cluster-management.io/v1alpha1\nkind: AddOnTemplate\nmetadata: {name: t}\nspec:\n  agentSpec:\n    workload:\n      manifests:\n      - {" + inner + "}\n",
		"Fleet Bundle":         "apiVersion: fleet.cattle.io/v1alpha1\nkind: Bundle\nmetadata: {name: b}\nspec:\n  resources:\n  - {name: c.yaml, content: \"" + inner + "\"}\n",
		"Crossplane Object":      "apiVersion: kubernetes.crossplane.io/v1alpha2\nkind: Object\nmetadata: {name: o}\nspec:\n  forProvider:\n    manifest: {" + inner + "}\n",
		"Crossplane Object, namespaced group": "apiVersion: kubernetes.m.crossplane.io/v1alpha1\nkind: Object\nmetadata: {name: o}\nspec:\n  forProvider:\n    manifest: {" + inner + "}\n",
		"Crossplane Composition": "apiVersion: apiextensions.crossplane.io/v1\nkind: Composition\nmetadata: {name: c}\n",
		"HelmChartConfig":        "apiVersion: helm.cattle.io/v1\nkind: HelmChartConfig\nmetadata: {name: traefik}\nspec: {valuesContent: \"a: 1\"}\n",
		"OpenShift Template":     "apiVersion: template.openshift.io/v1\nkind: Template\nmetadata: {name: t}\nobjects:\n- {" + inner + "}\n",
		"Template without group": "apiVersion: v1\nkind: Template\nmetadata: {name: t}\nobjects:\n- {" + inner + "}\n",
	} {
		t.Run(name, func(t *testing.T) {
			result := quietScan(t, knowledge, map[string]string{"app.yaml": cronjobV1, "deploy.yaml": object})
			if result.Exit != scanreport.ExitUnknown || len(unrenderedGaps(result.Report)) != 1 {
				t.Fatalf("exit %d gaps %v", result.Exit, gapReasons(result.Report))
			}
		})
	}
}

// TestScanAndCustomResourceWrappersAgree: the kinds that make the custom
// resource sets incomplete are the kinds the scan does not pass over; a kind
// added to one list and not the other fails here.
func TestScanAndCustomResourceWrappersAgree(t *testing.T) {
	for _, wrapper := range cncfprepare.CRInstanceWrapperKinds() {
		api := "v1"
		if wrapper.Group != "" {
			api = wrapper.Group + "/v1"
		}
		if !unrenderedDocument(intake.Document{APIVersion: api, Kind: wrapper.Kind}) {
			t.Errorf("%s %s is a wrapper for custom resources and passes the scan", api, wrapper.Kind)
		}
	}
}
