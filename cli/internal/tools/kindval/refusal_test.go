// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

// A refusal for who asked, or by an admission check, says nothing of the
// release: it is no answer. A field the server does not let change is a break.
func TestHopPermissionAndAdmissionRefusalsDecideNothing(t *testing.T) {
	const failed = `Error: UPGRADE FAILED: cannot patch "web" with kind StatefulSet: `
	for name, stderr := range map[string]string{
		"permission":       failed + `statefulsets.apps "web" is forbidden: User "u" cannot patch resource "statefulsets" in API group "apps"`,
		"escalation":       `Error: UPGRADE FAILED: clusterroles.rbac.authorization.k8s.io "web" is forbidden: user "u" is attempting to grant RBAC permissions not currently held`,
		"quota":            failed + `pods "web" is forbidden: exceeded quota: q`,
		"policy":           failed + `statefulsets.apps "web" is forbidden: ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no`,
		"webhook denial":   failed + `admission webhook "v.example.org" denied the request: no`,
		"denial, invalid":  failed + `admission webhook "v.example.org" denied the request: StatefulSet "web" is invalid: spec: no`,
		"one of two break": failed + `StatefulSet.apps "web" is invalid: spec: Forbidden: updates to statefulset spec && secrets "s" is forbidden: User "u" cannot patch`,
	} {
		out := classifyHelm(1, stderr)
		if stage := helmStage(out, StageUpgraded, StageApplyRejected); stage != StageError {
			t.Errorf("%s: stage %s, %+v", name, stage, out)
		}
	}
	out := classifyHelm(1, failed+`StatefulSet.apps "web" is invalid: spec: Forbidden: updates to statefulset spec for fields other than 'replicas', 'template' and 'updateStrategy' are forbidden`)
	if out.Kind != helmServerRefused || out.Reason != "Invalid" || out.Object != "StatefulSet.apps/web" || !rejection("upgrade", clusterAnswer{Reason: out.Reason, Object: out.Object}).Deterministic {
		t.Errorf("statefulset: %+v", out)
	}
}
