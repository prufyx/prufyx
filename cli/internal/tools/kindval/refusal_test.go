// SPDX-License-Identifier: AGPL-3.0-only

package main

import "testing"

const refusedUpgrade = `Error: UPGRADE FAILED: cannot patch "web" with kind StatefulSet: `

// A refusal that comes from the lab (a quota, the rights of who asked, a
// namespace on its way out, a port or an address that is taken) says nothing of
// the release: it is no answer.
func TestHopRefusalsOfTheLabDecideNothing(t *testing.T) {
	for name, stderr := range map[string]string{
		"permission":       refusedUpgrade + `statefulsets.apps "web" is forbidden: User "u" cannot patch resource "statefulsets" in API group "apps"`,
		"escalation":       `Error: UPGRADE FAILED: clusterroles.rbac.authorization.k8s.io "web" is forbidden: user "u" (groups=["g"]) is attempting to grant RBAC permissions not currently held`,
		"quota":            refusedUpgrade + `pods "web" is forbidden: exceeded quota: q`,
		"failed quota":     refusedUpgrade + `pods "web" is forbidden: failed quota: q: must specify cpu`,
		"terminating":      refusedUpgrade + `statefulsets.apps "web" is forbidden: unable to create new content in namespace demo because it is being terminated`,
		"port taken":       `Error: UPGRADE FAILED: cannot patch "web" with kind Service: Service "web" is invalid: spec.ports[0].nodePort: Invalid value: 30080: provided port is already allocated`,
		"no address":       `Error: UPGRADE FAILED: Internal error occurred: failed to allocate a serviceIP: range is full`,
		"one of two break": refusedUpgrade + `StatefulSet.apps "web" is invalid: spec: Forbidden: updates to statefulset spec && secrets "s" is forbidden: User "u" cannot patch`,
	} {
		out := classifyHelm(1, stderr)
		if stage := helmStage(out, StageUpgraded, StageApplyRejected); stage != StageError {
			t.Errorf("%s: stage %s, %+v", name, stage, out)
		}
	}
}

// An admission check (a policy, a webhook, PodSecurity) that refuses the new
// release is a refusal of it, as is a field the server does not let change.
func TestHopAdmissionRefusalsAreRefusals(t *testing.T) {
	for name, tc := range map[string]struct{ stderr, reason, object string }{
		"policy":          {refusedUpgrade + `statefulsets.apps "web" is forbidden: ValidatingAdmissionPolicy 'p' with binding 'b' denied request: no`, "Forbidden", "statefulsets.apps/web"},
		"pod security":    {refusedUpgrade + `pods "web" is forbidden: violates PodSecurity "restricted:latest": allowPrivilegeEscalation != false`, "Forbidden", "pods/web"},
		"webhook denial":  {refusedUpgrade + `admission webhook "v.example.org" denied the request: no`, "Forbidden", ""},
		"denial, invalid": {refusedUpgrade + `admission webhook "v.example.org" denied the request: StatefulSet "web" is invalid: spec: no`, "Invalid", "StatefulSet/web"},
		"immutable":       {refusedUpgrade + `StatefulSet.apps "web" is invalid: spec: Forbidden: updates to statefulset spec for fields other than 'replicas', 'template' and 'updateStrategy' are forbidden`, "Invalid", "StatefulSet.apps/web"},
	} {
		out := classifyHelm(1, tc.stderr)
		if out.Kind != helmServerRefused || out.Reason != tc.reason || tc.object != "" && out.Object != tc.object {
			t.Errorf("%s: %+v", name, out)
		}
	}
}

// A probe the lab refuses is no answer either; what an admission check says of
// it stays a rejection.
func TestHopRefusalsOfTheLabRefuseNoProbe(t *testing.T) {
	const created = `Error from server (Forbidden): error when creating "STDIN": `
	for name, stderr := range map[string]string{
		"permission":  created + `configmaps is forbidden: User "u" cannot create resource "configmaps"` + "\n" + `configmaps "x" is forbidden: User "u" cannot create resource "configmaps"`,
		"escalation":  created + `roles.rbac.authorization.k8s.io "x" is forbidden: user "u" (groups=["g"]) is attempting to grant RBAC permissions not currently held`,
		"quota":       created + `pods "x" is forbidden: exceeded quota: q`,
		"terminating": created + `configmaps "x" is forbidden: unable to create new content in namespace demo because it is being terminated`,
	} {
		if a := answerOf(1, stderr); a.Outcome != answerError {
			t.Errorf("%s: %+v", name, a)
		}
	}
	a := answerOf(1, created+`pods "x" is forbidden: violates PodSecurity "restricted:latest": privileged`)
	if a.Outcome != answerRejected || a.Reason != "Forbidden" || a.Object != "pods/x" {
		t.Errorf("pod security: %+v", a)
	}
}

// A server that was busy, slow, failing or unable to call a webhook did not
// read the object: the probe could not run.
func TestHopPassingServerStatesRefuseNoProbe(t *testing.T) {
	const tail = `: error when creating "STDIN": `
	for name, stderr := range map[string]string{
		"unavailable":       `Error from server (ServiceUnavailable)` + tail + `apiserver not ready`,
		"timeout":           `Error from server (Timeout)` + tail + `Timeout: request did not complete within the allotted timeout`,
		"server timeout":    `Error from server (ServerTimeout)` + tail + `the server cannot complete the requested operation at this time`,
		"too many requests": `Error from server (TooManyRequests)` + tail + `too many requests, please try again later`,
		"internal error":    `Error from server (InternalError)` + tail + `Internal error occurred: resource quota evaluation timed out`,
		"conflict":          `Error from server (Conflict)` + tail + `Operation cannot be fulfilled on configmaps "x": the object has been modified`,
		"webhook":           `Error from server (InternalError)` + tail + `Internal error occurred: failed calling webhook "v.example.org": no endpoints available for service "v"`,
		"webhook, bare":     `Error from server` + tail + `failed to call webhook: Post "https://v.demo.svc": no route to host`,
		"no reason":         `Error from server: rpc error: code = Unknown desc = database is locked`,
		"one of two passes": `Error from server (Invalid)` + tail + `ConfigMap "x" is invalid` + "\n" + `Error from server (Timeout)` + tail + `Timeout`,
	} {
		if a := answerOf(1, stderr); a.Outcome != answerError {
			t.Errorf("%s: %+v", name, a)
		}
	}
	a := answerOf(1, `Error from server`+tail+`admission webhook "v.example.org" denied the request: no`)
	if a.Outcome != answerRejected || a.Reason != "Rejected" {
		t.Errorf("webhook denial: %+v", a)
	}
}

// Nor is such a state a refused upgrade.
func TestHopPassingServerStatesRefuseNoUpgrade(t *testing.T) {
	for name, stderr := range map[string]string{
		"unavailable":       `Error: UPGRADE FAILED: Error from server (ServiceUnavailable): apiserver not ready`,
		"timeout":           `Error: UPGRADE FAILED: Error from server (Timeout): request did not complete`,
		"too many requests": `Error: UPGRADE FAILED: Error from server (TooManyRequests): slow down`,
		"internal error":    `Error: UPGRADE FAILED: Error from server (InternalError): Internal error occurred: the object is invalid`,
		"no reason":         `Error: UPGRADE FAILED: Error from server: rpc error: code = Unknown desc = database is locked`,
	} {
		out := classifyHelm(1, stderr)
		if stage := helmStage(out, StageUpgraded, StageApplyRejected); stage != StageError {
			t.Errorf("%s: stage %s, %+v", name, stage, out)
		}
	}
}

func TestHopATakenPortRefusesNoProbe(t *testing.T) {
	a := answerOf(1, `The Service "web" is invalid: spec.ports[0].nodePort: Invalid value: 30080: provided port is already allocated`)
	if a.Outcome != answerError {
		t.Errorf("%+v", a)
	}
}
