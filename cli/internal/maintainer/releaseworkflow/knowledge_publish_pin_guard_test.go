// SPDX-License-Identifier: AGPL-3.0-only

package releaseworkflow

import (
	"strings"
	"testing"
)

// The pin guard is its own job that build needs: it runs on every trigger
// before anything is signed, with no environment, no secret and a read-only
// token, and its refusal exit code reaches the job.
func TestKnowledgePublishPinGuardJob(t *testing.T) {
	wf, raw := loadPublishWorkflow(t)
	guard, ok := wf.Jobs["pin_guard"]
	if !ok {
		t.Fatal("no pin_guard job")
	}
	build := wf.Jobs["build"]
	if needs, _ := build.Needs.(string); needs != "pin_guard" {
		t.Errorf("build needs = %v, want pin_guard", build.Needs)
	}
	if guard.Environment != nil {
		t.Errorf("pin_guard must have no environment: %v", guard.Environment)
	}
	if guard.If != build.If {
		t.Errorf("pin_guard if %q differs from build if %q: it must run whenever build would", guard.If, build.If)
	}
	if !samePermissions(guard.Permissions, map[string]string{"contents": "read", "actions": "read", "attestations": "read"}) {
		t.Errorf("pin_guard permissions = %v", guard.Permissions)
	}
	for _, st := range guard.Steps {
		for k, v := range st.Env {
			if secretsRef.MatchString(v) {
				t.Errorf("%q: env %s references secrets", st.Name, k)
			}
		}
		if secretsRef.MatchString(st.Run) || st.ContinueOnError != nil {
			t.Errorf("%q: secrets or continue-on-error", st.Name)
		}
	}
	i := stepIndex(guard.Steps, "Check the pin names a published, attested release")
	if i < 0 {
		t.Fatal("no guard step")
	}
	run := guard.Steps[i].Run
	for _, want := range []string{"pin-guard", `exit "${rc}"`} {
		if !strings.Contains(run, want) {
			t.Errorf("guard step lacks %q", want)
		}
	}
	// The override is never effective in the job that has no environment.
	if strings.Contains(run, "--allow-downgrade") {
		t.Error("pin_guard must not pass --allow-downgrade: the override belongs to the build job")
	}
	if strings.Contains(run, "|| true") || strings.Contains(run, "|| exit 0") {
		t.Error("guard step swallows its exit code")
	}
	// The override message promises no approval that is not there: the
	// knowledge-release environment has no required reviewer.
	if !strings.Contains(run, "has no required reviewer today") || strings.Contains(run, "Approve the") {
		t.Error("the override message must say that knowledge-release has no required reviewer and ask for no approval")
	}
	// No trigger may skip it: the guard job has no event filter, and the
	// workflow still runs on push, dispatch and schedule.
	for _, ev := range []string{"push", "schedule", "workflow_dispatch"} {
		if _, ok := wf.On[ev]; !ok {
			t.Errorf("workflow lost trigger %s", ev)
		}
	}
	if strings.Contains(guard.If, "github.event_name") {
		t.Errorf("pin_guard if %q filters on the event", guard.If)
	}
	// The pin is no longer read for the first time after the keys were used.
	if !strings.Contains(raw, "allow_pin_downgrade") {
		t.Error("the owner downgrade input is missing")
	}
}

// The override and the second tag resolution live in build, which needs gh and
// runs before anything is signed; check and deploy resolve the tag again after
// any approval wait.
func TestKnowledgePublishPinGuardRerun(t *testing.T) {
	wf, _ := loadPublishWorkflow(t)
	build := wf.Jobs["build"]
	i := stepIndex(build.Steps, "Re-run the pin guard before signing")
	prev := stepIndex(build.Steps, "Find and verify the previous state")
	targets := stepIndex(build.Steps, "Build the targets")
	if i < 0 || prev < 0 || targets < 0 || !(i < prev && i < targets) {
		t.Fatalf("order: rerun=%d prev=%d targets=%d", i, prev, targets)
	}
	st := build.Steps[i]
	check := wf.Jobs["check"]
	k := stepIndex(check.Steps, "Re-resolve the pinned tag before packaging")
	if k < 0 {
		t.Fatal("check does not resolve the tag again")
	}
	if run := check.Steps[k].Run; !strings.Contains(run, "--recheck-tag") || strings.Contains(run, "--allow-downgrade") || strings.Contains(run, "|| true") {
		t.Errorf("check recheck is wrong: %q", run)
	}
	for k, v := range st.Env {
		if secretsRef.MatchString(v) {
			t.Errorf("env %s references secrets", k)
		}
	}
	if secretsRef.MatchString(st.Run) || st.ContinueOnError != nil || !strings.Contains(st.Run, "--allow-downgrade") || !strings.Contains(st.Run, `exit "${rc}"`) || !strings.Contains(st.Run, "GITHUB_STEP_SUMMARY") {
		t.Errorf("rerun step is wrong: %q", st.Run)
	}
	d := wf.Jobs["deploy"]
	j := stepIndex(d.Steps, "Re-resolve the pinned tag before deploying")
	dl := stepIndex(d.Steps, "Download the signed package")
	if j < 0 || dl < 0 || j > dl {
		t.Fatalf("deploy recheck=%d download=%d", j, dl)
	}
	if run := d.Steps[j].Run; !strings.Contains(run, "--recheck-tag") || strings.Contains(run, "--allow-downgrade") || strings.Contains(run, "|| true") {
		t.Errorf("deploy recheck is wrong: %q", run)
	}
}
