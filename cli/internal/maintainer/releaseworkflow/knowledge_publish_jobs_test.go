// SPDX-License-Identifier: AGPL-3.0-only

package releaseworkflow

import (
	"fmt"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

var (
	previousStateArtifact = regexp.MustCompile(`^knowledge-[0-9]+-[0-9a-f]{64}$`)
	signedSecrets         = []string{"PASSPHRASE", "SNAPSHOT_KEY", "TARGETS_KEY", "TIMESTAMP_KEY"}
	exactGoVersion        = regexp.MustCompile(`^1\.[0-9]+\.[0-9]+$`)
)

// signJobViolations is everything the job beside the signing keys is held to.
// An empty result accepts the job.
func signJobViolations(job publishJob) []string {
	var found []string
	bad := func(format string, a ...any) { found = append(found, fmt.Sprintf(format, a...)) }
	if env, _ := job.Environment.(string); env != "knowledge-release" {
		bad("environment")
	}
	if !samePermissions(job.Permissions, map[string]string{"contents": "read"}) {
		bad("permissions")
	}
	if job.If != "${{ github.ref == 'refs/heads/main' && vars.KNOWLEDGE_RELEASE_ENABLED == 'true' && needs.build.outputs.skip == 'false' }}" {
		bad("if")
	}
	if needs, _ := job.Needs.(string); needs != "build" {
		bad("needs")
	}
	want := map[string]string{"GOENV": "off", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "", "CGO_ENABLED": "0"}
	if !maps.Equal(job.Env, want) {
		bad("job env")
	}
	var names []string
	for _, st := range job.Steps {
		names = append(names, st.Name)
		if st.ContinueOnError != nil || st.If != "" {
			bad("step %q: condition or continue-on-error", st.Name)
		}
		if strings.Contains(st.Run, "${{") {
			bad("step %q: expression inside a run text", st.Name)
		}
		if secretsRef.MatchString(st.Run) || strings.Contains(st.Run, "github.token") {
			bad("step %q: run text names a secret or token", st.Name)
		}
		var secrets []string
		for k, v := range st.Env {
			if secretsRef.MatchString(v) {
				secrets = append(secrets, k)
			}
			if strings.Contains(v, "needs.") || strings.Contains(v, "inputs.") || strings.Contains(v, "github.token") {
				bad("step %q: env %s takes another job's output, an input or a token", st.Name, k)
			}
		}
		for k, v := range st.With {
			s, _ := v.(string)
			if secretsRef.MatchString(s) || strings.Contains(s, "needs.") || strings.Contains(s, "inputs.") || strings.Contains(s, "github.token") {
				bad("step %q: with %s", st.Name, k)
			}
		}
		sort.Strings(secrets)
		if st.Name == "Sign the knowledge metadata" {
			if !slices.Equal(secrets, signedSecrets) {
				bad("signing step secrets = %v", secrets)
			}
		} else if len(secrets) != 0 {
			bad("step %q: holds a secret", st.Name)
		}
		action, _, _ := strings.Cut(st.Uses, "@")
		switch action {
		case "":
		case "actions/checkout":
			if v, ok := st.With["persist-credentials"].(bool); !ok || v || st.With["ref"] != nil || st.With["repository"] != nil {
				bad("checkout")
			}
		case "actions/setup-go":
			v, _ := st.With["go-version"].(string)
			if !exactGoVersion.MatchString(v) || st.With["go-version-file"] != nil || st.With["cache"] != false {
				bad("setup-go")
			}
		case "actions/download-artifact":
			if st.With["name"] != "knowledge-targets" || st.With["path"] != "${{ runner.temp }}/targets" {
				bad("download")
			}
		case "actions/upload-artifact":
			if st.With["name"] != "knowledge-signed-metadata" || st.With["path"] != "${{ runner.temp }}/signed-metadata" {
				bad("upload")
			}
		default:
			bad("step %q: action %s", st.Name, action)
		}
	}
	if !slices.Equal(names, []string{"Check out main", "Set up Go", "Build the signer", "Download the target files", "Sign the knowledge metadata", "Upload the signed metadata"}) {
		bad("steps = %v", names)
	}
	// Only the signer is built and only the signer is run.
	for _, st := range job.Steps {
		if strings.Contains(st.Run, "prufyx-maintainer") || strings.Contains(st.Run, "prufyx-community") || strings.Contains(st.Run, "scripts/") {
			bad("step %q: runs more than the signer", st.Name)
		}
		if st.Name == "Build the signer" && strings.Count(st.Run, "go build") != 1 {
			bad("more than one build")
		}
	}
	return found
}

func cloneJob(job publishJob) publishJob {
	job.Permissions = maps.Clone(job.Permissions)
	job.Env = maps.Clone(job.Env)
	job.Steps = slices.Clone(job.Steps)
	for i := range job.Steps {
		job.Steps[i].Env = maps.Clone(job.Steps[i].Env)
		job.Steps[i].With = maps.Clone(job.Steps[i].With)
	}
	return job
}

func TestKnowledgePublishSignJobHoldsOnlyTheSigner(t *testing.T) {
	wf, _ := loadPublishWorkflow(t)
	sign := wf.Jobs["sign"]
	if found := signJobViolations(sign); len(found) != 0 {
		t.Fatalf("sign job: %v", found)
	}
	step := func(name string) int {
		i := stepIndex(sign.Steps, name)
		if i < 0 {
			t.Fatalf("no step %q", name)
		}
		return i
	}
	setup, build, download, signing, upload := step("Set up Go"), step("Build the signer"), step("Download the target files"), step("Sign the knowledge metadata"), step("Upload the signed metadata")
	for name, edit := range map[string]func(*publishJob){
		"another environment": func(j *publishJob) { j.Environment = "github-pages" },
		"more rights":         func(j *publishJob) { j.Permissions["actions"] = "read" },
		"no skip condition": func(j *publishJob) {
			j.If = "${{ github.ref == 'refs/heads/main' && vars.KNOWLEDGE_RELEASE_ENABLED == 'true' }}"
		},
		"no needs":            func(j *publishJob) { j.Needs = "pin_guard" },
		"go environment":      func(j *publishJob) { delete(j.Env, "GOENV") },
		"modules may change":  func(j *publishJob) { j.Env["GOFLAGS"] = "-mod=mod" },
		"a workspace":         func(j *publishJob) { j.Env["GOWORK"] = "auto" },
		"floating go":         func(j *publishJob) { j.Steps[setup].With["go-version"] = "1.26" },
		"go from the module":  func(j *publishJob) { j.Steps[setup].With["go-version-file"] = "cli/go.mod" },
		"a cache":             func(j *publishJob) { j.Steps[setup].With["cache"] = true },
		"an expression":       func(j *publishJob) { j.Steps[signing].Run += "\necho ${{ github.ref }}\n" },
		"secret elsewhere":    func(j *publishJob) { j.Steps[build].Env = map[string]string{"K": "${{ secrets.X }}"} },
		"an output of build":  func(j *publishJob) { j.Steps[signing].Env["ROOT_DIGEST"] = "${{ needs.build.outputs.root }}" },
		"a workflow input":    func(j *publishJob) { j.Steps[signing].Env["EXTRA"] = "${{ inputs.force_sign }}" },
		"another artifact":    func(j *publishJob) { j.Steps[download].With["name"] = "knowledge-previous" },
		"a wider upload":      func(j *publishJob) { j.Steps[upload].With["path"] = "${{ runner.temp }}" },
		"another program":     func(j *publishJob) { j.Steps[build].Run += "\ngo run ./cmd/prufyx-maintainer\n" },
		"an extra step":       func(j *publishJob) { j.Steps = append(j.Steps, workflowStep{Name: "More", Run: "true"}) },
		"an extra action":     func(j *publishJob) { j.Steps[upload].Uses = "actions/cache@0000" },
		"a failure swallowed": func(j *publishJob) { j.Steps[signing].ContinueOnError = true },
	} {
		job := cloneJob(sign)
		edit(&job)
		if len(signJobViolations(job)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// rehearsalGoViolations holds the build job, which rehearses the signer, to the
// Go version the sign job builds it with: one setup-go step in each, both with
// the same exact version and neither reading it from a file.
func rehearsalGoViolations(build, sign publishJob) []string {
	var found []string
	version := func(name string, job publishJob) string {
		var versions []string
		for _, st := range job.Steps {
			if !strings.HasPrefix(st.Uses, "actions/setup-go@") {
				continue
			}
			v, _ := st.With["go-version"].(string)
			if !exactGoVersion.MatchString(v) || st.With["go-version-file"] != nil || st.If != "" {
				found = append(found, name+": setup-go is not an unconditional exact version")
			}
			versions = append(versions, v)
		}
		if len(versions) != 1 {
			found = append(found, fmt.Sprintf("%s: %d setup-go steps", name, len(versions)))
			return ""
		}
		return versions[0]
	}
	if b, s := version("build", build), version("sign", sign); b != s {
		found = append(found, fmt.Sprintf("build uses Go %q, sign uses %q", b, s))
	}
	return found
}

func TestKnowledgePublishRehearsesWithTheSigningGo(t *testing.T) {
	wf, _ := loadPublishWorkflow(t)
	build, sign := wf.Jobs["build"], wf.Jobs["sign"]
	if found := rehearsalGoViolations(build, sign); len(found) != 0 {
		t.Fatalf("%v", found)
	}
	setup := stepIndex(build.Steps, "Set up Go")
	if setup < 0 {
		t.Fatal("build has no step \"Set up Go\"")
	}
	for name, edit := range map[string]func(b, s *publishJob){
		"build moves alone": func(b, _ *publishJob) { b.Steps[setup].With["go-version"] = "1.26.11" },
		"sign moves alone": func(_, s *publishJob) {
			s.Steps[stepIndex(s.Steps, "Set up Go")].With["go-version"] = "1.26.13"
		},
		"build from the module": func(b, _ *publishJob) {
			b.Steps[setup].With = map[string]any{"go-version-file": "cli/go.mod", "cache": false}
		},
		"a file beside the version": func(b, _ *publishJob) { b.Steps[setup].With["go-version-file"] = "cli/go.mod" },
		"both floating": func(b, s *publishJob) {
			b.Steps[setup].With["go-version"] = "1.26"
			s.Steps[stepIndex(s.Steps, "Set up Go")].With["go-version"] = "1.26"
		},
		"a conditional setup": func(b, _ *publishJob) { b.Steps[setup].If = "${{ inputs.force_sign }}" },
		"a second setup":      func(b, _ *publishJob) { b.Steps = append(b.Steps, b.Steps[setup]) },
		"no setup":            func(b, _ *publishJob) { b.Steps = slices.Delete(b.Steps, setup, setup+1) },
	} {
		b, s := cloneJob(build), cloneJob(sign)
		edit(&b, &s)
		if len(rehearsalGoViolations(b, s)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The jobs that hold no key, what they hand over, and the artifact names: only
// the finished package may look like a previous state.
func TestKnowledgePublishJobsAroundTheSigning(t *testing.T) {
	wf, _ := loadPublishWorkflow(t)
	build, check, deploy := wf.Jobs["build"], wf.Jobs["check"], wf.Jobs["deploy"]
	for name, job := range map[string]publishJob{"build": build, "check": check} {
		if job.Environment != nil {
			t.Errorf("%s must have no environment", name)
		}
		for _, st := range job.Steps {
			for k, v := range st.Env {
				if secretsRef.MatchString(v) {
					t.Errorf("%s %q: env %s references secrets", name, st.Name, k)
				}
			}
			if secretsRef.MatchString(st.Run) || st.ContinueOnError != nil {
				t.Errorf("%s %q: secrets or continue-on-error", name, st.Name)
			}
		}
	}
	if !samePermissions(build.Permissions, map[string]string{"contents": "read", "actions": "read", "attestations": "read"}) {
		t.Errorf("build permissions = %v", build.Permissions)
	}
	if !samePermissions(check.Permissions, map[string]string{"contents": "read"}) {
		t.Errorf("check permissions = %v", check.Permissions)
	}
	if needs := fmt.Sprint(check.Needs); needs != "[build sign]" {
		t.Errorf("check needs = %s", needs)
	}
	if needs := fmt.Sprint(deploy.Needs); needs != "check" {
		t.Errorf("deploy needs = %s", needs)
	}
	if deploy.If != "${{ needs.check.result == 'success' }}" {
		t.Errorf("deploy if = %q", deploy.If)
	}
	// No status function anywhere in a condition: a failed or skipped job
	// stops every job after it.
	for name, job := range wf.Jobs {
		for _, f := range []string{"always(", "failure(", "cancelled(", "||"} {
			if strings.Contains(job.If, f) {
				t.Errorf("%s if %q holds %s", name, job.If, f)
			}
		}
	}

	uploads := map[string]string{}
	for jobName, job := range wf.Jobs {
		for _, st := range job.Steps {
			if strings.HasPrefix(st.Uses, "actions/upload-artifact@") {
				name, _ := st.With["name"].(string)
				uploads[name] = jobName
			}
		}
	}
	want := map[string]string{"knowledge-targets": "build", "knowledge-previous": "build", "knowledge-signed-metadata": "sign", "${{ steps.package.outputs.artifact_name }}": "check"}
	if !maps.Equal(uploads, want) {
		t.Errorf("uploads = %v", uploads)
	}
	for name := range uploads {
		if previousStateArtifact.MatchString(name) {
			t.Errorf("%s would be taken for a previous state", name)
		}
	}

	// The order: nothing is handed to the signing before the whole rehearsal.
	order := []string{"Re-run the pin guard before signing", "Find and verify the previous state", "Build the targets", "Rehearse the signing", "Verify with the oldest supported client", "Upload the target files"}
	last := -1
	for _, name := range order {
		i := stepIndex(build.Steps, name)
		if i <= last {
			t.Fatalf("build: %q is missing or out of order", name)
		}
		last = i
	}
	for _, name := range []string{"Upload the target files", "Upload the previous package", "Verify with the oldest supported client", "Check out the oldest supported client"} {
		i := stepIndex(build.Steps, name)
		if i < 0 || !strings.Contains(build.Steps[i].If, "steps.rehearsal.outputs.skip == 'false'") || strings.Contains(build.Steps[i].If, "always(") {
			t.Errorf("build: %q must run only when a package will be signed", name)
		}
	}
	last = -1
	for _, name := range []string{"Re-resolve the pinned tag before packaging", "Finalize and verify the signed package", "Verify with the oldest supported client", "Upload the signed package"} {
		i := stepIndex(check.Steps, name)
		if i <= last {
			t.Fatalf("check: %q is missing or out of order", name)
		}
		if check.Steps[i].If != "" {
			t.Errorf("check: %q must not be conditional", name)
		}
		last = i
	}

	// The force input reaches the rehearsal of build and nothing else.
	for jobName, job := range wf.Jobs {
		for _, st := range job.Steps {
			for k, v := range st.Env {
				if strings.Contains(v, "force_sign") && (jobName != "build" || st.Name != "Rehearse the signing") {
					t.Errorf("%s %q: env %s reads force_sign", jobName, st.Name, k)
				}
			}
		}
	}
	rehearse := build.Steps[stepIndex(build.Steps, "Rehearse the signing")]
	if rehearse.ID != "rehearsal" || rehearse.Env["FORCE_SIGN"] != "${{ inputs.force_sign }}" {
		t.Errorf("rehearsal step = %q %v", rehearse.ID, rehearse.Env)
	}
	for k, v := range map[string]string{
		"skip":          "${{ steps.rehearsal.outputs.skip }}",
		"mode":          "${{ steps.prevcap.outputs.mode || steps.prev.outputs.mode }}",
		"prev_digest":   "${{ steps.prevcap.outputs.digest || steps.prev.outputs.state_digest }}",
		"prev_revision": "${{ steps.prevcap.outputs.revision || steps.prev.outputs.revision }}",
	} {
		if build.Outputs[k] != v {
			t.Errorf("build output %s = %q", k, build.Outputs[k])
		}
	}
}
