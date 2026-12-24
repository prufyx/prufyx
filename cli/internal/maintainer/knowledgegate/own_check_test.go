// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The check of the repository's own App: who holds its key, when the two jobs
// that use it run, what they write, and whose announcement the gate then takes.

const (
	ownCheckName   = "Knowledge gate verdict"
	ownEnvironment = "gate-check"
	ownKeySecret   = "KNOWLEDGE_CHECK_APP_PRIVATE_KEY"
	ownSwitchedOn  = "github.event_name == 'pull_request_target' && vars.KNOWLEDGE_CHECK_APP_ID != ''"
)

func gateWorkflow(t *testing.T) workflow {
	t.Helper()
	var wf workflow
	if err := yaml.Unmarshal([]byte(workflowText(t)), &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// Every job of every workflow that reaches the environment or the key is one of
// the two known ones.
func TestOwnCheckKeyHasTwoHolders(t *testing.T) {
	t.Parallel()
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	var holders []string
	for _, file := range files {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		var wf struct {
			Jobs map[string]map[string]any `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		for id, job := range wf.Jobs {
			text, err := yaml.Marshal(job)
			if err != nil {
				t.Fatal(err)
			}
			if job["name"] == ownCheckName {
				t.Errorf("%s: job %s is named like the check of the own App", filepath.Base(file), id)
			}
			// An environment named by an expression could become this one.
			if namedByExpression(job["environment"]) {
				t.Errorf("%s: job %s names its environment by an expression", filepath.Base(file), id)
			}
			if strings.Contains(string(text), ownKeySecret) || strings.Contains(string(text), ownEnvironment) || strings.Contains(string(text), "secrets: inherit") {
				holders = append(holders, filepath.Base(file)+"/"+id)
			}
		}
	}
	sort.Strings(holders)
	if want := []string{"knowledge-gate.yml/pending", "knowledge-gate.yml/verdict"}; !reflect.DeepEqual(holders, want) {
		t.Fatalf("jobs that reach the check App key: %v, want %v", holders, want)
	}
}

// namedByExpression reports whether a job's environment, a name or a mapping
// with a name, is named by an expression. A url may be one.
func namedByExpression(environment any) bool {
	if m, ok := environment.(map[string]any); ok {
		environment = m["name"]
	}
	return environment != nil && strings.Contains(fmt.Sprint(environment), "${{")
}

func TestNamedByExpression(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		yaml string
		want bool
	}{
		"none":                   {"runs-on: x", false},
		"a name":                 {"environment: release", false},
		"a mapping with a url":   {"environment:\n  name: pages\n  url: ${{ steps.d.outputs.url }}", false},
		"an expression":          {"environment: ${{ inputs.env }}", true},
		"an expression inside":   {"environment: gate-${{ inputs.env }}", true},
		"a mapping's expression": {"environment:\n  name: ${{ inputs.env }}", true},
	} {
		var job map[string]any
		if err := yaml.Unmarshal([]byte(tc.yaml), &job); err != nil {
			t.Fatal(err)
		}
		if got := namedByExpression(job["environment"]); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// An edited title or text waits for a running gate, every other event replaces
// it. The expression is pinned whole: the run is never skipped instead.
func TestEditDoesNotCancelTheGate(t *testing.T) {
	t.Parallel()
	var wf struct {
		Concurrency map[string]any `yaml:"concurrency"`
	}
	if err := yaml.Unmarshal([]byte(workflowText(t)), &wf); err != nil {
		t.Fatal(err)
	}
	if got := wf.Concurrency["cancel-in-progress"]; got != "${{ github.event.action != 'edited' }}" {
		t.Fatalf("cancel-in-progress: %v", got)
	}
	if gateWorkflow(t).Jobs["gate"].If != "" {
		t.Fatal("the gate job must not be conditional")
	}
}

// The report names the own App the run takes the announcement from, and
// nothing when it takes the Actions app or cannot read the value.
func TestGateReportsTheAppItUsed(t *testing.T) {
	t.Parallel()
	for configured, want := range map[string]string{testOwnAppID: testOwnAppID, "": "", "own-check": "", "15368": "", " 4242": ""} {
		c := newCoreRun(t)
		_, r := c.run(t, func(o *Options) { o.AnnouncerAppID = configured })
		if r.AnnouncerAppID != want {
			t.Errorf("%q: reports %q, want %q", configured, r.AnnouncerAppID, want)
		}
	}
}

// The workflow takes the id from the gate's report, never from the variable.
func TestOwnCheckAppIDFromTheReport(t *testing.T) {
	t.Parallel()
	script := markedScript(t, "gate-app-id")
	for report, want := range map[string]string{
		`{"announcerAppId":"4242"}`:            "app_id=4242\n",
		`{}`:                                   "",
		`{"announcerAppId":""}`:                "",
		`{"announcerAppId":"own-check"}`:       "",
		`{"announcerAppId":"4242\napp_id=1"}`: "",
	} {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "gate-report.json"), []byte(report))
		out := filepath.Join(dir, "out")
		writeFile(t, out, nil)
		if _, err := runStep(t, script, "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+out, "CHECK_APP_ID=9999"); err != nil {
			t.Fatalf("%s: %v", report, err)
		}
		got, err := os.ReadFile(out)
		if err != nil || string(got) != want {
			t.Errorf("%s: output %q, want %q (%v)", report, got, want, err)
		}
	}
	wf := gateWorkflow(t)
	if wf.Jobs["gate"].Outputs["app-id"] != "${{ steps.verify.outputs.app_id }}" {
		t.Error("the gate job does not output the id")
	}
	verdict := wf.Jobs["verdict"].Steps
	if len(verdict) < 2 || verdict[1].Env["GATE_APP_ID"] != "${{ needs.gate.outputs.app-id }}" || verdict[1].Env["CHECK_APP_ID"] != "${{ vars.KNOWLEDGE_CHECK_APP_ID }}" {
		t.Error("the verdict step is not given both ids")
	}
}

func TestOwnCheckJobsShape(t *testing.T) {
	t.Parallel()
	wf := gateWorkflow(t)
	for id, rights := range map[string][]string{
		"pending": {"permission-checks"},
		"verdict": {"permission-checks", "permission-pull-requests"},
	} {
		job, ok := wf.Jobs[id]
		if !ok {
			t.Fatalf("no %s job", id)
		}
		want := "${{ " + ownSwitchedOn + " }}"
		if id == "verdict" {
			want = "${{ always() && " + ownSwitchedOn + " }}"
		}
		// Inert without the variable, and never on an event whose workflow
		// definition a branch supplies.
		if job.If != want {
			t.Errorf("%s: if %q, want %q", id, job.If, want)
		}
		if job.Environment != ownEnvironment {
			t.Errorf("%s: environment %q", id, job.Environment)
		}
		if job.Permissions == nil || len(job.Permissions) != 0 {
			t.Errorf("%s: the workflow token must have no rights: %v", id, job.Permissions)
		}
		if len(job.Steps) == 0 || !strings.HasPrefix(job.Steps[0].Uses, "actions/create-github-app-token@bcd2ba49218906704ab6c1aa796996da409d3eb1") {
			t.Fatalf("%s: the first step must be the pinned token action", id)
		}
		var got []string
		for k, v := range job.Steps[0].With {
			switch {
			case k == "app-id" && v == "${{ vars.KNOWLEDGE_CHECK_APP_ID }}":
			case k == "private-key" && v == "${{ secrets."+ownKeySecret+" }}":
			case strings.HasPrefix(k, "permission-") && v == "write":
				got = append(got, k)
			default:
				t.Errorf("%s: unexpected token input %s: %v", id, k, v)
			}
		}
		sort.Strings(got)
		if !reflect.DeepEqual(got, rights) {
			t.Errorf("%s: token rights %v, want %v", id, got, rights)
		}
		for _, s := range job.Steps[1:] {
			if s.Uses != "" || strings.Contains(s.Run, "${{") || strings.Contains(s.Run, "prufyx-maintainer") || strings.Contains(s.Run, "git ") {
				t.Errorf("%s: step %s runs an action, code of a tree or an inline expression", id, s.Name)
			}
			if s.Env["GH_TOKEN"] != "${{ steps.token.outputs.token }}" {
				t.Errorf("%s: step %s does not write as the App", id, s.Name)
			}
		}
	}
	// The gate never waits for a job that uses the environment: a skipped
	// required check counts as success.
	if wf.Jobs["gate"].Needs != nil || wf.Jobs["gate"].If != "" {
		t.Errorf("the gate job needs %v, if %q", wf.Jobs["gate"].Needs, wf.Jobs["gate"].If)
	}
	if got := fmt.Sprint(wf.Jobs["verdict"].Needs); got != "[gate pending]" {
		t.Errorf("verdict needs %s: it must come after the gate and after the mark", got)
	}
	if !strings.Contains(wf.Jobs["announce"].If, "vars.KNOWLEDGE_CHECK_APP_ID == ''") {
		t.Errorf("the Actions announcement must stop once the App exists: %q", wf.Jobs["announce"].If)
	}
	outputs := wf.Jobs["gate"].Outputs
	if outputs["attempt"] != "${{ steps.verify.outputs.attempt }}" || !strings.Contains(workflowText(t), `echo "attempt=${GITHUB_RUN_ATTEMPT}" >> "${GITHUB_OUTPUT}"`) {
		t.Error("the gate must report the attempt that judged")
	}
}

// A change of the base branch is an "edited" event.
func TestGateRunsOnBaseChange(t *testing.T) {
	t.Parallel()
	prt, ok := gateWorkflow(t).On["pull_request_target"].(map[string]any)
	if !ok || !strings.Contains(fmt.Sprint(prt["types"]), " edited ") {
		t.Fatalf("pull_request_target types lack edited: %v", prt["types"])
	}
}

// runStep runs a script of the workflow with a gh that records its arguments.
func runStep(t *testing.T, script string, env ...string) (string, error) {
	t.Helper()
	bin := t.TempDir()
	log := filepath.Join(bin, "calls")
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte("#!/usr/bin/env bash\nprintf '%s\\n' \"$@\" >> \""+log+"\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "GITHUB_REPOSITORY=example/repo", "GITHUB_SERVER_URL=https://example.invalid", "GITHUB_RUN_ID=7"}, env...)
	out, err := cmd.CombinedOutput()
	calls, rerr := os.ReadFile(log)
	if rerr != nil && !os.IsNotExist(rerr) {
		t.Fatal(rerr)
	}
	if err != nil {
		err = fmt.Errorf("%w: %s", err, out)
	}
	return string(calls), err
}

func TestOwnCheckVerdictScript(t *testing.T) {
	t.Parallel()
	script := markedScript(t, "gate-verdict")
	good := map[string]string{"HEAD_SHA": testHeadSHA, "GATE_JOB": "success", "GATE_RESULT": "pass", "GATE_HEAD": testHeadSHA, "GATE_ATTEMPT": "2", "GITHUB_RUN_ATTEMPT": "2", "GATE_APP_ID": testOwnAppID, "CHECK_APP_ID": testOwnAppID}
	env := func(change map[string]string) []string {
		var out []string
		for k, v := range good {
			if c, ok := change[k]; ok {
				v = c
			}
			out = append(out, k+"="+v)
		}
		return out
	}
	check := func(name string, change map[string]string, conclusion string) {
		calls, err := runStep(t, script, env(change)...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, want := range []string{"repos/example/repo/check-runs", "name=" + ownCheckName, "head_sha=" + testHeadSHA, "status=completed", "conclusion=" + conclusion} {
			if !strings.Contains("\n"+calls, "\n"+want+"\n") {
				t.Errorf("%s: no %q in\n%s", name, want, calls)
			}
		}
	}
	check("the gate passed this head", nil, "success")
	for name, change := range map[string]map[string]string{
		"the gate failed":             {"GATE_JOB": "failure"},
		"the gate was cancelled":      {"GATE_JOB": "cancelled"},
		"the gate was skipped":        {"GATE_JOB": "skipped"},
		"the report says fail":        {"GATE_RESULT": "fail"},
		"no report":                   {"GATE_RESULT": "", "GATE_HEAD": "", "GATE_ATTEMPT": ""},
		"another head":                {"GATE_HEAD": testParentSHA},
		"a verdict of an old attempt": {"GATE_ATTEMPT": "1"},
		"no id when the gate ran":     {"GATE_APP_ID": ""},
		"another id in the gate":      {"GATE_APP_ID": "4243"},
		"the variable emptied since":  {"CHECK_APP_ID": ""},
		"no id on either side":        {"GATE_APP_ID": "", "CHECK_APP_ID": ""},
	} {
		check(name, change, "failure")
	}
	if calls, err := runStep(t, script, env(map[string]string{"HEAD_SHA": "main"})...); err == nil || calls != "" {
		t.Errorf("a head that is no commit id was written: %v %q", err, calls)
	}
}

// The mark of the pending job is not a conclusion.
func TestOwnCheckPendingScript(t *testing.T) {
	t.Parallel()
	job := gateWorkflow(t).Jobs["pending"]
	if len(job.Steps) == 0 {
		t.Fatal("no pending job")
	}
	calls, err := runStep(t, job.Steps[len(job.Steps)-1].Run, "HEAD_SHA="+testHeadSHA)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(calls, "name="+ownCheckName+"\n") || !strings.Contains(calls, "status=in_progress\n") || strings.Contains(calls, "conclusion=") {
		t.Fatalf("calls:\n%s", calls)
	}
}

// The App's announcement is posted by the same script as the Actions one.
func TestOwnCheckAnnouncementScript(t *testing.T) {
	t.Parallel()
	wf := gateWorkflow(t)
	strip := func(run string) string {
		var out []string
		for _, line := range strings.Split(run, "\n") {
			if !strings.HasPrefix(strings.TrimSpace(line), "# core-announce:") {
				out = append(out, line)
			}
		}
		return strings.Join(out, "\n")
	}
	steps := wf.Jobs["verdict"].Steps
	if len(wf.Jobs["announce"].Steps) == 0 || len(steps) == 0 {
		t.Fatal("no announce or verdict job")
	}
	old := wf.Jobs["announce"].Steps[0]
	own := steps[len(steps)-1]
	if strip(own.Run) != strip(old.Run) {
		t.Fatal("the two announcement scripts differ")
	}
	if old.Env["ANNOUNCER_LOGIN"] != announcerLogin || own.Env["ANNOUNCER_LOGIN"] != "${{ steps.token.outputs.app-slug }}[bot]" {
		t.Fatalf("announcer logins %q and %q", old.Env["ANNOUNCER_LOGIN"], own.Env["ANNOUNCER_LOGIN"])
	}
	// The App does not take an Actions comment of the same text for its own.
	body := collectorAnnouncement(t)
	stub := t.TempDir()
	stubJSON(t, stub, "comments", []map[string]any{{"id": 1, "user": map[string]any{"login": announcerLogin}, "body": body, "created_at": "a", "updated_at": "a"}})
	runScript(t, "set -euo pipefail\n"+own.Run, stub, "PR_NUMBER=42", "ANNOUNCEMENT="+base64.StdEncoding.EncodeToString([]byte(body)), "ANNOUNCER_LOGIN=own-check[bot]")
	if posted, err := os.ReadFile(filepath.Join(stub, "posted")); err != nil || string(posted) != body {
		t.Fatalf("not posted: %v %q", err, posted)
	}
}

const testOwnAppID = "4242"

func ownAnnouncement(f func(a *BotComment)) func(c *coreRun) {
	return func(c *coreRun) {
		a := &c.evidence.Comments[0]
		a.Login, a.AppID = "own-check[bot]", 4242
		if f != nil {
			f(a)
		}
	}
}

func TestBotCoreOwnAnnouncer(t *testing.T) {
	t.Parallel()
	named := func(id string) func(o *Options) { return func(o *Options) { o.AnnouncerAppID = id } }
	stood := "has stood for 12h"
	notID := "not the id of an own app"
	t.Run("the own App is taken", func(t *testing.T) {
		c := newCoreRun(t)
		ownAnnouncement(nil)(c)
		if check, _ := c.run(t, named(testOwnAppID)); !check.OK {
			t.Fatalf("refused: %s", check.Detail)
		}
	})
	runRefused(t, []refusedCase{
		{name: "the Actions app once an own app is named", want: stood, opts: named(testOwnAppID)},
		{name: "another app", want: stood, break_: ownAnnouncement(func(a *BotComment) { a.AppID = 4243 }), opts: named(testOwnAppID)},
		{name: "a person through the own app", want: stood, break_: ownAnnouncement(func(a *BotComment) { a.Login, a.UserType = obOwner, "User" }), opts: named(testOwnAppID)},
		{name: "a bot login without the suffix", want: stood, break_: ownAnnouncement(func(a *BotComment) { a.Login = "own-check" }), opts: named(testOwnAppID)},
		{name: "edited", want: stood, break_: ownAnnouncement(func(a *BotComment) { a.UpdatedAt = rfc(gateNow) }), opts: named(testOwnAppID)},
		{name: "an own app while none is named", want: stood, break_: ownAnnouncement(nil)},
		{name: "not a number", want: notID, break_: ownAnnouncement(nil), opts: named("own-check")},
		{name: "zero", want: notID, break_: ownAnnouncement(nil), opts: named("0")},
		{name: "negative", want: notID, break_: ownAnnouncement(nil), opts: named("-4242")},
		{name: "signed", want: notID, break_: ownAnnouncement(nil), opts: named("+4242")},
		{name: "padded", want: notID, break_: ownAnnouncement(nil), opts: named(" 4242")},
		{name: "too large", want: notID, break_: ownAnnouncement(nil), opts: named("99999999999999999999")},
		{name: "the Actions app named as own", want: notID, opts: named("15368")},
	})
}

func TestAnnouncerFlagReachesTheGate(t *testing.T) {
	t.Parallel()
	var b botRunFlags
	f := flag.NewFlagSet("t", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	b.register(f)
	if err := f.Parse([]string{"--announcer-app-id", testOwnAppID}); err != nil {
		t.Fatal(err)
	}
	var opts Options
	b.apply(&opts)
	if opts.AnnouncerAppID != testOwnAppID {
		t.Fatalf("announcer %q", opts.AnnouncerAppID)
	}
	if !strings.Contains(workflowText(t), "if [ -n \"${CHECK_APP_ID}\" ]; then\n            args+=(--announcer-app-id \"${CHECK_APP_ID}\")") ||
		gateWorkflow(t).Jobs["gate"].Env["CHECK_APP_ID"] != "${{ vars.KNOWLEDGE_CHECK_APP_ID }}" {
		t.Fatal("the workflow does not hand the app id to the gate")
	}
}
