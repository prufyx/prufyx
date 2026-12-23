// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The check for a nightly run that did not happen (nightly-watch.yml) and the
// split of the race detector over the knowledgegate package.

func readWorkflow(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

type ciWatchFile struct {
	On   map[string]any            `yaml:"on"`
	Jobs map[string]ciAlarmJobFile `yaml:"jobs"`
}

// ciWatchProblems returns every way the text lets a missing nightly run go
// unreported, or lets the check run where it must not.
func ciWatchProblems(text string) []string {
	var wf ciWatchFile
	if err := yaml.Unmarshal([]byte(text), &wf); err != nil {
		return []string{"nightly-watch.yml does not parse: " + err.Error()}
	}
	var problems []string
	push, _ := wf.On["push"].(map[string]any)
	if fmt.Sprint(push["branches"]) != "[main]" || len(push) != 1 {
		problems = append(problems, "it must run on every push to main, with no path filter")
	}
	if _, ok := wf.On["schedule"]; !ok {
		problems = append(problems, "it must run on its own schedule too")
	}
	if len(wf.On) != 2 {
		problems = append(problems, "it must run on push and schedule only: never on a pull request, a queue group or a manual run")
	}
	job, ok := wf.Jobs["watch"]
	if !ok || len(wf.Jobs) != 1 {
		return append(problems, "there must be exactly the job watch")
	}
	if job.If != "github.ref == 'refs/heads/main'" {
		problems = append(problems, "the job must run for main only")
	}
	if len(job.Needs) != 0 || ciSoftFail(job.ContinueOnError) {
		problems = append(problems, "the job must not wait for another job or continue on error")
	}
	if len(job.Permissions) != 3 || job.Permissions["actions"] != "read" || job.Permissions["contents"] != "read" || job.Permissions["issues"] != "write" {
		problems = append(problems, "the permissions must be exactly actions: read, contents: read, issues: write")
	}
	report := false
	for _, st := range job.Steps {
		if _, ok := st.Env["RUN_SHA"]; ok && st.Run != "" && st.If == "always()" && !ciSoftFail(st.ContinueOnError) {
			report = true
		}
	}
	if !report {
		problems = append(problems, "there is no check step that always runs")
	}
	return problems
}

func TestCINightlyWatchIsPinned(t *testing.T) {
	text := readWorkflow(t, "nightly-watch.yml")
	for _, p := range ciWatchProblems(text) {
		t.Error(p)
	}
	broken := map[string]string{
		"no push":          strings.Replace(text, "  push:\n    branches: [main]\n", "", 1),
		"push filtered":    strings.Replace(text, "    branches: [main]\n", "    branches: [main]\n    paths: [cli/**]\n", 1),
		"no schedule":      strings.Replace(text, "  schedule:\n    - cron: '41 7,19 * * *'\n", "", 1),
		"on pull requests": strings.Replace(text, "on:\n", "on:\n  pull_request:\n", 1),
		"manual run":       strings.Replace(text, "on:\n", "on:\n  workflow_dispatch:\n", 1),
		"any ref":          strings.Replace(text, "    if: github.ref == 'refs/heads/main'\n", "", 1),
		"cannot write":     strings.Replace(text, "      issues: write\n", "", 1),
		"skipped on error": strings.Replace(text, "        if: always()\n", "", 1),
	}
	for name, mutated := range broken {
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciWatchProblems(mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	// Both writers use one tracking issue.
	const title = `title="Nightly CI run on main is red"`
	if !strings.Contains(text, title) || !strings.Contains(readCI(t), title) {
		t.Error("the watch and the nightly alarm do not name the same issue")
	}
}

// runWatch runs the check script against a fake gh. runs is the answer to the
// list of completed runs; an empty string makes that call fail. green is the
// commit of the last green run, or empty when there is none.
func runWatch(t *testing.T, repo, head, green, runs, open, fail string) alarmRun {
	t.Helper()
	for _, tool := range []string{"bash", "git", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	writeFakes(t, dir, map[string]string{"gh": `#!/bin/bash
jqprog() { while [ $# -gt 0 ]; do [ "$1" = --jq ] && { printf '%s' "$2"; return; }; shift; done; }
case "$1 ${2:-}" in
  "api "*"status=completed"*)
    [ -e "$FAKE/runs.json" ] || exit 1
    cat "$FAKE/runs.json" ;;
  "api "*"status=success"*)
    cat "$FAKE/green.json" | jq -r "$(jqprog "$@")" ;;
  "issue list")
    case " ${FAIL} " in *" list "*) exit 1 ;; esac
    cat "$FAKE/issues.json" | jq -r "$(jqprog "$@")" ;;
  "issue "*)
    echo "$2 ${3:-}" >> "$FAKE/calls"
    case " ${FAIL} " in *" $2 "*) exit 1 ;; esac ;;
  *) exit 9 ;;
esac
`})
	issues := `[]`
	if open != "" {
		issues = `[{"number":` + open + `,"title":"Nightly CI run on main is red"}]`
	}
	files := map[string]string{"issues.json": issues, "green.json": `{"workflow_runs":[]}`}
	if green != "" {
		files["green.json"] = `{"workflow_runs":[{"conclusion":"success","event":"schedule","head_branch":"main","head_sha":"` + green + `","created_at":"2026-01-01T00:00:00Z"}]}`
	}
	if runs != "" {
		files["runs.json"] = runs
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", ciStepRun(t, readWorkflow(t, "nightly-watch.yml"), "watch", "RUN_SHA"))
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "FAKE="+dir, "FAIL="+fail, "RUN_SHA="+head,
		"RUN_URL=https://example.invalid/run/2", "GH_REPO=o/r", "RUNNER_TEMP="+dir, "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
	out, err := cmd.CombinedOutput()
	read := func(name string) string {
		b, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil && !os.IsNotExist(rerr) {
			t.Fatal(rerr)
		}
		return string(b)
	}
	return alarmRun{err: err, calls: read("calls"), body: read("nightly-watch.md"), out: string(out)}
}

func watchRuns(entries ...string) string {
	return `{"workflow_runs":[` + strings.Join(entries, ",") + `]}`
}

func watchRun(status, conclusion, event, branch string, age time.Duration) string {
	return fmt.Sprintf(`{"status":%q,"conclusion":%q,"event":%q,"head_branch":%q,"created_at":%q}`,
		status, conclusion, event, branch, time.Now().Add(-age).UTC().Format("2006-01-02T15:04:05Z"))
}

func TestCINightlyWatchScript(t *testing.T) {
	repo := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = repo
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
			"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid", "GIT_CONFIG_GLOBAL=/dev/null")
		b, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, b)
		}
		return strings.TrimSpace(string(b))
	}
	git("init", "-q", "-b", "main")
	git("commit", "-q", "--allow-empty", "-m", "the green run")
	green := git("rev-parse", "HEAD")
	git("commit", "-q", "--allow-empty", "-m", "a later change")
	head := git("rev-parse", "HEAD")

	ran := func(conclusion string, age time.Duration) string {
		return watchRun("completed", conclusion, "schedule", "main", age)
	}
	// A recent run that reached a result: nothing is written, red or green (a
	// red run is reported by the alarm inside it).
	for name, runs := range map[string]string{
		"green":                    watchRuns(ran("success", time.Hour)),
		"red":                      watchRuns(ran("failure", 35*time.Hour)),
		"recent one listed second": watchRuns(ran("success", 90*time.Hour), ran("success", 2*time.Hour)),
	} {
		if r := runWatch(t, repo, head, green, runs, "7", ""); r.err != nil || r.calls != "" {
			t.Errorf("%s: err=%v calls=%q\n%s", name, r.err, r.calls, r.out)
		}
	}

	const old = "hours ago (limit 36)"
	const none = "No nightly run on main that ran to a result was found."
	const unread = "The nightly runs on main cannot be read."
	for name, c := range map[string]struct{ runs, want string }{
		"older than the limit":      {watchRuns(ran("success", 37*time.Hour)), "37 " + old},
		"cancelled since":           {watchRuns(ran("cancelled", time.Hour), ran("success", 50*time.Hour)), "50 " + old},
		"skipped since":             {watchRuns(ran("skipped", time.Hour), ran("failure", 50*time.Hour)), "50 " + old},
		"stuck since":               {watchRuns(watchRun("in_progress", "", "schedule", "main", time.Hour), ran("success", 50*time.Hour)), "50 " + old},
		"only a manual run since":   {watchRuns(watchRun("completed", "success", "workflow_dispatch", "main", time.Hour), ran("success", 50*time.Hour)), "50 " + old},
		"only another branch since": {watchRuns(watchRun("completed", "success", "schedule", "side", time.Hour), ran("success", 50*time.Hour)), "50 " + old},
		"a start in the future":     {watchRuns(ran("success", -2*time.Hour)), old},
		"no run at all":             {watchRuns(), none},
		"only cancelled runs":       {watchRuns(ran("cancelled", time.Hour)), none},
		"the call fails":            {"", unread},
		"not json":                  {"<html>", unread},
		"an empty answer":           {" ", unread},
		"an error object":           {`{"message":"Server Error"}`, unread},
		"two answers":               {watchRuns(ran("success", time.Hour)) + watchRuns(ran("success", time.Hour)), unread},
		"a bad time":                {`{"workflow_runs":[{"status":"completed","conclusion":"success","event":"schedule","head_branch":"main","created_at":"yesterday"}]}`, unread},
	} {
		r := runWatch(t, repo, head, green, c.runs, "", "")
		if r.err != nil || r.calls != "create --title\n" || !strings.Contains(r.body, c.want) {
			t.Errorf("%s: err=%v calls=%q, want %q\n%s\n%s", name, r.err, r.calls, c.want, r.body, r.out)
			continue
		}
		if !strings.Contains(r.body, "1 of 1:") || !strings.Contains(r.body, " a later change") {
			t.Errorf("%s: the commits since the last green run are missing\n%s", name, r.body)
		}
	}

	stale := watchRuns(ran("success", 40*time.Hour))
	if r := runWatch(t, repo, head, "", stale, "", ""); !strings.Contains(r.body, "The last green nightly run cannot be found") || r.calls != "create --title\n" {
		t.Errorf("no green run: calls=%q\n%s", r.calls, r.body)
	}
	for name, c := range map[string]struct {
		open, fail, calls string
		ok                bool
	}{
		"open issue":    {"7", "", "comment 7\n", true},
		"comment fails": {"7", "comment", "comment 7\ncreate --title\n", true},
		"list fails":    {"7", "list", "create --title\n", true},
		"create fails":  {"", "create", "create --title\n", false},
	} {
		r := runWatch(t, repo, head, green, stale, c.open, c.fail)
		if (r.err == nil) != c.ok || r.calls != c.calls {
			t.Errorf("%s: err=%v calls=%q\n%s", name, r.err, r.calls, r.out)
		}
	}
}

// The race detector needs far longer than the plain tests of knowledgegate, so
// the nightly spreads it over many jobs. Fewer shards would put a job back
// near its go test timeout.
const ciRaceGateShards = 24

func ciRaceGateProblems(text string) []string {
	var wf ciWorkflowFile
	if err := yaml.Unmarshal([]byte(text), &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	job, ok := wf.Jobs["race-knowledgegate"]
	if !ok {
		return []string{"no race-knowledgegate job"}
	}
	var problems []string
	if job.If != "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'" {
		problems = append(problems, "the knowledgegate race must run in the nightly and in a manual run")
	}
	if n, err := strconv.Atoi(job.Env["SHARDS"]); err != nil || n < ciRaceGateShards {
		problems = append(problems, "the knowledgegate race needs at least "+strconv.Itoa(ciRaceGateShards)+" shards")
	}
	raced := false
	for _, st := range job.Steps {
		if strings.Contains(st.Run, "./internal/maintainer/knowledgegate/ -- -race -timeout 90m") && st.Env["CGO_ENABLED"] == "1" {
			raced = true
		}
	}
	if !raced {
		problems = append(problems, "no step races the knowledgegate package with -timeout 90m")
	}
	return problems
}

func TestCIRaceGateShards(t *testing.T) {
	text := readCI(t)
	for _, p := range ciRaceGateProblems(text) {
		t.Error(p)
	}
	broken := map[string]string{
		"fewer shards": strings.Replace(text, `SHARDS: "24"`, `SHARDS: "4"`, 1),
		"no race":      strings.Replace(text, "-- -race -timeout 90m", "-- -timeout 90m", 1),
		"60 minutes":   strings.Replace(text, "-- -race -timeout 90m", "-- -race -timeout 60m", 1),
		"nightly off":  strings.Replace(text, "    if: github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'\n", "    if: github.event_name == 'workflow_dispatch'\n", 1),
	}
	for name, mutated := range broken {
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciRaceGateProblems(mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}
