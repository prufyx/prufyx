// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The nightly-only race packages and the alarm of the nightly run. The scripts
// of ci.yml are run here with fake commands, so these tests pin what the
// workflow does and not only what it says.

var (
	// ciShortRacePackages are raced by every kind of run.
	ciShortRacePackages = []string{
		"./internal/cncfcheck/", "./internal/constraintengine/", "./internal/knowledgeauto/",
		"./internal/maintainer/rulecheck/", "./internal/scanreport/",
	}
	// ciNightlyRacePackages are raced by the nightly and a manual run only.
	ciNightlyRacePackages = []string{"./internal/communityapp/", "./internal/knowledge/", "./internal/scanrun/"}
)

const (
	ciAlarmJob = "nightly-alarm"
	ciAlarmIf  = "always() && github.event_name == 'schedule'"
)

type ciAlarmStep struct {
	Uses            string            `yaml:"uses"`
	ID              string            `yaml:"id"`
	If              string            `yaml:"if"`
	Run             string            `yaml:"run"`
	Env             map[string]string `yaml:"env"`
	With            map[string]any    `yaml:"with"`
	ContinueOnError any               `yaml:"continue-on-error"`
}

type ciAlarmJobFile struct {
	If              string            `yaml:"if"`
	RunsOn          any               `yaml:"runs-on"`
	Needs           ciStringList      `yaml:"needs"`
	Permissions     map[string]string `yaml:"permissions"`
	ContinueOnError any               `yaml:"continue-on-error"`
	Steps           []ciAlarmStep     `yaml:"steps"`
}

type ciAlarmFile struct {
	On   map[string]any            `yaml:"on"`
	Jobs map[string]ciAlarmJobFile `yaml:"jobs"`
}

func readCI(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func ciStepRun(t *testing.T, text, job, envKey string) string {
	t.Helper()
	var wf ciAlarmFile
	if err := yaml.Unmarshal([]byte(text), &wf); err != nil {
		t.Fatal(err)
	}
	for _, st := range wf.Jobs[job].Steps {
		if _, ok := st.Env[envKey]; ok && st.Run != "" {
			return st.Run
		}
	}
	t.Fatalf("job %s has no step with env %s", job, envKey)
	return ""
}

func writeFakes(t *testing.T, dir string, fakes map[string]string) {
	t.Helper()
	for name, body := range fakes {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

// raceMatrixEntry is one entry of the matrix the race plan step writes.
type raceMatrixEntry struct {
	Package        string `json:"package"`
	TimeoutMinutes int    `json:"timeout_minutes"`
	GoTimeout      string `json:"go_timeout"`
	Shard          int    `json:"shard"`
	Shards         int    `json:"shards"`
}

// racePlanMatrix runs the race plan script of the given workflow text for one
// event and returns its matrix. The fake git reports a workflow change, which
// selects every package.
func racePlanMatrix(t *testing.T, text, event, mergeBase string) []raceMatrixEntry {
	t.Helper()
	dir := t.TempDir()
	writeFakes(t, dir, map[string]string{"git": "#!/bin/bash\necho .github/workflows/ci.yml\n", "go": "#!/bin/bash\nexit 9\n"})
	out := filepath.Join(dir, "out")
	cmd := exec.Command("bash", "-c", ciStepRun(t, text, "race-plan", "EVENT_NAME"))
	cmd.Dir = repoRoot
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "EVENT_NAME="+event, "MERGE_GROUP_BASE_SHA="+mergeBase, "GITHUB_OUTPUT="+out)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: race plan: %v\n%s", event, err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	line, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), "matrix=")
	if !ok {
		t.Fatalf("%s: no matrix output: %s", event, raw)
	}
	var matrix []raceMatrixEntry
	if err := json.Unmarshal([]byte(line), &matrix); err != nil {
		t.Fatal(err)
	}
	return matrix
}

// racePlan is racePlanMatrix with every package once, sorted: a package the
// plan spreads over shards has one entry per shard, and the selection is about
// packages.
func racePlan(t *testing.T, text, event, mergeBase string) []string {
	t.Helper()
	var names []string
	for _, m := range racePlanMatrix(t, text, event, mergeBase) {
		names = append(names, m.Package)
	}
	sort.Strings(names)
	var got []string
	for _, name := range names {
		if len(got) == 0 || got[len(got)-1] != name {
			got = append(got, name)
		}
	}
	return got
}

// ciRaceSelectionProblems returns every event whose race packages differ from
// what the event must race.
func ciRaceSelectionProblems(t *testing.T, text string) []string {
	t.Helper()
	full := append(append([]string{}, ciShortRacePackages...), ciNightlyRacePackages...)
	sort.Strings(full)
	short := strings.Join(ciShortRacePackages, " ")
	all := strings.Join(full, " ")
	var problems []string
	for _, c := range []struct{ event, base, want string }{
		{"pull_request", "", short},
		{"push", "", short},
		{"merge_group", strings.Repeat("a", 40), short},
		{"merge_group", "unreadable", short},
		{"schedule", "", all},
		{"workflow_dispatch", "", all},
		{"an_unknown_event", "", all},
	} {
		if got := strings.Join(racePlan(t, text, c.event, c.base), " "); got != c.want {
			problems = append(problems, fmt.Sprintf("%s %s: races %q, want %q", c.event, c.base, got, c.want))
		}
	}
	return problems
}

func TestCINightlyOnlyRacePackages(t *testing.T) {
	text := readCI(t)
	for _, p := range ciRaceSelectionProblems(t, text) {
		t.Error(p)
	}
	const list = `nightly_only="./internal/communityapp/ ./internal/knowledge/ ./internal/scanrun/"`
	broken := map[string]string{
		"no nightly-only list":        strings.Replace(text, list, `nightly_only=""`, 1),
		"communityapp back on a push": strings.Replace(text, list, `nightly_only="./internal/knowledge/ ./internal/scanrun/"`, 1),
		"a short package made nightly": strings.Replace(text, list,
			`nightly_only="./internal/communityapp/ ./internal/knowledge/ ./internal/scanrun/ ./internal/cncfcheck/"`, 1),
		"the nightly drops them too": strings.Replace(text, "pull_request|merge_group|push)", "pull_request|merge_group|push|schedule)", 1),
		"a package leaves the race":  strings.Replace(text, " ./internal/knowledge/ ./internal/maintainer/rulecheck/", " ./internal/maintainer/rulecheck/", 1),
	}
	for name, mutated := range broken {
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciRaceSelectionProblems(t, mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The packages the race plan spreads over shards, and the budget of every
// raced package, as they were before the shards.

// raceShards is one package the race plan spreads over shards.
type raceShards struct {
	path   string
	shards int
}

var ciRaceShards = []raceShards{
	{"./internal/cncfcheck/", 4},
	{"./internal/communityapp/", 2},
	{"./internal/knowledge/", 2},
	{"./internal/scanrun/", 2},
}

// raceBudget is the budget of one raced package: the minutes of the job and
// the go test timeout.
type raceBudget struct {
	path      string
	minutes   int
	goTimeout string
}

var ciRaceBudgets = []raceBudget{
	{"./internal/cncfcheck/", 80, "70m"},
	{"./internal/communityapp/", 90, "85m"},
	{"./internal/constraintengine/", 50, "40m"},
	{"./internal/knowledge/", 80, "70m"},
	{"./internal/knowledgeauto/", 50, "40m"},
	{"./internal/maintainer/rulecheck/", 50, "40m"},
	{"./internal/scanreport/", 50, "40m"},
	{"./internal/scanrun/", 80, "70m"},
}

func raceShardsOf(path string) (int, bool) {
	for _, s := range ciRaceShards {
		if s.path == path {
			return s.shards, true
		}
	}
	return 0, false
}

func raceBudgetOf(path string) (raceBudget, bool) {
	for _, b := range ciRaceBudgets {
		if b.path == path {
			return b, true
		}
	}
	return raceBudget{}, false
}

// ciRaceShardProblems returns every way the race plan leaves a test without a
// job or changes the budget of a package. The schedule event selects every
// package: a package of the shard list gets exactly one entry per shard with
// the budget it had, every other package one entry without a shard and with
// its budget.
func ciRaceShardProblems(t *testing.T, text string) []string {
	t.Helper()
	var problems []string
	seen := map[string]map[int]bool{}
	for _, e := range racePlanMatrix(t, text, "schedule", "") {
		if seen[e.Package] == nil {
			seen[e.Package] = map[int]bool{}
		}
		seen[e.Package][e.Shard] = true
		if shards, ok := raceShardsOf(e.Package); ok {
			if e.Shards != shards || e.Shard < 1 || e.Shard > shards {
				problems = append(problems, fmt.Sprintf("%s: shard %d of %d, want 1..%d", e.Package, e.Shard, e.Shards, shards))
			}
		} else if e.Shard != 0 || e.Shards != 0 {
			problems = append(problems, fmt.Sprintf("%s: shard %d of %d, want one entry without a shard", e.Package, e.Shard, e.Shards))
		}
		if want, ok := raceBudgetOf(e.Package); ok {
			if e.TimeoutMinutes != want.minutes || e.GoTimeout != want.goTimeout {
				problems = append(problems, fmt.Sprintf("%s: %d minutes and %s, want %d and %s", e.Package, e.TimeoutMinutes, e.GoTimeout, want.minutes, want.goTimeout))
			}
		} else {
			problems = append(problems, e.Package+" has no known budget")
		}
	}
	for _, s := range ciRaceShards {
		if got := seen[s.path]; len(got) != s.shards {
			problems = append(problems, fmt.Sprintf("%s: %d entries, want %d", s.path, len(got), s.shards))
		} else {
			for i := 1; i <= s.shards; i++ {
				if !got[i] {
					problems = append(problems, fmt.Sprintf("%s: no entry for shard %d", s.path, i))
				}
			}
		}
	}
	for _, b := range ciRaceBudgets {
		if _, sharded := raceShardsOf(b.path); sharded {
			continue
		}
		if got := seen[b.path]; len(got) != 1 || !got[0] {
			problems = append(problems, fmt.Sprintf("%s: %d entries, want one without a shard", b.path, len(got)))
		}
	}
	return problems
}

// TestCIRaceShardsAreComplete: the race plan gives the packages too slow under
// -race for one job one entry per shard (by the shard script every test of the
// package is in exactly one shard), each with the budget the package had;
// every other package keeps one entry and its budget. Nothing is raised.
func TestCIRaceShardsAreComplete(t *testing.T) {
	text := readCI(t)
	for _, p := range ciRaceShardProblems(t, text) {
		t.Error(p)
	}
	broken := []struct{ name, text string }{
		{"cncfcheck in one shard", strings.Replace(text, "./internal/cncfcheck/) echo 4 ;;", "./internal/cncfcheck/) echo 1 ;;", 1)},
		{"a package in three shards", strings.Replace(text, "scanrun/) echo 2 ;;", "scanrun/) echo 3 ;;", 1)},
		{"a short package sharded", strings.Replace(text, "*) echo 1 ;;", "./internal/scanreport/) echo 2 ;;\n              *) echo 1 ;;", 1)},
		{"the last shard dropped", strings.Replace(text, "range(1; $n + 1)", "range(1; $n)", 1)},
		{"a sharded budget changed", strings.Replace(text, `go_timeout="70m"`, `go_timeout="60m"`, 1)},
		{"a short budget changed", strings.Replace(text, `go_timeout="40m"`, `go_timeout="30m"`, 1)},
		{"the minutes of a package lowered", strings.Replace(text, "minutes=90", "minutes=80", 1)},
	}
	for _, b := range broken {
		if b.text == text {
			t.Errorf("%s: the mutation changed nothing", b.name)
			continue
		}
		if len(ciRaceShardProblems(t, b.text)) == 0 {
			t.Errorf("%s: accepted", b.name)
		}
	}
}

// ciAlarmProblems returns every way the text lets a red nightly run go
// unreported.
func ciAlarmProblems(text string) []string {
	var wf ciAlarmFile
	if err := yaml.Unmarshal([]byte(text), &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	job, ok := wf.Jobs[ciAlarmJob]
	if !ok {
		return []string{"no " + ciAlarmJob + " job"}
	}
	var problems []string
	if _, ok := wf.On["schedule"]; !ok {
		problems = append(problems, "no schedule trigger")
	}
	if job.If != ciAlarmIf {
		problems = append(problems, "the alarm must run with if: "+ciAlarmIf)
	}
	if runs, _ := job.RunsOn.(string); runs != ciHosted {
		problems = append(problems, "the alarm must run on the hosted runner")
	}
	if len(job.Permissions) != 3 || job.Permissions["actions"] != "read" || job.Permissions["contents"] != "read" || job.Permissions["issues"] != "write" {
		problems = append(problems, "the alarm permissions must be exactly actions: read, contents: read, issues: write")
	}
	needs := map[string]bool{}
	for _, n := range job.Needs {
		needs[n] = true
	}
	for id, other := range wf.Jobs {
		if id == ciAlarmJob || id == ciWatchdog {
			continue
		}
		if !needs[id] {
			problems = append(problems, "the alarm does not need job "+id)
		}
		if ciSoftFail(other.ContinueOnError) {
			problems = append(problems, "job "+id+" sets continue-on-error, so the alarm cannot see it fail")
		}
		for _, st := range other.Steps {
			if ciSoftFail(st.ContinueOnError) {
				problems = append(problems, "job "+id+" has a continue-on-error step")
			}
		}
	}
	if ciSoftFail(job.ContinueOnError) {
		problems = append(problems, "the alarm sets continue-on-error")
	}
	history, report := false, false
	for _, st := range job.Steps {
		if strings.HasPrefix(st.Uses, "actions/checkout@") && st.With["fetch-depth"] == 0 {
			history = true
		}
		if st.Env["NEEDS"] == "${{ toJSON(needs) }}" && st.Run != "" && st.If == "always()" && !ciSoftFail(st.ContinueOnError) {
			report = true
		}
	}
	if !history {
		problems = append(problems, "the alarm needs the full history")
	}
	if !report {
		problems = append(problems, "the alarm has no report step that always runs")
	}
	return problems
}

func TestCINightlyAlarmIsPinned(t *testing.T) {
	text := readCI(t)
	for _, p := range ciAlarmProblems(text) {
		t.Error(p)
	}
	broken := map[string]string{
		"alarm removed":                 strings.Replace(text, "  nightly-alarm:\n", "  nightly-alarm-x:\n", 1),
		"race not needed":               strings.Replace(text, "race-plan, race, race-knowledgegate,", "race-plan, race-knowledgegate,", 1),
		"gate race not needed":          strings.Replace(text, "race, race-knowledgegate, staticcheck", "race, staticcheck", 1),
		"only on success":               strings.Replace(text, "    if: "+ciAlarmIf+"\n", "    if: github.event_name == 'schedule'\n", 1),
		"never on the schedule":         strings.Replace(text, "    if: "+ciAlarmIf+"\n", "    if: always() && github.event_name == 'push'\n", 1),
		"cannot write the issue":        strings.Replace(text, "      issues: write\n", "", 1),
		"shallow history":               strings.Replace(text, "          # The commits since the last green run are read from the history.\n          fetch-depth: 0\n", "", 1),
		"report skipped after an error": strings.Replace(text, "      - name: Report the nightly result\n        if: always()\n", "      - name: Report the nightly result\n", 1),
		"race made advisory":            strings.Replace(text, "    needs: race-plan\n", "    needs: race-plan\n    continue-on-error: true\n", 1),
	}
	for name, mutated := range broken {
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciAlarmProblems(mutated)) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

type alarmCase struct {
	needs  string
	green  string // commit the fake API names as the last green run
	apiErr bool
	open   string // number of the open alarm issue
	fail   string // gh issue subcommands that fail
}

type alarmRun struct {
	err   error
	calls string // one gh issue write per line
	body  string
	out   string
}

// runAlarm runs the alarm script in a repository with the given history.
func runAlarm(t *testing.T, repo, head string, c alarmCase) alarmRun {
	t.Helper()
	for _, tool := range []string{"bash", "git", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Fatalf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	// The fake applies the --jq program of the script to the payload, as gh does.
	writeFakes(t, dir, map[string]string{"gh": `#!/bin/bash
jqprog() { while [ $# -gt 0 ]; do [ "$1" = --jq ] && { printf '%s' "$2"; return; }; shift; done; }
case "$1 ${2:-}" in
  "api "*)
    [ -z "${API_ERR}" ] || exit 1
    cat "$FAKE/runs.json" | jq -r "$(jqprog "$@")" ;;
  "issue list")
    case " ${FAIL} " in *" list "*) exit 1 ;; esac
    cat "$FAKE/issues.json" | jq -r "$(jqprog "$@")" ;;
  "issue "*)
    echo "$2 ${3:-}" >> "$FAKE/calls"
    case " ${FAIL} " in *" $2 "*) exit 1 ;; esac ;;
  *) exit 9 ;;
esac
`})
	runs := `{"workflow_runs":[]}`
	if c.green != "" {
		// An older green run listed first: the newest is chosen by its time.
		runs = `{"workflow_runs":[{"conclusion":"success","event":"schedule","head_branch":"main","head_sha":"` + strings.Repeat("0", 40) + `","created_at":"2026-01-01T00:00:00Z"},` +
			`{"conclusion":"success","event":"schedule","head_branch":"main","head_sha":"` + c.green + `","created_at":"2026-02-01T00:00:00Z"}]}`
	}
	issues := `[]`
	if c.open != "" {
		issues = `[{"number":` + c.open + `,"title":"Nightly CI run on main is red"}]`
	}
	for name, body := range map[string]string{"runs.json": runs, "issues.json": issues} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	apiErr := ""
	if c.apiErr {
		apiErr = "1"
	}
	cmd := exec.Command("bash", "-c", ciStepRun(t, readCI(t), ciAlarmJob, "NEEDS"))
	cmd.Dir = repo
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "FAKE="+dir, "API_ERR="+apiErr, "FAIL="+c.fail,
		"NEEDS="+c.needs, "RUN_SHA="+head, "RUN_URL=https://example.invalid/run/1", "GH_REPO=o/r",
		"RUNNER_TEMP="+dir, "GITHUB_STEP_SUMMARY="+filepath.Join(dir, "summary"))
	out, err := cmd.CombinedOutput()
	read := func(name string) string {
		b, rerr := os.ReadFile(filepath.Join(dir, name))
		if rerr != nil && !os.IsNotExist(rerr) {
			t.Fatal(rerr)
		}
		return string(b)
	}
	return alarmRun{err: err, calls: read("calls"), body: read("nightly-alarm.md"), out: string(out)}
}

func TestCINightlyAlarmScript(t *testing.T) {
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
	commit := func(subject string) string {
		git("commit", "-q", "--allow-empty", "-m", subject)
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "-b", "main")
	old := commit("before the green run")
	green := commit("the green run")
	commit("first change @someone ```")
	head := commit("second change")
	git("checkout", "-q", "-b", "side", old)
	side := commit("not on main")
	git("checkout", "-q", "main")

	const (
		ok      = `{"race":{"result":"success"},"lint-build":{"result":"success"}}`
		red     = `{"race":{"result":"failure"},"lint-build":{"result":"success"}}`
		unfound = "The last green nightly run cannot be found"
	)

	// Green: nothing is written, or the open issue is closed.
	if r := runAlarm(t, repo, head, alarmCase{needs: ok, green: green}); r.err != nil || r.calls != "" {
		t.Errorf("green: err=%v calls=%q\n%s", r.err, r.calls, r.out)
	}
	if r := runAlarm(t, repo, head, alarmCase{needs: ok, green: green, open: "7"}); r.err != nil || r.calls != "close 7\n" {
		t.Errorf("green with an open issue: err=%v calls=%q\n%s", r.err, r.calls, r.out)
	}
	if r := runAlarm(t, repo, head, alarmCase{needs: ok, green: green, open: "7", fail: "list"}); r.err == nil || r.calls != "" {
		t.Errorf("green, unreadable issues: err=%v calls=%q", r.err, r.calls)
	}

	// Red: the jobs and the commits since the last green run.
	r := runAlarm(t, repo, head, alarmCase{needs: red, green: green})
	if r.err != nil || r.calls != "create --title\n" {
		t.Errorf("red: err=%v calls=%q\n%s", r.err, r.calls, r.out)
	}
	for _, want := range []string{
		"    race: failure\n", "2 of 2:", "    " + head[:7], " second change\n", " first change @someone ```\n", "https://example.invalid/run/1",
	} {
		if !strings.Contains(r.body, want) {
			t.Errorf("red: the body lacks %q\n%s", want, r.body)
		}
	}
	for _, not := range []string{"the green run", "before the green run", "lint-build", unfound} {
		if strings.Contains(r.body, not) {
			t.Errorf("red: the body has %q\n%s", not, r.body)
		}
	}

	// Every result that is not a clean set of successes alarms and closes nothing.
	for name, needs := range map[string]string{
		"skipped":   `{"race":{"result":"skipped"}}`,
		"cancelled": `{"race":{"result":"cancelled"}}`,
		"no job":    `{}`,
		"no result": `{"race":{}}`,
		"empty":     ``,
		"not json":  `not json`,
		"two texts": ok + ok,
		"a list":    `[{"result":"success"}]`,
	} {
		if r := runAlarm(t, repo, head, alarmCase{needs: needs, green: green, open: "7"}); r.err != nil || r.calls != "comment 7\n" {
			t.Errorf("%s: err=%v calls=%q\n%s", name, r.err, r.calls, r.out)
		}
	}

	// The last green run cannot be found: the alarm still goes out and says so.
	for name, c := range map[string]alarmCase{
		"the API fails":          {needs: red, apiErr: true},
		"no green run":           {needs: red},
		"an unknown commit":      {needs: red, green: strings.Repeat("f", 40)},
		"not an ancestor":        {needs: red, green: side},
		"not a commit id at all": {needs: red, green: "main"},
	} {
		r := runAlarm(t, repo, head, c)
		if r.err != nil || r.calls != "create --title\n" || !strings.Contains(r.body, unfound) {
			t.Errorf("%s: err=%v calls=%q\n%s\n%s", name, r.err, r.calls, r.body, r.out)
		}
	}
	// Outside a repository (the checkout failed) it still alarms.
	if r := runAlarm(t, t.TempDir(), head, alarmCase{needs: red, green: green}); r.err != nil || r.calls != "create --title\n" || !strings.Contains(r.body, unfound) {
		t.Errorf("no repository: err=%v calls=%q\n%s", r.err, r.calls, r.out)
	}
	if r := runAlarm(t, repo, head, alarmCase{needs: red, green: head}); !strings.Contains(r.body, "No commit since the last green nightly run") {
		t.Errorf("same commit: %s", r.body)
	}

	// A failing comment or issue list opens a new issue; a failing create fails the job.
	if r := runAlarm(t, repo, head, alarmCase{needs: red, green: green, open: "7", fail: "comment"}); r.err != nil || r.calls != "comment 7\ncreate --title\n" {
		t.Errorf("comment fails: err=%v calls=%q", r.err, r.calls)
	}
	if r := runAlarm(t, repo, head, alarmCase{needs: red, green: green, open: "7", fail: "list"}); r.err != nil || r.calls != "create --title\n" {
		t.Errorf("list fails: err=%v calls=%q", r.err, r.calls)
	}
	if r := runAlarm(t, repo, head, alarmCase{needs: red, green: green, fail: "create"}); r.err == nil {
		t.Errorf("create fails: the job passed\n%s", r.out)
	}

	// The list is bounded.
	for i := 0; i < 60; i++ {
		head = commit(fmt.Sprintf("change %02d %s", i, strings.Repeat("x", 300)))
	}
	r = runAlarm(t, repo, head, alarmCase{needs: red, green: green})
	if !strings.Contains(r.body, "50 of 62:") || strings.Count(r.body, " change ") != 50 || strings.Contains(r.body, "change 09 ") {
		t.Errorf("bounded list:\n%s", r.body)
	}
	for _, line := range strings.Split(r.body, "\n") {
		if len(line) > 164 {
			t.Errorf("line of %d bytes", len(line))
		}
	}
}
