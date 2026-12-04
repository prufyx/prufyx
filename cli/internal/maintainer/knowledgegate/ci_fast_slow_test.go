// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The fast/slow split of ci.yml and the choice of runner. These tests read
// the workflow text; they fail closed on a workflow they cannot parse.

const (
	ciSlowIf = "github.event_name != 'pull_request' || vars.CI_FAST_PR != 'true'"
	// ciRunsOn is the only runs-on a job that may move off the hosted
	// runner carries: self-hosted labels only for a pull request from this
	// repository. Every other event stays hosted, so no self-hosted job can
	// write a cache in the scope of the default branch.
	ciRunsOn = "${{ github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && fromJSON(vars.CI_RUNNER_LABELS || '\"ubuntu-24.04\"') || 'ubuntu-24.04' }}"
	ciHosted = "ubuntu-24.04"
	// ciWatchdog is the hosted job that ends a run stuck behind an offline
	// self-hosted runner.
	ciWatchdog = "runner-watchdog"
)

// ciMovable are the only jobs allowed to read CI_RUNNER_LABELS.
var ciMovable = map[string]bool{
	"test-core": true, "staticcheck": true, "govulncheck": true,
}

// ciStaticcheckBin is where the job installs staticcheck and calls it from: a
// self-hosted runner may be non-root with read-only system directories.
const ciStaticcheckBin = `"$RUNNER_TEMP/bin/staticcheck"`

// ciSlowJobs are the suites kept off the required pull request run.
var ciSlowJobs = []string{"test-synthetic-a", "test-synthetic-b", "test-synthetic-knowledgegate"}

type ciSplitJob struct {
	Name        string `yaml:"name"`
	If          string `yaml:"if"`
	RunsOn      any    `yaml:"runs-on"`
	Needs       any    `yaml:"needs"`
	Environment any    `yaml:"environment"`
	Permissions any    `yaml:"permissions"`
	Steps       []struct {
		Run string            `yaml:"run"`
		Env map[string]string `yaml:"env"`
	} `yaml:"steps"`
}

type ciSplitFile struct {
	On          map[string]any        `yaml:"on"`
	Permissions map[string]string     `yaml:"permissions"`
	Jobs        map[string]ciSplitJob `yaml:"jobs"`
}

func ciSplitProblems(raw []byte) []string {
	var wf ciSplitFile
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	var problems []string
	if len(wf.Permissions) != 1 || wf.Permissions["contents"] != "read" {
		problems = append(problems, "workflow permissions must be exactly contents: read")
	}
	slow := map[string]bool{}
	for _, id := range ciSlowJobs {
		slow[id] = true
	}
	var ids []string
	for id := range wf.Jobs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		job := wf.Jobs[id]
		runs, _ := job.RunsOn.(string)
		text, _ := yaml.Marshal(job)
		switch {
		case ciMovable[id]:
			if runs != ciRunsOn {
				problems = append(problems, "job "+id+" must use exactly the guarded CI_RUNNER_LABELS runs-on")
			}
			// A job that may run on a self-hosted runner never reaches a
			// secret, an environment, an OIDC token or a write permission.
			if secretRef.MatchString(string(text)) || job.Environment != nil || strings.Contains(string(text), "id-token") {
				problems = append(problems, "job "+id+" may run self-hosted but references secrets, an environment or id-token")
			}
			if job.Permissions != nil {
				problems = append(problems, "job "+id+" may run self-hosted and must not widen its permissions")
			}
		default:
			if runs != ciHosted {
				problems = append(problems, "job "+id+" must stay on "+ciHosted+" (hosted); only test-core, staticcheck and govulncheck may move")
			}
		}
		if id != ciWatchdog && (strings.Contains(runs, "self-hosted") || strings.Contains(string(text), "self-hosted")) {
			problems = append(problems, "job "+id+" names a self-hosted label in the file: labels come only from CI_RUNNER_LABELS")
		}
		if slow[id] != (job.If == ciSlowIf) {
			problems = append(problems, "job "+id+": exactly the slow suites carry the CI_FAST_PR condition")
		}
		if !slow[id] && strings.Contains(job.If, "CI_FAST_PR") {
			problems = append(problems, "job "+id+" mentions CI_FAST_PR but is not a slow suite")
		}
	}
	problems = append(problems, ciStaticcheckProblems(wf.Jobs["staticcheck"])...)
	// The fan-in lists the same jobs twice: the fast set must succeed, the
	// slow set may be skipped only in a fast pull request run.
	var fan *ciSplitJob
	for _, id := range ids {
		if j := wf.Jobs[id]; j.Name == ciFanInName {
			j := j
			fan = &j
		}
	}
	if fan == nil {
		return append(problems, "no fan-in job")
	}
	var needs []string
	switch n := fan.Needs.(type) {
	case []any:
		for _, v := range n {
			needs = append(needs, v.(string))
		}
	case string:
		needs = []string{n}
	}
	var fastEnv, slowEnv, mayEnv string
	for _, st := range fan.Steps {
		if v, ok := st.Env["FAST_RESULTS"]; ok {
			fastEnv, slowEnv, mayEnv = v, st.Env["SLOW_RESULTS"], st.Env["SLOW_MAY_SKIP"]
		}
	}
	if mayEnv != "${{ github.event_name == 'pull_request' && vars.CI_FAST_PR == 'true' }}" {
		problems = append(problems, "SLOW_MAY_SKIP must be true only for a pull request with CI_FAST_PR=true")
	}
	listed := func(env string) []string {
		var out []string
		for _, m := range regexp.MustCompile(`needs\.([a-z-]+)\.result`).FindAllStringSubmatch(env, -1) {
			out = append(out, m[1])
		}
		sort.Strings(out)
		return out
	}
	var wantSlow, wantFast []string
	for _, n := range needs {
		if slow[n] {
			wantSlow = append(wantSlow, n)
		} else {
			wantFast = append(wantFast, n)
		}
	}
	sort.Strings(wantSlow)
	sort.Strings(wantFast)
	if strings.Join(listed(slowEnv), ",") != strings.Join(wantSlow, ",") || len(wantSlow) != len(ciSlowJobs) {
		problems = append(problems, "SLOW_RESULTS must list exactly the slow suites of the fan-in needs")
	}
	if strings.Join(listed(fastEnv), ",") != strings.Join(wantFast, ",") || len(wantFast) == 0 {
		problems = append(problems, "FAST_RESULTS must list exactly the other needs of the fan-in")
	}
	wd, ok := wf.Jobs[ciWatchdog]
	if !ok {
		return append(problems, "no "+ciWatchdog+" job: an offline self-hosted runner would stall the fan-in")
	}
	if wd.If != "vars.CI_RUNNER_LABELS != ''" {
		problems = append(problems, ciWatchdog+" must run exactly when CI_RUNNER_LABELS is set")
	}
	if wr, _ := wd.RunsOn.(string); wr != ciHosted {
		problems = append(problems, ciWatchdog+" must run on the hosted runner")
	}
	if p, ok := wd.Permissions.(map[string]any); !ok || len(p) != 1 || p["actions"] != "write" {
		problems = append(problems, ciWatchdog+" permissions must be exactly actions: write")
	}
	if secretRef.MatchString(string(mustYAML(wd))) || wd.Environment != nil {
		problems = append(problems, ciWatchdog+" must not reference secrets or an environment")
	}
	for _, n := range needs {
		if n == ciWatchdog {
			problems = append(problems, "the fan-in must not wait for "+ciWatchdog)
		}
	}
	return problems
}

// ciStaticcheckProblems requires the digest check, the install under
// RUNNER_TEMP and every call by that full path.
func ciStaticcheckProblems(job ciSplitJob) []string {
	var lines []string
	for _, st := range job.Steps {
		for _, l := range strings.Split(st.Run, "\n") {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	all := "\n" + strings.Join(lines, "\n") + "\n"
	var problems []string
	for _, want := range []string{
		`echo "${STATICCHECK_SHA256}  staticcheck_linux_amd64.tar.gz" | sha256sum -c -`,
		`install -m 0755 staticcheck/staticcheck ` + ciStaticcheckBin,
		ciStaticcheckBin + ` -checks='SA*' ./... || status=1`,
		ciStaticcheckBin + ` -checks='SA*' -tags parityreview ./... || status=1`,
	} {
		if !strings.Contains(all, "\n"+want+"\n") {
			problems = append(problems, "staticcheck job lacks the line "+want)
		}
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "staticcheck ") || strings.Contains(l, "/usr/") || strings.Contains(l, "sudo ") {
			problems = append(problems, "staticcheck job must not use PATH lookup, system directories or sudo: "+l)
		}
	}
	return problems
}

func TestCIFastSlowSplit(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range ciSplitProblems(raw) {
		t.Error(p)
	}
	text := string(raw)
	guard := "github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository"
	widen := func(event string) string {
		wider := strings.Replace(ciRunsOn, guard, "(github.event_name == '"+event+"' || "+guard+")", 1)
		return strings.Replace(text, ciRunsOn, wider, 1)
	}
	heavy := func(before string) string {
		return strings.Replace(text, before+"    runs-on: ubuntu-24.04\n", before+"    runs-on: "+ciRunsOn+"\n", 1)
	}
	broken := map[string]string{
		"push may move":               widen("push"),
		"nightly may move":            widen("schedule"),
		"manual run may move":         widen("workflow_dispatch"),
		"merge queue may move":        widen("merge_group"),
		"fork may move":               strings.Replace(text, ciRunsOn, strings.Replace(ciRunsOn, " && github.event.pull_request.head.repo.full_name == github.repository", "", 1), 1),
		"knowledgegate moved":         heavy("    name: Test (knowledgegate ${{ matrix.shard }}/4)\n"),
		"synthetic a moved":           heavy("    name: Test (synthetic knowledge, cncfcheck and community)\n"),
		"synthetic b moved":           heavy("    name: Test (synthetic knowledge, extract, scan and release)\n"),
		"synthetic gate moved":        heavy("    name: Test (synthetic knowledge, knowledgegate ${{ matrix.shard }}/3)\n"),
		"race moved":                  heavy("    if: needs.race-plan.outputs.matrix != '[]'\n"),
		"staticcheck into system dir": strings.Replace(text, "staticcheck/staticcheck "+ciStaticcheckBin, "staticcheck/staticcheck /usr/local/bin/staticcheck", 1),
		"staticcheck digest dropped":  strings.Replace(text, "| sha256sum -c -\n          tar -xzf staticcheck_linux", "\n          tar -xzf staticcheck_linux", 1),
		"staticcheck from PATH":       strings.Replace(text, ciStaticcheckBin+" -checks='SA*' ./...", "staticcheck -checks='SA*' ./...", 1),
		"tagged run from PATH":        strings.Replace(text, ciStaticcheckBin+" -checks='SA*' -tags", "staticcheck -checks='SA*' -tags", 1),
		"guard dropped from a shard":   strings.Replace(text, ciRunsOn, "${{ fromJSON(vars.CI_RUNNER_LABELS || '\"ubuntu-24.04\"') }}", 1),
		"self-hosted literal":          strings.Replace(text, ciRunsOn, "[self-hosted, pfspot]", 1),
		"secret scan moved":            strings.Replace(text, "  gitleaks:\n    name: Secret scan (gitleaks)\n    runs-on: ubuntu-24.04", "  gitleaks:\n    name: Secret scan (gitleaks)\n    runs-on: "+ciRunsOn, 1),
		"fan-in moved":                 strings.Replace(text, "    name: Build, vet, test\n    runs-on: ubuntu-24.04", "    name: Build, vet, test\n    runs-on: "+ciRunsOn, 1),
		"slow suite without condition": strings.Replace(text, "    timeout-minutes: 75\n    if: "+ciSlowIf+"\n", "    timeout-minutes: 75\n", 1),
		"fast job made slow":           strings.Replace(text, "  test-core:\n", "  test-core:\n    if: "+ciSlowIf+"\n", 1),
		"slow suite hidden from slow":  strings.Replace(text, "SLOW_RESULTS: ${{ needs.test-synthetic-a.result }} ", "SLOW_RESULTS: ", 1),
		"fast job hidden from fast":    strings.Replace(text, "FAST_RESULTS: ${{ needs.lint-build.result }} ", "FAST_RESULTS: ", 1),
		"skip allowed everywhere":      strings.Replace(text, "SLOW_MAY_SKIP: ${{ github.event_name == 'pull_request' && vars.CI_FAST_PR == 'true' }}", "SLOW_MAY_SKIP: ${{ vars.CI_FAST_PR == 'true' }}", 1),
		"shard reads a secret":         strings.Replace(text, "          GROUP: ${{ matrix.group }}\n", "          GROUP: ${{ matrix.group }}\n          TOKEN: ${{ secrets.X }}\n", 1),
		"shard gets an environment":    strings.Replace(text, "  test-core:\n", "  test-core:\n    environment: release\n", 1),
		"shard widens its permissions": strings.Replace(text, "  test-core:\n", "  test-core:\n    permissions:\n      contents: write\n", 1),
		"watchdog dropped":             strings.Replace(text, "  runner-watchdog:\n", "  runner-watchdog-x:\n", 1),
		"watchdog always on":           strings.Replace(text, "    if: vars.CI_RUNNER_LABELS != ''\n", "", 1),
		"watchdog broader permissions": strings.Replace(text, "    permissions:\n      actions: write\n", "    permissions:\n      actions: write\n      contents: write\n", 1),
		"watchdog on a self-hosted":    strings.Replace(text, "    name: Runner watchdog\n    if: vars.CI_RUNNER_LABELS != ''\n    runs-on: ubuntu-24.04", "    name: Runner watchdog\n    if: vars.CI_RUNNER_LABELS != ''\n    runs-on: "+ciRunsOn, 1),
		"workflow permissions widened": strings.Replace(text, "permissions:\n  contents: read\n", "permissions:\n  contents: write\n", 1),
	}
	for name, mutated := range broken {
		if mutated == text {
			t.Errorf("%s: the mutation changed nothing", name)
			continue
		}
		if len(ciSplitProblems([]byte(mutated))) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Nothing but ci.yml may name the runner variable or a self-hosted label:
// signing, release, publish, renewal and gate workflows stay hosted.
func TestOnlyCIReadsRunnerLabels(t *testing.T) {
	dir := filepath.Join(repoRoot, ".github", "workflows")
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows: %v", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if filepath.Base(f) == "ci.yml" {
			continue
		}
		s := yamlComment.ReplaceAllString(string(raw), "")
		if strings.Contains(s, "CI_RUNNER_LABELS") || strings.Contains(s, "self-hosted") {
			t.Errorf("%s names a self-hosted label or CI_RUNNER_LABELS; only ci.yml may", filepath.Base(f))
		}
	}
}

// ciFanInScript returns the run script of the fan-in check step.
func ciFanInScript(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf ciSplitFile
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	for _, j := range wf.Jobs {
		if j.Name == ciFanInName {
			for _, st := range j.Steps {
				if _, ok := st.Env["FAST_RESULTS"]; ok {
					return st.Run
				}
			}
		}
	}
	t.Fatal("no fan-in step")
	return ""
}

// The fan-in script itself, run with the results GitHub would hand it.
func TestCIFanInDecisions(t *testing.T) {
	script := ciFanInScript(t)
	const ok, sk, fl = "success", "skipped", "failure"
	join := func(r ...string) string { return strings.Join(r, " ") }
	cases := []struct {
		name            string
		fast, slow      []string
		mayskip, wantOK bool
	}{
		{"queue: everything succeeded", []string{ok, ok, ok}, []string{ok, ok, ok}, false, true},
		{"queue: a slow suite was skipped", []string{ok, ok, ok}, []string{ok, sk, ok}, false, false},
		{"queue: a slow suite failed", []string{ok, ok, ok}, []string{ok, fl, ok}, false, false},
		{"queue: a fast job was skipped", []string{ok, sk, ok}, []string{ok, ok, ok}, false, false},
		{"queue: a fast job failed", []string{ok, ok, fl}, []string{ok, ok, ok}, false, false},
		{"fast pull request: slow skipped", []string{ok, ok, ok}, []string{sk, sk, sk}, true, true},
		{"fast pull request: slow succeeded", []string{ok, ok, ok}, []string{ok, ok, ok}, true, true},
		{"fast pull request: a fast job skipped", []string{ok, sk, ok}, []string{sk, sk, sk}, true, false},
		{"fast pull request: a fast job cancelled", []string{ok, "cancelled", ok}, []string{sk, sk, sk}, true, false},
		{"fast pull request: a slow suite failed", []string{ok, ok, ok}, []string{sk, fl, sk}, true, false},
		{"fast pull request: a slow suite cancelled", []string{ok, ok, ok}, []string{sk, "cancelled", sk}, true, false},
		{"pull request without the switch: slow skipped", []string{ok, ok, ok}, []string{sk, sk, sk}, false, false},
	}
	for _, c := range cases {
		all := append(append([]string{}, c.fast...), c.slow...)
		may := "false"
		if c.mayskip {
			may = "true"
		}
		cmd := exec.Command("bash", "-c", script)
		cmd.Env = append(os.Environ(), "RESULTS="+join(all...), "FAST_RESULTS="+join(c.fast...), "SLOW_RESULTS="+join(c.slow...), "SLOW_MAY_SKIP="+may)
		out, err := cmd.CombinedOutput()
		if (err == nil) != c.wantOK {
			t.Errorf("%s: ok=%v, want %v\n%s", c.name, err == nil, c.wantOK, out)
		}
	}
	// No results at all is a failure.
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(), "RESULTS=", "FAST_RESULTS=", "SLOW_RESULTS=", "SLOW_MAY_SKIP=true")
	if err := cmd.Run(); err == nil {
		t.Error("empty results accepted")
	}
}

// The race plan treats a queue entry like a pull request (affected packages
// only) and falls back to every package, never to fewer, when the base of
// the group cannot be read.
func TestCIRacePlanQueueEntries(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{
		`MERGE_GROUP_BASE_SHA: ${{ github.event.merge_group.base_sha }}`,
		`[ "${EVENT_NAME}" = "pull_request" ] || [ "${EVENT_NAME}" = "merge_group" ]`,
		`[[ "${MERGE_GROUP_BASE_SHA}" =~ ^[0-9a-f]{40}$ ]]`,
		`changed=".github/unresolved"`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("race plan lacks %q", want)
		}
	}
}

// The catch-all split of test-core: part i of n takes package numbers
// i, i+n, ...; together the parts are the whole list, each package once.
func TestCIRestPartsPartition(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`awk -v n="\$\{REST_TOTAL\}" -v i="\$\{REST_INDEX\}" '([^']+)'`).FindStringSubmatch(string(raw))
	if m == nil {
		t.Fatal("no catch-all split in ci.yml")
	}
	pkgs := "a\nb\nc\nd\ne\nf\ng\n"
	seen := map[string]int{}
	for _, idx := range []string{"1", "2", "3"} {
		cmd := exec.Command("awk", "-v", "n=3", "-v", "i="+idx, m[1])
		cmd.Stdin = strings.NewReader(pkgs)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range strings.Fields(string(out)) {
			seen[p]++
		}
	}
	if len(seen) != 7 {
		t.Fatalf("parts cover %d of 7 packages", len(seen))
	}
	for p, n := range seen {
		if n != 1 {
			t.Errorf("package %s in %d parts", p, n)
		}
	}
}

func mustYAML(v any) []byte {
	b, err := yaml.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// ciWatchdogScript returns the run script of the runner watchdog.
func ciWatchdogScript(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf ciSplitFile
	if err := yaml.Unmarshal(raw, &wf); err != nil {
		t.Fatal(err)
	}
	for _, st := range wf.Jobs[ciWatchdog].Steps {
		if st.Run != "" {
			return st.Run
		}
	}
	t.Fatal("no watchdog script")
	return ""
}

// watchdogRun is what one run of the watchdog script did.
type watchdogRun struct {
	code      int // -1: still waiting when the fake sleep ended it
	cancelled bool
	calls     int      // job list reads
	sleeps    []string // arguments of every sleep, in order
	limits    []string // arguments of every timeout, in order
	out       string
}

// runWatchdog runs the watchdog script against a fake gh. plan has one letter
// per job list read: 'o' prints jobsOut (one JSON object per line) and
// succeeds, 'f' prints partial and fails; the last letter repeats. The fake
// sleep ends the script at the first poll wait after the plan is used up.
func runWatchdog(t *testing.T, jobsOut, partial, plan, maxMinutes string) watchdogRun {
	t.Helper()
	for _, tool := range []string{"jq", "bash"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s is not installed", tool)
		}
	}
	dir := t.TempDir()
	gh := `#!/bin/bash
if [ "$1" = api ]; then
  echo x >> "$FAKE/calls"
  i=$(( $(wc -l < "$FAKE/calls") - 1 ))
  [ "$i" -lt "${#PLAN}" ] || i=$(( ${#PLAN} - 1 ))
  if [ "${PLAN:i:1}" = o ]; then cat "$FAKE/jobs"; exit 0; fi
  cat "$FAKE/partial"
  echo "gh: Server Error (HTTP 502)" >&2
  exit 1
fi
if [ "$1 $2" = "run cancel" ]; then : > "$FAKE/cancelled"; exit 0; fi
exit 9
`
	// 30 is the poll wait; every other value is a retry wait. The cap on the
	// number of reads ends a script that never stops retrying.
	sleep := `#!/bin/bash
echo "$1" >> "$FAKE/sleeps"
n=$(wc -l < "$FAKE/calls")
if { [ "$1" = 30 ] && [ "$n" -ge "${#PLAN}" ]; } || [ "$n" -gt 50 ]; then kill -TERM $PPID; fi
`
	limit := `#!/bin/bash
echo "$1 $2 $3" >> "$FAKE/limits"
shift 3
exec "$@"
`
	for name, body := range map[string]string{"gh": gh, "sleep": sleep, "timeout": limit} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"jobs": jobsOut, "partial": partial} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", ciWatchdogScript(t))
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "FAKE="+dir, "PLAN="+plan, "REPO=o/r", "RUN_ID=1", "MAX_QUEUE_MINUTES="+maxMinutes)
	out, err := cmd.CombinedOutput()
	r := watchdogRun{out: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	lines := func(name string) []string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return strings.FieldsFunc(string(b), func(c rune) bool { return c == '\n' })
	}
	_, statErr := os.Stat(filepath.Join(dir, "cancelled"))
	r.cancelled = statErr == nil
	r.calls, r.sleeps, r.limits = len(lines("calls")), lines("sleeps"), lines("limits")
	return r
}

func TestCIRunnerWatchdog(t *testing.T) {
	old := time.Now().Add(-45 * time.Minute).UTC().Format("2006-01-02T15:04:05Z")
	recent := time.Now().Add(-2 * time.Minute).UTC().Format("2006-01-02T15:04:05Z")
	job := func(name, status, label, at string) string {
		return `{"name":"` + name + `","status":"` + status + `","labels":["` + label + `"],"created_at":"` + at + `"}` + "\n"
	}
	done := job("Runner watchdog", "in_progress", "ubuntu-24.04", old) + job("Test (core-evidence)", "completed", "self-hosted", old)
	stale := done + job("Test (core-commands)", "queued", "self-hosted", old)
	waiting := done + job("Test (core-commands)", "queued", "self-hosted", recent)
	cases := []struct {
		name       string
		jobs       string
		partial    string // printed by a failing read before it fails
		plan       string
		max        string
		wantCancel bool
		wantCode   int
		wantCalls  int
	}{
		{"self-hosted job queued too long", stale, "", "o", "30", true, 1, 1},
		{"stale limit read from the variable", waiting, "", "o", "1", true, 1, 1},
		{"junk limit falls back to 30", stale, "", "o", "abc", true, 1, 1},
		{"job list unreadable", "", "", "f", "30", true, 1, 6},
		{"job list not json", "not json\n", "", "o", "30", true, 1, 1},
		// Nothing is stale: the script waits (the fake sleep ends it, exit -1).
		{"recently queued self-hosted job", waiting, "", "o", "30", false, -1, 1},
		{"hosted job queued long is left to GitHub", done + job("Staticcheck", "queued", "ubuntu-24.04", old), "", "o", "30", false, -1, 1},
		{"everything finished", done, "", "o", "30", false, 0, 1},
		// Retries. A partial list that says "all finished" must not end the
		// watchdog, and one that shows a stale job must not cancel.
		{"one failed read", waiting, "", "fo", "30", false, -1, 2},
		{"five failed reads then success", waiting, done, "fffffo", "30", false, -1, 6},
		{"stale job only in the partial output", waiting, stale, "fffffo", "30", false, -1, 6},
		{"five failed reads then all finished", done, stale, "fffffo", "30", false, 0, 6},
		{"six failed reads", waiting, done, "ffffff", "30", true, 1, 6},
		{"a success resets the count", waiting, "", "fffffofffffo", "30", false, -1, 12},
		{"six failures after a success", waiting, "", "offffff", "30", true, 1, 7},
		{"stale job found after failed reads", stale, "", "fffffo", "30", true, 1, 6},
		{"not json after failed reads", "not json\n", "", "fffffo", "30", true, 1, 6},
	}
	for _, c := range cases {
		r := runWatchdog(t, c.jobs, c.partial, c.plan, c.max)
		if r.cancelled != c.wantCancel || r.code != c.wantCode || r.calls != c.wantCalls {
			t.Errorf("%s: exit %d cancelled=%v reads=%d, want exit %d cancelled=%v reads=%d\n%s", c.name, r.code, r.cancelled, r.calls, c.wantCode, c.wantCancel, c.wantCalls, r.out)
		}
		// Every read is time limited.
		if len(r.limits) != r.calls {
			t.Errorf("%s: %d of %d reads under timeout", c.name, len(r.limits), r.calls)
		}
		for _, l := range r.limits {
			if l != "-k 5 30" {
				t.Errorf("%s: read limited by %q", c.name, l)
			}
		}
	}
	// The waits of a persistent failure, and one warning per failed attempt.
	r := runWatchdog(t, "", "", "f", "30")
	if got := strings.Join(r.sleeps, " "); got != "10 20 40 60 60" {
		t.Errorf("retry waits %q", got)
	}
	for _, n := range []string{"1", "2", "3", "4", "5", "6"} {
		if !strings.Contains(r.out, "::warning::reading the job list failed (attempt "+n+" of 6)\n") {
			t.Errorf("no warning for attempt %s\n%s", n, r.out)
		}
	}
	if !strings.Contains(r.out, "::error::the job list cannot be read; cancelling the run\n") {
		t.Errorf("no cancel reason\n%s", r.out)
	}
	// The waits start again after a successful read.
	r = runWatchdog(t, waiting, "", "ffoffo", "30")
	if got := strings.Join(r.sleeps, " "); got != "10 20 30 10 20 30" {
		t.Errorf("waits across a success %q", got)
	}
}
