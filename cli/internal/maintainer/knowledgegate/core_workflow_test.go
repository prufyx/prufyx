// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The two scripts of the workflow that serve a bot approval of core gate files,
// run as they are written, against a real object store and a stub of the GitHub
// command line. What the collector writes is put through the gate's controls.

// ghStub answers the calls of the scripts from files in STUB_DIR, applying the
// script's own jq filter. A call whose arguments hold STUB_FAIL fails.
const ghStub = `#!/usr/bin/env bash
set -eu
if [ -n "${STUB_FAIL:-}" ] && [[ "$*" == *"${STUB_FAIL}"* ]]; then exit 1; fi
if [ "$1" = run ]; then
  dir="${@: -1}"
  mkdir -p "${dir}"
  cp "${STUB_DIR}/report-$3.json" "${dir}/gate-report.json"
  exit 0
fi
[ "$1" = api ]
shift
path=""; filter="."; post=""
while [ $# -gt 0 ]; do
  case "$1" in
    --jq) filter="$2"; shift ;;
    --paginate) ;;
    -f) post="$2"; shift ;;
    *) path="$1" ;;
  esac
  shift
done
if [ -n "${post}" ]; then printf '%s' "${post#body=}" > "${STUB_DIR}/posted"; exit 0; fi
case "${path}" in
  */check-runs*) f=checks ;;
  */actions/jobs/*) f="job-${path##*/}" ;;
  */actions/runs/*) f="run-${path##*/}" ;;
  */comments*) f=comments ;;
  */issues/*) f=issue ;;
  *) exit 1 ;;
esac
jq -c -r "${filter}" "${STUB_DIR}/${f}.json"
`

func markedScript(t *testing.T, name string) string {
	t.Helper()
	text := workflowText(t)
	begin, end := "# "+name+":begin", "# "+name+":end"
	if strings.Count(text, begin) != 1 || strings.Count(text, end) != 1 || strings.Index(text, begin) > strings.Index(text, end) {
		t.Fatalf("no one %s block", name)
	}
	return "set -euo pipefail\n" + text[strings.Index(text, begin):strings.Index(text, end)] + "\n"
}

func stubJSON(t *testing.T, dir, name string, v any) {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, name+".json"), raw)
}

func runScript(t *testing.T, script, stubDir string, env ...string) string {
	t.Helper()
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "gh"), []byte(ghStub), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append([]string{"PATH=" + bin + ":" + os.Getenv("PATH"), "HOME=" + bin, "GIT_CONFIG_NOSYSTEM=1", "STUB_DIR=" + stubDir, "GITHUB_REPOSITORY=example/repo"}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("script: %v\n%s", err, out)
	}
	return string(out)
}

type collectLab struct {
	runnerTemp, stub, base, parent, head, merge string
}

const stubApproval = "cli/knowledge/approvals/gate-paths/pr-42.json"

func newCollectLab(t *testing.T) collectLab {
	t.Helper()
	l := collectLab{runnerTemp: t.TempDir(), stub: t.TempDir()}
	work := t.TempDir()
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", work, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(name string) string {
		writeFile(t, filepath.Join(work, filepath.FromSlash(name)), []byte(name+"\n"))
		git("add", "-A")
		git("commit", "-qm", "c")
		return git("rev-parse", "HEAD")
	}
	git("init", "-q", "-b", "main")
	l.base = commit("a.txt")
	l.parent = commit("scripts/x.sh")
	l.head = commit(stubApproval)
	git("checkout", "-qb", "side", l.base)
	commit("s.txt")
	git("merge", "-q", "--no-ff", "--no-edit", "main")
	l.merge = git("rev-parse", "HEAD")
	git("clone", "-q", "--bare", work, filepath.Join(l.runnerTemp, "objects.git"))

	var runs []map[string]any
	for i, c := range botRequiredChecks {
		check, run := 100+i, 200+i
		runs = append(runs, map[string]any{"id": check, "name": c.name, "head_sha": l.parent, "app": map[string]any{"id": githubActionsAppID}, "status": "completed", "conclusion": c.conclusion})
		stubJSON(t, l.stub, "job-"+itoa(check), map[string]any{"id": check, "name": c.name, "head_sha": l.parent, "run_id": run, "status": "completed", "conclusion": c.conclusion})
		stubJSON(t, l.stub, "run-"+itoa(run), map[string]any{"head_sha": l.parent, "path": c.workflow, "event": c.event})
	}
	runs = append(runs, map[string]any{"id": 900, "name": "Another check", "head_sha": l.parent, "app": map[string]any{"id": 1}, "status": "queued", "conclusion": nil})
	stubJSON(t, l.stub, "checks", map[string]any{"total_count": len(runs), "check_runs": runs})
	// The gate run is the last required one.
	stubJSON(t, l.stub, "report-"+itoa(200+len(botRequiredChecks)-1), map[string]any{"schema": ReportSchema, "result": "fail", "baseSha": l.base, "headSha": l.parent,
		"checks": []map[string]any{{"name": checkGatePaths, "ok": false}}, "changes": []any{}})
	comment := func(login, userType, body string, app any) map[string]any {
		return map[string]any{"user": map[string]any{"login": login, "type": userType}, "performed_via_github_app": app, "body": body,
			"created_at": "2026-01-01T00:00:00Z", "updated_at": "2026-01-01T00:00:00Z"}
	}
	digests := "statement: sha256:" + strings.Repeat("d", 64) + "\ncontent: sha256:" + strings.Repeat("c", 64)
	stubJSON(t, l.stub, "comments", []map[string]any{
		comment(announcerLogin, "Bot", collectorAnnouncement(t), map[string]any{"id": githubActionsAppID}),
		comment(testReader, "User", "bot-gate-reading v1\r\n"+strings.ReplaceAll(digests, "\n", "\r\n")+"\r\nreader: one\r\nwriter: w\r\nverdict: pass", nil),
		comment(testReader, "User", "bot-gate-reading v1\n"+digests+"\nreader: two\nwriter: w\nverdict: pass", nil),
	})
	stubJSON(t, l.stub, "issue", map[string]any{"comments": 3})
	// The comment list is one JSON array, as one page of the API.
	return l
}

func collectorAnnouncement(t *testing.T) string {
	t.Helper()
	body, err := botAnnouncementBody([]string{"airstand"}, testRepository, "sha256:"+strings.Repeat("c", 64), testParentSHA, []string{coreFile})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func itoa(i int) string {
	raw, _ := json.Marshal(i)
	return string(raw)
}

// collect runs the workflow's collector and returns the evidence file, nil when
// there is none.
func (l collectLab) collect(t *testing.T, head string, env ...string) []byte {
	t.Helper()
	runScript(t, markedScript(t, "core-evidence"), l.stub, append([]string{"RUNNER_TEMP=" + l.runnerTemp, "BASE_SHA=" + l.base, "HEAD_SHA=" + head, "PR_NUMBER=42"}, env...)...)
	raw, err := os.ReadFile(filepath.Join(l.runnerTemp, "core-evidence.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCoreEvidenceCollector(t *testing.T) {
	t.Parallel()
	l := newCollectLab(t)
	raw := l.collect(t, l.head)
	ev, err := decodeBotCoreEvidence(raw)
	if err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	keys := &ApprovalKeys{Owners: []string{"airstand"}}
	now := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	content := "sha256:" + strings.Repeat("c", 64)
	announced := func(commit string) (string, error) {
		return botAnnouncementBody(keys.Owners, testRepository, content, commit, []string{coreFile})
	}
	for name, control := range map[string]func() error{
		"binding": func() error { return botEvidenceBinding(ev, "pr-42", l.parent) },
		"checks":  func() error { return botRequiredChecksControl(ev) },
		"only":    func() error { return botOnlyGateOpenControl(ev, l.base) },
		"readings": func() error {
			return botReadingsControl(ev, keys, testReader, "sha256:"+strings.Repeat("d", 64), content)
		},
		"announced": func() error {
			return botAnnouncedControl(ev, botAnnouncer{login: announcerLogin, appID: githubActionsAppID}, content, announced, now)
		},
	} {
		if err := control(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCoreEvidenceCollectorLeavesNothingOnAnyGap(t *testing.T) {
	t.Parallel()
	for _, fail := range []string{"check-runs", "actions/jobs/100", "actions/runs/200", "actions/runs/203", "run download", "comments", "issues/42 --jq"} {
		t.Run(fail, func(t *testing.T) {
			t.Parallel()
			l := newCollectLab(t)
			// A file left by an earlier attempt must not survive.
			writeFile(t, filepath.Join(l.runnerTemp, "core-evidence.json"), []byte("{}"))
			if raw := l.collect(t, l.head, "STUB_FAIL="+fail); raw != nil {
				t.Fatalf("evidence written: %s", raw)
			}
		})
	}
	t.Run("the head is a merge", func(t *testing.T) {
		l := newCollectLab(t)
		if raw := l.collect(t, l.merge); raw != nil {
			t.Fatalf("evidence written: %s", raw)
		}
	})
	t.Run("no approval added", func(t *testing.T) {
		l := newCollectLab(t)
		if raw := l.collect(t, l.parent); raw != nil {
			t.Fatalf("evidence written: %s", raw)
		}
	})
	t.Run("a run of another commit", func(t *testing.T) {
		l := newCollectLab(t)
		stubJSON(t, l.stub, "run-200", map[string]any{"head_sha": l.base, "path": ".github/workflows/ci.yml", "event": "pull_request"})
		if raw := l.collect(t, l.head); raw != nil {
			t.Fatalf("evidence written: %s", raw)
		}
	})
	job := func(l collectLab, id int, name, head string) {
		stubJSON(t, l.stub, "job-"+itoa(id), map[string]any{"id": id, "name": name, "head_sha": head, "run_id": 200, "status": "completed", "conclusion": "success"})
	}
	for name, plant := range map[string]func(l collectLab){
		// A check written through the API has an id no job has.
		"a written check with no job": func(l collectLab) {
			if err := os.Remove(filepath.Join(l.stub, "job-100.json")); err != nil {
				t.Fatal(err)
			}
		},
		"a job of another name":   func(l collectLab) { job(l, 100, "Another job", l.parent) },
		"a job of another commit": func(l collectLab) { job(l, 100, botRequiredChecks[0].name, l.base) },
	} {
		t.Run(name, func(t *testing.T) {
			l := newCollectLab(t)
			plant(l)
			if raw := l.collect(t, l.head); raw != nil {
				t.Fatalf("evidence written: %s", raw)
			}
		})
	}
}

// The conclusion is the job's own: a check that says success over a job that
// failed is reported as failed, and refused.
func TestCoreEvidenceTakesTheJobsConclusion(t *testing.T) {
	t.Parallel()
	l := newCollectLab(t)
	stubJSON(t, l.stub, "job-100", map[string]any{"id": 100, "name": botRequiredChecks[0].name, "head_sha": l.parent, "run_id": 200, "status": "completed", "conclusion": "failure"})
	ev, err := decodeBotCoreEvidence(l.collect(t, l.head))
	if err != nil {
		t.Fatal(err)
	}
	if err := botRequiredChecksControl(ev); err == nil || !strings.Contains(err.Error(), "is not a completed success") {
		t.Fatalf("the job's failure was not seen: %v", err)
	}
}

// The names, files and events the gate requires of the four checks are those of
// the workflows in this repository: a renamed job would otherwise close the bot
// path without a red test.
func TestBotRequiredChecksNameRealJobs(t *testing.T) {
	t.Parallel()
	for _, want := range botRequiredChecks {
		raw, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(want.workflow)))
		if err != nil {
			t.Fatal(err)
		}
		var wf struct {
			On   map[string]any `yaml:"on"`
			Jobs map[string]struct {
				Name string `yaml:"name"`
			} `yaml:"jobs"`
		}
		if err := yaml.Unmarshal(raw, &wf); err != nil {
			t.Fatal(err)
		}
		if _, ok := wf.On[want.event]; !ok {
			t.Errorf("%s does not run on %s", want.workflow, want.event)
		}
		found := false
		for _, j := range wf.Jobs {
			found = found || j.Name == want.name
		}
		if !found {
			t.Errorf("%s has no job named %q", want.workflow, want.name)
		}
	}
}

func TestCoreAnnouncement(t *testing.T) {
	t.Parallel()
	want := collectorAnnouncement(t)
	// The gate job hands the text over encoded, with the newline jq adds.
	encoded := base64.StdEncoding.EncodeToString([]byte(want + "\n"))
	post := func(t *testing.T, existing []map[string]any) (string, bool) {
		stub := t.TempDir()
		stubJSON(t, stub, "comments", existing)
		runScript(t, markedScript(t, "core-announce"), stub, "PR_NUMBER=42", "ANNOUNCEMENT="+encoded, "ANNOUNCER_LOGIN="+announcerLogin)
		raw, err := os.ReadFile(filepath.Join(stub, "posted"))
		return string(raw), err == nil
	}
	body, posted := post(t, []map[string]any{})
	if !posted || body != want {
		t.Fatalf("posted %v: %q", posted, body)
	}
	at := "2026-01-01T00:00:00Z"
	comment := func(login, updated, text string) map[string]any {
		return map[string]any{"id": 1, "user": map[string]any{"login": login}, "body": text, "created_at": at, "updated_at": updated}
	}
	if _, posted := post(t, []map[string]any{comment(announcerLogin, at, body)}); posted {
		t.Fatal("posted the same content twice")
	}
	if _, posted := post(t, []map[string]any{comment(announcerLogin, at, strings.ReplaceAll(body, testParentSHA, testOtherSHA))}); posted {
		t.Fatal("posted the same content again for another commit")
	}
	for name, c := range map[string]map[string]any{
		"another author":  comment("airstand", at, body),
		"edited":          comment(announcerLogin, "2026-01-01T01:00:00Z", body),
		"another content": comment(announcerLogin, at, strings.ReplaceAll(body, "cccc", "eeee")),
		"hidden mention":  comment(announcerLogin, at, strings.Replace(body, "\n\n", "\n\n<!--\n", 1)+"\n-->"),
	} {
		if _, posted := post(t, []map[string]any{c}); !posted {
			t.Errorf("%s: kept back", name)
		}
	}
}
