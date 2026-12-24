// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The wrapper is this test binary as prufyx. compare is played by the script,
// so that its arguments and exit codes can be chosen, unless the runner
// directory holds real-compare. no-compare plays a release without the command.
const fakePrufyx = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/../../.." && pwd)"
if [ "$1" = compare ] && [ ! -e "$dir/real-compare" ]; then
  if [ -e "$dir/no-compare" ]; then echo 'prufyx: unknown command "compare"; use prufyx --help' >&2; exit 2; fi
  if [ "$#" -eq 1 ]; then echo 'prufyx: Usage: prufyx compare --old FILE|DIR' >&2; exit 2; fi
  printf '%s\n' "$@" >"$dir/compare.argv"
  echo 'COMPARE ANSWER TEXT'
  if [ -e "$dir/compare.exit" ]; then exit "$(cat "$dir/compare.exit")"; fi
  exit 11
fi
PRUFYX_TEST_AS_MAIN=1 exec "$TEST_BINARY" "$@"
`

// The fake helm records its arguments, its environment and the chart it was
// given, and prints a prepared render.
const fakeHelm = `#!/usr/bin/env bash
dir="$(cd "$(dirname "$0")/.." && pwd)"
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
printf '%s\n' "$@" '--end--' >>"$dir/helm.argv"
env >"$dir/helm.env"
ls -A >"$dir/helm.cwd"
[ -s "$KUBECONFIG" ] && echo "kubeconfig is not empty" >>"$dir/helm.bad"
if [ -d "$3" ]; then cat "$3/values.yaml" "$3/templates/"* >>"$dir/helm.chart"; fi
tag=2.1.0
version=
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) version="$2" ;;
    -f) cat "$2" >>"$dir/helm.values"; grep -q '"tag":"2.2.0"' "$2" && tag=2.2.0 ;;
  esac
  shift
done
mode="$(cat "$dir/helm.mode" 2>/dev/null)"
case "$mode" in
  fail) echo 'error: SUPERSECRET from a template' >&2; exit 1 ;;
  big) head -c 9000000 /dev/zero | tr '\0' '#'; exit 0 ;;
  many) for i in $(seq 1 300); do printf -- '---\nkind: ConfigMap\nmetadata: {name: c%s}\n' "$i"; done; exit 0 ;;
  same) tag=2.1.0 ;;
esac
printf 'apiVersion: v1\nkind: Secret\nmetadata:\n  name: s\nstringData:\n  p: SUPERSECRET\n  image: web:%s\n  v: "%s"\n' "$tag" "$version"
`

type renderRun struct {
	dir, log, summary, output string
	code                      int
}

func (r renderRun) read(name string) string {
	raw, _ := os.ReadFile(filepath.Join(r.dir, name))
	return string(raw)
}

// renderStep runs update-pr.sh on a git repository made of a fixture, as the
// Action does. files are written into the runner directory before the run.
func renderStep(t *testing.T, fixture string, edits map[string][2]string, files map[string]string, env ...string) renderRun {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the Action scripts are for Linux and macOS runners")
	}
	for _, tool := range []string{"bash", "git", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not available")
		}
	}
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	source := filepath.Join("..", "..", "internal", "updaterender", "testdata", fixture)
	write := func(path, text string, mode os.FileMode) {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			relative, _ := filepath.Rel(source, path)
			write(filepath.Join(repo, relative), string(raw), 0o600)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("init", "-q")
	git("add", "-A")
	git("commit", "-qm", "base")
	base := git("rev-parse", "HEAD")
	for file, change := range edits {
		raw, err := os.ReadFile(filepath.Join(repo, file))
		if err != nil || !strings.Contains(string(raw), change[0]) {
			t.Fatalf("%s does not hold %q: %v", file, change[0], err)
		}
		write(filepath.Join(repo, file), strings.Replace(string(raw), change[0], change[1], 1), 0o600)
	}
	git("add", "-A")
	git("commit", "-qm", "head")
	head := git("rev-parse", "HEAD")
	write(filepath.Join(dir, "temp", "prufyx-action", "bin", "prufyx"), fakePrufyx, 0o700)
	write(filepath.Join(dir, "path", "helm"), fakeHelm, 0o700)
	for name, text := range files {
		write(filepath.Join(dir, name), text, 0o700)
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "action", "update-pr.sh"))
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = repo
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(dir, "path") + ":" + os.Getenv("PATH"), "HOME=" + dir, "TEST_BINARY=" + self,
		"RUNNER_TEMP=" + filepath.Join(dir, "temp"), "GITHUB_OUTPUT=" + filepath.Join(dir, "out"),
		"GITHUB_STEP_SUMMARY=" + filepath.Join(dir, "summary"), "GITHUB_TOKEN=token-value", "GH_TOKEN=token-value",
		"ACTIONS_RUNTIME_TOKEN=token-value", "GITHUB_REPOSITORY=example-org/gitops", "GITHUB_BASE_REF=main",
		"PRUFYX_IN_PATHS=.", "PRUFYX_IN_BASE_SHA=" + base, "PRUFYX_IN_HEAD_SHA=" + head,
		"PRUFYX_IN_TO=kubernetes=1.34.0", "PRUFYX_IN_UPDATE_RENDER=true",
	}, env...)
	out, err := cmd.CombinedOutput()
	r := renderRun{dir: dir, log: string(out)}
	if exit, ok := err.(*exec.ExitError); ok {
		r.code = exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	r.summary, r.output = r.read("summary"), r.read("out")
	// Nothing that was rendered is printed, and nothing rendered is left.
	for name, text := range map[string]string{"log": r.log, "summary": r.summary, "output": r.output} {
		if strings.Contains(text, "SUPERSECRET") || strings.Contains(text, "token-value") {
			t.Errorf("%s holds rendered content or a token:\n%s", name, text)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "temp", "prufyx-action", "update.*", "render*")); len(left) != 0 {
		t.Errorf("render files are left: %v", left)
	}
	return r
}

var (
	fluxEdit  = map[string][2]string{"apps/podinfo/release.yaml": {`"6.5.0"`, `"6.6.0"`}}
	argoEdit  = map[string][2]string{"apps/grafana.yaml": {"targetRevision: 7.3.0", "targetRevision: 7.4.0"}}
	imageEdit = map[string][2]string{"charts/web/values.yaml": {`tag: "2.1.0"`, `tag: "2.2.0"`}}
)

func wantRender(t *testing.T, r renderRun, verdict string, code bool, text string) {
	t.Helper()
	if (r.code != 0) != code || !strings.Contains(r.output, "update-render-verdict="+verdict+"\n") || !strings.Contains(r.summary, text) {
		t.Errorf("exit %d, output %q, want verdict %s and %q\n%s", r.code, r.output, verdict, text, r.log)
	}
}

func TestRenderStepChart(t *testing.T) {
	r := renderStep(t, "flux", fluxEdit, nil)
	wantRender(t, r, "unknown", false, "COMPARE ANSWER TEXT")
	calls := strings.Split(strings.TrimSuffix(r.read("helm.argv"), "--end--\n"), "--end--\n")
	if len(calls) != 4 || !strings.Contains(calls[0], "6.5.0") || calls[0] == calls[2] || !strings.Contains(calls[2], "6.6.0") {
		t.Fatalf("helm calls: %q", calls)
	}
	if strings.ReplaceAll(calls[2], "\n", " ") != strings.ReplaceAll(calls[3], "\n", " ") {
		t.Errorf("new and new-again differ: %q %q", calls[2], calls[3])
	}
	if strings.ReplaceAll(calls[0], "\n", " ") != strings.ReplaceAll(calls[1], "\n", " ") {
		t.Errorf("old and old-again differ: %q %q", calls[0], calls[1])
	}
	for _, call := range calls {
		if strings.Contains(call, "--validate") || strings.Contains(call, "--dry-run") || strings.Contains(call, "--post-renderer") || !strings.HasPrefix(call, "template\n") {
			t.Errorf("call: %q", call)
		}
	}
	environment := r.read("helm.env")
	if strings.Contains(environment, "TOKEN") || strings.Contains(environment, "GITHUB_") || !strings.Contains(environment, "KUBECONFIG="+filepath.Join(r.dir, "temp")) {
		t.Errorf("helm environment:\n%s", environment)
	}
	if r.read("helm.bad") != "" || r.read("helm.cwd") != "" {
		t.Errorf("kubeconfig or working directory not empty: %q %q", r.read("helm.bad"), r.read("helm.cwd"))
	}
	want := "compare\n--old\nrender-old.yaml\n--old-again\nrender-old-again.yaml\n--new\nrender-new.yaml\n--new-again\nrender-new-again.yaml\n--to\nkubernetes=1.34.0\n--rendered-for\n1.34\n--renders-include-crds\n"
	if got := r.read("compare.argv"); got != want {
		t.Errorf("compare: %q", got)
	}
}

func TestRenderStepArgoAndImage(t *testing.T) {
	r := renderStep(t, "argo", argoEdit, nil)
	wantRender(t, r, "unknown", false, "COMPARE ANSWER TEXT")
	if !strings.Contains(r.read("helm.values"), "persistence:") {
		t.Errorf("values: %q", r.read("helm.values"))
	}
	r = renderStep(t, "ownchart", imageEdit, nil)
	wantRender(t, r, "unknown", false, "COMPARE ANSWER TEXT")
	// The chart helm was given is the base one.
	if chart := r.read("helm.chart"); !strings.Contains(chart, `tag: "2.1.0"`) || strings.Contains(chart, `tag: "2.2.0"`) {
		t.Errorf("chart: %q", chart)
	}
	// The new side is rendered twice.
	if got := r.read("helm.values"); got != strings.Repeat(`{"image":{"tag":"2.2.0"}}`, 2) {
		t.Errorf("override: %q", got)
	}
	r = renderStep(t, "ownchart", imageEdit, map[string]string{"helm.mode": "same"})
	wantRender(t, r, "unknown", false, "does not use the new tag")
	if r.read("compare.argv") != "" {
		t.Error("compare ran over a render without the new tag")
	}
}

func TestRenderStepResults(t *testing.T) {
	exit := func(code string) map[string]string { return map[string]string{"compare.exit": code} }
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("10")), "blocked", true, "COMPARE ANSWER TEXT")
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("10"), "PRUFYX_IN_FAIL_ON=blocked"), "blocked", true, "COMPARE ANSWER TEXT")
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("10"), "PRUFYX_IN_FAIL_ON=none"), "blocked", false, "COMPARE ANSWER TEXT")
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("2")), "unknown", false, "compare did not accept")
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("99")), "unknown", false, "compare did not finish")
	wantRender(t, renderStep(t, "flux", fluxEdit, exit("0")), "unknown", false, "compare did not finish")
	// A knowledge integrity failure fails the step, as everywhere.
	if r := renderStep(t, "flux", fluxEdit, exit("3"), "PRUFYX_IN_FAIL_ON=none"); r.code == 0 {
		t.Errorf("integrity failure passed: %s", r.log)
	}
}

func TestRenderStepQuietUnknown(t *testing.T) {
	quiet := func(r renderRun, text string) {
		t.Helper()
		wantRender(t, r, "unknown", false, "Prufyx render check: UNKNOWN: ")
		if !strings.Contains(r.summary, text) || r.read("compare.argv") != "" {
			t.Errorf("want %q and no compare:\n%s", text, r.summary)
		}
	}
	r := renderStep(t, "flux", fluxEdit, map[string]string{"no-compare": ""})
	quiet(r, "no compare command")
	if r.read("helm.argv") != "" {
		t.Error("helm ran though nothing can read the renders")
	}
	quiet(renderStep(t, "flux", fluxEdit, map[string]string{"helm.mode": "fail"}), "helm could not render")
	quiet(renderStep(t, "flux", fluxEdit, map[string]string{"helm.mode": "big"}), "8 MiB")
	quiet(renderStep(t, "flux", fluxEdit, map[string]string{"helm.mode": "many"}), "256 documents")
	quiet(renderStep(t, "flux", fluxEdit, map[string]string{"path/timeout": "#!/bin/sh\nexit 124\n"}), "time limit")
	quiet(renderStep(t, "flux", fluxEdit, nil, "PRUFYX_IN_TO="), "target Kubernetes")
	quiet(renderStep(t, "flux", map[string][2]string{"apps/podinfo/release.yaml": {"replicaCount: 2", "replicaCount: 3"}}, nil), "no version")
	// A template changed by the head is never given to helm.
	r = renderStep(t, "ownchart", map[string][2]string{
		"charts/web/values.yaml":               {`tag: "2.1.0"`, `tag: "2.2.0"`},
		"charts/web/templates/deployment.yaml": {"replicas:", "replicas: 9 #"},
	}, nil)
	quiet(r, "changes more")
	if r.read("helm.argv") != "" {
		t.Error("helm ran")
	}
	if _, err := exec.LookPath("helm"); err != nil {
		quiet(renderStep(t, "flux", fluxEdit, map[string]string{"path/helm": ""}, "PATH=/usr/bin:/bin"), "helm is not on the runner")
	}
}

const rawManifest = "examples/all/manifests/thanos-query-deployment.yaml"

var rawEdit = map[string][2]string{rawManifest: {"thanos/thanos:v0.22.0", "thanos/thanos:v0.30.2"}}

// A raw manifest runs no helm and no second render, and the real compare takes
// what the plan gives it.
func TestRenderStepRawManifest(t *testing.T) {
	r := renderStep(t, "real-raw", rawEdit, nil)
	wantRender(t, r, "unknown", false, "COMPARE ANSWER TEXT")
	if r.read("helm.argv") != "" {
		t.Error("helm ran")
	}
	want := "compare\n--old\nrender-old.yaml\n--new\nrender-new.yaml\n--to\nkubernetes=1.34.0\n--plain-files\n"
	if got := r.read("compare.argv"); got != want {
		t.Errorf("compare: %q", got)
	}
	r = renderStep(t, "real-raw", rawEdit, map[string]string{"real-compare": "", "path/helm": ""},
		"PRUFYX_IN_FROM=kubernetes=1.33.0", "PRUFYX_IN_DISTRIBUTION=official_upstream", "PRUFYX_IN_CLUSTER_MATCHES_OLD=true")
	if !strings.Contains(r.summary, "Checks done:") || !strings.Contains(r.summary, "no tool rendered") {
		t.Errorf("the real compare gave no report: %d\n%s", r.code, r.log)
	}
	// A release without the command answers quietly.
	r = renderStep(t, "real-raw", rawEdit, map[string]string{"no-compare": ""})
	wantRender(t, r, "unknown", false, "no compare command")
}

// The declarations of a rendered plan are ones the real compare takes.
func TestRenderStepRealCompare(t *testing.T) {
	r := renderStep(t, "flux", fluxEdit, map[string]string{"real-compare": ""},
		"PRUFYX_IN_FROM=kubernetes=1.33.0", "PRUFYX_IN_DISTRIBUTION=official_upstream", "PRUFYX_IN_REDACT=true")
	if !strings.Contains(r.summary, "Checks done:") || strings.Contains(r.summary, "did not accept") {
		t.Errorf("the real compare gave no report: %d\n%s", r.code, r.log)
	}
}

func TestRenderStepSwitchedOff(t *testing.T) {
	for _, value := range []string{"", "false"} {
		r := renderStep(t, "flux", fluxEdit, nil, "PRUFYX_IN_UPDATE_RENDER="+value)
		if r.code != 0 || strings.Contains(r.output, "update-render-verdict") || strings.Contains(r.summary, "render check") || r.read("helm.argv") != "" {
			t.Errorf("%q: %d %q\n%s", value, r.code, r.output, r.log)
		}
	}
	if r := renderStep(t, "flux", fluxEdit, nil, "PRUFYX_IN_UPDATE_RENDER=yes"); r.code == 0 || r.read("helm.argv") != "" {
		t.Errorf("an unknown value was accepted: %s", r.log)
	}
	action, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, input := range []string{"update-render:", "update-render-cluster-matches-old:"} {
		_, after, found := strings.Cut(string(action), "\n  "+input+"\n")
		block, _, _ := strings.Cut(after, "\n\n")
		block, _, _ = strings.Cut(block, "\n  update-render-")
		if !found || !strings.Contains(block, `default: "false"`) {
			t.Errorf("input %s does not default to false", input)
		}
	}
	if !strings.Contains(string(action), "if: ${{ !cancelled() && inputs.update-pr == 'true' }}") {
		t.Error("the step no longer needs update-pr")
	}
}
