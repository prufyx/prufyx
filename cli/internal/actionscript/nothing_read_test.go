// SPDX-License-Identifier: AGPL-3.0-only

package actionscript

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// TestNothingReadIsNeverGreen runs the program and the action over every known
// way of reading nothing. Under --fail-on blocked such a scan keeps exit 11 and
// the step is red; only none passes it. A scan that checked something keeps
// answering as before. The action is run with jq and without it.
func TestNothingReadIsNeverGreen(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash is not available")
	}
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "action", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	runner := t.TempDir()
	work := filepath.Join(runner, "prufyx-action")
	for _, dir := range []string{work, filepath.Join(work, "bin")} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	program := filepath.Join(runner, "program")
	build := exec.Command("go", "build", "-o", program, "github.com/prufyx/prufyx/cli/cmd/prufyx-community")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	// The controls rest on served lists and line reviews that end: the
	// program is run at a fixed time, also by the action.
	binary := filepath.Join(work, "bin", "prufyx")
	wrapper := "#!/bin/sh\nexec '" + program + "' \"$@\" --now '" + supersedeids.ClockString() + "'\n"
	if err := os.WriteFile(binary, []byte(wrapper), 0o700); err != nil {
		t.Fatal(err)
	}
	// A PATH that holds the tools the script uses and no jq.
	noJQ := t.TempDir()
	for _, tool := range []string{"awk", "bash", "cat", "chmod", "cp", "cut", "date", "dirname", "env", "grep", "head", "ln", "mkdir", "mktemp", "mv", "od", "printf", "rm", "sed", "sort", "tail", "tee", "tr", "uniq", "wc"} {
		path, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(path, filepath.Join(noJQ, tool)); err != nil {
			t.Fatal(err)
		}
	}

	const (
		cm        = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n"
		templated = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n{{- if .Values.x }}\ndata: {}\n{{- end }}\n"
		chartYAML = "apiVersion: v2\nname: x\nversion: 1.0.0\n"
		deploy    = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\nspec:\n  template:\n    spec:\n      containers:\n      - name: a\n        image: nginx:1\n"
		cert      = "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: a\n"
		widget    = "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: a\n"
		holder    = "apiVersion: example.com/v1\nkind: Bundle\nmetadata:\n  name: a\nitems: []\n"
		kustomize = "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: [../base]\n"
		// partly has a literal apiVersion and kind: the removed-API check
		// reads it and nothing else does.
		partly = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\nspec:\n  template:\n    spec:\n      containers:\n      - name: a\n        image: nginx:1\n        args: [\"${PORT}\"]\n"
	)
	// cert-manager 1.20.5 to 1.21.0 has a reviewed line in the knowledge.
	reviewedLine := []string{"cert-manager=1.20.5", "cert-manager=1.21.0"}
	kube := []string{"kubernetes=1.24.17", "kubernetes=1.25.3"}
	sameKube := []string{"kubernetes=1.25.3", "kubernetes=1.25.3"}
	certManager := []string{"cert-manager=1.14.0", "cert-manager=1.15.0"}
	keda := []string{"keda=2.15.0", "keda=2.16.0"}
	kedaChart := []string{"--chart", "keda=keda"}
	type files = map[string]string
	cases := []struct {
		name     string
		files    files // path below the input directory
		links    map[string]string
		versions []string // from, to
		extra    []string
		scope    bool // resource scope declared complete
		// blocked is the exit under --fail-on blocked: 0 something was
		// checked, 11 nothing was, 2 the input is refused.
		blocked int
		// checked: exit 11 although something of the input was checked.
		checked bool
	}{
		{name: "empty directory", versions: kube, blocked: 2},
		{name: "comments only", files: files{"a.yaml": "# nothing\n"}, versions: kube, blocked: 2},
		{name: "empty file", files: files{"a.yaml": ""}, versions: kube, blocked: 2},
		{name: "null documents", files: files{"a.yaml": "---\n---\nnull\n"}, versions: kube, blocked: 2},
		{name: "templated file only", files: files{"a.yaml": templated}, versions: kube, blocked: 11},
		{name: "chart not rendered", files: files{"Chart.yaml": chartYAML, "values.yaml": "replicas: 1\n", "templates/a.yaml": templated}, versions: kube, blocked: 11},
		{name: "Chart.yaml only", files: files{"Chart.yaml": chartYAML}, versions: kube, blocked: 11},
		{name: "other file names only", files: files{"notes.txt": "x\n", "a.tpl": "y\n"}, versions: kube, blocked: 11},
		{name: "README only", files: files{"README.md": "# x\n"}, versions: kube, blocked: 2},
		{name: "hidden directory only", files: files{".h/a.yaml": cm}, versions: kube, blocked: 11},
		{name: "symlink only", links: map[string]string{"a.yaml": "/dev/null"}, versions: kube, blocked: 11},
		{name: "values.yaml only", files: files{"values.yaml": "replicas: 1\n"}, versions: kube, blocked: 11},
		{name: "ScanConfig only", files: files{"prufyx.yaml": "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\n"}, versions: kube, blocked: 11},
		{name: "foreign custom resource only", files: files{"a.yaml": widget}, versions: kube, blocked: 11},
		{name: "foreign custom resource beside templated", files: files{"a.yaml": widget, "b.yaml": templated}, versions: kube, blocked: 11},
		{name: "empty List", files: files{"a.yaml": "apiVersion: v1\nkind: List\nitems: []\n"}, versions: kube, blocked: 11},
		{name: "nested list only", files: files{"a.yaml": "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: List\n  items: []\n"}, versions: kube, blocked: 11},
		{name: "paginated empty list", files: files{"a.yaml": "apiVersion: v1\nkind: ConfigMapList\nmetadata:\n  continue: abc\nitems: []\n"}, versions: kube, blocked: 11},
		{name: "object holding items only", files: files{"a.yaml": holder}, versions: kube, blocked: 11},
		{name: "kustomization only", files: files{"kustomization.yaml": kustomize}, versions: kube, blocked: 11},
		{name: "kustomization beside values.yaml", files: files{"kustomization.yaml": kustomize, "values.yaml": "replicas: 1\n"}, versions: kube, blocked: 11},
		{name: "kubeconfig only", files: files{"config.yaml": "apiVersion: v1\nkind: Config\nclusters: []\n"}, versions: kube, blocked: 11},
		{name: "skaffold configuration only", files: files{"skaffold.yaml": "apiVersion: skaffold/v4beta11\nkind: Config\n"}, versions: kube, blocked: 11},
		{name: "kustomization, reviewed line, scope complete", files: files{"kustomization.yaml": kustomize}, versions: reviewedLine, scope: true, blocked: 11},
		{name: "ConfigMap, reviewed line, scope complete", files: files{"a.yaml": cm}, versions: reviewedLine, scope: true, blocked: 11},
		{name: "ConfigMap, no served list for the target", files: files{"a.yaml": cm}, versions: []string{"kubernetes=1.98.0", "kubernetes=1.99.0"}, blocked: 11},
		{name: "unparseable file only", files: files{"a.yaml": "foo: [\n"}, versions: kube, blocked: 2},
		{name: "templated, kubelet declared", files: files{"a.yaml": templated}, versions: kube, extra: []string{"--kubelet-version-min", "1.24.17"}, blocked: 11},
		{name: "same version, templated", files: files{"a.yaml": templated}, versions: sameKube, blocked: 11},
		{name: "not covered component", files: files{"a.yaml": deploy}, versions: []string{"nginx=1.0.0", "nginx=1.1.0"}, blocked: 2},
		{name: "component without scan rules", files: files{"a.yaml": deploy}, versions: []string{"falco=0.40.0", "falco=0.41.0"}, blocked: 11},
		{name: "other version scheme", files: files{"a.yaml": deploy}, versions: []string{"linkerd=edge-24.1.1", "linkerd=edge-24.2.1"}, blocked: 11},
		{name: "cert-manager, no custom resource of it", files: files{"a.yaml": deploy}, versions: certManager, blocked: 11},
		{name: "cert-manager, foreign custom resource", files: files{"a.yaml": widget}, versions: certManager, blocked: 11},
		{name: "cert-manager, its Certificate", files: files{"a.yaml": cert}, versions: certManager, blocked: 11},
		{name: "cert-manager, templated", files: files{"a.yaml": templated}, versions: certManager, blocked: 11},
		{name: "patch step, templated", files: files{"a.yaml": templated}, versions: []string{"cert-manager=1.15.0", "cert-manager=1.15.1"}, blocked: 11},
		{name: "chart declared, empty directory", versions: keda, extra: kedaChart, blocked: 11},
		{name: "chart declared, not rendered", files: files{"Chart.yaml": chartYAML, "templates/a.yaml": templated}, versions: keda, extra: kedaChart, blocked: 11},
		// Controls: something of the input was read and checked.
		{name: "one ConfigMap", files: files{"a.yaml": cm}, versions: kube, blocked: 0},
		{name: "Certificate on a reviewed line", files: files{"a.yaml": cert}, versions: reviewedLine, scope: true, blocked: 0},
		// Something was checked, but the unread template keeps exit 11.
		{name: "ConfigMap beside templated", files: files{"a.yaml": cm, "b.yaml": templated}, versions: kube, blocked: 11, checked: true},
		// A partly read document is not checked: alone it fails as nothing
		// checked, beside a checked object it does not change the exit code.
		{name: "partly read only", files: files{"a.yaml": partly}, versions: kube, blocked: 11},
		{name: "ConfigMap beside partly read", files: files{"a.yaml": cm, "b.yaml": partly}, versions: kube, blocked: 0},
		{name: "partly read beside templated", files: files{"a.yaml": partly, "b.yaml": templated}, versions: kube, blocked: 11},
		{name: "same version, ConfigMap", files: files{"a.yaml": cm}, versions: sameKube, blocked: 0},
		{name: "ConfigMap beside a component without rules", files: files{"a.yaml": cm}, versions: kube, extra: []string{"--from", "falco=0.40.0", "--to", "falco=0.41.0"}, blocked: 0},
	}
	for _, tc := range cases {
		input := t.TempDir()
		for name, text := range tc.files {
			path := filepath.Join(input, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		for name, target := range tc.links {
			if err := os.Symlink(target, filepath.Join(input, name)); err != nil {
				t.Fatal(err)
			}
		}
		kubernetes := strings.HasPrefix(tc.versions[0], "kubernetes=")
		args := []string{"scan", input, "--from", tc.versions[0], "--to", tc.versions[1], "--knowledge", "embedded"}
		if kubernetes {
			args = append(args, "--distribution", "official_upstream", "--resource-scope-complete=true", "--target-api-apply-required=true")
		}
		args = append(args, tc.extra...)
		if tc.scope {
			args = append(args, "--resource-scope-complete")
		}
		run := func(more ...string) (int, []byte, string) {
			command := exec.Command(binary, append(append([]string{}, args...), more...)...)
			var stderr strings.Builder
			command.Stderr = &stderr
			out, err := command.Output()
			var exit *exec.ExitError
			if err != nil && !errors.As(err, &exit) {
				t.Fatal(err)
			}
			return command.ProcessState.ExitCode(), out, stderr.String()
		}
		unknown, out, stderr := run("--format", "json")
		blocked, _, note := run("--fail-on", "blocked")
		none, _, _ := run("--fail-on", "none")
		wantUnknown, wantNone := 11, 0
		if tc.blocked == 2 {
			wantUnknown, wantNone = 2, 2
		}
		if unknown != wantUnknown || blocked != tc.blocked || none != wantNone {
			t.Errorf("%s: exit unknown=%d blocked=%d none=%d, want %d %d %d\n%s", tc.name, unknown, blocked, none, wantUnknown, tc.blocked, wantNone, stderr)
		}
		nothing := tc.blocked == 11 && !tc.checked
		// The step names an unread template before nothing-checked.
		why := "nothing of the input was checked"
		for _, text := range tc.files {
			if text == templated {
				why = "some template documents were not read"
			}
		}
		if tc.blocked != 2 {
			var report struct {
				Summary struct{ NothingChecked bool }
			}
			if err := json.Unmarshal(out, &report); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			if got := report.Summary.NothingChecked; got != nothing {
				t.Errorf("%s: summary.nothingChecked %v", tc.name, got)
			}
			if got := strings.Contains(note, "nothing of the input was checked"); got != nothing {
				t.Errorf("%s: note under --fail-on blocked %v: %s", tc.name, got, note)
			}
		}

		// The action has no input for a chart or for further versions.
		if len(tc.extra) != 0 {
			continue
		}
		for tools, path := range map[string]string{"jq": os.Getenv("PATH"), "no jq": noJQ} {
			for _, failOn := range []string{"blocked", "blocked,unknown", "none"} {
				env := []string{
					"PATH=" + path, "HOME=" + t.TempDir(), "RUNNER_TEMP=" + runner, "GITHUB_OUTPUT=" + filepath.Join(t.TempDir(), "output"),
					"PRUFYX_IN_PATHS=" + input, "PRUFYX_IN_FROM=" + tc.versions[0], "PRUFYX_IN_TO=" + tc.versions[1], "PRUFYX_IN_FAIL_ON=" + failOn,
				}
				if kubernetes {
					env = append(env, "PRUFYX_IN_DISTRIBUTION=official_upstream", "PRUFYX_IN_RESOURCE_SCOPE_COMPLETE=true", "PRUFYX_IN_TARGET_API_APPLY_REQUIRED=true")
				}
				if tc.scope {
					env = append(env, "PRUFYX_IN_RESOURCE_SCOPE_COMPLETE=true")
				}
				command := exec.Command(bash, script)
				command.Env = env
				log, _ := command.CombinedOutput()
				code := command.ProcessState.ExitCode()
				green := tc.blocked != 2 && (failOn == "none" || failOn == "blocked" && tc.blocked == 0)
				if (code == 0) != green {
					t.Errorf("%s (%s, fail-on %s): step exit %d, want green %v\n%s", tc.name, tools, failOn, code, green, log)
				}
				if failOn == "blocked" && tc.blocked == 11 && !bytes.Contains(log, []byte(why)) {
					t.Errorf("%s (%s): the log does not say why\n%s", tc.name, tools, log)
				}
			}
		}
	}
}
