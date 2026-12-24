// SPDX-License-Identifier: AGPL-3.0-only

package actionscript

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestNothingReadInventory logs what the program and the action do today with
// each way of reading nothing. It asserts nothing yet.
func TestNothingReadInventory(t *testing.T) {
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
	binary := filepath.Join(work, "bin", "prufyx")
	build := exec.Command("go", "build", "-o", binary, "github.com/prufyx/prufyx/cli/cmd/prufyx-community")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	const (
		cm        = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n"
		templated = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {{ .Release.Name }}\n{{- if .Values.x }}\ndata: {}\n{{- end }}\n"
		chartYAML = "apiVersion: v2\nname: x\nversion: 1.0.0\n"
		deploy    = "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: a\nspec:\n  template:\n    spec:\n      containers:\n      - name: a\n        image: nginx:1\n"
		cert      = "apiVersion: cert-manager.io/v1\nkind: Certificate\nmetadata:\n  name: a\n"
		widget    = "apiVersion: example.com/v1\nkind: Widget\nmetadata:\n  name: a\n"
	)
	kube := []string{"kubernetes=1.24.17", "kubernetes=1.25.3"}
	certManager := []string{"cert-manager=1.14.0", "cert-manager=1.15.0"}
	cases := []struct {
		name     string
		files    map[string]string // path below the input directory
		links    map[string]string
		versions []string // from, to
		extra    []string
	}{
		{name: "empty directory", versions: kube},
		{name: "comments only", files: map[string]string{"a.yaml": "# nothing\n"}, versions: kube},
		{name: "empty file", files: map[string]string{"a.yaml": ""}, versions: kube},
		{name: "null documents", files: map[string]string{"a.yaml": "---\n---\nnull\n"}, versions: kube},
		{name: "templated file only", files: map[string]string{"a.yaml": templated}, versions: kube},
		{name: "chart not rendered", files: map[string]string{"Chart.yaml": chartYAML, "values.yaml": "replicas: 1\n", "templates/a.yaml": templated}, versions: kube},
		{name: "Chart.yaml only", files: map[string]string{"Chart.yaml": chartYAML}, versions: kube},
		{name: "other file names only", files: map[string]string{"notes.txt": "x\n", "a.tpl": "y\n"}, versions: kube},
		{name: "README only", files: map[string]string{"README.md": "# x\n"}, versions: kube},
		{name: "hidden directory only", files: map[string]string{".h/a.yaml": cm}, versions: kube},
		{name: "symlink only", links: map[string]string{"a.yaml": "/dev/null"}, versions: kube},
		{name: "values.yaml only", files: map[string]string{"values.yaml": "replicas: 1\n"}, versions: kube},
		{name: "ScanConfig only", files: map[string]string{"prufyx.yaml": "apiVersion: prufyx.io/v1alpha1\nkind: ScanConfig\n"}, versions: kube},
		{name: "foreign custom resource only", files: map[string]string{"a.yaml": widget}, versions: kube},
		{name: "empty List", files: map[string]string{"a.yaml": "apiVersion: v1\nkind: List\nitems: []\n"}, versions: kube},
		{name: "nested list only", files: map[string]string{"a.yaml": "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: List\n  items: []\n"}, versions: kube},
		{name: "paginated empty list", files: map[string]string{"a.yaml": "apiVersion: v1\nkind: ConfigMapList\nmetadata:\n  continue: abc\nitems: []\n"}, versions: kube},
		{name: "unparseable file only", files: map[string]string{"a.yaml": "foo: [\n"}, versions: kube},
		{name: "one ConfigMap (control)", files: map[string]string{"a.yaml": cm}, versions: kube},
		{name: "ConfigMap beside templated (partial)", files: map[string]string{"a.yaml": cm, "b.yaml": templated}, versions: kube},
		{name: "not covered component", files: map[string]string{"a.yaml": deploy}, versions: []string{"nginx=1.0.0", "nginx=1.1.0"}},
		{name: "no scan rules component", files: map[string]string{"a.yaml": deploy}, versions: []string{"falco=0.40.0", "falco=0.41.0"}},
		{name: "other version scheme", files: map[string]string{"a.yaml": deploy}, versions: []string{"linkerd=edge-24.1.1", "linkerd=edge-24.2.1"}},
		{name: "cert-manager, no custom resource of it", files: map[string]string{"a.yaml": deploy}, versions: certManager},
		{name: "cert-manager, foreign custom resource", files: map[string]string{"a.yaml": widget}, versions: certManager},
		{name: "cert-manager, its Certificate", files: map[string]string{"a.yaml": cert}, versions: certManager},
		{name: "cert-manager, templated", files: map[string]string{"a.yaml": templated}, versions: certManager},
		{name: "patch step, templated", files: map[string]string{"a.yaml": templated}, versions: []string{"cert-manager=1.15.0", "cert-manager=1.15.1"}},
		{name: "same version, templated", files: map[string]string{"a.yaml": templated}, versions: []string{"kubernetes=1.25.3", "kubernetes=1.25.3"}},
		{name: "same version, ConfigMap", files: map[string]string{"a.yaml": cm}, versions: []string{"kubernetes=1.25.3", "kubernetes=1.25.3"}},
		{name: "chart declared, empty directory", versions: []string{"keda=2.15.0", "keda=2.16.0"}, extra: []string{"--chart", "keda=keda"}},
		{name: "chart declared, not rendered", files: map[string]string{"Chart.yaml": chartYAML, "templates/a.yaml": templated}, versions: []string{"keda=2.15.0", "keda=2.16.0"}, extra: []string{"--chart", "keda=keda"}},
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
		args := []string{"scan", input, "--from", tc.versions[0], "--to", tc.versions[1], "--knowledge", "embedded"}
		if strings.HasPrefix(tc.versions[0], "kubernetes=") {
			args = append(args, "--distribution", "official_upstream", "--resource-scope-complete=true", "--target-api-apply-required=true")
		}
		args = append(args, tc.extra...)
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
		blocked, _, _ := run("--fail-on", "blocked")
		none, _, _ := run("--fail-on", "none")
		var report struct {
			Headline string
			Summary  struct{ DocumentsRead, DocumentsOmitted, Hops, Passes, ComponentsWithRules int }
			Gaps     []struct{ Reason string }
			Custom   []struct{ Status string } `json:"customResources"`
		}
		info := strings.ReplaceAll(strings.TrimSpace(stderr), "\n", " ")
		if json.Unmarshal(out, &report) == nil {
			reasons := map[string]bool{}
			for _, gap := range report.Gaps {
				reasons[gap.Reason] = true
			}
			data, _ := json.Marshal(report.Summary)
			keys, _ := json.Marshal(reasons)
			custom, _ := json.Marshal(report.Custom)
			info = report.Headline + " " + string(data) + " " + string(keys) + " " + string(custom)
		}

		step := func(failOn string) string {
			output := filepath.Join(t.TempDir(), "output")
			command := exec.Command(bash, script)
			env := []string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "RUNNER_TEMP=" + runner, "GITHUB_OUTPUT=" + output,
				"PRUFYX_IN_PATHS=" + input, "PRUFYX_IN_FROM=" + tc.versions[0], "PRUFYX_IN_TO=" + tc.versions[1], "PRUFYX_IN_FAIL_ON=" + failOn,
			}
			if strings.HasPrefix(tc.versions[0], "kubernetes=") {
				env = append(env, "PRUFYX_IN_DISTRIBUTION=official_upstream", "PRUFYX_IN_RESOURCE_SCOPE_COMPLETE=true", "PRUFYX_IN_TARGET_API_APPLY_REQUIRED=true")
			}
			command.Env = env
			_ = command.Run()
			if command.ProcessState.ExitCode() == 0 {
				return "green"
			}
			return "red"
		}
		action := "-"
		if len(tc.extra) == 0 {
			action = "blocked=" + step("blocked") + " default=" + step("blocked,unknown")
		}
		t.Logf("ROW %s | cli unknown=%d blocked=%d none=%d | action %s | %s", tc.name, unknown, blocked, none, action, info)
	}
}
