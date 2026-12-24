// SPDX-License-Identifier: AGPL-3.0-only

package actionscript

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// run.sh with the real program: the kubelet inputs reach the scan, the program
// itself refuses a malformed value, and an empty input declares nothing.
func TestActionKubeletInputsWithTheProgram(t *testing.T) {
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
	build := exec.Command("go", "build", "-o", filepath.Join(work, "bin", "prufyx"), "github.com/prufyx/prufyx/cli/cmd/prufyx-community")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	manifests := t.TempDir()
	if err := os.WriteFile(filepath.Join(manifests, "a.yaml"), []byte("apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: a, namespace: default}\nspec: {schedule: \"0 2 * * *\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const notDeclared = "the lowest kubelet version is not declared"
	for name, tc := range map[string]struct {
		minimum, maximum string
		verdict          string // "" when any answer but pass and invalid-input will do
		declared         bool
	}{
		"empty":                   {"", "", "unknown", false},
		"minimum":                 {"1.34.0", "", "", true},
		"minimum and maximum":     {"1.34.0", "1.34.0", "", true},
		"two parts":               {"1.34", "", "invalid-input", false},
		"with a v":                {"v1.34.0", "", "invalid-input", false},
		"two lines":               {"1.34.0\n1.33.0", "", "invalid-input", false},
		"a second flag":           {"1.34.0 --redact", "", "invalid-input", false},
		"maximum without minimum": {"", "1.34.0", "invalid-input", false},
		"maximum below minimum":   {"1.34.0", "1.33.0", "invalid-input", false},
	} {
		t.Run(name, func(t *testing.T) {
			output := filepath.Join(t.TempDir(), "output")
			command := exec.Command(bash, script)
			command.Env = []string{
				"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "RUNNER_TEMP=" + runner, "GITHUB_OUTPUT=" + output,
				"PRUFYX_IN_PATHS=" + manifests, "PRUFYX_IN_FROM=kubernetes=1.34.0", "PRUFYX_IN_TO=kubernetes=1.35.0",
				"PRUFYX_IN_DISTRIBUTION=official_upstream", "PRUFYX_IN_RESOURCE_SCOPE_COMPLETE=true", "PRUFYX_IN_TARGET_API_APPLY_REQUIRED=true",
				"PRUFYX_IN_KUBELET_VERSION_MIN=" + tc.minimum, "PRUFYX_IN_KUBELET_VERSION_MAX=" + tc.maximum,
			}
			log, _ := command.CombinedOutput()
			outputs, err := os.ReadFile(output)
			if err != nil {
				t.Fatalf("no outputs: %v\n%s", err, log)
			}
			values := map[string]string{}
			for _, line := range strings.Split(string(outputs), "\n") {
				key, value, _ := strings.Cut(line, "=")
				values[key] = value
			}
			if tc.verdict != "" && values["verdict"] != tc.verdict {
				t.Fatalf("verdict %q, want %q\n%s", values["verdict"], tc.verdict, log)
			}
			if values["verdict"] == "invalid-input" {
				if tc.verdict != "invalid-input" || command.ProcessState.ExitCode() == 0 {
					t.Fatalf("refused, step exit %d\n%s", command.ProcessState.ExitCode(), log)
				}
				return
			}
			report, err := os.ReadFile(values["report-file"])
			if err != nil {
				t.Fatalf("no report: %v\n%s", err, log)
			}
			if got := !strings.Contains(string(report), notDeclared); got != tc.declared {
				t.Fatalf("kubelet declared %v, want %v\n%s", got, tc.declared, report)
			}
		})
	}
}
