// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// TestKubernetesComponentConfigKubeletAge: on steps without a skew rule, a
// kubelet older than the limit blocks and three minors behind is UNKNOWN, both
// said in words.
func TestKubernetesComponentConfigKubeletAge(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name, from, to, kubelet, says string
		code                          int
	}{
		{"oldest allowed", "1.23.17", "1.24.0", "1.22.0", "", ExitUnknown},
		{"too old", "1.23.17", "1.24.0", "1.20.0", "declared kubelet 1.20.0 is too old for Kubernetes 1.24.0", ExitBlocked},
		{"older major", "1.23.17", "1.24.0", "0.22.0", "declared kubelet 0.22.0 is too old for Kubernetes 1.24.0", ExitBlocked},
		{"three behind", "1.30.4", "1.31.0", "1.28.0", "declared kubelet 1.28.0 is three minors behind Kubernetes 1.31.0", ExitUnknown},
	} {
		for _, format := range []string{"human", "json"} {
			t.Run(row.name+" "+format, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				flags := filepath.Join(dir, "kubeadm-flags.env")
				writeCNCFFileAt(t, flags, []byte("KUBELET_KUBEADM_ARGS=\"--node-ip=10.9.8.7\"\n"))
				selection := filepath.Join(dir, "selection.yaml")
				writeCNCFFileAt(t, selection, []byte("apiVersion: prufyx.io/kubernetes-component-config/v1alpha1\nkind: ComponentConfigSelection\ncomplete: [kubelet]\ndeclarations: {minimumKubeletVersion: \""+row.kubelet+"\"}\nsources:\n- {scope: kubelet, format: kubelet-env, path: "+flags+"}\n"))
				args := []string{"check", "cncf", "--project", "kubernetes", "--component-config", selection, "--from", row.from, "--to", row.to, "--distribution", "official_upstream", "--now", supersedeids.ClockString()}
				if format == "json" {
					args = append(args, "--format", "json")
				}
				code, stdout, stderr := runCNCFCLI(t, args...)
				said := stdout
				if format == "json" {
					said = stderr
					if !json.Valid([]byte(stdout)) {
						t.Fatalf("stdout %q", stdout)
					}
				}
				if row.says != "" && !strings.Contains(said, row.says) || row.says == "" && (strings.Contains(said, "too old") || strings.Contains(said, "three minors")) {
					t.Fatalf("want %q: stdout %q stderr %q", row.says, stdout, stderr)
				}
				if code != row.code {
					t.Fatalf("exit %d, want %d: %s", code, row.code, stdout)
				}
			})
		}
	}
}

// TestKubernetesInputDeclaredSkewWithoutARule: check --input on a step without
// a skew rule. Declaring the skew unsupported blocks, stating nothing is
// UNKNOWN, only a stated supported skew passes.
func TestKubernetesInputDeclaredSkewWithoutARule(t *testing.T) {
	t.Parallel()
	const fact = "component.kubernetes.kubelet_version_skew_unsupported_for_target"
	raw := []byte(`{"apiVersion":"flowcontrol.apiserver.k8s.io/v1","kind":"FlowSchema","metadata":{"name":"private-flow"}}`)
	path := writeCNCFFile(t, "kubernetes.json", raw, 0o600)
	code, canonical, stderr := runCNCFCLI(t, "prepare", "cncf", "--project", "kubernetes", "--input", path, "--from", "1.31.0", "--to", "1.32.0", "--distribution", "official_upstream", "--target-api-apply-required", "--resource-scope-complete", "--format", "input")
	if code != ExitOK || stderr != "" {
		t.Fatalf("prepare code=%d stderr=%q", code, stderr)
	}
	for _, row := range []struct {
		name           string
		declare, value bool
		want           int
		says           string
	}{
		{"not declared", false, false, ExitUnknown, "does not state the kubelet version skew"},
		{"declared supported", true, false, ExitOK, ""},
		{"declared unsupported", true, true, ExitBlocked, "BLOCKED by the version-skew policy"},
	} {
		for _, format := range []string{"human", "json"} {
			t.Run(row.name+" "+format, func(t *testing.T) {
				var document map[string]any
				if err := json.Unmarshal([]byte(canonical), &document); err != nil {
					t.Fatal(err)
				}
				if row.declare {
					addProposedBoolFact(t, document, fact, row.value)
				}
				encoded, err := json.Marshal(document)
				if err != nil {
					t.Fatal(err)
				}
				input := writeCNCFFile(t, "input.json", encoded, 0o600)
				code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "kubernetes", "--input", input, "--now", supersedeids.ClockString(), "--format", format)
				if code != row.want {
					t.Fatalf("exit %d, want %d: stdout %q stderr %q", code, row.want, stdout, stderr)
				}
				said := stdout
				if format == "json" {
					said = stderr
				}
				if row.says != "" && !strings.Contains(said, row.says) || row.says == "" && stderr != "" {
					t.Fatalf("want %q: stdout %q stderr %q", row.says, stdout, stderr)
				}
				if format == "human" && row.says != "" {
					// The meaning of the exit code gives the same reason.
					_, verbose, _ := runCNCFCLI(t, "check", "cncf", "--project", "kubernetes", "--input", input, "--now", supersedeids.ClockString(), "-v")
					meaning := fmt.Sprintf("exit %d: ", row.want)
					if !strings.Contains(verbose, meaning) || strings.Contains(verbose, "a reviewed rule blocks") || strings.Contains(verbose, "at least one rule could not be decided") || !strings.Contains(verbose[strings.Index(verbose, meaning):], "kubelet version skew") {
						t.Fatalf("exit meaning: %q", verbose)
					}
				}
			})
		}
	}
	t.Run("chain", func(t *testing.T) {
		var document map[string]any
		if err := json.Unmarshal([]byte(canonical), &document); err != nil {
			t.Fatal(err)
		}
		// Below the lines the no-minor-skip rules cover, so the end-to-end
		// pair does not block.
		setCurrentVersionForComponent(t, document, "pkg:github/kubernetes/kubernetes", "1.26.0")
		setProposedVersion(t, document, "1.28.0")
		encoded, err := json.Marshal(document)
		if err != nil {
			t.Fatal(err)
		}
		input := writeCNCFFile(t, "chain.json", encoded, 0o600)
		code, stdout, stderr := runCNCFCLI(t, "check", "cncf", "--project", "kubernetes", "--input", input, "--via", "1.27.0", "--now", supersedeids.ClockString())
		if code != ExitUnknown || !strings.Contains(stdout, "does not state the kubelet version skew") || !strings.Contains(stdout, "next action: state the kubelet version skew") {
			t.Fatalf("exit %d: stdout %q stderr %q", code, stdout, stderr)
		}
	})
}
