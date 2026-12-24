// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/supersedeids"
)

// TestKubernetesComponentConfigKubeletNewerThanCurrent: the component
// configuration check never passes a kubelet that is newer than the --from
// control plane, and says why.
func TestKubernetesComponentConfigKubeletNewerThanCurrent(t *testing.T) {
	t.Parallel()
	for _, row := range []struct {
		name, declarations string
		ahead              bool
	}{
		{"at current", `minimumKubeletVersion: "1.35.0"`, false},
		{"at target", `minimumKubeletVersion: "1.36.0"`, true},
		{"maximum at target", `minimumKubeletVersion: "1.35.0", maximumKubeletVersion: "1.36.0"`, true},
	} {
		for _, format := range []string{"human", "json"} {
			t.Run(row.name+" "+format, func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				flags := filepath.Join(dir, "kubeadm-flags.env")
				writeCNCFFileAt(t, flags, []byte("KUBELET_KUBEADM_ARGS=\"--node-ip=10.9.8.7\"\n"))
				selection := filepath.Join(dir, "selection.yaml")
				writeCNCFFileAt(t, selection, []byte("apiVersion: prufyx.io/kubernetes-component-config/v1alpha1\nkind: ComponentConfigSelection\ncomplete: [kubelet]\ndeclarations: {"+row.declarations+"}\nsources:\n- {scope: kubelet, format: kubelet-env, path: "+flags+"}\n"))
				args := []string{"check", "cncf", "--project", "kubernetes", "--component-config", selection, "--from", "1.35.2", "--to", "1.36.0", "--distribution", "official_upstream", "--now", supersedeids.ClockString()}
				if format == "json" {
					args = append(args, "--format", "json")
				}
				code, stdout, stderr := runCNCFCLI(t, args...)
				if stderr != "" {
					t.Fatalf("stderr %q", stderr)
				}
				if format == "human" {
					if got := strings.Contains(stdout, "is newer than the current Kubernetes 1.35.2"); got != row.ahead {
						t.Fatalf("sentence %v, want %v: %s", got, row.ahead, stdout)
					}
				}
				if row.ahead && code == ExitOK {
					t.Fatalf("exit 0: %s", stdout)
				}
			})
		}
	}
}
