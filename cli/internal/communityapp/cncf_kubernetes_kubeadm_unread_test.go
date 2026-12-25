// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
)

// kubeadmCheck runs the component check over one kubeadm configuration and one
// kubelet file, with every scope declared complete.
func kubeadmCheck(t *testing.T, kubeadm string, extra ...string) (int, string, string) {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "cluster.yaml")
	writeCNCFFileAt(t, config, []byte(kubeadm))
	kubelet := filepath.Join(dir, "kubelet.env")
	writeCNCFFileAt(t, kubelet, []byte("KUBELET_KUBEADM_ARGS=\"--node-ip=10.9.8.7\"\n"))
	selection := filepath.Join(dir, "selection.yaml")
	writeCNCFFileAt(t, selection, []byte("apiVersion: prufyx.io/kubernetes-component-config/v1alpha1\nkind: ComponentConfigSelection\n"+
		"complete: [kube-apiserver, kube-controller-manager, kube-scheduler, kubelet, kube-proxy, kubeadm, static-pods, workloads]\n"+
		"declarations: {minimumKubeletVersion: 1.23.17, kubeletNoConfigFile: true, kubeletNoConfigDir: true, linuxNodeCgroupV1: false}\n"+
		"sources:\n- {scope: kubeadm, format: kubeadm-config, path: "+config+"}\n- {scope: kubelet, format: kubelet-env, path: "+kubelet+"}\n"))
	return runCNCFCLI(t, componentConfigArgs(selection, extra...)...)
}

// TestKubernetesComponentConfigCheckNamesUnreadKubeadmSettings: a kubeadm
// setting no rule reads is named, keeps the check from exit 0, and no value of
// it reaches the output.
func TestKubernetesComponentConfigCheckNamesUnreadKubeadmSettings(t *testing.T) {
	t.Parallel()
	const plain = "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\n"
	controlCode, control, _ := kubeadmCheck(t, plain)
	if strings.Contains(control, "kubeadm setting that no rule reads") {
		t.Fatalf("unexpected note: %s", control)
	}
	t.Logf("control exit %d\n%s", controlCode, control)
	for name, kubeadm := range map[string]string{
		"map form":   plain + "etcd:\n  local:\n    extraArgs: {peer-key-file: SENTINELVALUE}\n",
		"list form":  "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd:\n  local:\n    extraArgs: [{name: peer-key-file, value: SENTINELVALUE}]\n",
		"config map": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config}\ndata:\n  ClusterConfiguration: |\n    apiVersion: kubeadm.k8s.io/v1beta3\n    kind: ClusterConfiguration\n    etcd:\n      local:\n        extraArgs: {peer-key-file: SENTINELVALUE}\n",
		// The first document cannot be routed; the second is still named.
		"after a refused document": "apiVersion: kubeadm.k8s.io/v9\nkind: InitConfiguration\n---\n" + plain + "etcd:\n  local:\n    extraArgs: {peer-key-file: SENTINELVALUE}\n",
		"cluster api":                     "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlane\nmetadata: {name: cp}\nspec:\n  kubeadmConfigSpec:\n    clusterConfiguration:\n      etcd:\n        local:\n          extraArgs: {peer-key-file: SENTINELVALUE}\n",
		"list":                            "apiVersion: v1\nkind: List\nitems:\n- apiVersion: kubeadm.k8s.io/v1beta3\n  kind: ClusterConfiguration\n  etcd:\n    local:\n      extraArgs: {peer-key-file: SENTINELVALUE}\n",
		"config map with a variable":      "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config}\ndata:\n  ClusterConfiguration: |\n    apiVersion: kubeadm.k8s.io/v1beta3\n    kind: ClusterConfiguration\n    clusterName: ${NAME}\n    etcd:\n      local:\n        extraArgs: {peer-key-file: SENTINELVALUE}\n",
	} {
		for _, format := range []string{"human", "json"} {
			code, stdout, stderr := kubeadmCheck(t, kubeadm, "--format", format)
			note := stdout
			if format == "json" {
				note = stderr
			}
			if code == ExitOK || !strings.Contains(note, "kubeadm setting that no rule reads: ClusterConfiguration etcd.local.extraArgs\n") ||
				!strings.Contains(note, "next action: check these settings against the etcd release notes for your target\n") {
				t.Errorf("%s %s: code=%d stdout=%q stderr=%q", name, format, code, stdout, stderr)
			}
			if all := stdout + stderr; strings.Contains(all, "SENTINELVALUE") || strings.Contains(all, "peer-key-file") {
				t.Errorf("%s %s: a setting crossed the output: %s", name, format, all)
			}
		}
	}
	// An empty list or text holds no setting.
	for _, empty := range []string{"etcd: []\n", "etcd:\n  local: []\n", "etcd: \"\"\n", "apiServer: \"\"\n"} {
		if _, stdout, _ := kubeadmCheck(t, plain+empty); strings.Contains(stdout, "kubeadm setting that no rule reads") {
			t.Errorf("%q: a field that is not there is named: %s", empty, stdout)
		}
	}
	unread := []cncfprepare.KubeadmUnreadSetting{{Field: "etcd.local.extraArgs", Component: "etcd"}}
	for _, c := range []struct {
		unread   []cncfprepare.KubeadmUnreadSetting
		in, want int
	}{{unread, ExitOK, ExitUnknown}, {unread, ExitBlocked, ExitBlocked}, {unread, ExitIntegrity, ExitIntegrity}, {nil, ExitOK, ExitOK}} {
		if _, got := kubeadmUnreadNote(c.unread, c.in); got != c.want {
			t.Errorf("exit %d with %d unread: %d, want %d", c.in, len(c.unread), got, c.want)
		}
	}
	code, stdout, _ := kubeadmCheck(t, plain+"apiServer:\n  extraEnvs: [{name: A, value: SENTINELVALUE}]\n")
	if code == ExitOK || !strings.Contains(stdout, "ClusterConfiguration apiServer.extraEnvs\n") || strings.Contains(stdout, "SENTINELVALUE") {
		t.Errorf("code=%d stdout=%q", code, stdout)
	}
}
