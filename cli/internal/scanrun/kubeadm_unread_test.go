// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// unreadSentinel stands for every value of the settings below. No output may
// hold it.
const unreadSentinel = "SENTINELVALUE"

const kubeadmUnreadWords = "kubeadm setting that no rule reads"

func kubeadmScan(t *testing.T, kubeadm, from, to string) (Result, string) {
	t.Helper()
	documents := map[string]string{"app.yaml": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers:\n      - {name: web, image: example.com/web:1}\n"}
	if kubeadm != "" {
		documents["kubeadm.yaml"] = kubeadm
	}
	_, paths := files(t, documents)
	result := mustScan(t, nil, kubernetesPair(paths, from, to)...)
	encoded, err := json.Marshal(result.Report)
	if err != nil {
		t.Fatal(err)
	}
	return result, string(encoded)
}

// TestKubeadmUnreadSettingsAreNamed: a kubeadm setting no rule reads is a named
// gap, in both kubeadm forms and wherever scan reads kubeadm configuration.
func TestKubeadmUnreadSettingsAreNamed(t *testing.T) {
	t.Parallel()
	const v3 = "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\n"
	const v4 = "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\n"
	for _, c := range []struct {
		name, kubeadm, from, to string
		fields                  []string
	}{
		{"map form", v3 + "etcd:\n  local:\n    extraArgs: {enable-v2: SENTINELVALUE, peer-key-file: SENTINELVALUE}\n", "1.30.0", "1.31.0", []string{"etcd.local.extraArgs"}},
		{"list form", v4 + "etcd:\n  local:\n    extraArgs:\n    - {name: auth-token, value: SENTINELVALUE}\n    extraEnvs:\n    - {name: ETCD_TOKEN, value: SENTINELVALUE}\n", "1.30.0", "1.31.0", []string{"etcd.local.extraArgs", "etcd.local.extraEnvs"}},
		{"component environment", v4 + "apiServer:\n  extraEnvs: [{name: A, value: SENTINELVALUE}]\ncontrollerManager:\n  extraEnvs: [{name: A, value: SENTINELVALUE}]\nscheduler:\n  extraEnvs: [{name: A, value: SENTINELVALUE}]\n", "1.30.0", "1.31.0", []string{"apiServer.extraEnvs", "controllerManager.extraEnvs", "scheduler.extraEnvs"}},
		{"patch step", v3 + "etcd:\n  local:\n    extraArgs: {enable-v2: SENTINELVALUE}\n", "1.30.0", "1.30.1", []string{"etcd.local.extraArgs"}},
		{"config map", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config, namespace: kube-system}\ndata:\n  ClusterConfiguration: |\n    apiVersion: kubeadm.k8s.io/v1beta3\n    kind: ClusterConfiguration\n    etcd:\n      local:\n        extraArgs: {enable-v2: SENTINELVALUE}\n", "1.30.0", "1.31.0", []string{"etcd.local.extraArgs"}},
		{"cluster api", "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlane\nmetadata: {name: cp}\nspec:\n  kubeadmConfigSpec:\n    clusterConfiguration:\n      etcd:\n        local:\n          extraArgs: {enable-v2: SENTINELVALUE}\n", "1.30.0", "1.31.0", []string{"etcd.local.extraArgs"}},
		{"other spelling", v3 + "etcd:\n  local:\n    extraargs: {enable-v2: SENTINELVALUE}\n", "1.30.0", "1.31.0", []string{"etcd.local.extraArgs"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			result, encoded := kubeadmScan(t, c.kubeadm, c.from, c.to)
			if result.Exit == scanreport.ExitPass {
				t.Fatalf("passed\n%s", gapText(result.Report, ""))
			}
			text := gapText(result.Report, scanreport.ReasonRuleNotDecided)
			for _, field := range c.fields {
				if !strings.Contains(text, kubeadmUnreadWords) || !strings.Contains(text, " "+field+" in ") {
					t.Errorf("no gap names %s:\n%s", field, gapText(result.Report, ""))
				}
			}
			if strings.Contains(encoded, unreadSentinel) || strings.Contains(encoded, "ETCD_TOKEN") || strings.Contains(encoded, "peer-key-file") || strings.Contains(encoded, "auth-token") {
				t.Errorf("a name or value of a setting is in the report: %s", encoded)
			}
		})
	}
}

// TestKubeadmUnreadEtcdSettingsAreNamedForAnEtcdTarget: an etcd upgrade names
// the etcd fields of a kubeadm configuration with or without a Kubernetes
// target, once each.
func TestKubeadmUnreadEtcdSettingsAreNamedForAnEtcdTarget(t *testing.T) {
	t.Parallel()
	const cluster = "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\netcd:\n  local:\n    extraArgs: {enable-v2: SENTINELVALUE}\napiServer:\n  extraEnvs: [{name: A, value: SENTINELVALUE}]\n"
	const list = "apiVersion: v1\nkind: List\nitems:\n- apiVersion: kubeadm.k8s.io/v1beta3\n  kind: ClusterConfiguration\n  etcd:\n    local:\n      extraArgs: {enable-v2: SENTINELVALUE}\n"
	etcd := []string{"--from", "etcd=3.5.17", "--to", "etcd=3.6.0", "--now", embeddedNow}
	for _, c := range []struct {
		name, kubeadm string
		kubernetes    bool
		apiServer     int
	}{
		{"etcd only", cluster, false, 0},
		{"both targets", cluster, true, 1},
		{"list", list, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"kubeadm.yaml": c.kubeadm})
			scanArgs := append(append([]string{}, paths...), etcd...)
			if c.kubernetes {
				scanArgs = append(kubernetesPair(paths, "1.30.0", "1.31.0"), "--from", "etcd=3.5.17", "--to", "etcd=3.6.0")
			}
			result := mustScan(t, nil, scanArgs...)
			text := gapText(result.Report, "")
			if result.Exit == scanreport.ExitPass || strings.Count(text, " etcd.local.extraArgs in ") != 1 || strings.Count(text, " apiServer.extraEnvs in ") != c.apiServer {
				t.Errorf("exit %d\n%s", result.Exit, text)
			}
			if strings.Contains(text, unreadSentinel) || strings.Contains(text, "enable-v2: ") {
				t.Errorf("a setting is in the report:\n%s", text)
			}
		})
	}
	_, paths := files(t, map[string]string{"kubeadm.yaml": "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\netcd:\n  local:\n    dataDir: /var/lib/etcd\n"})
	result := mustScan(t, nil, append(paths, etcd...)...)
	if strings.Contains(gapText(result.Report, ""), kubeadmUnreadWords) {
		t.Errorf("unexpected gap:\n%s", gapText(result.Report, ""))
	}
}

// TestKubeadmWithoutUnreadSettingsAddsNoGap: absent or empty settings add no
// gap of this kind, and a blocker stays.
func TestKubeadmWithoutUnreadSettingsAddsNoGap(t *testing.T) {
	t.Parallel()
	for name, kubeadm := range map[string]string{
		"no kubeadm":  "",
		"no settings": "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd:\n  local:\n    dataDir: /var/lib/etcd\n",
		"empty":       "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd:\n  local:\n    extraArgs: []\n    extraEnvs:\napiServer:\n  extraEnvs: []\n",
		"etcd list":   "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd: []\n",
		"local list":  "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd:\n  local: []\n",
		"etcd text":   "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\netcd: \"\"\n",
		"server text": "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer: \"\"\n",
	} {
		result, _ := kubeadmScan(t, kubeadm, "1.30.0", "1.31.0")
		if strings.Contains(gapText(result.Report, ""), kubeadmUnreadWords) {
			t.Errorf("%s: unexpected gap:\n%s", name, gapText(result.Report, ""))
		}
		// Without a kubeadm file this input passes, so the gap alone is what
		// the cases above add.
		if kubeadm == "" && result.Exit != scanreport.ExitPass {
			t.Errorf("%s: exit %d, want 0:\n%s", name, result.Exit, gapText(result.Report, ""))
		}
	}
	paths := breakingCase(t, "k8s-pdb-in-list")
	_, extra := files(t, map[string]string{"kubeadm.yaml": "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\netcd:\n  local:\n    extraArgs: {enable-v2: x}\n"})
	result := mustScan(t, nil, kubernetesPair(append(paths, extra...), "1.24.0", "1.25.0")...)
	if result.Exit != scanreport.ExitBlocked || !strings.Contains(gapText(result.Report, ""), kubeadmUnreadWords) {
		t.Fatalf("exit %d, want 10 with the gap\n%s", result.Exit, gapText(result.Report, ""))
	}
}
