// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestRemovedTableRows: every row of the table says from which release, where
// the thing stands and which upstream source says so.
func TestRemovedTableRows(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	carriers := []string{"volume", "provisioner", "host-socket", "flag", "flag-value", "admission-plugin", "config-api", "config-field", "scheduler-plugin", "annotation", "feature-gate"}
	for i, row := range rows {
		id := fmt.Sprintf("row %d (%s %s %v)", i, row.Release, row.Carrier, row.Names)
		minor, ok := strings.CutPrefix(row.Release, "1.")
		if n, err := strconv.Atoi(minor); !ok || err != nil || n < 16 || n > 37 {
			t.Errorf("%s: release", id)
		}
		if !slices.Contains(carriers, row.Carrier) {
			t.Errorf("%s: carrier", id)
		}
		if !strings.HasPrefix(row.Source, "https://github.com/kubernetes/") && !strings.HasPrefix(row.Source, "https://kubernetes.io/docs/") {
			t.Errorf("%s: source %q", id, row.Source)
		}
		complete := true
		switch row.Carrier {
		case "volume", "provisioner", "host-socket", "admission-plugin", "annotation":
			complete = len(row.Names) > 0
		case "flag":
			complete = len(row.Names) > 0 && len(row.Components) > 0
		case "feature-gate":
			complete = len(row.Names) > 0 && len(row.Components) > 0 && len(row.Seen) == len(row.Components)
		case "flag-value":
			complete = len(row.Names) > 0 && len(row.Components) > 0 && len(row.Values)+len(row.Except) > 0
		case "config-api":
			complete = row.APIVersion != "" && len(row.Kinds) > 0
		case "config-field":
			complete = row.Path != "" && len(row.Kinds) > 0
		case "scheduler-plugin":
			complete = len(row.Names) > 0 && len(row.Kinds) > 0
		}
		if !complete {
			t.Errorf("%s: the row cannot match anything", id)
		}
		for _, component := range row.Components {
			if !slices.Contains(componentNames, component) {
				t.Errorf("%s: component %q", id, component)
			}
		}
	}
}

func manifestText(t *testing.T, value map[string]any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func componentPod(component string, args ...string) map[string]any {
	return map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "a"}, "spec": map[string]any{
		"containers": []any{map[string]any{"name": "c", "image": "registry.k8s.io/" + component + ":v1.0.0", "args": args}},
	}}
}

func nested(path []string, value any) any {
	if len(path) == 0 {
		return value
	}
	if path[0] == "*" {
		return []any{nested(path[1:], value)}
	}
	return map[string]any{path[0]: nested(path[1:], value)}
}

// manifestsFor builds, from a row alone, one manifest per name of the row.
func manifestsFor(t *testing.T, row removedRow) []map[string]any {
	configAPI := map[string]string{"KubeletConfiguration": "kubelet.config.k8s.io/v1beta1", "KubeProxyConfiguration": "kubeproxy.config.k8s.io/v1alpha1", "KubeSchedulerConfiguration": "kubescheduler.config.k8s.io/v1", "Config": "v1"}
	var out []map[string]any
	switch row.Carrier {
	case "volume":
		for _, name := range row.Names {
			out = append(out, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "a"}, "spec": map[string]any{
				"containers": []any{map[string]any{"name": "c"}}, "volumes": []any{map[string]any{"name": "d", name: map[string]any{}}},
			}})
		}
	case "provisioner":
		for _, name := range row.Names {
			out = append(out, map[string]any{"apiVersion": "storage.k8s.io/v1", "kind": "StorageClass", "metadata": map[string]any{"name": "a"}, "provisioner": name})
		}
	case "host-socket":
		out = append(out, map[string]any{"apiVersion": "v1", "kind": "PersistentVolume", "metadata": map[string]any{"name": "a"}, "spec": map[string]any{"hostPath": map[string]any{"path": "/var/run/docker.sock"}}})
	case "flag", "flag-value":
		value := "x"
		if len(row.Values) > 0 {
			value = row.Values[0]
		}
		for _, component := range row.Components {
			for _, name := range row.Names {
				out = append(out, componentPod(component, "--"+name+"="+value))
			}
		}
	case "feature-gate":
		for _, component := range row.Components {
			for _, name := range row.Names {
				out = append(out, componentPod(component, "--feature-gates="+name+"=true"))
			}
		}
	case "admission-plugin":
		for _, name := range row.Names {
			out = append(out, componentPod("kube-apiserver", "--enable-admission-plugins="+name))
		}
	case "config-api":
		for _, kind := range row.Kinds {
			out = append(out, map[string]any{"apiVersion": row.APIVersion, "kind": kind})
		}
	case "config-field":
		value := "x"
		if len(row.Values) > 0 {
			value = row.Values[0]
		}
		document, ok := nested(strings.Split(row.Path, "."), value).(map[string]any)
		if !ok {
			t.Fatalf("path %q", row.Path)
		}
		document["kind"], document["apiVersion"] = row.Kinds[0], configAPI[row.Kinds[0]]
		out = append(out, document)
	case "scheduler-plugin":
		for _, name := range row.Names {
			out = append(out, map[string]any{"apiVersion": configAPI[row.Kinds[0]], "kind": row.Kinds[0],
				"profiles": []any{map[string]any{"plugins": map[string]any{"multiPoint": map[string]any{"enabled": []any{map[string]any{"name": name}}}}}}})
		}
	case "annotation":
		for _, name := range row.Names {
			key := name
			if strings.HasSuffix(key, "/") {
				key += "c"
			}
			kind := "Pod"
			if len(row.Kinds) > 0 {
				kind = row.Kinds[0]
			}
			out = append(out, map[string]any{"apiVersion": "v1", "kind": kind, "metadata": map[string]any{"name": "a", "annotations": map[string]any{key: "v"}}})
		}
	}
	return out
}

// TestEveryRemovedRowNeverPasses: for every row, a manifest that holds the
// thing does not pass the upgrade across the row's release.
func TestEveryRemovedRowNeverPasses(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	for i, row := range rows {
		release := "1." + strconv.FormatUint(row.minor, 10)
		before := "1." + strconv.FormatUint(row.minor-1, 10)
		for j, manifest := range manifestsFor(t, row) {
			t.Run(fmt.Sprintf("%s/%s/%d.%d", release, row.Carrier, i, j), func(t *testing.T) {
				_, paths := files(t, map[string]string{"m.yaml": manifestText(t, manifest)})
				result := mustScan(t, nil, kubernetesPair(paths, before+".0", release+".0")...)
				text := gapText(result.Report, "")
				// An option value removed by an earlier row too is named
				// once, with the earlier release.
				named := []string{row.Source}
				if row.Carrier == "flag-value" {
					named = nil
					for _, name := range row.Names {
						named = append(named, "--"+name)
					}
				}
				if result.Exit == scanreport.ExitPass || !slices.ContainsFunc(named, func(word string) bool { return strings.Contains(text, word) }) && !strings.Contains(text, "in-tree driver") {
					t.Fatalf("exit %d, gaps:\n%s", result.Exit, text)
				}
			})
		}
	}
}

// TestFeatureGatesAreNotJudged: a component that sets feature gates is UNKNOWN
// across any release line, in every carrier, and not on a patch upgrade.
func TestFeatureGatesAreNotJudged(t *testing.T) {
	t.Parallel()
	configMap := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kube-proxy, namespace: kube-system}\ndata:\n  config.conf: |\n    apiVersion: kubeproxy.config.k8s.io/v1alpha1\n    kind: KubeProxyConfiguration\n    featureGates: {SomeGate: true}\n"
	for name, manifest := range map[string]string{
		"flag":      manifestText(t, componentPod("kube-scheduler", "--feature-gates=SomeGate=true")),
		"config":    "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nfeatureGates: {SomeGate: false}\n",
		"configmap": configMap,
		"kubeadm":   "apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs:\n  - {name: feature-gates, value: SomeGate=true}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": manifest})
			result := mustScan(t, nil, kubernetesPair(paths, "1.30.0", "1.31.0")...)
			if result.Exit == scanreport.ExitPass || !strings.Contains(gapText(result.Report, ""), "feature gates") {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, gapText(result.Report, ""))
			}
			patch := mustScan(t, nil, kubernetesPair(paths, "1.30.0", "1.30.5")...)
			if strings.Contains(gapText(patch.Report, ""), "feature gates") {
				t.Errorf("patch upgrade: %s", gapText(patch.Report, ""))
			}
		})
	}
}

// TestOtherProjectsAreNotRead: the same words outside their carrier say
// nothing: another project's options, annotations, keys and ConfigMap text.
func TestOtherProjectsAreNotRead(t *testing.T) {
	t.Parallel()
	for name, manifest := range map[string]string{
		"other controller": "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: a}\nspec:\n  selector: {matchLabels: {a: b}}\n  template:\n    metadata: {labels: {a: b}}\n    spec:\n      containers:\n      - name: controller\n        image: quay.io/jetstack/cert-manager-controller:v1.15.0\n        args: [\"--feature-gates=A=true\", \"--port=9402\", \"--address=0.0.0.0\", \"--logtostderr\", \"--log-dir=/x\", \"--insecure-port=0\", \"--cloud-provider=aws\", \"--containerd=/x\"]\n",
		"a proxy sidecar":  "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: kube-rbac-proxy\n    image: quay.io/brancz/kube-rbac-proxy:v0.18.0\n    args: [\"--logtostderr=true\", \"--port=8443\"]\n",
		"an option value that ends like a component": "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: agent\n    image: example.org/agent:v1\n    args: [\"--kubeconfig=/var/lib/kube-proxy\", \"--port=1\", \"--feature-gates=A=true\"]\n",
		"words in text":  "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata:\n  notes: \"rbd cephfs PodSecurityPolicy --insecure-port docker.sock featureGates\"\n",
		"keys elsewhere": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, labels: {rbd: cephfs}}\ndata: {rbd: glusterfs, provisioner: kubernetes.io/rbd}\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": manifest})
			result := mustScan(t, nil, kubernetesPair(paths, "1.23.0", "1.24.0")...)
			later := mustScan(t, nil, kubernetesPair(paths, "1.30.0", "1.31.0")...)
			for _, r := range []Result{result, later} {
				if r.Exit != scanreport.ExitPass {
					t.Errorf("exit %d, gaps:\n%s", r.Exit, gapText(r.Report, ""))
				}
			}
		})
	}
}
