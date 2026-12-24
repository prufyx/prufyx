// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// TestRemovedThingsInOtherShapes: Cluster API kubeadm objects, quoted option
// values, wrappers of a component and component configuration held as text in
// other spellings are read.
func TestRemovedThingsInOtherShapes(t *testing.T) {
	t.Parallel()
	psp := "apiServer:\n        extraArgs: {enable-admission-plugins: PodSecurityPolicy}\n"
	configMap := func(text string) string {
		return "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata:\n  config: |\n    " + text + "\n"
	}
	proxy := func(container string) string {
		return pod("  containers:\n  - name: c\n    image: example.org/tools:v1\n    " + container + "\n")
	}
	for _, c := range []removedCase{
		{"KubeadmControlPlane", "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlane\nmetadata: {name: a}\nspec:\n  kubeadmConfigSpec:\n    clusterConfiguration:\n      " + psp, "1.24.0", "1.25.0", "PodSecurityPolicy"},
		{"KubeadmControlPlaneTemplate", "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlaneTemplate\nmetadata: {name: a}\nspec:\n  template:\n    spec:\n      kubeadmConfigSpec:\n        clusterConfiguration:\n          apiServer:\n            extraArgs: {enable-admission-plugins: PodSecurityPolicy}\n", "1.24.0", "1.25.0", "PodSecurityPolicy"},
		{"KubeadmConfig kubelet options", "apiVersion: bootstrap.cluster.x-k8s.io/v1beta1\nkind: KubeadmConfig\nmetadata: {name: a}\nspec:\n  joinConfiguration:\n    nodeRegistration:\n      kubeletExtraArgs: {network-plugin: cni}\n", "1.23.0", "1.24.0", "--network-plugin"},
		{"KubeadmConfigTemplate", "apiVersion: bootstrap.cluster.x-k8s.io/v1beta2\nkind: KubeadmConfigTemplate\nmetadata: {name: a}\nspec:\n  template:\n    spec:\n      initConfiguration:\n        nodeRegistration:\n          kubeletExtraArgs:\n          - {name: network-plugin, value: cni}\n", "1.23.0", "1.24.0", "--network-plugin"},
		{"quoted value in a shell line", proxy("command: [sh, -c, 'exec kube-proxy --proxy-mode=\"userspace\"']"), "1.25.0", "1.26.0", "--proxy-mode=userspace"},
		{"quoted cloud provider", proxy("command: [kube-controller-manager, '--cloud-provider=\"aws\"']"), "1.26.0", "1.27.0", "--cloud-provider=aws"},
		{"tini", proxy("command: [/usr/bin/tini, --, kube-proxy, --proxy-mode=userspace]"), "1.25.0", "1.26.0", "--proxy-mode=userspace"},
		{"dumb-init", proxy("command: [dumb-init, kube-apiserver, --insecure-port=0]"), "1.23.0", "1.24.0", "--insecure-port"},
		{"dash", proxy("command: [dash, -c, 'kube-apiserver --insecure-port=0']"), "1.23.0", "1.24.0", "--insecure-port"},
		{"ash", proxy("command: [/bin/ash, -c, 'kube-apiserver --insecure-port=0']"), "1.23.0", "1.24.0", "--insecure-port"},
		{"quoted kind in a ConfigMap", configMap("apiVersion: kubeproxy.config.k8s.io/v1alpha1\n    kind: \"KubeProxyConfiguration\"\n    mode: userspace"), "1.25.0", "1.26.0", "mode userspace"},
		{"JSON in a ConfigMap", configMap(`{"apiVersion":"kubeproxy.config.k8s.io/v1alpha1","kind":"KubeProxyConfiguration","mode":"userspace"}`), "1.25.0", "1.26.0", "mode userspace"},
		{"dynamic kubelet config", proxy("command: [kubelet, --dynamic-config-dir=/x]"), "1.23.0", "1.24.0", "--dynamic-config-dir"},
		{"azureFile across 1.30", pod("  containers: [{name: c}]\n  volumes: [{name: d, azureFile: {}}]\n"), "1.29.0", "1.30.0", "azureFile"},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": c.manifest})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			if result.Exit == scanreport.ExitPass || !strings.Contains(gapText(result.Report, ""), c.named) {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, gapText(result.Report, ""))
			}
		})
	}
	for name, c := range map[string]removedCase{
		"quoted external":                 {manifest: proxy("command: [kube-controller-manager, '--cloud-provider=\"external\"']"), from: "1.31.0", to: "1.32.0"},
		"csr approver":                    {manifest: pod("  containers:\n  - name: a\n    image: example.org/kubelet-csr-approver:v1\n    args: [--logtostderr]\n"), from: "1.25.0", to: "1.26.0"},
		"healthcheck image":               {manifest: pod("  containers:\n  - name: a\n    image: example.org/kube-apiserver-healthcheck:v1\n    args: [--insecure-port=1]\n"), from: "1.23.0", to: "1.24.0"},
		"azureFile to 1.29":               {manifest: pod("  containers: [{name: c}]\n  volumes: [{name: d, azureFile: {}}]\n"), from: "1.27.0", to: "1.28.0"},
		"cluster keys of another project": {manifest: "apiVersion: example.org/v1\nkind: KubeadmControlPlane\nmetadata: {name: a}\nspec:\n  kubeadmConfigSpec:\n    clusterConfiguration:\n      apiServer:\n        extraArgs: {insecure-port: \"0\"}\n", from: "1.23.0", to: "1.24.0"},
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": c.manifest})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			text := gapText(result.Report, "")
			if strings.Contains(text, removedReason) || strings.Contains(text, "in-tree driver") || strings.Contains(text, "--logtostderr") {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, text)
			}
		})
	}
	// An arch suffix is still the component.
	_, paths := files(t, map[string]string{"m.yaml": pod("  containers:\n  - name: a\n    image: example.org/kube-apiserver-arm64:v1\n    args: [--insecure-port=1]\n")})
	if result := mustScan(t, nil, kubernetesPair(paths, "1.23.0", "1.24.0")...); !strings.Contains(gapText(result.Report, ""), "--insecure-port") {
		t.Errorf("arch image: %s", gapText(result.Report, ""))
	}
}

// TestSpanFirstLineSaysWhatWasNotChecked: the first line keeps the count of
// other unchecked areas and claims the steps are judged only when they are.
func TestSpanFirstLineSaysWhatWasNotChecked(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"m.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"})
	clean := mustScanAsIs(t, nil, kubernetesPair(paths, "1.29.0", "1.31.0")...)
	if want := "UNKNOWN: not one step, go through 1.30, 1.31; each step is judged below"; clean.Report.Headline != want {
		t.Errorf("clean: %q", clean.Report.Headline)
	}
	// Without a kubelet version no step is decided.
	open := mustScanAsIs(t, nil, append(append([]string{}, paths...), "--from", "kubernetes=1.29.0", "--to", "kubernetes=1.31.0",
		"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required", "--now", embeddedNow)...)
	if headline := open.Report.Headline; !strings.HasPrefix(headline, "UNKNOWN: not one step, go through 1.30, 1.31; ") ||
		strings.Contains(headline, "each step is judged") || !strings.HasSuffix(headline, "; 2 other areas were not checked") {
		t.Errorf("open: %q\n%s", headline, gapText(open.Report, ""))
	}
}
