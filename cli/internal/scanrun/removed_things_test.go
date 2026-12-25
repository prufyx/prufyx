// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// embeddedNow keeps the scans below on the embedded knowledge at one instant.
const embeddedNow = "2026-12-24T08:00:00Z"

// removedReason is the gap reason of a removed thing.
const removedReason = "REMOVED_IN_TARGET"

// kubernetesPair are the arguments of a fully declared Kubernetes upgrade.
func kubernetesPair(paths []string, from, to string, extra ...string) []string {
	out := append(append([]string{}, paths...), "--from", "kubernetes="+from, "--to", "kubernetes="+to,
		"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
		"--kubelet-version-min", from, "--now", embeddedNow)
	return append(out, extra...)
}

func breakingCase(t *testing.T, name string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "testdata", "breaking-upgrades", name, "manifest.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{"manifest.yaml": string(data)})
	return paths
}

func gapText(report scanreport.Report, reason string) string {
	var out []string
	for _, gap := range report.Gaps {
		if reason == "" || gap.Reason == reason {
			out = append(out, gap.Reason+": "+gap.Detail+" / "+gap.Action)
		}
	}
	return strings.Join(out, "\n")
}

// TestBreakingUpgradeCases: the known-breaking manifests of
// testdata/breaking-upgrades, with the embedded knowledge. None exits 0.
func TestBreakingUpgradeCases(t *testing.T) {
	t.Parallel()
	kubernetes := []struct {
		name, from, to string
		exit           int
		named          string // words of the gap that names what was found
	}{
		{"k8s-rbd-volume", "1.30.0", "1.31.0", scanreport.ExitUnknown, "volumes[].rbd"},
		{"k8s-rbd-volume", "1.30.14", "1.31.14", scanreport.ExitUnknown, "volumes[].rbd"},
		{"k8s-cephfs-volume", "1.30.0", "1.31.0", scanreport.ExitUnknown, "cephfs"},
		{"k8s-glusterfs-volume", "1.25.0", "1.26.0", scanreport.ExitUnknown, "glusterfs"},
		{"k8s-storageos-volume", "1.24.0", "1.25.0", scanreport.ExitUnknown, "storageos"},
		{"k8s-apiserver-psp-plugin", "1.24.0", "1.25.0", scanreport.ExitUnknown, "PodSecurityPolicy"},
		{"k8s-apiserver-psp-plugin", "1.24.17", "1.25.0", scanreport.ExitUnknown, "PodSecurityPolicy"},
		{"k8s-apiserver-insecure-port", "1.23.0", "1.24.0", scanreport.ExitUnknown, "--insecure-port"},
		{"k8s-apiserver-insecure-port", "1.23.17", "1.24.0", scanreport.ExitUnknown, "--insecure-port"},
		{"k8s-docker-socket", "1.23.0", "1.24.0", scanreport.ExitUnknown, "Docker socket"},
		{"k8s-docker-socket", "1.23.16", "1.24.0", scanreport.ExitUnknown, "Docker socket"},
		{"k8s-docker-socket", "1.23.17", "1.24.0", scanreport.ExitUnknown, "Docker socket"},
		{"k8s-pdb-in-list", "1.24.0", "1.25.0", scanreport.ExitBlocked, ""},
		{"k8s-hpa-v2beta2", "1.25.0", "1.26.0", scanreport.ExitBlocked, ""},
	}
	for _, c := range kubernetes {
		t.Run(c.name+"/"+c.from, func(t *testing.T) {
			result := mustScan(t, nil, kubernetesPair(breakingCase(t, c.name), c.from, c.to)...)
			if result.Exit != c.exit {
				t.Fatalf("exit %d, want %d\n%s", result.Exit, c.exit, gapText(result.Report, ""))
			}
			if c.named != "" && !strings.Contains(gapText(result.Report, removedReason), c.named) {
				t.Errorf("no %s gap names %q:\n%s", removedReason, c.named, gapText(result.Report, ""))
			}
		})
	}
	// The plain Deployment rows: the kubelet is too old.
	for _, c := range []struct{ from, to, kubelet string }{
		{"1.33.0", "1.34.0", "1.30.0"},
		{"1.27.0", "1.28.0", "1.24.0"},
	} {
		t.Run("plain-deployment/kubelet-"+c.kubelet, func(t *testing.T) {
			scanArgs := append(breakingCase(t, "plain-deployment"), "--from", "kubernetes="+c.from, "--to", "kubernetes="+c.to,
				"--distribution", "official_upstream", "--resource-scope-complete", "--target-api-apply-required",
				"--kubelet-version-min", c.kubelet, "--now", embeddedNow)
			if result := mustScan(t, nil, scanArgs...); result.Exit != scanreport.ExitBlocked {
				t.Fatalf("exit %d, want 10\n%s", result.Exit, gapText(result.Report, ""))
			}
		})
	}
	others := []struct {
		name, project, from, to string
		exit                    int
	}{
		{"strimzi-v1beta2-jump", "strimzi", "0.45.0", "1.0.0", scanreport.ExitBlocked},
		{"cert-manager-v1alpha2", "cert-manager", "1.5.5", "1.6.0", scanreport.ExitUnknown},
		{"external-secrets-v1beta1", "external-secrets", "0.16.2", "0.17.0", scanreport.ExitUnknown},
		// Charts from 1.3.0 can serve v1beta1 again by a setting, so the jump
		// past 0.17 must not become a block (or a pass) when rules arrive.
		{"external-secrets-v1beta1", "external-secrets", "0.16.2", "2.0.0", scanreport.ExitUnknown},
		{"traefik-containo-crd", "traefik", "2.11.0", "3.0.0", scanreport.ExitUnknown},
		{"longhorn-v1beta1", "longhorn", "1.9.0", "1.10.0", scanreport.ExitUnknown},
		{"flux-helmrelease-v2beta1", "flux", "2.6.4", "2.7.0", scanreport.ExitUnknown},
		{"thanos-query-store-flag", "thanos", "0.37.2", "0.38.0", scanreport.ExitUnknown},
		{"cortex-at-modifier-flag", "cortex", "1.17.2", "1.18.1", scanreport.ExitUnknown},
		{"cortex-removed-config-key", "cortex", "1.21.1", "1.22.0", scanreport.ExitUnknown},
		{"etcd-enable-v2-flag", "etcd", "3.5.17", "3.6.0", scanreport.ExitUnknown},
		{"etcd-debug-flag", "etcd", "3.4.33", "3.5.0", scanreport.ExitUnknown},
		{"etcd-skip-minor", "etcd", "3.4.33", "3.6.0", scanreport.ExitUnknown},
		{"external-dns-removed-flag", "external-dns", "0.20.0", "0.21.0", scanreport.ExitUnknown},
		{"loki-shared-store", "loki", "2.9.8", "3.0.0", scanreport.ExitUnknown},
		{"cilium-skip-minor", "cilium", "1.15.10", "1.17.0", scanreport.ExitUnknown},
		{"longhorn-skip-minor", "longhorn", "1.6.2", "1.8.0", scanreport.ExitUnknown},
	}
	for _, c := range others {
		t.Run(c.name, func(t *testing.T) {
			scanArgs := append(breakingCase(t, c.name), "--from", c.project+"="+c.from, "--to", c.project+"="+c.to,
				"--resource-scope-complete", "--target-api-apply-required", "--now", embeddedNow)
			if result := mustScan(t, nil, scanArgs...); result.Exit != c.exit {
				t.Fatalf("exit %d, want %d\n%s", result.Exit, c.exit, gapText(result.Report, ""))
			}
		})
	}
}

// removedCase is one manifest and the upgrade it is scanned for.
type removedCase struct {
	name, manifest, from, to string
	named                    string
}

func pod(spec string) string {
	return "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n" + spec
}

func apiserver(container string) string {
	return pod("  containers:\n  - name: kube-apiserver\n    image: registry.k8s.io/kube-apiserver:v1.23.0\n" + container)
}

const rbdVolume = "containers: [{name: c, image: registry.k8s.io/pause:3.9}]\n      volumes: [{name: d, rbd: {monitors: [a], image: i}}]\n"

// removedForms are the other shapes of the same uses.
func removedForms() []removedCase {
	template := "selector: {matchLabels: {a: b}}\n  template:\n    metadata: {labels: {a: b}}\n    spec:\n      " + rbdVolume
	var cases []removedCase
	for kind, apiVersion := range map[string]string{"Deployment": "apps/v1", "StatefulSet": "apps/v1", "DaemonSet": "apps/v1", "ReplicaSet": "apps/v1", "Job": "batch/v1"} {
		cases = append(cases, removedCase{"volume in " + kind, "apiVersion: " + apiVersion + "\nkind: " + kind + "\nmetadata: {name: a}\nspec:\n  " + template, "1.30.0", "1.31.0", "volumes[].rbd"})
	}
	cases = append(cases,
		removedCase{"volume in ReplicationController", "apiVersion: v1\nkind: ReplicationController\nmetadata: {name: a}\nspec:\n  template:\n    spec:\n      " + rbdVolume, "1.30.0", "1.31.0", "volumes[].rbd"},
		removedCase{"volume in PodTemplate", "apiVersion: v1\nkind: PodTemplate\nmetadata: {name: a}\ntemplate:\n    spec:\n      " + rbdVolume, "1.30.0", "1.31.0", "volumes[].rbd"},
		removedCase{"volume in CronJob", "apiVersion: batch/v1\nkind: CronJob\nmetadata: {name: a}\nspec:\n  schedule: \"0 2 * * *\"\n  jobTemplate:\n   spec:\n    template:\n     spec:\n      " + rbdVolume, "1.30.0", "1.31.0", "volumes[].rbd"},
		removedCase{"volume in a List item", "apiVersion: v1\nkind: List\nitems:\n- apiVersion: v1\n  kind: Pod\n  metadata: {name: a}\n  spec:\n    containers: [{name: c}]\n    volumes: [{name: d, cephfs: {monitors: [a]}}]\n", "1.30.0", "1.31.0", "cephfs"},
		removedCase{"PersistentVolume", "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\nspec:\n  capacity: {storage: 1Gi}\n  glusterfs: {endpoints: e, path: p}\n", "1.25.0", "1.26.0", "spec.glusterfs"},
		removedCase{"StorageClass rbd", "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: a}\nprovisioner: kubernetes.io/rbd\n", "1.30.0", "1.31.0", "provisioner"},
		removedCase{"StorageClass glusterfs", "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: a}\nprovisioner: kubernetes.io/glusterfs\n", "1.25.0", "1.26.0", "glusterfs"},
		removedCase{"StorageClass storageos", "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: a}\nprovisioner: kubernetes.io/storageos\n", "1.24.0", "1.25.0", "storageos"},
		removedCase{"scaleIO long after removal", pod("  containers: [{name: c}]\n  volumes: [{name: d, scaleIO: {gateway: g}}]\n"), "1.30.0", "1.31.0", "scaleIO"},
		removedCase{"flocker", pod("  containers: [{name: c}]\n  volumes: [{name: d, flocker: {datasetName: n}}]\n"), "1.24.0", "1.25.0", "flocker"},
		removedCase{"quobyte", pod("  containers: [{name: c}]\n  volumes: [{name: d, quobyte: {registry: r}}]\n"), "1.24.0", "1.25.0", "quobyte"},
		removedCase{"gitRepo", pod("  containers: [{name: c}]\n  volumes: [{name: d, gitRepo: {repository: r}}]\n"), "1.32.0", "1.33.0", "gitRepo"},
		removedCase{"admission flag in args", apiserver("    args: [\"--enable-admission-plugins=NodeRestriction,PodSecurityPolicy\"]\n"), "1.24.0", "1.25.0", "PodSecurityPolicy"},
		removedCase{"admission flag and value apart", apiserver("    command: [kube-apiserver, --enable-admission-plugins]\n    args: [\"PodSecurityPolicy\"]\n"), "1.24.0", "1.25.0", "PodSecurityPolicy"},
		removedCase{"admission-control spelling", apiserver("    command: [kube-apiserver, --admission-control=PodSecurityPolicy]\n"), "1.24.0", "1.25.0", "PodSecurityPolicy"},
		removedCase{"admission underscore spelling", apiserver("    command: [kube-apiserver, \"--enable_admission_plugins=PodSecurityPolicy\"]\n"), "1.24.0", "1.25.0", "PodSecurityPolicy"},
		removedCase{"shell command line", apiserver("    command: [sh, -c, \"exec kube-apiserver --insecure-port 0\"]\n"), "1.23.0", "1.24.0", "--insecure-port"},
		removedCase{"insecure port value apart", apiserver("    args: [\"--insecure-port\", \"0\"]\n"), "1.23.0", "1.24.0", "--insecure-port"},
		removedCase{"insecure bind address", apiserver("    args: [\"--insecure-bind-address=0.0.0.0\"]\n"), "1.23.0", "1.24.0", "--insecure-bind-address"},
		removedCase{"SecurityContextDeny", apiserver("    args: [\"--enable-admission-plugins=SecurityContextDeny\"]\n"), "1.29.0", "1.30.0", "SecurityContextDeny"},
		removedCase{"plugins from a variable", apiserver("    args: [\"--enable-admission-plugins=$(PLUGINS)\"]\n"), "1.24.0", "1.25.0", "variable"},
		removedCase{"dockershim socket in a PersistentVolume", "apiVersion: v1\nkind: PersistentVolume\nmetadata: {name: a}\nspec:\n  hostPath: {path: /var/run/dockershim.sock}\n", "1.23.0", "1.24.0", "Docker socket"},
		removedCase{"docker socket under /run", pod("  containers: [{name: c}]\n  volumes: [{name: d, hostPath: {path: /run//docker.sock}}]\n"), "1.23.5", "1.24.2", "Docker socket"},
		removedCase{"docker windows pipe", pod("  containers: [{name: c}]\n  volumes: [{name: d, hostPath: {path: \"\\\\\\\\.\\\\pipe\\\\docker_engine\"}}]\n"), "1.23.0", "1.24.0", "Docker socket"},
	)
	return cases
}

// TestRemovedThingsNeverPass: every shape of a removed thing keeps the upgrade
// that reaches its release from passing, whatever --fail-on says, and is named.
func TestRemovedThingsNeverPass(t *testing.T) {
	t.Parallel()
	for _, c := range removedForms() {
		t.Run(c.name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": c.manifest})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			named := gapText(result.Report, removedReason)
			if result.Exit == scanreport.ExitPass || !strings.Contains(named, c.named) || !strings.Contains(named, "m.yaml\" line ") {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, gapText(result.Report, ""))
			}
			request, err := ParseArgs([]string{"--to", "kubernetes=" + c.to, "--fail-on", "none"})
			if err != nil {
				t.Fatal(err)
			}
			if code := request.ExitCode(result.Report, result.Exit); code != result.Exit {
				t.Errorf("--fail-on none gave %d, want %d", code, result.Exit)
			}
		})
	}
}

// TestRedirectedDriverAsksOnTheCrossing: a volume of an in-tree driver that is
// redirected to CSI is not decided on the upgrade that crosses the removal.
func TestRedirectedDriverAsksOnTheCrossing(t *testing.T) {
	t.Parallel()
	for source, c := range map[string]struct{ from, to string }{
		"awsElasticBlockStore": {"1.26.0", "1.27.0"}, "azureDisk": {"1.26.0", "1.27.0"}, "gcePersistentDisk": {"1.27.0", "1.28.0"},
		"cinder": {"1.25.0", "1.26.0"}, "azureFile": {"1.29.0", "1.30.0"}, "vsphereVolume": {"1.29.0", "1.30.0"}, "portworxVolume": {"1.35.0", "1.36.0"},
	} {
		t.Run(source, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": pod("  containers: [{name: c}]\n  volumes: [{name: d, " + source + ": {}}]\n")})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			if result.Exit == scanreport.ExitPass || !strings.Contains(gapText(result.Report, scanreport.ReasonRuleNotDecided), source) {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, gapText(result.Report, ""))
			}
		})
	}
}

// TestRemovedThingsBelowTheRelease: below the removal nothing changes, and a
// manifest that only looks alike is left alone.
func TestRemovedThingsBelowTheRelease(t *testing.T) {
	t.Parallel()
	for _, c := range []removedCase{
		{"rbd to 1.30", pod("  containers: [{name: c}]\n  volumes: [{name: d, rbd: {monitors: [a]}}]\n"), "1.29.0", "1.30.0", ""},
		{"storageos class to 1.24", "apiVersion: storage.k8s.io/v1\nkind: StorageClass\nmetadata: {name: a}\nprovisioner: kubernetes.io/storageos\n", "1.23.0", "1.24.0", ""},
		{"psp plugin to 1.24", apiserver("    args: [\"--enable-admission-plugins=PodSecurityPolicy\"]\n"), "1.23.0", "1.24.0", ""},
		{"ebs after the crossing", pod("  containers: [{name: c}]\n  volumes: [{name: d, awsElasticBlockStore: {}}]\n"), "1.30.0", "1.31.0", ""},
		{"docker socket after the crossing", pod("  containers: [{name: c}]\n  volumes: [{name: d, hostPath: {path: /var/run/docker.sock}}]\n"), "1.30.0", "1.31.0", ""},
		{"containerd socket", pod("  containers: [{name: c}]\n  volumes: [{name: d, hostPath: {path: /run/containerd/containerd.sock}}]\n"), "1.23.0", "1.24.0", ""},
		{"other names", apiserver("    args: [\"--enable-admission-plugins=NodeRestriction\", \"--secure-port=6443\", \"--note=PodSecurityPolicy\"]\n"), "1.24.0", "1.25.0", ""},
		{"an emptyDir named rbd", pod("  containers: [{name: c}]\n  volumes: [{name: rbd, emptyDir: {}}]\n"), "1.30.0", "1.31.0", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": c.manifest})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			text := gapText(result.Report, "")
			if strings.Contains(text, removedReason) || strings.Contains(text, "in-tree driver") {
				t.Fatalf("exit %d, gaps:\n%s", result.Exit, text)
			}
		})
	}
}

// TestRemovedThingGapHidesValuesAndPaths: the gap carries no manifest value,
// and no path under --redact; a blocker stays a blocker.
func TestRemovedThingGapHidesValuesAndPaths(t *testing.T) {
	t.Parallel()
	manifest := pod("  containers: [{name: c}]\n  volumes: [{name: secretname, rbd: {monitors: [hostvalue], image: imagevalue}}]\n") +
		"---\napiVersion: batch/v1beta1\nkind: CronJob\nmetadata: {name: a}\n"
	_, paths := files(t, map[string]string{"privatefile.yaml": manifest})
	result := mustScan(t, nil, kubernetesPair(paths, "1.24.0", "1.31.0", "--redact")...)
	text := gapText(result.Report, removedReason)
	for _, value := range []string{"secretname", "hostvalue", "imagevalue", "privatefile"} {
		if strings.Contains(text, value) {
			t.Errorf("gap holds %q: %s", value, text)
		}
	}
	if text == "" {
		t.Fatalf("no gap:\n%s", gapText(result.Report, ""))
	}
	_, paths = files(t, map[string]string{"m.yaml": manifest})
	blocked := mustScan(t, nil, kubernetesPair(paths, "1.24.0", "1.31.0")...)
	if len(blocked.Report.Findings) > 0 && blocked.Exit != scanreport.ExitBlocked {
		t.Errorf("a finding with exit %d", blocked.Exit)
	}
}
