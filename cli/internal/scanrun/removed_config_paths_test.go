// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// pathCase is one input of files, scanned over one step.
type pathCase struct {
	manifests              map[string]string
	from, to, distribution string
	extra                  []string
}

func scanPathCase(t *testing.T, c pathCase) Result {
	t.Helper()
	_, paths := files(t, c.manifests)
	args := append(paths, "--from", "kubernetes="+c.from, "--to", "kubernetes="+c.to,
		"--resource-scope-complete", "--target-api-apply-required", "--kubelet-version-min", c.from, "--now", embeddedNow)
	if c.distribution != "" {
		args = append(args, "--distribution", c.distribution)
	}
	return mustScan(t, nil, append(args, c.extra...)...)
}

// upstream123 is a fully declared step from 1.23.17 to 1.24.0.
func upstream123(manifest string) pathCase {
	return pathCase{manifests: map[string]string{"m.yaml": manifest}, from: "1.23.17", to: "1.24.0", distribution: "official_upstream"}
}

const (
	clusterV3 = "apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\n"
	joinV3    = "apiVersion: kubeadm.k8s.io/v1beta3\nkind: JoinConfiguration\n"
	portArgs  = "apiServer:\n  extraArgs: {insecure-port: \"0\"}\n"
	joinPlug  = joinV3 + "nodeRegistration:\n  kubeletExtraArgs: {network-plugin: cni}\n"
)

// TestKubeadmForms: further forms that block.
func TestKubeadmForms(t *testing.T) {
	t.Parallel()
	const port = "flag.kube-apiserver.insecure-port"
	const plugin = "flag.kubelet.network-plugin"
	for name, c := range map[string]struct {
		manifest string
		want     []string
	}{
		"no version named":           {clusterV3 + portArgs, []string{port}},
		"join alone":                 {joinPlug, []string{plugin}},
		"old default registry":       {clusterV3 + "imageRepository: k8s.gcr.io\n" + portArgs, []string{port}},
		"empty registry":             {clusterV3 + "imageRepository: \"\"\n" + portArgs, []string{port}},
		"stable of the line":         {clusterV3 + "kubernetesVersion: stable-1.23\n" + portArgs, []string{port}},
		"target version written":     {clusterV3 + "kubernetesVersion: v1.24.0\n" + portArgs, []string{port}},
		"value false":                {clusterV3 + "apiServer:\n  extraArgs: {insecure-port: false}\n", []string{port}},
		"value empty":                {clusterV3 + "apiServer:\n  extraArgs: {insecure-port: }\n", []string{port}},
		"value a number":             {clusterV3 + "apiServer:\n  extraArgs: {insecure-port: 0}\n", []string{port}},
		"multi-document":             {"---\n---\n" + clusterV3 + portArgs + "---\n" + joinPlug + "---\n", []string{port, plugin}},
		"another section ill-formed": {clusterV3 + portArgs + "scheduler:\n  extraArgs: [a]\n", []string{port}},
	} {
		t.Run(name, func(t *testing.T) {
			result := scanPathCase(t, upstream123(c.manifest))
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, c.want) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestKubeadmStaysUnknown: nothing below blocks, and nothing passes.
func TestKubeadmStaysUnknown(t *testing.T) {
	t.Parallel()
	custom := clusterV3 + "imageRepository: registry.example.org/k8s\n"
	cases := map[string]pathCase{
		"another registry": upstream123(custom + portArgs),
		"another registry, other file": {manifests: map[string]string{"a.yaml": joinPlug, "b.yaml": custom},
			from: "1.23.17", to: "1.24.0", distribution: "official_upstream"},
		"another registry of Cluster API": {manifests: map[string]string{"a.yaml": joinPlug,
			"b.yaml": "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlane\nmetadata: {name: a}\nspec:\n  kubeadmConfigSpec:\n    clusterConfiguration: {imageRepository: registry.example.org}\n"},
			from: "1.23.17", to: "1.24.0", distribution: "official_upstream"},
		"another registry in a ConfigMap": {manifests: map[string]string{"a.yaml": joinPlug,
			"b.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config}\ndata:\n  ClusterConfiguration: |\n    apiVersion: kubeadm.k8s.io/v1beta3\n    kind: ClusterConfiguration\n    imageRepository: registry.example.org\n"},
			from: "1.23.17", to: "1.24.0", distribution: "official_upstream"},
		"a cluster configuration not read": {manifests: map[string]string{"a.yaml": joinPlug,
			"b.yaml": "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubeadm-config}\ndata:\n  ClusterConfiguration: \"kind: ClusterConfiguration\\na: [\"\n"},
			from: "1.23.17", to: "1.24.0", distribution: "official_upstream"},
		"registry not a string":   upstream123(clusterV3 + "imageRepository: 1\n" + portArgs),
		"build of CI":             upstream123(clusterV3 + "kubernetesVersion: ci/latest\n" + portArgs),
		"custom build":            upstream123(clusterV3 + "kubernetesVersion: v1.23.17+acme.1\n" + portArgs),
		"version behind":          upstream123(clusterV3 + "kubernetesVersion: v1.22.0\n" + portArgs),
		"map of v1beta4":          upstream123("apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\n" + portArgs),
		"list before v1beta4":     upstream123(clusterV3 + "apiServer:\n  extraArgs: [{name: insecure-port, value: \"0\"}]\n"),
		"unknown apiVersion":      upstream123("apiVersion: kubeadm.k8s.io/v1beta9\nkind: ClusterConfiguration\n" + portArgs),
		"no version of the group": upstream123("apiVersion: kubeadm.k8s.io\nkind: ClusterConfiguration\n" + portArgs),
		"another group":           upstream123("apiVersion: example.org/v1beta3\nkind: ClusterConfiguration\n" + portArgs),
		"another kind":            upstream123("apiVersion: kubeadm.k8s.io/v1beta3\nkind: ResetConfiguration\n" + portArgs),
		"a value that is a map":   upstream123(clusterV3 + "apiServer:\n  extraArgs: {insecure-port: {a: b}}\n"),
		"one entry not readable":  upstream123(clusterV3 + "apiServer:\n  extraArgs: {insecure-port: \"0\", v: [1]}\n"),
		"list entry without name": upstream123("apiVersion: kubeadm.k8s.io/v1beta4\nkind: ClusterConfiguration\napiServer:\n  extraArgs: [{name: insecure-port}, {value: x}]\n"),
		"extraArgs empty":         upstream123(clusterV3 + "apiServer:\n  extraArgs: {}\n"),
		"extraArgs missing":       upstream123(clusterV3 + "apiServer:\n"),
		"extraArgs a string":      upstream123(clusterV3 + "apiServer:\n  extraArgs: --insecure-port=0\n"),
		"underscore spelling":     upstream123(clusterV3 + "apiServer:\n  extraArgs: {insecure_port: \"0\"}\n"),
		"dashes in the name":      upstream123(clusterV3 + "apiServer:\n  extraArgs: {--insecure-port: \"0\"}\n"),
		"value inside the name":   upstream123(clusterV3 + "apiServer:\n  extraArgs: {insecure-port=0: \"\"}\n"),
		"another section":         upstream123(clusterV3 + "scheduler:\n  extraArgs: {insecure-port: \"0\"}\n"),
		"gate from a variable":    upstream123(clusterV3 + "apiServer:\n  extraArgs: {feature-gates: \"RuntimeClass=$(ON)\"}\n"),
		"gate never seen":         upstream123(clusterV3 + "apiServer:\n  extraArgs: {feature-gates: NoSuchGate=true}\n"),
		"an unrelated document": upstream123("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\ndata:\n  notes: \"apiServer extraArgs insecure-port: 0\"\n" +
			"---\napiVersion: example.org/v1\nkind: Thing\nmetadata: {name: a}\nspec: {apiServer: {extraArgs: {insecure-port: \"0\"}}, featureGates: {RuntimeClass: true}}\n"),
		"provider distribution":    {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.23.17", to: "1.24.0", distribution: "eks"},
		"distribution undeclared":  {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.23.17", to: "1.24.0"},
		"basis left out":           {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.23.17", to: "1.24.0", distribution: "official_upstream", extra: []string{"--require-basis", "reviewed"}},
		"pre-release target":       {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.23.17", to: "1.24.0-rc.1", distribution: "official_upstream"},
		"below the removal":        {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.22.0", to: "1.23.0", distribution: "official_upstream"},
		"already past the removal": {manifests: map[string]string{"m.yaml": clusterV3 + portArgs}, from: "1.24.0", to: "1.25.0", distribution: "official_upstream"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			result := scanPathCase(t, c)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// withSightings runs a test on a copy of the table with the sightings added by
// add. It replaces the package table, so its test must not run in parallel.
func withSightings(t *testing.T, add func(row *removedRow)) {
	t.Helper()
	original := removedTable
	rows, err := original()
	if err != nil {
		t.Fatal(err)
	}
	copied := slices.Clone(rows)
	for i := range copied {
		add(&copied[i])
	}
	removedTable = func() ([]removedRow, error) { return copied, nil }
	t.Cleanup(func() { removedTable = original })
}

// gateSighting is an invented sighting of RuntimeClass, removed in 1.24.
func gateSighting(component string) seenRefusal {
	return seenRefusal{Component: component, Message: "test message: NAME", Accepted: "1.23.17", Refused: "1.24.17", Date: "2026-12-24"}
}

const (
	kubeletGate = "apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nfeatureGates: {RuntimeClass: true}\n"
	proxyGate   = "apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nfeatureGates: {RuntimeClass: false}\n"
)

// TestConfigRouteNeedsTwoRuns: a gate of a configuration file blocks only
// when the table marks that route seen twice for the component.
func TestConfigRouteNeedsTwoRuns(t *testing.T) {
	for _, c := range []struct {
		name  string
		runs  int
		edit  func(*seenRefusal)
		input pathCase
		exit  int
	}{
		{name: "seen twice", runs: 2, input: upstream123(kubeletGate), exit: scanreport.ExitBlocked},
		{name: "in a ConfigMap", runs: 2, exit: scanreport.ExitBlocked,
			input: upstream123("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: kubelet-config}\ndata:\n  kubelet: |\n    apiVersion: kubelet.config.k8s.io/v1beta1\n    kind: KubeletConfiguration\n    featureGates: {RuntimeClass: true}\n")},
		{name: "seen once", runs: 1, input: upstream123(kubeletGate), exit: scanreport.ExitUnknown},
		{name: "no run count", input: upstream123(kubeletGate), exit: scanreport.ExitUnknown},
		{name: "another component", runs: 2, input: upstream123(proxyGate), exit: scanreport.ExitUnknown},
		{name: "a value that is not a bool", runs: 2, input: upstream123("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nfeatureGates: {RuntimeClass: \"true\"}\n"), exit: scanreport.ExitUnknown},
		{name: "another group", runs: 2, input: upstream123("apiVersion: example.org/v1\nkind: KubeletConfiguration\nfeatureGates: {RuntimeClass: true}\n"), exit: scanreport.ExitUnknown},
		{name: "another registry", runs: 2, input: upstream123(kubeletGate + "---\n" + clusterV3 + "imageRepository: registry.example.org\n"), exit: scanreport.ExitUnknown},
		{name: "no message with the gate", runs: 2, edit: func(s *seenRefusal) { s.Message = "stopped" }, input: upstream123(kubeletGate), exit: scanreport.ExitUnknown},
		{name: "releases of another line", runs: 2, edit: func(s *seenRefusal) { s.Accepted = "1.22.0" }, input: upstream123(kubeletGate), exit: scanreport.ExitUnknown},
		{name: "provider distribution", runs: 2, exit: scanreport.ExitUnknown,
			input: pathCase{manifests: map[string]string{"m.yaml": kubeletGate}, from: "1.23.17", to: "1.24.0", distribution: "eks"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			withSightings(t, func(row *removedRow) {
				if row.Carrier == "feature-gate" && slices.Contains(row.Names, "RuntimeClass") {
					sighting := gateSighting("kubelet")
					if c.edit != nil {
						c.edit(&sighting)
					}
					row.ConfigSeen = []configSighting{{seenRefusal: sighting, Runs: c.runs}}
				}
			})
			result := scanPathCase(t, c.input)
			got := refusedIDs(result.Report)
			if result.Exit != c.exit || (slices.Equal(got, []string{"feature-gate.kubelet.RuntimeClass"})) != (c.exit == scanreport.ExitBlocked) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestNodeRouteNeedsTheSeenDistribution: an option of a k3s or RKE2
// configuration file blocks only with a sighting of the declared distribution.
func TestNodeRouteNeedsTheSeenDistribution(t *testing.T) {
	const base = "kube-apiserver-arg: [insecure-port=0]\n"
	const port = "flag.kube-apiserver.insecure-port"
	k3s := func(manifests map[string]string) pathCase {
		return pathCase{manifests: manifests, from: "1.23.17", to: "1.24.0", distribution: "k3s"}
	}
	one := func(manifest string) pathCase { return k3s(map[string]string{"config.yaml": manifest}) }
	for _, c := range []struct {
		name, sighted string
		input         pathCase
		want          []string
	}{
		{"seen", "k3s", one(base), []string{port}},
		{"one string", "k3s", one("kube-apiserver-arg: insecure-port=0\n"), []string{port}},
		{"added by a drop-in", "k3s", one("kube-apiserver-arg+: [insecure-port=0]\n"), []string{port}},
		// Which file is read last is not known from the input.
		{"added beside a list without it", "k3s", k3s(map[string]string{"a.yaml": "kube-apiserver-arg: [v=2]\n", "b.yaml": "kube-apiserver-arg+: [insecure-port=0]\n"}), nil},
		{"gate", "k3s", one("kubelet-arg: [\"feature-gates=RuntimeClass=true\"]\n"), []string{"feature-gate.kubelet.RuntimeClass"}},
		{"not seen", "", one(base), nil},
		{"another distribution seen", "rke2", one(base), nil},
		{"replaced by another file", "k3s", k3s(map[string]string{"a.yaml": base, "b.yaml": "kube-apiserver-arg: [v=2]\n"}), nil},
		{"gate replaced by another file", "k3s", k3s(map[string]string{"a.yaml": "kubelet-arg: [\"feature-gates=RuntimeClass=true\"]\n", "b.yaml": "kubelet-arg: [v=2]\n"}), nil},
		{"an entry that is not a string", "k3s", one("kube-apiserver-arg: [insecure-port=0, 1]\n"), nil},
		{"another component", "k3s", one("kube-scheduler-arg: [insecure-port=0]\n"), nil},
		{"underscore spelling", "k3s", one("kube-apiserver-arg: [insecure_port=0]\n"), nil},
		{"a templated value", "k3s", one("kube-apiserver-arg: [\"insecure-port={{ .Port }}\"]\n"), nil},
		{"a document with a kind", "k3s", one("apiVersion: example.org/v1\nkind: Thing\nmetadata: {name: a}\n" + base), nil},
		{"empty list", "k3s", one("kube-apiserver-arg: []\n"), nil},
		{"official upstream declared", "k3s", pathCase{manifests: map[string]string{"config.yaml": base}, from: "1.23.17", to: "1.24.0", distribution: "official_upstream"}, nil},
		{"distribution undeclared", "k3s", pathCase{manifests: map[string]string{"config.yaml": base}, from: "1.23.17", to: "1.24.0"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			withSightings(t, func(row *removedRow) {
				row.DistributionSeen = nil // only the invented sightings count here
				switch {
				case c.sighted == "":
				case row.Carrier == "flag" && slices.Contains(row.Components, "kube-apiserver") && slices.Contains(row.Names, "insecure-port"):
					sighting := gateSighting("kube-apiserver")
					sighting.Name, sighting.Message = "insecure-port", "test message: --insecure-port"
					row.DistributionSeen = []distributionSighting{{seenRefusal: sighting, Distribution: c.sighted}}
				case row.Carrier == "feature-gate" && slices.Contains(row.Names, "RuntimeClass"):
					sighting := gateSighting("kubelet")
					sighting.Name, sighting.Message = "RuntimeClass", "test message: unrecognized feature gate: RuntimeClass"
					row.DistributionSeen = []distributionSighting{{seenRefusal: sighting, Distribution: c.sighted, Value: "true"}}
				}
			})
			result := scanPathCase(t, c.input)
			exit := scanreport.ExitUnknown
			if c.want != nil {
				exit = scanreport.ExitBlocked
			}
			if got := refusedIDs(result.Report); result.Exit != exit || !slices.Equal(got, c.want) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestNoSightingOfOtherRoutesInTheTable: the embedded table marks no component
// configuration file route as seen (removed_k3s_test.go: the distributions).
func TestNoSightingOfOtherRoutesInTheTable(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if len(row.ConfigSeen) != 0 {
			t.Errorf("%s %v", row.Release, row.Names)
		}
	}
}
