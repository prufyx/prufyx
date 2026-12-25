// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// stays asserts that nothing of the input blocks and nothing passes, under the
// default and under --fail-on none, and that the gaps say each of the words.
func stays(t *testing.T, c pathCase, words ...string) {
	t.Helper()
	for _, extra := range [][]string{nil, {"--fail-on", "none"}} {
		c.extra = extra
		result := scanPathCase(t, c)
		if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
			t.Fatalf("%v: exit %d, findings %v\n%s", extra, result.Exit, got, gapText(result.Report, ""))
		}
		text := gapText(result.Report, removedReason)
		for _, word := range words {
			if !strings.Contains(text, word) {
				t.Errorf("%v: %q is not said:\n%s", extra, word, text)
			}
		}
	}
}

func blocks(t *testing.T, c pathCase, ids ...string) scanreport.Report {
	t.Helper()
	result := scanPathCase(t, c)
	if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, ids) {
		t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
	}
	return result.Report
}

func upstreamStep(manifest, from, to string) pathCase {
	return pathCase{manifests: map[string]string{"m.yaml": manifest}, from: from, to: to, distribution: "official_upstream"}
}

const joinV4 = "apiVersion: kubeadm.k8s.io/v1beta4\nkind: JoinConfiguration\n"

// TestKubeadmRemovesTheOptionItself: kubeadm takes two kubelet options out of
// kubeadm-flags.env during an upgrade, so from kubeletExtraArgs they never
// block.
func TestKubeadmRemovesTheOptionItself(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ option, value, from, to string }{
		"container runtime over two steps": {"container-runtime", "remote", "1.25.16", "1.27.16"},
		"container runtime one step":       {"container-runtime", "remote", "1.26.15", "1.27.16"},
		"pod infra container image":        {"pod-infra-container-image", "registry.k8s.io/pause:3.9", "1.34.11", "1.35.8"},
	} {
		for form, manifest := range map[string]string{
			"map":  joinV3 + "nodeRegistration:\n  kubeletExtraArgs: {" + c.option + ": \"" + c.value + "\"}\n",
			"list": joinV4 + "nodeRegistration:\n  kubeletExtraArgs: [{name: " + c.option + ", value: \"" + c.value + "\"}]\n",
		} {
			t.Run(name+"/"+form, func(t *testing.T) {
				t.Parallel()
				stays(t, upstreamStep(manifest, c.from, c.to), "--"+c.option, "kubeadm removes it")
			})
		}
	}
	// Control: another kubelet option of extraArgs still blocks.
	t.Run("control", func(t *testing.T) {
		t.Parallel()
		blocks(t, upstreamStep(joinPlug, "1.23.17", "1.24.0"), "flag.kubelet.network-plugin")
	})
}

// TestKubeadmRemovedOptionsOfTheTable: the two rows carry the exception with
// the upstream file that removes the option, and no other row does.
func TestKubeadmRemovedOptionsOfTheTable(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ option, value, from, to string }{
		"container runtime":         {"container-runtime", "remote", "1.26.15", "1.27.16"},
		"pod infra container image": {"pod-infra-container-image", "a", "1.34.11", "1.35.8"},
	} {
		t.Run(name+" on the command line", func(t *testing.T) {
			t.Parallel()
			pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: kubelet\n    image: registry.k8s.io/kubelet:v" + c.from + "\n    command: [kubelet, --" + c.option + "=" + c.value + "]\n"
			blocks(t, upstreamStep(pod, c.from, c.to), "flag.kubelet."+c.option)
		})
	}
}

// TestKubeadmFixNamesTheEnvFile: kubeadm writes the kubelet options of an
// existing node to a file of that node, so the fix names it.
func TestKubeadmFixNamesTheEnvFile(t *testing.T) {
	t.Parallel()
	const file = "/var/lib/kubelet/kubeadm-flags.env"
	gate := joinV3 + "nodeRegistration:\n  kubeletExtraArgs: {feature-gates: CSIMigration=true}\n"
	pod := "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: kubelet\n    image: registry.k8s.io/kubelet:v1.23.17\n    command: [kubelet, --network-plugin=cni]\n"
	for name, c := range map[string]struct {
		input pathCase
		id    string
		named bool
	}{
		"option":                {upstream123(joinPlug), "flag.kubelet.network-plugin", true},
		"gate":                  {upstreamStep(gate, "1.26.15", "1.27.16"), "feature-gate.kubelet.CSIMigration", true},
		"after a command line":  {upstream123(pod + "---\n" + joinPlug), "flag.kubelet.network-plugin", true},
		"another component":     {upstream123(clusterV3 + portArgs), "flag.kube-apiserver.insecure-port", false},
		"a command line alone":  {upstream123(pod), "flag.kubelet.network-plugin", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fix := blocks(t, c.input, c.id).Findings
			for _, finding := range fix {
				if !scanreport.IsSeenRefusalRule(finding.RuleID) {
					continue
				}
				if strings.Contains(finding.Fix, file) != c.named || len(finding.Fix) > scanreport.MaxText {
					t.Errorf("%d bytes: %s", len(finding.Fix), finding.Fix)
				}
				if c.named && !strings.Contains(finding.Fix, "https://") {
					t.Errorf("no source: %s", finding.Fix)
				}
			}
		})
	}
}

// TestK3sDisabledComponent: k3s does not parse the arguments of a component it
// does not run, so nothing of that list blocks.
func TestK3sDisabledComponent(t *testing.T) {
	t.Parallel()
	const port = "kube-apiserver-arg: [insecure-port=0]\n"
	const kcmPort = "kube-controller-manager-arg: [port=0]\n"
	const spread = "\"feature-gates=DefaultPodTopologySpread=true\""
	step124 := func(manifests ...string) pathCase { return k3sCase("1.23.17", "1.24.17", manifests...) }
	step126 := func(manifests ...string) pathCase { return k3sCase("1.25.16", "1.26.15", manifests...) }
	for name, c := range map[string]struct {
		input     pathCase
		component string
	}{
		"same file":          {step124("disable-apiserver: true\n" + port), "kube-apiserver"},
		"second file":        {step124(port, "disable-apiserver: true\n"), "kube-apiserver"},
		"first file":         {step124("disable-apiserver: true\n", port), "kube-apiserver"},
		"templated":          {step124(port, "disable-apiserver: \"{{ .Off }}\"\n"), "kube-apiserver"},
		"a string":           {step124(port, "disable-apiserver: \"true\"\n"), "kube-apiserver"},
		"no value":           {step124(port, "disable-apiserver:\n"), "kube-apiserver"},
		"spelled with plus":  {step124(port, "disable-apiserver+: true\n"), "kube-apiserver"},
		"false beside true":  {step124("disable-apiserver: false\n"+port, "disable-apiserver: true\n"), "kube-apiserver"},
		"controller manager": {step124("disable-controller-manager: true\n" + kcmPort), "kube-controller-manager"},
		"scheduler gate":     {step126("disable-scheduler: true\nkube-scheduler-arg: [logtostderr=true]\n"), ""},
		"apiserver gate":     {step126("disable-apiserver: true\nkube-apiserver-arg: [" + spread + "]\n"), "kube-apiserver"},
		"kubelet":            {step126("disable-agent: true\nkubelet-arg: [logtostderr=true]\n"), "kubelet"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var words []string
			if c.component != "" {
				words = []string{"a node file disables " + c.component}
			}
			stays(t, c.input, words...)
		})
	}
	for name, c := range map[string]struct {
		input pathCase
		id    string
	}{
		"false":             {step124("disable-apiserver: false\n" + port), "flag.kube-apiserver.insecure-port"},
		"false as a string": {step124(port, "disable-apiserver: \"false\"\n"), "flag.kube-apiserver.insecure-port"},
		"another component": {step124("disable-controller-manager: true\n" + port), "flag.kube-apiserver.insecure-port"},
		"the kubelet stays": {step126("disable-apiserver: true\nkubelet-arg: [logtostderr=true]\n"), "flag.kubelet.logtostderr"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			blocks(t, c.input, c.id)
		})
	}
}

// TestK3sTemplatedList: a list with template syntax in another file may replace
// or change the list read, so it holds the block of its component.
func TestK3sTemplatedList(t *testing.T) {
	t.Parallel()
	const port = "kube-apiserver-arg: [insecure-port=0]\n"
	step124 := func(manifests ...string) pathCase { return k3sCase("1.23.17", "1.24.17", manifests...) }
	for name, other := range map[string]string{
		"replaces":    "kube-apiserver-arg: [\"v={{ .V }}\"]\n",
		"adds":        "kube-apiserver-arg+: [\"v={{ .V }}\"]\n",
		"one string":  "kube-apiserver-arg: \"{{ .Args }}\"\n",
		"of an input": "kube-apiserver-arg: [\"v=${V}\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stays(t, step124(port, other), "could not be read")
		})
	}
	t.Run("another component", func(t *testing.T) {
		t.Parallel()
		blocks(t, step124(port, "kubelet-arg: [\"v={{ .V }}\"]\n"), "flag.kube-apiserver.insecure-port")
	})
}
