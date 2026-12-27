// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// configCase are the paths of one file of testdata/removed-config, written
// under its own name. The files follow the examples of the upstream
// documentation.
func configCase(t *testing.T, name string) []string {
	t.Helper()
	return configCaseAs(t, name, name)
}

// configCaseAs is configCase with the file written under another name: a
// configuration file of a node is known by its name.
func configCaseAs(t *testing.T, file, as string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "removed-config", file))
	if err != nil {
		t.Fatal(err)
	}
	_, paths := files(t, map[string]string{as: string(data)})
	return paths
}

// refusedIDs are the findings of removed options and feature gates.
func refusedIDs(report scanreport.Report) []string {
	var out []string
	for _, finding := range report.Findings {
		if scanreport.IsSeenRefusalRule(finding.RuleID) {
			out = append(out, strings.TrimPrefix(finding.RuleID, "kubernetes.removed-"))
		}
	}
	slices.Sort(out)
	return out
}

// TestKubeadmExtraArgsBlock: kubeadm gives extraArgs to the component of the
// section, in both forms.
func TestKubeadmExtraArgsBlock(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		file, from, to string
		want           []string
	}{
		"map form": {"kubeadm-v1beta3.yaml", "1.23.17", "1.24.0", []string{
			"flag.kube-apiserver.insecure-port", "flag.kube-controller-manager.port",
			"flag.kube-scheduler.address", "flag.kubelet.network-plugin"}},
		"list form": {"kubeadm-v1beta4.yaml", "1.33.12", "1.34.0", []string{
			"flag.kubelet.cloud-config", "flag.kubelet.register-schedulable"}},
		"feature gate in a ConfigMap": {"kubeadm-configmap-gates.yaml", "1.27.16", "1.28.0", []string{
			"feature-gate.kube-apiserver.PodSecurity"}},
	} {
		t.Run(name, func(t *testing.T) {
			result := mustScan(t, nil, kubernetesPair(configCase(t, c.file), c.from, c.to)...)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, c.want) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestConfigFileGateIsNamed: a removed gate set in a component configuration
// file is named; no record says the file route was seen, so it stays UNKNOWN.
func TestConfigFileGateIsNamed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		file  string
		gates []string
	}{
		"kubelet configuration":         {"kubelet-config.yaml", []string{"PodSecurity", "DevicePlugins"}},
		"proxy configuration, embedded": {"kube-proxy-configmap.yaml", []string{"PodSecurity"}},
	} {
		t.Run(name, func(t *testing.T) {
			result := mustScan(t, nil, kubernetesPair(configCase(t, c.file), "1.27.16", "1.28.0")...)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
			for _, gate := range c.gates {
				if !strings.Contains(gapText(result.Report, removedReason), "feature gate "+gate+", removed in Kubernetes 1.28") {
					t.Errorf("gate %s is not named:\n%s", gate, gapText(result.Report, ""))
				}
			}
		})
	}
}

// TestNodeConfigFileIsNamed: the options of a k3s or RKE2 configuration file
// are read; one the declared distribution was seen to refuse blocks, the others
// are named, and nothing else of the file is shown. The file is config.yaml: a
// node file is known by its name.
func TestNodeConfigFileIsNamed(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		file, distribution string
		named, blocked     []string
		exit               int
	}{
		"k3s": {"k3s-config.yaml", "k3s", []string{"feature gate PodSecurity"},
			[]string{"flag.kube-apiserver.insecure-port"}, scanreport.ExitBlocked},
		"rke2": {"rke2-config.yaml", "official_upstream", []string{
			"kube-apiserver-arg", "kube-controller-manager-arg", "kube-scheduler-arg"}, nil, scanreport.ExitUnknown},
	} {
		t.Run(name, func(t *testing.T) {
			to := "1.24.0"
			if name == "k3s" {
				to = "1.28.0"
			}
			scanArgs := append(configCaseAs(t, c.file, "config.yaml"), "--from", "kubernetes=1.23.17", "--to", "kubernetes="+to,
				"--distribution", c.distribution, "--resource-scope-complete", "--target-api-apply-required",
				"--kubelet-version-min", "1.23.17", "--now", embeddedNow)
			result := mustScan(t, nil, scanArgs...)
			if got := refusedIDs(result.Report); result.Exit != c.exit || !slices.Equal(got, c.blocked) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
			for _, words := range c.named {
				if !strings.Contains(gapText(result.Report, removedReason), words) {
					t.Errorf("%q is not named:\n%s", words, gapText(result.Report, ""))
				}
			}
			if strings.Contains(string(renderText(t, result.Report, "json")), "example-token-not-real") {
				t.Error("a value of the file is in the report")
			}
		})
	}
}
