// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// componentManifest is a Pod that runs argv as the container command.
func componentManifest(t *testing.T, image string, argv ...string) string {
	t.Helper()
	container := map[string]any{"name": "c", "command": argv}
	if image != "" {
		container["image"] = image
	}
	return manifestText(t, map[string]any{"apiVersion": "v1", "kind": "Pod", "metadata": map[string]any{"name": "a"},
		"spec": map[string]any{"containers": []any{container}}})
}

const apiserverImage = "registry.k8s.io/kube-apiserver:v1.23.17"

// clusterAPIInsecurePort hands the option to kubeadm through Cluster API, which
// never blocks.
const clusterAPIInsecurePort = "apiVersion: controlplane.cluster.x-k8s.io/v1beta1\nkind: KubeadmControlPlane\nmetadata: {name: a}\nspec:\n" +
	"  kubeadmConfigSpec:\n    clusterConfiguration:\n      apiServer:\n        extraArgs: {insecure-port: \"0\"}\n"

func removedFindings(report scanreport.Report) []scanreport.Finding {
	var out []scanreport.Finding
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.RuleID, "kubernetes.removed-flag.") {
			out = append(out, finding)
		}
	}
	return out
}

func renderText(t *testing.T, report scanreport.Report, format string) []byte {
	t.Helper()
	out, err := scanreport.Render(report, format, scanreport.RenderOptions{Verbose: true})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestSeenRefusalBlocks: an option the component was seen to refuse, in the
// command of that component, blocks the upgrade that crosses its removal.
func TestSeenRefusalBlocks(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		image, from, to, id, message string
		argv                         []string
	}{
		"apiserver": {apiserverImage, "1.23.17", "1.24.0", "kubernetes.removed-flag.kube-apiserver.insecure-port",
			"Error: unknown flag: --insecure-port", []string{"kube-apiserver", "--secure-port=6443", "--insecure-port=0"}},
		"value apart, program path, mirror image": {"mirror.example/k8s/kube-apiserver-arm64:v1.23.0", "1.23.0", "1.24.3",
			"kubernetes.removed-flag.kube-apiserver.insecure-port", "Error: unknown flag: --insecure-port",
			[]string{"/usr/local/bin/kube-apiserver", "--insecure-port", "0"}},
		"over several steps": {"registry.k8s.io/kube-scheduler:v1.21.14", "1.21.0", "1.24.0",
			"kubernetes.removed-flag.kube-scheduler.scheduler-name", "Error: unknown flag: --scheduler-name",
			[]string{"kube-scheduler", "--scheduler-name=default-scheduler"}},
		"proxy": {"registry.k8s.io/kube-proxy:v1.25.16", "1.25.16", "1.26.0", "kubernetes.removed-flag.kube-proxy.logtostderr",
			"Error: unknown flag: --logtostderr", []string{"kube-proxy", "--logtostderr=true"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, c.image, c.argv...)})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			found := removedFindings(result.Report)
			if result.Exit != scanreport.ExitBlocked || len(found) != 1 || found[0].RuleID != c.id {
				t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
			}
			f := found[0]
			if !strings.Contains(f.Computed, c.message) || !strings.Contains(f.Fix, "https://github.com/kubernetes/kubernetes/") ||
				f.Basis != "empirical" || len(f.Locations) != 1 || f.Citations == nil {
				t.Errorf("finding %+v", f)
			}
			if text := gapText(result.Report, removedReason); text != "" {
				t.Errorf("the finding is also a gap: %s", text)
			}
			for _, failOn := range []string{"none", "blocked", "unknown"} {
				request, err := ParseArgs([]string{"--to", "kubernetes=" + c.to, "--fail-on", failOn})
				if err != nil {
					t.Fatal(err)
				}
				if code := request.ExitCode(result.Report, result.Exit); code != scanreport.ExitBlocked {
					t.Errorf("--fail-on %s gave %d", failOn, code)
				}
			}
			human := string(renderText(t, result.Report, "human"))
			if !strings.Contains(human, c.message) || !strings.Contains(human, "evidence: empirical") || strings.Contains(human, "every finding cites pinned upstream source") {
				t.Errorf("human:\n%s", human)
			}
		})
	}
}

// TestSeenRefusalMarksEveryLaterStep: the option is still refused after the
// step that removes it, so no later step of the jump reads as passed.
func TestSeenRefusalMarksEveryLaterStep(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, "registry.k8s.io/kube-scheduler:v1.21.14", "kube-scheduler", "--scheduler-name=x")})
	result := mustScan(t, nil, kubernetesPair(paths, "1.21.0", "1.24.0")...)
	found := removedFindings(result.Report)
	if len(found) != 1 || !strings.HasPrefix(found[0].Hop.To, "1.22") || len(found[0].AlsoAt) != 2 {
		t.Fatalf("findings %+v", found)
	}
	for _, path := range result.Report.Paths {
		for _, hop := range path.Hops {
			if hop.Status != scanreport.HopBlocked {
				t.Errorf("hop %s -> %s is %s", hop.From, hop.To, hop.Status)
			}
		}
		if path.Jump == nil {
			t.Fatal("no jump")
		}
		for _, hop := range path.Jump.Hops {
			if hop.Status != scanreport.JumpHopBlocked {
				t.Errorf("jump hop %s -> %s is %s", hop.From, hop.To, hop.Status)
			}
		}
	}
}

// TestSeenRefusalNeedsTheSeenCarrier: everything that was not seen stays
// UNKNOWN: another carrier, another component, another spelling, another
// image, another distribution, a basis left out, or no crossing.
func TestSeenRefusalNeedsTheSeenCarrier(t *testing.T) {
	t.Parallel()
	seen := []string{"kube-apiserver", "--insecure-port=0"}
	type negative struct {
		manifest, from, to string
		extra              []string
		distribution       string
		exit               int
	}
	pinned := func(image string, argv ...string) negative {
		return negative{manifest: componentManifest(t, image, argv...), from: "1.23.0", to: "1.24.0", distribution: "official_upstream", exit: scanreport.ExitUnknown}
	}
	cases := map[string]negative{
		"args without a program": {manifest: pod("  containers:\n  - name: kube-apiserver\n    image: " + apiserverImage + "\n    args: [\"--insecure-port=0\"]\n"),
			from: "1.23.0", to: "1.24.0", distribution: "official_upstream", exit: scanreport.ExitUnknown},
		"shell wrapper":                pinned(apiserverImage, "sh", "-c", "exec kube-apiserver --insecure-port=0"),
		"one word, two options":        pinned(apiserverImage, "kube-apiserver", "--note=a --insecure-port=0"),
		"after the end of options":     pinned(apiserverImage, "kube-apiserver", "--", "--insecure-port=0"),
		"underscore spelling":          pinned(apiserverImage, "kube-apiserver", "--insecure_port=0"),
		"kubeadm of Cluster API":       {manifest: clusterAPIInsecurePort, from: "1.23.0", to: "1.24.0", distribution: "official_upstream", exit: scanreport.ExitUnknown},
		"another image":                pinned("example.org/tools/apiserver-wrapper:v1.23.0", seen...),
		"no image":                     pinned("", seen...),
		"image without a version":      pinned("registry.k8s.io/kube-apiserver:latest", seen...),
		"image of another project":     pinned("registry.k8s.io/scheduler-plugins/kube-apiserver:v0.27.8", seen...),
		"image older than the cluster": pinned("registry.k8s.io/kube-apiserver:v1.20.0", seen...),
		"option not seen":              pinned("kindest/kubelet:v1.23.0", "kubelet", "--dynamic-config-dir=/x"),
		"component not seen":           pinned("registry.k8s.io/kube-proxy:v1.23.0", "kube-proxy", "--really-crash-for-testing=true"),
		"distribution of a provider":   {manifest: componentManifest(t, apiserverImage, seen...), from: "1.23.0", to: "1.24.0", distribution: "eks", exit: scanreport.ExitUnknown},
		"distribution not declared":    {manifest: componentManifest(t, apiserverImage, seen...), from: "1.23.0", to: "1.24.0", exit: scanreport.ExitUnknown},
		"basis left out": {manifest: componentManifest(t, apiserverImage, seen...), from: "1.23.0", to: "1.24.0", distribution: "official_upstream",
			extra: []string{"--require-basis", "reviewed"}, exit: scanreport.ExitUnknown},
		"pre-release target":       {manifest: componentManifest(t, apiserverImage, seen...), from: "1.23.0", to: "1.24.0-rc.1", distribution: "official_upstream", exit: scanreport.ExitUnknown},
		"already past the removal": {manifest: componentManifest(t, "registry.k8s.io/kube-apiserver:v1.24.0", seen...), from: "1.24.0", to: "1.25.0", distribution: "official_upstream", exit: scanreport.ExitUnknown},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": c.manifest})
			scanArgs := append(paths, "--from", "kubernetes="+c.from, "--to", "kubernetes="+c.to,
				"--resource-scope-complete", "--target-api-apply-required", "--kubelet-version-min", c.from, "--now", embeddedNow)
			if c.distribution != "" {
				scanArgs = append(scanArgs, "--distribution", c.distribution)
			}
			result := mustScan(t, nil, append(scanArgs, c.extra...)...)
			if found := removedFindings(result.Report); result.Exit != c.exit || len(found) != 0 {
				t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
			}
			if !strings.Contains(gapText(result.Report, removedReason), "--") {
				t.Errorf("the option is not named:\n%s", gapText(result.Report, ""))
			}
		})
	}
}

// TestSeenRefusalKeepsTheOtherUses: a use that cannot block stays a gap beside
// the finding of one that can.
func TestSeenRefusalKeepsTheOtherUses(t *testing.T) {
	t.Parallel()
	_, paths := files(t, map[string]string{
		"seen.yaml":  componentManifest(t, apiserverImage, "kube-apiserver", "--insecure-port=0"),
		"other.yaml": clusterAPIInsecurePort,
	})
	result := mustScan(t, nil, kubernetesPair(paths, "1.23.0", "1.24.0")...)
	found := removedFindings(result.Report)
	if result.Exit != scanreport.ExitBlocked || len(found) != 1 || len(found[0].Locations) != 1 || !strings.Contains(gapText(result.Report, removedReason), "other.yaml") {
		t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
	}
}
