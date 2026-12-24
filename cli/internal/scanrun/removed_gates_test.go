// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

func gateFindings(report scanreport.Report) []scanreport.Finding {
	var out []scanreport.Finding
	for _, finding := range report.Findings {
		if strings.HasPrefix(finding.RuleID, "kubernetes.removed-feature-gate.") {
			out = append(out, finding)
		}
	}
	return out
}

func gateIDs(report scanreport.Report) []string {
	var out []string
	for _, finding := range gateFindings(report) {
		out = append(out, strings.TrimPrefix(finding.RuleID, "kubernetes.removed-feature-gate."))
	}
	slices.Sort(out)
	return out
}

// TestSeenGateEntries: the table holds exactly the component and gate pairs
// that were seen refused, each with a complete entry.
func TestSeenGateEntries(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	pairs, names, perRelease := map[string]bool{}, map[string]bool{}, map[string]int{}
	for _, row := range rows {
		if row.Carrier != "feature-gate" {
			continue
		}
		if len(row.Seen) != len(row.Components) {
			t.Errorf("%s %v: %d entries for %d components", row.Release, row.Names[0], len(row.Seen), len(row.Components))
		}
		for _, component := range row.Components {
			for _, name := range row.Names {
				id := component + " " + name
				if pairs[id] {
					t.Errorf("%s: twice", id)
				}
				pairs[id], names[name] = true, true
				perRelease[row.Release]++
				seen := row.seenForGate(component, name, "true")
				if seen == nil {
					t.Fatalf("%s: no complete entry", id)
				}
				if seen.Name != name || strings.Contains(seen.Message, "NAME") || strings.Contains(seen.Message, "VALUE") ||
					!strings.Contains(seen.Message, "unrecognized feature gate: "+name) {
					t.Errorf("%s: %+v", id, seen)
				}
				if seen.Warned != (id == "kube-controller-manager IPv6DualStack") {
					t.Errorf("%s: warned %v", id, seen.Warned)
				}
				release := "1." + strconv.FormatUint(row.minor, 10)
				words := scanreport.RemovedGateText
				if seen.Warned {
					words = scanreport.RemovedWarnedGateText
				}
				title, fix, computed := words(component, name, release, seen.Accepted, seen.Refused, seen.Date, seen.Message, row.Source)
				for _, text := range []string{title, fix, computed} {
					if len(text) > scanreport.MaxText {
						t.Errorf("%s: %d bytes: %s", id, len(text), text)
					}
				}
			}
		}
	}
	if len(pairs) != 950 || len(names) != 190 {
		t.Errorf("%d pairs of %d gates", len(pairs), len(names))
	}
	// Gates per release, times five components; IPv6DualStack is four at
	// 1.25 and one at 1.27.
	want := map[string]int{"1.21": 75, "1.22": 65, "1.23": 45, "1.24": 40, "1.25": 74, "1.26": 60, "1.27": 71, "1.28": 85,
		"1.29": 65, "1.30": 60, "1.31": 85, "1.32": 75, "1.33": 80, "1.34": 10, "1.35": 25, "1.36": 20, "1.37": 15}
	for release, count := range want {
		if perRelease[release] != count {
			t.Errorf("%s: %d pairs, want %d", release, perRelease[release], count)
		}
	}
	// Already refused by the oldest release started, never taken by a
	// component, or seen by one run only.
	for _, name := range []string{"EnableEquivalenceClassCache", "VolumeSubpathEnvExpansion", "ControlPlaneKubeletLocalMode",
		"NodeLocalCRISocket", "SidecarContainers", "AnyVolumeDataSource", "WatchFromStorageWithoutResourceVersion"} {
		if names[name] {
			t.Errorf("%s must not be in the table", name)
		}
	}
}

// TestEverySeenGateBlocks: each pair, set on the command line of its component,
// blocks the step over its release, and no step below it.
func TestEverySeenGateBlocks(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Carrier != "feature-gate" {
			continue
		}
		for _, entry := range row.Seen {
			release := "1." + strconv.FormatUint(row.minor, 10)
			before := "1." + strconv.FormatUint(row.minor-1, 10)
			t.Run(release+"/"+entry.Component+"/"+row.Names[0], func(t *testing.T) {
				t.Parallel()
				var set, want []string
				for _, name := range row.Names {
					set = append(set, name+"=true")
					want = append(want, entry.Component+"."+name)
				}
				slices.Sort(want)
				image := "registry.k8s.io/" + entry.Component + ":v" + entry.Accepted
				_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, image, entry.Component, "--feature-gates="+strings.Join(set, ","))})
				result := mustScan(t, nil, kubernetesPair(paths, entry.Accepted, release+".0")...)
				if result.Exit != scanreport.ExitBlocked || !slices.Equal(gateIDs(result.Report), want) {
					t.Fatalf("exit %d, findings %v\n%s", result.Exit, gateIDs(result.Report), gapText(result.Report, ""))
				}
				below := mustScan(t, nil, kubernetesPair(paths, before+".0", before+".99")...)
				if found := gateIDs(below.Report); len(found) != 0 || below.Exit == scanreport.ExitBlocked {
					t.Errorf("below the release: exit %d %v", below.Exit, found)
				}
			})
		}
	}
}

// TestSeenGateBlocks: the forms a command line can set a gate in.
func TestSeenGateBlocks(t *testing.T) {
	t.Parallel()
	const prefix = "kube-apiserver."
	for name, c := range map[string]struct {
		argv []string
		want []string
	}{
		"attached":           {[]string{"kube-apiserver", "--feature-gates=PodSecurity=true"}, []string{prefix + "PodSecurity"}},
		"value apart":        {[]string{"/usr/local/bin/kube-apiserver", "--feature-gates", "PodSecurity=true"}, []string{prefix + "PodSecurity"}},
		"false":              {[]string{"kube-apiserver", "--feature-gates=PodSecurity=false"}, []string{prefix + "PodSecurity"}},
		"among other gates":  {[]string{"kube-apiserver", "--feature-gates=APIServerTracing=true, PodSecurity=true ,,DryRun=false"}, []string{prefix + "DryRun", prefix + "PodSecurity"}},
		"repeated":           {[]string{"kube-apiserver", "--feature-gates=PodSecurity=true", "--feature-gates", "DryRun=true"}, []string{prefix + "DryRun", prefix + "PodSecurity"}},
		"one gate, two uses": {[]string{"kube-apiserver", "--feature-gates=PodSecurity=true", "--feature-gates=PodSecurity=false"}, []string{prefix + "PodSecurity"}},
		"empty value beside": {[]string{"kube-apiserver", "--feature-gates=", "--feature-gates=PodSecurity=true"}, []string{prefix + "PodSecurity"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, "registry.k8s.io/kube-apiserver:v1.27.16", c.argv...)})
			result := mustScan(t, nil, kubernetesPair(paths, "1.27.16", "1.28.0")...)
			if result.Exit != scanreport.ExitBlocked || !slices.Equal(gateIDs(result.Report), c.want) {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, gateIDs(result.Report), gapText(result.Report, ""))
			}
			if !strings.Contains(gapText(result.Report, ""), "feature gates") {
				t.Errorf("the gates that are not judged are no longer named:\n%s", gapText(result.Report, ""))
			}
			for _, failOn := range []string{"none", "blocked", "unknown"} {
				request, err := ParseArgs([]string{"--to", "kubernetes=1.28.0", "--fail-on", failOn})
				if err != nil {
					t.Fatal(err)
				}
				if code := request.ExitCode(result.Report, result.Exit); code != scanreport.ExitBlocked {
					t.Errorf("--fail-on %s gave %d", failOn, code)
				}
			}
			for _, f := range gateFindings(result.Report) {
				gate := strings.TrimPrefix(f.RuleID, "kubernetes.removed-feature-gate."+prefix)
				if f.Title != "kube-apiserver of Kubernetes 1.28 does not start with the feature gate "+gate ||
					!strings.Contains(f.Computed, "unrecognized feature gate: "+gate) || !strings.Contains(f.Fix, "feature-gates-removed") ||
					f.Basis != "empirical" || len(f.Locations) != 1 || f.Citations == nil {
					t.Errorf("finding %+v", f)
				}
			}
			human := string(renderText(t, result.Report, "human"))
			if !strings.Contains(human, "evidence: empirical") || strings.Contains(human, "every finding cites pinned upstream source") {
				t.Errorf("human:\n%s", human)
			}
		})
	}
}

// TestWarnedGateBlocksOnlyFromTheRefusal: the controller manager still started
// with IPv6DualStack, with a warning, up to 1.26.
func TestWarnedGateBlocksOnlyFromTheRefusal(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		component, image, from, to string
		exit                       int
	}{
		"controller manager, the table's release": {"kube-controller-manager", "v1.24.17", "1.24.17", "1.25.0", scanreport.ExitUnknown},
		"controller manager, still warned":        {"kube-controller-manager", "v1.25.16", "1.25.16", "1.26.0", scanreport.ExitUnknown},
		"controller manager, refused":             {"kube-controller-manager", "v1.26.15", "1.26.15", "1.27.0", scanreport.ExitBlocked},
		"apiserver, refused":                      {"kube-apiserver", "v1.24.17", "1.24.17", "1.25.0", scanreport.ExitBlocked},
	} {
		t.Run(name, func(t *testing.T) {
			_, paths := files(t, map[string]string{"m.yaml": componentManifest(t, "registry.k8s.io/"+c.component+":"+c.image, c.component, "--feature-gates=IPv6DualStack=true")})
			result := mustScan(t, nil, kubernetesPair(paths, c.from, c.to)...)
			found := gateFindings(result.Report)
			if result.Exit != c.exit || (len(found) == 1) != (c.exit == scanreport.ExitBlocked) {
				t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
			}
			warns := c.exit == scanreport.ExitBlocked && c.component == "kube-controller-manager"
			if len(found) == 1 && strings.Contains(found[0].Computed, "with a warning") != warns {
				t.Errorf("computed: %s", found[0].Computed)
			}
		})
	}
}

// TestSeenGateNeedsTheSeenCarrier: everything that was not seen stays UNKNOWN.
func TestSeenGateNeedsTheSeenCarrier(t *testing.T) {
	t.Parallel()
	type negative struct {
		manifest, from, to, distribution string
		extra                            []string
	}
	const image = "registry.k8s.io/kube-apiserver:v1.27.16"
	const gate = "--feature-gates=PodSecurity=true"
	seen := []string{"kube-apiserver", gate}
	at := func(manifest string) negative {
		return negative{manifest: manifest, from: "1.27.16", to: "1.28.0", distribution: "official_upstream"}
	}
	pinned := func(image string, argv ...string) negative { return at(componentManifest(t, image, argv...)) }
	words := func(argv ...string) negative { return pinned(image, append([]string{"kube-apiserver"}, argv...)...) }
	cases := map[string]negative{
		"args without a program":   at(pod("  containers:\n  - name: kube-apiserver\n    image: " + image + "\n    args: [\"" + gate + "\"]\n")),
		"shell wrapper":            pinned(image, "sh", "-c", "exec kube-apiserver "+gate),
		"kubeadm extraArgs":        at("apiVersion: kubeadm.k8s.io/v1beta3\nkind: ClusterConfiguration\napiServer:\n  extraArgs: {feature-gates: PodSecurity=true}\n"),
		"kubelet config file":      at("apiVersion: kubelet.config.k8s.io/v1beta1\nkind: KubeletConfiguration\nfeatureGates: {PodSecurity: true}\n"),
		"proxy config file":        at("apiVersion: kubeproxy.config.k8s.io/v1alpha1\nkind: KubeProxyConfiguration\nfeatureGates: {PodSecurity: true}\n"),
		"proxy with a config file": pinned("registry.k8s.io/kube-proxy:v1.27.16", "kube-proxy", "--config=/c.conf", gate),
		"another image":            pinned("example.org/tools/apiserver-wrapper:v1.27.0", seen...),
		"image without a version":  pinned("registry.k8s.io/kube-apiserver:latest", seen...),
		"image behind the cluster": pinned("registry.k8s.io/kube-apiserver:v1.20.0", seen...),
		"provider distribution":    {manifest: componentManifest(t, image, seen...), from: "1.27.16", to: "1.28.0", distribution: "eks"},
		"distribution undeclared":  {manifest: componentManifest(t, image, seen...), from: "1.27.16", to: "1.28.0"},
		"basis left out":           {manifest: componentManifest(t, image, seen...), from: "1.27.16", to: "1.28.0", distribution: "official_upstream", extra: []string{"--require-basis", "reviewed"}},
		"pre-release target":       {manifest: componentManifest(t, image, seen...), from: "1.27.16", to: "1.28.0-rc.1", distribution: "official_upstream"},
		"below the removal":        {manifest: componentManifest(t, "registry.k8s.io/kube-apiserver:v1.26.0", seen...), from: "1.26.0", to: "1.27.0", distribution: "official_upstream"},
		"already past the removal": {manifest: componentManifest(t, "registry.k8s.io/kube-apiserver:v1.28.0", seen...), from: "1.28.0", to: "1.29.0", distribution: "official_upstream"},
		"refused by the oldest release already": {manifest: componentManifest(t, "registry.k8s.io/kube-apiserver:v1.20.15", "kube-apiserver", "--feature-gates=EnableEquivalenceClassCache=true,VolumeSubpathEnvExpansion=true"),
			from: "1.20.15", to: "1.25.0", distribution: "official_upstream"},
		"seen by one run only": {manifest: componentManifest(t, "registry.k8s.io/kube-apiserver:v1.36.8", "kube-apiserver", "--feature-gates=SidecarContainers=true"),
			from: "1.36.8", to: "1.37.0", distribution: "official_upstream"},
		"gate never seen":          words("--feature-gates=NoSuchGate=true"),
		"another case":             words("--feature-gates=podsecurity=true"),
		"empty value":              words("--feature-gates="),
		"no value at the end":      words("--feature-gates"),
		"the next word is taken":   words("--feature-gates", "--feature-gates=PodSecurity=true"),
		"name without a value":     words("--feature-gates=PodSecurity"),
		"empty gate value":         words("--feature-gates=PodSecurity="),
		"a value not seen":         words("--feature-gates=PodSecurity=1"),
		"a variable":               words("--feature-gates=PodSecurity=$(ON)"),
		"a list it cannot parse":   words("--feature-gates=PodSecurity=true,DryRun"),
		"quoted inside the word":   words("--feature-gates=\"PodSecurity=true\""),
		"underscore spelling":      words("--feature_gates=PodSecurity=true"),
		"single dash":              words("-feature-gates=PodSecurity=true"),
		"after the end of options": words("--", gate),
		"one word, two options":    words("--note=a " + gate),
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
			if found := gateFindings(result.Report); result.Exit != scanreport.ExitUnknown || len(found) != 0 {
				t.Fatalf("exit %d, findings %+v\n%s", result.Exit, found, gapText(result.Report, ""))
			}
		})
	}
}
