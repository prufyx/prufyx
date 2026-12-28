// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// k3sRow is one setting that k3s was seen to take from its configuration file
// at one release and to refuse at the next, on two machines.
type k3sRow struct {
	component, arg, accepted, refused, before, release, message string
}

// name is the option or the gate of the row.
func (r k3sRow) name() string {
	name, value, _ := strings.Cut(r.arg, "=")
	if name != "feature-gates" {
		return name
	}
	gate, _, _ := strings.Cut(value, "=")
	return gate
}

func (r k3sRow) gate() bool { return strings.HasPrefix(r.arg, "feature-gates=") }

func (r k3sRow) id() string {
	kind := "flag."
	if r.gate() {
		kind = "feature-gate."
	}
	return kind + r.component + "." + r.name()
}

func k3sManifest(component, arg string) string {
	return component + "-arg: [\"" + arg + "\"]\n"
}

func k3sOption(component, arg, accepted, refused, message string) k3sRow {
	return k3sRow{component: component, arg: arg, accepted: accepted, refused: refused,
		before: accepted[:strings.LastIndexByte(accepted, '.')], release: refused[:strings.LastIndexByte(refused, '.')], message: message}
}

// k3sGate words the message of a gate as the component prints it: the kubelet
// one way, the other two another.
func k3sGate(component, gate, accepted, refused string) k3sRow {
	message := `Error: invalid argument "` + gate + `=true" for "--feature-gates" flag: unrecognized feature gate: ` + gate
	if component == "kubelet" {
		message = "Error: failed to set feature gates from initial flags-based config: unrecognized feature gate: " + gate
	}
	return k3sOption(component, "feature-gates="+gate+"=true", accepted, refused, message)
}

func k3sRows() []k3sRow {
	const (
		apiserver = "kube-apiserver"
		kcm       = "kube-controller-manager"
		kubelet   = "kubelet"
		labelName = "NamespaceDefaultLabelName"
		spread    = "DefaultPodTopologySpread"
		migration = "CSIMigration"
	)
	return []k3sRow{
		k3sOption(apiserver, "insecure-port=0", "1.23.17", "1.24.17", "Error: unknown flag: --insecure-port"),
		k3sOption(kcm, "port=0", "1.23.17", "1.24.17", "Error: unknown flag: --port"),
		k3sGate(apiserver, labelName, "1.23.17", "1.24.17"),
		k3sGate(kcm, labelName, "1.23.17", "1.24.17"),
		k3sOption(apiserver, "logtostderr=true", "1.25.16", "1.26.15", "Error: unknown flag: --logtostderr"),
		k3sOption(kcm, "logtostderr=true", "1.25.16", "1.26.15", "Error: unknown flag: --logtostderr"),
		k3sOption(kubelet, "logtostderr=true", "1.25.16", "1.26.15", "Error: failed to parse kubelet flag: unknown flag: --logtostderr"),
		k3sGate(apiserver, spread, "1.25.16", "1.26.15"),
		k3sGate(kcm, spread, "1.25.16", "1.26.15"),
		k3sGate(kubelet, spread, "1.25.16", "1.26.15"),
		k3sOption(kcm, "pod-eviction-timeout=5m", "1.26.15", "1.27.16", "Error: unknown flag: --pod-eviction-timeout"),
		k3sOption(kubelet, "container-runtime=remote", "1.26.15", "1.27.16", "Error: failed to parse kubelet flag: unknown flag: --container-runtime"),
		k3sGate(apiserver, migration, "1.26.15", "1.27.16"),
		k3sGate(kcm, migration, "1.26.15", "1.27.16"),
		k3sGate(kubelet, migration, "1.26.15", "1.27.16"),
	}
}

// k3sCase is one input of node configuration files: the first is the
// configuration file of a node by its name, the others are files of its
// directory config.yaml.d.
func k3sCase(from, to string, manifests ...string) pathCase {
	named := map[string]string{}
	for i, manifest := range manifests {
		name := "config.yaml"
		if i > 0 {
			name = "config.yaml.d/" + string(rune('a'+i)) + ".yaml"
		}
		named[name] = manifest
	}
	return pathCase{manifests: named, from: from, to: to, distribution: "k3s"}
}

// TestK3sSeenRowsBlock: each row blocks the step over its release on a declared
// k3s cluster, quoting what was seen, and nothing else does.
func TestK3sSeenRowsBlock(t *testing.T) {
	t.Parallel()
	for _, row := range k3sRows() {
		t.Run(row.id()+"/"+row.release, func(t *testing.T) {
			t.Parallel()
			manifest := k3sManifest(row.component, row.arg)
			result := scanPathCase(t, k3sCase(row.accepted, row.refused, manifest))
			var found []scanreport.Finding // of options and of gates
			for _, finding := range result.Report.Findings {
				if scanreport.IsSeenRefusalRule(finding.RuleID) {
					found = append(found, finding)
				}
			}
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, []string{row.id()}) || len(found) != 1 {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
			computed := found[0].Computed
			for _, words := range []string{" on k3s: ", row.accepted, row.refused, row.message} {
				if !strings.Contains(computed, words) {
					t.Errorf("%q is not in %q", words, computed)
				}
			}
			if len(computed) > scanreport.MaxText {
				t.Errorf("%d bytes: %s", len(computed), computed)
			}

			official, undeclared := k3sCase(row.accepted, row.refused, manifest), k3sCase(row.accepted, row.refused, manifest)
			official.distribution, undeclared.distribution = "official_upstream", ""
			major := func(minor string) string { return minor + ".0" }
			for name, c := range map[string]pathCase{
				"official upstream declared": official,
				"distribution undeclared":    undeclared,
				"pre-release target":         k3sCase(row.accepted, major(row.release)+"-rc.1", manifest),
				"below the removal":          k3sCase(major(row.before), row.accepted, manifest),
				"already past the removal":   k3sCase(major(row.release), row.refused, manifest),
			} {
				result := scanPathCase(t, c)
				if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
					t.Errorf("%s: exit %d, findings %v\n%s", name, result.Exit, got, gapText(result.Report, ""))
				}
			}
		})
	}
}

// TestK3sNearMissesStayUnknown: nothing below was seen on both machines, or
// does not say for certain what a node starts with.
func TestK3sNearMissesStayUnknown(t *testing.T) {
	t.Parallel()
	step124 := func(manifests ...string) pathCase { return k3sCase("1.23.17", "1.24.17", manifests...) }
	step126 := func(manifests ...string) pathCase { return k3sCase("1.25.16", "1.26.15", manifests...) }
	step127 := func(manifests ...string) pathCase { return k3sCase("1.26.15", "1.27.16", manifests...) }
	const (
		gate     = "feature-gates=NamespaceDefaultLabelName=true"
		apiGate  = "kube-apiserver-arg: [\"" + gate + "\"]\n"
		apiPort  = "kube-apiserver-arg: [insecure-port=0]\n"
		proxyLog = "kube-proxy-arg: [logtostderr=true]\n"
	)
	for name, c := range map[string]pathCase{
		"scheduler port":            step124("kube-scheduler-arg: [port=0]\n"),
		"scheduler gate":            step124("kube-scheduler-arg: [\"" + gate + "\"]\n"),
		"scheduler log option":      step126("kube-scheduler-arg: [logtostderr=true]\n"),
		"proxy log option":          step126(proxyLog),
		"proxy gate":                step127("kube-proxy-arg: [\"feature-gates=CSIMigration=true\"]\n"),
		"kubelet network plugin":    step124("kubelet-arg: [network-plugin=cni]\n"),
		"kubelet gate of 1.24":      step124("kubelet-arg: [\"" + gate + "\"]\n"),
		"another option of the row": step124("kube-apiserver-arg: [port=0, insecure-bind-address=127.0.0.1]\n"),
		"another kcm option":        step127("kube-controller-manager-arg: [enable-taint-manager=true]\n"),
		"another log option":        step126("kubelet-arg: [alsologtostderr=true]\n"),
		"another gate of the row":   step124("kube-apiserver-arg: [\"feature-gates=RuntimeClass=true\"]\n"),
		"another gate of 1.26":      step126("kubelet-arg: [\"feature-gates=PodOverhead=true\"]\n"),
		"another gate of 1.27":      step127("kube-controller-manager-arg: [\"feature-gates=CSIInlineVolume=true\"]\n"),
		"gate set to false":         step124("kube-apiserver-arg: [\"feature-gates=NamespaceDefaultLabelName=false\"]\n"),
		"gate list not readable":    step124("kube-apiserver-arg: [\"" + gate + ",Broken\"]\n"),
		"gates given twice":         step124("kube-apiserver-arg: [\"" + gate + "\", \"feature-gates=APIListChunking=true\"]\n"),
		"gates added without it":    step124(apiGate, "kube-apiserver-arg+: [\"feature-gates=APIListChunking=true\"]\n"),
		"gate added with false":     step124(apiGate, "kube-apiserver-arg+: [\"feature-gates=NamespaceDefaultLabelName=false\"]\n"),
		"list replaced":             step124(apiPort, "kube-apiserver-arg: [v=2]\n"),
		"another component's list":  step124("kube-scheduler-arg: [insecure-port=0]\n", "kubelet-arg: [port=0]\n"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := scanPathCase(t, c)
			if got := refusedIDs(result.Report); result.Exit != scanreport.ExitUnknown || len(got) != 0 {
				t.Fatalf("exit %d, findings %v\n%s", result.Exit, got, gapText(result.Report, ""))
			}
		})
	}
}

// TestIncompleteDistributionSightingNeverBlocks: a sighting of a gate that
// names none, names another, has no value or another value, or does not agree
// with its row, is not used.
func TestIncompleteDistributionSightingNeverBlocks(t *testing.T) {
	t.Parallel()
	row := removedRow{Carrier: "feature-gate", Components: []string{"kubelet"}, Names: []string{"A", "B"},
		Source: "https://kubernetes.io/docs/", Release: "1.24", minor: 24}
	good := distributionSighting{Distribution: "k3s", Value: "true", seenRefusal: seenRefusal{Component: "kubelet", Name: "A",
		Message: "unrecognized feature gate: A", Accepted: "1.23.17", Refused: "1.24.17", Date: "2026-12-24"}}
	row.DistributionSeen = []distributionSighting{good}
	if row.seenForDistribution("k3s", "kubelet", "A", "true") == nil {
		t.Fatal("the complete sighting is not used")
	}
	if row.seenForDistribution("k3s", "kubelet", "B", "true") != nil || row.seenForDistribution("k3s", "kubelet", "A", "false") != nil {
		t.Error("another gate or value is used")
	}
	for name, change := range map[string]func(*distributionSighting){
		"no name":              func(s *distributionSighting) { s.Name = "" },
		"a placeholder":        func(s *distributionSighting) { s.Name, s.Message = "", "unrecognized feature gate: NAME" },
		"no value":             func(s *distributionSighting) { s.Value = "" },
		"no distribution":      func(s *distributionSighting) { s.Distribution = "" },
		"message of another":   func(s *distributionSighting) { s.Message = "unrecognized feature gate: B" },
		"no date":              func(s *distributionSighting) { s.Date = "" },
		"releases of no hop":   func(s *distributionSighting) { s.Accepted = "1.22.0" },
		"another component":    func(s *distributionSighting) { s.Component = "kube-proxy" },
		"another distribution": func(s *distributionSighting) { s.Distribution = "rke2" },
	} {
		s := good
		change(&s)
		row.DistributionSeen = []distributionSighting{s}
		if row.seenForDistribution("k3s", "kubelet", "A", "true") != nil {
			t.Errorf("%s: used", name)
		}
	}
}

// TestK3sTableHoldsExactlyTheSeenRows: no other row, component or distribution
// is marked as seen.
func TestK3sTableHoldsExactlyTheSeenRows(t *testing.T) {
	t.Parallel()
	rows, err := removedTable()
	if err != nil {
		t.Fatal(err)
	}
	var got, want []string
	for _, row := range rows {
		for _, s := range row.DistributionSeen {
			got = append(got, strings.Join([]string{s.Distribution, s.Component, s.Name, s.Accepted, s.Refused, s.Message}, "|"))
		}
	}
	for _, row := range k3sRows() {
		want = append(want, strings.Join([]string{"k3s", row.component, row.name(), row.accepted, row.refused, row.message}, "|"))
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}
