// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The tests of one turn, each pinning the answer after it: a configuration of a
// node is one for certain only by its name and place; a patch or a string that
// is seen and not read is named; a value of a node file that is a template is
// named; a file that certainly is no input holds nothing; an action of Jinja in
// a comment holds a block as an action of Go does. The controls say what stays
// as it is, and are green before the turn.

// turnScan scans a directory holding the files over one step, with the flags of
// the layout tests and any extra ones.
func turnScan(t *testing.T, input map[string]string, from, to, distribution string, extra ...string) Result {
	t.Helper()
	dir, _ := files(t, input)
	args := []string{dir, "--from", "kubernetes=" + from, "--to", "kubernetes=" + to,
		"--resource-scope-complete", "--target-api-apply-required", "--kubelet-version-min", from, "--now", embeddedNow}
	if distribution != "" {
		args = append(args, "--distribution", distribution)
	}
	return mustScan(t, nil, append(args, extra...)...)
}

// wantBlock asserts BLOCKED with exactly the refused options and gates given.
func wantBlock(t *testing.T, result Result, ids ...string) {
	t.Helper()
	if got := refusedIDs(result.Report); result.Exit != scanreport.ExitBlocked || !slices.Equal(got, ids) {
		t.Errorf("want BLOCKED with %v, got exit %d, findings %v\n%s", ids, result.Exit, got, gapText(result.Report, ""))
	}
}

// TestTurnValuesFileIsNotANodeFile: a mapping without a kind that carries the
// keys of a configuration of a node is not one for certain when its file is not
// known by its name and place. A file of values of a chart that is not in the
// input keeps the answer UNKNOWN, is named, and never blocks.
func TestTurnValuesFileIsNotANodeFile(t *testing.T) {
	t.Parallel()
	result := turnScan(t, map[string]string{"overrides/prod.yaml": logArg}, "1.25.16", "1.26.15", "k3s")
	wantUnknownNaming(t, result, "overrides/prod.yaml")
}

// TestTurnKnownNodeFilesStillBlock: the control. A configuration file of a node
// known by its name and place and read whole blocks as before: config.yaml,
// and a file of a config.yaml.d directory.
func TestTurnKnownNodeFilesStillBlock(t *testing.T) {
	t.Parallel()
	for name, input := range map[string]map[string]string{
		"config.yaml":                       {"config.yaml": logArg},
		"k3s/config.yaml":                   {"k3s/config.yaml": logArg},
		"k3s/config.yaml.d/10-logging.yaml": {"k3s/config.yaml.d/10-logging.yaml": logArg},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantBlock(t, turnScan(t, input, "1.25.16", "1.26.15", "k3s"), "flag.kubelet.logtostderr")
		})
	}
}

// turnKustomization is a kustomization whose inline patch, a list of JSON patch
// operations, adds a removed flag to the apiserver of base.yaml.
const turnKustomization = "apiVersion: kustomize.config.k8s.io/v1beta1\npatches:\n- target: {kind: Pod, name: kube-apiserver}\n  patch: |\n    - op: add\n      path: /spec/containers/0/args/-\n      value: --insecure-port=8080\n"

// TestTurnKustomizationWithoutKindNamesItsPatch: a kustomization without a line
// kind is an auxiliary document, and the inline patch it holds is seen and not
// read. It is named as the same patch is named under kind: Kustomization.
func TestTurnKustomizationWithoutKindNamesItsPatch(t *testing.T) {
	t.Parallel()
	for name, kustomization := range map[string]string{
		"without a kind":       turnKustomization,
		"with a kind, control": "kind: Kustomization\n" + turnKustomization,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := turnScan(t, map[string]string{"base.yaml": layoutCleanBase, "kustomization.yaml": kustomization}, "1.23.17", "1.24.0", "official_upstream")
			wantUnknownNaming(t, result, "kustomization.yaml", "--insecure-port")
		})
	}
}

// turnClusterAPIPatch is a KubeadmConfig of Cluster API whose JSON patch adds a
// removed flag to the extraArgs of the apiserver in the kubeadm configuration.
const turnClusterAPIPatch = "apiVersion: bootstrap.cluster.x-k8s.io/v1beta1\nkind: KubeadmConfig\nmetadata: {name: a}\nspec:\n  patches:\n  - name: legacy-port\n    definitions:\n    - selector: {kind: ClusterConfiguration}\n      jsonPatches:\n      - op: add\n        path: /apiServer/extraArgs/insecure-port\n        value: \"0\"\n"

// TestTurnClusterAPIPatchIsNamed: the patches of a KubeadmConfig are seen and
// not read; one that adds a removed flag keeps the answer UNKNOWN and is named.
func TestTurnClusterAPIPatchIsNamed(t *testing.T) {
	t.Parallel()
	result := turnScan(t, map[string]string{"capi.yaml": turnClusterAPIPatch}, "1.23.17", "1.24.0", "official_upstream")
	wantUnknownNaming(t, result, "capi.yaml", "insecure-port")
}

// turnNix is a Nix configuration that writes the configuration file of k3s.
const turnNix = "services.k3s.extraConfig = { \"kube-apiserver-arg\" = [ \"insecure-port=0\" ]; };\n"

// TestTurnNixFileIsNamed: a string that carries a key of a configuration of a
// node, in a file that is seen and not read, keeps the answer UNKNOWN and is
// named.
func TestTurnNixFileIsNamed(t *testing.T) {
	t.Parallel()
	result := turnScan(t, map[string]string{"other.yaml": otherObject, "configuration.nix": turnNix}, "1.23.17", "1.24.0", "official_upstream")
	wantUnknownNaming(t, result, "configuration.nix")
}

// TestTurnTemplatedNodeValueIsNamed: a value of a node file that is a template
// is not read; a gap names the key and the file, and the answer stays UNKNOWN
// with exit 11, also under --fail-on blocked. A shell variable in the value is
// such a value too: the rule of values does not change.
func TestTurnTemplatedNodeValueIsNamed(t *testing.T) {
	t.Parallel()
	for value, input := range map[string]map[string]string{
		"a Go template":    {"k3s/config.yaml": "kubelet-arg:\n  - \"container-runtime={{ runtime }}\"\n", "cm.yaml": otherObject},
		"a shell variable": {"k3s/config.yaml": "kubelet-arg:\n  - \"--node-ip=${NODE_IP}\"\n", "cm.yaml": otherObject},
	} {
		for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
			t.Run(value+"/"+mode, func(t *testing.T) {
				t.Parallel()
				result := turnScan(t, input, "1.26.15", "1.27.16", "k3s", extra...)
				wantUnknownNaming(t, result, "configuration that is not read", "kubelet-arg", "config.yaml")
			})
		}
	}
}

// TestTurnFilesThatAreNoInputHoldNothing: a file that certainly is no input, by
// its name, does not hold the block of the configuration file beside it: a lint
// or format configuration, a backup, the swap file of an editor. A file that
// might be a configuration, a template by its name, still holds it.
func TestTurnFilesThatAreNoInputHoldNothing(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		".yamllint":        "extends: default\n",
		".yamlfmt":         "formatter:\n  type: basic\n",
		"config.yaml~":     unreadPort,
		".config.yaml.swp": unreadPort,
		"config.yaml.bak":  unreadPort,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			wantBlock(t, turnScan(t, map[string]string{"config.yaml": unreadPort, name: text}, "1.23.17", "1.24.17", "k3s"), "flag.kube-apiserver.insecure-port")
		})
	}
	t.Run("control, a template by its name", func(t *testing.T) {
		t.Parallel()
		result := turnScan(t, map[string]string{"config.yaml": unreadPort, "config.yaml.j2": unreadPort}, "1.23.17", "1.24.17", "k3s")
		wantUnknownNaming(t, result, "not blocked", "config.yaml.j2")
	})
}

// TestTurnJinjaActionInCommentHoldsTheBlock: lines of arguments that stand
// inside a comment with a mark of a template, an action of Go or a statement or
// a comment of Jinja, may be dropped by a renderer: the document is read in
// part and the flag does not block. A plain comment holds nothing: the flag
// still blocks.
func TestTurnJinjaActionInCommentHoldsTheBlock(t *testing.T) {
	t.Parallel()
	const argsLine = "    args: [\"--insecure-port=8080\"]\n"
	t.Run("an action of Jinja", func(t *testing.T) {
		t.Parallel()
		pod := layoutServerHead + "    # {% if legacy_port %}\n" + argsLine + "    # {% endif %}\n"
		wantUnknownNaming(t, turnScan(t, map[string]string{"pod.yaml": pod}, "1.23.17", "1.24.0", "official_upstream"), "pod.yaml", "--insecure-port")
	})
	t.Run("a comment of Jinja", func(t *testing.T) {
		t.Parallel()
		pod := layoutServerHead + "    # {# legacy port #}\n" + argsLine
		wantUnknownNaming(t, turnScan(t, map[string]string{"pod.yaml": pod}, "1.23.17", "1.24.0", "official_upstream"), "pod.yaml", "--insecure-port")
	})
	t.Run("control, a plain comment", func(t *testing.T) {
		t.Parallel()
		pod := layoutServerHead + "    # legacy port 8080\n" + argsLine
		wantOneBlock(t, turnScan(t, map[string]string{"pod.yaml": pod}, "1.23.17", "1.24.0", "official_upstream"))
	})
}
