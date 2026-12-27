// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const (
	layoutServerHead = "apiVersion: v1\nkind: Pod\nmetadata: {name: kube-apiserver, namespace: kube-system}\nspec:\n  containers:\n  - name: kube-apiserver\n    image: registry.k8s.io/kube-apiserver:v1.23.17\n    command: [\"kube-apiserver\"]\n"
	layoutCleanBase  = layoutServerHead + "    args: [\"--v=2\"]\n"
	layoutPortServer = layoutServerHead + "    args: [\"--insecure-port=8080\"]\n"
	// layoutPortPatch is the text of a patch that gives the component a flag.
	layoutPortPatch = "apiVersion: v1\nkind: Pod\nmetadata: {name: kube-apiserver, namespace: kube-system}\nspec:\n  containers:\n  - name: kube-apiserver\n    args: [\"--insecure-port=8080\"]\n"
	// layoutPortFragment is such a patch as a file of its own.
	layoutPortFragment = "apiVersion: v1\nkind: Pod\nmetadata: {name: kube-apiserver, namespace: kube-system}\nspec:\n  containers:\n  - name: apiserver\n    args: [\"--insecure-port=8080\"]\n"
	layoutWrappedHead  = "apiVersion: v1\nkind: Pod\nmetadata: {name: wrapped}\nspec:\n  containers:\n  - name: app\n    image: registry.example.org/app:v1\n"
	layoutWrappedBody  = "  - name: kube-apiserver\n    image: registry.k8s.io/kube-apiserver:v1.23.17\n    command: [\"kube-apiserver\", \"--insecure-port=8080\"]\n"
)

func wantOneBlock(t *testing.T, result Result) {
	t.Helper()
	if result.Exit != scanreport.ExitBlocked || len(refusedIDs(result.Report)) != 1 {
		t.Errorf("want BLOCKED with one finding, got exit %d, findings %v", result.Exit, refusedIDs(result.Report))
	}
}

// indentedPatch is the patch text as a block scalar under "patch: |".
func indentedPatch(indent string) string {
	out, start := "", 0
	for i := 0; i < len(layoutPortPatch); i++ {
		if layoutPortPatch[i] == '\n' {
			out += indent + layoutPortPatch[start:i+1]
			start = i + 1
		}
	}
	return out
}

// A patch written as text inside another object is not read, so the flag it
// adds must keep the answer open.
func TestLayoutFlagInInlinePatch(t *testing.T) {
	t.Parallel()
	for name, object := range map[string]string{
		"Flux Kustomization":  "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: a, namespace: flux-system}\nspec:\n  patches:\n  - target: {kind: Pod, name: kube-apiserver}\n    patch: |\n" + indentedPatch("      "),
		"HelmRelease":         "apiVersion: helm.toolkit.fluxcd.io/v2\nkind: HelmRelease\nmetadata: {name: a, namespace: flux-system}\nspec:\n  postRenderers:\n  - kustomize:\n      patches:\n      - target: {kind: Pod, name: kube-apiserver}\n        patch: |\n" + indentedPatch("          "),
		"Argo CD Application": "apiVersion: argoproj.io/v1alpha1\nkind: Application\nmetadata: {name: a, namespace: argocd}\nspec:\n  source:\n    kustomize:\n      patches:\n      - target: {kind: Pod, name: kube-apiserver}\n        patch: |\n" + indentedPatch("          "),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := layoutScan(t, upstreamLayout(map[string]string{"base.yaml": layoutCleanBase, "overlay.yaml": object}), portWords)
			wantUnknownNaming(t, result, "overlay.yaml")
		})
	}
}

// The unread patch does not take away the block of a flag that is written.
func TestLayoutFlagBesideInlinePatchControl(t *testing.T) {
	t.Parallel()
	object := "apiVersion: kustomize.toolkit.fluxcd.io/v1\nkind: Kustomization\nmetadata: {name: a, namespace: flux-system}\nspec:\n  patches:\n  - patch: |\n" + indentedPatch("      ")
	result := layoutScan(t, upstreamLayout(map[string]string{"base.yaml": layoutPortServer, "overlay.yaml": object}), portWords)
	wantOneBlock(t, result)
}

// A variable that is a whole argument may become a removed flag.
func TestLayoutArgumentFromVariable(t *testing.T) {
	t.Parallel()
	manifest := layoutServerHead + "    args: [\"$(EXTRA_ARGS)\"]\n    env:\n    - {name: EXTRA_ARGS, value: \"--insecure-port=8080\"}\n"
	result := layoutScan(t, upstreamLayout(map[string]string{"apiserver.yaml": manifest}), portWords)
	wantUnknownNaming(t, result, "apiserver.yaml")
}

// A variable inside the written value of a flag, and a variable given to a
// program that is no component, hold nothing.
func TestLayoutVariableElsewhereControl(t *testing.T) {
	t.Parallel()
	for name, manifest := range map[string]string{
		"inside a value":    layoutServerHead + "    args: [\"--advertise-address=$(POD_IP)\"]\n",
		"another container": "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: app\n    image: example.org/app:v1\n    args: [\"$(EXTRA_ARGS)\"]\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := layoutScan(t, upstreamLayout(map[string]string{"app.yaml": manifest}), portWords)
			wantNoBlock(t, result)
			if gapNames(result.Report, "app.yaml") {
				t.Error("a gap names a file that cannot hold a removed flag")
			}
		})
	}
}

// A literal removed flag on the component still blocks.
func TestLayoutLiteralFlagControl(t *testing.T) {
	t.Parallel()
	result := layoutScan(t, upstreamLayout(map[string]string{"apiserver.yaml": layoutPortServer}), portWords)
	wantOneBlock(t, result)
}

// A strategic merge patch has no image and no command: its flag cannot be
// judged, and must not pass.
func TestLayoutFlagInPatchFile(t *testing.T) {
	t.Parallel()
	for name, files := range map[string]map[string]string{
		"with its base": {"base.yaml": layoutCleanBase, "overlay.yaml": layoutPortFragment},
		"alone":         {"overlay.yaml": layoutPortFragment},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := layoutScan(t, upstreamLayout(files), portWords)
			wantUnknownNaming(t, result, "overlay.yaml")
		})
	}
}

// The same option of a program with its own image says nothing.
func TestLayoutOptionOfAnotherProgramControl(t *testing.T) {
	t.Parallel()
	manifest := "apiVersion: v1\nkind: Pod\nmetadata: {name: a}\nspec:\n  containers:\n  - name: app\n    image: example.org/app:v1\n    args: [\"--port=8080\"]\n"
	result := layoutScan(t, upstreamLayout(map[string]string{"app.yaml": manifest}), portWords)
	wantNoBlock(t, result)
	if gapNames(result.Report, "app.yaml") {
		t.Error("a gap names the option of another program")
	}
}

// A template condition in comments may drop the container when rendered.
func TestLayoutContainerUnderCommentCondition(t *testing.T) {
	t.Parallel()
	manifest := layoutWrappedHead + "# {{- if .Values.legacy }}\n" + layoutWrappedBody + "# {{- end }}\n"
	result := layoutScan(t, upstreamLayout(map[string]string{"pod.yaml": manifest}), portWords)
	wantNoBlock(t, result)
	wantUnknownNaming(t, result, "pod.yaml")
}

// A comment with no mark of a template changes nothing.
func TestLayoutPlainCommentControl(t *testing.T) {
	t.Parallel()
	for name, comment := range map[string]string{
		"none":  "",
		"words": "# if the legacy server is needed\n",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			result := layoutScan(t, upstreamLayout(map[string]string{"pod.yaml": layoutWrappedHead + comment + layoutWrappedBody}), portWords)
			wantOneBlock(t, result)
		})
	}
	// A variable of a template in a comment is a mark of a template, as it is
	// in a node file: the document is read in part.
	t.Run("a value", func(t *testing.T) {
		t.Parallel()
		result := layoutScan(t, upstreamLayout(map[string]string{"pod.yaml": layoutWrappedHead + "# {{ .Values.legacy }}\n" + layoutWrappedBody}), portWords)
		wantUnknownNaming(t, result, "pod.yaml", "--insecure-port")
	})
}

// A condition in the comments of one file says nothing about another.
func TestLayoutFlagBesideCommentCondition(t *testing.T) {
	t.Parallel()
	wrapped := layoutWrappedHead + "# {{- if .Values.legacy }}\n" + layoutWrappedBody + "# {{- end }}\n"
	result := layoutScan(t, upstreamLayout(map[string]string{"plain.yaml": layoutPortServer, "pod.yaml": wrapped}), portWords)
	wantOneBlock(t, result)
}
