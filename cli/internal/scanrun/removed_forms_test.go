// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"testing"
)

// A comment whose sign directly after "#" is not an ordinary one, or that is a
// directive written without a space, is a mark of a template: ytt writes its
// conditions as "#@", Velocity as "#if" and "#end".

var commentForms = map[string][2]string{
	"ytt":                 {"#@ if data.values.legacy:", "#@ end"},
	"Velocity":            {"#if($legacy)", "#end"},
	"a loop of Velocity":  {"#foreach($item in $list)", "#end"},
	"a sign of a percent": {"#% if legacy", "#% endif"},
}

// TestCommentFormsHoldTheManifest: a removed flag between two such comments
// does not block: the answer is UNKNOWN and the gap names the file.
func TestCommentFormsHoldTheManifest(t *testing.T) {
	t.Parallel()
	const args = "    args: [\"--insecure-port=8080\"]\n"
	for name, mark := range commentForms {
		for layout, file := range map[string]string{
			"one document": layoutServerHead + "    " + mark[0] + "\n" + args + "    " + mark[1] + "\n",
			"across":       mark[0] + "\n---\n" + layoutServerHead + args + "---\n" + mark[1] + "\n",
		} {
			for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
				t.Run(name+"/"+layout+"/"+mode, func(t *testing.T) {
					t.Parallel()
					wantUnknownNaming(t, turnScan(t, map[string]string{"pod.yaml": file}, "1.23.17", "1.24.0", "official_upstream", extra...), "pod.yaml", "--insecure-port")
				})
			}
		}
	}
}

// TestCommentFormsHoldTheNodeFile: the same in a node file of k3s.
func TestCommentFormsHoldTheNodeFile(t *testing.T) {
	t.Parallel()
	for name, mark := range commentForms {
		for mode, extra := range map[string][]string{"default": nil, "fail-on blocked": {"--fail-on", "blocked"}} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				t.Parallel()
				file := mark[0] + "\nkubelet-arg:\n  - logtostderr=true\n" + mark[1] + "\n"
				wantUnknownNaming(t, turnScan(t, map[string]string{"k3s/config.yaml": file}, "1.25.16", "1.26.15", "k3s", extra...), "k3s/config.yaml", "--logtostderr")
			})
		}
	}
}

// TestLinesTakenOutStayComments: the controls. A line taken out of a file is an
// ordinary comment, and the line beside it still blocks.
func TestLinesTakenOutStayComments(t *testing.T) {
	t.Parallel()
	t.Run("a key of a node file", func(t *testing.T) {
		t.Parallel()
		file := "#kubelet-arg:\n#  - old=true\nkubelet-arg:\n  - logtostderr=true\n"
		wantBlock(t, turnScan(t, map[string]string{"k3s/config.yaml": file}, "1.25.16", "1.26.15", "k3s"), "flag.kubelet.logtostderr")
	})
	t.Run("a banner", func(t *testing.T) {
		t.Parallel()
		file := "#=====\n# the node\n#=====\nkubelet-arg:\n  - logtostderr=true\n"
		wantBlock(t, turnScan(t, map[string]string{"k3s/config.yaml": file}, "1.25.16", "1.26.15", "k3s"), "flag.kubelet.logtostderr")
	})
	t.Run("an item of a list", func(t *testing.T) {
		t.Parallel()
		pod := layoutServerHead + "    #- --insecure-port=0\n    args: [\"--insecure-port=8080\"]\n"
		wantBlock(t, turnScan(t, map[string]string{"pod.yaml": pod}, "1.23.17", "1.24.0", "official_upstream"), "flag.kube-apiserver.insecure-port")
	})
}
