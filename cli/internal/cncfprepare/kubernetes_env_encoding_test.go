// SPDX-License-Identifier: AGPL-3.0-only

package cncfprepare

import "testing"

// A kubelet environment file whose lines do not end in a line feed, or that
// holds a NUL byte, is not read: a removed flag in it must not count as absent.
func TestKubeletEnvFileDoesNotPassOtherEncodings(t *testing.T) {
	t.Parallel()
	const fact = "component.kubernetes.kubelet_container_runtime_flag_removed"
	source := func(body string) k8sSrc {
		return k8sSrc{scope: K8sScopeKubelet, format: K8sFormatKubeletEnv, body: body}
	}
	for name, body := range map[string]string{
		"lone carriage return behind a comment": "# generated\rKUBELET_KUBEADM_ARGS=\"--container-runtime=remote\"\r",
		"lone carriage return, no comment":      "KUBELET_EXTRA_ARGS=--v=2\rKUBELET_KUBEADM_ARGS=--container-runtime=remote\n",
		"NUL byte":                              "# generated\x00\nKUBELET_KUBEADM_ARGS=\"--v=2\"\x00\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, facts := k8sComponentFacts(t, "1.26.0", "1.27.0", []string{K8sScopeKubelet}, nil, source(body))
			view, found := facts[fact]
			if state := k8sFactState(view, found); state != "unsupported" {
				t.Fatalf("%q: %s", body, state)
			}
		})
	}
	_, facts := k8sComponentFacts(t, "1.26.0", "1.27.0", []string{K8sScopeKubelet}, nil, source("# generated\r\nKUBELET_KUBEADM_ARGS=\"--container-runtime=remote\"\r\n"))
	view, found := facts[fact]
	if state := k8sFactState(view, found); state != "true" {
		t.Fatalf("CRLF: %s", state)
	}
}
