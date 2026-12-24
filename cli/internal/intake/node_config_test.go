// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"reflect"
	"testing"
)

// TestNodeConfigKeepsOnlyOptionKeys: of a k3s or RKE2 configuration file only
// the component option keys are kept, never a token or another key.
func TestNodeConfigKeepsOnlyOptionKeys(t *testing.T) {
	t.Parallel()
	workspace, err := Decode("config.yaml", []byte("token: not-a-token\ndatastore-endpoint: not-an-endpoint\nkubelet-arg+: [v=2]\nkube-proxy-arg: \"{{ .x }}\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(workspace.NodeConfigs) != 1 || !reflect.DeepEqual(workspace.NodeConfigs[0].Value, map[string]any{"kubelet-arg+": []any{"v=2"}}) {
		t.Fatalf("kept %+v", workspace.NodeConfigs)
	}
	if len(workspace.Documents) != 0 || len(workspace.Omissions) != 1 || workspace.Omissions[0].Reason != ReasonNotKubernetesShaped {
		t.Errorf("documents %d, omissions %+v", len(workspace.Documents), workspace.Omissions)
	}
}

func TestNodeConfigNotKept(t *testing.T) {
	t.Parallel()
	for name, text := range map[string]string{
		"no option key":  "token: not-a-token\n",
		"a kind":         "kind: Thing\nkubelet-arg: [v=2]\n",
		"an apiVersion":  "apiVersion: v1\nkubelet-arg: [v=2]\n",
		"a list item":    "apiVersion: v1\nkind: List\nitems: [{kubelet-arg: [v=2]}]\n",
		"encrypted":      "kubelet-arg: [v=2]\nsops: {mac: x}\n",
		"not an object":  "- kubelet-arg\n",
		"a nested value": "server: {kubelet-arg: [v=2]}\n",
		"templated":      "kubelet-arg: [\"v=${V}\"]\n",
	} {
		workspace, err := Decode("config.yaml", []byte(text))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(workspace.NodeConfigs) != 0 {
			t.Errorf("%s: kept %+v", name, workspace.NodeConfigs)
		}
	}
}
