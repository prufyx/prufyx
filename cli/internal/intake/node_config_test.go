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
	// A templated list leaves a mark, never its value.
	if len(workspace.NodeConfigs) != 1 || !reflect.DeepEqual(workspace.NodeConfigs[0].Value, map[string]any{"kubelet-arg+": []any{"v=2"}, "kube-proxy-arg": UnreadableValue{}}) {
		t.Fatalf("kept %+v", workspace.NodeConfigs)
	}
	// A template in a configuration file of a node drops it as a template
	// document, with the place of the syntax.
	if len(workspace.Documents) != 0 || len(workspace.Omissions) != 1 || workspace.Omissions[0].Reason != ReasonTemplated || workspace.Omissions[0].Where != "object kube-proxy-arg" {
		t.Errorf("documents %d, omissions %+v", len(workspace.Documents), workspace.Omissions)
	}
}

// TestNodeConfigFileByName: a node configuration is kept only by its name and
// place. Any other mapping without a kind that carries its keys is not read as
// one and is noted as one that may be.
func TestNodeConfigFileByName(t *testing.T) {
	t.Parallel()
	const text = "kubelet-arg: [v=2]\n"
	for _, file := range []string{"config.yaml", "k3s/config.yaml", "k3s/config.yaml.d/10-logging.yaml"} {
		workspace, err := Decode(file, []byte(text))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if len(workspace.NodeConfigs) != 1 || len(workspace.UnreadNodes) != 0 || len(workspace.CarriedConfigs) != 0 {
			t.Errorf("%s: kept %d, unread %v, carried %v", file, len(workspace.NodeConfigs), workspace.UnreadNodes, workspace.CarriedConfigs)
		}
	}
	for _, file := range []string{"overrides/prod.yaml", "chart/values.yaml", "config.yml", "k3s/config.yaml.d"} {
		workspace, err := Decode(file, []byte(text))
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if len(workspace.NodeConfigs) != 0 || len(workspace.UnreadNodes) != 1 || workspace.UnreadNodes[0].Display != file || len(workspace.CarriedConfigs) != 1 {
			t.Errorf("%s: kept %d, unread %v, carried %v", file, len(workspace.NodeConfigs), workspace.UnreadNodes, workspace.CarriedConfigs)
		}
	}
}

func TestNodeConfigMarks(t *testing.T) {
	t.Parallel()
	for text, want := range map[string]map[string]any{
		"kubelet-arg: [\"v=${V}\"]\n":                        {"kubelet-arg": UnreadableValue{}},
		"disable-apiserver: true\ntoken: not-a-token\n":      {"disable-apiserver": true},
		"disable-controller-manager: \"{{ .x }}\"\n":         {"disable-controller-manager": true},
		"disable-scheduler: false\ndisable-kube-proxy: 1\n":  {"disable-kube-proxy": true},
		"disable-agent+: true\n":                             {"disable-agent": true},
		"disable-apiserver: \"false\"\nkubelet-arg: [v=2]\n": {"kubelet-arg": []any{"v=2"}},
	} {
		workspace, err := Decode("config.yaml", []byte(text))
		if err != nil {
			t.Fatalf("%q: %v", text, err)
		}
		if len(workspace.NodeConfigs) != 1 || !reflect.DeepEqual(workspace.NodeConfigs[0].Value, want) {
			t.Errorf("%q: kept %+v", text, workspace.NodeConfigs)
		}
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
		"disabled false": "disable-apiserver: false\n",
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
