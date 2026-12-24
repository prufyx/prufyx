// SPDX-License-Identifier: AGPL-3.0-only

package intake

import "testing"

func TestSameSecretPayload(t *testing.T) {
	t.Parallel()
	head := "apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop}\n"
	plain := head + "data: {k: YQ==}\n"
	for name, tc := range map[string]struct {
		old, next string
		want      bool
	}{
		"same":                 {plain, "# c\n" + plain, true},
		"same among others":    {plain + "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: s, namespace: shop}\ndata: {k: a}\n", plain, true},
		"no payload":           {head, head, true},
		"data differs":         {plain, head + "data: {k: Yg==}\n", false},
		"data added":           {head, plain, false},
		"data removed":         {plain, head, false},
		"stringData differs":   {head + "stringData: {k: a}\n", head + "stringData: {k: b}\n", false},
		"type of a value":      {head + "stringData: {k: \"1\"}\n", head + "stringData: {k: 1}\n", false},
		"last applied differs": {head[:len(head)-2] + ", annotations: {kubectl.kubernetes.io/last-applied-configuration: a}}\n", head[:len(head)-2] + ", annotations: {kubectl.kubernetes.io/last-applied-configuration: b}}\n", false},
		"other namespace":      {plain, "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\ndata: {k: YQ==}\n", false},
		"twice":                {plain + "---\n" + plain, plain, false},
		"absent":               {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: s, namespace: shop}\n", plain, false},
		"in a list":            {"apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Secret, metadata: {name: s, namespace: shop}, data: {k: YQ==}}\n", plain, false},
		"anchored":             {head + "data: &a {k: YQ==}\n", head + "data: &a {k: YQ==}\n", false},
		"not read":             {plain + "---\n{", plain, false},
	} {
		if got := SameSecretPayload([]byte(tc.old), []byte(tc.next), "shop", "s"); got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}
