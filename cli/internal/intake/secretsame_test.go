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
		"in a list":            {"apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Secret, metadata: {name: s, namespace: shop}, data: {k: YQ==}}\n", plain, true},
		"in a secret list":     {"apiVersion: v1\nkind: SecretList\nitems:\n- {metadata: {name: s, namespace: shop}, data: {k: YQ==}}\n", plain, true},
		"differs in a list":    {"apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Secret, metadata: {name: s, namespace: shop}, data: {k: Yg==}}\n", plain, false},
		"in a list and alone":  {"apiVersion: v1\nkind: List\nitems:\n- {apiVersion: v1, kind: Secret, metadata: {name: s, namespace: shop}, data: {k: YQ==}}\n---\n" + plain, plain, false},
		"merged keys differ":   {head + "data: {<<: {k: YQ==}}\n", head + "data: {<<: {k: Yg==}}\n", false},
		"anchored":             {head + "data: &a {k: YQ==}\n", head + "data: &a {k: YQ==}\n", false},
		"not read":             {plain + "---\n{", plain, false},
	} {
		if got, anew := SameSecretPayload([]byte(tc.old), nil, []byte(tc.next), "shop", "s"); got != tc.want || anew {
			t.Errorf("%s: %v %v", name, got, anew)
		}
	}
}

// An entry that two renders of the installed version write differently is not
// compared; every other entry is.
func TestSameSecretPayloadMadeAnew(t *testing.T) {
	t.Parallel()
	head := "apiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop}\n"
	of := func(data string) []byte { return []byte(head + "data: {" + data + "}\n") }
	applied := func(value string) []byte {
		return []byte(head[:len(head)-2] + ", annotations: {kubectl.kubernetes.io/last-applied-configuration: " + value + "}}\n")
	}
	for name, tc := range map[string]struct {
		old, again, next []byte
		same, anew       bool
	}{
		"made anew": {of("p: a"), of("p: b"), of("p: c"), true, true},
		// An entry that goes or comes is a change, whatever it holds.
		"a random entry goes":          {of("p: a, q: k"), of("p: b, q: k"), of("q: k"), false, false},
		"a random entry comes":         {of("q: k"), of("p: b, q: k"), of("p: c, q: k"), false, false},
		"there once only":              {of("p: a, q: k"), of("q: k"), of("q: k"), false, false},
		"anchored copy, no second":     {applied("&a x"), nil, applied("&a y"), false, false},
		"anchored copy, renders alike": {applied("&a x"), applied("&a x"), applied("&a y"), false, false},
		"copy that goes":               {applied("a"), applied("b"), []byte(head), false, false},
		"copy made anew":               {applied("a"), applied("b"), applied("c"), true, true},
		"another entry differs":        {of("p: a, q: k"), of("p: b, q: k"), of("p: c, q: l"), false, true},
		"a new entry":                  {of("p: a"), of("p: b"), of("p: c, q: k"), false, true},
		"an entry that goes":           {of("p: a, q: k"), of("p: b, q: k"), of("p: c"), false, true},
		"renders alike":                {of("p: a"), of("p: a"), of("p: c"), false, false},
		"second render without s":      {of("p: a"), []byte("kind: ConfigMap\n"), of("p: c"), false, false},
	} {
		if same, anew := SameSecretPayload(tc.old, tc.again, tc.next, "shop", "s"); same != tc.same || anew != tc.anew {
			t.Errorf("%s: %v %v", name, same, anew)
		}
	}
}
