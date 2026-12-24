// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

const valuesHead = `apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
      - name: web
        image: registry.example/web:1.0.0
`

// valuesForms runs compare over two sides in every output format.
func valuesForms(t *testing.T, old, next string, extra ...string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, format := range []string{"human", "json", "markdown"} {
		args := stepArgs(t, old, next, append([]string{"--renders-include-crds", "--format", format}, extra...)...)
		_, stdout, stderr := compareRun(t, args...)
		if stdout == "" {
			t.Fatalf("%s: %q", format, stderr)
		}
		out[format] = stdout + stderr
	}
	return out
}

func service(port string) string {
	return "---\napiVersion: v1\nkind: Service\nmetadata: {name: web, namespace: shop}\nspec:\n  ports:\n  - {port: 80, targetPort: " + port + "}\n"
}

func role(rules string) string {
	return "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: ClusterRole\nmetadata: {name: driver}\nrules:\n" + rules
}

// A changed field is shown with its old and its new value.
func TestCompareShowsChangedValues(t *testing.T) {
	switchCompare(t)
	nodes := "- {apiGroups: [\"\"], resources: [nodes], verbs: [get]}\n"
	for name, tc := range map[string]struct {
		old, next string
		want      []string
	}{
		"container port": {valuesHead + "        ports: [{name: http, containerPort: 8989}]\n",
			valuesHead + "        ports: [{name: http, containerPort: 3001}]\n",
			[]string{`ports changed ([http].containerPort 8989 -> 3001)`}},
		"probe": {valuesHead + "        readinessProbe: {httpGet: {path: /ready, port: 8080}}\n",
			valuesHead + "        readinessProbe: {httpGet: {path: /healthz, port: 8080}}\n",
			[]string{`readinessProbe changed (httpGet.path "/ready" -> "/healthz")`}},
		"service port":  {service("8080"), service("9090"), []string{`spec.ports changed ([0].targetPort 8080 -> 9090)`}},
		"a plain value": {valuesHead + "        env: [{name: MODE, value: slow}]\n", valuesHead + "        env: [{name: MODE, value: fast}]\n", []string{`env changed ([MODE].value "slow" -> "fast")`}},
		"an argument":   {valuesHead + "        args: [--v=2, --wide]\n", valuesHead + "        args: [--v=4, --wide]\n", []string{`args changed (- "--v=2", + "--v=4")`}},
		"a new verb": {role(nodes), role("- {apiGroups: [\"\"], resources: [nodes], verbs: [get, list, watch]}\n"),
			[]string{`rules changed ([0].verbs + "list", + "watch")`}},
		"a new rule": {role(nodes), role(nodes + "- {apiGroups: [\"\"], resources: [pods], verbs: [list, watch]}\n"),
			[]string{`rules changed (+ {apiGroups="", resources="pods", verbs="list","watch"})`}},
		"access to secrets": {role(nodes), role("- {apiGroups: [\"\"], resources: [nodes, secrets], verbs: [get]}\n"),
			[]string{`[0].resources + "secrets"`}},
		"a wildcard": {role(nodes), role("- {apiGroups: [\"\"], resources: [\"*\"], verbs: [get]}\n"),
			[]string{`[0].resources - "nodes", + "*"`}},
	} {
		_, stdout, _ := opening(t, tc.old, tc.next)
		for _, want := range tc.want {
			if !strings.Contains(stdout, want) {
				t.Errorf("%s: no %q in\n%s", name, want, stdout)
			}
		}
	}
}

// Nothing of a Secret, of a name that speaks of a secret, of a URL with user
// info or of an opaque string is shown; the field is still named as changed.
func TestCompareNeverShowsSecretValues(t *testing.T) {
	switchCompare(t)
	env := func(name, value string) string { return valuesHead + "        env: [{name: " + name + ", value: \"" + value + "\"}]\n" }
	args := func(list string) string { return valuesHead + "        args: [" + list + "]\n" }
	annotated := func(key, value string) string {
		return strings.Replace(valuesHead, "  namespace: shop\n", "  namespace: shop\n  annotations: {"+key+": \""+value+"\"}\n", 1)
	}
	resource := func(spec string) string {
		return "---\napiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w, namespace: shop}\nspec: " + spec + "\n"
	}
	secret := func(body string) string {
		return "---\napiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop}\n" + body + "\n"
	}
	type pair struct{ old, next string }
	cases := map[string]pair{}
	// Each value here would be shown under a name that says nothing.
	const was, is = "plainfirst", "plainsecond"
	for _, name := range []string{"PASSWORD", "DB_PASS", "db.pass-word", "Db-Passwd", "PWD", "ApiKey", "API_KEY", "api.key", "Key", "TOKEN", "auth-t.o.k.e.n",
		"CLIENT_SECRET", "Se-Cr-Et", "CREDENTIALS", "AWS_CRED", "Authorization", "PRIVATE_THING", "SESSION_COOKIE", "SALT", "PSK"} {
		cases["env "+name] = pair{env(name, was), env(name, is)}
	}
	cases["renamed env"] = pair{env("MODE", was), env("API_TOKEN", is)}
	cases["argument"] = pair{args("--api-key=" + was), args("--api-key=" + is)}
	cases["argument pair"] = pair{args("--password, " + was), args("--password, " + is)}
	cases["short flag"] = pair{args("-p, " + was), args("-p, " + is)}
	cases["command line"] = pair{args("\"run " + was + "\""), args("\"run " + is + "\"")}
	cases["argument in a resource"] = pair{resource("{extra: [\"token=" + was + "\"]}"), resource("{extra: [\"token=" + is + "\"]}")}
	cases["annotation"] = pair{annotated("example.com/auth-token", was), annotated("example.com/auth-token", is)}
	cases["resource field"] = pair{resource("{adminPassword: " + was + "}"), resource("{adminPassword: " + is + "}")}
	cases["nested resource field"] = pair{resource("{tokenConfig: {mode: " + was + "}}"), resource("{tokenConfig: {mode: " + is + "}}")}
	cases["header"] = pair{resource("{headers: [{header: X-Api-Key, content: " + was + "}]}"), resource("{headers: [{header: X-Api-Key, content: " + is + "}]}")}
	cases["key and value"] = pair{resource("{items: [{key: apiToken, value: " + was + "}]}"), resource("{items: [{key: apiToken, value: " + is + "}]}")}
	cases["not ascii name"] = pair{env("\"p\u0430ssword\"", was), env("\"p\u0430ssword\"", is)}
	cases["secret data"] = pair{secret("stringData: {mode: " + was + "}"), secret("stringData: {mode: " + is + "}")}
	cases["secret type"] = pair{secret("type: " + was), secret("type: " + is)}
	cases["secret annotation"] = pair{
		"---\napiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop, annotations: {note: " + was + "}}\n",
		"---\napiVersion: v1\nkind: Secret\nmetadata: {name: s, namespace: shop, annotations: {note: " + is + "}}\n"}
	cases["sealed secret"] = pair{
		"---\napiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata: {name: s, namespace: shop}\nspec: {mode: " + was + "}\n",
		"---\napiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nmetadata: {name: s, namespace: shop}\nspec: {mode: " + is + "}\n"}
	// A value that a Secret of a render holds, written elsewhere too.
	cases["copied from a secret"] = pair{env("MODE", was) + secret("stringData: {a: "+was+"}"), env("MODE", is) + secret("stringData: {a: "+is+"}")}
	cases["copied from secret data"] = pair{env("MODE", was) + secret("data: {a: cGxhaW5maXJzdA==}"), env("MODE", is) + secret("data: {a: cGxhaW5zZWNvbmQ=}")}
	cases["url with user info"] = pair{env("DATABASE", "postgres://me:"+was+"@db/x"), env("DATABASE", "postgres://me:"+is+"@db/x")}
	cases["user info without scheme"] = pair{env("DATABASE", "me:"+was+"@db"), env("DATABASE", "me:"+is+"@db")}
	cases["url"] = pair{env("HOOK", "https://hooks.example/"+was), env("HOOK", "https://hooks.example/"+is)}
	cases["query"] = pair{env("PATHQ", "/x?sig="+was), env("PATHQ", "/x?sig="+is)}
	cases["long opaque"] = pair{env("MODE", "plainfirst0123456789abcdef"), env("MODE", "plainsecond0123456789abcdef")}
	cases["mixed opaque"] = pair{env("MODE", "plainfirstAb3dEf9hJk"), env("MODE", "plainsecondAb3dEf9hJk")}
	cases["known prefix"] = pair{env("MODE", "ghp_plainfirst"), env("MODE", "ghp_plainsecond")}
	cases["too long"] = pair{env("MODE", was+strings.Repeat(" word", 20)), env("MODE", is+strings.Repeat(" word", 20))}
	cases["markdown"] = pair{env("MODE", "["+was+"](x)"), env("MODE", "<img "+is+">")}
	cases["control characters"] = pair{env("MODE", was+"\\n# title"), env("MODE", is+"\\u001b[31m")}

	for name, tc := range cases {
		for format, out := range valuesForms(t, tc.old, tc.next) {
			for _, leak := range []string{"plainfirst", "plainsecond", "cGxhaW5", "<img", "](x)", "\x1b", "# title"} {
				if strings.Contains(out, leak) {
					t.Errorf("%s, %s: %q in\n%s", name, format, leak, out)
				}
			}
			if !strings.Contains(out, "changed") {
				t.Errorf("%s, %s: not said to have changed\n%s", name, format, out)
			}
		}
	}
}

// Redacted, no value is shown; added and removed things show none either.
func TestCompareShowsNoValueRedactedOrAdded(t *testing.T) {
	switchCompare(t)
	old := valuesHead + "        env: [{name: MODE, value: plainfirst}]\n"
	for format, out := range valuesForms(t, old, strings.Replace(old, "plainfirst", "plainsecond", 1), "--redact") {
		if strings.Contains(out, "plainfirst") || strings.Contains(out, "plainsecond") {
			t.Errorf("redacted, %s:\n%s", format, out)
		}
	}
	for format, out := range valuesForms(t, valuesHead, old) {
		if strings.Contains(out, "plainfirst") {
			t.Errorf("added, %s:\n%s", format, out)
		}
	}
}
