// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// marker stands for a value the user keeps secret: no output of compare may
// hold it, its base64 or a digest of either.
const marker = "zzmarkerword"

func markerForms() []string {
	forms := []string{marker, hex.EncodeToString([]byte(marker))}
	// base64 of the marker at each of the three offsets it can stand at inside a
	// longer encoded text.
	for skip := range 3 {
		body := []byte(marker[skip:])
		body = body[:len(body)/3*3]
		forms = append(forms, base64.StdEncoding.EncodeToString(body), base64.URLEncoding.EncodeToString(body))
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(marker))
	for _, value := range []string{marker, encoded} {
		sum := sha256.Sum256([]byte(value))
		// A shortened digest is a digest too.
		forms = append(forms, hex.EncodeToString(sum[:])[:12], base64.StdEncoding.EncodeToString(sum[:])[:16])
	}
	return forms
}

// noMarker runs compare over the arguments in every format, with and without
// --redact, and reports every place of every output that holds the marker.
func noMarker(t *testing.T, name string, args []string) {
	t.Helper()
	for _, format := range []string{"human", "markdown", "json"} {
		for _, redact := range []string{"--redact=false", "--redact=true"} {
			_, stdout, stderr := compareRun(t, append(append([]string{}, args...), "--format", format, redact)...)
			if stdout == "" && stderr == "" {
				t.Errorf("%s, %s %s: no output", name, format, redact)
			}
			for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
				for _, form := range markerForms() {
					for from := 0; ; {
						at := strings.Index(text[from:], form)
						if at < 0 {
							break
						}
						at += from
						t.Errorf("LEAK %s | %s %s %s | %q", name, format, redact, where, text[max(0, at-120):min(len(text), at+60)])
						from = at + len(form)
					}
				}
			}
		}
	}
}

// secretWorkload writes the value wherever a workload keeps one; change makes
// the two sides differ.
func secretWorkload(value, image, change string) string {
	return `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  annotations: {example.io/api-key: ` + value + `}
spec:
  selector: {matchLabels: {app: web` + change + `}}
  template:
    metadata:
      labels: {app: web` + change + `}
      annotations: {checksum/secret: ` + value + `, example.io/token: ` + value + `}
    spec:
      containers:
      - name: web
        image: ` + image + `
        command: ["web", "--client-secret", "` + value + `"]
        args: ["--password=` + value + `", "--token", "` + value + `", "--url=https://user:` + value + `@db.example/x?key=` + value + `"]
        env:
        - {name: DB_PASSWORD, value: ` + value + `}
        - {name: API_TOKEN, value: ` + value + `}
`
}

func secretObjects(value, change string) string {
	encoded := base64.StdEncoding.EncodeToString([]byte(value))
	return `---
apiVersion: v1
kind: Secret
metadata: {name: creds, namespace: shop}
immutable: true
type: Opaque` + change + `
data: {password: ` + encoded + `}
stringData:
  token: ` + value + `
  note: "a
# Source: ` + value + `
b"
---
apiVersion: v1
kind: ConfigMap
metadata: {name: settings, namespace: shop, annotations: {secret-key: ` + value + `}}
data:
  password: ` + value + `
  tls.key: ` + value + `
binaryData: {credential: ` + encoded + `}
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Secret
  metadata: {name: listed, namespace: shop}
  stringData: {password: ` + value + `, image: ` + value + `}
---
apiVersion: example.io/v1
kind: Widget
metadata: {name: w, namespace: shop, annotations: {example.io/password: ` + value + `}}
spec:
  token: ` + value + `
  secret: {image: ` + value + change + `}
  password: {image: {repository: ` + value + `, tag: v1` + change + `}}
  image: registry.example/op:1.0.0` + change + `
---
apiVersion: example.io/v1
kind: Secret
metadata: {name: own, namespace: shop}
spec:
  image: ` + value + change + `
  version: ` + value + change + `
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: r, annotations: {example.io/token: ` + value + `}}
`
}

// No value of a Secret, and no value of a variable, key, argument or field that
// speaks of a secret, is printed: added, removed or changed.
func TestCompareNeverPrintsASecretValue(t *testing.T) {
	switchCompare(t)
	image := "registry.example/web:1.0.0"
	with := secretWorkload(marker, image, "") + secretObjects(marker, "")
	changed := secretWorkload(marker, "registry.example/web:2.0.0", "2") + secretObjects(marker, "x")
	other := secretWorkload("plainvalue", image, "") + secretObjects("plainvalue", "")
	credentials := secretWorkload(marker, "user:"+marker+"@registry.example/web:1.0.0", "")
	declared := []string{"--cluster-matches-old", "--renders-include-crds", "--from", "kubernetes=1.33.0", "--distribution", "official_upstream"}
	for name, sides := range map[string][2]string{
		"same value, other changes": {with, changed},
		"value changed":             {other, changed},
		"value removed":             {with, other},
		"objects added":             {secretWorkload("plainvalue", image, ""), with},
		"objects removed":           {with, secretWorkload("plainvalue", image, "")},
		"image with credentials":    {credentials, strings.Replace(credentials, "name: web\n        image", "name: web2\n        image", 1)},
	} {
		noMarker(t, name, stepArgs(t, sides[0], sides[1], declared...))
		noMarker(t, name+", one old render", []string{"--old", renderFile(t, "old.yaml", sides[0]),
			"--new", renderFile(t, "new.yaml", sides[1]), "--to", "kubernetes=1.34.0"})
		noMarker(t, name+", plain files", []string{"--old", renderFile(t, "old.yaml", sides[0]),
			"--new", renderFile(t, "new.yaml", sides[1]), "--to", "kubernetes=1.34.0", "--plain-files", "--cluster-matches-old"})
	}

	// Folders.
	folder := func(text string) string {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "all.yaml"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	noMarker(t, "folders", []string{"--old", folder(with), "--new", folder(changed), "--to", "kubernetes=1.34.0", "--rendered-for", "1.34"})
}

// The readers of arguments and configuration files read the values; what they
// say holds none.
func TestCompareReadersPrintNoSecretValue(t *testing.T) {
	switchCompare(t)
	prom := func(version string) string {
		return `apiVersion: apps/v1
kind: Deployment
metadata: {name: prometheus, namespace: mon}
spec:
  template:
    spec:
      containers:
      - name: prometheus
        image: quay.io/prometheus/prometheus:v` + version + `
        args: ["--config.file=/etc/prometheus/prometheus.yml", "--web.password=` + marker + `", "--storage.tsdb.retention=` + marker + `", "--alertmanager.timeout=` + marker + `"]
        env: [{name: SECRET_KEY, value: ` + marker + `}]
        volumeMounts: [{name: cfg, mountPath: /etc/prometheus}]
      volumes: [{name: cfg, configMap: {name: prom}}]
---
apiVersion: v1
kind: ConfigMap
metadata: {name: prom, namespace: mon}
data:
  prometheus.yml: |
    global: {external_labels: {token: ` + marker + `}}
    remote_write:
    - url: https://user:` + marker + `@remote.example/write
      basic_auth: {username: u, password: ` + marker + `}
      bearer_token: ` + marker + `
    scrape_configs:
    - job_name: a
      authorization: {credentials: ` + marker + `}
      relabel_configs: [{regex: ` + marker + `, password: ` + marker + `}]
    alerting:
      alertmanagers: [{api_version: v1, basic_auth: {password: ` + marker + `}}]
`
	}
	thanos := func(version string) string {
		return thanosDeployment(version, "--tsdb.path=/"+marker+"\", \"--log.request.decision="+marker+"\", \"--objstore.config=password: "+marker)
	}
	// A line inside a quoted value of a Secret that reads like the comment Helm
	// writes is not taken as the template of a later object.
	quoted := "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\nstringData:\n  note: \"a\n# Source: " + marker + "\nb\"\n---\n"
	noMarker(t, "quoted source line", stepArgs(t, quoted+thanosDeployment("0.41.0", "--tsdb.path=/a"),
		quoted+thanosDeployment("0.42.4", "--tsdb.path=/a", thanosRemovedFlag)))
	// The same with an indented --- inside the value, and with a document that
	// starts on its --- line.
	for name, text := range map[string]string{
		"indented separator in a value": "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\nstringData:\n  note: \"a\n  ---\n# Source: " + marker + "\n  b\"\n---\n",
		"document on the --- line":      "--- {apiVersion: v1, kind: Secret, metadata: {name: creds}, stringData: {note: \"a\n# Source: " + marker + "\nb\"}}\n---\n",
		"document after --- and a tab":  "---\t{apiVersion: v1, kind: Secret, metadata: {name: creds}, stringData: {note: \"a\n# Source: " + marker + "\nb\"}}\n---\n",
	} {
		noMarker(t, name, stepArgs(t, text+thanosDeployment("0.41.0", "--tsdb.path=/a"),
			text+thanosDeployment("0.42.4", "--tsdb.path=/a", thanosRemovedFlag)))
	}
	for name, sides := range map[string][2]string{
		"prometheus to 3.0": {prom("2.55.1"), prom("3.0.1")},
		"prometheus to 3.1": {prom("2.55.1"), prom("3.1.0")},
		"thanos":            {thanos("0.34.0"), thanos("0.41.0")},
	} {
		noMarker(t, name, stepArgs(t, sides[0], sides[1], "--renders-include-crds"))
	}
}

// An image written in a custom resource is not printed where the resource is or
// holds a Secret, or where a name on the way to it speaks of one.
func TestCompareWithholdsImagesOfSecretFields(t *testing.T) {
	switchCompare(t)
	resource := func(api, kind, name, spec string) string {
		return "---\napiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: " + name + ", namespace: shop}\nspec: " + spec + "\n"
	}
	// All resources go into one comparison; they are fewer than the lines the
	// report lists, so none is cut off.
	build := func(v string) string {
		out := resource("example.io/v1", "Widget", "held", "{manifest: {apiVersion: v1, kind: Secret, stringData: {image: "+v+"}}}") +
			resource("example.io/v1", "Widget", "listed", "{image: "+v+", resources: [{apiVersion: v1, kind: Secret}]}") +
			resource("bitnami.com/v1alpha1", "SealedSecret", "sealed", "{template: {image: "+v+"}}")
		for index, field := range []string{"password", "passwd", "pwd", "pw", "db-pw", "dbPw", "auth", "cert", "certificates", "caBundle",
			"ca", "client-ca", "clientCA", "caImage", "pem", "crt", "token", "apiKey", "credentials"} {
			out += resource("example.io/v1", "Widget", fmt.Sprintf("field-%d", index), "{"+field+": {image: "+v+"}}")
		}
		return out
	}
	deployment := thanosDeployment("0.41.0", "--tsdb.path=/a")
	// Written the same on both sides with a tag that can move, changed, and
	// added.
	noMarker(t, "images, same", stepArgs(t, deployment+build(marker), thanosDeployment("0.42.4", "--tsdb.path=/a")+build(marker), "--renders-include-crds"))
	noMarker(t, "images, changed", stepArgs(t, deployment+build(marker), deployment+build(marker+"x"), "--renders-include-crds"))
	noMarker(t, "images, added", stepArgs(t, deployment, deployment+build(marker), "--renders-include-crds"))
	// Only the old side holds a Secret: what it held is printed beside the new.
	held := func(kind, value string) string {
		return resource("example.io/v1", "Widget", "w", "{manifest: {kind: "+kind+", stringData: {image: "+value+"}}}")
	}
	noMarker(t, "secret on the old side only", stepArgs(t, deployment+held("Secret", marker), deployment+held("ConfigMap", "plain"), "--renders-include-crds"))
}

// A key that is no name, such as a flow entry written without a space, can hold a
// value: it is not printed.
func TestCompareNeverPrintsAKeyThatHoldsAValue(t *testing.T) {
	switchCompare(t)
	key := "password:" + marker
	head := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: shop}\n"
	good := renderFile(t, "good.yaml", compareDeployment)
	for name, text := range map[string]string{
		"repeated":              head + "data: {" + key + ", " + key + "}\n",
		"repeated in two cases": head + "data: {" + key + ", " + strings.ToUpper("password:") + marker + "}\n",
	} {
		bad := renderFile(t, "bad.yaml", text)
		noMarker(t, name+", old", []string{"--old", bad, "--new", good, "--to", "kubernetes=1.34.0"})
		noMarker(t, name+", new", []string{"--old", good, "--new", bad, "--to", "kubernetes=1.34.0"})
		noMarker(t, name+", folder", []string{"--old", filepath.Dir(good), "--new", filepath.Dir(bad), "--to", "kubernetes=1.34.0"})
	}
	deployment := thanosDeployment("0.41.0", "--tsdb.path=/a")
	labelled := "---\napiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: c\n  namespace: shop\n  annotations:\n    " + key + ": a\n    " + key + ": b\n"
	noMarker(t, "repeated annotation", stepArgs(t, deployment+labelled, thanosDeployment("0.42.4", "--tsdb.path=/a")+labelled))
	entry := func(value string) string { return "---\n" + head + "data: {\"" + key + "\": " + value + "}\n" }
	noMarker(t, "configuration entry", stepArgs(t, deployment+entry("a"), deployment+entry("b")))
	custom := func(tag string) string {
		return "---\napiVersion: example.io/v1\nkind: Widget\nmetadata: {name: w, namespace: shop}\nspec: {\"" + key + "\": {image: \"op:" + tag + "\"}}\n"
	}
	noMarker(t, "custom field", stepArgs(t, deployment+custom("1.0.0"), deployment+custom("1.1.0")))
	// The key in a field that may not change, and in a selector.
	fixed := func(value string) string {
		return "---\n" + head + "immutable: true\ndata: {\"" + key + "\": " + value + "}\n"
	}
	selected := func(value string) string {
		return "---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: s, namespace: shop}\nspec:\n  selector: {matchLabels: {\"" + key + "\": " + value +
			"}}\n  template:\n    metadata: {labels: {\"" + key + "\": " + value + "}}\n    spec: {containers: [{name: a, image: \"a:1.0.0\"}]}\n"
	}
	noMarker(t, "fields that may not change", stepArgs(t, deployment+fixed("a")+selected("a"), deployment+fixed("b")+selected("b"),
		"--cluster-matches-old"))
}

// The planted word under every name that speaks of a password, token, key,
// credential or certificate, wherever a file can keep one.
func TestCompareNeverPrintsAPlantedWord(t *testing.T) {
	switchCompare(t)
	workload := func(name, image, extra string) string {
		return "---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: " + name + ", namespace: shop}\nspec:\n  selector: {matchLabels: {app: a}}\n" +
			"  template:\n    metadata: {labels: {app: a}}\n    spec:\n      containers:\n      - name: a\n        image: " + image + "\n" + extra
	}
	var env, args []string
	for _, name := range []string{"DB_PASSWORD", "API_TOKEN", "SIGNING_KEY", "TLS_CERT", "CA_CERTIFICATE", "DB_PWD", "APIKEY", "SERVER_PEM", "DB_PW"} {
		env = append(env, "{name: "+name+", value: "+marker+"}")
	}
	for _, flag := range []string{"--password", "--api-token", "--signing-key", "--tls-cert", "--certificate", "--client-ca", "--requirepass", "--auth", "--pw", "-p"} {
		args = append(args, `"`+flag+"="+marker+`"`, `"`+flag+`"`, `"`+marker+`"`)
	}
	workloads := func(image string) string {
		return workload("env", image, "        env: ["+strings.Join(env, ", ")+"]\n") +
			workload("args", image, "        args: ["+strings.Join(args, ", ")+"]\n") +
			workload("command", image, "        command: [sh, -c, \"DB_PASSWORD="+marker+" run\"]\n") +
			workload("words", image, "        args: --tls-cert="+marker+"\n")
	}
	object := func(api, kind, name, rest string) string {
		return "---\napiVersion: " + api + "\nkind: " + kind + "\nmetadata: {name: " + name + ", namespace: shop}\n" + rest + "\n"
	}
	others := func(value, change string) string {
		out := object("v1", "Service", "s", "spec: {ports: [{port: "+change+"}]}")
		out += object("v1", "ConfigMap", "c", "data: {password: "+value+", api_token: "+value+", signing.key: "+value+", tls.crt: "+value+
			", ca.crt: "+value+", cert: "+value+", redis.conf: \"requirepass "+value+"\", app.yaml: \"tls_certificate: "+value+"\"}\nbinaryData: {tls.crt: "+
			base64.StdEncoding.EncodeToString([]byte(value))+"}")
		out += object("example.io/v1", "Widget", "w", "spec: {replicas: "+change+", password: "+value+", apiKey: "+value+", tls: {certificate: "+value+"}, caCert: "+value+
			", env: [{name: TLS_CERT, value: "+value+"}], items: [{certificate: "+value+"}], certificates: ["+value+"], args: [\"--tls-cert="+value+"\"], extraArgs: {tls-cert: "+value+"}}")
		out += object("admissionregistration.k8s.io/v1", "ValidatingWebhookConfiguration", "h",
			"webhooks: [{name: a.example.com, clientConfig: {caBundle: "+value+", url: \"https://h.example.com/x?token="+value+"\"}, timeoutSeconds: "+change+"}]")
		out += object("apiregistration.k8s.io/v1", "APIService", "v1.example.com", "spec: {caBundle: "+value+", versionPriority: "+change+"}")
		out += object("apiextensions.k8s.io/v1", "CustomResourceDefinition", "widgets.example.io",
			"spec: {group: example.io, scope: Namespaced, names: {plural: widgets, kind: Widget}, conversion: {strategy: Webhook, webhook: {clientConfig: {caBundle: "+value+
				"}}}, versions: [{name: v1, served: true, storage: true, schema: {openAPIV3Schema: {type: object, properties: {password: {type: string, default: "+value+
				"}, tlsCert: {type: string, enum: ["+value+"]}, n"+change+": {type: string}}}}}]}")
		out += object("storage.k8s.io/v1", "StorageClass", "sc", "provisioner: x.example.com\nparameters: {secretKey: "+value+", clientCert: "+value+", n: \""+change+"\"}")
		out += "---\napiVersion: v1\nkind: Service\nmetadata: {name: noted, namespace: shop, annotations: {example.com/certificate: " + value +
			", example.com/api-token: " + value + ", example.com/tls-cert: " + value + "}, labels: {token: " + value + "}}\nspec: {ports: [{port: " + change + "}]}\n"
		return out
	}
	old := workloads("registry.example/a:1.0.0") + others(marker, "1")
	next := workloads("registry.example/a:2.0.0") + others(marker+"x", "2")
	noMarker(t, "planted", stepArgs(t, old, next, "--renders-include-crds", "--cluster-matches-old",
		"--from", "kubernetes=1.33.0", "--distribution", "official_upstream"))
	noMarker(t, "planted, plain files", []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next),
		"--to", "kubernetes=1.34.0", "--plain-files", "--cluster-matches-old"})
}

// A refusal of an input names the place, never what is written there.
func TestCompareRefusalsPrintNoSecretValue(t *testing.T) {
	switchCompare(t)
	head := "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\n"
	for name, text := range map[string]string{
		"duplicate key":     head + "stringData:\n  password: " + marker + "\n  password: " + marker + "2\n",
		"malformed":         head + "stringData:\n  password: " + marker + ": x\n",
		"open quote":        head + "stringData:\n  password: \"" + marker + "\n",
		"bad tag":           head + "stringData:\n  password: !!int " + marker + "\n",
		"unknown alias":     head + "stringData:\n  password: *" + marker + "\n",
		"merge key":         head + "stringData:\n  <<: {password: " + marker + "}\n",
		"anchor loop":       head + "stringData: &a\n  password: " + marker + "\n  again: *a\n",
		"json":              `{"apiVersion":"v1","kind":"Secret","stringData":{"password":"` + marker + `",}}`,
		"template text":     head + "stringData:\n  password: {{ " + marker + " }}\n",
		"not an object":     marker + "\n",
		"no kind":           "password: " + marker + "\n",
		"second document":   compareDeployment + "---\n" + head + "stringData:\n  password: " + marker + ": x\n",
		"control character": head + "stringData:\n  password: " + marker + "\x01\n",
	} {
		bad, good := renderFile(t, "bad.yaml", text), renderFile(t, "good.yaml", compareDeployment)
		noMarker(t, name+", old", []string{"--old", bad, "--new", good, "--to", "kubernetes=1.34.0"})
		noMarker(t, name+", new", []string{"--old", good, "--new", bad, "--to", "kubernetes=1.34.0"})
		noMarker(t, name+", folder", []string{"--old", filepath.Dir(good), "--new", filepath.Dir(bad), "--to", "kubernetes=1.34.0"})
	}
}
