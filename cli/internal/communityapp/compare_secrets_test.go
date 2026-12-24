// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// marker stands for a value the user keeps secret: no output of compare may
// hold it, its base64 or a digest of either.
const marker = "zzmarkerword"

func markerForms() []string {
	encoded := base64.StdEncoding.EncodeToString([]byte(marker))
	forms := []string{marker, strings.TrimRight(encoded, "=")}
	for _, value := range []string{marker, encoded} {
		sum := sha256.Sum256([]byte(value))
		// A shortened digest is a digest too.
		forms = append(forms, hex.EncodeToString(sum[:])[:12])
	}
	return forms
}

// noMarker runs compare over the arguments in every format, with and without
// --redact, and reports each output that holds the marker.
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
					at := strings.Index(text, form)
					if at < 0 {
						continue
					}
					t.Errorf("LEAK %s | %s %s %s | %q", name, format, redact, where, text[max(0, at-120):min(len(text), at+60)])
					break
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
	for name, sides := range map[string][2]string{
		"prometheus to 3.0": {prom("2.55.1"), prom("3.0.1")},
		"prometheus to 3.1": {prom("2.55.1"), prom("3.1.0")},
		"thanos":            {thanos("0.34.0"), thanos("0.41.0")},
	} {
		noMarker(t, name, stepArgs(t, sides[0], sides[1], "--renders-include-crds"))
	}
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
