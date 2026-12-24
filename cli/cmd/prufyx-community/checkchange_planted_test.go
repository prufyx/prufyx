// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every secret value of these cases begins with planted, or is the base64 form
// of such a text. No output of the core or of a skin, and no file either of
// them leaves, may hold one.
const (
	planted       = "PLANT"
	plantedBase64 = "UExBTl"
)

// plantedHelm renders, for each version, secrets of its own: the data of
// Secrets and values under names that speak of a password, key, token or
// certificate.
const plantedHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
s=a tag=1.0.0 data=UExBTlRvbGQ=
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then s=b tag=2.0.0 data=UExBTlRuZXc=; fi
  shift
done
cat <<END
apiVersion: v1
kind: Secret
metadata:
  name: s
  namespace: apps
  annotations:
    note: PLANTnote$s
    kubectl.kubernetes.io/last-applied-configuration: '{"data":{"p":"PLANTapplied$s"}}'
type: PLANTtype$s
data: {p: $data}
stringData: {q: PLANTstring$s}
---
apiVersion: v1
kind: Secret
metadata: {name: fixed, namespace: apps}
immutable: true
stringData: {q: PLANTfixed$s}
---
apiVersion: v1
kind: List
items:
- apiVersion: v1
  kind: Secret
  metadata: {name: listed, namespace: apps}
  stringData: {q: PLANTlist$s}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: apps}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata:
      labels: {app: web}
      annotations: {auth-token: PLANTann$s}
    spec:
      containers:
      - name: web
        image: example.com/web:$tag
        command: [run, PLANTcmd$s]
        args: ["--api-key=PLANTarg$s", "--token", PLANTpos$s, "--tls-cert-file=PLANTfile$s"]
        env:
        - {name: DB_PASSWORD, value: PLANTenv$s}
        - {name: TLS_CERT, value: PLANTcert$s}
        - {name: SIGNING_KEY, value: PLANTkey$s}
        - {name: CA_BUNDLE, value: PLANTbundle$s}
        - {name: client.pem, value: PLANTpem$s}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: c, namespace: apps}
data: {password: PLANTcm$s, ca.crt: PLANTcrt$s}
---
apiVersion: example.com/v1
kind: Widget
metadata: {name: w, namespace: apps}
spec:
  password: PLANTfield$s
  certificate: PLANTcertificate$s
  items: [{key: apiToken, value: PLANTpair$s}]
END
`

// failingHelm cannot render and quotes what it was given.
const failingHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
while [ "$#" -gt 0 ]; do
  if [ "$1" = -f ]; then cat "$2"; cat "$2" >&2; fi
  shift
done
echo 'Error: template: chart/x.yaml:3: password PLANTerror is not accepted' >&2
exit 1
`

// copiedHelm writes, under names that say nothing, what a Secret of the same
// render holds: as it is, inside a longer text, decoded from data, as the data
// itself, as an image tag and, in the new render alone, what only the old one
// keeps in a Secret.
const copiedHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
s=a other=b data=UExBTlRkZWNvZGVk
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then s=b; other=a; fi
  shift
done
cat <<END
apiVersion: v1
kind: Secret
metadata: {name: s, namespace: apps}
data: {p: $data}
stringData: {q: PLANTshared$s, r: PLANTlines-$s}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: apps, annotations: {note: PLANTshared$s}}
spec:
  replicas: 1
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: web
        image: example.com/web:PLANTshared$s
        args: [--mode=PLANTshared$s]
        env:
        - {name: MODE, value: PLANTshared$s}
        - {name: LONGER, value: x-PLANTshared$s-y}
        - {name: ONLY_OTHER_SIDE, value: PLANTshared$other}
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: apps}
spec: {type: PLANTshared$s, clusterIP: PLANTlines-$s}
---
apiVersion: example.com/v1
kind: Widget
metadata: {name: w, namespace: apps}
spec: {mode: PLANTshared$s, list: [PLANTshared$s], rules: [{verbs: [PLANTshared$s]}]}
---
apiVersion: example.com/v1
kind: Widget
metadata: {name: d, namespace: apps}
spec: {mode: PLANTdecoded, coded: $data, step: $s}
END
`

// brokenHelm writes a stream of the given shape in which a secret sits where
// the reader stops.
func brokenHelm(body string) string {
	return "#!/usr/bin/env bash\nif [ \"$1\" = version ]; then echo v3.99.0; exit 0; fi\ns=a\n" +
		"while [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = --version ] && [ \"$2\" = 6.6.0 ]; then s=b; fi\n  shift\ndone\ncat <<END\n" + body + "\nEND\n"
}

// left are the texts of every regular file below dir but the programs.
func left(t *testing.T, out map[string]string, name, dir string) {
	t.Helper()
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() || d.Name() == "prufyx" {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			out[name+" file "+d.Name()] = string(raw)
		}
		return nil
	})
}

// noPlanted runs the core and both skins over the case in every format and
// looks at all they wrote.
func (c change) noPlanted(t *testing.T) {
	t.Helper()
	repo, base, head := c.commitFolders(t)
	for _, format := range []string{"text", "markdown", "json"} {
		for _, redact := range []bool{false, true} {
			args := append(declared(), "--repository-url", projectURL, "--branch", "main", "--format", format, "--cluster-matches-old")
			env := []string{"PRUFYX_IN_FORMAT=" + format, "PRUFYX_IN_CLUSTER_MATCHES_OLD=true"}
			inputs := map[string]string{"format": format, "cluster-matches-old": "true"}
			if redact {
				args, env, inputs["redact"] = append(args, "--redact"), append(env, "PRUFYX_IN_REDACT=true"), "true"
			}
			out := map[string]string{}
			out["core report"], out["core stderr"], _ = c.check(t, args...)
			github := c.github(t, repo, base, head, env...)
			gitlab := c.gitlab(t, repo, base, head, inputs)
			out["github log"], out["github summary"], out["github report"] = github.log, github.summary, github.report
			out["gitlab log"], out["gitlab report"] = gitlab.log, gitlab.report
			left(t, out, "github", filepath.Join(c.dir, "github"))
			left(t, out, "gitlab", filepath.Join(repo, "prufyx-change-report"))
			if out["core report"] == "" || github.report == "" || gitlab.report == "" {
				t.Fatalf("%s: no report\n%s\n%s\n%s", format, out["core stderr"], github.log, gitlab.log)
			}
			for where, text := range out {
				for _, word := range []string{planted, plantedBase64} {
					if at := strings.Index(text, word); at >= 0 {
						t.Errorf("%s, redact %v, %s: %q", format, redact, where, text[max(0, at-120):min(len(text), at+40)])
					}
				}
			}
		}
	}
}

func TestCheckChangeShowsNoPlantedSecret(t *testing.T) {
	values := func(t *testing.T, c change) {
		c.both(t, release, "  values:\n", "  values:\n    adminPassword: PLANTvalues\n")
	}
	t.Run("renders", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		values(t, c)
		writeFile(t, filepath.Join(c.dir, "path", "helm"), plantedHelm, 0o700)
		c.noPlanted(t)
	})
	t.Run("a copy under a neutral name", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.dir, "path", "helm"), copiedHelm, 0o700)
		c.noPlanted(t)
	})
	t.Run("render failure", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		values(t, c)
		writeFile(t, filepath.Join(c.dir, "path", "helm"), failingHelm, 0o700)
		c.noPlanted(t)
	})
	// The post renderers hold a secret; kustomize gets the render and quotes all
	// of it when it fails.
	for name, fail := range map[string]bool{"post renderers": false, "post renderers that fail": true} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			c.both(t, release, releaseInterval, releaseInterval+"  postRenderers:\n    - kustomize:\n        patches:\n          - patch: |\n              {kind: Secret, apiVersion: v1, metadata: {name: s}, stringData: {p: PLANTpatch}}\n")
			writeFile(t, filepath.Join(c.dir, "path", "helm"), plantedHelm, 0o700)
			writeFile(t, filepath.Join(c.dir, "path", "kustomize"), postKustomize, 0o700)
			if fail {
				writeFile(t, filepath.Join(c.dir, "kustomize.fail"), "", 0o600)
			}
			c.noPlanted(t)
		})
	}
	for name, body := range map[string]string{
		"an open quote":    "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  p: \"PLANTopen$s",
		"a tab":            "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata:\n\tpassword: PLANTtab$s",
		"a key twice":      "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  PLANTkey: x$s\n  PLANTkey: y",
		"an unknown alias": "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  p: *PLANTalias$s",
		"a bad tag":        "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  p: !!int PLANTint$s",
		"not an object":    "PLANTscalar$s",
		"template text":    "apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData:\n  p: '{{ PLANTtemplate$s }}'",
		"a secret without a name": "apiVersion: v1\nkind: Secret\nstringData:\n  p: PLANTnameless$s\n---\n" +
			"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c}\ndata: {k: $s}",
	} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			writeFile(t, filepath.Join(c.dir, "path", "helm"), brokenHelm(body), 0o700)
			c.noPlanted(t)
		})
	}
	t.Run("an unreadable release", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		c.both(t, release, "  values:\n", "  values:\n    password: \"PLANTopen\n")
		c.noPlanted(t)
	})
	t.Run("an unreadable values file", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		c.both(t, "values/grafana.yaml", "persistence:", "password: \"PLANTfile\npersistence:")
		c.noPlanted(t)
	})
	raw := func(second string) func(*testing.T) {
		return func(t *testing.T) {
			c := twoFolders(t, "real-raw", rawEdit)
			for side, s := range map[string]string{c.before: "a", c.after: "b"} {
				path := filepath.Join(side, rawManifest)
				text, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				writeFile(t, path, string(text)+"\n---\n"+strings.ReplaceAll(second, "$s", s), 0o600)
			}
			c.noPlanted(t)
		}
	}
	t.Run("a raw secret", raw("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData: {p: PLANTraw$s}\n"))
	t.Run("an unreadable raw secret", raw("apiVersion: v1\nkind: Secret\nmetadata: {name: s}\nstringData: {p: \"PLANTrawopen$s}\n"))
}
