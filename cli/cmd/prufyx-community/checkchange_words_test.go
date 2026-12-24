// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// compareOnly are the flags of compare that check-change does not have.
var compareOnly = regexp.MustCompile(`--(old|new|old-again|new-again|renders-include-crds|plain-files|rendered-for|project-image|require-basis|fail-on)\b`)

func noForeignFlag(t *testing.T, c change, args ...string) string {
	t.Helper()
	first := ""
	for _, format := range []string{"text", "markdown", "json"} {
		report, stderr, _ := c.check(t, append(args, "--format", format)...)
		if found := compareOnly.FindString(report); found != "" {
			at := strings.Index(report, found)
			t.Errorf("%s names %s: %q", format, found, report[max(0, at-200):min(len(report), at+60)])
		}
		if first == "" {
			first = report
			if !strings.Contains(report, "Checks done:") {
				t.Fatalf("nothing was compared:\n%s\n%s", report, stderr)
			}
		}
	}
	return first
}

// helmOf renders body, in which $v is 1 or 2 by the chart version.
func helmOf(body string) string {
	return "#!/usr/bin/env bash\nif [ \"$1\" = version ]; then echo v3.99.0; exit 0; fi\nv=1\n" +
		"while [ \"$#\" -gt 0 ]; do\n  if [ \"$1\" = --version ] && [ \"$2\" = 6.6.0 ]; then v=2; fi\n  shift\ndone\ncat <<END\n" + body + "\nEND\n"
}

// A report of check-change names no flag the command does not have.
func TestCheckChangeNamesOnlyItsOwnFlags(t *testing.T) {
	const config = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: apps}\ndata: {step: \"$v\"}"
	const widget = "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w, namespace: apps}\nspec: {step: $v}"
	for name, body := range map[string]string{
		"no workload":        config,
		"no built-in object": widget,
	} {
		t.Run(name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			writeFile(t, filepath.Join(c.dir, "path", "helm"), helmOf(body), 0o700)
			noForeignFlag(t, c, declared()...)
		})
	}
	t.Run("definitions left out", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		c.both(t, "apps/grafana.yaml", "helm:\n", "helm:\n        skipCrds: true\n")
		writeFile(t, filepath.Join(c.dir, "path", "helm"), strings.ReplaceAll(helmOf(config), "6.6.0", "7.4.0"), 0o700)
		noForeignFlag(t, c, append(declared(), "--repository-url", projectURL, "--branch", "main")...)
	})
	t.Run("a kustomization", func(t *testing.T) {
		c := kustomizeFolders(t, nil)
		c.edit(t, "app/kustomization.yaml", "newTag: 1.0.0", "newTag: 1.1.0")
		noForeignFlag(t, c, declared()...)
	})
	t.Run("two renders of the old side that differ", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		body := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: apps}\nspec:\n  selector: {matchLabels: {app: \"web-$v-$RANDOM\"}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers: [{name: web, image: \"example.com/web:$v\"}]"
		writeFile(t, filepath.Join(c.dir, "path", "helm"), helmOf(body), 0o700)
		noForeignFlag(t, c, append(declared(), "--cluster-matches-old")...)
	})
}

// Names that speak of a password or a certificate in other spellings.
const shortNames = "client-ca pw DB_PW db.pw dbPw DBPW userpw dbPwd CA ca clientCA clientCa client_ca rootca ca-file caFile CAFILE tls.ca etcd-ca cert CERT clientCert"

// shortHelm writes each name's secret as one argument, as two, as an environment
// variable, as a ConfigMap entry and as a field, each in an object of its own.
var shortHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
s=a
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then s=b; fi
  shift
done
deploy() {
  printf -- '---\napiVersion: apps/v1\nkind: Deployment\nmetadata: {name: %s, namespace: apps}\nspec:\n  selector: {matchLabels: {app: web}}\n  template:\n    metadata: {labels: {app: web}}\n    spec:\n      containers:\n      - name: web\n        image: example.com/web:1.0.0\n        %s\n' "$1" "$2"
}
i=0
for n in ` + shortNames + `; do
  i=$((i+1))
  deploy "one$i" "args: [\"--$n=PLANTone$s\"]"
  deploy "two$i" "args: [\"--$n\", \"PLANTtwo$s\"]"
  deploy "single$i" "command: [\"-$n=PLANTsingle$s\"]"
  deploy "env$i" "env: [{name: \"$n\", value: \"PLANTenv$s\"}]"
  printf -- '---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: cm%s, namespace: apps}\ndata: {"%s": "PLANTcm%s"}\n' "$i" "$n" "$s"
  printf -- '---\napiVersion: example.com/v1\nkind: Widget\nmetadata: {name: w%s, namespace: apps}\nspec: {"%s": "PLANTfield%s", options: ["--%s=PLANTlist%s"]}\n' "$i" "$n" "$s" "$n" "$s"
done
`

func TestCheckChangeShowsNoSecretUnderAShortName(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), shortHelm, 0o700)
	c.noPlanted(t)
}
