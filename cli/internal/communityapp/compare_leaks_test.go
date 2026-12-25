// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Attacks on the rule that no output of compare holds the value of a Secret, or
// of a variable or key whose name speaks of a password, key, token or
// certificate. Every planted word is made up.

// leakForms are the writings of a word that count as the word: itself, hex,
// base64 at the three offsets, and digests of it and of its base64.
func leakForms(word string) []string {
	forms := []string{word, strings.ToLower(word), hex.EncodeToString([]byte(word))}
	for skip := range 3 {
		body := []byte(word[skip:])
		body = body[:len(body)/3*3]
		forms = append(forms, base64.StdEncoding.EncodeToString(body), base64.URLEncoding.EncodeToString(body))
	}
	for _, value := range []string{word, base64.StdEncoding.EncodeToString([]byte(word))} {
		sum := sha256.Sum256([]byte(value))
		one, five := sha1.Sum([]byte(value)), md5.Sum([]byte(value))
		forms = append(forms, hex.EncodeToString(sum[:])[:12], base64.StdEncoding.EncodeToString(sum[:])[:16],
			hex.EncodeToString(one[:])[:12], hex.EncodeToString(five[:])[:12])
	}
	return forms
}

// noLeak runs compare in every format with and without --redact and reports
// each planted word found in stdout or stderr. hidden are words that only
// --redact keeps out, such as a private registry. It returns the unredacted
// JSON report.
func noLeak(t *testing.T, name string, args, words, hidden []string) string {
	t.Helper()
	var report string
	for _, format := range []string{"human", "markdown", "json"} {
		for _, redact := range []string{"--redact=false", "--redact=true"} {
			_, stdout, stderr := compareRun(t, append(append([]string{}, args...), "--format", format, redact)...)
			if stdout == "" && stderr == "" {
				t.Errorf("%s, %s %s: no output", name, format, redact)
			}
			if format == "json" && redact == "--redact=false" {
				report = stdout + stderr
			}
			planted := words
			if redact == "--redact=true" {
				planted = append(append([]string{}, words...), hidden...)
			}
			for where, text := range map[string]string{"stdout": stdout, "stderr": stderr} {
				for _, word := range planted {
					for _, form := range leakForms(word) {
						if at := strings.Index(text, form); at >= 0 {
							t.Errorf("LEAK %s | %s %s %s | %s | %q", name, format, redact, where, word, text[max(0, at-120):min(len(text), at+len(form)+40)])
							break
						}
					}
				}
			}
		}
	}
	return report
}

var leakWords = []string{
	"qzsdata", "qzsstring", "qzenvpass", "qzenvfrom", "qzargpass", "qzargtoken", "qzargcert",
	"qzcmpass", "qzcmkey", "qzannotation", "qzlabel", "qzagainfirst", "qzagainsecond",
}

// leakRender is one release with a word in every place a value can stand. salt
// makes two renders differ in every one of them.
func leakRender(tag, salt string, words func(string) string) string {
	w := func(name string) string { return words(name) + salt }
	enc := func(name string) string { return base64.StdEncoding.EncodeToString([]byte(w(name))) }
	pod := func(image string) string {
		return `    metadata:
      labels: {app: web, example.io/token: ` + w("qzlabel") + `}
      annotations: {checksum/secret: ` + w("qzannotation") + `, example.io/api-key: ` + w("qzannotation") + `}
    spec:
      containers:
      - name: web
        image: ` + image + `
        command: [web, --client-secret=` + w("qzargpass") + `]
        args: ["--password=` + w("qzargpass") + `", "--token", "` + w("qzargtoken") + `", "--tls-cert=` + w("qzargcert") + `", "--dsn=postgres://u:` + w("qzargpass") + `@db/x"]
        env:
        - {name: DB_PASSWORD, value: ` + w("qzenvpass") + `}
        - {name: API_TOKEN, value: ` + w("qzenvpass") + `}
        - name: SIGNING_KEY
          value: ` + w("qzenvfrom") + `
          valueFrom: {secretKeyRef: {name: creds, key: password}}
        - name: TLS_CERT
          valueFrom: {configMapKeyRef: {name: settings, key: tls.crt}}
`
	}
	return `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
  namespace: shop
  labels: {example.io/token: ` + w("qzlabel") + `}
  annotations: {example.io/password: ` + w("qzannotation") + `}
spec:
  selector: {matchLabels: {app: web}}
  template:
` + pod("registry.example/web:"+tag) + `---
apiVersion: batch/v1
kind: Job
metadata: {name: migrate, namespace: shop}
spec:
  template:
` + pod("registry.example/migrate:"+tag) + `---
apiVersion: v1
kind: Secret
metadata:
  name: creds
  namespace: shop
  annotations: {example.io/token: ` + w("qzannotation") + `}
  labels: {example.io/key: ` + w("qzlabel") + `}
immutable: true
data: {password: ` + enc("qzsdata") + `, a: ` + enc("qzsdata") + `}
stringData:
  token: ` + w("qzsstring") + `
  config.yaml: |
    password: ` + w("qzsstring") + `
---
apiVersion: v1
kind: ConfigMap
metadata: {name: settings, namespace: shop, annotations: {secret-key: ` + w("qzannotation") + `}}
immutable: true
data:
  password: ` + w("qzcmpass") + `
  tls.key: ` + w("qzcmkey") + `
  app.conf: |
    token = ` + w("qzcmpass") + `
binaryData: {credential.bin: ` + enc("qzcmkey") + `}
`
}

func TestCompareLeaksEveryPlace(t *testing.T) {
	switchCompare(t)
	words := func(name string) string { return name }
	old, next := leakRender("1.0.0", "", words), leakRender("2.0.0", "x", words)
	// Two different renders of the installed version.
	first := leakRender("1.0.0", "", words)
	second := leakRender("1.0.0", "", func(name string) string {
		if name == "qzenvpass" || name == "qzsdata" || name == "qzsstring" || name == "qzcmpass" || name == "qzargpass" {
			return "qzagainsecond"
		}
		return "qzagainfirst"
	})
	declared := []string{"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--cluster-matches-old", "--renders-include-crds",
		"--from", "kubernetes=1.33.0", "--distribution", "official_upstream"}
	sides := func(old, again, next string) []string {
		args := []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next)}
		if again != "" {
			args = append(args, "--old-again", renderFile(t, "again.yaml", again))
		}
		return append(args, declared...)
	}
	report := noLeak(t, "every place", sides(old, old, next), leakWords, nil)
	// The control: the places are read and named.
	for _, want := range []string{"DB_PASSWORD", "tls.key", "Secret shop/creds"} {
		if !strings.Contains(report, want) {
			t.Errorf("control: %q is not in the report\n%s", want, report)
		}
	}
	noLeak(t, "two different renders of the old version", sides(first, second, next), leakWords, nil)
	noLeak(t, "no second render", sides(old, "", next), leakWords, nil)
	noLeak(t, "plain files", []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next),
		"--to", "kubernetes=1.34.0", "--plain-files", "--cluster-matches-old"}, leakWords, nil)
	folder := func(text string) string {
		dir := t.TempDir()
		for index, part := range strings.Split(text, "---\n") {
			if part == "" {
				continue
			}
			if err := os.WriteFile(filepath.Join(dir, string(rune('a'+index))+".yaml"), []byte(part), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	noLeak(t, "folders", []string{"--old", folder(old), "--old-again", folder(second), "--new", folder(next),
		"--to", "kubernetes=1.34.0", "--rendered-for", "1.34"}, leakWords, nil)
}

// A flow entry written with "=" and no space is a key that holds the value. No
// line that names a field prints it.
func TestCompareLeaksFieldPathOfAKeyThatHoldsAValue(t *testing.T) {
	switchCompare(t)
	const word = "qzflowword"
	deployment := thanosDeployment("0.41.0", "--tsdb.path=/a")
	for name, key := range map[string]string{
		"equals":     "password=" + word,
		"hash":       "token#" + word,
		"at":         "secret@" + word,
		"colon":      "password:" + word,
		"with a dot": "api.key=" + word,
		"quoted":     `"token ` + word + `"`,
	} {
		config := func(value string) string {
			return "---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: c, namespace: shop}\nimmutable: true\ndata: {" + key + ": " + value + "}\n"
		}
		// A key of spec no table holds.
		set := func(value string) string {
			return "---\napiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}\nspec: {serviceName: db, " + key + ": " + value +
				", selector: {matchLabels: {app: db}}, template: {metadata: {labels: {app: db}}, spec: {containers: [{name: a, image: \"a:1.0.0\"}]}}}\n"
		}
		for where, build := range map[string]func(string) string{"immutable ConfigMap": config, "StatefulSet spec": set} {
			old, next := deployment+build("a"), deployment+build("b")
			noLeak(t, name+", "+where, stepArgs(t, old, next, "--cluster-matches-old"), []string{word}, nil)
			noLeak(t, name+", "+where+", not repeated", []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next),
				"--to", "kubernetes=1.34.0"}, []string{word}, nil)
			noLeak(t, name+", "+where+", plain files", []string{"--old", renderFile(t, "old.yaml", old), "--new", renderFile(t, "new.yaml", next),
				"--to", "kubernetes=1.34.0", "--plain-files", "--cluster-matches-old"}, []string{word}, nil)
		}
	}
	// A field that is a name is still named.
	set := func(value string) string {
		return "---\napiVersion: apps/v1\nkind: StatefulSet\nmetadata: {name: db, namespace: shop}\nspec: {serviceName: db, app.example_key-1: " + value +
			", selector: {matchLabels: {app: db}}, template: {metadata: {labels: {app: db}}, spec: {containers: [{name: a, image: \"a:1.0.0\"}]}}}\n"
	}
	_, stdout, _ := compareRun(t, stepArgs(t, deployment+set("a"), deployment+set("b"), "--cluster-matches-old")...)
	if !strings.Contains(stdout, `spec[?app.example_key-1?]`) {
		t.Errorf("control: the field is not named\n%s", stdout)
	}
	// What is not a name is withheld and its place is still said.
	_, stdout, _ = compareRun(t, stepArgs(t, deployment+strings.ReplaceAll(set("a"), "app.example_key-1", "key=word"),
		deployment+strings.ReplaceAll(set("b"), "app.example_key-1", "key=word"), "--cluster-matches-old")...)
	if !strings.Contains(stdout, "StatefulSet shop/db spec."+"(value not shown)") {
		t.Errorf("control: the place of the withheld key is not said\n%s", stdout)
	}
}

// Under --redact nothing of a private registry, repository or tag is printed,
// wherever the image is written.
func TestCompareLeaksPrivateRegistryUnderRedact(t *testing.T) {
	switchCompare(t)
	build := func(tag string) string {
		image := func(name string) string { return "qzregistry.example/qzteam/" + name + ":" + tag }
		return thanosDeployment(tag, "--tsdb.path=/a") + `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      initContainers:
      - {name: prepare, image: "` + image("busybox") + `"}
      containers:
      - name: web
        image: ` + image("thanos") + `
        args: ["--sidecar-image=` + image("sidecar") + `"]
        env: [{name: HELPER_IMAGE, value: "` + image("helper") + `"}]
      - {name: kept, image: "qzregistry.example/qzteam/kept:stable"}
---
apiVersion: example.io/v1
kind: Widget
metadata: {name: w, namespace: shop}
spec:
  image: ` + image("operand") + `
  other: {image: "qzregistry.example/qzteam/moving:latest"}
  split: {image: {repository: qzregistry.example/qzteam/split, tag: "` + tag + `"}}
`
	}
	hidden := []string{"qzregistry", "qzteam"}
	old, next := build("0.41.0"), build("0.42.4")
	report := noLeak(t, "private registry", stepArgs(t, old, next, "--renders-include-crds"), nil, hidden)
	if !strings.Contains(report, "qzregistry.example/qzteam/thanos") {
		t.Errorf("control: the image is not in the unredacted report\n%s", report)
	}
	// A declared image of the private registry: a comparison is made and
	// reported. Two names for one repository are refused, and so is a --from
	// that the tag of the project's own image contradicts.
	for name, run := range map[string]struct {
		refused bool
		extra   []string
	}{
		"declared image":            {false, []string{"--project-image", "thanos=qzregistry.example/qzteam/thanos"}},
		"declared and versions":     {false, []string{"--project-image", "thanos=qzregistry.example/qzteam/thanos", "--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}},
		"contradicting version":     {true, []string{"--project-image", "thanos=qzregistry.example/qzteam/thanos", "--from", "thanos=0.30.0"}},
		"declared as prometheus":    {false, []string{"--project-image", "prometheus=qzregistry.example/qzteam/thanos"}},
		"declared, not used":        {false, []string{"--project-image", "thanos=qzregistry.example/qzteam/unused"}},
		"one repository, two names": {true, []string{"--project-image", "thanos=qzregistry.example/qzteam/thanos", "--project-image", "cortex=qzregistry.example/qzteam/thanos"}},
	} {
		args := stepArgs(t, old, next, run.extra...)
		code, stdout, stderr := compareRun(t, args...)
		if run.refused != (code == ExitUsage) || run.refused != (stdout == "") {
			t.Errorf("%s: %d %q\n%s", name, code, stderr, stdout)
		}
		noLeak(t, name, args, nil, hidden)
	}
}

// A --project-image value that is not accepted is not repeated with what may be
// a credential in it, by compare or by scan.
func TestCompareLeaksProjectImageValues(t *testing.T) {
	switchCompare(t)
	old, next := thanosDeployment("0.41.0", "--tsdb.path=/a"), thanosDeployment("0.42.4", "--tsdb.path=/a")
	manifests := renderFile(t, "new.yaml", thanosDeployment("0.42.4", "--tsdb.path=/a"))
	scan := func(value string, extra ...string) (int, string, string) {
		var stdout, stderr bytes.Buffer
		args := append([]string{"scan", manifests, "--from", "thanos=0.41.0", "--to", "thanos=0.42.4", "--project-image", value}, extra...)
		code := Run(context.Background(), args, &stdout, &stderr, "test")
		return code, stdout.String(), stderr.String()
	}
	const word = "qzimagepass"
	for name, value := range map[string]string{
		"credentials":      "thanos=user:" + word + "@registry.example/thanos",
		"url":              "thanos=https://user:" + word + "@registry.example/thanos",
		"user only":        "thanos=" + word + "@registry.example/thanos",
		"query after tag":  "thanos=registry.example/thanos:v1?token=" + word,
		"query":            "thanos=registry.example/thanos?token=" + word,
		"no component":     "user:" + word + "@registry.example/thanos",
		"two equals":       "thanos=--password=" + word,
		"as a flag":        "--password=" + word,
		"tag":              "thanos=registry.example/thanos:" + word,
		"digest":           "thanos=registry.example/thanos@" + word,
		"space":            "thanos=registry.example/thanos " + word,
		"control":          "thanos=registry.example/" + word + "\x01",
		"wrong component":  "token=" + word,
		"long":             "thanos=" + strings.Repeat("a", 600) + word,
		"nothing after it": "thanos=",
		// The "=" of a query puts the address before it in the place of the
		// component, which a refusal of an unknown component would quote.
		"user before the query":  "user:" + word + "@registry.example/thanos?x=1",
		"query before the value": "registry.example/thanos?" + word + "=1",
		"user before an equals":  word + "@registry.example/thanos=x",
		"url before an equals":   "https://" + word + "/thanos=x",
	} {
		noLeak(t, name, stepArgs(t, old, next, "--project-image", value), []string{word}, nil)
		if code, stdout, _ := compareRun(t, stepArgs(t, old, next, "--project-image", value)...); code != ExitUsage || stdout != "" {
			t.Errorf("%s: compare accepts the value: %d\n%s", name, code, stdout)
		}
		var runs [][]string
		for _, format := range scanreport.Formats() {
			runs = append(runs, []string{"--format", format}, []string{"--format", format, "--redact"})
		}
		for _, extra := range runs {
			code, stdout, stderr := scan(value, extra...)
			if code != ExitUsage || stdout != "" {
				t.Errorf("%s %v: the value is accepted: %d\n%s", name, extra, code, stdout)
			}
			for _, form := range leakForms(word) {
				if strings.Contains(stdout+stderr, form) {
					t.Errorf("LEAK %s %v:\n%s%s", name, extra, stdout, stderr)
					break
				}
			}
		}
	}
	// A repository, with a registry port too, is still taken.
	for _, value := range []string{"thanos=registry.example:5000/team/thanos_x-1.y", "thanos=thanos"} {
		if code, stdout, stderr := scan(value); code == ExitUsage || stdout == "" {
			t.Errorf("control %s: refused: %d\n%s", value, code, stderr)
		}
		if code, stdout, stderr := compareRun(t, stepArgs(t, old, next, "--project-image", value)...); code == ExitUsage || stdout == "" {
			t.Errorf("control %s: compare refuses: %d\n%s", value, code, stderr)
		}
	}
	// A misspelt component is still named.
	if _, _, stderr := compareRun(t, stepArgs(t, old, next, "--project-image", "Thanos_2=thanos")...); !strings.Contains(stderr, `unknown component "Thanos_2"`) {
		t.Errorf("control: the component is not named\n%s", stderr)
	}
}

// A flag compare does not take, or a value it refuses, is not repeated.
func TestCompareLeaksArguments(t *testing.T) {
	switchCompare(t)
	const word = "qzcliword"
	old, next := thanosDeployment("0.41.0", "--tsdb.path=/a"), thanosDeployment("0.42.4", "--tsdb.path=/a")
	for name, extra := range map[string][]string{
		"unknown flag":   {"--password=" + word},
		"single dash":    {"-token", word},
		"stray word":     {word},
		"from":           {"--from", "thanos=" + word},
		"distribution":   {"--distribution", word},
		"format":         {"--fail-on", word},
		"bool":           {"--plain-files=" + word},
		"redact as text": {"--cluster-matches-old=" + word},
	} {
		noLeak(t, name, stepArgs(t, old, next, extra...), []string{word}, nil)
	}
}

// A password that YAML reads as an anchor, an alias, a tag or a directive, and
// other broken text around a secret: the refusal names the place only.
func TestCompareLeaksBrokenYAML(t *testing.T) {
	switchCompare(t)
	const word = "qzbrokenword"
	head := "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\nstringData:\n"
	good := renderFile(t, "good.yaml", compareDeployment)
	for name, text := range map[string]string{
		"alias":            head + "  password: *" + word + "\n",
		"alias after keys": compareDeployment + "---\n" + head + "  a: b\n  password: *" + word + "\n  c: d\n",
		"anchor":           head + "  password: &" + word + " x\n",
		"local tag":        head + "  password: !" + word + "\n",
		"tag handle":       head + "  password: !x!" + word + " y\n",
		"global tag":       head + "  password: !<tag:" + word + "> y\n",
		"percent":          head + "  password: %" + word + "\n",
		"at":               head + "  password: @" + word + "\n",
		"backtick":         head + "  password: `" + word + "\n",
		"block header":     head + "  password: |" + word + "\n",
		"folded header":    head + "  password: >" + word + "\n",
		"directive":        "%TAG " + word + "\n---\n" + head,
		"open flow":        head + "  password: [" + word + "\n",
		"close flow":       head + "  password: " + word + "]\n  - x\n",
		"tab":              head + "\tpassword: " + word + "\n",
		"escape":           head + "  password: \"\\q" + word + "\"\n",
		"bool tag":         head + "  password: !!bool " + word + "\n",
		"binary":           head + "  password: !!binary " + word + "\n",
		"map tag":          head + "  password: !!map " + word + "\n",
		"complex key":      head + "  ? [" + word + "]\n  : a\n",
		"int key":          head + "  " + word + ": 1\n  1: " + word + "\n",
		"two cases":        head + "  password: " + word + "\n  PASSWORD: " + word + "\n",
		"not utf8":         head + "  password: " + word + "\xff\n",
		"data not base64":  "apiVersion: v1\nkind: Secret\nmetadata: {name: creds}\ndata: {password: \"%%" + word + "\"}\n",
		"template open":    head + "  password: " + word + "{{\n  x: {{ .Values." + word + " }}\n",
		"list item":        "apiVersion: v1\nkind: List\nitems:\n- " + word + "\n",
		"deep":             head + "  password: " + strings.Repeat("[", 80) + word + strings.Repeat("]", 80) + "\n",
	} {
		bad := renderFile(t, "bad.yaml", text)
		noLeak(t, name+", old", []string{"--old", bad, "--new", good, "--to", "kubernetes=1.34.0"}, []string{word}, nil)
		noLeak(t, name+", new", []string{"--old", good, "--new", bad, "--to", "kubernetes=1.34.0"}, []string{word}, nil)
		noLeak(t, name+", again", []string{"--old", good, "--old-again", bad, "--new", renderFile(t, "next.yaml", compareDeployment+"# next\n"),
			"--to", "kubernetes=1.34.0"}, []string{word}, nil)
		noLeak(t, name+", folder", []string{"--old", filepath.Dir(good), "--new", filepath.Dir(bad), "--to", "kubernetes=1.34.0"}, []string{word}, nil)
	}
}

// The upstream Kubernetes component images, whose command lines are read.
func TestCompareLeaksComponentImages(t *testing.T) {
	switchCompare(t)
	const word = "qzcomponent"
	build := func(release string) string {
		var out string
		for _, component := range []string{"kube-apiserver", "kube-scheduler", "kube-proxy", "kube-controller-manager", "kubectl"} {
			out += `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: ` + component + `, namespace: kube-system}
spec:
  selector: {matchLabels: {app: a}}
  template:
    metadata: {labels: {app: a}}
    spec:
      containers:
      - name: a
        image: registry.k8s.io/` + component + `:v` + release + `
        command: [` + component + `, "--token=` + word + `", "--password", "` + word + `", "--tls-cert-file=` + word + `", "--feature-gates=BalanceAttachedNodeVolumes=true,` + word + `=true", "$(API_TOKEN)", "$(EXTRA)", "--logtostderr=` + word + `"]
        env:
        - {name: API_TOKEN, value: ` + word + `}
        - {name: EXTRA, value: "--secret-key=` + word + `"}
`
		}
		return out
	}
	noLeak(t, "component images", stepArgs(t, build("1.21.14"), build("1.22.0"), "--renders-include-crds"), []string{word}, nil)
	noLeak(t, "component images, later", stepArgs(t, build("1.26.0"), build("1.31.0"), "--renders-include-crds"), []string{word}, nil)
}
