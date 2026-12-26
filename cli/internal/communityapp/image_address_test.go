// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Nothing of an image address after "?", and no user part before "@", is
// printed by any command in any format, with or without --redact. The digest
// of "@sha256:..." is part of the address and stays. Every word is made up.

var addressWords = []string{"qzuser", "qzpass", "qzquery"}

// addressForms are image strings that hold such a word, for one version.
func addressForms(tag string) map[string]string {
	digest := "@sha256:" + strings.Repeat("a", 64)
	return map[string]string{
		"user and password":        "qzuser:qzpass@registry.example/thanos/thanos:" + tag,
		"user only":                "qzuser@registry.example/thanos/thanos:" + tag,
		"url":                      "https://qzuser:qzpass@quay.io/thanos/thanos:" + tag,
		"user and digest":          "qzuser:qzpass@quay.io/thanos/thanos:" + tag + digest,
		"user with a slash":        "qzuser/thanos/thanos:qzpass@registry.example/thanos",
		"query after the tag":      "quay.io/thanos/thanos:" + tag + "?token=qzquery",
		"query without a tag":      "registry.example/thanos/thanos?token=qzquery",
		"query after the host":     "registry.example?token=qzquery/thanos/thanos:" + tag,
		"query in the path":        "registry.example/a?token=qzquery/thanos/thanos:" + tag,
		"query with a colon":       "registry.example/thanos/thanos?token=qzquery:" + tag,
		"query and digest":         "registry.example/a?token=qzquery/thanos/thanos" + digest,
		"query after the digest":   "quay.io/thanos/thanos" + digest + "?token=qzquery",
		"fragment holding a token": "registry.example/a#qzquery/thanos/thanos:" + tag,
	}
}

// addressRender is a release of Thanos whose labels give its version, and the
// image in every other place an image can be written.
func addressRender(tag, image string) string {
	return `---
apiVersion: apps/v1
kind: Deployment
metadata: {name: query, namespace: shop}
spec:
  selector: {matchLabels: {app: query}}
  template:
    metadata: {labels: {app: query, app.kubernetes.io/name: thanos, app.kubernetes.io/version: "` + tag + `"}}
    spec:
      containers:
      - {name: thanos, image: "quay.io/thanos/thanos:v` + tag + `", args: [query]}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: shop}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      initContainers:
      - {name: prepare, image: "` + image + `"}
      containers:
      - name: web
        image: "` + image + `"
        args: ["--sidecar-image=` + image + `", "--other-image", "` + image + `"]
        env: [{name: HELPER_IMAGE, value: "` + image + `"}]
---
apiVersion: example.io/v1
kind: Widget
metadata: {name: w, namespace: shop}
spec:
  image: "` + image + `"
  other: {image: "` + image + `"}
  split: {image: {repository: "` + image + `", tag: "` + tag + `"}}
---
apiVersion: monitoring.coreos.com/v1
kind: Prometheus
metadata: {name: p, namespace: shop}
spec: {image: "` + image + `", version: "` + tag + `"}
`
}

func noAddressWord(t *testing.T, name, text string) {
	t.Helper()
	for _, word := range addressWords {
		for _, form := range leakForms(word) {
			if at := strings.Index(text, form); at >= 0 {
				t.Errorf("LEAK %s | %s | %q", name, word, text[max(0, at-160):min(len(text), at+len(form)+60)])
				break
			}
		}
	}
}

func TestImageAddressNeverPrintedByScan(t *testing.T) {
	run := func(args []string) (string, string) {
		var stdout, stderr bytes.Buffer
		Run(context.Background(), args, &stdout, &stderr, "test")
		return stdout.String(), stderr.String()
	}
	for name, image := range addressForms("v0.30.0") {
		file := renderFile(t, "all.yaml", addressRender("0.41.0", image))
		for _, command := range []string{"scan", "plan"} {
			for _, format := range scanreport.Formats() {
				for _, extra := range [][]string{nil, {"--redact"}, {"--verbose", "--show-passes"}} {
					for _, step := range [][]string{{"--to", "thanos=0.42.4"}, {"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}, {"--to", "kubernetes=1.34.0"}} {
						args := append([]string{command, file, "--format", format}, extra...)
						stdout, stderr := run(append(args, step...))
						noAddressWord(t, strings.Join([]string{name, command, format, strings.Join(extra, " "), step[0], step[1]}, " | "), stdout+stderr)
						if t.Failed() {
							t.Fatalf("stopped at the first leaking run of %s", name)
						}
					}
				}
			}
		}
	}
}

func TestImageAddressNeverPrintedByCompare(t *testing.T) {
	switchCompare(t)
	old, next := addressForms("v0.41.0"), addressForms("v0.42.4")
	for name := range old {
		for where, sides := range map[string][2]string{
			"changes": {addressRender("0.41.0", old[name]), addressRender("0.42.4", next[name])},
			"same":    {addressRender("0.41.0", old[name]), addressRender("0.42.4", old[name])},
		} {
			noLeak(t, name+", "+where, stepArgs(t, sides[0], sides[1], "--renders-include-crds"), addressWords, nil)
			if t.Failed() {
				t.Fatalf("stopped at the first leaking run of %s", name)
			}
		}
	}
}

// The same holds with a declared repository, when the program's own image and
// the images beside it are written with such an address.
func TestImageAddressNeverPrintedWithProjectImage(t *testing.T) {
	switchCompare(t)
	render := func(tag, image string) string {
		return strings.Replace(addressRender(tag, image), "quay.io/thanos/thanos:v"+tag, image, 1)
	}
	declarations := []string{"thanos=registry.example/thanos/thanos", "prometheus=registry.example/a", "cortex=registry.example/cortex"}
	old, next := addressForms("v0.41.0"), addressForms("v0.42.4")
	var declare []string
	for _, value := range declarations {
		declare = append(declare, "--project-image", value)
	}
	compared := 0
	for name := range old {
		for where, extra := range map[string][]string{
			"tags":     declare,
			"versions": append([]string{"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}, declare...),
		} {
			args := stepArgs(t, render("0.41.0", old[name]), render("0.42.4", next[name]), append([]string{"--renders-include-crds"}, extra...)...)
			if code, stdout, _ := compareRun(t, args...); code != ExitUsage && stdout != "" {
				compared++
			}
			noLeak(t, name+", "+where, args, addressWords, nil)
		}
		file := renderFile(t, "all.yaml", render("0.42.4", next[name]))
		for _, format := range scanreport.Formats() {
			for _, redact := range []string{"--redact=false", "--redact=true"} {
				var stdout, stderr bytes.Buffer
				args := append([]string{"scan", file, "--from", "thanos=0.41.0", "--to", "thanos=0.42.4", "--format", format, redact}, declare...)
				Run(context.Background(), args, &stdout, &stderr, "test")
				noAddressWord(t, name+" | scan declared | "+format+" "+redact, stdout.String()+stderr.String())
			}
		}
		if t.Failed() {
			t.Fatalf("stopped at the first leaking runs of %s", name)
		}
	}
	// Control: these are comparisons that were made, not refusals.
	if compared != 2*len(old) {
		t.Errorf("control: %d of %d runs gave a report", compared, 2*len(old))
	}
}

// The image that disagrees with a label is still reported when its address is
// not printed, and a clean address, digest included, is still printed.
func TestImageAddressControls(t *testing.T) {
	scan := func(image string) string {
		var stdout, stderr bytes.Buffer
		file := renderFile(t, "all.yaml", addressRender("0.41.0", image))
		Run(context.Background(), []string{"scan", file, "--to", "thanos=0.42.4"}, &stdout, &stderr, "test")
		return stdout.String() + stderr.String()
	}
	clean := scan("registry.example/thanos/thanos:v0.30.0")
	if !strings.Contains(clean, "registry.example/thanos/thanos") {
		t.Fatalf("control: the disagreeing repository is not named\n%s", clean)
	}
	dirty := scan("registry.example/a?token=qzquery/thanos/thanos:v0.30.0")
	if !strings.Contains(dirty, "(not an image reference)") {
		t.Errorf("the disagreement is gone, or its address is not replaced\n%s", dirty)
	}
	noAddressWord(t, "control", dirty)
	switchCompare(t)
	digest := "sha256:" + strings.Repeat("a", 64)
	side := func(tag string) string { return addressRender(tag, "quay.io/thanos/thanos:v"+tag+"@"+digest) }
	_, stdout, stderr := compareRun(t, stepArgs(t, side("0.41.0"), side("0.42.4"), "--renders-include-crds")...)
	if !strings.Contains(stdout, digest) {
		t.Errorf("control: the digest is not printed\n%s%s", stdout, stderr)
	}
}
