// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// webhook is a made-up render of a chart that makes its certificate anew on
// every render.
func webhook(bundle, policy, suffix string) string {
	return `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingWebhookConfiguration
metadata:
  name: check
webhooks:
- name: check.example.com
  failurePolicy: ` + policy + `
  clientConfig: {caBundle: ` + bundle + `, service: {name: check, namespace: shop}}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: certs, namespace: shop}
data:
  ca.crt: ` + bundle + `
  mode: ` + policy + `
---
apiVersion: batch/v1
kind: Job
metadata: {name: make-` + suffix + `, namespace: shop}
spec:
  template:
    spec:
      containers: [{name: make, image: "registry.example/make:1.0.0"}]
`
}

func randomForms(t *testing.T, old, oldAgain, next, nextAgain string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, format := range []string{"human", "json", "markdown"} {
		code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", old), "--old-again", renderFile(t, "old-again.yaml", oldAgain),
			"--new", renderFile(t, "new.yaml", next), "--new-again", renderFile(t, "new-again.yaml", nextAgain),
			"--to", "kubernetes=1.34.0", "--rendered-for", "1.34", "--renders-include-crds", "--format", format)
		if code != ExitUnknown {
			t.Fatalf("%s: %d %q\n%s", format, code, stderr, stdout)
		}
		out[format] = stdout
	}
	return out
}

// What differs between two renders of one side is random: it is named once as
// not compared and is no change of the update. Another field of the same object
// that does change is still named.
func TestCompareLeavesOutWhatIsRandom(t *testing.T) {
	switchCompare(t)
	old, oldAgain := webhook("aaaa", "Fail", "one"), webhook("bbbb", "Fail", "two")
	for format, out := range randomForms(t, old, oldAgain, webhook("cccc", "Ignore", "three"), webhook("dddd", "Ignore", "four")) {
		for _, want := range []string{"differ between two renders of the same version", "ValidatingWebhookConfiguration check",
			"clientConfig.caBundle", "ConfigMap shop/certs", "data.ca.crt", "Job shop/make-", "failurePolicy", "Fail", "Ignore", "entries of ConfigMap shop/certs: mode"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", format, want, out)
			}
		}
		for _, not := range []string{"caBundle changed", "certs: ca.crt", "new object", "object gone", "image of Job"} {
			if strings.Contains(out, not) {
				t.Errorf("%s: %q in\n%s", format, not, out)
			}
		}
		if n := strings.Count(out, "differ between two renders of the same version"); n != 1 {
			t.Errorf("%s: said %d times", format, n)
		}
	}
	// Only the random parts differ: no change is claimed, and neither is sameness.
	out := randomForms(t, old, oldAgain, webhook("cccc", "Fail", "three"), webhook("dddd", "Fail", "four"))["human"]
	first, _, _ := strings.Cut(out, "\n")
	if !strings.Contains(first, "no difference was seen in what was read") || !strings.Contains(first, "differ between two renders") ||
		strings.Contains(out, "fields of ") || strings.Contains(out, "nothing found") {
		t.Errorf("only random:\n%s", out)
	}
	// Random in the proposed version alone is left out too.
	out = randomForms(t, old, old, webhook("cccc", "Fail", "one"), webhook("dddd", "Fail", "one"))["human"]
	if strings.Contains(out, "caBundle changed") || !strings.Contains(out, "clientConfig.caBundle") {
		t.Errorf("new side only:\n%s", out)
	}
	// What is written the same on two renders is compared as before.
	out = randomForms(t, old, old, webhook("cccc", "Fail", "one"), webhook("cccc", "Fail", "one"))["human"]
	if !strings.Contains(out, "webhooks changed") || strings.Contains(out, "differ between two renders") {
		t.Errorf("fixed:\n%s", out)
	}
}

func TestCompareRefusesTheSameNewAgain(t *testing.T) {
	switchCompare(t)
	next := renderFile(t, "new.yaml", compareChanged())
	code, stdout, stderr := compareRun(t, "--old", renderFile(t, "old.yaml", compareDeployment), "--new", next, "--new-again", next, "--to", "kubernetes=1.34.0")
	if code != ExitUsage || stdout != "" || !strings.Contains(stderr, "--new-again") {
		t.Errorf("%d %q %q", code, stdout, stderr)
	}
}
