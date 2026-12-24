// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

// A plain Deployment in which only the image of a known program changes.

// deployment is one Deployment of one container. rest is written under the
// container: command, args, env.
func deployment(image string, rest ...string) string {
	out := `apiVersion: apps/v1
kind: Deployment
metadata:
  name: program
  namespace: demo
spec:
  selector: {matchLabels: {app: program}}
  template:
    metadata: {labels: {app: program}}
    spec:
      containers:
      - name: main
        image: ` + image + "\n"
	for _, line := range rest {
		out += "        " + line + "\n"
	}
	return out
}

func command(words ...string) string {
	for i, word := range words {
		words[i] = "'" + word + "'"
	}
	return "command: [" + strings.Join(words, ", ") + "]"
}

func upstreamImage(program, release string) string {
	return "registry.k8s.io/" + program + ":v" + release
}

// scheduler is a kube-scheduler Deployment at release with the options.
func scheduler(release string, options ...string) string {
	return deployment(upstreamImage("kube-scheduler", release), command(append([]string{"kube-scheduler"}, options...)...))
}

const (
	removedSchedulerOption = "--scheduler-name"
	removedSchedulerRule   = "kubernetes.removed-flag.kube-scheduler.scheduler-name"
	lookedOnly             = "only the options and feature gates kube-scheduler was seen to refuse were looked for; other options and environment variables were not checked"
)

func TestCompareComponentImageBlocksSeenOption(t *testing.T) {
	switchCompare(t)
	old := scheduler("1.21.14", removedSchedulerOption+"=chosen-by-me")
	next := scheduler("1.22.0", removedSchedulerOption+"=chosen-by-me")

	code, text, _, stdout := ownRun(t, old, next)
	if code != ExitBlocked {
		t.Fatalf("%d\n%s", code, stdout)
	}
	wantText(t, "image only", stdout, removedSchedulerRule, removedSchedulerOption, `"blocked": true`)
	wantText(t, "image only", text, lookedOnly, "read the Kubernetes changelog from 1.21.14 to 1.22.0 for kube-scheduler")
	wantNoText(t, "image only", stdout, "chosen-by-me", "no rule knows this image")

	code, human, stderr := compareRun(t, stepArgs(t, old, next)...)
	if code != ExitBlocked {
		t.Fatalf("human: %d\n%s\n%s", code, human, stderr)
	}
	wantText(t, "human", human, removedSchedulerOption, "applications 0 of 1", "Deployment demo/program")
	wantNoText(t, "human", human+stderr, "chosen-by-me")

	// The value written as the next word, and a skip over several releases.
	code, _, _, stdout = ownRun(t, scheduler("1.21.14", removedSchedulerOption, "x"), scheduler("1.24.3", removedSchedulerOption, "x"))
	if code != ExitBlocked {
		t.Errorf("next word and skip: %d\n%s", code, stdout)
	}
	// The registry the upstream images had before.
	code, _, _, stdout = ownRun(t, strings.Replace(old, "registry.k8s.io/", "k8s.gcr.io/", 1), next)
	if code != ExitBlocked {
		t.Errorf("old registry: %d\n%s", code, stdout)
	}
	// Renders not declared to be for the target: named, not BLOCKED.
	code, stdout, stderr = compareRun(t, "--old", renderFile(t, "o.yaml", old), "--old-again", renderFile(t, "a.yaml", old),
		"--new", renderFile(t, "n.yaml", next), "--to", "kubernetes=1.34.0")
	if code != ExitUnknown {
		t.Errorf("rendered for not declared: %d\n%s\n%s", code, stdout, stderr)
	}
}

func TestCompareComponentImageBlocksSeenFeatureGate(t *testing.T) {
	switchCompare(t)
	option := "--feature-gates=BalanceAttachedNodeVolumes=true"
	code, _, _, stdout := ownRun(t, scheduler("1.21.14", option), scheduler("1.22.0", option))
	if code != ExitBlocked {
		t.Fatalf("%d\n%s", code, stdout)
	}
	wantText(t, "gate", stdout, "kubernetes.removed-feature-gate.kube-scheduler.BalanceAttachedNodeVolumes")
}

// Everything here sets no option that was seen refused on a release the step
// reaches, or cannot be read: UNKNOWN, no finding, never a pass.
func TestCompareComponentImageDoesNotBlock(t *testing.T) {
	switchCompare(t)
	set := removedSchedulerOption + "=x"
	variable := "env: [{name: EXTRA, valueFrom: {configMapKeyRef: {name: opts, key: extra}}}]"
	for name, test := range map[string]struct{ old, next, want string }{
		"option on the old side only": {scheduler("1.21.14", set), scheduler("1.22.0"), lookedOnly},
		"same release line":           {scheduler("1.21.13", set), scheduler("1.21.14", set), "no option or feature gate was looked for"},
		"already past the release":    {scheduler("1.22.0", set), scheduler("1.23.0", set), lookedOnly},
		"downgrade":                   {scheduler("1.22.0", set), scheduler("1.21.14", set), "no option or feature gate was looked for"},
		"option never seen refused": {
			deployment(upstreamImage("kubectl", "1.29.0"), command("kubectl", "apply", "--prune-whitelist=core/v1/Pod")),
			deployment(upstreamImage("kubectl", "1.30.0"), command("kubectl", "apply", "--prune-whitelist=core/v1/Pod")),
			"no option or feature gate was looked for, as this step newly reaches no release on which kubectl was seen to refuse one"},
		"registry of the user's own": {
			strings.Replace(scheduler("1.21.14", set), "registry.k8s.io", "registry.example.com/mirror", 1),
			strings.Replace(scheduler("1.22.0", set), "registry.k8s.io", "registry.example.com/mirror", 1),
			"no rule knows this image"},
		"old image of another registry": {
			strings.Replace(scheduler("1.21.14", set), "registry.k8s.io", "registry.example.com", 1),
			scheduler("1.22.0", set), "the old image is not an upstream kube-scheduler image"},
		"digest": {
			deployment("registry.k8s.io/kube-scheduler@sha256:"+strings.Repeat("a", 64), command("kube-scheduler", set)),
			scheduler("1.22.0", set), "are not read from the image tags"},
		"tag that is no release": {
			scheduler("1.21.14", set), strings.Replace(scheduler("1.22.0", set), ":v1.22.0", ":v1.22.0-rc.0", 1),
			"are not read from the image tags"},
		"shell line": {
			deployment(upstreamImage("kube-scheduler", "1.21.14"), command("sh", "-c", "kube-scheduler "+set)),
			deployment(upstreamImage("kube-scheduler", "1.22.0"), command("sh", "-c", "kube-scheduler "+set)),
			"the command line is not written as kube-scheduler followed by its options, so no option was checked"},
		"options from a ConfigMap variable": {
			deployment(upstreamImage("kube-scheduler", "1.21.14"), command("kube-scheduler", "$(EXTRA)"), variable),
			deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "$(EXTRA)"), variable),
			"part of the command line comes from a variable or a file, which is not read, so it was not checked"},
		"gates from a variable": {
			deployment(upstreamImage("kube-scheduler", "1.21.14"), command("kube-scheduler", "--feature-gates=$(EXTRA)"), variable),
			deployment(upstreamImage("kube-scheduler", "1.22.0"), command("kube-scheduler", "--feature-gates=$(EXTRA)"), variable),
			"comes from a variable or a file"},
		"kube-proxy configuration file": {
			deployment(upstreamImage("kube-proxy", "1.21.14"), command("kube-proxy", "--config=/etc/p.yaml", "--feature-gates=BalanceAttachedNodeVolumes=true")),
			deployment(upstreamImage("kube-proxy", "1.22.0"), command("kube-proxy", "--config=/etc/p.yaml", "--feature-gates=BalanceAttachedNodeVolumes=true")),
			"the feature gates come from the file --config names, which was not checked"},
	} {
		code, text, marks, stdout := ownRun(t, test.old, test.next)
		if code != ExitUnknown || len(marks) != 0 {
			t.Errorf("%s: %d %v\n%s", name, code, marks, stdout)
		}
		wantText(t, name, text, test.want)
		if name == "kube-proxy configuration file" {
			// Only gates are refused at this release, and they are in the file.
			wantText(t, name, text, "no option or feature gate was looked for")
			wantNoText(t, name, text, "were looked for")
		}
		wantNoText(t, name, stdout, `"blocked": true`)
	}
}

// The cluster step of the scan and the step of the image name one option once,
// and not as an apiVersion.
func TestCompareComponentImageSaysAnOptionOnce(t *testing.T) {
	switchCompare(t)
	set := removedSchedulerOption + "=x"
	old, next := scheduler("1.21.14", set), scheduler("1.22.0", set)
	code, stdout, stderr := compareRun(t, "--old", renderFile(t, "o.yaml", old), "--old-again", renderFile(t, "a.yaml", old),
		"--new", renderFile(t, "n.yaml", next), "--from", "kubernetes=1.21.14", "--to", "kubernetes=1.22.0",
		"--distribution", "official_upstream", "--rendered-for", "1.22", "--format", "json")
	if code != ExitBlocked {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
	if got := strings.Count(stdout, "rule "+removedSchedulerRule); got != 1 {
		t.Errorf("said %d times\n%s", got, stdout)
	}
	// Neither an apiVersion nor a refusal by the API server.
	wantNoText(t, "field", stdout, `"field": "apiVersion"`, "refused by the API server")
	wantText(t, "headline", stdout, `"headline": "BLOCKED: a rule stops this step.`)

	// The scan's own finding, where no image changes.
	code, stdout, stderr = compareRun(t, "--old", renderFile(t, "o.yaml", old), "--old-again", renderFile(t, "a.yaml", old),
		"--new", renderFile(t, "n.yaml", old+"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: unrelated, namespace: demo}\n"),
		"--from", "kubernetes=1.21.14", "--to", "kubernetes=1.22.0", "--distribution", "official_upstream", "--rendered-for", "1.22", "--format", "json")
	if code != ExitUnknown && code != ExitBlocked {
		t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
	}
	wantNoText(t, "unchanged image", stdout, "refused by the API server")
}

func TestCompareComponentImageRedactsAndKeepsSecrets(t *testing.T) {
	switchCompare(t)
	const password, token = "hunter2-Correct-Horse", "ghq-9f8e7d6c5b4a"
	env := "env: [{name: DB_PASSWORD, value: " + password + "}, {name: API_TOKEN, value: " + token + "}]"
	side := func(release string) string {
		return deployment(upstreamImage("kube-scheduler", release),
			command("kube-scheduler", removedSchedulerOption+"=$(DB_PASSWORD)", "--kubeconfig=$(API_TOKEN)"), env)
	}
	var secrets []string
	for _, value := range []string{password, token} {
		sum := sha256.Sum256([]byte(value))
		secrets = append(secrets, value, hex.EncodeToString(sum[:]), hex.EncodeToString(sum[:6]))
	}
	for _, extra := range [][]string{nil, {"--redact"}, {"--format", "json"}, {"--redact", "--format", "json"}} {
		code, stdout, stderr := compareRun(t, stepArgs(t, side("1.21.14"), side("1.22.0"), extra...)...)
		if code != ExitBlocked {
			t.Fatalf("%v: %d\n%s\n%s", extra, code, stdout, stderr)
		}
		wantNoText(t, strings.Join(extra, " "), stdout+stderr, secrets...)
		if len(extra) > 0 && extra[0] == "--redact" {
			wantNoText(t, "redact", stdout+stderr, "demo/program", `"program"`, "registry.k8s.io/kube-scheduler:v1")
		}
	}
}

// A word that cannot be read is said whatever else on the line is not read, and
// nothing is said to be looked for in it.
func TestCompareComponentImageSaysEveryUnreadWord(t *testing.T) {
	switchCompare(t)
	side := func(release string) string {
		return deployment(upstreamImage("kube-apiserver", release), command("kube-apiserver"),
			`args: ["--v", "2", "--feature-gates=$(GATES)"]`, "env: [{name: GATES, valueFrom: {configMapKeyRef: {name: opts, key: gates}}}]")
	}
	code, text, _, stdout := ownRun(t, side("1.21.14"), side("1.22.0"))
	if code != ExitUnknown {
		t.Errorf("%d\n%s", code, stdout)
	}
	wantText(t, "unread word", text, "part of the command line comes from a variable or a file, which is not read, so it was not checked",
		"were looked for, in the words written out; other options")
}

// A check that holds a finding never says that nothing was asked.
func TestCompareFindingWithoutImageChange(t *testing.T) {
	switchCompare(t)
	side := deployment(upstreamImage("kube-apiserver", "1.23.17"), command("kube-apiserver", "--insecure-port=0"))
	args := []string{"--old", renderFile(t, "o.yaml", side), "--old-again", renderFile(t, "a.yaml", side),
		"--new", renderFile(t, "n.yaml", side+"---\napiVersion: v1\nkind: ConfigMap\nmetadata: {name: unrelated, namespace: demo}\n"),
		"--from", "kubernetes=1.23.17", "--to", "kubernetes=1.24.0", "--distribution", "official_upstream", "--rendered-for", "1.24"}
	for _, format := range []string{"human", "json"} {
		code, stdout, stderr := compareRun(t, append(args, "--format", format)...)
		if code != ExitBlocked {
			t.Fatalf("%d\n%s\n%s", code, stdout, stderr)
		}
		wantText(t, format, stdout, "kubernetes.removed-flag.kube-apiserver.insecure-port",
			"no application was checked beyond what the finding names")
		wantNoText(t, format, stdout, "nothing to ask", "none was asked", "had nothing to ask")
	}
}

// A step that newly reaches no release with a refusal looked for nothing.
func TestCompareComponentImageLookedForNothing(t *testing.T) {
	switchCompare(t)
	const nothing = "no option or feature gate was looked for, as this step newly reaches no release on which kube-scheduler was seen to refuse one"
	for name, releases := range map[string][2]string{
		"patch":     {"1.31.0", "1.31.2"},
		"downgrade": {"1.31.0", "1.30.0"},
	} {
		code, text, _, stdout := ownRun(t, scheduler(releases[0]), scheduler(releases[1]))
		if code != ExitUnknown {
			t.Errorf("%s: %d\n%s", name, code, stdout)
		}
		wantText(t, name, text, nothing)
		wantNoText(t, name, text, "were looked for")
	}
}

// The programs compare already asked the scan about, in the same plain shape.
func TestComparePlainDeploymentImageOnly(t *testing.T) {
	switchCompare(t)
	thanos := func(release string) string {
		return deployment("quay.io/thanos/thanos:v"+release, command("/bin/thanos"), "args: [receive, "+thanosRemovedFlag+"]")
	}
	code, text, _, stdout := ownRun(t, thanos("0.41.0"), thanos("0.42.4"))
	if code != ExitBlocked {
		t.Errorf("thanos: %d\n%s", code, stdout)
	}
	wantText(t, "thanos", text, thanosRemovedFlag)

	// No list of removed Prometheus options exists: named as not checked.
	prometheus := func(release string) string {
		return deployment("quay.io/prometheus/prometheus:v"+release, "args: [--alertmanager.timeout=10s]")
	}
	code, _, _, stdout = ownRun(t, prometheus("2.55.1"), prometheus("3.14.0"))
	if code != ExitUnknown {
		t.Errorf("prometheus: %d\n%s", code, stdout)
	}
	wantNoText(t, "prometheus", stdout, `"blocked": true`)

	// No list of removed environment variables exists: names only.
	const value = "s3cr3t-value-never-shown"
	program := func(release string) string {
		return deployment("docker.io/hashicorp/vault:"+release, "env: [{name: SKIP_SETCAP, value: 'true'}, {name: VAULT_TOKEN, value: "+value+"}]")
	}
	code, stdout, stderr := compareRun(t, stepArgs(t, program("1.21.4"), program("2.0.4"), "--format", "json")...)
	if code != ExitUnknown {
		t.Errorf("env: %d\n%s\n%s", code, stdout, stderr)
	}
	sum := sha256.Sum256([]byte(value))
	wantText(t, "env", stdout, "environment variables, which are not checked at all", "SKIP_SETCAP", "VAULT_TOKEN")
	wantNoText(t, "env", stdout+stderr, value, hex.EncodeToString(sum[:]), `"blocked": true`)
}
