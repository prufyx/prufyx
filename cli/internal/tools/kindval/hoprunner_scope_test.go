// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// recorder is an envRunner that keeps every call and answers what a test says.
type recorder struct {
	calls [][]string
	names []string
	reply func(args string) (string, int)
}

func (r *recorder) run(_ context.Context, _ []string, name string, args []string, _ []byte) ([]byte, []byte, int) {
	r.calls, r.names = append(r.calls, args), append(r.names, name)
	out, exit := "{}", 0
	if r.reply != nil {
		out, exit = r.reply(strings.Join(args, " "))
	}
	return []byte(out), nil, exit
}

// Every call of helm and kubectl that reaches the cluster is pinned to the
// context that was read once, whatever the current context of the file says
// later; a cluster object with no pinned context reads nothing.
func TestHopToolCallsArePinnedToOneContext(t *testing.T) {
	rec := &recorder{}
	env := hopEnv("/usr/bin", "/work")
	h := helmCLI{run: rec.run, env: env, kubeconfig: "/kc", context: "kind-one"}
	k := kubectlCluster{run: rec.run, env: env, kubeconfig: "/kc", context: "kind-one"}
	ctx := context.Background()
	h.Install(ctx, helmRequest{Release: "r", Namespace: "n", Package: "p", Values: "v", Timeout: time.Minute})
	h.Upgrade(ctx, helmRequest{Release: "r", Namespace: "n", Package: "p", Values: "v", Timeout: time.Minute})
	_, _ = h.Releases(ctx)
	_ = h.Uninstall(ctx, "r", "n")
	_, _ = k.Info(ctx)
	_, _ = k.Namespaces(ctx)
	_, _ = k.CRDs(ctx)
	k.Create(ctx, "n", []byte("{}"))
	k.DryRun(ctx, "n", []byte("{}"))
	_, _ = k.Exists(ctx, "v1", "Service", "n", "s")
	_, _ = k.Condition(ctx, "v1", "Service", "n", "s", HopCondition{Type: "Ready", Status: "True", TimeoutSeconds: 1})
	_, _ = k.Readiness(ctx, "n")
	_, _ = k.Images(ctx, "n")
	_ = k.DeleteNamespace(ctx, "n")
	_ = k.DeleteCRDs(ctx, []string{"a.example.io"})
	if len(rec.calls) < 14 {
		t.Fatalf("only %d calls", len(rec.calls))
	}
	for i, args := range rec.calls {
		flag := "--context"
		if rec.names[i] == "helm" {
			flag = "--kube-context"
		}
		pinned := false
		for j := 0; j+1 < len(args); j++ {
			if args[j] == flag && args[j+1] == "kind-one" {
				pinned = true
			}
		}
		if !pinned {
			t.Errorf("%s %v is not pinned to the context", rec.names[i], args)
		}
	}
	unpinned := kubectlCluster{run: rec.run, env: env, kubeconfig: "/kc"}
	if _, err := unpinned.Info(ctx); err == nil {
		t.Error("a cluster with no pinned context was read")
	}
}

// The server dry run of a writable probe is an apply: the before-seed exists,
// and a dry-run create of an existing object is refused AlreadyExists.
func TestHopWritableProbeIsAnApply(t *testing.T) {
	rec := &recorder{}
	k := kubectlCluster{run: rec.run, env: hopEnv("/usr/bin", "/work"), kubeconfig: "/kc", context: "kind-one"}
	k.DryRun(context.Background(), "n", []byte("{}"))
	args := strings.Join(rec.calls[0], " ")
	if !strings.Contains(args, " apply ") || !strings.Contains(args, "--dry-run=server") || strings.Contains(args, " create ") {
		t.Errorf("the dry run is %q", args)
	}
	// Through the runner, against a server that refuses a second create: the
	// writable probe of an object the before-seed made is accepted.
	w := newWorld()
	claim := exampleClaim(t, w, "example.hop")
	claim.Subject.Seed = nil
	seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`)(&claim)
	claim.Subject.Probes = append(claim.Subject.Probes, HopProbe{Probe: ProbeWritable, APIVersion: "v1", Kind: "ConfigMap", Name: "x"})
	if err := hopPreflight([]Claim{claim}); err != nil {
		t.Fatal(err)
	}
	h := testRunner(t, w).runHop(context.Background(), claim, true)
	found := false
	for _, p := range h.Probes {
		if p.Kind == ProbeWritable {
			found = true
			if p.Outcome != ProbeOK {
				t.Errorf("writable probe: %+v", p)
			}
		}
	}
	if !found || len(h.Rejections) != 0 {
		t.Errorf("probes %+v, rejections %+v", h.Probes, h.Rejections)
	}
	if w.dryRunsOnCreated == 0 {
		t.Error("no server dry run of an object that a create made")
	}
	// The fake server does refuse a second create.
	c := fakeHopCluster{w}
	if a := c.Create(context.Background(), "hop", []byte(`{"metadata":{"name":"again"}}`)); a.Outcome != answerAccepted {
		t.Fatalf("first create: %+v", a)
	}
	if a := c.Create(context.Background(), "hop", []byte(`{"metadata":{"name":"again"}}`)); a.Outcome != answerRejected || a.Reason != "AlreadyExists" {
		t.Errorf("second create: %+v", a)
	}
}

// A seed outside the namespace of the hop, or of a cluster-scoped kind, is
// refused before anything runs; a seed in the namespace passes.
func TestHopPreflightRefusesSeedsOutsideTheNamespace(t *testing.T) {
	w := newWorld()
	for name, object := range map[string]string{
		"other namespace":  `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"elsewhere"}}`,
		"cluster role":     `{"apiVersion":"rbac.authorization.k8s.io/v1","kind":"ClusterRole","metadata":{"name":"x"}}`,
		"namespace":        `{"apiVersion":"v1","kind":"Namespace","metadata":{"name":"x"}}`,
		"definition":       `{"apiVersion":"apiextensions.k8s.io/v1","kind":"CustomResourceDefinition","metadata":{"name":"x.example.io"}}`,
		"after, elsewhere": `{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x","namespace":"elsewhere"}}`,
	} {
		c := exampleClaim(t, w, "example.hop")
		seededWith(object)(&c)
		if err := hopPreflight([]Claim{c}); err == nil {
			t.Errorf("%s: a seed with it passed", name)
		}
		if _, err := testRunner(t, w).runHops(context.Background(), []Claim{c}, testConfig()); err == nil || len(w.pulls) != 0 {
			t.Errorf("%s: the runner took it: %v, pulls %v", name, err, w.pulls)
		}
	}
	c := exampleClaim(t, w, "example.hop")
	seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"hop"}}`)(&c)
	if err := hopPreflight([]Claim{c}); err != nil {
		t.Errorf("a seed in the namespace of the hop: %v", err)
	}
}

// The runner itself refuses a claim that is not pinned, whatever called it:
// nothing is fetched. A package that fails its pin leaves no text of its own in
// the run, and the digest is compared before the name is recorded.
func TestHopRunnerNeverFetchesWhatIsNotPinned(t *testing.T) {
	w := newWorld()
	claim := exampleClaim(t, w, "example.hop")
	setEnd(&claim, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0"}, "2.0.0")
	if _, err := testRunner(t, w).runHops(context.Background(), []Claim{claim}, testConfig()); err == nil {
		t.Error("an unpinned claim was run")
	}
	if len(w.pulls) != 0 || len(w.installs) != 0 {
		t.Errorf("pulls %v, installs %v", w.pulls, w.installs)
	}
	// Past the preflight, too: the fetch itself takes no empty pin. The pinned
	// from side may be fetched; the unpinned to side never is.
	h := testRunner(t, w).runHop(context.Background(), claim, true)
	if h.Failure != ReasonChartDigestMismatch || len(w.installs) != 0 {
		t.Errorf("failure %q, installs %v", h.Failure, w.installs)
	}
	for _, p := range w.pulls {
		if strings.HasSuffix(p, "|2.0.0") {
			t.Errorf("the unpinned package was fetched: %v", w.pulls)
		}
	}

	w = newWorld()
	claim = exampleClaim(t, w, "example.hop")
	other, err := buildChartPackage("other", map[string]string{"Chart.yaml": "apiVersion: v2\nname: other\nversion: 1.0.0\nappVersion: \"1.0.0\"\n"})
	if err != nil {
		t.Fatal(err)
	}
	w.charts["https://charts.example.io|example|1.0.0"] = other
	h = testRunner(t, w).runHop(context.Background(), claim, true)
	if h.Failure != ReasonChartDigestMismatch || h.FromChart.Name != "example" || h.FromChart.SHA256 != digestOf(other) {
		t.Errorf("failure %q, chart %+v", h.Failure, h.FromChart)
	}
}

// The to side of a hop is held to the repository rule too: a private to side
// is refused before anything is fetched, from side public or not.
func TestHopToSideRepositoryIsChecked(t *testing.T) {
	for _, repository := range []string{"https://10.0.0.1/charts", "http://charts.example.io/charts", "https://user@charts.example.io/charts"} {
		w := newWorld()
		claim := exampleClaim(t, w, "example.hop")
		setEnd(&claim, "to", HopChart{Repository: repository, Name: "example", Version: "2.0.0", SHA256: digestOf(exampleChart(t, "2.0.0"))}, "2.0.0")
		h := testRunner(t, w).runHop(context.Background(), claim, true)
		if h.RepositoryCheck != RepositoryPrivate || len(w.pulls) != 0 || len(w.installs) != 0 {
			t.Errorf("%s: check %s, pulls %v, installs %v", repository, h.RepositoryCheck, w.pulls, w.installs)
		}
	}
	w := newWorld()
	w.resolved["to.example.io"] = []net.IP{net.ParseIP("10.1.2.3")}
	claim := exampleClaim(t, w, "example.hop")
	setEnd(&claim, "to", HopChart{Repository: "https://to.example.io", Name: "example", Version: "2.0.0", SHA256: digestOf(exampleChart(t, "2.0.0"))}, "2.0.0")
	if h := testRunner(t, w).runHop(context.Background(), claim, true); h.RepositoryCheck != RepositoryPrivate || len(w.pulls) != 0 {
		t.Errorf("a to side that resolves private: %s, pulls %v", h.RepositoryCheck, w.pulls)
	}
}

// A cluster is a kind cluster only when the context says kind- and every node
// says kind://: either alone is not enough.
func TestHopClusterNeedsBothSignsOfKind(t *testing.T) {
	nodes := func(provider string) string {
		return fmt.Sprintf(`{"items":[{"metadata":{"name":"c-control-plane","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"providerID":%q},"status":{"nodeInfo":{"architecture":"amd64","containerRuntimeVersion":"containerd://2.1.1"}}}]}`, provider)
	}
	for name, tc := range map[string]struct {
		context, provider string
		want              bool
	}{
		"both":               {"kind-one", "kind://docker/c/c-control-plane", true},
		"context of another": {"prod-one", "kind://docker/c/c-control-plane", false},
		"nodes of another":   {"kind-one", "aws:///zone/i-1", false},
		"no provider":        {"kind-one", "", false},
	} {
		rec := &recorder{reply: func(args string) (string, int) {
			switch {
			case strings.Contains(args, "/version"):
				return `{"gitVersion":"v1.34.0"}`, 0
			case strings.Contains(args, "namespace"):
				return `{"metadata":{"uid":"u1"}}`, 0
			case strings.Contains(args, "nodes"):
				return nodes(tc.provider), 0
			}
			return "{}", 0
		}}
		k := kubectlCluster{run: rec.run, env: hopEnv("/usr/bin", "/work"), kubeconfig: "/kc", context: tc.context}
		info, err := k.Info(context.Background())
		if err != nil || info.Kind != tc.want {
			t.Errorf("%s: kind %v, %v", name, info.Kind, err)
		}
	}
}

// kubectl prints an Invalid refusal as The Kind "name" is invalid, without a
// prefix; Forbidden and AlreadyExists name the lower-case plural resource.
func TestHopKubectlRefusalsAreRead(t *testing.T) {
	for _, tc := range []struct {
		msg                     string
		outcome, reason, object string
	}{
		{`The Deployment "x" is invalid: spec.replicas: Invalid value: -1`, answerRejected, "Invalid", "Deployment/x"},
		{`Error from server (Invalid): error when creating "STDIN": ConfigMap "x" is invalid`, answerRejected, "Invalid", "ConfigMap/x"},
		{`Error from server (Forbidden): error when creating "STDIN": configmaps "x" is forbidden: policy`, answerRejected, "Forbidden", "configmaps/x"},
		{`Error from server (AlreadyExists): error when creating "STDIN": configmaps "x" already exists`, answerRejected, "AlreadyExists", "configmaps/x"},
		{`Unable to connect to the server: dial tcp: connection refused`, answerError, "", ""},
		{`something else`, answerError, "", ""},
	} {
		a := answerOf(1, tc.msg)
		if a.Outcome != tc.outcome || a.Reason != tc.reason || a.Object != tc.object {
			t.Errorf("%q: %+v", tc.msg, a)
		}
	}
}

// Cleanup deletes every non-baseline definition recorded up to its start,
// whoever made it; one that appears later is left in place, and is a failure
// of the hop.
func TestHopCleanupDeletesOnlyWhatTheHopRecorded(t *testing.T) {
	w := newWorld()
	w.installCRD = "mine.example.io"
	claim := exampleClaim(t, w, "example.hop")
	h := testRunner(t, w).runHop(context.Background(), claim, true)
	if len(w.crds) != 0 || h.CleanupError != "" || h.Failure != "" {
		t.Errorf("crds %v, cleanup %q, failure %q", w.crds, h.CleanupError, h.Failure)
	}

	w = newWorld()
	claim = exampleClaim(t, w, "example.hop")
	w.uninstallHook = func() { w.crds["not-mine.example.io"] = []string{"v1"} }
	h = testRunner(t, w).runHop(context.Background(), claim, true)
	if _, left := w.crds["not-mine.example.io"]; !left {
		t.Error("a definition the hop did not record was deleted")
	}
	if h.Failure != ReasonCleanupFailed || h.CleanupError == "" {
		t.Errorf("failure %q, cleanup %q", h.Failure, h.CleanupError)
	}

	// A definition the release registers after install, once it is ready, is
	// recorded and removed, and the hop is not cleanup-failed.
	w = newWorld()
	claim = exampleClaim(t, w, "example.hop")
	w.readyHook = func() { w.crds["late.example.io"] = []string{"v1"} }
	h = testRunner(t, w).runHop(context.Background(), claim, true)
	if _, left := w.crds["late.example.io"]; left {
		t.Error("a definition registered at run time was left")
	}
	if h.Failure == ReasonCleanupFailed || h.CleanupError != "" {
		t.Errorf("failure %q, cleanup %q", h.Failure, h.CleanupError)
	}

	// A release that never gets ready returns before the reads at from: the
	// note at the start of cleanup alone records the late definition.
	w = newWorld()
	claim = exampleClaim(t, w, "example.hop")
	w.readySeq = []bool{false}
	w.readyHook = func() { w.crds["late2.example.io"] = []string{"v1"} }
	h = testRunner(t, w).runHop(context.Background(), claim, true)
	if _, left := w.crds["late2.example.io"]; left {
		t.Error("a definition registered while the release was unready was left")
	}
	if h.Failure == ReasonCleanupFailed || h.CleanupError != "" {
		t.Errorf("failure %q, cleanup %q", h.Failure, h.CleanupError)
	}

	// One registered only during the uninstall is not recorded: stray.
	w = newWorld()
	claim = exampleClaim(t, w, "example.hop")
	w.uninstallHook = func() { w.crds["during.example.io"] = []string{"v1"} }
	h = testRunner(t, w).runHop(context.Background(), claim, true)
	if _, left := w.crds["during.example.io"]; !left || h.Failure != ReasonCleanupFailed {
		t.Errorf("left %v, failure %q", left, h.Failure)
	}
}

// Each cluster-scoped kind of the closed list is refused as a seed.
func TestHopPreflightRefusesMoreClusterScopedKinds(t *testing.T) {
	w := newWorld()
	for _, kind := range []string{"VolumeAttributesClass", "ServiceCIDR", "IPAddress", "StorageVersionMigration", "DeviceTaintRule", "ClusterCIDR"} {
		c := exampleClaim(t, w, "example.hop")
		seededWith(`{"apiVersion":"example.io/v1","kind":"` + kind + `","metadata":{"name":"x"}}`)(&c)
		if err := hopPreflight([]Claim{c}); err == nil {
			t.Errorf("%s: a seed of it passed", kind)
		}
	}
}

// The webhook control is as expected only when the upgrade is refused by an
// unavailable webhook; a plain tool error at the upgrade is not.
func TestHopWebhookControlNeedsTheWebhookRefusal(t *testing.T) {
	run := func(w *fakeWorld) Results {
		claim := exampleClaim(t, w, "example.hop")
		claims := v4Claims(t, []string{"1.34"}, claim)
		runs, hr := runAndWrite(t, testRunner(t, w), hopClaimsOf(claims))
		return evalAt(t, claims, runs, hr)
	}
	res := run(newWorld())
	if ctl := controlsByID(res)["control.addon-hop.webhook-unavailable"]; !ctl.OK {
		t.Errorf("the webhook control with the webhook refusal: %+v", ctl)
	}
	w := newWorld()
	w.webhookOut = &helmOutcome{Kind: helmError, Message: "boom"}
	res = run(w)
	if ctl := controlsByID(res)["control.addon-hop.webhook-unavailable"]; ctl.OK {
		t.Errorf("the webhook control came out as expected without the webhook refusal: %+v", ctl)
	}
}
