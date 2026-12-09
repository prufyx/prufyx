// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// fakeWorld is the state the fakes of helm and of the cluster share: a hop
// run against it touches no cluster and no network.
type fakeWorld struct {
	// namespaces, releases and crds are what the cluster holds.
	namespaces map[string]bool
	releases   map[string]bool
	crds       map[string][]string
	// charts are the packages the repositories serve, by repository|name|version.
	charts map[string][]byte
	// pulls, installs and upgrades record what ran.
	pulls, installs, upgrades []string
	// created are the names of the objects created.
	created []string
	// refuse maps an object name to the refusal of the server.
	refuse map[string]clusterAnswer
	// crash makes the workloads crash; terminations counts the readings.
	crash        bool
	terminations int
	// readySeq, when set, is what the workloads read, one reading each.
	readySeq []bool
	readIdx  int
	// unreadyReason is what a workload that is not ready says.
	unreadyReason string
	// installOut and uninstallErr override the install and the uninstall.
	installOut   *helmOutcome
	uninstallErr error
	// info is what the cluster says of itself.
	info clusterInfo
	// now is the clock.
	now time.Time
	// env records the environment of every process.
	resolved map[string][]net.IP
	// objects are the objects a create made, by name: a second create of one
	// is refused AlreadyExists, as the server does. A namespace deleted takes
	// them.
	objects map[string]bool
	// webhookOut overrides the upgrade of the webhook control chart.
	webhookOut *helmOutcome
	// installCRD is a definition the install adds.
	installCRD string
	// uninstallHook runs when the release is uninstalled.
	uninstallHook func()
	// readyHook runs once, at the first reading of the workloads: what a
	// release registers at run time.
	readyHook func()
	// dryRunsOnCreated counts server dry runs of objects a create made.
	dryRunsOnCreated int
}

func newWorld() *fakeWorld {
	return &fakeWorld{
		namespaces: map[string]bool{"default": true, "kube-system": true, "kube-public": true, "kube-node-lease": true, "local-path-storage": true},
		releases:   map[string]bool{}, crds: map[string][]string{}, charts: map[string][]byte{}, refuse: map[string]clusterAnswer{},
		info: clusterInfo{Kind: true, ServerVersion: "v1.34.0", Architecture: "amd64", ContainerRuntimeVersion: "containerd://1.7.27", ClusterUID: "uid-1", Nodes: []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane"}}}},
		now:  time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC), unreadyReason: "Starting",
		resolved: map[string][]net.IP{"charts.example.io": {net.ParseIP("93.184.216.34")}},
	}
}

type fakeHelm struct{ w *fakeWorld }

func (f fakeHelm) Version(context.Context) (string, error) { return "v3.18.0", nil }

func (f fakeHelm) Pull(_ context.Context, repository, name, version, dir string) (string, error) {
	f.w.pulls = append(f.w.pulls, repository+"|"+name+"|"+version)
	data, ok := f.w.charts[repository+"|"+name+"|"+version]
	if !ok {
		return "", errors.New("no such chart")
	}
	path := filepath.Join(dir, name+"-"+version+".tgz")
	return path, os.WriteFile(path, data, 0o600)
}

// outcome is what the fake helm does with a package: the embedded controls
// stop where their versions say.
func (f fakeHelm) outcome(req helmRequest, upgrade bool) helmOutcome {
	data, _ := os.ReadFile(req.Package)
	meta, _ := readChartPackage(data)
	if !upgrade {
		if f.w.installOut != nil {
			return *f.w.installOut
		}
		f.w.installs = append(f.w.installs, meta.Name+" "+meta.Version)
		if f.w.installCRD != "" {
			f.w.crds[f.w.installCRD] = []string{"v1"}
		}
		f.w.namespaces[req.Namespace], f.w.releases[req.Namespace+"/"+req.Release] = true, true
		return helmOutcome{Kind: helmOK}
	}
	f.w.upgrades = append(f.w.upgrades, meta.Name+" "+meta.Version)
	switch meta.Version {
	case "0.3.0":
		return helmOutcome{Kind: helmRejected, Message: "values don't meet the specifications of the schema"}
	case "0.4.0":
		return helmOutcome{Kind: helmServerRefused, Reason: "Invalid", Object: "ConfigMap/Kindval_Control_Invalid", Message: "is invalid"}
	case "0.5.0":
		f.w.crash = true
		return helmOutcome{Kind: helmTimedOut}
	case "0.6.0":
		f.w.refuse["kindval-control-after"] = clusterAnswer{Outcome: answerRejected, Reason: "Invalid", Object: "ConfigMap/kindval-control-after", Message: "denied"}
	case "0.7.0":
		if f.w.webhookOut != nil {
			return *f.w.webhookOut
		}
		return helmOutcome{Kind: helmServerRefused, Reason: "InternalError", Message: "failed calling webhook"}
	}
	return helmOutcome{Kind: helmOK}
}

func (f fakeHelm) Install(_ context.Context, req helmRequest) helmOutcome {
	return f.outcome(req, false)
}
func (f fakeHelm) Upgrade(_ context.Context, req helmRequest) helmOutcome {
	return f.outcome(req, true)
}

func (f fakeHelm) Releases(context.Context) ([]string, error) {
	var out []string
	for r := range f.w.releases {
		out = append(out, r)
	}
	return out, nil
}

func (f fakeHelm) Uninstall(_ context.Context, release, namespace string) error {
	if f.w.uninstallErr != nil {
		return f.w.uninstallErr
	}
	delete(f.w.releases, namespace+"/"+release)
	f.w.crash, f.w.refuse = false, map[string]clusterAnswer{}
	if f.w.uninstallHook != nil {
		f.w.uninstallHook()
	}
	return nil
}

type fakeHopCluster struct{ w *fakeWorld }

func (c fakeHopCluster) Info(context.Context) (clusterInfo, error) { return c.w.info, nil }

func (c fakeHopCluster) Namespaces(context.Context) ([]string, error) {
	var out []string
	for n := range c.w.namespaces {
		out = append(out, n)
	}
	return out, nil
}

func (c fakeHopCluster) CRDs(context.Context) ([]HopCRDRef, error) {
	out := []HopCRDRef{}
	for n, v := range c.w.crds {
		out = append(out, HopCRDRef{Name: n, Versions: v})
	}
	return out, nil
}

func nameOf(manifest []byte) string {
	var m struct {
		Metadata struct {
			Name string `json:"name"`
		} `json:"metadata"`
	}
	_ = json.Unmarshal(manifest, &m)
	return m.Metadata.Name
}

func (c fakeHopCluster) answer(manifest []byte) clusterAnswer {
	if a, ok := c.w.refuse[nameOf(manifest)]; ok {
		return a
	}
	return clusterAnswer{Outcome: answerAccepted}
}

func (c fakeHopCluster) Create(_ context.Context, _ string, manifest []byte) clusterAnswer {
	a := c.answer(manifest)
	if a.Outcome == answerAccepted {
		if c.w.objects == nil {
			c.w.objects = map[string]bool{}
		}
		if c.w.objects[nameOf(manifest)] {
			return clusterAnswer{Outcome: answerRejected, Reason: "AlreadyExists", Object: "configmaps/" + nameOf(manifest), Message: "already exists"}
		}
		c.w.objects[nameOf(manifest)] = true
		c.w.created = append(c.w.created, nameOf(manifest))
	}
	return a
}

func (c fakeHopCluster) DryRun(_ context.Context, _ string, manifest []byte) clusterAnswer {
	// An apply of an object that a create made: counted, as the server takes it.
	if c.w.objects[nameOf(manifest)] {
		c.w.dryRunsOnCreated++
	}
	return c.answer(manifest)
}

func (c fakeHopCluster) Exists(context.Context, string, string, string, string) (bool, error) {
	return true, nil
}

func (c fakeHopCluster) Condition(context.Context, string, string, string, string, HopCondition) (bool, error) {
	return true, nil
}

func (c fakeHopCluster) Readiness(context.Context, string) (hopReadiness, error) {
	w := c.w
	if w.readyHook != nil {
		hook := w.readyHook
		w.readyHook = nil
		hook()
	}
	if w.readySeq != nil {
		v := w.readySeq[min(w.readIdx, len(w.readySeq)-1)]
		w.readIdx++
		if v {
			return hopReadiness{Ready: true}, nil
		}
		return hopReadiness{Unready: []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: c.w.unreadyReason}}}, nil
	}
	if w.crash {
		w.terminations++
		return hopReadiness{Unready: []UnreadyWorkload{{Workload: "Deployment/kindval-control", Container: "control", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 2 + w.terminations}}}, nil
	}
	return hopReadiness{Ready: true}, nil
}

func (c fakeHopCluster) Images(context.Context, string) ([]HopImage, error) {
	return []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "registry.k8s.io/pause@" + testDigest("a")}}, nil
}

func (c fakeHopCluster) DeleteNamespace(_ context.Context, namespace string) error {
	delete(c.w.namespaces, namespace)
	c.w.objects = nil
	return nil
}

func (c fakeHopCluster) DeleteCRDs(_ context.Context, names []string) error {
	for _, n := range names {
		delete(c.w.crds, n)
	}
	return nil
}

type fakeResolver struct{ w *fakeWorld }

func (r fakeResolver) LookupIP(_ context.Context, host string) ([]net.IP, error) {
	ips, ok := r.w.resolved[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return ips, nil
}

// fakeClock advances only when the runner sleeps.
type fakeClock struct{ w *fakeWorld }

func (c fakeClock) Now() time.Time        { return c.w.now }
func (c fakeClock) Sleep(d time.Duration) { c.w.now = c.w.now.Add(d) }

// testRunner is a runner on the fakes of a world.
func testRunner(t *testing.T, w *fakeWorld) *hopRunner {
	t.Helper()
	return &hopRunner{helm: fakeHelm{w}, cluster: fakeHopCluster{w}, resolver: fakeResolver{w}, clock: fakeClock{w}, workdir: t.TempDir()}
}

// testConfig is the cluster of the fakes: line 1.34 on a pinned node image.
func testConfig() hopRunConfig {
	img := lineImage("1.34")
	return hopRunConfig{Line: "1.34", Image: img, Observed: []string{"registry.example/node@" + imageDigest(img)}, ClusterConfigDigest: testDigest("9")}
}

// exampleChart is a package of the example chart at a version.
func exampleChart(t *testing.T, version string) []byte {
	t.Helper()
	pkg, err := buildChartPackage("example", map[string]string{"Chart.yaml": fmt.Sprintf("apiVersion: v2\nname: example\nversion: %s\nappVersion: %q\n", version, version)})
	if err != nil {
		t.Fatal(err)
	}
	return pkg
}

// exampleClaim is the fixture hop, example 1.0.0 to 2.0.0 from the public
// fixture repository, both packages pinned by version and sha256, served by
// the world.
func exampleClaim(t *testing.T, w *fakeWorld, id string) Claim {
	t.Helper()
	c := hopClaim(id, ExpectHopReady, "")
	for side, version := range map[string]string{"from": "1.0.0", "to": "2.0.0"} {
		pkg := exampleChart(t, version)
		w.charts["https://charts.example.io|example|"+version] = pkg
		setEnd(&c, side, HopChart{Repository: "https://charts.example.io", Name: "example", Version: version, SHA256: digestOf(pkg)}, version)
	}
	return c
}

// plainClaims is a v4 claims file of one line with exactly the given claims:
// no control joins it, so a run of the claims alone is judged on its own.
func plainClaims(claims ...Claim) Claims {
	return Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.34"}, Claims: claims}
}

// hopClaimsOf are the addon-hop claims of a v4 claims file, in order.
func hopClaimsOf(claims Claims) []Claim {
	var out []Claim
	for _, c := range claims.Claims {
		if c.Kind == KindAddonHop {
			out = append(out, c)
		}
	}
	return out
}

// runAndWrite runs the claims, writes the run file under a new runs
// directory and loads the directory as `evaluate` does.
func runAndWrite(t *testing.T, r *hopRunner, claims []Claim) (Runs, HopRun) {
	t.Helper()
	run, err := r.runHops(context.Background(), claims, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := writeHopRun(filepath.Join(dir, "hop-run.json"), run); err != nil {
		t.Fatal(err)
	}
	runs, err := loadRuns(dir)
	if err != nil {
		t.Fatal(err)
	}
	return runs, run
}

// evalAt evaluates a claims file on runs one minute after the run was taken.
func evalAt(t *testing.T, claims Claims, runs Runs, run HopRun) Results {
	t.Helper()
	taken, err := time.Parse(time.RFC3339, run.TakenAt)
	if err != nil {
		t.Fatal(err)
	}
	res := Evaluate(claims, runs, Provenance{}, taken.Add(time.Minute))
	checkReasons(t, "runner", res)
	return res
}

// decisionProjection is what two runs of one hop must agree on: the
// expectation, the observed value, the outcome, the chart digests, the values
// digest and the probes. No time enters it.
type decisionProjection struct {
	Expect, Observed, Outcome, Reason string
	FromSHA256, ToSHA256              string
	ValuesDigest                      string
	Probes                            []observedProbe
}

func projectionOf(t *testing.T, claim Claim, res Results, run HopRun) decisionProjection {
	t.Helper()
	cr := outcomes(res)[claim.ID]
	for _, h := range run.Hops {
		if h.ID == claim.ID {
			p := decisionProjection{Expect: claim.Expect, Observed: cr.Observed, Outcome: cr.Outcome, Reason: cr.Reason, FromSHA256: h.FromChart.SHA256, ToSHA256: h.ToChart.SHA256, ValuesDigest: h.ValuesDigest}
			for _, pr := range h.Probes {
				p.Probes = append(p.Probes, observedProbe{Kind: pr.Kind, When: pr.When, Target: pr.Target, Outcome: pr.Outcome})
			}
			return p
		}
	}
	t.Fatalf("no result of %s", claim.ID)
	return decisionProjection{}
}

// The embedded control scenario runs through the runner against the fakes:
// every control of the kind comes out as expected, an ordinary claim is
// confirmed, and the run file is the one `evaluate` accepts. Two runs from
// clean state, an hour apart, give one decision projection.
func TestHopRunnerControlsAndClaimAreAcceptedByEvaluate(t *testing.T) {
	var projections []map[string]decisionProjection
	for i := 0; i < 2; i++ {
		w := newWorld()
		w.now = w.now.Add(time.Duration(i) * time.Hour)
		claim := exampleClaim(t, w, "example.hop")
		claims := v4Claims(t, []string{"1.34"}, claim)
		hops := hopClaimsOf(claims)
		if len(hops) != 9 {
			t.Fatalf("%d hop claims", len(hops))
		}
		if err := hopPreflight(hops); err != nil {
			t.Fatal(err)
		}
		runs, run := runAndWrite(t, testRunner(t, w), hops)
		res := evalAt(t, claims, runs, run)
		for _, ctl := range res.Controls {
			if ctl.Kind == KindAddonHop && !ctl.OK {
				t.Errorf("control %s did not come out as expected: %+v", ctl.ID, ctl)
			}
		}
		if s, _ := summaryOf(res, KindAddonHop, "1.34"); s.State != ControlStateOK || s.True != 5 || s.False != 2 {
			t.Fatalf("hop controls on 1.34: %+v", s)
		}
		if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeConfirmed || got.Observed != ObservedReady {
			t.Fatalf("claim %+v", got)
		}
		if len(w.releases) != 0 || len(w.crds) != 0 || len(w.namespaces) != 5 {
			t.Errorf("the cluster is not clean after the run: %v %v %v", w.releases, w.crds, w.namespaces)
		}
		projection := map[string]decisionProjection{}
		for _, h := range hops {
			projection[h.ID] = projectionOf(t, h, res, run)
		}
		projections = append(projections, projection)
	}
	if !reflect.DeepEqual(projections[0], projections[1]) {
		t.Errorf("two runs from clean state differ:\n%+v\n%+v", projections[0], projections[1])
	}
}

// The embedded packages are built the same way every time, each is a chart of
// its own digest, and every template is YAML (or JSON for the schema).
func TestControlChartPackages(t *testing.T) {
	seen := map[string]string{}
	for version := range controlChartVersions {
		a, err1 := controlChartPackage(version)
		b, err2 := controlChartPackage(version)
		if err1 != nil || err2 != nil || !bytes.Equal(a, b) {
			t.Fatalf("%s: not built the same way twice: %v %v", version, err1, err2)
		}
		meta, err := readChartPackage(a)
		if err != nil || meta.Name != "kindval-control" || meta.Version != version || meta.AppVersion != version {
			t.Errorf("%s: meta %+v, %v", version, meta, err)
		}
		if other, dup := seen[digestOf(a)]; dup {
			t.Errorf("%s has the digest of %s", version, other)
		}
		seen[digestOf(a)] = version
		for name, body := range controlTemplates(version) {
			if strings.HasSuffix(name, ".json") {
				if !json.Valid([]byte(body)) {
					t.Errorf("%s %s is no JSON", version, name)
				}
				continue
			}
			dec := yaml.NewDecoder(strings.NewReader(body))
			for {
				var doc map[string]any
				if err := dec.Decode(&doc); err != nil {
					if !errors.Is(err, io.EOF) {
						t.Errorf("%s %s: %v", version, name, err)
					}
					break
				}
			}
		}
	}
	if _, err := controlChartPackage("0.1.1"); err == nil {
		t.Error("a version of no embedded chart was packaged")
	}
	if _, err := readChartPackage([]byte("not a package")); err == nil {
		t.Error("a file that is no package was read")
	}
}

// A chart repository on a private address, a numeric host or a wildcard-DNS
// host, one that resolves to a private address, and one that does not resolve,
// is refused before anything is fetched or touched, with the closed reason
// repository-refused.
func TestHopRepositoryIsCheckedBeforeAnyFetch(t *testing.T) {
	cases := map[string]struct {
		repository string
		resolve    []net.IP
		want       string
	}{
		"private address":      {"https://10.0.0.1/charts", nil, RepositoryPrivate},
		"loopback":             {"https://127.0.0.1/charts", nil, RepositoryPrivate},
		"numeric host":         {"https://0x7f.0.0.1/charts", nil, RepositoryPrivate},
		"octal host":           {"https://0177.0.0.1/charts", nil, RepositoryPrivate},
		"wildcard dns, dotted": {"https://10.0.0.1.nip.io/charts", nil, RepositoryPrivate},
		"wildcard dns, dashed": {"https://10-0-0-1.sslip.io/charts", nil, RepositoryPrivate},
		"wildcard dns service": {"https://charts.traefik.me/charts", nil, RepositoryPrivate},
		"oci private":          {"oci://192.168.1.5/charts", nil, RepositoryPrivate},
		"plain http":           {"http://charts.example.io/charts", nil, RepositoryPrivate},
		"credentials":          {"https://user@charts.example.io/charts", nil, RepositoryPrivate},
		"embedded for a claim": {embeddedChartRepository, nil, RepositoryPrivate},
		"resolves private":     {"https://charts.example.io", []net.IP{net.ParseIP("10.1.2.3")}, RepositoryPrivate},
		"resolves one private": {"https://charts.example.io", []net.IP{net.ParseIP("93.184.216.34"), net.ParseIP("192.168.0.9")}, RepositoryPrivate},
		"resolves shared":      {"https://charts.example.io", []net.IP{net.ParseIP("100.64.0.1")}, RepositoryPrivate},
		"resolves v6 loopback": {"https://charts.example.io", []net.IP{net.ParseIP("::1")}, RepositoryPrivate},
		"resolves mapped":      {"https://charts.example.io", []net.IP{net.ParseIP("::ffff:10.0.0.1")}, RepositoryPrivate},
		"does not resolve":     {"https://nowhere.example.io", nil, RepositoryUnresolved},
	}
	for name, tc := range cases {
		w := newWorld()
		if tc.resolve != nil {
			w.resolved["charts.example.io"] = tc.resolve
		}
		claim := exampleClaim(t, w, "example.hop")
		setEnd(&claim, "from", HopChart{Repository: tc.repository, Name: "example", Version: "1.0.0", SHA256: digestOf(exampleChart(t, "1.0.0"))}, "1.0.0")
		r := testRunner(t, w)
		h := r.runHop(context.Background(), claim, true)
		if h.RepositoryCheck != tc.want || len(w.pulls) != 0 || len(w.installs) != 0 || h.Stages != (HopStages{Install: StageSkipped, Ready: StageSkipped, Seed: StageSkipped, Upgrade: StageSkipped, After: StageSkipped}) {
			t.Errorf("%s: check %s, pulls %v, installs %v, stages %+v", name, h.RepositoryCheck, w.pulls, w.installs, h.Stages)
			continue
		}
		run := hopRunOn("1.34", h)
		res := Evaluate(Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.34"}, Claims: []Claim{claim}}, Runs{Hops: []HopRun{run}}, Provenance{}, hopNow)
		if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeError || got.Reason != ReasonRepositoryRefused {
			t.Errorf("%s: evaluated %+v", name, got)
		}
	}
	// A public repository passes.
	w := newWorld()
	r := testRunner(t, w)
	if got := r.repositoryCheck(context.Background(), "https://charts.example.io", false); got != RepositoryPublic {
		t.Errorf("public repository: %s", got)
	}
}

// Both chart packages are pinned: a claim without the pin is refused before
// anything runs, and a package whose digest or version differs from the pin
// stops the hop before anything is installed, with chart-digest-mismatch.
func TestHopChartsArePinned(t *testing.T) {
	w := newWorld()
	claim := exampleClaim(t, w, "example.hop")
	unpinned := claim
	setEnd(&unpinned, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0"}, "2.0.0")
	noVersion := claim
	setEnd(&noVersion, "from", HopChart{Repository: "https://charts.example.io", Name: "example", SHA256: digestOf(exampleChart(t, "1.0.0"))}, "1.0.0")
	option := claim
	setEnd(&option, "from", HopChart{Repository: "https://charts.example.io", Name: "--repo", Version: "1.0.0", SHA256: digestOf(exampleChart(t, "1.0.0"))}, "1.0.0")
	for name, c := range map[string]Claim{"unpinned": unpinned, "no version": noVersion, "name that is an option": option} {
		if err := hopPreflight([]Claim{c}); err == nil {
			t.Errorf("%s: preflight passed", name)
		}
	}
	if err := hopPreflight([]Claim{claim}); err != nil {
		t.Fatal(err)
	}

	for _, side := range []string{"from", "to"} {
		w := newWorld()
		claim := exampleClaim(t, w, "example.hop")
		version := map[string]string{"from": "1.0.0", "to": "2.0.0"}[side]
		// The repository serves another package than the pinned one.
		other, err := buildChartPackage("example", map[string]string{"Chart.yaml": fmt.Sprintf("apiVersion: v2\nname: example\nversion: %s\nappVersion: %q\n", version, version), "templates/extra.yaml": "x: 1\n"})
		if err != nil {
			t.Fatal(err)
		}
		w.charts["https://charts.example.io|example|"+version] = other
		r := testRunner(t, w)
		h := r.runHop(context.Background(), claim, true)
		if h.Failure != ReasonChartDigestMismatch || len(w.installs) != 0 || h.Stages.Install != StageSkipped {
			t.Errorf("%s: failure %q, installs %v, install %s", side, h.Failure, w.installs, h.Stages.Install)
		}
		run := hopRunOn("1.34", h)
		res := Evaluate(Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.34"}, Claims: []Claim{claim}}, Runs{Hops: []HopRun{run}}, Provenance{}, hopNow)
		if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeError || got.Reason != ReasonChartDigestMismatch {
			t.Errorf("%s: evaluated %+v", side, got)
		}
	}

	// A package of another version than the claim names, of another chart, and
	// one with another appVersion are all refused before an install.
	for name, change := range map[string]struct {
		pkgName, version, app, failure string
	}{
		"another version":    {"example", "1.0.1", "1.0.0", ReasonChartDigestMismatch},
		"another chart":      {"other", "1.0.0", "1.0.0", ReasonToolFailed},
		"another appVersion": {"example", "1.0.0", "9.9.9", ReasonChartAppVersionMismatch},
	} {
		w := newWorld()
		claim := exampleClaim(t, w, "example.hop")
		pkg, err := buildChartPackage("example", map[string]string{"Chart.yaml": fmt.Sprintf("apiVersion: v2\nname: %s\nversion: %s\nappVersion: %q\n", change.pkgName, change.version, change.app)})
		if err != nil {
			t.Fatal(err)
		}
		// The claim pins the digest of what the repository serves, so that
		// only the contents differ from the claim.
		setEnd(&claim, "from", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "1.0.0", SHA256: digestOf(pkg)}, "1.0.0")
		w.charts["https://charts.example.io|example|1.0.0"] = pkg
		h := testRunner(t, w).runHop(context.Background(), claim, true)
		if h.Failure != change.failure || len(w.installs) != 0 {
			t.Errorf("%s: failure %q, installs %v", name, h.Failure, w.installs)
		}
	}
}

// A seed that carries data, stringData or a Secret, a claim that names a
// private repository, or an embedded chart outside the controls, is refused
// before anything runs.
func TestHopPreflightRefusesWhatTheContractRefuses(t *testing.T) {
	w := newWorld()
	for name, object := range map[string]string{
		"data":       `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"data":{"k":"v"}}`,
		"stringData": `{"apiVersion":"v1","kind":"Thing","metadata":{"name":"x"},"spec":{"stringData":{"k":"v"}}}`,
		"secret":     `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`,
	} {
		c := exampleClaim(t, w, "example.hop")
		seededWith(object)(&c)
		if err := hopPreflight([]Claim{c}); err == nil {
			t.Errorf("%s: a seed with it passed", name)
		}
	}
	c := exampleClaim(t, w, "example.hop")
	setEnd(&c, "from", HopChart{Repository: embeddedChartRepository, Name: "kindval-control", Version: "0.1.0"}, "0.1.0")
	if err := hopPreflight([]Claim{c}); err == nil {
		t.Error("the embedded repository passed for a claim that is no control")
	}
	c = exampleClaim(t, w, "example.hop")
	setEnd(&c, "from", HopChart{Repository: "https://10.0.0.1/charts", Name: "example", Version: "1.0.0", SHA256: testDigest("a")}, "1.0.0")
	if err := hopPreflight([]Claim{c}); err == nil {
		t.Error("a private repository passed")
	}
}

// A failed install, a release that flaps, and a cluster that is not clean
// each end with a result no claim is decided on: nothing is upgraded after
// them, and what they leave is cleaned.
func TestHopFailedInstallFlappingAndDirtyClusterDecideNothing(t *testing.T) {
	decided := func(res Results, id string) bool {
		o := outcomes(res)[id].Outcome
		return o == OutcomeConfirmed || o == OutcomeRefuted
	}
	run := func(w *fakeWorld) (HopResult, Results, string) {
		claim := exampleClaim(t, w, "example.hop")
		claims := plainClaims(claim)
		runs, hr := runAndWrite(t, testRunner(t, w), []Claim{claim})
		res := evalAt(t, claims, runs, hr)
		return hr.Hops[0], res, claim.ID
	}

	// The install is refused by the server.
	w := newWorld()
	w.installOut = &helmOutcome{Kind: helmServerRefused, Reason: "Invalid", Message: "install refused"}
	h, res, id := run(w)
	if h.Stages.Install != StageFailed || h.Stages.Upgrade != StageSkipped || len(w.upgrades) != 0 || decided(res, id) || outcomes(res)[id].Reason != ReasonFromNotInstalled {
		t.Errorf("failed install: %+v, upgrades %v, %+v", h.Stages, w.upgrades, outcomes(res)[id])
	}

	// The release never stands twice in a row: it flaps.
	w = newWorld()
	w.readySeq = []bool{true, false, true, false, true, false}
	h, res, id = run(w)
	if h.Stages.Ready != StageNotReady || h.Stages.Upgrade != StageSkipped || len(w.upgrades) != 0 || decided(res, id) || outcomes(res)[id].Reason != ReasonFromNotReady {
		t.Errorf("flapping: %+v, upgrades %v, %+v", h.Stages, w.upgrades, outcomes(res)[id])
	}

	// The release stands twice and then falls: found after the seed and the
	// probes, before the upgrade.
	w = newWorld()
	w.readySeq = []bool{true, true, false}
	h, res, id = run(w)
	if h.Stages.Ready != StageNotReady || len(w.upgrades) != 0 || decided(res, id) {
		t.Errorf("falls after standing: %+v, upgrades %v, %+v", h.Stages, w.upgrades, outcomes(res)[id])
	}

	// A cluster that holds a namespace of its own, a definition the run did
	// not baseline, or a release is unverified: nothing is installed.
	for name, dirty := range map[string]func(w *fakeWorld){
		"namespace": func(w *fakeWorld) { w.namespaces["leftover"] = true },
		"release":   func(w *fakeWorld) { w.releases["other/other"] = true },
		"hop namespace": func(w *fakeWorld) {
			w.namespaces["hop"] = true
		},
	} {
		w = newWorld()
		dirty(w)
		h, res, id = run(w)
		if h.CleanBefore != CleanUnverified || len(w.installs) != 0 || decided(res, id) {
			t.Errorf("%s: %s, installs %v, %+v", name, h.CleanBefore, w.installs, outcomes(res)[id])
		}
	}

	// A cleanup that fails is a failure of the hop, and the claim is an error.
	w = newWorld()
	w.uninstallErr = errors.New("uninstall refused")
	h, res, id = run(w)
	if h.Failure != ReasonCleanupFailed || h.CleanupError == "" || outcomes(res)[id].Outcome != OutcomeError || outcomes(res)[id].Reason != ReasonCleanupFailed {
		t.Errorf("cleanup: %q %q, %+v", h.Failure, h.CleanupError, outcomes(res)[id])
	}
}

// A run that names another claim decides nothing: a result whose claim digest
// is another claim's, or a result of a claim whose content changed after the
// run, is an error claim-mismatch; a result under another id decides only the
// claim of that id, and then only when its digest says so.
func TestHopRunThatNamesAnotherClaimDecidesNothing(t *testing.T) {
	w := newWorld()
	claim := exampleClaim(t, w, "example.hop")
	runs, run := runAndWrite(t, testRunner(t, w), []Claim{claim})

	// The claim changed after the run.
	changed := claim
	changed.Subject.Values = json.RawMessage(`{"replicas":3}`)
	res := Evaluate(plainClaims(changed), runs, Provenance{}, hopNow)
	if got := outcomes(res)[claim.ID]; got.Outcome != OutcomeError || got.Reason != ReasonClaimMismatch {
		t.Errorf("changed claim: %+v", got)
	}

	// The result of one claim under the id of another.
	other := exampleClaim(t, w, "example.other")
	other.Subject.Values = json.RawMessage(`{"replicas":2}`)
	swapped := run
	swapped.Hops = append([]HopResult(nil), run.Hops...)
	swapped.Hops[0].ID = other.ID
	swapped = sealedRun(swapped)
	taken, _ := time.Parse(time.RFC3339, run.TakenAt)
	res = Evaluate(plainClaims(claim, other), Runs{Hops: []HopRun{swapped}}, Provenance{}, taken.Add(time.Minute))
	if got := outcomes(res)[other.ID]; got.Outcome != OutcomeError || got.Reason != ReasonClaimMismatch {
		t.Errorf("swapped id: %+v", got)
	}
	if got := outcomes(res)[claim.ID]; got.Reason != ReasonNoRun {
		t.Errorf("the original claim: %+v", got)
	}
}

// What helm and kubectl say is redacted before it is written: a run whose
// error holds a path, an address and a host is written without them, and the
// strict reader accepts the file. A box name is cleaned too.
func TestHopRunIsRedactedBeforeItIsWritten(t *testing.T) {
	before := redactBoxes
	redactBoxes = []string{"buildbox-1"}
	defer func() { redactBoxes = before }()
	w := newWorld()
	w.installOut = &helmOutcome{Kind: helmError, Message: "Get https://charts.internal.example:8443/index.yaml: dial tcp 10.1.2.3:443: connection refused, kubeconfig /home/someone/kc on buildbox-1"}
	claim := exampleClaim(t, w, "example.hop")
	r := testRunner(t, w)
	run, err := r.runHops(context.Background(), []Claim{claim}, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "run.json")
	if err := writeHopRun(path, run); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	for _, leak := range []string{"10.1.2.3", "/home/someone", "charts.internal.example", "buildbox-1"} {
		if bytes.Contains(data, []byte(leak)) {
			t.Errorf("the run file holds %q:\n%s", leak, data)
		}
	}
	runs, err := loadRuns(dir)
	if err != nil {
		t.Fatalf("the strict reader refuses the written file: %v", err)
	}
	if got := runs.Hops[0].Hops[0].Error; !strings.Contains(got, "<redacted>") {
		t.Errorf("nothing was redacted: %q", got)
	}
	// What only the final redaction can clean: a reason of a workload that is
	// not ready, which no tool message passes through.
	w = newWorld()
	w.readySeq, w.unreadyReason = []bool{false}, "failed to pull 10.9.9.9:5000/img, state in /var/lib/x/y"
	run, err = testRunner(t, w).runHops(context.Background(), []Claim{exampleClaim(t, w, "example.hop")}, testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if reason := run.Hops[0].Unready[0].Reason; strings.Contains(reason, "10.9.9.9") || strings.Contains(reason, "/var/lib") || !strings.Contains(reason, "<redacted>") {
		t.Errorf("the reason of an unready workload was written as it came: %q", reason)
	}
	dir2 := t.TempDir()
	if err := writeHopRun(filepath.Join(dir2, "run.json"), run); err != nil {
		t.Fatal(err)
	}
	if _, err := loadRuns(dir2); err != nil {
		t.Errorf("the strict reader refuses the written file: %v", err)
	}
	// A second write to the same path is refused.
	if err := writeHopRun(path, run); err == nil {
		t.Error("a run file was overwritten")
	}
}

// A run is refused whole, and no file is written, on a cluster that is not a
// kind cluster, one of another line than named, or a run whose own contract
// fails.
func TestHopRunRefusesWhatItCannotStandBehind(t *testing.T) {
	w := newWorld()
	claim := exampleClaim(t, w, "example.hop")
	w.info.Kind = false
	if _, err := testRunner(t, w).runHops(context.Background(), []Claim{claim}, testConfig()); err == nil || !strings.Contains(err.Error(), "not a kind cluster") {
		t.Errorf("not kind: %v", err)
	}
	w = newWorld()
	w.info.ServerVersion = "v1.35.0"
	if _, err := testRunner(t, w).runHops(context.Background(), []Claim{claim}, testConfig()); err == nil {
		t.Error("another line was run")
	}
	w = newWorld()
	w.info.ContainerRuntimeVersion = "containerd://10.0.0.1"
	if _, err := testRunner(t, w).runHops(context.Background(), []Claim{claim}, testConfig()); err == nil {
		t.Error("a runtime with an address was written")
	}
}

// The environment of helm and kubectl is the closed list, whatever the tool
// itself runs in, and a real process gets nothing else.
func TestHopProcessEnvironmentIsClosed(t *testing.T) {
	t.Setenv("AWS_SECRET_ACCESS_KEY", "secret")
	t.Setenv("KUBECONFIG", "/elsewhere")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid")
	var envs [][]string
	var names []string
	rec := func(_ context.Context, env []string, name string, args []string, _ []byte) ([]byte, []byte, int) {
		envs, names = append(envs, env), append(names, name)
		return []byte("{}"), nil, 0
	}
	env := hopEnv("/usr/bin", "/work")
	h, k := helmCLI{run: rec, env: env, kubeconfig: "/kc"}, kubectlCluster{run: rec, env: env, kubeconfig: "/kc"}
	ctx := context.Background()
	_, _ = h.Version(ctx)
	_, _ = h.Pull(ctx, "https://charts.example.io", "example", "1.0.0", t.TempDir())
	h.Install(ctx, helmRequest{Release: "r", Namespace: "n", Package: "p", Values: "v", Timeout: time.Minute})
	h.Upgrade(ctx, helmRequest{Release: "r", Namespace: "n", Package: "p", Values: "v", Timeout: time.Minute})
	_, _ = h.Releases(ctx)
	_ = h.Uninstall(ctx, "r", "n")
	_, _ = k.Namespaces(ctx)
	_, _ = k.CRDs(ctx)
	k.Create(ctx, "n", []byte("{}"))
	k.DryRun(ctx, "n", []byte("{}"))
	_, _ = k.Exists(ctx, "v1", "Service", "n", "s")
	_ = k.DeleteNamespace(ctx, "n")
	if len(envs) < 12 {
		t.Fatalf("only %d processes ran", len(envs))
	}
	allowed := map[string]bool{}
	for _, n := range hopEnvNames {
		allowed[n] = true
	}
	for i, e := range envs {
		for _, kv := range e {
			name, _, _ := strings.Cut(kv, "=")
			if !allowed[name] || strings.Contains(kv, "secret") || strings.Contains(kv, "proxy") || strings.Contains(kv, "elsewhere") {
				t.Errorf("%s got %q", names[i], kv)
			}
		}
	}
	if len(env) != len(hopEnvNames) {
		t.Errorf("env %v is not the closed list %v", env, hopEnvNames)
	}
	// A real process gets exactly what it is given.
	out, _, exit := execEnvRunner(ctx, []string{"PATH=/usr/bin:/bin", "HOME=/work"}, "env", nil, nil)
	if exit != 0 || strings.TrimSpace(string(out)) != "PATH=/usr/bin:/bin\nHOME=/work" {
		t.Errorf("env of a real process: exit %d, %q", exit, out)
	}
}

// helm and kubectl answers are read as the contract says: a refusal of the
// chart is helm-rejected, a refusal of the server names its reason and
// object, a timeout is no refusal, and an unreachable server is no answer.
func TestHopToolAnswersAreClassified(t *testing.T) {
	for _, tc := range []struct {
		name   string
		exit   int
		stderr string
		want   helmOutcome
	}{
		{"ok", 0, "", helmOutcome{Kind: helmOK}},
		{"schema", 1, "Error: UPGRADE FAILED: values don't meet the specifications of the schema(s)", helmOutcome{Kind: helmRejected}},
		{"template", 1, "Error: template: kindval-control/templates/x.yaml:1: bad", helmOutcome{Kind: helmRejected}},
		{"invalid", 1, `Error: UPGRADE FAILED: cannot patch "x" with kind ConfigMap: ConfigMap "Bad_Name" is invalid: metadata.name`, helmOutcome{Kind: helmServerRefused, Reason: "Invalid", Object: "ConfigMap/Bad_Name"}},
		{"webhook", 1, `Internal error occurred: failed calling webhook "unserved.kindval.test": no endpoints`, helmOutcome{Kind: helmServerRefused, Reason: "InternalError"}},
		{"timeout", 1, "Error: UPGRADE FAILED: timed out waiting for the condition", helmOutcome{Kind: helmTimedOut}},
		{"unreachable", 1, "Kubernetes cluster unreachable: connection refused", helmOutcome{Kind: helmError}},
		{"did not run", -1, "executable file not found", helmOutcome{Kind: helmError}},
		{"unknown", 1, "something else", helmOutcome{Kind: helmError}},
	} {
		got := classifyHelm(tc.exit, tc.stderr)
		if got.Kind != tc.want.Kind || got.Reason != tc.want.Reason || got.Object != tc.want.Object {
			t.Errorf("%s: %+v, want %+v", tc.name, got, tc.want)
		}
	}
	if a := answerOf(1, `Error from server (Invalid): error when creating "STDIN": ConfigMap "x" is invalid`); a.Outcome != answerRejected || a.Reason != "Invalid" || a.Object != "ConfigMap/x" {
		t.Errorf("rejected: %+v", a)
	}
	if a := answerOf(1, "Unable to connect to the server: connection refused"); a.Outcome != answerError {
		t.Errorf("unreachable: %+v", a)
	}
	if a := answerOf(0, ""); a.Outcome != answerAccepted {
		t.Errorf("accepted: %+v", a)
	}
}

// The readings of the cluster: a crash-looping container is an unready entry
// whose workload is the deployment, not the pod; a pod that cannot pull or be
// scheduled gives its failure; the nodes of a kind cluster are named by role.
func TestHopClusterReadings(t *testing.T) {
	const deployment = `{"items":[
	 {"kind":"Deployment","metadata":{"name":"app","generation":2},"spec":{"replicas":1},"status":{"observedGeneration":2,"replicas":1,"updatedReplicas":1,"availableReplicas":0}},
	 {"kind":"Pod","metadata":{"name":"app-5d9f8b6c5d-x2x9z","ownerReferences":[{"kind":"ReplicaSet","name":"app-5d9f8b6c5d"}]},"status":{"containerStatuses":[{"name":"c","ready":false,"restartCount":4,"state":{"waiting":{"reason":"CrashLoopBackOff"}},"lastState":{"terminated":{"exitCode":1}}}]}},
	 {"kind":"Pod","metadata":{"name":"job-x"},"status":{"phase":"Succeeded","containerStatuses":[{"name":"c","ready":false}]}}]}`
	var list workloadList
	if err := json.Unmarshal([]byte(deployment), &list); err != nil {
		t.Fatal(err)
	}
	rd := workloadsReady(list)
	if rd.Ready || len(rd.Unready) != 1 || rd.Unready[0].Workload != "Deployment/app" || rd.Unready[0].Container != "c" || rd.Unready[0].Terminations != 4 || rd.Unready[0].ExitCode != 1 || rd.Unready[0].Reason != "CrashLoopBackOff" {
		t.Errorf("crash loop: %+v", rd)
	}
	list = workloadList{}
	if err := json.Unmarshal([]byte(`{"items":[{"kind":"Deployment","metadata":{"name":"app","generation":1},"spec":{"replicas":2},"status":{"observedGeneration":1,"replicas":2,"updatedReplicas":2,"availableReplicas":2}},{"kind":"Pod","metadata":{"name":"p"},"status":{"containerStatuses":[{"name":"c","ready":false,"state":{"waiting":{"reason":"ImagePullBackOff"}}}]}}]}`), &list); err != nil {
		t.Fatal(err)
	}
	if rd = workloadsReady(list); !rd.Ready || rd.Failure != ReasonImagePullFailed {
		t.Errorf("pull: %+v", rd)
	}

	var nodes nodeList
	data := `{"items":[
	 {"metadata":{"name":"b-worker","labels":{}},"spec":{"providerID":"kind://docker/b/b-worker"},"status":{"nodeInfo":{"architecture":"amd64","containerRuntimeVersion":"containerd://2.1.1"}}},
	 {"metadata":{"name":"b-control-plane","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"providerID":"kind://docker/b/b-control-plane"},"status":{"nodeInfo":{"architecture":"amd64","containerRuntimeVersion":"containerd://2.1.1"}}}]}`
	if err := json.Unmarshal([]byte(data), &nodes); err != nil {
		t.Fatal(err)
	}
	got, arch, runtime, kind := nodesOf(nodes)
	if !kind || arch != "amd64" || runtime != "containerd://2.1.1" || len(got) != 2 || got[0].Name != "control-plane-0" || got[1].Name != "worker-0" {
		t.Errorf("nodes %+v %s %s %v", got, arch, runtime, kind)
	}
	if err := checkNodes(got); err != nil {
		t.Error(err)
	}
	nodes.Items[0].Spec.ProviderID = "aws:///zone/i-123"
	if _, _, _, kind = nodesOf(nodes); kind {
		t.Error("a node of another provider passed for kind")
	}
}

// publicAddress admits only global unicast addresses outside every reserved,
// shared and private range.
func TestPublicAddress(t *testing.T) {
	for ip, want := range map[string]bool{
		"93.184.216.34": true, "2606:4700::1111": true,
		"10.0.0.1": false, "172.16.0.1": false, "192.168.1.1": false, "127.0.0.1": false, "169.254.1.1": false, "0.0.0.0": false,
		"100.64.0.1": false, "198.18.0.1": false, "224.0.0.1": false, "::1": false, "fe80::1": false, "fc00::1": false, "::ffff:10.0.0.1": false, "2001:db8::1": false,
	} {
		if got := publicAddress(net.ParseIP(ip)); got != want {
			t.Errorf("%s: %v", ip, got)
		}
	}
}

// A hop whose control runs are the flapping and crash-loop ones decides on
// what the readings saw: restarts agree only on one exit code and three
// terminations.
func TestUnreadyTrackerAgreement(t *testing.T) {
	var tr unreadyTracker
	entry := func(code, terminations int) []UnreadyWorkload {
		return []UnreadyWorkload{{Workload: "Deployment/x", Container: "c", Reason: "CrashLoopBackOff", ExitCode: code, Terminations: terminations}}
	}
	tr.add(entry(1, 1))
	tr.add(entry(1, 2))
	if tr.list()[0].RestartsAgree {
		t.Error("agreeing under three terminations")
	}
	tr.add(entry(1, 3))
	if !tr.list()[0].RestartsAgree {
		t.Error("one exit code over three terminations does not agree")
	}
	tr.add(entry(137, 4))
	if tr.list()[0].RestartsAgree {
		t.Error("two exit codes agree")
	}
	tr.add(nil)
	if len(tr.list()) != 0 {
		t.Error("a container that is ready again is listed")
	}
}

// An image ID is recorded as the digest the runtime resolved: whatever form
// the runtime gives it, and none when it gives no digest.
func TestImageIDDigest(t *testing.T) {
	d := testDigest("a")
	for id, want := range map[string]string{
		d: d, "registry.k8s.io/pause@" + d: d, "docker-pullable://registry.k8s.io/pause@" + d: d, "containerd://" + d: d,
		"": "", "registry.k8s.io/pause": "", "registry.k8s.io/pause@sha256:short": "",
	} {
		got, ok := imageIDDigest(id)
		if (want == "") == ok || (ok && got != want) {
			t.Errorf("%q: %q %v, want %q", id, got, ok, want)
		}
	}
}

// A cluster on which the controls do not come out as expected decides no
// claim: when every install fails, the claim run beside them is not
// confirmed, and no control is as expected.
func TestHopControlsThatMisbehaveDecideNothing(t *testing.T) {
	w := newWorld()
	w.installOut = &helmOutcome{Kind: helmError, Message: "boom"}
	claim := exampleClaim(t, w, "example.hop")
	claims := v4Claims(t, []string{"1.34"}, claim)
	runs, run := runAndWrite(t, testRunner(t, w), hopClaimsOf(claims))
	res := evalAt(t, claims, runs, run)
	if got := outcomes(res)[claim.ID]; got.Outcome == OutcomeConfirmed || got.Outcome == OutcomeRefuted {
		t.Errorf("claim decided on a cluster whose controls failed: %+v", got)
	}
	for _, ctl := range res.Controls {
		if ctl.Kind == KindAddonHop && ctl.OK && ctl.ID != "control.addon-hop.webhook-unavailable" {
			t.Errorf("control %s came out as expected with no install: %+v", ctl.ID, ctl)
		}
	}
}
