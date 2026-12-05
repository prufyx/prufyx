// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// hopNow is when the fixtures are evaluated: an hour after their runs were
// taken.
var hopNow = time.Date(2026, 12, 5, 14, 0, 0, 0, time.UTC)

// testDigest is a well-formed digest of one repeated hex digit.
func testDigest(digit string) string {
	return "sha256:" + strings.Repeat(digit, 64)
}

// recordProvenance is what a record needs: the digests of the binary, the
// log and the claims file.
var recordProvenance = Provenance{Prufyx: Binary{Commit: strings.Repeat("a", 40), SHA256: testDigest("1")}, LogDigest: testDigest("2"), ClaimsDigest: testDigest("3")}

// hopClaim is an addon-hop claim of the fixture hop: example 1.0.0 -> 2.0.0
// from https://charts.example.io, release example in namespace hop, values
// {"replicas":1}, one readable probe at to, no seed unless a test adds one.
func hopClaim(id, expect, blocker string) Claim {
	s := Subject{}
	s.Project, s.Repo, s.Component, s.Profile = "example", "github.com/example/example", "pkg:github/example/example", "default"
	s.From = rawObject(HopEnd{Chart: HopChart{Repository: "https://charts.example.io", Name: "example"}, AppVersion: "1.0.0"})
	s.To = rawObject(HopEnd{Chart: HopChart{Repository: "https://charts.example.io", Name: "example"}, AppVersion: "2.0.0"})
	s.ReleaseName, s.Namespace, s.Values, s.Blocker = "example", "hop", json.RawMessage(`{"replicas":1}`), blocker
	s.Probes = []HopProbe{{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "example"}}
	return Claim{ID: id, Kind: KindAddonHop, Subject: s, Expect: expect}
}

// setEnd replaces one chart side of a claim.
func setEnd(c *Claim, side string, chart HopChart, appVersion string) {
	end := rawObject(HopEnd{Chart: chart, AppVersion: appVersion})
	if side == "from" {
		c.Subject.From = end
		return
	}
	c.Subject.To = end
}

// predicate is a change that adds one predicate to the claim.
func predicate(pointer string) func(*Claim) {
	return func(c *Claim) {
		c.Subject.Predicates = []HopPredicate{{Pointer: pointer, Value: json.RawMessage(`1`)}}
	}
}

// seededWith is a change that makes the seed one object.
func seededWith(object string) func(*Claim) {
	return func(c *Claim) {
		c.Subject.Seed = []json.RawMessage{json.RawMessage(object)}
	}
}

// probedWith is a change that makes the probes one probe.
func probedWith(p HopProbe) func(*Claim) {
	return func(c *Claim) {
		c.Subject.Probes = []HopProbe{p}
	}
}

// chartRead is a chart side as a run read it: what the claim pins, else the
// version and the digest given.
func chartRead(end HopEnd, version, digest string) HopChartRef {
	if end.Chart.Version != "" {
		version = end.Chart.Version
	}
	if end.Chart.SHA256 != "" {
		digest = end.Chart.SHA256
	}
	return HopChartRef{Repository: end.Chart.Repository, Name: end.Chart.Name, Version: version, AppVersion: end.AppVersion, SHA256: digest}
}

// hopReady is the result of a hop that ended ready, bound to its claim: the
// claim's digests, one ok probe result per probe and per after-seed, and one
// created entry per before-seed.
func hopReady(c Claim) HopResult {
	s := c.Subject
	from, _ := hopEnd(s.From)
	to, _ := hopEnd(s.To)
	h := HopResult{}
	h.ID, h.ClaimDigest, h.Project, h.Profile, h.Release, h.Namespace = c.ID, claimDigest(c), s.Project, s.Profile, s.ReleaseName, s.Namespace
	h.ValuesDigest, h.SeedDigest, h.ProbesDigest = valuesDigest(s), seedDigest(s), probesDigest(s)
	h.CleanBefore, h.RepositoryCheck = CleanFresh, RepositoryPublic
	h.FromChart = chartRead(from, "1.0.0", testDigest("a"))
	h.ToChart = chartRead(to, "2.0.0", testDigest("b"))
	h.Stages = HopStages{Install: StageInstalled, Ready: StageReady, Seed: StageAccepted, Upgrade: StageUpgraded, After: StageReady}
	h.SeedObjects, h.Probes, h.Rejections, h.Unready = []SeedObjectResult{}, []HopProbeResult{}, []HopRejection{}, []UnreadyWorkload{}
	h.Images = HopImages{From: []HopImage{}, To: []HopImage{}}
	h.CRDs = HopCRDs{From: []HopCRDRef{}, To: []HopCRDRef{}, Removed: []string{}, Leftover: []string{}}
	heads, _ := seedHeads(s.Seed)
	for _, hd := range heads {
		if hd.Metadata == nil {
			continue
		}
		if hd.After {
			h.Probes = append(h.Probes, HopProbeResult{Kind: ProbeCreateAfter, When: WhenAfter, Target: probeTarget(hd.APIVersion, hd.Kind, hd.Metadata.Name), Outcome: ProbeOK})
			continue
		}
		h.SeedObjects = append(h.SeedObjects, SeedObjectResult{API: hd.APIVersion + " " + hd.Kind, Name: hd.Metadata.Name, Outcome: "created"})
	}
	for _, p := range s.Probes {
		h.Probes = append(h.Probes, HopProbeResult{Kind: p.Probe, When: p.when(), Target: p.target(s.Namespace), Outcome: ProbeOK})
	}
	return h
}

// hopRunOnAt is a hop run on the given line, taken at the given time,
// proven to run its image, holding the results; its digests are the ones
// the evaluation recomputes.
func hopRunOnAt(line, takenAt string, hops ...HopResult) HopRun {
	run := HopRun{}
	run.Schema, run.Line, run.Image = HopRunSchema, line, lineImage(line)
	run.ObservedImageDigests = []string{"registry.example/node@" + imageDigest(run.Image)}
	run.ServerVersion, run.HelmVersion, run.TakenAt = "v"+line+".0", "v3.18.0", takenAt
	run.Architecture, run.ContainerRuntimeVersion, run.ClusterConfigDigest = "amd64", "containerd://1.7.27", testDigest("9")
	run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane"}}}
	run.Hops = append([]HopResult(nil), hops...)
	for i := range run.Hops {
		run.Hops[i].ObservationDigest = observationDigest(run.Hops[i])
	}
	return sealedRun(run)
}

// hopRunOn is a hop run taken an hour before the fixtures are evaluated.
func hopRunOn(line string, hops ...HopResult) HopRun {
	return hopRunOnAt(line, "2026-12-05T13:00:00Z", hops...)
}

// hopRuns are runs of nothing but the given hop results on line 1.32.
func hopRuns(hops ...HopResult) Runs {
	return Runs{Snapshots: map[string]Snapshot{}, Verdicts: map[string]VerdictRun{}, Hops: []HopRun{hopRunOn("1.32", hops...)}}
}

// hopControlResults are the results that make every hop control come out as
// expected: the ready control ends ready, each blocker control stops at its
// blocker, the webhook control is refused transiently, and the two false
// controls come ready.
func hopControlResults() []HopResult {
	controls := addonHopControls()
	results := make([]HopResult, 0, len(controls))
	for _, c := range controls {
		h := hopReady(c)
		switch c.ID {
		case "control.addon-hop.helm-rejected":
			h.Stages.Upgrade = StageHelmRejected
		case "control.addon-hop.apply-rejected":
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "Invalid", Object: "Deployment.kindval-control", Deterministic: true}}
		case "control.addon-hop.crash-loop":
			h.Stages.After = StageNotReady
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/kindval-control", Container: "control", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true}}
		case "control.addon-hop.probe-rejected":
			h.Probes[0].Outcome = ProbeRejected
			h.Rejections = []HopRejection{{Stage: h.Probes[0].Target, Reason: "Invalid", Object: h.Probes[0].Target, Deterministic: true}}
		case "control.addon-hop.webhook-unavailable":
			h.Stages.Upgrade = StageApplyRejected
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "Failed", Object: "Deployment.kindval-control", Deterministic: false}}
		}
		results = append(results, h)
	}
	return results
}

// v4Claims is a v4 claims file of the given lines: the claims plus every
// reviewed control of their kinds, the hop controls included.
func v4Claims(t *testing.T, lines []string, claims ...Claim) Claims {
	t.Helper()
	c := Claims{Schema: ClaimsSchemaV4, Lines: lines, Claims: append([]Claim(nil), claims...)}
	entries, err := loadControls()
	if err != nil {
		t.Fatal(err)
	}
	c.Claims = append(c.Claims, reviewedControls(entries, lines, claimKinds(claims))...)
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

// scenarioJSON is a project's hop claims in the shape a scenario file has:
// schema v4, no lines, no control member, merged by `kindval claims --crd`.
const scenarioJSON = `{
  "schema": "prufyx.io/kind-val-claims/v4",
  "claims": [{
    "id": "example.hop.1.0.0-to-2.0.0.default",
    "kind": "addon-hop",
    "subject": {
      "project": "example", "repo": "github.com/example/example", "component": "pkg:github/example/example", "profile": "default",
      "from": {"chart": {"repository": "https://charts.example.io", "name": "example"}, "appVersion": "1.0.0"},
      "to": {"chart": {"repository": "https://charts.example.io", "name": "example", "sha256": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}, "appVersion": "2.0.0"},
      "release": "example", "namespace": "hop", "timeoutSeconds": 600,
      "sourceCommit": {"from": "1111111111111111111111111111111111111111", "to": "2222222222222222222222222222222222222222"},
      "values": {"crds": {"enabled": true}},
      "predicates": [{"pointer": "/crds/enabled", "value": true}],
      "seed": [
        {"apiVersion": "example.io/v1", "kind": "Issuer", "metadata": {"name": "hop-selfsigned"}, "spec": {"selfSigned": {}}},
        {"apiVersion": "example.io/v1", "kind": "Certificate", "metadata": {"name": "hop-tls", "namespace": "hop"}, "spec": {"secretName": "hop-tls"}},
        {"apiVersion": "example.io/v1", "kind": "Certificate", "metadata": {"name": "hop-tls-after"}, "after": true, "spec": {"secretName": "hop-tls-after"}}
      ],
      "probes": [
        {"probe": "condition", "when": "from", "apiVersion": "example.io/v1", "kind": "Certificate", "name": "hop-tls", "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 180}},
        {"probe": "writable", "apiVersion": "example.io/v1", "kind": "Certificate", "name": "hop-tls"},
        {"probe": "condition", "apiVersion": "example.io/v1", "kind": "Certificate", "name": "hop-tls-after", "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 180}},
        {"probe": "readable", "apiVersion": "v1", "kind": "Service", "name": "example", "namespace": "other"}
      ]
    },
    "expect": "ready",
    "ruleId": "example.rule",
    "evidence": {"line": "2.0", "attestation": "crd.custom_resource_versions"}
  }]
}`

// A project's hop claims come in a v4 file with no lines and no controls;
// `kindval claims --crd` merges it into a v4 run with the hop controls, and
// refuses it for a v1 or v2 run. A v3 file is refused whole: its name is
// unknown.
func TestScenarioFileMergesIntoAV4Run(t *testing.T) {
	dir := t.TempDir()
	scenario := filepath.Join(dir, "scenario.json")
	if err := os.WriteFile(scenario, []byte(scenarioJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := loadExtraClaims(scenario)
	if err != nil {
		t.Fatal(err)
	}
	c := merged.Claims[0]
	if len(merged.Claims) != 1 || c.Kind != KindAddonHop || c.RuleID != "example.rule" || c.Subject.ReleaseName != "example" || c.Subject.Release != nil || c.Subject.SourceCommit == nil || c.Subject.SourceCommit.To != strings.Repeat("2", 40) {
		t.Fatalf("merged %+v", merged)
	}
	if c.Subject.Probes[1].when() != WhenAfter || c.Subject.Probes[1].target("hop") != "example.io/v1 Certificate hop-tls" || c.Subject.Probes[3].target("hop") != "v1 Service other/example" {
		t.Fatalf("probes %+v", c.Subject.Probes)
	}
	out := filepath.Join(dir, "claims.json")
	if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", scenario, "--schema", "v4", "--out", out}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("v4 exit %d", code)
	}
	claims, err := loadClaims(out)
	if err != nil {
		t.Fatal(err)
	}
	controls := 0
	for _, c := range claims.Claims {
		if c.Kind == KindAddonHop && c.Control != "" {
			controls++
		}
	}
	if claims.Schema != ClaimsSchemaV4 || controls != 8 {
		t.Fatalf("schema %s, %d hop controls", claims.Schema, controls)
	}
	for _, schema := range []string{"v1", "v2"} {
		if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", scenario, "--schema", schema, "--out", out}, os.Stdout, os.Stderr); code != 1 {
			t.Errorf("%s run merged addon-hop claims: exit %d", schema, code)
		}
	}
	draft := filepath.Join(dir, "draft.json")
	if err := os.WriteFile(draft, []byte(strings.Replace(scenarioJSON, "claims/v4", "claims/v3", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadExtraClaims(draft); err == nil || !strings.Contains(err.Error(), "schema") {
		t.Errorf("a v3 file was not refused as an unknown schema: %v", err)
	}
	if _, err := loadClaims(draft); err == nil {
		t.Error("a v3 claims file was read")
	}
}

// The scenario example is a valid claim; one broken member is refused.
func TestAddonHopSubjectValidation(t *testing.T) {
	if err := validateAddonHop(hopClaim("example.hop", ExpectHopReady, "")); err != nil {
		t.Fatal(err)
	}
	base := hopClaim("example.hop", ExpectHopReady, "")
	afterSeed := json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x"}}`)
	beforeSeed := json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"elsewhere"}}`)
	writable := func(c *Claim) {
		c.Subject.Probes = append(c.Subject.Probes, HopProbe{Probe: ProbeWritable, APIVersion: "v1", Kind: "ConfigMap", Name: "x"})
	}
	cases := []struct {
		// name of the case.
		name string
		// breakIt breaks one member of the claim.
		breakIt func(*Claim)
	}{
		{"id with slash", func(c *Claim) { c.ID = "a/b" }},
		{"id starting with dot", func(c *Claim) { c.ID = ".hidden" }},
		{"project not a slug", func(c *Claim) { c.Subject.Project = "Example" }},
		{"repo not github", func(c *Claim) { c.Subject.Repo = "gitlab.com/example/example" }},
		{"component of another owner", func(c *Claim) { c.Subject.Component = "pkg:github/other/example" }},
		{"profile empty", func(c *Claim) { c.Subject.Profile = "" }},
		{"release not a label", func(c *Claim) { c.Subject.ReleaseName = "Hop" }},
		{"namespace not a label", func(c *Claim) { c.Subject.Namespace = "a/b" }},
		{"release object", func(c *Claim) { c.Subject.Release = &CRDRelease{} }},
		{"missing from", func(c *Claim) { c.Subject.From = nil }},
		{"repository http", func(c *Claim) {
			setEnd(c, "from", HopChart{Repository: "http://charts.example.io", Name: "example"}, "1.0.0")
		}},
		{"repository with credentials", func(c *Claim) {
			setEnd(c, "from", HopChart{Repository: "https://user@charts.example.io", Name: "example"}, "1.0.0")
		}},
		{"repository with query", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://charts.example.io/x?y", Name: "example"}, "2.0.0")
		}},
		{"repository without a dot", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://charts/example", Name: "example"}, "2.0.0")
		}},
		{"repository on an address", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://10.0.0.1/charts", Name: "example"}, "2.0.0")
		}},
		{"repository on localhost", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://localhost/charts", Name: "example"}, "2.0.0")
		}},
		{"repository on a private suffix", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.lan.internal.example.home", Name: "example"}, "2.0.0")
		}},
		{"embedded repository outside a control", func(c *Claim) {
			setEnd(c, "from", HopChart{Repository: embeddedChartRepository, Name: "kindval-control", Version: "0.1.0"}, "0.1.0")
		}},
		{"chart name empty", func(c *Claim) {
			setEnd(c, "from", HopChart{Repository: "https://charts.example.io"}, "1.0.0")
		}},
		{"appVersion empty", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example"}, " ")
		}},
		{"same appVersion", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example"}, "1.0.0")
		}},
		{"same appVersion with a v", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example"}, " V1.0.0")
		}},
		{"sha256 malformed", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", SHA256: "sha256:abc"}, "2.0.0")
		}},
		{"values absent", func(c *Claim) { c.Subject.Values = nil }},
		{"values array", func(c *Claim) { c.Subject.Values = json.RawMessage(`[1]`) }},
		{"values not JSON", func(c *Claim) { c.Subject.Values = json.RawMessage(`{`) }},
		{"values not canonical", func(c *Claim) { c.Subject.Values = json.RawMessage(`{"a":9007199254740993}`) }},
		{"timeout below 60", func(c *Claim) { c.Subject.TimeoutSeconds = 59 }},
		{"timeout above 1800", func(c *Claim) { c.Subject.TimeoutSeconds = 1801 }},
		{"pointer without slash", predicate("replicas")},
		{"pointer to nothing", predicate("/replicas/0")},
		{"pointer with dash", predicate("/-")},
		{"value not equal", func(c *Claim) {
			c.Subject.Predicates = []HopPredicate{{Pointer: "/replicas", Value: json.RawMessage(`2`)}}
		}},
		{"value null", func(c *Claim) {
			c.Subject.Predicates = []HopPredicate{{Pointer: "/replicas", Value: json.RawMessage(`null`)}}
		}},
		{"value missing", func(c *Claim) {
			c.Subject.Predicates = []HopPredicate{{Pointer: "/replicas"}}
		}},
		{"source commit short", func(c *Claim) { c.Subject.SourceCommit = &HopCommits{From: "abc", To: strings.Repeat("b", 40)} }},
		{"seed kind List", seededWith(`{"apiVersion":"v1","kind":"List","metadata":{"name":"x"}}`)},
		{"seed kind Secret", seededWith(`{"apiVersion":"v1","kind":"Secret","metadata":{"name":"x"}}`)},
		{"seed with data", seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"data":{"a":"b"}}`)},
		{"seed with stringData", seededWith(`{"apiVersion":"v1","kind":"MyKind","metadata":{"name":"x"},"spec":{"template":{"stringData":"b"}}}`)},
		{"seed name empty", seededWith(`{"apiVersion":"v1","kind":"ConfigMap"}`)},
		{"seed namespace not a label", seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"Bad"}}`)},
		{"probe unknown", probedWith(HopProbe{Probe: "exec", APIVersion: "v1", Kind: "Pod", Name: "x"})},
		{"probe without object", probedWith(HopProbe{Probe: ProbeReadable, APIVersion: "v1", Kind: "Pod"})},
		{"probe when unknown", probedWith(HopProbe{Probe: ProbeReadable, When: "during", APIVersion: "v1", Kind: "Pod", Name: "x"})},
		{"condition probe without condition", probedWith(HopProbe{Probe: ProbeCondition, APIVersion: "v1", Kind: "Pod", Name: "x"})},
		{"condition status lowercase", probedWith(HopProbe{Probe: ProbeCondition, APIVersion: "v1", Kind: "Pod", Name: "x", Condition: &HopCondition{Type: "Ready", Status: "true", TimeoutSeconds: 60}})},
		{"condition timeout out of bounds", probedWith(HopProbe{Probe: ProbeCondition, APIVersion: "v1", Kind: "Pod", Name: "x", Condition: &HopCondition{Type: "Ready", Status: ConditionTrue, TimeoutSeconds: 601}})},
		{"readable probe with condition", probedWith(HopProbe{Probe: ProbeReadable, APIVersion: "v1", Kind: "Pod", Name: "x", Condition: &HopCondition{Type: "Ready", Status: ConditionTrue, TimeoutSeconds: 60}})},
		{"writable probe without seed", func(c *Claim) {
			c.Subject.Probes = []HopProbe{{Probe: ProbeWritable, APIVersion: "v1", Kind: "ConfigMap", Name: "x"}}
		}},
		{"writable probe naming an after-seed", func(c *Claim) {
			c.Subject.Seed = []json.RawMessage{afterSeed}
			writable(c)
		}},
		{"writable probe naming another namespace", func(c *Claim) {
			c.Subject.Seed = []json.RawMessage{beforeSeed}
			writable(c)
		}},
		{"expect unknown", func(c *Claim) { c.Expect = "maybe" }},
		{"blocked without blocker", func(c *Claim) { c.Expect = ExpectHopBlocked }},
		{"blocker not-ready is no blocker of a claim", func(c *Claim) { c.Expect, c.Subject.Blocker = ExpectHopBlocked, ObservedNotReady }},
		{"blocker with expect ready", func(c *Claim) { c.Subject.Blocker = BlockerCrashLoop }},
	}
	for _, tc := range cases {
		data, _ := json.Marshal(base)
		var c Claim
		if err := json.Unmarshal(data, &c); err != nil {
			t.Fatal(err)
		}
		tc.breakIt(&c)
		file := Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.32"}, Claims: append([]Claim{c}, addonHopControls()...)}
		if err := file.Validate(); err == nil {
			t.Errorf("%s: accepted %+v", tc.name, c)
		}
	}
	// A writable probe names a before-seed, in its namespace.
	sound := hopClaim("example.hop", ExpectHopReady, "")
	sound.Subject.Seed = []json.RawMessage{beforeSeed, afterSeed}
	sound.Subject.Probes = append(sound.Subject.Probes, HopProbe{Probe: ProbeWritable, APIVersion: "v1", Kind: "ConfigMap", Name: "x", Namespace: "elsewhere"})
	sound.Subject.SourceCommit = &HopCommits{From: strings.Repeat("c", 40), To: strings.Repeat("d", 40)}
	if err := validateAddonHop(sound); err != nil {
		t.Errorf("a sound claim: %v", err)
	}
	// Members the decoder refuses, and shapes only the wire can carry.
	issuer := `{"apiVersion": "example.io/v1", "kind": "Issuer", "metadata": {"name": "hop-selfsigned"}, "spec": {"selfSigned": {}}}`
	seeds := strings.Repeat(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"a"}},`, 32) + `{"apiVersion":"v1","kind":"Issuer","metadata":{"name":"hop-selfsigned"}}`
	unknown := strings.Replace(scenarioJSON, `"timeoutSeconds": 600`, `"timeoutSeconds": 600, "wait": true`, 1)
	notBool := strings.Replace(scenarioJSON, `"after": true`, `"after": "true"`, 1)
	condition := strings.Replace(scenarioJSON, `{"probe": "readable", "apiVersion"`, `{"probe": "readable", "condition": {"type": "Ready", "status": "True", "timeoutSeconds": 1}, "apiVersion"`, 1)
	tooMany := strings.Replace(scenarioJSON, issuer, seeds, 1)
	for name, broken := range map[string]string{"unknown member": unknown, "after not boolean": notBool, "condition on readable": condition, "too many seeds": tooMany} {
		path := filepath.Join(t.TempDir(), "scenario.json")
		if err := os.WriteFile(path, []byte(broken), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadExtraClaims(path); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The bounds themselves are fine.
	wide := hopClaim("example.hop", ExpectHopReady, "")
	wide.Subject.TimeoutSeconds = MinHopTimeout
	if err := validateAddonHop(wide); err != nil {
		t.Fatal(err)
	}
	wide.Subject.TimeoutSeconds = MaxHopTimeout
	setEnd(&wide, "to", HopChart{Repository: "oci://charts.example.io/example", Name: "example", Version: "2.0.0", SHA256: testDigest("c")}, "2.0.0")
	if err := validateAddonHop(wide); err != nil {
		t.Fatal(err)
	}
}

// An addon-hop claim needs a v4 file: a v1, v2 or v3 file that holds one is
// refused, and a v4 file without lines or controls too.
func TestAddonHopNeedsV4(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	for _, schema := range []string{ClaimsSchema, ClaimsSchemaV2, "prufyx.io/kind-val-claims/v3", ClaimsSchemaV4} {
		file := Claims{Schema: schema, Claims: []Claim{claim}}
		if err := file.Validate(); err == nil {
			t.Errorf("%s holds an addon-hop claim without lines or controls", schema)
		}
	}
	// A v4 file without its hop controls is refused, and so is one with an
	// invented hop control.
	claims := v4Claims(t, []string{"1.32"}, claim)
	claims.Claims = claims.Claims[:len(claims.Claims)-1]
	if err := claims.Validate(); err == nil {
		t.Error("a v4 file without the hop controls was accepted")
	}
	edited := v4Claims(t, []string{"1.32"}, claim)
	edited.Claims[len(edited.Claims)-1].Expect = ExpectHopBlocked
	if err := edited.Validate(); err == nil {
		t.Error("an edited hop control was accepted")
	}
	// A v4 file whose control member and control. ids disagree is refused,
	// and ruleId outside the subject is a member of addon-hop claims only.
	split := v4Claims(t, []string{"1.32"}, claim)
	split.Claims[0].ID = "control.example.hop"
	if err := split.Validate(); err == nil {
		t.Error("a control. id without the control member was accepted")
	}
	leaked := servedAPIClaim("1.32", "apps", "v1", "Deployment", ExpectServed, "t")
	leaked.RuleID = "x.y"
	if err := (Claims{Schema: ClaimsSchema, Claims: []Claim{leaked}}).Validate(); err == nil {
		t.Error("ruleId outside the subject accepted for another kind")
	}
}

// The hop controls are valid claims of the embedded chart, which only a
// control may name; they join a v4 file that holds an addon-hop claim, and
// no file that holds none.
func TestAddonHopControlsAreMadeInCode(t *testing.T) {
	controls := addonHopControls()
	if len(controls) != 8 || len(hopControlSpecs) != 8 {
		t.Fatalf("%d controls", len(controls))
	}
	ids := map[string]Claim{}
	for _, c := range controls {
		ids[c.ID] = c
	}
	for id, want := range map[string]string{"control.addon-hop.ready": ControlTrue, "control.addon-hop.helm-rejected": ControlTrue, "control.addon-hop.apply-rejected": ControlTrue, "control.addon-hop.crash-loop": ControlTrue, "control.addon-hop.probe-rejected": ControlTrue, "control.addon-hop.webhook-unavailable": ControlUndetermined, "control.addon-hop.not-helm-rejected": ControlFalse, "control.addon-hop.not-crash-loop": ControlFalse} {
		c, ok := ids[id]
		if !ok || c.Control != want {
			t.Errorf("%s: %+v", id, c)
			continue
		}
		if err := validateAddonHop(c); err != nil {
			t.Errorf("%s: %v", id, err)
		}
		from, _ := hopEnd(c.Subject.From)
		to, _ := hopEnd(c.Subject.To)
		if from.Chart.Repository != embeddedChartRepository || to.AppVersion != to.Chart.Version || from.AppVersion != "0.1.0" || normalizeAppVersion(to.AppVersion) == normalizeAppVersion(from.AppVersion) {
			t.Errorf("%s: from %+v to %+v", id, from, to)
		}
	}
	// The undetermined control expects ready, so that a transient refusal
	// leaves it undetermined; the two false controls name a blocker.
	if c := ids["control.addon-hop.webhook-unavailable"]; c.Expect != ExpectHopReady || c.Subject.Blocker != "" {
		t.Errorf("webhook control %+v", c)
	}
	if c := ids["control.addon-hop.not-crash-loop"]; c.Expect != ExpectHopBlocked || c.Subject.Blocker != BlockerCrashLoop {
		t.Errorf("not-crash-loop control %+v", c)
	}
	if c := ids["control.addon-hop.probe-rejected"]; len(c.Subject.Seed) != 1 || !seedHeadsAfter(c.Subject.Seed) {
		t.Errorf("probe-rejected control has no after-seed: %+v", c.Subject.Seed)
	}
	seen := map[string]bool{}
	for _, c := range reviewedControls(nil, []string{"1.32"}, map[string]bool{KindAddonHop: true}) {
		seen[c.ID] = true
	}
	if len(seen) != 8 {
		t.Fatalf("hop controls missing: %v", seen)
	}
	if got := reviewedControls(nil, []string{"1.32"}, map[string]bool{KindServedAPI: true}); len(got) != 0 {
		t.Fatalf("hop controls added without an addon-hop claim: %v", got)
	}
}

// seedHeadsAfter reports whether every seed object is an after-seed.
func seedHeadsAfter(seed []json.RawMessage) bool {
	heads, _ := seedHeads(seed)
	for _, h := range heads {
		if !h.After {
			return false
		}
	}
	return len(heads) > 0
}

// The release member is a release object for crd-version and a release name
// for addon-hop; each round-trips byte for byte, and the subject stays
// strict.
func TestSubjectReleaseMember(t *testing.T) {
	rel := CRDRelease{Tag: "v1.0.0", Commit: strings.Repeat("a", 40), Files: []string{"crds.yaml"}}
	version := Claim{ID: "a", Kind: KindCRDVersion, Subject: Subject{Project: "p", Repo: "github.com/p/p", Release: &rel}}
	versionData, err := json.Marshal(version)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(versionData), `"release":{"tag":"v1.0.0","commit":"`) {
		t.Fatalf("release object: %s", versionData)
	}
	var back Claim
	if err := json.Unmarshal(versionData, &back); err != nil || back.Subject.Release == nil || back.Subject.ReleaseName != "" {
		t.Fatalf("round trip: %v %+v", err, back.Subject)
	}
	hop := hopClaim("example.hop", ExpectHopReady, "")
	data, err := json.Marshal(hop)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"release":"example"`) || !strings.Contains(string(data), `"kind":"addon-hop"`) {
		t.Fatalf("release name: %s", data)
	}
	back = Claim{}
	if err := json.Unmarshal(data, &back); err != nil || back.Subject.Release != nil || back.Subject.ReleaseName != "example" || string(back.Subject.Values) != `{"replicas":1}` {
		t.Fatalf("round trip: %v %+v", err, back.Subject)
	}
	again, _ := json.Marshal(back)
	if string(again) != string(data) {
		t.Fatalf("subject does not round-trip byte for byte:\n%s\n%s", data, again)
	}
	unknown := strings.Replace(string(data), `"release":"example"`, `"release":"example","wait":1`, 1)
	otherCase := strings.Replace(string(data), `"namespace":"hop"`, `"Namespace":"hop"`, 1)
	notAString := strings.Replace(string(data), `"release":"example"`, `"predicates":[{"pointer":1}]`, 1)
	for name, broken := range map[string]string{"unknown member": unknown, "other case": otherCase, "pointer not a string": notAString} {
		var c Claim
		if err := json.Unmarshal([]byte(broken), &c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A crd-version claim that spells its release as a name is refused.
	named := strings.Replace(string(versionData), `"release":{"tag":"v1.0.0","commit":"`+strings.Repeat("a", 40)+`","files":["crds.yaml"]}`, `"release":"v1.0.0"`, 1)
	var c Claim
	if err := json.Unmarshal([]byte(named), &c); err != nil || c.Subject.ReleaseName != "v1.0.0" || c.Subject.Release != nil {
		t.Fatalf("named release: %v %+v", err, c.Subject)
	}
	if err := (Claims{Schema: ClaimsSchema, Claims: []Claim{c}}).Validate(); err == nil {
		t.Fatal("a crd-version claim with a release name was accepted")
	}
}

// The digests of a claim follow its values, seed and probes, in claim order.
func TestClaimDigests(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	if claimDigest(claim) != claimDigest(claim) || !isDigest(claimDigest(claim)) {
		t.Fatalf("claim digest %q", claimDigest(claim))
	}
	changed := hopClaim("example.hop", ExpectHopReady, "")
	changed.Subject.Values = json.RawMessage(`{ "replicas" : 1 }`)
	if valuesDigest(claim.Subject) != valuesDigest(changed.Subject) {
		t.Error("the values digest does not follow the canonical form")
	}
	changed.Subject.Values = json.RawMessage(`{"replicas":2}`)
	if valuesDigest(claim.Subject) == valuesDigest(changed.Subject) {
		t.Error("the values digest ignores the values")
	}
	first := hopClaim("example.hop", ExpectHopReady, "")
	first.Subject.Seed = []json.RawMessage{json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"a"}}`), json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"b"}}`)}
	second := hopClaim("example.hop", ExpectHopReady, "")
	second.Subject.Seed = []json.RawMessage{json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"b"}}`), json.RawMessage(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"a"}}`)}
	if seedDigest(first.Subject) == seedDigest(second.Subject) {
		t.Error("the seed digest ignores the order or the after flags")
	}
	probed := hopClaim("example.hop", ExpectHopReady, "")
	probed.Subject.Probes = append(probed.Subject.Probes, HopProbe{Probe: ProbeCondition, APIVersion: "v1", Kind: "Pod", Name: "x", Condition: &HopCondition{Type: "Ready", Status: ConditionTrue, TimeoutSeconds: 60}})
	if probesDigest(claim.Subject) == probesDigest(probed.Subject) || seedDigest(claim.Subject) != mustDigest([]byte("[]")) {
		t.Error("the probes digest ignores the probes, or an empty seed is not the empty array")
	}
}

func TestNormalizeAppVersion(t *testing.T) {
	for raw, want := range map[string]string{" v1.2.3 ": "1.2.3", "V2": "2", "1.0": "1.0", "vv1": "v1", "v": "v", "": ""} {
		if got := normalizeAppVersion(raw); got != want {
			t.Errorf("%q: %q, want %q", raw, got, want)
		}
	}
}
