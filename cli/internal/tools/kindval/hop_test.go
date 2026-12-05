// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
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

// seeded is a change that makes the seed the given objects.
func seeded(objects ...string) func(*Claim) {
	return func(c *Claim) {
		c.Subject.Seed = nil
		for _, object := range objects {
			c.Subject.Seed = append(c.Subject.Seed, json.RawMessage(object))
		}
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

// hopRunOnAt is a hop run on the given line, taken at the given time, on a
// cluster of its own, proven to run its image, holding the results; its
// digests are the ones the evaluation recomputes.
func hopRunOnAt(line, takenAt string, hops ...HopResult) HopRun {
	return hopRunOf("cluster-"+line+"-"+takenAt, line, takenAt, hops...)
}

// hopRunOf is a hop run on the given line, taken at the given time, on the
// cluster of the given identity.
func hopRunOf(uid, line, takenAt string, hops ...HopResult) HopRun {
	run := HopRun{}
	run.Schema, run.Line, run.Image = HopRunSchema, line, lineImage(line)
	run.ObservedImageDigests = []string{"registry.example/node@" + imageDigest(run.Image)}
	run.ServerVersion, run.HelmVersion, run.TakenAt = "v"+line+".0", "v3.18.0", takenAt
	run.Architecture, run.ContainerRuntimeVersion, run.ClusterConfigDigest = "amd64", "containerd://1.7.27", testDigest("9")
	run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane"}}}
	run.ClusterUID = uid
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
		{"repository in hexadecimal form", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://0x7f.0.0.1/charts", Name: "example"}, "2.0.0")
		}},
		{"repository in octal form", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://0177.0.0.1/example", Name: "example"}, "2.0.0")
		}},
		{"repository on a wildcard-DNS address", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://10.0.0.1.nip.io/charts", Name: "example"}, "2.0.0")
		}},
		{"repository on a dashed wildcard-DNS address", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://10-0-0-1.sslip.io/charts", Name: "example"}, "2.0.0")
		}},
		{"repository under a wildcard-DNS service", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://charts.traefik.me/example", Name: "example"}, "2.0.0")
		}},
		{"repository on a corporate suffix", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.example.corp", Name: "example"}, "2.0.0")
		}},
		{"repository on an intranet suffix", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.intranet", Name: "example"}, "2.0.0")
		}},
		{"repository on a home.arpa suffix", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "https://charts.home.arpa", Name: "example"}, "2.0.0")
		}},
		{"repository on a private suffix of the registry", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://registry.example.private/example", Name: "example"}, "2.0.0")
		}},
		{"repository with a port and an upper-case letter", func(c *Claim) {
			setEnd(c, "to", HopChart{Repository: "oci://Charts.Example.io:443/example", Name: "example"}, "2.0.0")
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
		// One object is seeded once, whatever the flag and the side.
		{"seed names one object twice", seeded(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`)},
		{"seed names one after-seed twice", seeded(`{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x"}}`, `{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x"}}`)},
		{"seed names one object as a before-seed and as an after-seed", seeded(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`, `{"apiVersion":"v1","kind":"ConfigMap","after":true,"metadata":{"name":"x"}}`)},
		{"seed names one object twice in the claim's namespace and by name", seeded(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}`, `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"hop"}}`)},
		{"id longer than 100 characters", func(c *Claim) { c.ID = strings.Repeat("a", MaxID+1) }},
		{"evidence cannot be digested", func(c *Claim) { c.Evidence = json.RawMessage(`{"n":9007199254740993}`) }},
		{"seed cannot be digested", seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"spec":{"n":9007199254740993}}`)},
		// A member of another kind.
		{"line of a served-API claim", func(c *Claim) { c.Subject.Line = "1.32" }},
		{"group of a served-API claim", func(c *Claim) { c.Subject.Group = "apps" }},
		{"version of a served-API claim", func(c *Claim) { c.Subject.Version = "v1" }},
		{"kind of a served-API claim", func(c *Claim) { c.Subject.Kind = "Deployment" }},
		{"ruleId under the subject", func(c *Claim) { c.Subject.RuleID = "x.y" }},
		{"crd of a crd claim", func(c *Claim) { c.Subject.CRD = "gadgets.example.io" }},
		{"served of a crd-version claim", func(c *Claim) {
			served := true
			c.Subject.Served = &served
		}},
		{"storage of a crd-version claim", func(c *Claim) {
			storage := true
			c.Subject.Storage = &storage
		}},
		{"path of a crd-field claim", func(c *Claim) { c.Subject.Path = "spec.a" }},
		{"change of a crd-field claim", func(c *Claim) { c.Subject.Change = ChangeFieldRemoved }},
		{"value of a crd-field claim", func(c *Claim) { c.Subject.Value = json.RawMessage(`1`) }},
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
	// An id of 100 characters is the longest.
	sound.ID = strings.Repeat("a", MaxID)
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

// A chart repository stands on a public DNS name. Beyond the dotted address
// it always refused, the numeric forms of an address (decimal, hexadecimal,
// octal, of any length), the wildcard-DNS form that encodes one in its
// leading labels (10.0.0.1.nip.io, 10-0-0-1.sslip.io, 10-0-0-1.example.com,
// one dashed label alone), every name under a wildcard-DNS service and the
// private-use suffixes are refused; public names stay admitted, with or
// without a port, and an upper-case letter is refused as before. A label
// with a dash that reads as no address is a name still.
func TestPublicHost(t *testing.T) {
	for _, host := range []string{"charts.jetstack.io", "ghcr.io", "kedacore.github.io", "charts.example.io", "1.2.3.example.com", "v1-2.example.com"} {
		if !publicHost(host) {
			t.Errorf("public host %q refused", host)
		}
	}
	for _, host := range []string{
		// Dotted and numeric forms of an address.
		"10.0.0.1",
		"127.0.0.1",
		"0x7f.0.0.1",
		"0177.0.0.1",
		"0X7F.0.0.1",
		"0x7f.1.2.3",
		"1.2.3.4.5",
		"0b101.0.0.1",
		"0o17.0.0.1",
		"0x7f.0.0.1.9",
		// Numeric labels past the range of an integer.
		"0x" + strings.Repeat("f", 25) + ".0.0.1",
		"0x7f." + strings.Repeat("1", 25),
		// The wildcard-DNS form: an address in the leading labels, in one
		// dashed label alone, or a name under a service that resolves
		// whatever they say.
		"10.0.0.1.nip.io",
		"10-0-0-1.sslip.io",
		"10-0-0-1.example.com",
		"214-1-1-1.traefik.me",
		"1-2-3-4.nip.io",
		"8.8.8.8.example.com",
		"nip.io",
		"charts.nip.io",
		"sslip.io",
		"a.sslip.io",
		"charts.traefik.me",
		"a.b.localtest.me",
		"x.lvh.me",
		"y.vcap.me",
		"z.local.gd",
		"w.ip.oh.dev",
		"v.ip6.name",
		// Private-use suffixes and localhost.
		"charts.example.corp",
		"charts.intranet",
		"charts.example.home",
		"example.home.arpa",
		"example.private",
		"localhost",
		"a.localhost",
		"a.local",
		// No DNS name at all.
		"charts",
		"Charts.Example",
		"-a.io",
		"a..io",
	} {
		if publicHost(host) {
			t.Errorf("host %q admitted", host)
		}
	}
	for _, repo := range []string{"https://charts.jetstack.io", "oci://ghcr.io/org/charts", "https://kedacore.github.io/charts", "https://charts.example.io:8443/charts", "oci://charts.example.io:443/example", "https://charts.example.io:443/Charts"} {
		if !validChartRepository(repo, false) {
			t.Errorf("repository %q refused", repo)
		}
	}
	for _, repo := range []string{"https://Charts.Example.io:8443/charts", "oci://Charts.Example.io:443/example"} {
		if validChartRepository(repo, false) {
			t.Errorf("repository %q admitted", repo)
		}
	}
}

// An image reference and an image ID have a validator of their own, never
// the text redaction: that would change a numeric tag, since pause:3.10
// reads as a host and a port. A public host, with or without a port, is
// admitted; a private or numeric host, localhost, a space, an empty path
// segment, a malformed tag or digest, and an image ID without a digest are
// refused.
func TestImageReferences(t *testing.T) {
	hex := strings.Repeat("a", 64)
	for _, ref := range []string{
		"pause",
		"pause:3.10",
		"library/pause",
		"docker.io/library/pause",
		"registry.k8s.io/pause:3.10",
		"registry.k8s.io/pause@sha256:" + hex,
		"registry.k8s.io/pause:3.10@sha256:" + hex,
		"registry.k8s.io:443/pause:3.10",
		"registry.k8s.io:443/pause",
		"quay.io/jetstack/cert-manager-controller:v1.20.5",
		"ghcr.io/org/team/chart:1.0.0-rc.1_A",
		"registry.k8s.io/_/__:x" + strings.Repeat("t", 127),
		// 500 characters in all.
		"registry.k8s.io/" + strings.Repeat("p", 484),
	} {
		if !validImageRef(ref) {
			t.Errorf("image reference %q refused", ref)
		}
	}
	for _, ref := range []string{
		"",
		// 501 characters.
		"registry.k8s.io/" + strings.Repeat("p", 485),
		"registry.k8s.io/pause :3.10",
		"registry.k8s.io/pa%se",
		"registry.k8s.io/pause,latest",
		"registry.k8s.io/pause:é",
		// Hosts that pass no repository rule.
		"10.0.0.1/pause:3.10",
		"127.0.0.1:5000/pause",
		"localhost/pause",
		"localhost:5000/pause",
		"registry:5000/pause",
		"[::1]/pause",
		"charts.example.corp/pause",
		"10.0.0.1.nip.io/pause",
		"registry.k8s.io:abc/pause",
		"registry.k8s.io:/pause",
		// No path after a host, or an empty path segment.
		"registry.k8s.io",
		"registry.k8s.io/",
		"registry.k8s.io//pause",
		"registry.k8s.io/pause/",
		"/pause",
		// Tags and digests out of their forms.
		"registry.k8s.io/pause:",
		"registry.k8s.io/pause:-3.10",
		"registry.k8s.io/pause:.3.10",
		"registry.k8s.io/pause:x" + strings.Repeat("t", 128),
		"registry.k8s.io/pause@sha256:abc",
		"registry.k8s.io/pause@sha512:" + hex,
		"registry.k8s.io/pause@sha256:" + hex + ":3.10",
		"registry.k8s.io/p@use@sha256:" + hex,
		// A colon in the path names no tag.
		"registry.k8s.io/a:b/c",
	} {
		if validImageRef(ref) {
			t.Errorf("image reference %q admitted", ref)
		}
	}
	for _, id := range []string{
		"sha256:" + hex,
		"docker-pullable://registry.k8s.io/pause@sha256:" + hex,
		"containerd://docker.io/library/pause@sha256:" + hex,
		"a+1.2-3://x/y@sha256:" + hex,
	} {
		if !validImageID(id) {
			t.Errorf("image ID %q refused", id)
		}
	}
	for _, id := range []string{
		"",
		"sha256:abc",
		"sha512:" + hex,
		"pause:3.10",
		"registry.k8s.io/pause:3.10",
		// A digest without a scheme, and a scheme without a digest.
		"registry.k8s.io/pause@sha256:" + hex,
		"docker-pullable://registry.k8s.io/pause:3.10",
		"://registry.k8s.io/pause@sha256:" + hex,
		"Docker://registry.k8s.io/pause@sha256:" + hex,
		"docker-pullable:registry.k8s.io/pause@sha256:" + hex,
		"docker-pullable://10.0.0.1/pause@sha256:" + hex,
		"docker-pullable://pause@" + strings.Repeat("s", MaxImageRef),
	} {
		if validImageID(id) {
			t.Errorf("image ID %q admitted", id)
		}
	}
	// The redaction would change what the validator admits: that is why the
	// images never go through it.
	if !holdsRedactable("registry.k8s.io/pause:3.10") || redactFreeText("registry.k8s.io/pause:3.10") == "registry.k8s.io/pause:3.10" {
		t.Fatal("the redaction leaves a numeric tag alone, and the test says otherwise")
	}
	if p := imagesProblem(HopImages{From: []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "sha256:" + hex}}, To: []HopImage{}}); p != "" {
		t.Errorf("a sound image: %s", p)
	}
	if p := imagesProblem(HopImages{To: []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "pause:3.10"}}}); p == "" {
		t.Error("an image ID without a digest admitted")
	}
}

// A hop run names the identity of its cluster: the UID of its kube-system
// namespace, 1 to 64 printable ASCII characters without space. A file
// without it is refused whole.
func TestClusterUID(t *testing.T) {
	for _, uid := range []string{"1", "0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0", strings.Repeat("u", MaxClusterUID), "!~"} {
		if !isClusterUID(uid) {
			t.Errorf("clusterUID %q refused", uid)
		}
	}
	for _, uid := range []string{"", strings.Repeat("u", MaxClusterUID+1), "two identities", "uid\x7f", "uid\n", "uid\x00", "é"} {
		if isClusterUID(uid) {
			t.Errorf("clusterUID %q admitted", uid)
		}
	}
	claim := hopClaim("example.hop", ExpectHopReady, "")
	for _, uid := range []string{"", strings.Repeat("u", MaxClusterUID+1)} {
		run := hopRunOn("1.32", hopReady(claim))
		run.ClusterUID = uid
		if err := run.validate(); err == nil {
			t.Errorf("clusterUID %q: accepted", uid)
		}
	}
	// Two runs on one line are two clusters, each with its own identity.
	if a, b := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", hopReady(claim)), hopRunOnAt("1.32", "2026-12-05T13:30:00Z", hopReady(claim)); a.ClusterUID == b.ClusterUID {
		t.Error("two runs taken apart have one cluster identity")
	}
}

// The subject is the union of the members of every kind, and a kind reads
// only its own: a claim of another kind carries no member only an addon-hop
// claim has, in a v1, a v2 and a v4 file, the release member in its string
// form included, and an addon-hop claim carries no member of another kind.
func TestSubjectMembersBelongToTheirKind(t *testing.T) {
	served := func(member string) Claim {
		data := `{"id":"example.served","kind":"k8s-served-api","expect":"served","subject":{"line":"1.32","version":"v1","kind":"Deployment"` + member + `}}`
		var c Claim
		if err := json.Unmarshal([]byte(data), &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	file := func(schema string, c Claim) Claims {
		f := Claims{Schema: schema, Claims: []Claim{c}}
		if schema != ClaimsSchema {
			entries, err := loadControls()
			if err != nil {
				t.Fatal(err)
			}
			f.Lines = []string{"1.32"}
			f.Claims = append(f.Claims, reviewedControls(entries, f.Lines, claimKinds(f.Claims))...)
		}
		return f
	}
	member := func(raw string) string { return strings.Trim(raw[:strings.Index(raw, ":")], `"`) }
	for _, schema := range []string{ClaimsSchema, ClaimsSchemaV2, ClaimsSchemaV4} {
		if err := file(schema, served("")).Validate(); err != nil {
			t.Fatalf("%s: a claim with its own members: %v", schema, err)
		}
		for _, extra := range []string{
			`,"component":"x"`, `,"profile":"x"`, `,"release":"x"`, `,"namespace":"x"`, `,"values":{}`, `,"timeoutSeconds":60`,
			`,"predicates":[{"pointer":"/a","value":1}]`,
			`,"seed":[{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"}}]`,
			`,"probes":[{"probe":"readable","apiVersion":"v1","kind":"Service","name":"x"}]`,
			`,"sourceCommit":{"from":"` + strings.Repeat("a", 40) + `","to":"` + strings.Repeat("b", 40) + `"}`,
			`,"blocker":"helm-rejected"`,
		} {
			err := file(schema, served(extra)).Validate()
			if err == nil || !strings.Contains(err.Error(), "subject."+member(extra[1:])) {
				t.Errorf("%s: %s: %v", schema, extra, err)
			}
		}
		// The string release member is refused on every old kind: the check
		// runs before the kind's own, so a bare subject is enough to see it.
		for _, kind := range []string{KindServedAPI, KindK8sRemoval, KindCRDVersion, KindCRDRemoval, KindCRDPair, KindCRDField, KindAddonRule} {
			var c Claim
			if err := json.Unmarshal([]byte(`{"id":"example.other","kind":"`+kind+`","subject":{"release":"x"}}`), &c); err != nil {
				t.Fatal(err)
			}
			for _, schema := range []string{ClaimsSchema, ClaimsSchemaV2, ClaimsSchemaV4} {
				err := file(schema, c).Validate()
				if err == nil || !strings.Contains(err.Error(), "subject.release is a member of") {
					t.Errorf("%s in %s: %v", kind, schema, err)
				}
			}
		}
	}
	data, err := json.Marshal(hopClaim("example.hop", ExpectHopReady, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{
		`"line":"1.32"`, `"group":"x"`, `"version":"v1"`, `"kind":"Deployment"`, `"ruleId":"x.y"`, `"crd":"x"`, `"served":true`, `"storage":true`,
		`"path":"a.b"`, `"change":"field-removed"`, `"value":1`,
	} {
		broken := strings.Replace(string(data), `"subject":{`, `"subject":{`+extra+`,`, 1)
		var c Claim
		if err := json.Unmarshal([]byte(broken), &c); err != nil {
			t.Fatal(err)
		}
		f := Claims{Schema: ClaimsSchemaV4, Lines: []string{"1.32"}, Claims: []Claim{c}}
		f.Claims = append(f.Claims, addonHopControls()...)
		err := f.Validate()
		if err == nil || !strings.Contains(err.Error(), "subject."+member(extra)) {
			t.Errorf("%s: %v", extra, err)
		}
	}
	// The object form of the release member.
	broken := strings.Replace(string(data), `"release":"example"`, `"release":{"tag":"v1","commit":"`+strings.Repeat("a", 40)+`","files":["a"]}`, 1)
	var c Claim
	if err := json.Unmarshal([]byte(broken), &c); err != nil {
		t.Fatal(err)
	}
	if err := validateAddonHop(c); err == nil || !strings.Contains(err.Error(), "subject.release") {
		t.Errorf("the object form of release: %v", err)
	}
}

// A claim digests as the tool encodes it, the decoded claim marshaled again.
// A v4 claims file whose claim is not written in that form is refused at
// load: one with an empty optional member written out, for one. A v1 or v2
// file is not held to that form and reads as before. A claim in another key
// order is admitted, and digests the same.
func TestClaimsAreWrittenAsTheToolEncodesThem(t *testing.T) {
	dir := t.TempDir()
	// A file the tool writes loads back.
	scenario := filepath.Join(dir, "scenario.json")
	if err := os.WriteFile(scenario, []byte(scenarioJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "claims.json")
	if code := run([]string{"claims", "--lines", "1.31,1.32", "--crd", scenario, "--schema", "v4", "--out", out}, os.Stdout, os.Stderr); code != 0 {
		t.Fatalf("v4 exit %d", code)
	}
	if _, err := loadClaims(out); err != nil {
		t.Fatalf("the tool's own file: %v", err)
	}
	raw, err := os.ReadFile(out)
	if err != nil || !strings.Contains(string(raw), `"when": "from"`) {
		t.Fatalf("the written file: %v", err)
	}
	// An empty optional member written out is refused by both loaders.
	written := filepath.Join(dir, "written.json")
	if err := os.WriteFile(written, []byte(strings.Replace(scenarioJSON, `"when": "from"`, `"when": ""`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	edited := filepath.Join(dir, "edited.json")
	if err := os.WriteFile(edited, []byte(strings.Replace(string(raw), `"when": "from"`, `"when": ""`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for path, load := range map[string]func(string) (Claims, error){written: loadExtraClaims, edited: loadClaims} {
		if _, err := load(path); err == nil || !strings.Contains(err.Error(), "not written as the tool encodes it") {
			t.Errorf("%s: an empty when written out: %v", path, err)
		}
	}
	// Only a v4 file is held to that form. A v1 and a v2 file with an empty
	// optional member written out are read as they were before the form
	// existed; a v4 file with the same member is refused.
	claim := `{"id":"example.served","kind":"k8s-served-api","expect":"served","control":"","subject":{"line":"1.32","version":"v1","kind":"Deployment"}}`
	old := filepath.Join(dir, "v1.json")
	if err := os.WriteFile(old, []byte(`{"schema":"`+ClaimsSchema+`","claims":[`+claim+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, load := range []func(string) (Claims, error){loadClaims, loadExtraClaims} {
		if got, err := load(old); err != nil || len(got.Claims) != 1 || got.Claims[0].Control != "" {
			t.Errorf("a v1 file with an empty control written out: %+v, %v", got, err)
		}
	}
	v2 := filepath.Join(dir, "v2.json")
	data, err := json.Marshal(v2Claims(t, lines3132, k8sPlainClaims()...))
	if err != nil {
		t.Fatal(err)
	}
	spelled := bytes.Replace(data, []byte(`{"id":`), []byte(`{"control":"","id":`), 1)
	if bytes.Equal(spelled, data) {
		t.Fatal("the v2 file holds no claim to spell the member out on")
	}
	if err := os.WriteFile(v2, spelled, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := loadClaims(v2); err != nil || got.Schema != ClaimsSchemaV2 || got.Claims[0].Control != "" {
		t.Errorf("a v2 file with an empty control written out: %+v, %v", got, err)
	}
	newer := filepath.Join(dir, "v4.json")
	if err := os.WriteFile(newer, []byte(`{"schema":"`+ClaimsSchemaV4+`","claims":[`+claim+`]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadExtraClaims(newer); err == nil || !strings.Contains(err.Error(), "not written as the tool encodes it") {
		t.Errorf("a v4 file with an empty control written out: %v", err)
	}
	// A claim in another key order is admitted, and digests the same.
	reordered := strings.Replace(scenarioJSON, `"probe": "condition", "when": "from"`, `"when": "from", "probe": "condition"`, 1)
	reordered = strings.Replace(reordered, "\"expect\": \"ready\",\n    \"ruleId\"", "\"ruleId\"", 1)
	reordered = strings.Replace(reordered, `"kind": "addon-hop",`, "\"kind\": \"addon-hop\",\n    \"expect\": \"ready\",", 1)
	if reordered == scenarioJSON {
		t.Fatal("the reordered scenario is the scenario")
	}
	other := filepath.Join(dir, "other.json")
	if err := os.WriteFile(other, []byte(reordered), 0o600); err != nil {
		t.Fatal(err)
	}
	merged, err := loadExtraClaims(other)
	if err != nil || len(merged.Claims) != 1 {
		t.Fatalf("a claim in another key order: %v", err)
	}
	// It digests as the bytes of the file: the tool's encoding of the claim
	// has the same canonical form.
	encoded, _ := json.Marshal(merged.Claims[0])
	var file struct {
		Claims []json.RawMessage `json:"claims"`
	}
	if err := json.Unmarshal([]byte(reordered), &file); err != nil {
		t.Fatal(err)
	}
	if claimDigest(merged.Claims[0]) == "" || mustDigest(file.Claims[0]) != claimDigest(merged.Claims[0]) || mustDigest(encoded) != claimDigest(merged.Claims[0]) {
		t.Errorf("the digest of the file and of the encoding differ: %s, %s", mustDigest(file.Claims[0]), claimDigest(merged.Claims[0]))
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
	twin := hopClaim("example.hop", ExpectHopReady, "")
	if claimDigest(claim) != claimDigest(twin) || !isDigest(claimDigest(claim)) {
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
