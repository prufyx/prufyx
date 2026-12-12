// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var updateGoldens = flag.Bool("update", false, "rewrite the kindval goldens under testdata/")

// goldenV1Claims mixes every claim kind: served-API claims on two lines, a
// removal hop, the fixture CRD pair and an addon rule.
func goldenV1Claims() Claims {
	claims := []Claim{
		servedAPIClaim("1.32", "flowcontrol.apiserver.k8s.io", "v1beta3", "FlowSchema", ExpectNotServed, "t"),
		servedAPIClaim("1.31", "flowcontrol.apiserver.k8s.io", "v1beta3", "FlowSchema", ExpectServed, "t"),
		servedAPIClaim("1.32", "apps", "v1", "Deployment", ExpectNotServed, "t"),
		servedAPIClaim("1.40", "apps", "v1", "Deployment", ExpectServed, "t"),
		removalClaim("removal.blocked", "flowcontrol.apiserver.k8s.io", "v1beta3", "FlowSchema", ""),
		removalClaim("removal.passed", "h.example", "v1beta1", "K", ""),
		{ID: "addon", Kind: KindAddonRule, Subject: Subject{Project: "x", RuleID: "x.y"}},
	}
	claims = append(claims, gadgetClaims(true).Claims...)
	return Claims{Schema: ClaimsSchema, Claims: claims}
}

// goldenRuns are the runs the golden claims are decided on.
func goldenRuns(t *testing.T, claims Claims) Runs {
	t.Helper()
	fs := "flowcontrol.apiserver.k8s.io/v1beta3 FlowSchema"
	snapshots := map[string]Snapshot{
		"1.31": {Line: "1.31", ServerVersion: "v1.31.14", Image: "kindest/node:v1.31.14@sha256:prev", Served: []string{"apps/v1 Deployment", fs, "h.example/v1beta1 K", "v1 ConfigMap"}},
		"1.32": {Line: "1.32", ServerVersion: "v1.32.11", Image: "kindest/node:v1.32.11@sha256:next", Served: []string{"apps/v1 Deployment", "v1 ConfigMap"}},
	}
	prev := VerdictRun{Line: "1.31", Cases: []VerdictCase{
		{ID: caseID(fs), API: fs, Server: ServerTry{Outcome: ServerAccepted}},
		{ID: caseID("h.example/v1beta1 K"), API: "h.example/v1beta1 K", Server: ServerTry{Outcome: ServerAccepted}},
	}}
	next := VerdictRun{Line: "1.32", FromVersion: "1.31.14", ToVersion: "1.32.11", Cases: []VerdictCase{
		{ID: caseID(fs), API: fs, Server: ServerTry{Outcome: ServerNotServed}, Scan: scanTry(exitBlocked, "BLOCKED", nil, gapNotServed)},
		{ID: caseID("h.example/v1beta1 K"), API: "h.example/v1beta1 K", Server: ServerTry{Outcome: ServerNotServed}, Scan: scanTry(exitPass, "PASS", nil)},
	}}
	cluster := &fakeCluster{crds: map[string]CRDDef{}}
	var pairs []CRDPairResult
	for _, p := range claims.Pairs() {
		pairs = append(pairs, runPair(context.Background(), kube{run: cluster.runner, kubeconfig: "kc"}, fixtureFetcher(false), selfPinned(fixtureFetcher(false), p)))
	}
	return Runs{Snapshots: snapshots, Verdicts: map[string]VerdictRun{"1.31": prev, "1.32": next}, CRD: []CRDRun{{Schema: CRDRunSchema, Line: "1.32", Image: "kindest/node:v1.32.11@sha256:next", Pairs: pairs}}}
}

// checkGolden compares got with testdata/name, or rewrites it with -update.
func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGoldens {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Errorf("%s: %v", path, err)
		return
	}
	if string(want) != string(got) {
		t.Errorf("%s differs from the golden (go test -run %s -update to rewrite):\n%s", path, t.Name(), got)
	}
}

func marshalResults(t *testing.T, res Results) []byte {
	t.Helper()
	data, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(data, '\n')
}

// A v1 claims file gives exactly the v1 results it always gave.
func TestGoldenV1ResultsAreUnchanged(t *testing.T) {
	claims := goldenV1Claims()
	if err := claims.Validate(); err != nil {
		t.Fatal(err)
	}
	prov := Provenance{Prufyx: Binary{Commit: "abc", SHA256: "sha256:bin"}, LogDigest: "sha256:log"}
	res := evalObserved(claims, goldenRuns(t, claims), prov, time.Unix(0, 0))
	checkGolden(t, "results-v1.golden.json", marshalResults(t, res))
	checkGolden(t, "summary-v1.golden.md", []byte(Summary(res)))
}

// checkGoldenText compares got with an expected text kept in the code and
// names the file the text stands for.
func checkGoldenText(t *testing.T, name, want, got string) {
	t.Helper()
	if want != got {
		t.Errorf("%s differs from the expected text:\n%s", name, got)
	}
}

// goldenV2Claims is a small v2 file of one line: two served-API claims, one
// the server contradicts, and an addon rule (a kind without controls).
func goldenV2Claims(t *testing.T) Claims {
	t.Helper()
	plain := []Claim{
		servedAPIClaim("1.32", "flowcontrol.apiserver.k8s.io", "v1beta3", "FlowSchema", ExpectNotServed, "t"),
		servedAPIClaim("1.32", "apps", "v1", "DaemonSet", ExpectNotServed, "t"),
		{ID: "addon", Kind: KindAddonRule, Subject: Subject{Project: "x", RuleID: "x.y"}},
	}
	return v2Claims(t, []string{"1.32"}, plain...)
}

// goldenV2Summary is the summary of the v2 golden results, kept here as a
// constant: no summary file stands under testdata. It is compared once the
// results golden matches.
const goldenV2Summary = `# KIND-VAL results

Generated 1970-01-01T00:00:00Z; prufyx abc.

| Line | Server | Served APIs | Served-API claims | Removal (verdict) claims | CRD claims |
|---|---|---|---|---|---|
| 1.31 | v1.31.0 | 4 | - | - | - |
| 1.32 | v1.32.0 | 2 | 1 ok / 1 bad | - | - |

Claims: 1 confirmed, 1 refuted, 1 undetermined, 0 error. Findings: 0 HIGH, 1 MEDIUM, 0 INFO.

## Findings

- MEDIUM k8s.1.32.apps_v1_DaemonSet.not_served: line 1.32 (v1.32.0): the claim says apps/v1 DaemonSet is not_served, the API server says served

## Controls

- addon-rule (all lines): absent (0 true, 0 false)
- k8s-served-api 1.32: ok (3 true, 3 false)
`

// goldenV2Provenance is what the v2 golden results carry.
var goldenV2Provenance = Provenance{Prufyx: Binary{Commit: "abc", SHA256: "sha256:bin"}, LogDigest: "sha256:log"}

// A v2 claims file gets exactly the v2 results and the summary it had before
// the add-on hop kind (v4) was added.
func TestGoldenV2ResultsAreUnchanged(t *testing.T) {
	res := Evaluate(goldenV2Claims(t), k8sRuns(), goldenV2Provenance, time.Unix(0, 0))
	data := marshalResults(t, res)
	checkGolden(t, "results-v2.golden.json", data)
	// The summary is compared once the results are: one difference at a
	// time is printed whole.
	if string(data) != string(goldenFile(t, "results-v2.golden.json")) {
		return
	}
	checkGoldenText(t, "summary-v2.golden.md", goldenV2Summary, Summary(res))
}

// goldenFile reads a golden under testdata, or "" when it is missing.
func goldenFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		return nil
	}
	return data
}

// goldenV4 is a v4 file of three hop claims and the run that decides them:
// one ends ready, one is blocked as it claims by a crash loop, one claims a
// refusal and comes ready.
func goldenV4(t *testing.T) (Claims, Runs) {
	t.Helper()
	ready := hopClaim("example.ready", ExpectHopReady, "")
	ready.Subject.SourceCommit = &HopCommits{From: strings.Repeat("c", 40), To: strings.Repeat("d", 40)}
	ready.RuleID = "example.rule"
	blocked := hopClaim("example.blocked", ExpectHopBlocked, BlockerCrashLoop)
	unblocked := hopClaim("example.unblocked", ExpectHopBlocked, BlockerHelmRejected)
	stopped := hopReady(blocked)
	stopped.Stages.After = StageNotReady
	stopped.Detail = "deployment/example: 0 of 1 replicas ready"
	stopped.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true, Message: "Back-off restarting failed container"}}
	stopped.Images = HopImages{From: []HopImage{{Image: "example:1.0.0", ImageID: "sha256:" + strings.Repeat("c", 64)}}, To: []HopImage{{Image: "example:2.0.0", ImageID: "sha256:" + strings.Repeat("d", 64)}}}
	stopped.CRDs.Removed = []string{"gadgets.example.io v1beta1"}
	for i := range stopped.Probes {
		stopped.Probes[i].Outcome = StageSkipped
	}
	return v4Claims(t, []string{"1.32"}, ready, blocked, unblocked), hopRuns(append(hopControlResults(), hopReady(ready), stopped, hopReady(unblocked))...)
}

// goldenV4Provenance is what the v4 golden results and the golden record
// carry: a development build without a revision, and well-formed digests.
var goldenV4Provenance = Provenance{Prufyx: Binary{SHA256: testDigest("1")}, LogDigest: testDigest("2"), ClaimsDigest: testDigest("3")}

// goldenV4Summary is the summary of the v4 golden results, kept here as a
// constant: no summary file stands under testdata. It is compared once the
// results golden matches.
const goldenV4Summary = `# KIND-VAL results

Generated 2026-12-05T14:00:00Z; prufyx (commit not given).

| Line | Server | Served APIs | Served-API claims | Removal (verdict) claims | CRD claims |
|---|---|---|---|---|---|

Claims: 2 confirmed, 1 refuted, 0 undetermined, 0 error. Findings: 0 HIGH, 1 MEDIUM, 1 INFO.
Add-on hop claims: 2 confirmed, 1 refuted, 0 undetermined, 0 error.

## Findings

- MEDIUM hop-not-blocked/example.unblocked: example from 1.0.0 to 2.0.0 under profile default on line 1.32: the hop is ready, but the claim says it is blocked by helm-rejected
- INFO hop-version-removed/example.blocked: 1.0.0 to 2.0.0: served at from and not at to: gadgets.example.io v1beta1

## Controls

- addon-hop 1.32: ok (5 true, 2 false)
`

// A v4 claims file gets the v4 results and the summary of the day the kind
// was added, and the record of a decided claim is what `evaluate --records`
// writes.
func TestGoldenV4ResultsAreUnchanged(t *testing.T) {
	claims, runs := goldenV4(t)
	res := Evaluate(claims, runs, goldenV4Provenance, hopNow)
	data := marshalResults(t, res)
	checkGolden(t, "results-v4.golden.json", data)
	if string(data) != string(goldenFile(t, "results-v4.golden.json")) {
		return
	}
	checkGoldenText(t, "summary-v4.golden.md", goldenV4Summary, Summary(res))
}

func TestGoldenRecord(t *testing.T) {
	claims, runs := goldenV4(t)
	res := Evaluate(claims, runs, goldenV4Provenance, hopNow)
	// One difference at a time is printed whole: the results golden first.
	if string(marshalResults(t, res)) != string(goldenFile(t, "results-v4.golden.json")) {
		t.Skip("the v4 results golden is not in place yet")
	}
	dir := filepath.Join(t.TempDir(), "records")
	if err := writeRecords(dir, claims, res, goldenV4Provenance, hopNow); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example.blocked.json", "example.unblocked.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "example.ready.json"))
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "test-record-v2.golden.json", data)
}
