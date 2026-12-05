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
	"unicode/utf8"
)

// redactedRunOnAt is a run as a runner writes it: its free text redacted
// before the file is sealed.
func redactedRunOnAt(line, takenAt string, hops ...HopResult) HopRun {
	run := hopRunOnAt(line, takenAt, hops...)
	run.RunDigest = ""
	redactRun(&run)
	return sealedRun(run)
}

// writeHopRunFiles writes a claims file and a runs directory that holds the
// given sealed run, and returns both paths.
func writeHopRunFiles(t *testing.T, dir string, claims Claims, run HopRun) (string, string) {
	t.Helper()
	claimsPath := filepath.Join(dir, "claims.json")
	if err := writeJSON(claimsPath, claims); err != nil {
		t.Fatal(err)
	}
	runsDir := filepath.Join(dir, "runs")
	if err := os.MkdirAll(runsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeJSON(filepath.Join(runsDir, "hop-1.32.json"), run); err != nil {
		t.Fatal(err)
	}
	return claimsPath, runsDir
}

// decidedFixture is a v4 claims file with three decided hop claims (one
// ready, one blocked as claimed, one that claims a blocker and comes
// ready) and one no run holds a result of, and a run an hour old that
// decides them with the controls as expected.
func decidedFixture(t *testing.T, dir string) (Claims, string, string) {
	t.Helper()
	ready := hopClaim("example.ready", ExpectHopReady, "")
	blocked := hopClaim("example.blocked", ExpectHopBlocked, BlockerHelmRejected)
	blocked.Subject.SourceCommit = &HopCommits{From: strings.Repeat("c", 40), To: strings.Repeat("d", 40)}
	blocked.RuleID = "example.rule"
	unblocked := hopClaim("example.unblocked", ExpectHopBlocked, BlockerCrashLoop)
	claims := v4Claims(t, []string{"1.32"}, ready, blocked, unblocked, hopClaim("example.unrun", ExpectHopReady, ""))
	stopped := hopReady(blocked)
	stopped.Stages.Upgrade = StageHelmRejected
	stopped.Detail = "helm upgrade: validation failed: spec.replicas; kubeconfig /home/someone/kc"
	taken := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
	run := redactedRunOnAt("1.32", taken, append(hopControlResults(), hopReady(ready), stopped, hopReady(unblocked))...)
	claimsPath, runsDir := writeHopRunFiles(t, dir, claims, run)
	return claims, claimsPath, runsDir
}

// evaluateRecords runs evaluate with --records and returns its exit code.
func evaluateRecords(claimsPath, runsDir, bin, log, records string) int {
	return run([]string{"evaluate", "--claims", claimsPath, "--runs", runsDir, "--out", filepath.Join(filepath.Dir(claimsPath), "results.json"), "--prufyx", bin, "--log", log, "--records", records}, os.Stdout, os.Stderr)
}

// A record is written for every addon-hop claim whose verdict is
// confirmed-by-execution or refuted, and for nothing else: one file per
// claim, mode 0600, the outcome of its expect and observed pair, bound to
// the claim and the run by digest.
func TestRecordsWrittenOnlyForDecidedClaims(t *testing.T) {
	dir := t.TempDir()
	claims, claimsPath, runsDir := decidedFixture(t, dir)
	records := filepath.Join(dir, "records")
	if code := evaluateRecords(claimsPath, runsDir, claimsPath, claimsPath, records); code != 0 {
		t.Fatalf("exit %d", code)
	}
	entries, err := os.ReadDir(records)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		t.Fatalf("records %v", entries)
	}
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, %v", e.Name(), info.Mode(), err)
		}
	}
	read := func(id string) TestRecord {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(records, id+".json"))
		if err != nil {
			t.Fatal(err)
		}
		rec, err := decodeTestRecord(data)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		return rec
	}
	ready, blocked, unblocked := read("example.ready"), read("example.blocked"), read("example.unblocked")
	if ready.Outcome != RecordReady || ready.Observed != ObservedReady || ready.Expect != ExpectHopReady || ready.Declared != nil || ready.RuleID != "" {
		t.Errorf("ready record: %+v", ready)
	}
	if blocked.Outcome != RecordBlocked || blocked.Observed != BlockerHelmRejected || blocked.RuleID != "example.rule" || blocked.Declared == nil || !blocked.Declared.Unverified || blocked.Declared.SourceCommit.To != strings.Repeat("d", 40) {
		t.Errorf("blocked record: %+v", blocked)
	}
	if unblocked.Outcome != RecordUnknown || unblocked.Observed != ObservedReady || unblocked.Expect != ExpectHopBlocked {
		t.Errorf("unblocked record: %+v", unblocked)
	}
	if ready.Schema != TestRecordSchema || ready.DecisionRules != DecisionRules || ready.ClaimsSchema != ClaimsSchemaV4 {
		t.Errorf("head of the record: %+v", ready)
	}
	run := loadFixtureRun(t, runsDir)
	if ready.Run.RunDigest != run.RunDigest || ready.Run.RunTakenAt != run.TakenAt || ready.ClaimDigest != claimDigest(claimsByID(claims.Claims)["example.ready"]) || ready.ObservationDigest != observationDigest(hopOf(run, "example.ready")) || ready.Runner.Architecture != "amd64" || ready.Runner.ClusterConfigDigest != run.ClusterConfigDigest || ready.Deployment.ValuesDigest != valuesDigest(claimsByID(claims.Claims)["example.ready"].Subject) {
		t.Errorf("the record is not bound to the claim and the run: %+v", ready)
	}
	// Freshness is one rule: the record is valid until exactly 90 days after
	// the run was taken.
	taken, _ := time.Parse(time.RFC3339, ready.Run.RunTakenAt)
	valid, _ := time.Parse(time.RFC3339, ready.ValidUntil)
	if !valid.Equal(taken.Add(RecordLife)) {
		t.Errorf("valid until %s, run taken %s", ready.ValidUntil, ready.Run.RunTakenAt)
	}
	if len(ready.Probes) != 1 || ready.Probes[0].Detail != "" || ready.Probes[0].Outcome != ProbeOK {
		t.Errorf("probes of the record: %+v", ready.Probes)
	}
	if strings.Contains(blocked.Detail, "/home/someone") || !strings.Contains(blocked.Detail, "<redacted>") {
		t.Errorf("the detail of a record is not redacted: %q", blocked.Detail)
	}
	if _, err := os.Stat(filepath.Join(records, "example.unrun.json")); !os.IsNotExist(err) {
		t.Error("a record for a claim no run decided")
	}
}

// hopOf is the result of the claim id in the run.
func hopOf(run HopRun, id string) HopResult {
	for _, h := range run.Hops {
		if h.ID == id {
			return h
		}
	}
	return HopResult{}
}

// loadFixtureRun reads the one run under a runs directory.
func loadFixtureRun(t *testing.T, runsDir string) HopRun {
	t.Helper()
	runs, err := loadRuns(runsDir)
	if err != nil || len(runs.Hops) != 1 {
		t.Fatalf("runs %+v, %v", runs.Hops, err)
	}
	return runs.Hops[0]
}

// A void group is no evidence: no record is written for its claims.
func TestAVoidGroupWritesNoRecord(t *testing.T) {
	dir := t.TempDir()
	ready := hopClaim("example.ready", ExpectHopReady, "")
	claims := v4Claims(t, []string{"1.32"}, ready)
	taken := time.Now().UTC().Add(-time.Hour).Truncate(time.Second).Format(time.RFC3339)
	controls := hopControlResults()
	for i := range controls {
		if controls[i].ID == "control.addon-hop.not-helm-rejected" {
			controls[i].Stages.Upgrade = StageHelmRejected
		}
	}
	run := hopRunOnAt("1.32", taken, append(controls, hopReady(ready))...)
	claimsPath, runsDir := writeHopRunFiles(t, dir, claims, run)
	records := filepath.Join(dir, "records")
	if code := evaluateRecords(claimsPath, runsDir, claimsPath, claimsPath, records); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if entries, err := os.ReadDir(records); err != nil || len(entries) != 0 {
		t.Fatalf("records %v, %v", entries, err)
	}
}

// --records is for a v4 claims file only, needs --prufyx and --log, and an
// empty directory; the v3 draft is refused whole.
func TestRecordsFlag(t *testing.T) {
	dir := t.TempDir()
	_, claimsPath, runsDir := decidedFixture(t, dir)
	records := filepath.Join(dir, "records")
	v1 := filepath.Join(dir, "v1.json")
	if err := writeJSON(v1, Claims{Schema: ClaimsSchema, Claims: k8sPlainClaims()}); err != nil {
		t.Fatal(err)
	}
	v2 := filepath.Join(dir, "v2.json")
	if err := writeJSON(v2, v2Claims(t, lines3132, k8sPlainClaims()...)); err != nil {
		t.Fatal(err)
	}
	v3 := filepath.Join(dir, "v3.json")
	if err := os.WriteFile(v3, []byte(strings.Replace(scenarioJSON, "claims/v4", "claims/v3", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{v1, v2, v3} {
		if code := evaluateRecords(file, runsDir, file, file, records); code != 1 {
			t.Errorf("%s: exit %d", file, code)
		}
	}
	for _, args := range [][]string{
		{"evaluate", "--claims", claimsPath, "--runs", runsDir, "--out", filepath.Join(dir, "r.json"), "--log", claimsPath, "--records", records},
		{"evaluate", "--claims", claimsPath, "--runs", runsDir, "--out", filepath.Join(dir, "r.json"), "--prufyx", claimsPath, "--records", records},
	} {
		if code := run(args, os.Stdout, os.Stderr); code != 1 {
			t.Errorf("%v: exit %d", args[len(args)-1], code)
		}
	}
	if _, err := os.Stat(records); !os.IsNotExist(err) {
		t.Fatal("a records directory was created before the checks passed")
	}
	busy := filepath.Join(dir, "busy")
	if err := os.MkdirAll(busy, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(busy, "old.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := evaluateRecords(claimsPath, runsDir, claimsPath, claimsPath, busy); code != 1 {
		t.Errorf("a full directory: exit %d", code)
	}
	if code := evaluateRecords(claimsPath, runsDir, claimsPath, claimsPath, records); code != 0 {
		t.Fatalf("exit %d", code)
	}
	// The records of two evaluations never share a directory.
	if code := evaluateRecords(claimsPath, runsDir, claimsPath, claimsPath, records); code != 1 {
		t.Errorf("a second evaluation into the same directory: exit %d", code)
	}
}

// The outcome of a record follows the expect and observed pair; any other
// verdict writes none.
func TestRecordOutcomeTable(t *testing.T) {
	for _, tc := range []struct {
		// in: expect, blocker, outcome, reason and observed of the claim.
		in [5]string
		// want is the outcome of the record, or "" when there is none.
		want string
	}{
		{[5]string{ExpectHopReady, "", OutcomeConfirmed, "", ObservedReady}, RecordReady},
		{[5]string{ExpectHopReady, "", OutcomeRefuted, BlockerCrashLoop, BlockerCrashLoop}, RecordBlocked},
		{[5]string{ExpectHopReady, "", OutcomeRefuted, ReasonRepeated, ObservedNotReady}, RecordBlocked},
		{[5]string{ExpectHopBlocked, BlockerHelmRejected, OutcomeConfirmed, "", BlockerHelmRejected}, RecordBlocked},
		{[5]string{ExpectHopBlocked, BlockerCrashLoop, OutcomeRefuted, ReasonDisagreement, ObservedReady}, RecordUnknown},
		{[5]string{ExpectHopBlocked, BlockerHelmRejected, OutcomeUndetermined, ReasonOtherBlocker, BlockerCrashLoop}, ""},
		{[5]string{ExpectHopReady, "", OutcomeUndetermined, ReasonPossibleTiming, ""}, ""},
		{[5]string{ExpectHopReady, "", OutcomeError, ReasonToolFailed, ""}, ""},
		{[5]string{ExpectHopReady, "", OutcomeConfirmed, "", ""}, ""},
	} {
		claim := hopClaim("example.hop", tc.in[0], tc.in[1])
		cr := ClaimResult{ID: claim.ID, Kind: KindAddonHop, Outcome: tc.in[2], Reason: tc.in[3], Observed: tc.in[4], Detail: "what the runs showed"}
		cr.deciding = []hopRef{{result: hopReady(claim), run: hopRunOn("1.32")}}
		rec, err := newTestRecord(claim, cr, recordProvenance, hopNow)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%v: a record was made: %+v", tc.in, rec)
			}
			continue
		}
		if err != nil || rec.Outcome != tc.want || rec.Observed != tc.in[4] || rec.ValidUntil != "2027-03-05T13:00:00Z" || rec.GeneratedAt != "2026-12-05T14:00:00Z" {
			t.Errorf("%v: %+v, %v", tc.in, rec, err)
		}
	}
	// The free text of a record is redacted once more as it is written.
	detail := hopClaim("example.hop", ExpectHopReady, "")
	cr := ClaimResult{ID: detail.ID, Kind: KindAddonHop, Outcome: OutcomeConfirmed, Observed: ObservedReady, Detail: "kubeconfig /home/someone/kc; dial 10.0.0.5"}
	cr.deciding = []hopRef{{result: hopReady(detail), run: hopRunOn("1.32")}}
	rec, err := newTestRecord(detail, cr, recordProvenance, hopNow)
	if err != nil || rec.Detail != "kubeconfig <redacted>; dial <redacted>" {
		t.Errorf("detail of the record %q, %v", rec.Detail, err)
	}
	// Without a deciding result there is no record, whatever the verdict says.
	claim := hopClaim("example.hop", ExpectHopReady, "")
	cr = ClaimResult{ID: claim.ID, Kind: KindAddonHop, Outcome: OutcomeConfirmed, Observed: ObservedReady}
	if _, err := newTestRecord(claim, cr, recordProvenance, hopNow); err == nil {
		t.Error("a record without a deciding run was made")
	}
}

// The detail of a record is the evaluation detail plus the diagnosis of every
// deciding result, and may be longer than the reader admits. It is bounded
// after redaction, under MaxDetail characters, on a rune boundary and at a
// word boundary when the cap holds one, and redacted again after the cut, so
// the record is written and reads back valid; the reader keeps its strict
// check.
func TestRecordDetailIsBounded(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopBlocked, BlockerCrashLoop)
	h := hopReady(claim)
	crashLooping(&h)
	h.Unready = nil
	for i := 0; i < 20; i++ {
		h.Unready = append(h.Unready, UnreadyWorkload{Workload: "Deployment/example", Container: "example", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true, Message: strings.Repeat("m", MaxFreeText)})
	}
	claims := v4Claims(t, []string{"1.32", "1.33"}, claim)
	runs := oneRun(h)
	res := Evaluate(claims, runs, Provenance{}, hopNow)
	checkReasons(t, "bounded", res)
	cr := outcomes(res)[claim.ID]
	if cr.Outcome != OutcomeConfirmed || len(cr.Detail) <= MaxDetail {
		t.Fatalf("the claim detail is not past the bound: %+v", cr)
	}
	rec, err := newTestRecord(claim, cr, recordProvenance, hopNow)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Detail) >= MaxDetail || !utf8.ValidString(rec.Detail) || !strings.HasSuffix(rec.Detail, detailCut) || !strings.HasPrefix(rec.Detail, "example from 1.0.0 to 2.0.0 under profile default on line 1.32: blocked by crash-loop as claimed; Deployment/example container example: CrashLoopBackOff (3 terminations) (") {
		t.Errorf("the detail of the record: %d bytes, %q...", len(rec.Detail), rec.Detail[:120])
	}
	// The record is written, and reads back valid.
	dir := filepath.Join(t.TempDir(), "records")
	if err := writeRecords(dir, claims, res, runs, recordProvenance, hopNow); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "example.hop.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTestRecord(data); err != nil {
		t.Errorf("the written record does not read back: %v", err)
	}
	// The boundary is a rune boundary.
	rec.Detail = boundDetail(strings.Repeat("é", MaxDetail/2+10))
	if len(rec.Detail) >= MaxDetail || !utf8.ValidString(rec.Detail) || !strings.HasSuffix(rec.Detail, detailCut) {
		t.Errorf("cut inside a rune: %q", rec.Detail[len(rec.Detail)-12:])
	}
	if got := boundDetail("short"); got != "short" {
		t.Errorf("a short detail is changed: %q", got)
	}
	// The cut falls at a word boundary, and the text is redacted again after
	// it. A detail of one long token whose cut would read as an address, and
	// one whose cut would split a path, give a record the reader admits,
	// under the cap: before, the first read as an address to the reader, so
	// one long detail aborted the whole batch, and the second lost half a
	// path.
	long := hopClaim("example.hop", ExpectHopReady, "")
	for _, tc := range []struct {
		// name of the case.
		name string
		// detail past the cap.
		detail string
		// want is how the bounded detail ends.
		want string
	}{
		// The whole token is no address (1000 is too large an octet); the cut
		// leaves 100.100.100.100, which is one, and the cut text is redacted
		// again.
		{"one long token with an address", strings.Repeat("x", 977) + "-100.100.100.1000zzzzzzzz", "-<redacted>" + detailCut},
		{"cut inside a path", strings.Repeat("abcde ", 164) + "a/root " + strings.Repeat("x", 30), "a/root" + detailCut},
	} {
		cr := ClaimResult{ID: long.ID, Kind: KindAddonHop, Outcome: OutcomeConfirmed, Observed: ObservedReady, Detail: tc.detail}
		cr.deciding = []hopRef{{result: hopReady(long), run: hopRunOn("1.32")}}
		rec, err := newTestRecord(long, cr, recordProvenance, hopNow)
		if err != nil {
			t.Errorf("%s: no record: %v", tc.name, err)
			continue
		}
		if len(rec.Detail) >= MaxDetail || !utf8.ValidString(rec.Detail) || !strings.HasSuffix(rec.Detail, tc.want) {
			t.Errorf("%s: %d bytes, %q", tc.name, len(rec.Detail), rec.Detail[len(rec.Detail)-40:])
		}
		if data, err := json.Marshal(rec); err != nil {
			t.Fatal(err)
		} else if _, err := decodeTestRecord(data); err != nil {
			t.Errorf("%s: the reader refuses the record: %v", tc.name, err)
		}
	}
	// The reader still refuses a longer detail.
	rec = validRecord(t)
	rec.Detail = strings.Repeat("x", MaxDetail+1)
	if data, err := json.Marshal(rec); err != nil {
		t.Fatal(err)
	} else if _, err := decodeTestRecord(data); err == nil {
		t.Error("the reader admitted a detail past the bound")
	}
}

// validRecord is the record of a ready hop claim.
func validRecord(t *testing.T) TestRecord {
	t.Helper()
	claim := hopClaim("example.hop", ExpectHopReady, "")
	cr := ClaimResult{ID: claim.ID, Kind: KindAddonHop, Outcome: OutcomeConfirmed, Observed: ObservedReady, Detail: "ready"}
	cr.deciding = []hopRef{{result: hopReady(claim), run: hopRunOn("1.32")}}
	rec, err := newTestRecord(claim, cr, recordProvenance, hopNow)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

// The strict validator refuses an unknown schema, a member named twice, an
// unknown member, a malformed digest, an outcome outside the three, an
// outcome that does not match the expect and observed pair, a validUntil
// that is not 90 days after runTakenAt, and a free-text value redaction
// would still change.
func TestTestRecordValidator(t *testing.T) {
	data, err := json.MarshalIndent(validRecord(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := decodeTestRecord(append(data, '\n')); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "ruleId") || strings.Contains(string(data), "declared") {
		t.Error("an empty ruleId or declared is written")
	}
	// Images with a numeric tag pass their own validator, which the text
	// redaction would have changed.
	withImages := validRecord(t)
	withImages.Images = HopImages{
		From: []HopImage{{Image: "registry.k8s.io/pause:3.10@sha256:" + strings.Repeat("a", 64), ImageID: "sha256:" + strings.Repeat("b", 64)}},
		To:   []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "docker-pullable://registry.k8s.io/pause@sha256:" + strings.Repeat("c", 64)}},
	}
	if data, err := json.Marshal(withImages); err != nil {
		t.Fatal(err)
	} else if _, err := decodeTestRecord(data); err != nil {
		t.Errorf("a record with sound images: %v", err)
	}
	// The bounds themselves are fine: an id of 100 characters, both roles on
	// one node, a helm version with a build suffix.
	shaped := validRecord(t)
	shaped.ID = strings.Repeat("a", MaxID)
	shaped.Runner.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane", "worker"}}}
	shaped.Runner.HelmVersion = "v3.18.0+gabcdef_1"
	if data, err := json.Marshal(shaped); err != nil {
		t.Fatal(err)
	} else if _, err := decodeTestRecord(data); err != nil {
		t.Errorf("a record of its shape: %v", err)
	}
	for _, tc := range []struct {
		// name of the broken member.
		name string
		// breakIt breaks it.
		breakIt func(*TestRecord)
	}{
		{"decision rules", func(r *TestRecord) { r.DecisionRules = "addon-hop-rules/0" }},
		{"claims schema", func(r *TestRecord) { r.ClaimsSchema = "prufyx.io/kind-val-claims/v3" }},
		{"outcome outside the three", func(r *TestRecord) { r.Outcome = "PASS" }},
		{"outcome not of the pair", func(r *TestRecord) { r.Outcome = RecordBlocked }},
		{"observed undecided", func(r *TestRecord) { r.Observed = "" }},
		{"from digest malformed", func(r *TestRecord) { r.From.SHA256 = "sha256:abc" }},
		{"to appVersion empty", func(r *TestRecord) { r.To.AppVersion = " " }},
		{"same appVersion", func(r *TestRecord) { r.To.AppVersion = "v1.0.0" }},
		{"chart version empty", func(r *TestRecord) { r.To.Version = "" }},
		{"repository malformed", func(r *TestRecord) { r.From.Repository = "http://charts.example.io" }},
		{"embedded outside a control", func(r *TestRecord) { r.From.Repository = embeddedChartRepository }},
		{"deployment mode", func(r *TestRecord) { r.Deployment.Mode = "kustomize" }},
		{"seed digest malformed", func(r *TestRecord) { r.Deployment.SeedDigest = "" }},
		{"predicate pointer", func(r *TestRecord) { r.Predicates = []HopPredicate{{Pointer: "-", Value: json.RawMessage(`1`)}} }},
		{"predicate null", func(r *TestRecord) { r.Predicates = []HopPredicate{{Pointer: "/a", Value: json.RawMessage(`null`)}} }},
		{"probe outcome", func(r *TestRecord) {
			r.Probes = []HopProbeResult{{Kind: ProbeReadable, When: WhenAfter, Target: "v1 Service example", Outcome: "failed"}}
		}},
		{"probe with detail", func(r *TestRecord) {
			r.Probes = []HopProbeResult{{Kind: ProbeReadable, When: WhenAfter, Target: "v1 Service example", Outcome: ProbeOK, Detail: "content"}}
		}},
		{"detail with a path", func(r *TestRecord) { r.Detail = "kubeconfig /home/someone/kc" }},
		{"detail with an address", func(r *TestRecord) { r.Detail = "dial 10.0.0.5" }},
		{"detail too long", func(r *TestRecord) { r.Detail = strings.Repeat("x", MaxDetail+1) }},
		// Images: the validator of the run, never the text redaction.
		{"image on a private address", func(r *TestRecord) {
			r.Images = HopImages{From: []HopImage{{Image: "10.0.0.1/pause:3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}}
		}},
		{"image with a space", func(r *TestRecord) {
			r.Images = HopImages{To: []HopImage{{Image: "registry.k8s.io/pause :3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}}
		}},
		{"image ID undigested", func(r *TestRecord) {
			r.Images = HopImages{To: []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "registry.k8s.io/pause:3.10"}}}
		}},
		// The shape of what is copied without one: ids, lines, versions,
		// targets and node roles are bounded.
		{"id longer than 100 characters", func(r *TestRecord) { r.ID = strings.Repeat("a", MaxID+1) }},
		{"runner line with a patch", func(r *TestRecord) { r.Runner.Line = "1.32.3" }},
		{"runner line without a minor", func(r *TestRecord) { r.Runner.Line = "1" }},
		{"runner serverVersion with a space", func(r *TestRecord) { r.Runner.ServerVersion = "v1.32.0 x" }},
		{"runner helmVersion too long", func(r *TestRecord) { r.Runner.HelmVersion = strings.Repeat("v", MaxVersion+1) }},
		{"chart version too long", func(r *TestRecord) { r.To.Version = strings.Repeat("1", MaxVersion+1) }},
		{"chart appVersion with whitespace", func(r *TestRecord) { r.From.AppVersion = " 1.0.0" }},
		{"probe target too long", func(r *TestRecord) { r.Probes[0].Target = strings.Repeat("t", MaxTarget+1) }},
		{"probe target with a colon", func(r *TestRecord) { r.Probes[0].Target = "v1 Service x:y" }},
		{"node with an unknown role", func(r *TestRecord) {
			r.Runner.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane", "master"}}}
		}},
		{"node roles out of order", func(r *TestRecord) {
			r.Runner.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"worker", "control-plane"}}}
		}},
		{"scope backend", func(r *TestRecord) { r.Scope.Backend = "kamaji" }},
		{"scope approximated", func(r *TestRecord) { r.Scope.Approximated = []string{"something"} }},
		{"scope omitted list", func(r *TestRecord) { r.Scope.Omitted = r.Scope.Omitted[:3] }},
		{"node without name", func(r *TestRecord) { r.Runner.Nodes = []HopNode{{Roles: []string{"control-plane"}}} }},
		{"node image unpinned", func(r *TestRecord) { r.Runner.NodeImage = "kindest/node:v1.32.0" }},
		{"node image unproven", func(r *TestRecord) {
			r.Runner.ObservedImageDigests = []string{"kindest/node@sha256:" + strings.Repeat("f", 64)}
		}},
		{"architecture empty", func(r *TestRecord) { r.Runner.Architecture = "" }},
		{"runtime empty", func(r *TestRecord) { r.Runner.ContainerRuntimeVersion = "" }},
		{"config digest malformed", func(r *TestRecord) { r.Runner.ClusterConfigDigest = "" }},
		{"run digest malformed", func(r *TestRecord) { r.Run.RunDigest = "sha256:run" }},
		{"run taken not RFC 3339", func(r *TestRecord) { r.Run.RunTakenAt = "2026-12-05" }},
		{"claim digest malformed", func(r *TestRecord) { r.ClaimDigest = "" }},
		{"observation digest malformed", func(r *TestRecord) { r.ObservationDigest = "" }},
		{"declared verified", func(r *TestRecord) {
			r.Declared = &RecordDeclared{SourceCommit: HopCommits{From: strings.Repeat("a", 40), To: strings.Repeat("b", 40)}}
		}},
		{"declared commit short", func(r *TestRecord) {
			r.Declared = &RecordDeclared{SourceCommit: HopCommits{From: "abc", To: strings.Repeat("b", 40)}, Unverified: true}
		}},
		{"valid until a day later", func(r *TestRecord) { r.ValidUntil = "2027-03-06T13:00:00Z" }},
		{"valid until from the evaluation", func(r *TestRecord) { r.ValidUntil = "2027-03-06T14:00:00Z" }},
		{"generated not RFC 3339", func(r *TestRecord) { r.GeneratedAt = "1970-01-01" }},
		{"project not a slug", func(r *TestRecord) { r.Project = "Example" }},
		{"component malformed", func(r *TestRecord) { r.Component = "github.com/example/example" }},
		{"expect unknown", func(r *TestRecord) { r.Expect = "maybe" }},
		{"id not a file name", func(r *TestRecord) { r.ID = "a/b" }},
	} {
		rec := validRecord(t)
		tc.breakIt(&rec)
		data, _ := json.Marshal(rec)
		if _, err := decodeTestRecord(data); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	// The schema of a record is checked first: the v1 draft is unknown.
	draft := bytes.Replace(data, []byte(TestRecordSchema), []byte("prufyx.io/test-record/v1"), 1)
	member := bytes.Replace(data, []byte(`"outcome": "HOP_READY"`), []byte(`"outcome": "HOP_READY", "verdict": "SAFE"`), 1)
	trailing := append(append([]byte(nil), data...), []byte(" {}")...)
	noSchema := bytes.Replace(data, []byte(`"schema": "prufyx.io/test-record/v2",`), []byte(""), 1)
	for name, broken := range map[string][]byte{"v1 draft": draft, "unknown member": member, "trailing data": trailing, "not JSON": []byte("{"), "no schema": noSchema} {
		if _, err := decodeTestRecord(broken); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A member named twice is refused on the bytes, before the decoder keeps
	// the last one: at the top, and in a nested object. Each record would
	// read back valid on the member the decoder keeps.
	sound, err := json.Marshal(validRecord(t))
	if err != nil {
		t.Fatal(err)
	}
	doubled := bytes.Replace(sound, []byte(`"outcome":"HOP_READY"`), []byte(`"outcome":"HOP_BLOCKED","outcome":"HOP_READY"`), 1)
	nested := bytes.Replace(sound, []byte(`"sha256":"`), []byte(`"sha256":"sha256:x","sha256":"`), 1)
	for name, broken := range map[string][]byte{"a member named twice": doubled, "a member named twice in a nested object": nested} {
		if bytes.Equal(broken, sound) {
			t.Fatalf("%s: the record holds no such member", name)
		}
		if _, err := decodeTestRecord(broken); err == nil || !strings.Contains(err.Error(), "twice") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The record example of the documentation is the golden record, line for
// line, so the two cannot drift apart.
func TestDocsShowTheGoldenRecord(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "kind-val.md"))
	if err != nil {
		t.Fatal(err)
	}
	i := strings.Index(string(doc), "golden fixture:")
	if i < 0 {
		t.Fatal("the documentation no longer shows the golden record")
	}
	text := string(doc[i:])
	start := strings.Index(text, "```json\n")
	if start < 0 {
		t.Fatal("no JSON block after the golden record")
	}
	block := text[start+len("```json\n"):]
	end := strings.Index(block, "\n```\n")
	if end < 0 {
		t.Fatal("the record example of the documentation is not one closed JSON block")
	}
	golden, err := os.ReadFile(filepath.Join("testdata", "test-record-v2.golden.json"))
	if err != nil {
		t.Fatal(err)
	}
	if block[:end+1] != string(golden) {
		t.Fatal("the record example of the documentation differs from testdata/test-record-v2.golden.json")
	}
}
