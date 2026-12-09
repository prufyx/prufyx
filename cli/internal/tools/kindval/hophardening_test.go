// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The architecture and the container runtime of a run reach every record
// written from it: both are of a closed shape, in the run and in the record.
// What kind reports passes.
func TestRunnerArchitectureAndRuntimeAreBounded(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	for _, sound := range []struct {
		// arch and runtime are what kind reports.
		arch, runtime string
	}{{"amd64", "containerd://2.1.1"}, {"arm64", "containerd://1.7.27"}, {"s390x", "cri-o://1.32.0"}, {"amd64", "docker://28.0.1+dfsg"}} {
		run := hopRunOn("1.32", hopReady(claim))
		run.Architecture, run.ContainerRuntimeVersion = sound.arch, sound.runtime
		if err := run.validate(); err != nil {
			t.Errorf("run %s %s refused: %v", sound.arch, sound.runtime, err)
		}
		rec := validRecord(t)
		rec.Runner.Architecture, rec.Runner.ContainerRuntimeVersion = sound.arch, sound.runtime
		data, _ := json.Marshal(rec)
		if _, err := decodeTestRecord(data); err != nil {
			t.Errorf("record %s %s refused: %v", sound.arch, sound.runtime, err)
		}
	}
	for _, bad := range []struct {
		// name of the case; arch and runtime break one of the two.
		name, arch, runtime string
	}{
		{"architecture with a path", "amd64/home/someone", "containerd://2.1.1"},
		{"architecture with a space", "amd 64", "containerd://2.1.1"},
		{"architecture upper case", "AMD64", "containerd://2.1.1"},
		{"architecture too long", strings.Repeat("a", 33), "containerd://2.1.1"},
		{"runtime without a scheme", "amd64", "2.1.1"},
		{"runtime with a host", "amd64", "containerd://10.0.0.5:6443"},
		{"runtime with a path", "amd64", "containerd://2.1.1/home/someone"},
		{"runtime with a space", "amd64", "containerd://2.1.1 x"},
		{"runtime too long", "amd64", "containerd://" + strings.Repeat("1", 65)},
		{"runtime with a user", "amd64", "containerd://pivot@build"},
		{"runtime version an address", "amd64", "containerd://10.0.0.5"},
		{"runtime version holding an address", "amd64", "containerd://1.7.27-10.0.0.5"},
	} {
		run := hopRunOn("1.32", hopReady(claim))
		run.Architecture, run.ContainerRuntimeVersion = bad.arch, bad.runtime
		if err := run.validate(); err == nil {
			t.Errorf("run, %s: accepted", bad.name)
		}
		rec := validRecord(t)
		rec.Runner.Architecture, rec.Runner.ContainerRuntimeVersion = bad.arch, bad.runtime
		data, _ := json.Marshal(rec)
		if _, err := decodeTestRecord(data); err == nil {
			t.Errorf("record, %s: accepted", bad.name)
		}
	}
}

// The decoder matches member names in any case and keeps the last match: a
// seed object that names kind twice, once in another case, would pass the
// Secret check on one and seed the other. Such a seed is refused, at the
// top and in the metadata, and so is a member named twice.
func TestSeedRefusesCaseVariantMembers(t *testing.T) {
	for name, object := range map[string]string{
		"Kind after kind":              `{"apiVersion":"v1","kind":"Secret","Kind":"ConfigMap","metadata":{"name":"x"}}`,
		"KIND before kind":             `{"apiVersion":"v1","KIND":"Secret","kind":"ConfigMap","metadata":{"name":"x"}}`,
		"apiversion":                   `{"apiVersion":"v1","apiversion":"v2","kind":"ConfigMap","metadata":{"name":"x"}}`,
		"Metadata":                     `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x"},"Metadata":{"name":"y"}}`,
		"After":                        `{"apiVersion":"v1","kind":"ConfigMap","After":true,"metadata":{"name":"x"}}`,
		"Name in metadata":             `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","Name":"y"}}`,
		"Namespace in metadata":        `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","namespace":"a","NameSpace":"b"}}`,
		"kind with a Kelvin sign":      "{\"apiVersion\":\"v1\",\"kind\":\"Secret\",\"\u212aind\":\"ConfigMap\",\"metadata\":{\"name\":\"x\"}}",
		"kind named twice":             `{"apiVersion":"v1","kind":"Secret","kind":"ConfigMap","metadata":{"name":"x"}}`,
		"name named twice in metadata": `{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","name":"y"}}`,
	} {
		c := hopClaim("example.hop", ExpectHopReady, "")
		seededWith(object)(&c)
		if err := validateAddonHop(c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Other members in another case are the manifest's own: free.
	c := hopClaim("example.hop", ExpectHopReady, "")
	seededWith(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"x","Labels":{"a":"b"}},"Spec":{}}`)(&c)
	if err := validateAddonHop(c); err != nil {
		t.Errorf("a seed with other members refused: %v", err)
	}
}

// Every text of a hop result that reaches a detail or a finding is bounded
// and redacted, or of a closed shape: the not-ready entries, the
// rejections, the seed objects and the definitions removed or left over.
func TestHopResultTextsAreBounded(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	with := func(change func(h *HopResult)) HopRun {
		h := hopReady(claim)
		change(&h)
		return hopRunOn("1.32", h)
	}
	for _, tc := range []struct {
		// name of the case.
		name string
		// change breaks the result.
		change func(*HopResult)
	}{
		{"unready workload with a path", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment /home/someone/kc"}}
		}},
		{"unready workload too long", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/" + strings.Repeat("x", MaxTarget)}}
		}},
		{"unready container with an address", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "dial 10.0.0.5"}}
		}},
		{"unready container too long", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: strings.Repeat("c", MaxObjectName+1)}}
		}},
		{"unready reason with a host", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Reason: "https://build.internal/x"}}
		}},
		{"unready reason too long", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Reason: strings.Repeat("r", MaxReason+1)}}
		}},
		{"rejection stage with a colon", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "build.internal:6443", Reason: "Failed"}}
		}},
		{"rejection stage too long", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: strings.Repeat("s", MaxTarget+1), Reason: "Failed"}}
		}},
		{"rejection reason with a user at a host", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "pivot@build.internal"}}
		}},
		{"rejection reason too long", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: strings.Repeat("r", MaxReason+1)}}
		}},
		{"seed api with a path", func(h *HopResult) {
			h.SeedObjects = []SeedObjectResult{{API: "v1 /home/someone/kc", Name: "x", Outcome: "created"}}
		}},
		{"seed name with an address", func(h *HopResult) {
			h.SeedObjects = []SeedObjectResult{{API: "v1 ConfigMap", Name: "10.0.0.5", Outcome: "created"}}
		}},
		{"seed name too long", func(h *HopResult) {
			h.SeedObjects = []SeedObjectResult{{API: "v1 ConfigMap", Name: strings.Repeat("n", MaxObjectName+1), Outcome: "created"}}
		}},
		{"crd removed without a version", func(h *HopResult) { h.CRDs.Removed = []string{"gadgets.example.io"} }},
		{"crd removed with a path", func(h *HopResult) { h.CRDs.Removed = []string{"gadgets.example.io /home/someone"} }},
		{"crd removed upper case", func(h *HopResult) { h.CRDs.Removed = []string{"Gadgets.example.io v1"} }},
		{"crd leftover with a space", func(h *HopResult) { h.CRDs.Leftover = []string{"gadgets.example.io x"} }},
		{"crd leftover with a host and port", func(h *HopResult) { h.CRDs.Leftover = []string{"build.internal:6443"} }},
	} {
		if err := with(tc.change).validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	sound := with(func(h *HopResult) {
		h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "example", Reason: "CrashLoopBackOff"}}
		h.Rejections = []HopRejection{{Stage: "v1 ConfigMap x", Reason: "Failed", Object: "x"}}
		h.SeedObjects = []SeedObjectResult{{API: "example.io/v1 Gadget", Name: "gadget-1", Outcome: "created"}}
		h.CRDs.Removed = []string{"gadgets.example.io v1beta1"}
		h.CRDs.Leftover = []string{"gadgets.example.io"}
	})
	if err := sound.validate(); err != nil {
		t.Errorf("bounded texts refused: %v", err)
	}
}

// A run file that names a member twice, at the top, is refused: the reader
// would keep the last one, and the digest of the file would not tell. Data
// after the run is refused too.
func TestRunFileRefusesRepeatedMembersAndTrailingData(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	data := runFile(t, hopRunOn("1.32", hopReady(claim)))
	doubled := bytes.Replace(data, []byte(`"line": "1.32",`), []byte(`"line": "1.31", "line": "1.32",`), 1)
	if bytes.Equal(doubled, data) {
		t.Fatal("the run holds no line member")
	}
	dir := t.TempDir()
	writeRun(t, dir, doubled)
	if _, err := loadRuns(dir); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("a top-level member named twice: %v", err)
	}
	if _, err := runFileDigest(append(append([]byte(nil), data...), []byte(" {}")...)); err == nil {
		t.Error("trailing data after the run: accepted")
	}
	if _, err := runFileDigest(data); err != nil {
		t.Errorf("a sound run: %v", err)
	}
}

// A run written through redactRun passes the reader: every text the reader
// checks is cleaned on the writer side, the names and reasons the reader
// now bounds among them, and the observation digest follows.
func TestRedactRunCleansWhatTheReaderChecks(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	h := hopReady(claim)
	h.SeedObjects = []SeedObjectResult{{API: "v1 /home/someone/kc", Name: "10.0.0.5", Outcome: "created"}}
	h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "pivot@build.internal", Object: "x"}}
	h.Unready = []UnreadyWorkload{{Workload: "Deployment /home/someone/kc", Container: "dial 10.0.0.5", Reason: "https://build.internal/x"}}
	dirty := hopRunOn("1.32", h)
	if err := dirty.validate(); err == nil {
		t.Fatal("the unredacted run is accepted: the fixture holds nothing to clean")
	}
	run := hopRunOn("1.32", h)
	run.RunDigest = ""
	redactRun(&run)
	run = sealedRun(run)
	dir := t.TempDir()
	writeRun(t, dir, runFile(t, run))
	runs, err := loadRuns(dir)
	if err != nil {
		t.Fatalf("the redacted run is refused: %v", err)
	}
	got := runs.Hops[0].Hops[0]
	for _, s := range []string{got.SeedObjects[0].API, got.SeedObjects[0].Name, got.Rejections[0].Reason, got.Unready[0].Workload, got.Unready[0].Container, got.Unready[0].Reason} {
		if holdsRedactable(s) || strings.Contains(s, "someone") || strings.Contains(s, "10.0.0.5") || strings.Contains(s, "build.internal") {
			t.Errorf("a value still holds what redaction removes: %q", s)
		}
	}
	if got.ObservationDigest != observationDigest(got) {
		t.Error("the observation digest does not follow the redacted result")
	}
}

// Record files are created only when none of their name exists, and a set
// that fails midway leaves none of the files this call wrote, and nothing
// else touched.
func TestWriteRecordsIsWholeOrAbsent(t *testing.T) {
	base := t.TempDir()
	claims, _, runsDir := decidedFixture(t, base)
	runs, err := loadRuns(runsDir)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	res := Evaluate(claims, runs, recordProvenance, now)
	defer func() { createRecordFile = writeNewFile }()

	// Another writer makes the second file first: it is kept as it is, and
	// the first file this call wrote is removed.
	dir := filepath.Join(base, "records-raced")
	createRecordFile = func(path string, data []byte) (bool, error) {
		if filepath.Base(path) == "example.ready.json" {
			if err := os.WriteFile(path, []byte("other"), 0o600); err != nil {
				return false, err
			}
		}
		return writeNewFile(path, data)
	}
	if err := writeRecords(dir, claims, res, recordProvenance, now); err == nil || !errors.Is(err, os.ErrExist) {
		t.Errorf("a file made by another writer: %v", err)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "example.ready.json")); err != nil || string(got) != "other" {
		t.Errorf("the other writer's file: %q, %v", got, err)
	}
	for _, name := range []string{"example.blocked.json", "example.unblocked.json"} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Errorf("%s left behind: %v", name, err)
		}
	}

	// A write that fails after the file was created: every file of the
	// call is removed, the unfinished one among them.
	dir = filepath.Join(base, "records-failed")
	createRecordFile = func(path string, data []byte) (bool, error) {
		if filepath.Base(path) == "example.unblocked.json" {
			created, _ := writeNewFile(path, data[:1])
			return created, errors.New("disk full")
		}
		return writeNewFile(path, data)
	}
	if err := writeRecords(dir, claims, res, recordProvenance, now); err == nil {
		t.Error("a failed write: no error")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Errorf("records left after a failed write: %v, %v", entries, err)
	}

	// Without a failure all three are written.
	createRecordFile = writeNewFile
	dir = filepath.Join(base, "records")
	if err := writeRecords(dir, claims, res, recordProvenance, now); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 3 {
		t.Errorf("records %v, %v", entries, err)
	}
}

// Results that disagree within one line are timing; results that agree
// within each line and differ across the lines are a difference of the
// lines. Both leave the claim undetermined.
func TestDisagreementWithinAndAcrossLines(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	at := func(uid, line, takenAt string, h HopResult) HopRun {
		return hopRunOf(uid, line, takenAt, append(hopControlResults(), h)...)
	}
	ready, unready := hopReady(claim), notReadyResult(claim)
	sameLine := Runs{Hops: []HopRun{at("a", "1.32", "2026-12-05T13:00:00Z", ready), at("b", "1.32", "2026-12-05T13:30:00Z", unready)}}
	if got := outcomes(evalHop(t, claim, sameLine))[claim.ID]; got.Outcome != OutcomeUndetermined || got.Reason != ReasonPossibleTiming || !strings.Contains(got.Detail, "the runs do not agree") {
		t.Errorf("one line, two observations: %+v", got)
	}
	acrossLines := Runs{Hops: []HopRun{at("a", "1.32", "2026-12-05T13:00:00Z", ready), at("b", "1.33", "2026-12-05T13:30:00Z", unready)}}
	if got := outcomes(evalHop(t, claim, acrossLines))[claim.ID]; got.Outcome != OutcomeUndetermined || got.Reason != ReasonLinesDisagree || !strings.Contains(got.Detail, "the lines do not agree") {
		t.Errorf("two lines, one observation each: %+v", got)
	}
	// A line that disagrees with itself makes the whole timing, whatever the
	// other line says.
	mixed := Runs{Hops: []HopRun{at("a", "1.32", "2026-12-05T13:00:00Z", ready), at("b", "1.32", "2026-12-05T13:20:00Z", unready), at("c", "1.33", "2026-12-05T13:40:00Z", unready)}}
	if got := outcomes(evalHop(t, claim, mixed))[claim.ID]; got.Outcome != OutcomeUndetermined || got.Reason != ReasonPossibleTiming {
		t.Errorf("one line disagrees with itself: %+v", got)
	}
}

// The node image digest a hop claim reports is the one of the first result
// that decides: none when every result was dropped, the fresh one's when a
// dropped result comes first.
func TestHopNodeImageDigestOfTheDecidingResult(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	decide := func(runs Runs) ClaimResult {
		return newEvaluator(runs, Provenance{}, &Results{Schema: ResultsSchemaV4}, []Claim{claim}, hopNow).evaluate(claim)
	}
	stale := hopRunOnAt("1.33", "2026-11-01T13:00:00Z", hopReady(claim))
	future := hopRunOnAt("1.32", "2026-12-05T15:00:00Z", hopReady(claim))
	fresh := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", hopReady(claim))
	for _, runs := range []Runs{{Hops: []HopRun{stale}}, {Hops: []HopRun{future, stale}}, {Hops: []HopRun{stale, future}}} {
		if got := decide(runs); got.Outcome != OutcomeError || got.NodeImageDigest != "" {
			t.Errorf("every result dropped: %s %q", got.Outcome, got.NodeImageDigest)
		}
	}
	if got := decide(Runs{Hops: []HopRun{stale, fresh}}); got.Outcome != OutcomeConfirmed || got.NodeImageDigest != imageDigest(fresh.Image) {
		t.Errorf("a dropped result before the fresh one: %s %q, want %q", got.Outcome, got.NodeImageDigest, imageDigest(fresh.Image))
	}
}
