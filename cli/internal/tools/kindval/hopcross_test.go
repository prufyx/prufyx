// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/hoprecord"
)

// The cross test of the verify design (condition 13a): it needs no new code.
// A claims file gives the pins (hwPinsFromClaims), the writer builds the
// record from two runs (buildHopRecord), and the record checker, handed the
// same pins converted field by field and the runner names as plain strings,
// must admit it. A refusal here means the writer can emit bytes the checker
// does not accept: it is fixed in the writer or in the fixture, never in the
// checker.

// hcPins converts the writer's pins to the checker's, one field at a time. No
// encoding round trip: a member one side lacks must show up as a compile error
// or as a refusal, not vanish in a shared codec.
func hcPins(p hwPins) hoprecord.Pins {
	probes := make([]hoprecord.Probe, len(p.Probes))
	for i, q := range p.Probes {
		probes[i] = hoprecord.Probe{ID: q.ID, Kind: q.Kind, When: q.When, ObjectRef: q.ObjectRef, DefinitionSHA256: q.DefinitionSHA256}
	}
	return hoprecord.Pins{
		Pair: hoprecord.Pair{Project: p.Pair.Project, ChartFrom: p.Pair.ChartFrom, ChartTo: p.Pair.ChartTo, AppFrom: p.Pair.AppFrom, AppTo: p.Pair.AppTo,
			Profile: p.Pair.Profile, Release: p.Pair.Release, Namespace: p.Pair.Namespace},
		ClaimsSHA256: p.ClaimsSHA256, ClaimDigest: p.ClaimDigest, ClaimID: p.ClaimID,
		ChartSHA256From: p.ChartSHA256From, ChartSHA256To: p.ChartSHA256To, DependencySetSHA256: p.DependencySetSHA256,
		NodeImageDigest: p.NodeImageDigest, ValuesSHA256: p.ValuesSHA256, SeedSHA256: p.SeedSHA256, ProbeListSHA256: p.ProbeListSHA256,
		Probes: probes,
		Tooling: hoprecord.Tooling{KindVersion: p.Tooling.KindVersion, KindSHA256: p.Tooling.KindSHA256, HelmVersion: p.Tooling.HelmVersion,
			HelmSHA256: p.Tooling.HelmSHA256, KubectlVersion: p.Tooling.KubectlVersion, KubectlSHA256: p.Tooling.KubectlSHA256,
			ClusterConfigSHA256: p.Tooling.ClusterConfigSHA256, HarnessSHA256: p.Tooling.HarnessSHA256},
		Writer: p.Writer,
	}
}

// hcCrossPins derives the pins as `kindval record` does: the claims file for
// what it holds, the tooling file for the rest, the writer name as given.
func hcCrossPins(t *testing.T, s hwSetup) hwPins {
	t.Helper()
	p, err := hwPinsFromClaims(s.args["--claims"], s.args["--id"])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(s.args["--tooling"])
	if err != nil {
		t.Fatal(err)
	}
	var tp hwToolPins
	if err := hwStrictRead(raw, &tp); err != nil || !tp.valid() {
		t.Fatalf("tooling file: %v", err)
	}
	p.DependencySetSHA256, p.NodeImageDigest, p.Tooling, p.Writer = tp.DependencySetSHA256, tp.NodeImageDigest, tp.Tooling, s.args["--writer"]
	return p
}

func TestHopCrossWriterRecordIsAdmittedByTheChecker(t *testing.T) {
	s := newHwSetup(t)
	pins := hcCrossPins(t, s)
	runA, err := os.ReadFile(s.args["--run-a"])
	if err != nil {
		t.Fatal(err)
	}
	runB, err := os.ReadFile(s.args["--run-b"])
	if err != nil {
		t.Fatal(err)
	}
	rec, hold, err := buildHopRecord(pins, hwIn{"runner-one", runA}, hwIn{"runner-two", runB})
	if err != nil || hold != "" || len(rec) == 0 {
		t.Fatalf("the writer emitted no record: hold %q, error %v", hold, err)
	}
	cp := hcPins(pins)
	v := hoprecord.Verify(rec, hoprecord.Run{Runner: "runner-one", Bytes: runA}, hoprecord.Run{Runner: "runner-two", Bytes: runB}, cp)
	if v.Outcome != hoprecord.Admit || !v.Admitted() {
		t.Fatalf("the checker did not admit the writer's record: %s %s", v.Outcome, v.Reason)
	}
	got, ok := v.Record()
	if !ok {
		t.Fatal("an admitted verdict holds no record")
	}
	var back hwRecord
	if err := decodeJSON(rec, &back); err != nil || got.RecordDigest != back.RecordDigest {
		t.Fatalf("the admitted digest %q is not the written digest %q (%v)", got.RecordDigest, back.RecordDigest, err)
	}
	// The order in which the two runs are handed over does not matter.
	w := hoprecord.Verify(rec, hoprecord.Run{Runner: "runner-two", Bytes: runB}, hoprecord.Run{Runner: "runner-one", Bytes: runA}, cp)
	if !w.Admitted() {
		t.Fatalf("the checker refused the swapped order: %s %s", w.Outcome, w.Reason)
	}
}

// Control of the cross test: the same record, with a runner name the registry
// would not give, is not admitted, so the Admit above is not a default.
func TestHopCrossControlWrongRunnerIsNotAdmitted(t *testing.T) {
	s := newHwSetup(t)
	pins := hcCrossPins(t, s)
	runA, _ := os.ReadFile(s.args["--run-a"])
	runB, _ := os.ReadFile(s.args["--run-b"])
	rec, hold, err := buildHopRecord(pins, hwIn{"runner-one", runA}, hwIn{"runner-two", runB})
	if err != nil || hold != "" {
		t.Fatalf("the writer emitted no record: hold %q, error %v", hold, err)
	}
	v := hoprecord.Verify(rec, hoprecord.Run{Runner: "runner-one", Bytes: runA}, hoprecord.Run{Runner: "runner-three", Bytes: runB}, hcPins(pins))
	if v.Admitted() || v.Outcome != hoprecord.Refuse || v.Reason != hoprecord.ReasonMismatch {
		t.Fatalf("a record naming other runners was not refused as differing from the derived one: %s %s", v.Outcome, v.Reason)
	}
}
