// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"strings"
	"testing"
)

func TestVerifyAdmitsGoldenRecord(t *testing.T) {
	f := newFixture(t)
	v := f.verify()
	if v.Outcome != Admit || !v.Admitted() || v.Reason != ReasonNone {
		t.Fatalf("golden record not admitted: %v %q", v.Outcome, v.Reason)
	}
	rec, ok := v.Record()
	if !ok {
		t.Fatal("no record on an admit")
	}
	if rec.RecordDigest == "" || rec.Pair.Project != "demo" || len(rec.Verdicts) != 2 {
		t.Fatalf("unexpected record %+v", rec)
	}
	// Free server text of the results never reaches the record.
	if strings.Contains(string(f.bytes), "free server text") {
		t.Fatal("free text in record")
	}
	// The record bytes are exactly the canonical form of the decoded record.
	again, err := CanonicalBytes(rec)
	if err != nil || string(again) != string(f.bytes) {
		t.Fatal("record is not canonical")
	}
}

func TestVerifyZeroVerdictAdmitsNothing(t *testing.T) {
	var v Verdict
	if v.Outcome != Refuse || v.Admitted() {
		t.Fatal("zero verdict must refuse")
	}
	if _, ok := v.Record(); ok {
		t.Fatal("zero verdict holds a record")
	}
	if (Verdict{Outcome: Admit}).Admitted() {
		t.Fatal("an admit without a record is not admitted")
	}
}

func TestVerifyIgnoresPlantedServerText(t *testing.T) {
	f := newFixture(t)
	for _, d := range f.docs {
		for _, c := range claimsOf(d) {
			c.(map[string]any)["detail"] = "PLANTED-SECRET-TEXT"
			c.(map[string]any)["install_error"] = map[string]any{"lines": []any{"PLANTED-SECRET-TEXT"}}
		}
	}
	f.rebuild(t)
	v := f.verify()
	if !v.Admitted() {
		t.Fatalf("not admitted: %q", v.Reason)
	}
	rec, _ := v.Record()
	if strings.Contains(string(mustJSON(t, rec)), "PLANTED") {
		t.Fatal("planted text reached the record")
	}
}

type tweak func(t *testing.T, f *fixture)

func TestVerifyNegatives(t *testing.T) {
	cases := []struct {
		name    string
		tweak   tweak
		outcome Outcome
		reason  Reason
	}{
		{"first run is schema v1", func(t *testing.T, f *fixture) {
			f.docs[0]["schema"] = "prufyx.io/kind-val-results/v1"
			f.rebuild2(t)
		}, Refuse, ReasonSchemaNotV2},
		{"second run is schema v4", func(t *testing.T, f *fixture) {
			f.docs[1]["schema"] = "prufyx.io/kind-val-results/v4"
			f.rebuild2(t)
		}, Refuse, ReasonSchemaNotV2},
		{"results are not json", func(t *testing.T, f *fixture) { f.runs[0].Results = []byte("{") }, Refuse, ReasonBadResults},
		{"results with duplicate key", func(t *testing.T, f *fixture) {
			f.runs[0].Results = []byte(strings.Replace(string(f.runs[0].Results), `"schema":`, `"schema":"x","schema":`, 1))
		}, Refuse, ReasonBadResults},
		{"results with case-variant key", func(t *testing.T, f *fixture) {
			f.runs[0].Results = []byte(strings.Replace(string(f.runs[0].Results), `"claims":`, `"Claims":[],"claims":`, 1))
		}, Refuse, ReasonBadResults},
		{"unequal runs: server version differs", func(t *testing.T, f *fixture) {
			f.docs[1]["lines"].([]any)[0].(map[string]any)["serverVersion"] = "v1.31.9"
			f.rebuild2(t)
		}, Hold, HoldRunDisagreement},
		{"unequal runs: claim digest differs", func(t *testing.T, f *fixture) {
			claimsOf(f.docs[1])[0].(map[string]any)["nodeImageDigest"] = digest132
			f.rebuild2(t)
		}, Hold, HoldRunDisagreement},
		{"unequal runs: claim reason differs", func(t *testing.T, f *fixture) {
			// still confirmed, but the closed reason field differs
			claimsOf(f.docs[1])[0].(map[string]any)["reason"] = "repeated"
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"runs differ only in generatedAt and log digest", func(t *testing.T, f *fixture) {
			f.docs[1]["logDigest"] = "sha256:other"
			f.rebuild2(t)
		}, Admit, ReasonNone},
		{"same runner twice", func(t *testing.T, f *fixture) { f.runs[1].Runner = f.runs[0].Runner }, Refuse, ReasonNotIndependent},
		{"same results file twice", func(t *testing.T, f *fixture) { f.runs[1].Results = f.runs[0].Results }, Refuse, ReasonNotIndependent},
		{"runner with free text", func(t *testing.T, f *fixture) { f.runs[0].Runner = "Box A; drop" }, Refuse, ReasonBadResults},
		{"control missing from results", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["controls"] = controlsOf(d)[1:]
			}
			f.rebuild2(t)
		}, Refuse, ReasonControlSet},
		{"control group dropped from totals", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				g := totalsOf(d)["controls"].([]any)
				totalsOf(d)["controls"] = g[:len(g)-1]
			}
			f.rebuild2(t)
		}, Refuse, ReasonControlSet},
		{"no controls at all", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["controls"] = []any{}
				totalsOf(d)["controls"] = []any{}
			}
			f.rebuild2(t)
		}, Refuse, ReasonControlSet},
		{"an extra control that is not reviewed", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["controls"] = append(controlsOf(d), map[string]any{"id": "control.zzz.invented", "kind": "crd-pair", "ok": true})
			}
			f.rebuild2(t)
		}, Refuse, ReasonControlSet},
		{"group counts changed", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				totalsOf(d)["controls"].([]any)[0].(map[string]any)["true"] = 5
			}
			f.rebuild2(t)
		}, Refuse, ReasonControlSet},
		{"control not ok", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				controlsOf(d)[0].(map[string]any)["ok"] = false
			}
			f.rebuild2(t)
		}, Refuse, ReasonControls},
		{"control group failed", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				g := totalsOf(d)["controls"].([]any)[0].(map[string]any)
				g["state"], g["failed"] = "failed", []any{"control.x"}
			}
			f.rebuild2(t)
		}, Refuse, ReasonControls},
		{"control group incomplete", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				totalsOf(d)["controls"].([]any)[0].(map[string]any)["state"] = "incomplete"
			}
			f.rebuild2(t)
		}, Refuse, ReasonControls},
		{"medium total", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				totalsOf(d)["medium"] = 1
			}
			f.rebuild2(t)
		}, Refuse, ReasonFindings},
		{"high total", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				totalsOf(d)["high"] = 1
			}
			f.rebuild2(t)
		}, Refuse, ReasonFindings},
		{"unknown severity word", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["findings"] = []any{map[string]any{"severity": "CRITICAL", "id": "x", "message": "m"}}
			}
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"lower-case severity word", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["findings"] = []any{map[string]any{"severity": "info", "id": "x", "message": "m"}}
			}
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"info finding is fine", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["findings"] = []any{map[string]any{"severity": "INFO", "id": "x", "message": "m"}}
			}
			f.rebuild2(t)
		}, Admit, ReasonNone},
		{"refuting claim with a reason outside the closed list is a refusal, not a hold", func(t *testing.T, f *fixture) {
			c := claimsOf(f.docs[0])[0].(map[string]any)
			c["verdict"], c["reason"] = VerdictRefuted, "made-up-reason"
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"high finding with totals zero", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["findings"] = []any{map[string]any{"severity": "HIGH", "id": "x", "message": "m"}}
			}
			f.rebuild2(t)
		}, Refuse, ReasonFindings},
		{"undetermined claim", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				c := claimsOf(d)[0].(map[string]any)
				c["verdict"], c["reason"] = VerdictUndetermined, "not-evaluated"
				delete(c, "nodeImageDigest")
			}
			f.rebuild2(t)
		}, Refuse, ReasonVerdictOpen},
		{"error claim", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				c := claimsOf(d)[0].(map[string]any)
				c["verdict"], c["reason"] = VerdictError, "tool-failed"
			}
			f.rebuild2(t)
		}, Refuse, ReasonVerdictOpen},
		{"unknown verdict word", func(t *testing.T, f *fixture) {
			claimsOf(f.docs[0])[0].(map[string]any)["verdict"] = "safe"
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"claim of the run is not in the pinned list", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				claimsOf(d)[0].(map[string]any)["id"] = "crd.invented.claim"
			}
			f.rebuild2(t)
		}, Refuse, ReasonClaimList},
		{"claim dropped from both runs", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["claims"] = claimsOf(d)[:1]
			}
			f.rebuild2(t)
		}, Refuse, ReasonClaimList},
		{"claim kind changed", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				claimsOf(d)[0].(map[string]any)["kind"] = "crd-version"
			}
			f.rebuild2(t)
		}, Refuse, ReasonClaimList},
		{"no claims in runs", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["claims"] = []any{}
			}
			f.rebuild2(t)
		}, Refuse, ReasonNoClaims},
		{"binary of a run differs from the pin", func(t *testing.T, f *fixture) {
			f.docs[0]["prufyx"] = map[string]any{"sha256": "sha256:" + rep("0", 64)}
			f.rebuild2(t)
		}, Hold, HoldPinDrift},
		{"node image digest of a line differs from the pin", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["lines"].([]any)[0].(map[string]any)["image"] = "kindest/node:v1.31.0@sha256:" + rep("7", 64)
			}
			f.rebuild2(t)
		}, Hold, HoldPinDrift},
		{"pinned digest changed after the runs", func(t *testing.T, f *fixture) {
			f.pins.NodeImages = map[string]string{"1.31": digest131, "1.32": "sha256:" + rep("8", 64)}
		}, Hold, HoldPinDrift},
		{"a line missing from a run", func(t *testing.T, f *fixture) {
			f.docs[0]["lines"] = f.docs[0]["lines"].([]any)[:1]
			f.rebuild2(t)
		}, Hold, HoldPinDrift},
		{"claim digest not a pinned digest", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				claimsOf(d)[0].(map[string]any)["nodeImageDigest"] = "sha256:" + rep("6", 64)
			}
			f.rebuild2(t)
		}, Hold, HoldPinDrift},
		{"node image named by tag only", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["lines"].([]any)[0].(map[string]any)["image"] = "kindest/node:v1.31.0"
			}
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"node image of another repository", func(t *testing.T, f *fixture) {
			for _, d := range f.docs {
				d["lines"].([]any)[0].(map[string]any)["image"] = "evil/node:v1.31.0@" + digest131
			}
			f.rebuild2(t)
		}, Refuse, ReasonBadResults},
		{"pins: no crd claim", func(t *testing.T, f *fixture) {
			f.pins.Claims = []ClaimEntry{{ID: "k8s.served", Kind: "k8s-served-api", Subject: []byte(`{"line":"1.31"}`)}}
		}, Refuse, ReasonNoClaims},
		{"pins: attempts 3", func(t *testing.T, f *fixture) { f.pins.Attempts = 3 }, Refuse, ReasonPins},
		{"pins: no node images", func(t *testing.T, f *fixture) { f.pins.NodeImages = nil }, Refuse, ReasonPins},
		{"pins: controls file missing", func(t *testing.T, f *fixture) { f.pins.ControlsJSON = nil }, Refuse, ReasonPins},
		{"pins: controls file of another schema", func(t *testing.T, f *fixture) {
			f.pins.ControlsJSON = []byte(strings.Replace(fixtureControls, "controls/v1", "controls/v2", 1))
		}, Refuse, ReasonPins},
		{"pins: controls file with fewer controls than the runs ran", func(t *testing.T, f *fixture) {
			f.pins.ControlsJSON = []byte(strings.Replace(fixtureControls, `{"id": "control.crd-pair.demo.a.false", "kind": "crd-pair", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "false"},`, "", 1))
		}, Refuse, ReasonControlSet},
		{"pins: duplicate claim id", func(t *testing.T, f *fixture) { f.pins.Claims[1].ID = f.pins.Claims[0].ID }, Refuse, ReasonPins},
		{"pins: claim subject with duplicate key", func(t *testing.T, f *fixture) {
			f.pins.Claims[0].Subject = []byte(`{"a":1,"a":2}`)
		}, Refuse, ReasonPins},
		{"pins: bad harness sha", func(t *testing.T, f *fixture) { f.pins.HarnessSHA256 = "xyz" }, Refuse, ReasonPins},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.tweak(t, f)
			v := f.verify()
			if v.Outcome != tc.outcome || v.Reason != tc.reason {
				t.Fatalf("got %v %q, want %v %q", v.Outcome, v.Reason, tc.outcome, tc.reason)
			}
			if tc.outcome != Admit {
				if v.Admitted() {
					t.Fatal("a non-admit verdict says admitted")
				}
				if _, ok := v.Record(); ok {
					t.Fatal("a non-admit verdict holds a record")
				}
			}
		})
	}
}

// rebuild2 re-serialises the result documents the test edited and re-seals a
// record that matches them, so the test isolates the one broken thing.
func (f *fixture) rebuild2(t testing.TB) {
	t.Helper()
	f.runs[0] = Run{Runner: "box-a", Results: mustJSON(t, f.docs[0])}
	f.runs[1] = Run{Runner: "box-b", Results: mustJSON(t, f.docs[1])}
	rec := f.rec
	a, errA := parseRun(f.runs[0])
	b, errB := parseRun(f.runs[1])
	if errA == nil && errB == nil {
		rec.ResultsSHA256 = sortedCopy([]string{a.sha, b.sha})
		rec.Timestamps = Timestamps{FirstRunGeneratedAt: a.generatedAt, SecondRunGeneratedAt: b.generatedAt}
	} else {
		// A run the parser refuses: seal the old record against the old
		// digests; the refusal comes from the run, not from the record.
		rec = f.rec
	}
	f.rec = rec
	f.bytes = seal(t, rec)
}

func TestRefutedIsHoldNeverBlocker(t *testing.T) {
	for _, which := range []int{0, 1} {
		f := newFixture(t)
		c := claimsOf(f.docs[which])[0].(map[string]any)
		c["outcome"], c["verdict"], c["reason"] = "refuted", VerdictRefuted, "disagreement"
		// a real refuted run also carries a finding and a medium total
		f.docs[which]["findings"] = []any{map[string]any{"severity": "MEDIUM", "id": "x", "message": "m"}}
		totalsOf(f.docs[which])["medium"] = 1
		f.rebuild2(t)
		v := f.verify()
		if v.Outcome != Hold || v.Reason != HoldRefuted || v.Admitted() {
			t.Fatalf("run %d: got %v %q", which, v.Outcome, v.Reason)
		}
		id := c["id"].(string)
		if len(v.Claims) != 1 || v.Claims[0] != DisplayID(id) || v.Unnamed != 0 {
			t.Fatalf("hold must name the display id, got %v %d", v.Claims, v.Unnamed)
		}
		if strings.Contains(strings.Join(v.Claims, ","), id) {
			t.Fatal("hold names the real id")
		}
	}
	// A refuting claim that is not in the pinned list is counted, not named.
	f := newFixture(t)
	c := claimsOf(f.docs[0])[0].(map[string]any)
	c["id"], c["verdict"], c["reason"] = "crd.not.pinned", VerdictRefuted, "disagreement"
	f.rebuild2(t)
	v := f.verify()
	if v.Outcome != Hold || v.Reason != HoldRefuted || len(v.Claims) != 0 || v.Unnamed != 1 {
		t.Fatalf("got %+v", v)
	}
	// Refuted wins over an invalid record: the record is not even looked at.
	f = newFixture(t)
	c = claimsOf(f.docs[1])[1].(map[string]any)
	c["verdict"], c["reason"] = VerdictRefuted, "disagreement"
	f.rebuild2(t)
	f.bytes = []byte("garbage")
	if v := f.verify(); v.Outcome != Hold || v.Reason != HoldRefuted {
		t.Fatalf("got %v %q", v.Outcome, v.Reason)
	}
}

func TestVerifyRecordNegatives(t *testing.T) {
	type edit func(r *Record)
	cases := []struct {
		name   string
		edit   edit
		reason Reason
	}{
		{"wrong claim list sha (self-consistent forged list)", func(r *Record) {
			forged := []ClaimEntry{
				{ID: "crd.demo.v1.2.0-to-v1.3.0.Widget.v1beta1", Kind: "crd-removal", Subject: []byte(`{"group":"forged.example.org","version":"v1beta1","kind":"Widget"}`)},
				{ID: "crd.demo.v1.2.0-to-v1.3.0.pair", Kind: "crd-pair", Subject: []byte(`{"from":"v1.2.0","to":"v1.3.0"}`)},
			}
			s, err := ClaimListSHA(forged)
			if err != nil {
				t.Fatal(err)
			}
			r.ClaimListSHA256 = s
		}, ReasonClaimList},
		{"verdict ids of other claims", func(r *Record) {
			r.Verdicts[0].ID = DisplayID("crd.invented.one")
			r.Verdicts[1].ID = DisplayID("crd.invented.two")
			if r.Verdicts[0].ID > r.Verdicts[1].ID {
				r.Verdicts[0], r.Verdicts[1] = r.Verdicts[1], r.Verdicts[0]
			}
		}, ReasonMismatch},
		{"verdict kind changed", func(r *Record) { r.Verdicts[0].Kind = "crd-version" }, ReasonMismatch},
		{"claim digest changed to another pinned digest", func(r *Record) { r.Verdicts[0].NodeImageDigest = digest132 }, ReasonMismatch},
		{"claim dropped", func(r *Record) { r.Verdicts = r.Verdicts[:1]; r.Totals.Confirmed = 1 }, ReasonMismatch},
		{"project", func(r *Record) { r.Pair.Project = "other" }, ReasonMismatch},
		{"from", func(r *Record) { r.Pair.From = "v1.1.0" }, ReasonMismatch},
		{"to", func(r *Record) { r.Pair.To = "v9.9.0" }, ReasonMismatch},
		{"repo", func(r *Record) { r.Subjects.Repo = "example.org/other/repo" }, ReasonMismatch},
		{"commit", func(r *Record) { r.Subjects.ToCommit = rep("0", 40) }, ReasonMismatch},
		{"manifest", func(r *Record) { r.Subjects.ManifestSHA256 = rep("0", 64) }, ReasonMismatch},
		{"node digests list shortened", func(r *Record) { r.Subjects.NodeImageDigests = []string{digest131} }, ReasonMismatch},
		{"node digests replaced", func(r *Record) {
			r.Subjects.NodeImageDigests = []string{digest131, "sha256:" + rep("5", 64)}
		}, ReasonMismatch},
		{"binary", func(r *Record) { r.Tooling.PrufyxSHA256 = rep("0", 64) }, ReasonMismatch},
		{"kind version", func(r *Record) { r.Tooling.KindVersion = "v0.1.0" }, ReasonMismatch},
		{"kind sha", func(r *Record) { r.Tooling.KindSHA256 = rep("0", 64) }, ReasonMismatch},
		{"cluster config sha", func(r *Record) { r.Tooling.ClusterConfigSHA256 = rep("0", 64) }, ReasonMismatch},
		{"harness sha", func(r *Record) { r.Tooling.HarnessSHA256 = rep("0", 64) }, ReasonMismatch},
		{"projection version", func(r *Record) { r.Tooling.ProjectionVersion = "prufyx.io/test-record-projection/v2" }, ReasonInvalidRecord},
		{"server version", func(r *Record) { r.Lines[0].ServerVersion = "v1.31.9" }, ReasonMismatch},
		{"line dropped", func(r *Record) { r.Lines = r.Lines[:1] }, ReasonMismatch},
		{"lines out of order", func(r *Record) { r.Lines[0], r.Lines[1] = r.Lines[1], r.Lines[0] }, ReasonInvalidRecord},
		{"control kind is a free word", func(r *Record) { r.Controls[0].Kind = "upgrade-is-safe" }, ReasonInvalidRecord},
		{"control kind is not a claim kind", func(r *Record) { r.Controls[0].Kind = "addon-hop" }, ReasonInvalidRecord},
		{"line with a leading zero", func(r *Record) { r.Lines[0].Line = "01.31" }, ReasonInvalidRecord},
		{"control state failed", func(r *Record) { r.Controls[0].State = "failed" }, ReasonControls},
		{"control group dropped", func(r *Record) { r.Controls = r.Controls[:1] }, ReasonMismatch},
		{"control group added", func(r *Record) {
			r.Controls = append(r.Controls, ControlState{Kind: "crd-version", State: ControlOK})
		}, ReasonMismatch},
		{"high total", func(r *Record) { r.Totals.High = 1 }, ReasonFindings},
		{"medium total", func(r *Record) { r.Totals.Medium = 1 }, ReasonFindings},
		{"confirmed total", func(r *Record) { r.Totals.Confirmed = 7 }, ReasonInvalidRecord},
		{"results digests", func(r *Record) { r.ResultsSHA256 = []string{rep("1", 64), rep("2", 64)} }, ReasonMismatch},
		{"one results digest twice", func(r *Record) { r.ResultsSHA256 = []string{r.ResultsSHA256[0], r.ResultsSHA256[0]} }, ReasonNotIndependent},
		{"third results digest", func(r *Record) { r.ResultsSHA256 = append(r.ResultsSHA256, rep("f", 64)) }, ReasonNotIndependent},
		{"attempts 3", func(r *Record) { r.Attempts = 3 }, ReasonInvalidRecord},
		{"attempts 4 against pins of 2", func(r *Record) { r.Attempts = AttemptsWithRetry }, ReasonMismatch},
		{"timestamps", func(r *Record) { r.Timestamps.FirstRunGeneratedAt = "2020-01-01T00:00:00Z" }, ReasonMismatch},
		{"timestamp not a time", func(r *Record) { r.Timestamps.SecondRunGeneratedAt = "yesterday" }, ReasonInvalidRecord},
		{"state hold", func(r *Record) { r.State = "hold" }, ReasonInvalidRecord},
		{"family", func(r *Record) { r.Family = "tested-in-production" }, ReasonInvalidRecord},
		{"backend", func(r *Record) { r.Backend = "mck" }, ReasonInvalidRecord},
		{"schema", func(r *Record) { r.Schema = "prufyx.io/test-record/v2" }, ReasonInvalidRecord},
		{"scope widened", func(r *Record) { r.Scope = "everything" }, ReasonInvalidRecord},
		{"verdict word", func(r *Record) { r.Verdicts[0].Verdict = "refuted" }, ReasonInvalidRecord},
		{"display id not hashed", func(r *Record) { r.Verdicts[0].ID = "claim-" + rep("0", 32) }, ReasonMismatch},
		{"display id is a real id", func(r *Record) { r.Verdicts[0].ID = "crd.demo.pair" }, ReasonInvalidRecord},
		{"project mentions safe", func(r *Record) { r.Pair.Project = "safe-demo" }, ReasonInvalidRecord},
		{"fidelity: omitted shortened", func(r *Record) { r.Fidelity.Omitted = r.Fidelity.Omitted[1:] }, ReasonFidelity},
		{"fidelity: reproduced widened", func(r *Record) { r.Fidelity.Reproduced = append(r.Fidelity.Reproduced, "controllers") }, ReasonFidelity},
		{"fidelity: stubbed widened", func(r *Record) { r.Fidelity.Stubbed = []string{"webhooks"} }, ReasonFidelity},
		{"fidelity: approximated emptied", func(r *Record) { r.Fidelity.Approximated = []string{} }, ReasonFidelity},
		{"fidelity: nil lists", func(r *Record) { r.Fidelity = FidelityBudget{} }, ReasonFidelity},
		{"fidelity: production word", func(r *Record) { r.Fidelity.Reproduced = []string{"production-fidelity"} }, ReasonFidelity},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			tc.edit(&f.rec)
			f.reseal(t)
			v := f.verify()
			if v.Outcome != Refuse || v.Reason != tc.reason || v.Admitted() {
				t.Fatalf("got %v %q, want refuse %q", v.Outcome, v.Reason, tc.reason)
			}
		})
	}
	t.Run("record digest wrong", func(t *testing.T) {
		f := newFixture(t)
		f.rec.RecordDigest = rep("0", 64)
		f.bytes, _ = CanonicalBytes(f.rec)
		if v := f.verify(); v.Outcome != Refuse || v.Reason != ReasonDigest {
			t.Fatalf("got %v %q", v.Outcome, v.Reason)
		}
	})
	t.Run("record digest empty", func(t *testing.T) {
		f := newFixture(t)
		f.rec.RecordDigest = ""
		f.bytes, _ = CanonicalBytes(f.rec)
		if v := f.verify(); v.Outcome != Refuse || v.Reason != ReasonDigest {
			t.Fatalf("got %v %q", v.Outcome, v.Reason)
		}
	})
	t.Run("one altered byte of the record", func(t *testing.T) {
		f := newFixture(t)
		for i := 0; i < len(f.bytes); i += 3 {
			b := append([]byte(nil), f.bytes...)
			b[i] ^= 0x01
			if v := Verify(b, f.runs[0], f.runs[1], f.pins); v.Outcome == Admit {
				t.Fatalf("flipping byte %d still admits", i)
			}
		}
	})
	t.Run("one altered byte of a results file", func(t *testing.T) {
		f := newFixture(t)
		for i := 0; i < len(f.runs[0].Results); i += 31 {
			b := append([]byte(nil), f.runs[0].Results...)
			b[i] ^= 0x01
			if v := Verify(f.bytes, Run{Runner: "box-a", Results: b}, f.runs[1], f.pins); v.Outcome == Admit {
				t.Fatalf("flipping byte %d of the results still admits", i)
			}
		}
	})
}
