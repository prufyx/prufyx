// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"bytes"
	"strings"
	"testing"
)

func probesOf(hop map[string]any) []any { return hop["probes"].([]any) }

func stage(hop map[string]any, k, v string) { hop["stages"].(map[string]any)[k] = v }

func outcome(hop map[string]any, i int, v string) { probesOf(hop)[i].(map[string]any)["outcome"] = v }

// skipUpgrade is a run that never upgraded: the upgrade stage, the stage
// after it and every probe at the new version are skipped.
func skipUpgrade(top, hop map[string]any) {
	stage(hop, "upgrade", "skipped")
	stage(hop, "after", "skipped")
	for i, p := range probesOf(hop) {
		if p.(map[string]any)["when"] == "after" {
			outcome(hop, i, "skipped")
		}
	}
}

func both(f *fx, fn func(top, hop map[string]any)) {
	mut(&f.a, fn)
	mut(&f.b, fn)
}

func TestVerifyAdmitsFixture(t *testing.T) {
	f := newFx()
	rec := f.record()
	v := Verify(rec, f.a, f.b, f.pins)
	if v.Outcome != Admit || !v.Admitted() || v.Reason != ReasonNone {
		t.Fatalf("%v %s", v.Outcome, v.Reason)
	}
	r, ok := v.Record()
	if !ok || r.Pair.Project != "demo-app" {
		t.Fatal("no record")
	}
	// The order of the two runs does not matter.
	if w := Verify(rec, f.b, f.a, f.pins); w.Outcome != Admit {
		t.Fatalf("swapped runs: %s", w.Reason)
	}
}

func TestVerifyTable(t *testing.T) {
	skipOnA := func(f *fx, _ *[]byte) { mut(&f.a, skipUpgrade) }
	cases := []struct {
		name string
		mod  func(f *fx, rec *[]byte)
		out  Outcome
		why  Reason
	}{
		{"same runner identity twice", func(f *fx, _ *[]byte) { f.b.Runner = f.a.Runner }, Refuse, ReasonNotIndependent},
		{"runner equals pinned writer", func(f *fx, _ *[]byte) { f.b.Runner = writerOne }, Refuse, ReasonNotIndependent},
		{"runner id malformed", func(f *fx, _ *[]byte) { f.b.Runner = "Runner Two" }, Refuse, ReasonBadRun},
		{"record writer is a runner", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.Writer = runnerOne })
		}, Refuse, ReasonInvalidRecord},
		{"same file twice", func(f *fx, _ *[]byte) { f.b.Bytes = f.a.Bytes }, Refuse, ReasonNotIndependent},
		{"same cluster twice", func(f *fx, _ *[]byte) { mut(&f.b, func(top, _ map[string]any) { top["clusterUID"] = uidOne }) }, Refuse, ReasonNotIndependent},
		{"upgrade skipped, one run", skipOnA, Hold, HoldUpgradeSkipped},
		{"upgrade skipped, both runs", func(f *fx, _ *[]byte) { both(f, skipUpgrade) }, Hold, HoldUpgradeSkipped},
		{"HOP_READY word and skipped upgrade", func(f *fx, _ *[]byte) {
			both(f, func(top, hop map[string]any) {
				skipUpgrade(top, hop)
				top["outcome"] = "HOP_READY"
				hop["detail"] = "HOP_READY"
			})
		}, Hold, HoldUpgradeSkipped},
		{"skipped upgrade with every probe ok", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { stage(hop, "upgrade", "skipped") })
		}, Hold, HoldUpgradeSkipped},
		{"from-state probe unmet", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 0, "unmet") }) }, Hold, HoldFromProbe},
		{"to-state probe unmet", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "unmet") }) }, Hold, HoldNotReady},
		{"to-state probe skipped", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "skipped") }) }, Hold, HoldNotReady},
		{"install failed", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { stage(hop, "install", "failed") }) }, Hold, HoldNotReady},
		{"after not ready", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { stage(hop, "after", "not-ready") }) }, Hold, HoldNotReady},
		{"failure code set", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["failure"] = "tool-failed" }) }, Hold, HoldNotReady},
		{"cluster not proven clean", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["cleanBefore"] = "unverified" }) }, Hold, HoldNotReady},
		{"extra probe", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) {
				hop["probes"] = append(probesOf(hop), map[string]any{"kind": "readable", "when": "after", "target": "hop/v1/Service/extra", "outcome": "ok"})
			})
		}, Refuse, ReasonProbeList},
		{"missing probe", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["probes"] = probesOf(hop)[:4] })
		}, Refuse, ReasonProbeList},
		{"reordered probe", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) {
				p := probesOf(hop)
				p[1], p[2] = p[2], p[1]
			})
		}, Refuse, ReasonProbeList},
		{"probe on another object", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { probesOf(hop)[2].(map[string]any)["target"] = "hop/v1/Service/other" })
		}, Refuse, ReasonProbeList},
		{"missing probe in one run only", func(f *fx, _ *[]byte) {
			mut(&f.a, func(_, hop map[string]any) { hop["probes"] = probesOf(hop)[:4] })
		}, Refuse, ReasonProbeList},
		{"runs differ in an image id", func(f *fx, _ *[]byte) {
			mut(&f.b, func(_, hop map[string]any) {
				hop["images"].(map[string]any)["to"].([]any)[0].(map[string]any)["imageID"] = "registry.example.test/demo@sha256:" + hex64("3")
			})
		}, Hold, HoldRunDisagreement},
		{"runs differ in the server version", func(f *fx, _ *[]byte) {
			mut(&f.b, func(top, _ map[string]any) { top["serverVersion"] = "v1.32.12" })
		}, Hold, HoldRunDisagreement},
		{"one run of another claim", func(f *fx, _ *[]byte) {
			mut(&f.b, func(_, hop map[string]any) { hop["claimDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"both runs of another claim", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["claimDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"bare image tag in both runs", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) {
				hop["images"].(map[string]any)["to"].([]any)[0].(map[string]any)["imageID"] = "registry.example.test/demo:2.1.0"
			})
		}, Refuse, ReasonBadRun},
		{"short image digest in both runs", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) {
				hop["images"].(map[string]any)["from"].([]any)[0].(map[string]any)["imageID"] = "sha256:abc"
			})
		}, Refuse, ReasonBadRun},
		{"skipped upgrade, no image ids at the new version", func(f *fx, _ *[]byte) {
			both(f, func(top, hop map[string]any) {
				skipUpgrade(top, hop)
				hop["images"].(map[string]any)["to"] = []any{}
			})
		}, Hold, HoldUpgradeSkipped},
		{"failed install, no image ids at all", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) {
				stage(hop, "install", "failed")
				hop["images"] = map[string]any{"from": []any{}, "to": []any{}}
			})
		}, Hold, HoldNotReady},
		{"no image id", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["images"].(map[string]any)["to"] = []any{} })
		}, Refuse, ReasonBadRun},
		{"repository not public", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["repositoryCheck"] = "private" }) }, Hold, HoldNotReady},
		{"seed digest not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["seedDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"cluster config not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(top, _ map[string]any) { top["clusterConfigDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"node image prefix", func(f *fx, _ *[]byte) {
			both(f, func(top, _ map[string]any) { top["image"] = "other/node:v1.32.11@" + f.pins.NodeImageDigest })
		}, Refuse, ReasonRunPins},
		{"another profile", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["profile"] = "other" }) }, Refuse, ReasonRunPins},
		{"another release", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["release"] = "other" }) }, Refuse, ReasonRunPins},
		{"another namespace", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["namespace"] = "other" }) }, Refuse, ReasonRunPins},
		{"from chart digest", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["fromChart"].(map[string]any)["sha256"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"from chart version", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["fromChart"].(map[string]any)["version"] = "0.9.0" })
		}, Refuse, ReasonRunPins},
		{"probe kind alone", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { probesOf(hop)[1].(map[string]any)["kind"] = "readable" })
		}, Refuse, ReasonProbeList},
		{"probe when alone", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { probesOf(hop)[1].(map[string]any)["when"] = "from" })
		}, Refuse, ReasonProbeList},
		{"outcome OK", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "OK") }) }, Hold, HoldNotReady},
		{"outcome okay", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "okay") }) }, Hold, HoldNotReady},
		{"outcome ok with a space", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "ok ") }) }, Hold, HoldNotReady},
		{"outcome empty", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { outcome(hop, 2, "") }) }, Hold, HoldNotReady},
		{"cluster uid with a space", func(f *fx, _ *[]byte) { mut(&f.a, func(top, _ map[string]any) { top["clusterUID"] = "a b" }) }, Refuse, ReasonBadRun},
		{"takenAt not a time", func(f *fx, _ *[]byte) { mut(&f.a, func(top, _ map[string]any) { top["takenAt"] = "yesterday" }) }, Refuse, ReasonBadRun},
		{"record taken times reversed", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.TakenAt[0], x.TakenAt[1] = x.TakenAt[1], x.TakenAt[0] })
		}, Refuse, ReasonInvalidRecord},
		{"record runners unsorted", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.Runners[0], x.Runners[1] = x.Runners[1], x.Runners[0] })
		}, Refuse, ReasonInvalidRecord},
		{"record results unsorted", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.ResultsSHA256[0], x.ResultsSHA256[1] = x.ResultsSHA256[1], x.ResultsSHA256[0] })
		}, Refuse, ReasonInvalidRecord},
		{"record image id a bare tag", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.Subjects.ImageIDsTo = []string{"registry.example.test/demo:2.1.0"} })
		}, Refuse, ReasonInvalidRecord},
		{"record probe id a number", func(f *fx, r *[]byte) { *r = resign(t, *r, func(x *Record) { x.Probes[0].ID = "6" }) }, Refuse, ReasonInvalidRecord},
		{"record project starts with a digit", func(f *fx, r *[]byte) { *r = resign(t, *r, func(x *Record) { x.Pair.Project = "6app" }) }, Refuse, ReasonInvalidRecord},
		{"pins with a number as probe id", func(f *fx, _ *[]byte) { f.pins.Probes[0].ID = "6" }, Refuse, ReasonPins},
		{"pins with a digit-first project", func(f *fx, _ *[]byte) { f.pins.Pair.Project = "6app" }, Refuse, ReasonPins},
		{"pins without a claim digest", func(f *fx, _ *[]byte) { f.pins.ClaimDigest = "" }, Refuse, ReasonPins},
		{"run schema is not the hop run", func(f *fx, _ *[]byte) {
			mut(&f.a, func(top, _ map[string]any) { top["schema"] = "prufyx.io/kind-val-results/v2" })
		}, Refuse, ReasonBadRun},
		{"repeated key in a run", func(f *fx, _ *[]byte) {
			f.a.Bytes = bytes.Replace(f.a.Bytes, []byte(`"line": "1.32"`), []byte(`"line": "1.32", "line": "1.33"`), 1)
		}, Refuse, ReasonBadRun},
		{"case-variant key in a run", func(f *fx, _ *[]byte) {
			f.a.Bytes = bytes.Replace(f.a.Bytes, []byte(`"line":`), []byte(`"Line":`), 1)
		}, Refuse, ReasonBadRun},
		{"data after a run", func(f *fx, _ *[]byte) { f.a.Bytes = append(f.a.Bytes, []byte("{}\n")...) }, Refuse, ReasonBadRun},
		{"oversize run", func(f *fx, _ *[]byte) { f.a.Bytes = append(f.a.Bytes, bytes.Repeat([]byte(" "), 17<<20)...) }, Refuse, ReasonBadRun},
		{"empty run", func(f *fx, _ *[]byte) { f.a.Bytes = nil }, Refuse, ReasonBadRun},
		{"claim absent from a run", func(f *fx, _ *[]byte) { mut(&f.a, func(_, hop map[string]any) { hop["id"] = "other.claim" }) }, Refuse, ReasonBadRun},
		{"claim twice in a run", func(f *fx, _ *[]byte) {
			mut(&f.a, func(top, hop map[string]any) { top["hops"] = []any{hop, hop} })
		}, Refuse, ReasonBadRun},
		{"chart digest not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["toChart"].(map[string]any)["sha256"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"node image not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(top, _ map[string]any) { top["image"] = "kindest/node:v1.32.11@sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"values digest not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["valuesDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"probe digest not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["probesDigest"] = "sha256:" + hex64("d") })
		}, Refuse, ReasonRunPins},
		{"another helm than pinned", func(f *fx, _ *[]byte) { both(f, func(top, _ map[string]any) { top["helmVersion"] = "v3.0.0" }) }, Refuse, ReasonRunPins},
		{"another project than pinned", func(f *fx, _ *[]byte) { both(f, func(_, hop map[string]any) { hop["project"] = "other" }) }, Refuse, ReasonRunPins},
		{"app version not the pinned one", func(f *fx, _ *[]byte) {
			both(f, func(_, hop map[string]any) { hop["fromChart"].(map[string]any)["appVersion"] = "9.9.9" })
		}, Refuse, ReasonRunPins},
		{"record project differs", func(f *fx, r *[]byte) { *r = resign(t, *r, func(x *Record) { x.Pair.Project = "other-app" }) }, Refuse, ReasonMismatch},
		{"record writer differs from the pin", func(f *fx, r *[]byte) { *r = resign(t, *r, func(x *Record) { x.Writer = "writer-two" }) }, Refuse, ReasonMismatch},
		{"record results digests differ", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.ResultsSHA256 = []string{hex64("0"), hex64("1")} })
		}, Refuse, ReasonMismatch},
		{"record image ids differ", func(f *fx, r *[]byte) {
			*r = resign(t, *r, func(x *Record) { x.Subjects.ImageIDsTo = []string{imgFrom} })
		}, Refuse, ReasonMismatch},
		{"record drops a probe", func(f *fx, r *[]byte) { *r = resign(t, *r, func(x *Record) { x.Probes = x.Probes[:4] }) }, Refuse, ReasonMismatch},
		{"record is not a record", func(f *fx, r *[]byte) { *r = []byte("{}\n") }, Refuse, ReasonInvalidRecord},
		{"pins without probes", func(f *fx, _ *[]byte) { f.pins.Probes = nil }, Refuse, ReasonPins},
		{"pins with a duplicate probe id", func(f *fx, _ *[]byte) { f.pins.Probes[1].ID = f.pins.Probes[0].ID }, Refuse, ReasonPins},
		{"pins with a counting probe id", func(f *fx, _ *[]byte) { f.pins.Probes[0].ID = "count-pods" }, Refuse, ReasonPins},
		{"pins with a forbidden word in the project", func(f *fx, _ *[]byte) { f.pins.Pair.Project = "safe-app" }, Refuse, ReasonPins},
		{"pins with a bad digest", func(f *fx, _ *[]byte) { f.pins.ValuesSHA256 = "xyz" }, Refuse, ReasonPins},
		{"pins with equal chart versions", func(f *fx, _ *[]byte) { f.pins.Pair.ChartTo = f.pins.Pair.ChartFrom }, Refuse, ReasonPins},
		{"pins with a writer that is no id", func(f *fx, _ *[]byte) { f.pins.Writer = "" }, Refuse, ReasonPins},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx()
			rec := f.record()
			c.mod(f, &rec)
			v := Verify(rec, f.a, f.b, f.pins)
			if v.Outcome != c.out || v.Reason != c.why || v.Admitted() {
				t.Fatalf("got %s %s admitted=%v; want %s %s", v.Outcome, v.Reason, v.Admitted(), c.out, c.why)
			}
			if v.Outcome == Hold && strings.Contains(string(v.Reason), "blocker") {
				t.Fatal("a hold names a blocker")
			}
		})
	}
}

// One run alone is a HOLD, never an admit and never a record.
func TestSingleRun(t *testing.T) {
	cases := []struct {
		name string
		mod  func(f *fx) []byte
		out  Outcome
		why  Reason
	}{
		{"one ready run", func(f *fx) []byte { return nil }, Hold, HoldSecondRunMissing},
		{"one run with a skipped upgrade", func(f *fx) []byte { mut(&f.a, skipUpgrade); return nil }, Hold, HoldUpgradeSkipped},
		{"one run as the real skipped one: from probe unmet, upgrade skipped", func(f *fx) []byte {
			mut(&f.a, func(top, h map[string]any) { skipUpgrade(top, h); outcome(h, 0, "unmet") })
			return nil
		}, Hold, HoldUpgradeSkipped},
		{"one real-shaped skipped run: from probe unmet, no image ids at the new version", func(f *fx) []byte {
			mut(&f.a, func(top, h map[string]any) {
				skipUpgrade(top, h)
				outcome(h, 0, "unmet")
				h["images"].(map[string]any)["to"] = []any{}
			})
			return nil
		}, Hold, HoldUpgradeSkipped},
		{"one ready run with no image ids", func(f *fx) []byte {
			mut(&f.a, func(_, h map[string]any) { h["images"].(map[string]any)["to"] = []any{} })
			return nil
		}, Refuse, ReasonBadRun},
		{"one run with a from-state probe unmet", func(f *fx) []byte { mut(&f.a, func(_, h map[string]any) { outcome(h, 0, "unmet") }); return nil }, Hold, HoldFromProbe},
		{"one run and a record", func(f *fx) []byte { return f.record() }, Refuse, ReasonNotIndependent},
		{"one run of the writer", func(f *fx) []byte { f.a.Runner = writerOne; return nil }, Refuse, ReasonNotIndependent},
		{"one run with another probe list", func(f *fx) []byte {
			mut(&f.a, func(_, h map[string]any) { h["probes"] = probesOf(h)[:5] })
			return nil
		}, Refuse, ReasonProbeList},
		{"one run of other inputs", func(f *fx) []byte {
			mut(&f.a, func(_, h map[string]any) { h["valuesDigest"] = "sha256:" + hex64("d") })
			return nil
		}, Refuse, ReasonRunPins},
		{"no run at all", func(f *fx) []byte { f.a = Run{}; return nil }, Refuse, ReasonBadRun},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx()
			rec := c.mod(f)
			v := Verify(rec, f.a, Run{}, f.pins)
			if v.Outcome != c.out || v.Reason != c.why || v.Admitted() {
				t.Fatalf("got %s %s; want %s %s", v.Outcome, v.Reason, c.out, c.why)
			}
		})
	}
}

// A refusal of the record bytes comes through Verify with the same code.
func TestVerifyPassesRecordRefusals(t *testing.T) {
	f := newFx()
	rec := bytes.Replace(f.record(), []byte(`{"attempts":2,`), []byte(`{"attempts":2,"verdict":1,`), 1)
	if v := Verify(rec, f.a, f.b, f.pins); v.Outcome != Refuse || v.Reason != ReasonForbiddenField {
		t.Fatalf("%s %s", v.Outcome, v.Reason)
	}
}
