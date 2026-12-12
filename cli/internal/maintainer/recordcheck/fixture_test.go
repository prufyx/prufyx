// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"encoding/json"
	"strings"
	"testing"
)

// Synthetic public data only: invented project, invented digests.

const fixtureControls = `{
  "schema": "prufyx.io/kind-val-controls/v1",
  "controls": [
    {"id": "control.crd-version.demo.a.true", "kind": "crd-version", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "true"},
    {"id": "control.crd-version.demo.a.false", "kind": "crd-version", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "false"},
    {"id": "control.crd-pair.demo.a.true", "kind": "crd-pair", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "true"},
    {"id": "control.crd-pair.demo.a.false", "kind": "crd-pair", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "false"},
    {"id": "control.crd-removal.demo.a.true", "kind": "crd-removal", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "true"},
    {"id": "control.crd-removal.demo.a.false", "kind": "crd-removal", "subject": {"project": "control.demo"}, "evidence": {"source": "x"}, "control": "false"}
  ]
}`

func rep(c string, n int) string { return strings.Repeat(c, n) }

var (
	digest131 = "sha256:" + rep("1", 64)
	digest132 = "sha256:" + rep("2", 64)
)

// fixture is one admissible set of inputs. Tests copy it, break one thing, and
// check the verdict.
type fixture struct {
	pins  Pins
	docs  [2]map[string]any
	rec   Record
	runs  [2]Run
	bytes []byte
}

func fixturePins() Pins {
	return Pins{
		Project: "demo", From: "v1.2.0", To: "v1.3.0", Repo: "example.org/demo/demo",
		FromCommit: rep("a", 40), ToCommit: rep("b", 40), ManifestSHA256: rep("c", 64),
		NodeImages:   map[string]string{"1.31": digest131, "1.32": digest132},
		PrufyxSHA256: rep("d", 64), KindVersion: "v0.30.0", KindSHA256: rep("e", 64),
		ClusterConfigSHA256: rep("f", 64), HarnessSHA256: rep("9", 64),
		Claims: []ClaimEntry{
			{ID: "crd.demo.v1.2.0-to-v1.3.0.Widget.v1beta1", Kind: "crd-removal", Subject: json.RawMessage(`{"group":"demo.example.org","version":"v1beta1","kind":"Widget"}`)},
			{ID: "crd.demo.v1.2.0-to-v1.3.0.pair", Kind: "crd-pair", Subject: json.RawMessage(`{"from":"v1.2.0","to":"v1.3.0"}`)},
		},
		ControlsJSON: []byte(fixtureControls),
		Attempts:     AttemptsPair,
	}
}

// resultsDoc builds one kind-val v2 results document for the pins, with free
// text in the fields the checker must ignore.
func resultsDoc(t testing.TB, pins Pins, generatedAt string) map[string]any {
	t.Helper()
	kinds := map[string]bool{}
	for _, c := range pins.Claims {
		kinds[c.Kind] = true
	}
	ctls, err := expectedControls(pins.ControlsJSON, []string{"1.31", "1.32"}, kinds)
	if err != nil {
		t.Fatal(err)
	}
	var controls []any
	for _, c := range ctls {
		outcome, expected := "refuted", "false"
		if c.Truth {
			outcome, expected = "confirmed", "true"
		}
		m := map[string]any{"id": c.ID, "kind": c.Kind, "expected": expected, "outcome": outcome, "ok": true, "detail": "free server text"}
		if c.Line != "" {
			m["line"] = c.Line
		}
		controls = append(controls, m)
	}
	groups, err := ExpectedGroups(pins.ControlsJSON, []string{"1.31", "1.32"}, kinds)
	if err != nil {
		t.Fatal(err)
	}
	var sums []any
	for _, g := range groups {
		m := map[string]any{"kind": g.Kind, "state": "ok", "true": g.True, "false": g.False}
		if g.Line != "" {
			m["line"] = g.Line
		}
		sums = append(sums, m)
	}
	var claims []any
	for _, c := range pins.Claims {
		claims = append(claims, map[string]any{
			"id": c.ID, "kind": c.Kind, "outcome": "confirmed", "verdict": VerdictConfirmed,
			"detail": "free server text", "nodeImageDigest": digest131, "logDigest": "sha256:log",
			"evidence": map[string]any{"source": "t"},
		})
	}
	return map[string]any{
		"schema": ResultsSchemaV2, "generatedAt": generatedAt,
		"prufyx":    map[string]any{"commit": "abc", "sha256": "sha256:" + pins.PrufyxSHA256},
		"logDigest": "sha256:log",
		"lines": []any{
			map[string]any{"line": "1.31", "serverVersion": "v1.31.0", "image": "kindest/node:v1.31.0@" + digest131, "served": 2},
			map[string]any{"line": "1.32", "serverVersion": "v1.32.0", "image": "kindest/node:v1.32.0@" + digest132, "served": 2},
		},
		"claims": claims, "controls": controls, "diffs": []any{}, "findings": []any{},
		"totals": map[string]any{"claims": len(claims), "confirmed": len(claims), "high": 0, "medium": 0, "controls": sums},
	}
}

// sealRecord builds the record the generator would build, by hand.
func sealRecord(t testing.TB, pins Pins, runs [2]Run) Record {
	t.Helper()
	listSHA, err := ClaimListSHA(pins.Claims)
	if err != nil {
		t.Fatal(err)
	}
	a, err := parseRun(runs[0])
	if err != nil {
		t.Fatal(err)
	}
	b, err := parseRun(runs[1])
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]bool{}
	var verdicts []ClaimVerdict
	for _, c := range pins.Claims {
		kinds[c.Kind] = true
		verdicts = append(verdicts, ClaimVerdict{ID: DisplayID(c.ID), Kind: c.Kind, Verdict: VerdictConfirmed, NodeImageDigest: digest131})
	}
	if verdicts[0].ID > verdicts[1].ID {
		verdicts[0], verdicts[1] = verdicts[1], verdicts[0]
	}
	groups, err := ExpectedGroups(pins.ControlsJSON, []string{"1.31", "1.32"}, kinds)
	if err != nil {
		t.Fatal(err)
	}
	rec := Record{
		Schema: SchemaID, Family: Family, Backend: Backend, State: StateConfirmed,
		Pair:            Pair{Project: pins.Project, From: pins.From, To: pins.To},
		ClaimListSHA256: listSHA,
		Subjects: Subjects{Repo: pins.Repo, FromCommit: pins.FromCommit, ToCommit: pins.ToCommit, ManifestSHA256: pins.ManifestSHA256,
			NodeImageDigests: []string{digest131, digest132}},
		Tooling: Tooling{PrufyxSHA256: pins.PrufyxSHA256, KindVersion: pins.KindVersion, KindSHA256: pins.KindSHA256,
			ClusterConfigSHA256: pins.ClusterConfigSHA256, HarnessSHA256: pins.HarnessSHA256, ProjectionVersion: ProjectionVersion},
		Lines:         []RecordLine{{"1.31", "v1.31.0"}, {"1.32", "v1.32.0"}},
		Controls:      groupStates(groups),
		Totals:        Totals{Confirmed: len(verdicts)},
		ResultsSHA256: sortedCopy([]string{a.sha, b.sha}),
		Fidelity:      FixedBudget(), Scope: ScopeCRDOnly, Verdicts: verdicts, Attempts: pins.Attempts,
		Timestamps: Timestamps{FirstRunGeneratedAt: a.generatedAt, SecondRunGeneratedAt: b.generatedAt},
	}
	return rec
}

func seal(t testing.TB, rec Record) []byte {
	t.Helper()
	d, err := ComputeDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	rec.RecordDigest = d
	b, err := CanonicalBytes(rec)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustJSON(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{pins: fixturePins()}
	f.docs[0] = resultsDoc(t, f.pins, "2026-01-02T03:04:05Z")
	f.docs[1] = resultsDoc(t, f.pins, "2026-01-02T03:09:05Z")
	f.rebuild(t)
	return f
}

// rebuild re-serialises the two result documents and re-seals a matching record.
func (f *fixture) rebuild(t testing.TB) {
	t.Helper()
	f.runs[0] = Run{Runner: "box-a", Results: mustJSON(t, f.docs[0])}
	f.runs[1] = Run{Runner: "box-b", Results: mustJSON(t, f.docs[1])}
	f.rec = sealRecord(t, f.pins, f.runs)
	f.bytes = seal(t, f.rec)
}

// reseal keeps the runs and re-seals the (possibly edited) record.
func (f *fixture) reseal(t testing.TB) { f.bytes = seal(t, f.rec) }

func (f *fixture) verify() Verdict { return Verify(f.bytes, f.runs[0], f.runs[1], f.pins) }

func claimsOf(doc map[string]any) []any   { return doc["claims"].([]any) }
func controlsOf(doc map[string]any) []any { return doc["controls"].([]any) }
func totalsOf(doc map[string]any) map[string]any {
	return doc["totals"].(map[string]any)
}
