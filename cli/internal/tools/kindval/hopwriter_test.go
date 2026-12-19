// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const hwGolden = "testdata/golden-hop-v1/"

func hwRead(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(hwGolden + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hwGoldenPins(t *testing.T) hwPins {
	t.Helper()
	var p hwPins
	if err := decodeJSON(hwRead(t, "pins.json"), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

// hwMutate rewrites a golden run through the typed run, so a row of the table
// changes one member and nothing else.
func hwMutate(t *testing.T, data []byte, f func(r *HopRun, h *HopResult)) []byte {
	t.Helper()
	var r HopRun
	if err := decodeJSON(data, &r); err != nil {
		t.Fatal(err)
	}
	f(&r, &r.Hops[0])
	out, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func hwEdit(t *testing.T, data []byte, old, repl string) []byte {
	t.Helper()
	if bytes.Count(data, []byte(old)) != 1 {
		t.Fatalf("%q is not in the run exactly once", old)
	}
	return bytes.Replace(data, []byte(old), []byte(repl), 1)
}

func hwGoldenIn(t *testing.T) (hwPins, hwIn, hwIn) {
	return hwGoldenPins(t), hwIn{"runner-one", hwRead(t, "run-a.json")}, hwIn{"runner-two", hwRead(t, "run-b.json")}
}

// The golden vector is the proof that this writer and the checker of the
// package that reads records agree: the same inputs, the same bytes.
func TestHopWriterGoldenBytes(t *testing.T) {
	p, a, b := hwGoldenIn(t)
	got, hold, err := buildHopRecord(p, a, b)
	if err != nil || hold != "" {
		t.Fatalf("golden hop not written: %q %v", hold, err)
	}
	if !bytes.Equal(got, hwRead(t, "record.json")) {
		t.Fatal("record bytes differ from the golden record")
	}
	var rec hwRecord
	if err := json.Unmarshal(got, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.RecordDigest+"\n" != string(hwRead(t, "record-digest.txt")) {
		t.Fatal("digest differs from the golden digest")
	}
	swapped, hold, err := buildHopRecord(p, b, a)
	if err != nil || hold != "" || !bytes.Equal(swapped, got) {
		t.Fatalf("the order of the two runs changes the record: %q %v", hold, err)
	}
}

func TestHopWriterRefusals(t *testing.T) {
	uidOf := func(t *testing.T, data []byte) string {
		var r HopRun
		if err := decodeJSON(data, &r); err != nil {
			t.Fatal(err)
		}
		return r.ClusterUID
	}
	both := func(f func(r *HopRun, h *HopResult)) func(t *testing.T, p *hwPins, a, b *hwIn) {
		return func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data, b.Data = hwMutate(t, a.Data, f), hwMutate(t, b.Data, f)
		}
	}
	second := func(f func(r *HopRun, h *HopResult)) func(t *testing.T, p *hwPins, a, b *hwIn) {
		return func(t *testing.T, p *hwPins, a, b *hwIn) { b.Data = hwMutate(t, b.Data, f) }
	}
	first := func(f func(r *HopRun, h *HopResult)) func(t *testing.T, p *hwPins, a, b *hwIn) {
		return func(t *testing.T, p *hwPins, a, b *hwIn) { a.Data = hwMutate(t, a.Data, f) }
	}
	rows := []struct {
		name, hold string
		edit       func(t *testing.T, p *hwPins, a, b *hwIn)
	}{
		{"one run only", "second-run-missing", func(t *testing.T, p *hwPins, a, b *hwIn) { *b = hwIn{} }},
		{"equal runner names", "runners-not-distinct", func(t *testing.T, p *hwPins, a, b *hwIn) { b.Name = a.Name }},
		{"first runner is the writer", "runners-not-distinct", func(t *testing.T, p *hwPins, a, b *hwIn) { a.Name = p.Writer }},
		{"second runner is the writer", "runners-not-distinct", func(t *testing.T, p *hwPins, a, b *hwIn) { b.Name = p.Writer }},
		{"identical files", "runs-identical", func(t *testing.T, p *hwPins, a, b *hwIn) { b.Data = a.Data }},
		{"same cluster", "same-cluster", func(t *testing.T, p *hwPins, a, b *hwIn) {
			uid := uidOf(t, a.Data)
			b.Data = hwMutate(t, b.Data, func(r *HopRun, h *HopResult) { r.ClusterUID = uid })
		}},
		{"upgrade skipped", "upgrade-skipped", first(func(r *HopRun, h *HopResult) { h.Stages.Upgrade = StageSkipped })},
		{"upgrade skipped in the second run", "upgrade-skipped", second(func(r *HopRun, h *HopResult) { h.Stages.Upgrade = StageSkipped })},
		{"from-state probe unmet", "from-state-probe-unmet", first(func(r *HopRun, h *HopResult) { h.Probes[0].Outcome = ProbeUnmet })},
		{"from-state probe unmet in the second run", "from-state-probe-unmet", second(func(r *HopRun, h *HopResult) { h.Probes[0].Outcome = ProbeUnmet })},
		{"failed install", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.Stages.Install = StageFailed })},
		{"from release not ready", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.Stages.Ready = StageNotReady })},
		{"to release not ready", "readiness-not-reached", second(func(r *HopRun, h *HopResult) { h.Stages.After = StageNotReady })},
		{"seed rejected", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.Stages.Seed = StageRejected })},
		{"probe rejected", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.Probes[2].Outcome = ProbeRejected })},
		{"probe skipped", "readiness-not-reached", second(func(r *HopRun, h *HopResult) { h.Probes[5].Outcome = StageSkipped })},
		{"failure code set", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.Failure = ReasonToolFailed })},
		{"cluster not verified clean", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.CleanBefore = CleanUnverified })},
		{"repository not public", "readiness-not-reached", first(func(r *HopRun, h *HopResult) { h.RepositoryCheck = RepositoryPrivate })},
		{"runs differ on an image id", "run-disagreement", second(func(r *HopRun, h *HopResult) { h.Images.To[0].ImageID = testDigest("9") })},
		{"runs differ on the server version", "run-disagreement", second(func(r *HopRun, h *HopResult) { r.ServerVersion = "v1.32.12" })},
		{"runs differ on the line", "run-disagreement", second(func(r *HopRun, h *HopResult) { r.Line = "1.33" })},
		{"no image ids at the new version", "image-ids-not-digests", both(func(r *HopRun, h *HopResult) { h.Images.To = []HopImage{} })},
		{"no image ids at the old version", "image-ids-not-digests", both(func(r *HopRun, h *HopResult) { h.Images.From = []HopImage{} })},
		{"image id that is no digest id", "image-ids-not-digests", both(func(r *HopRun, h *HopResult) {
			h.Images.To[0].ImageID = "docker-pullable://registry.example.test/" + strings.Repeat("a", 210) + "@" + testDigest("2")
		})},
		{"values differ from the claim", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.ValuesSHA256 = strings.Repeat("e", 64) }},
		{"claim digest differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.ClaimDigest = strings.Repeat("e", 64) }},
		{"node image differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.NodeImageDigest = testDigest("f") }},
		{"chart digest differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.ChartSHA256To = strings.Repeat("e", 64) }},
		{"chart version differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Pair.ChartTo = "1.2.0" }},
		{"profile differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Pair.Profile = "other" }},
		{"probe list reordered", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Probes[0], p.Probes[5] = p.Probes[5], p.Probes[0] }},
		{"probe order differs in the second run", "run-differs-from-claims", second(func(r *HopRun, h *HopResult) { h.Probes[0], h.Probes[1] = h.Probes[1], h.Probes[0] })},
		{"probe order differs in both runs", "run-differs-from-claims", both(func(r *HopRun, h *HopResult) { h.Probes[2], h.Probes[3] = h.Probes[3], h.Probes[2] })},
		{"probe missing", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Probes = p.Probes[:5] }},
	}
	seen := map[string]bool{}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p, a, b := hwGoldenIn(t)
			row.edit(t, &p, &a, &b)
			rec, hold, err := buildHopRecord(p, a, b)
			if err != nil || hold != row.hold || rec != nil {
				t.Fatalf("hold %q, error %v, record %d bytes; want hold %q and no record", hold, err, len(rec), row.hold)
			}
			seen[hold] = true
			for _, w := range []string{"safe", "pass", "count", "verdict"} {
				if strings.Contains(strings.ToLower(hold), w) {
					t.Fatalf("reason %q holds %q", hold, w)
				}
			}
		})
	}
	if len(seen) != 10 {
		t.Fatalf("the table reaches %d closed reasons, want 10", len(seen))
	}
}

func TestHopWriterBadInput(t *testing.T) {
	rows := []struct {
		name string
		edit func(t *testing.T, p *hwPins, a, b *hwIn)
	}{
		{"runner name with a capital", func(t *testing.T, p *hwPins, a, b *hwIn) { a.Name = "Runner-one" }},
		{"runner name with a digit first", func(t *testing.T, p *hwPins, a, b *hwIn) { b.Name = "1runner" }},
		{"writer name empty", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Writer = "" }},
		{"run is empty", func(t *testing.T, p *hwPins, a, b *hwIn) { a.Data = nil; b.Name = "runner-two" }},
		{"run is not json", func(t *testing.T, p *hwPins, a, b *hwIn) { a.Data = []byte("nope") }},
		{"run has data after it", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = append(append([]byte{}, a.Data...), []byte("{}")...)
		}},
		{"run names a member twice", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwEdit(t, a.Data, `"line": "1.32",`, `"line": "1.32", "line": "1.32",`)
		}},
		{"run has a case variant of a member", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwEdit(t, a.Data, `"line": "1.32",`, `"Line": "1.32",`)
		}},
		{"run has both spellings of a member", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwEdit(t, a.Data, `"line": "1.32",`, `"line": "1.32", "Line": "1.33",`)
		}},
		{"run has an unknown member", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwEdit(t, a.Data, `"line": "1.32",`, `"line": "1.32", "extra": 1,`)
		}},
		{"run is of another schema", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwMutate(t, a.Data, func(r *HopRun, h *HopResult) { r.Schema = "prufyx.io/kind-val-hop-run/v1" })
		}},
		{"run breaks the run contract", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwMutate(t, a.Data, func(r *HopRun, h *HopResult) { h.Stages.Install = "weird" })
		}},
		{"run has no cluster identity", func(t *testing.T, p *hwPins, a, b *hwIn) {
			a.Data = hwMutate(t, a.Data, func(r *HopRun, h *HopResult) { r.ClusterUID = "" })
		}},
		{"run has no hop of the claim", func(t *testing.T, p *hwPins, a, b *hwIn) { p.ClaimID = "other.claim" }},
		{"writer name with a capital", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Writer = "Writer-one" }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			p, a, b := hwGoldenIn(t)
			row.edit(t, &p, &a, &b)
			rec, hold, err := buildHopRecord(p, a, b)
			if err == nil || hold != "" || rec != nil {
				t.Fatalf("hold %q, error %v, record %d bytes; want an error only", hold, err, len(rec))
			}
		})
	}
}

// Sealing a decoded golden record gives the golden bytes back: the digest and
// the canonical form are those of the record checker.
func TestHopWriterSealsTheGoldenRecord(t *testing.T) {
	var rec hwRecord
	if err := json.Unmarshal(hwRead(t, "record.json"), &rec); err != nil {
		t.Fatal(err)
	}
	if b, err := hwSeal(rec); err != nil || !bytes.Equal(b, hwRead(t, "record.json")) {
		t.Fatalf("sealing the golden record does not give its bytes back: %v", err)
	}
}

// The package that writes records shares no code with the package that checks
// them: it must not import it.
func TestHopWriterImportsNothingOfTheChecker(t *testing.T) {
	files, err := filepath.Glob("hopwriter*.go")
	if err != nil || len(files) == 0 {
		t.Fatalf("no writer files: %v", err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			if strings.Contains(imp.Path.Value, "hoprecord") || strings.Contains(imp.Path.Value, "prufyx/prufyx") {
				t.Errorf("%s imports %s", f, imp.Path.Value)
			}
		}
	}
}
