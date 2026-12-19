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
	rec, err := checkHopRecord(got)
	if err != nil {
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
		{"node image differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.NodeImageDigest = testDigest("e") }},
		{"chart digest differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.ChartSHA256To = strings.Repeat("e", 64) }},
		{"chart version differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Pair.ChartTo = "1.2.0" }},
		{"profile differs", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Pair.Profile = "other" }},
		{"probe list reordered", "run-differs-from-claims", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Probes[0], p.Probes[5] = p.Probes[5], p.Probes[0] }},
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
		{"run has data after it", func(t *testing.T, p *hwPins, a, b *hwIn) { a.Data = append(append([]byte{}, a.Data...), []byte("{}")...) }},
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
		{"record would not meet its rules", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Tooling.HarnessSHA256 = "short" }},
		{"probe id with a word the sentence never carries", func(t *testing.T, p *hwPins, a, b *hwIn) { p.Probes[0].ID = "safe-check" }},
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

func TestHopRecordRecheck(t *testing.T) {
	good, err := checkHopRecord(hwRead(t, "record.json"))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := hwSeal(good); err != nil || !bytes.Equal(b, hwRead(t, "record.json")) {
		t.Fatalf("sealing the golden record does not give its bytes back: %v", err)
	}
	rows := []struct {
		name string
		edit func(r *hwRecord)
	}{
		{"schema", func(r *hwRecord) { r.Schema = "prufyx.io/hop-record/v2" }},
		{"family", func(r *hwRecord) { r.Family = "tested" }},
		{"backend", func(r *hwRecord) { r.Backend = "cluster" }},
		{"state", func(r *hwRecord) { r.State = "unknown" }},
		{"scope", func(r *hwRecord) { r.Scope = "production" }},
		{"attempts", func(r *hwRecord) { r.Attempts = 3 }},
		{"stages", func(r *hwRecord) { r.Stages.Upgrade = StageSkipped }},
		{"fidelity widened", func(r *hwRecord) { r.Fidelity["omitted"] = r.Fidelity["omitted"][1:] }},
		{"fidelity stubbed null", func(r *hwRecord) { r.Fidelity["stubbed"] = nil }},
		{"fidelity extra member", func(r *hwRecord) { r.Fidelity["extra"] = []string{} }},
		{"chart pair equal", func(r *hwRecord) { r.Pair.ChartTo = r.Pair.ChartFrom }},
		{"project capital", func(r *hwRecord) { r.Pair.Project = "Demo" }},
		{"project digit first", func(r *hwRecord) { r.Pair.Project = "7demo" }},
		{"name with a banned word", func(r *hwRecord) { r.Pair.Profile = "passthrough" }},
		{"name with count", func(r *hwRecord) { r.Pair.Release = "Count-1" }},
		{"claims digest short", func(r *hwRecord) { r.ClaimsSHA256 = "abc" }},
		{"claim id bad", func(r *hwRecord) { r.ClaimID = "-x" }},
		{"node image not a digest", func(r *hwRecord) { r.Subjects.NodeImageDigest = "kindest/node:v1" }},
		{"chart digest upper case", func(r *hwRecord) { r.Subjects.ChartSHA256To = strings.Repeat("A", 64) }},
		{"image ids empty", func(r *hwRecord) { r.Subjects.ImageIDsTo = []string{} }},
		{"image ids null", func(r *hwRecord) { r.Subjects.ImageIDsFrom = nil }},
		{"image id with no digest", func(r *hwRecord) { r.Subjects.ImageIDsTo = []string{"registry.example.test/demo:2.1.0"} }},
		{"image ids unsorted", func(r *hwRecord) { r.Subjects.ImageIDsTo = []string{testDigest("3"), testDigest("2")} }},
		{"image ids repeated", func(r *hwRecord) { r.Subjects.ImageIDsTo = []string{testDigest("2"), testDigest("2")} }},
		{"values digest", func(r *hwRecord) { r.ValuesSHA256 = "" }},
		{"seed digest", func(r *hwRecord) { r.SeedSHA256 = strings.Repeat("g", 64) }},
		{"probe list digest", func(r *hwRecord) { r.ProbeListSHA256 = "0" }},
		{"no probes", func(r *hwRecord) { r.Probes = []hwProbe{} }},
		{"probes null", func(r *hwRecord) { r.Probes = nil }},
		{"probe id repeated", func(r *hwRecord) { r.Probes[1].ID = r.Probes[0].ID }},
		{"probe id digit first", func(r *hwRecord) { r.Probes[0].ID = "6" }},
		{"probe id banned word", func(r *hwRecord) { r.Probes[0].ID = "safe-check" }},
		{"probe id banned word in another case", func(r *hwRecord) { r.Probes[0].ID = "tested-ok" }},
		{"probe kind", func(r *hwRecord) { r.Probes[0].Kind = "exec" }},
		{"probe when", func(r *hwRecord) { r.Probes[0].When = "during" }},
		{"probe object", func(r *hwRecord) { r.Probes[0].ObjectRef = "a;b" }},
		{"probe definition", func(r *hwRecord) { r.Probes[0].DefinitionSHA256 = "zz" }},
		{"tooling version", func(r *hwRecord) { r.Tooling.KindVersion = "" }},
		{"tooling digest", func(r *hwRecord) { r.Tooling.HarnessSHA256 = "short" }},
		{"two lines", func(r *hwRecord) { r.Lines = append(r.Lines, r.Lines[0]) }},
		{"line shape", func(r *hwRecord) { r.Lines[0]["line"] = "1.32.1" }},
		{"server version shape", func(r *hwRecord) { r.Lines[0]["serverVersion"] = "1.32.11" }},
		{"one runner", func(r *hwRecord) { r.Runners = r.Runners[:1] }},
		{"runners unsorted", func(r *hwRecord) { r.Runners = []string{"runner-two", "runner-one"} }},
		{"runners equal", func(r *hwRecord) { r.Runners = []string{"runner-one", "runner-one"} }},
		{"writer is a runner", func(r *hwRecord) { r.Writer = r.Runners[1] }},
		{"runner capital", func(r *hwRecord) { r.Runners[0] = "Runner-one" }},
		{"results unsorted", func(r *hwRecord) { r.ResultsSHA256 = []string{r.ResultsSHA256[1], r.ResultsSHA256[0]} }},
		{"results equal", func(r *hwRecord) { r.ResultsSHA256 = []string{r.ResultsSHA256[0], r.ResultsSHA256[0]} }},
		{"results one", func(r *hwRecord) { r.ResultsSHA256 = r.ResultsSHA256[:1] }},
		{"times reversed", func(r *hwRecord) { r.TakenAt = []string{r.TakenAt[1], r.TakenAt[0]} }},
		{"time shape", func(r *hwRecord) { r.TakenAt[0] = "2026-12-18" }},
		{"one time", func(r *hwRecord) { r.TakenAt = r.TakenAt[:1] }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			r, err := checkHopRecord(hwRead(t, "record.json"))
			if err != nil {
				t.Fatal(err)
			}
			row.edit(&r)
			b, err := hwSeal(r)
			if err != nil {
				return
			}
			if _, err := checkHopRecord(b); err == nil {
				t.Fatalf("a record with this change was accepted: %s", row.name)
			}
		})
	}
	raw := []struct {
		name string
		edit func(b []byte) []byte
	}{
		{"empty", func(b []byte) []byte { return nil }},
		{"not canonical", func(b []byte) []byte { return bytes.Replace(b, []byte(`"attempts":2`), []byte(`"attempts": 2`), 1) }},
		{"no newline", func(b []byte) []byte { return bytes.TrimRight(b, "\n") }},
		{"data after it", func(b []byte) []byte { return append(append([]byte{}, b...), '{', '}') }},
		{"decision member", func(b []byte) []byte { return bytes.Replace(b, []byte(`{"attempts"`), []byte(`{"verdict":"x","attempts"`), 1) }},
		{"unknown member", func(b []byte) []byte { return bytes.Replace(b, []byte(`{"attempts"`), []byte(`{"zzz":1,"attempts"`), 1) }},
		{"member twice", func(b []byte) []byte { return bytes.Replace(b, []byte(`"attempts":2,`), []byte(`"attempts":2,"attempts":2,`), 1) }},
		{"case variant", func(b []byte) []byte { return bytes.Replace(b, []byte(`"attempts"`), []byte(`"Attempts"`), 1) }},
		{"digest changed", func(b []byte) []byte { return bytes.Replace(b, []byte(`"recordDigest":"cd22`), []byte(`"recordDigest":"cd23`), 1) }},
		{"a field changed under its digest", func(b []byte) []byte { return bytes.Replace(b, []byte(`"writer":"writer-one"`), []byte(`"writer":"writer-two"`), 1) }},
		{"invalid utf-8", func(b []byte) []byte { return bytes.Replace(b, []byte(`demo-app`), []byte("demo-\xffpp"), 1) }},
		{"too large", func(b []byte) []byte { return bytes.Repeat([]byte(" "), 2<<20) }},
	}
	for _, row := range raw {
		t.Run(row.name, func(t *testing.T) {
			if _, err := checkHopRecord(row.edit(hwRead(t, "record.json"))); err == nil {
				t.Fatal("the bytes were accepted")
			}
		})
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
