// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/hoprecord"
)

// Tests of `kindval verify`, the command that decides whether a written hop
// record counts. They drive it only through run(), as a user would, so they
// compile before the command exists and are red by assertion until it does.
//
// The command, as these tests fix it:
//
//	kindval verify --claims F --id ID --tooling F --run-a F [--run-b F] [--record F] --registry F
//
// It reads local files only, has no runner flag and no writer flag, and prints
// exactly one line on stdout. Exit codes: 0 ADMIT, 3 HOLD, 4 REFUSE, 1 any other
// error (a file that cannot be read, a usage error).
//
//	ADMIT <record digest> ledger=<sha256 of the registry bytes>
//	HOLD <closed reason>
//	REFUSE <closed reason>
//	ERROR <closed code>        (exit 1)
//
// Reasons of the record checker are printed as the checker names them. The
// codes of the command itself are: registry-invalid, run-not-registered,
// run-registered-twice, instance-shared, alias-has-two-instances,
// alias-equals-text, writer-is-alias, taken-outside-window, path-not-regular,
// input-too-large (REFUSE), and file-unreadable, usage (ERROR).
//
// Registry file, schema prufyx.io/hop-run-registry/v1, a closed object:
//
//	{"schema": "...", "writer": "<id>",
//	 "entries": [{"alias": "<id>", "instance": "<text>", "from": "<RFC 3339>",
//	              "until": "<RFC 3339>", "runs": ["<64 lower-case hex>", ...]}]}
//
// An alias is the checker's id pattern, an instance identifier is a short text,
// runs are the sha256 of the exact run bytes, never a path.

const (
	hvExitAdmit  = 0
	hvExitHold   = 3
	hvExitRefuse = 4
	hvExitError  = 1

	hvRegSchema = "prufyx.io/hop-run-registry/v1"
	hvFrom      = "2026-12-05T12:00:00Z"
	hvUntil     = "2026-12-05T14:00:00Z"
)

type hvEntry struct {
	Alias    string   `json:"alias"`
	Instance string   `json:"instance"`
	From     string   `json:"from"`
	Until    string   `json:"until"`
	Runs     []string `json:"runs"`
}

type hvReg struct {
	Schema  string    `json:"schema"`
	Writer  string    `json:"writer"`
	Entries []hvEntry `json:"entries"`
}

// hvSetup is a claims file, a tooling file, two runs of two clusters, the
// record the writer made of them, and a registry that lists both runs.
type hvSetup struct {
	t                  *testing.T
	dir                string
	claim              Claim
	flags              map[string]string
	pins               hwPins
	runA, runB, record []byte
	reg                []byte
}

var hvInputs = []string{"--claims", "--tooling", "--run-a", "--run-b", "--record", "--registry"}

func newHvSetup(t *testing.T, mods ...func(*Claim)) *hvSetup {
	t.Helper()
	dir := t.TempDir()
	c := hopClaim("example.hop.1.0.0-to-2.0.0.default", ExpectHopReady, "")
	setEnd(&c, "from", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "1.0.0", SHA256: testDigest("a")}, "1.0.0")
	setEnd(&c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0", SHA256: testDigest("b")}, "2.0.0")
	for _, m := range mods {
		m(&c)
	}
	s := &hvSetup{t: t, dir: dir, claim: c, flags: map[string]string{
		"--claims": filepath.Join(dir, "claims.json"), "--id": c.ID, "--tooling": filepath.Join(dir, "tooling.json"),
		"--run-a": filepath.Join(dir, "run-a.json"), "--run-b": filepath.Join(dir, "run-b.json"),
		"--record": filepath.Join(dir, "record.json"), "--registry": filepath.Join(dir, "registry.json")}}
	if err := writeJSON(s.flags["--claims"], v4Claims(t, []string{"1.32"}, c)); err != nil {
		t.Fatal(err)
	}
	h := hopReady(c)
	h.Images = HopImages{From: []HopImage{{Image: "registry.example.io/example:1.0.0", ImageID: testDigest("c")}}, To: []HopImage{{Image: "registry.example.io/example:2.0.0", ImageID: testDigest("d")}}}
	runA := hopRunOf("cluster-a", "1.32", "2026-12-05T13:00:00Z", h)
	runB := hopRunOf("cluster-b", "1.32", "2026-12-05T13:05:00Z", h)
	for flag, run := range map[string]HopRun{"--run-a": runA, "--run-b": runB} {
		if err := writeJSON(s.flags[flag], run); err != nil {
			t.Fatal(err)
		}
	}
	tool := hwToolPins{DependencySetSHA256: strings.Repeat("d", 64), NodeImageDigest: imageDigest(runA.Image), Tooling: hwTooling{
		KindVersion: "v0.30.0", KindSHA256: strings.Repeat("1", 64), HelmVersion: "v3.18.0", HelmSHA256: strings.Repeat("2", 64),
		KubectlVersion: "v1.32.0", KubectlSHA256: strings.Repeat("3", 64), ClusterConfigSHA256: strings.Repeat("9", 64), HarnessSHA256: strings.Repeat("4", 64)}}
	if err := writeJSON(s.flags["--tooling"], tool); err != nil {
		t.Fatal(err)
	}
	s.runA, s.runB = s.read("--run-a"), s.read("--run-b")
	s.pins = hcCrossPins(t, hwSetup{args: map[string]string{"--claims": s.flags["--claims"], "--id": c.ID, "--tooling": s.flags["--tooling"], "--writer": "writer-one"}})
	rec, hold, err := buildHopRecord(s.pins, hwIn{"runner-one", s.runA}, hwIn{"runner-two", s.runB})
	if err != nil || hold != "" {
		t.Fatalf("the fixture writes no record: hold %q, error %v", hold, err)
	}
	s.record = rec
	s.put("--record", rec)
	s.setReg(nil)
	return s
}

func (s *hvSetup) read(flag string) []byte {
	s.t.Helper()
	b, err := os.ReadFile(s.flags[flag])
	if err != nil {
		s.t.Fatal(err)
	}
	return b
}

// put writes data to the file a flag names.
func (s *hvSetup) put(flag string, data []byte) {
	s.t.Helper()
	if err := os.WriteFile(s.flags[flag], data, 0o600); err != nil {
		s.t.Fatal(err)
	}
}

func (s *hvSetup) defaultReg() hvReg {
	return hvReg{Schema: hvRegSchema, Writer: "writer-one", Entries: []hvEntry{
		{Alias: "runner-one", Instance: "i-1111111111111111", From: hvFrom, Until: hvUntil, Runs: []string{hwHexOf(s.runA)}},
		{Alias: "runner-two", Instance: "i-2222222222222222", From: hvFrom, Until: hvUntil, Runs: []string{hwHexOf(s.runB)}},
	}}
}

// setReg writes the registry that lists both runs, changed by f.
func (s *hvSetup) setReg(f func(r *hvReg)) {
	s.t.Helper()
	r := s.defaultReg()
	if f != nil {
		f(&r)
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		s.t.Fatal(err)
	}
	s.setRegBytes(append(b, '\n'))
}

func (s *hvSetup) setRegBytes(b []byte) {
	s.t.Helper()
	s.reg = b
	s.put("--registry", b)
}

// setRun replaces a run file and lists the new bytes in the registry.
func (s *hvSetup) setRun(flag string, data []byte) {
	s.t.Helper()
	if flag == "--run-a" {
		s.runA = data
	} else {
		s.runB = data
	}
	s.put(flag, data)
	s.setReg(nil)
}

// mutateRun changes one member of a run through the typed run and lists the
// result in the registry.
func (s *hvSetup) mutateRun(flag string, f func(r *HopRun, h *HopResult)) {
	s.t.Helper()
	data := s.runA
	if flag == "--run-b" {
		data = s.runB
	}
	s.setRun(flag, hwMutate(s.t, data, f))
}

// call runs `kindval verify` with the setup's flags, less the dropped ones and
// with the given ones changed or added.
func (s *hvSetup) call(drop []string, change map[string]string) (int, string, string) {
	args := []string{"verify"}
	for flag, v := range s.flags {
		if w, ok := change[flag]; ok {
			v = w
		}
		if !slices.Contains(drop, flag) {
			args = append(args, flag, v)
		}
	}
	for flag, v := range change {
		if _, ok := s.flags[flag]; !ok {
			args = append(args, flag, v)
		}
	}
	var out, errs bytes.Buffer
	rc := run(args, &out, &errs)
	return rc, out.String(), errs.String()
}

// want checks the exit code and that stdout is exactly the one given line.
func (s *hvSetup) want(drop []string, change map[string]string, rc int, line string) {
	s.t.Helper()
	got, out, _ := s.call(drop, change)
	if got != rc || out != line+"\n" {
		s.t.Fatalf("exit %d, stdout %q; want exit %d and %q", got, out, rc, line+"\n")
	}
}

// snap is every entry of a directory with its content (a link by its target).
func hvSnap(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		switch {
		case e.Type()&os.ModeSymlink != 0:
			l, _ := os.Readlink(p)
			out[e.Name()] = "link " + l
		case e.IsDir():
			out[e.Name()] = "dir"
		default:
			b, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			out[e.Name()] = string(b)
		}
	}
	return out
}

func hvFlip(v string) string {
	b := []byte(v)
	if b[len(b)-1] == '0' {
		b[len(b)-1] = '1'
	} else {
		b[len(b)-1] = '0'
	}
	return string(b)
}

// hvReseal changes the decoded record and seals it again, so the record is
// self-consistent and differs only in what f changed.
func hvReseal(t *testing.T, rec []byte, f func(r *hwRecord)) []byte {
	t.Helper()
	var r hwRecord
	if err := decodeJSON(rec, &r); err != nil {
		t.Fatal(err)
	}
	f(&r)
	out, err := hwSeal(r)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var hvAdmitLine = regexp.MustCompile(`^ADMIT ([0-9a-f]{64}) ledger=([0-9a-f]{64})\n$`)

func hvOneLine(out string) bool {
	return strings.HasSuffix(out, "\n") && strings.Count(out, "\n") == 1
}

// ---- green controls: these compile and pass today, they prove the fixtures ----

// The fixtures the red rows stand on are real: the writer writes a record of
// each, the checker admits it, and a tampered claims file still gives pins.
func TestHopVerifyFixturesAreSound(t *testing.T) {
	two := func(c *Claim) {
		c.Subject.Probes = append(c.Subject.Probes, HopProbe{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "other"})
	}
	from := probedWith(HopProbe{Probe: ProbeReadable, When: WhenFrom, APIVersion: "v1", Kind: "Service", Name: "example"})
	for name, mod := range map[string]func(*Claim){"one probe": func(*Claim) {}, "two probes": two, "a from-state probe": from} {
		t.Run(name, func(t *testing.T) {
			s := newHvSetup(t, mod)
			v := hoprecord.Verify(s.record, hoprecord.Run{Runner: "runner-one", Bytes: s.runA}, hoprecord.Run{Runner: "runner-two", Bytes: s.runB}, hcPins(s.pins))
			if !v.Admitted() {
				t.Fatalf("not admitted: %s %s", v.Outcome, v.Reason)
			}
		})
	}
	s := newHvSetup(t)
	claims := s.read("--claims")
	whitespace := append([]byte(" "), claims...)
	chart := hwEdit(t, claims, `"sha256:`+strings.Repeat("a", 64)+`"`, `"sha256:`+strings.Repeat("a", 63)+`e"`)
	for name, data := range map[string][]byte{"whitespace": whitespace, "chart digest": chart} {
		s.put("--claims", data)
		p, err := hwPinsFromClaims(s.flags["--claims"], s.claim.ID)
		if err != nil || p.ClaimsSHA256 == s.pins.ClaimsSHA256 {
			t.Fatalf("%s: the changed claims file gives no changed pins: %v", name, err)
		}
	}
}

// ---- 1 (13a) is hopcross_test.go; 7: exit codes and one line ----

func TestHopVerifyAdmitsTheWritersRecord(t *testing.T) {
	s := newHvSetup(t)
	before := hvSnap(t, s.dir)
	rc, out, errs := s.call(nil, nil)
	m := hvAdmitLine.FindStringSubmatch(out)
	var rec hwRecord
	if err := decodeJSON(s.record, &rec); err != nil {
		t.Fatal(err)
	}
	if rc != hvExitAdmit || m == nil || m[1] != rec.RecordDigest || m[2] != hwHexOf(s.reg) {
		t.Fatalf("exit %d, stdout %q, stderr %q; want ADMIT <record digest> ledger=<registry digest>", rc, out, errs)
	}
	if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatal("the command changed a file")
	}
	// The order in which the two runs are named does not matter.
	s.want(nil, map[string]string{"--run-a": s.flags["--run-b"], "--run-b": s.flags["--run-a"]}, hvExitAdmit, strings.TrimSuffix(out, "\n"))
}

// The ledger token is the digest of the registry bytes as they are: the same
// registry written another way is another ledger.
func TestHopVerifyLedgerIsTheDigestOfTheRegistryBytes(t *testing.T) {
	s := newHvSetup(t)
	compact, err := json.Marshal(s.defaultReg())
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, b := range [][]byte{s.reg, compact} {
		s.setRegBytes(b)
		rc, out, _ := s.call(nil, nil)
		m := hvAdmitLine.FindStringSubmatch(out)
		if rc != hvExitAdmit || m == nil || m[2] != hwHexOf(b) {
			t.Fatalf("exit %d, stdout %q; want ledger=%s", rc, out, hwHexOf(b))
		}
		seen[m[2]] = true
	}
	if len(seen) != 2 {
		t.Fatal("two registry encodings gave one ledger digest")
	}
}

// A registry may list more runs than one verification uses.
func TestHopVerifyRegistryMayListOtherEntries(t *testing.T) {
	s := newHvSetup(t)
	s.setReg(func(r *hvReg) {
		r.Entries = append(r.Entries, hvEntry{Alias: "runner-three", Instance: "i-3333333333333333", From: hvFrom, Until: hvUntil, Runs: []string{strings.Repeat("7", 64)}})
	})
	if rc, out, _ := s.call(nil, nil); rc != hvExitAdmit || hvAdmitLine.FindString(out) == "" {
		t.Fatalf("exit %d, stdout %q", rc, out)
	}
}

// The command has no runner flag, no writer flag and no digest flag: what it
// cannot be told it cannot be told falsely.
func TestHopVerifyHasNoRunnerWriterOrDigestFlag(t *testing.T) {
	s := newHvSetup(t)
	for _, extra := range []map[string]string{{"--runner-a": "runner-one"}, {"--runner-b": "runner-two"}, {"--writer": "writer-one"}, {"--digest": strings.Repeat("0", 64)}, {"--ledger": s.flags["--registry"]}, {"--out": filepath.Join(s.dir, "out.json")}} {
		s.want(nil, extra, hvExitError, "ERROR usage")
	}
}

func TestHopVerifyExitCodesAndOneLineOfEveryOutcome(t *testing.T) {
	s := newHvSetup(t)
	missing := filepath.Join(s.dir, "absent.json")
	rows := []struct {
		name   string
		drop   []string
		change map[string]string
		rc     int
		line   string
	}{
		{"admit", nil, nil, hvExitAdmit, ""},
		{"hold", []string{"--run-b", "--record"}, nil, hvExitHold, "HOLD second-run-missing"},
		{"refuse", []string{"--run-b"}, nil, hvExitRefuse, "REFUSE runs-not-independent"},
		{"claims file missing", nil, map[string]string{"--claims": missing}, hvExitError, "ERROR file-unreadable"},
		{"tooling file missing", nil, map[string]string{"--tooling": missing}, hvExitError, "ERROR file-unreadable"},
		{"first run missing", nil, map[string]string{"--run-a": missing}, hvExitError, "ERROR file-unreadable"},
		{"second run missing", nil, map[string]string{"--run-b": missing}, hvExitError, "ERROR file-unreadable"},
		{"record missing", nil, map[string]string{"--record": missing}, hvExitError, "ERROR file-unreadable"},
		{"registry missing", nil, map[string]string{"--registry": missing}, hvExitError, "ERROR file-unreadable"},
		{"no claims flag", []string{"--claims"}, nil, hvExitError, "ERROR usage"},
		{"no id flag", []string{"--id"}, nil, hvExitError, "ERROR usage"},
		{"no tooling flag", []string{"--tooling"}, nil, hvExitError, "ERROR usage"},
		{"no first run flag", []string{"--run-a"}, nil, hvExitError, "ERROR usage"},
		{"no registry flag", []string{"--registry"}, nil, hvExitError, "ERROR usage"},
		{"second run without a first", []string{"--run-a"}, nil, hvExitError, "ERROR usage"},
		{"unknown flag", nil, map[string]string{"--network": "x"}, hvExitError, "ERROR usage"},
		{"claim id unknown", nil, map[string]string{"--id": "other.claim"}, hvExitError, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			before := hvSnap(t, s.dir)
			rc, out, _ := s.call(row.drop, row.change)
			if rc != row.rc || !hvOneLine(out) {
				t.Fatalf("exit %d, stdout %q; want exit %d and one line", rc, out, row.rc)
			}
			if row.line != "" && out != row.line+"\n" {
				t.Fatalf("stdout %q, want %q", out, row.line+"\n")
			}
			if row.rc == hvExitAdmit && !strings.HasPrefix(out, "ADMIT ") {
				t.Fatalf("stdout %q", out)
			}
			if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
				t.Fatal("the command created, changed or removed a file")
			}
		})
	}
	t.Run("stray argument", func(t *testing.T) {
		var out, errs bytes.Buffer
		args := []string{"verify"}
		for flag, v := range s.flags {
			args = append(args, flag, v)
		}
		if rc := run(append(args, "stray"), &out, &errs); rc != hvExitError || out.String() != "ERROR usage\n" {
			t.Fatalf("exit %d, stdout %q", rc, out.String())
		}
	})
	t.Run("no arguments", func(t *testing.T) {
		var out, errs bytes.Buffer
		if rc := run([]string{"verify"}, &out, &errs); rc != hvExitError || out.String() != "ERROR usage\n" {
			t.Fatalf("exit %d, stdout %q", rc, out.String())
		}
	})
}

// ---- 3: one run and no record is a HOLD; one run and a record is a REFUSE ----

func TestHopVerifyOneRunAlone(t *testing.T) {
	s := newHvSetup(t)
	before := hvSnap(t, s.dir)
	s.want([]string{"--run-b", "--record"}, nil, hvExitHold, "HOLD second-run-missing")
	s.want([]string{"--run-b"}, nil, hvExitRefuse, "REFUSE runs-not-independent")
	s.want([]string{"--record"}, nil, hvExitRefuse, "REFUSE invalid-record")
	if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatal("the command created, changed or removed a file")
	}
}

// A record flag that names an empty file is a record given: one run and an
// empty record file is a REFUSE, not the HOLD of a missing record.
func TestHopVerifyEmptyRecordFileIsGiven(t *testing.T) {
	s := newHvSetup(t)
	s.put("--record", nil)
	s.want([]string{"--run-b"}, nil, hvExitRefuse, "REFUSE invalid-record")
	s.want(nil, nil, hvExitRefuse, "REFUSE invalid-record")
}

// ---- 4: each hold of the checker, through the command ----

func TestHopVerifyEveryHoldReason(t *testing.T) {
	from := probedWith(HopProbe{Probe: ProbeReadable, When: WhenFrom, APIVersion: "v1", Kind: "Service", Name: "example"})
	rows := []struct {
		name, hold string
		mod        func(*Claim)
		edit       func(s *hvSetup)
	}{
		{"upgrade skipped", "upgrade-skipped", nil, func(s *hvSetup) {
			s.mutateRun("--run-a", func(r *HopRun, h *HopResult) { h.Stages.Upgrade = StageSkipped })
		}},
		{"from-state probe unmet", "from-state-probe-unmet", from, func(s *hvSetup) {
			s.mutateRun("--run-b", func(r *HopRun, h *HopResult) { h.Probes[0].Outcome = ProbeUnmet })
		}},
		{"readiness not reached", "readiness-not-reached", nil, func(s *hvSetup) {
			s.mutateRun("--run-b", func(r *HopRun, h *HopResult) { h.Stages.Ready = StageNotReady })
		}},
		{"runs disagree", "run-disagreement", nil, func(s *hvSetup) {
			s.mutateRun("--run-b", func(r *HopRun, h *HopResult) { h.Images.To[0].ImageID = testDigest("9") })
		}},
		{"second run missing", "second-run-missing", nil, func(s *hvSetup) { delete(s.flags, "--run-b"); delete(s.flags, "--record") }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var mods []func(*Claim)
			if row.mod != nil {
				mods = append(mods, row.mod)
			}
			s := newHvSetup(t, mods...)
			row.edit(s)
			before := hvSnap(t, s.dir)
			s.want(nil, nil, hvExitHold, "HOLD "+row.hold)
			if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
				t.Fatal("a hold created, changed or removed a file")
			}
		})
	}
}

// ---- 2: tamper rows, one byte each, exact reason ----

func TestHopVerifyTamperedRecord(t *testing.T) {
	probe := newHvSetup(t)
	var rec hwRecord
	if err := decodeJSON(probe.record, &rec); err != nil {
		t.Fatal(err)
	}
	const mismatch = "record-digest-mismatch"
	rows := []struct{ name, want, old, repl string }{
		{"pair", mismatch, `"project":"example"`, `"project":"exampld"`},
		{"probe id", mismatch, `"id":"p01-readable-after"`, `"id":"p01-readable-afteq"`},
		{"stage", "invalid-record", `"install":"installed"`, `"install":"installef"`},
		{"chart digest", mismatch, `"chartSha256From":"` + strings.Repeat("a", 64) + `"`, `"chartSha256From":"` + strings.Repeat("a", 63) + `b"`},
		{"image id", mismatch, `"imageIdsFrom":["sha256:` + strings.Repeat("c", 64) + `"`, `"imageIdsFrom":["sha256:` + strings.Repeat("c", 63) + `d"`},
		{"values digest", mismatch, `"valuesSha256":"` + rec.ValuesSHA256 + `"`, `"valuesSha256":"` + hvFlip(rec.ValuesSHA256) + `"`},
		{"fidelity member", "fidelity-budget-differs", `"chart-install"`, `"chart-instalm"`},
		{"record digest", mismatch, `"recordDigest":"` + rec.RecordDigest + `"`, `"recordDigest":"` + hvFlip(rec.RecordDigest) + `"`},
		{"runner", mismatch, `"runners":["runner-one","runner-two"]`, `"runners":["runner-onf","runner-two"]`},
		{"results digest", mismatch, `"` + rec.ResultsSHA256[1] + `"`, `"` + hvFlip(rec.ResultsSHA256[1]) + `"`},
		{"taken-at", mismatch, `"takenAt":["2026-12-05T13:00:00Z"`, `"takenAt":["2026-12-05T13:00:01Z"`},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			s.put("--record", hwEdit(t, s.record, row.old, row.repl))
			s.want(nil, nil, hvExitRefuse, "REFUSE "+row.want)
		})
	}
}

// A record that is changed and sealed again is a valid record that says
// something the runs and pins do not: the checker derives the record and
// compares bytes.
func TestHopVerifyResealedRecordDiffersFromDerived(t *testing.T) {
	rows := []struct {
		name string
		f    func(r *hwRecord)
	}{
		{"pair", func(r *hwRecord) { r.Pair.Project = "exampld" }},
		{"probe id", func(r *hwRecord) { r.Probes[0].ID = "p01-readable-afteq" }},
		{"chart digest", func(r *hwRecord) { r.Subjects.ChartSHA256From = strings.Repeat("a", 63) + "b" }},
		{"image id", func(r *hwRecord) { r.Subjects.ImageIDsFrom[0] = "sha256:" + strings.Repeat("c", 63) + "d" }},
		{"values digest", func(r *hwRecord) { r.ValuesSHA256 = hvFlip(r.ValuesSHA256) }},
		{"seed digest", func(r *hwRecord) { r.SeedSHA256 = hvFlip(r.SeedSHA256) }},
		{"probe list digest", func(r *hwRecord) { r.ProbeListSHA256 = hvFlip(r.ProbeListSHA256) }},
		{"claims file digest", func(r *hwRecord) { r.ClaimsSHA256 = hvFlip(r.ClaimsSHA256) }},
		{"dependency set digest", func(r *hwRecord) { r.Subjects.DependencySetSHA256 = hvFlip(r.Subjects.DependencySetSHA256) }},
		{"harness digest", func(r *hwRecord) { r.Tooling.HarnessSHA256 = hvFlip(r.Tooling.HarnessSHA256) }},
		{"runner", func(r *hwRecord) { r.Runners[0] = "runner-onf" }},
		{"writer", func(r *hwRecord) { r.Writer = "writer-two" }},
		{"results digest", func(r *hwRecord) { r.ResultsSHA256[1] = hvFlip(r.ResultsSHA256[1]) }},
		{"taken-at", func(r *hwRecord) { r.TakenAt[0] = "2026-12-05T13:00:01Z" }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			s.put("--record", hvReseal(t, s.record, row.f))
			s.want(nil, nil, hvExitRefuse, "REFUSE record-differs-from-derived")
		})
	}
}

func TestHopVerifyTamperedRuns(t *testing.T) {
	for _, row := range []struct{ flag, old, repl string }{
		{"--run-a", `"clusterUID": "cluster-a"`, `"clusterUID": "cluster-x"`},
		{"--run-b", `"clusterUID": "cluster-b"`, `"clusterUID": "cluster-y"`},
	} {
		t.Run(row.flag+" not listed", func(t *testing.T) {
			s := newHvSetup(t)
			data := s.runA
			if row.flag == "--run-b" {
				data = s.runB
			}
			s.put(row.flag, hwEdit(t, data, row.old, row.repl))
			s.want(nil, nil, hvExitRefuse, "REFUSE run-not-registered")
		})
		t.Run(row.flag+" listed", func(t *testing.T) {
			s := newHvSetup(t)
			data := s.runA
			if row.flag == "--run-b" {
				data = s.runB
			}
			s.setRun(row.flag, hwEdit(t, data, row.old, row.repl))
			s.want(nil, nil, hvExitRefuse, "REFUSE record-differs-from-derived")
		})
	}
}

func TestHopVerifyTamperedClaimsAndToolingFiles(t *testing.T) {
	probe := newHvSetup(t)
	node := probe.pins.NodeImageDigest
	rows := []struct {
		name, flag, want string
		edit             func(t *testing.T, b []byte) []byte
	}{
		{"claims file whitespace", "--claims", "record-differs-from-derived", func(t *testing.T, b []byte) []byte { return append([]byte(" "), b...) }},
		{"claims file chart digest", "--claims", "run-differs-from-pins", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"sha256:`+strings.Repeat("a", 64)+`"`, `"sha256:`+strings.Repeat("a", 63)+`e"`)
		}},
		{"tooling dependency set digest", "--tooling", "record-differs-from-derived", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"`+strings.Repeat("d", 64)+`"`, `"`+hvFlip(strings.Repeat("d", 64))+`"`)
		}},
		{"tooling harness digest", "--tooling", "record-differs-from-derived", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"`+strings.Repeat("4", 64)+`"`, `"`+hvFlip(strings.Repeat("4", 64))+`"`)
		}},
		{"tooling node image digest", "--tooling", "run-differs-from-pins", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"`+node+`"`, `"`+hvFlip(node)+`"`)
		}},
		{"tooling cluster configuration digest", "--tooling", "run-differs-from-pins", func(t *testing.T, b []byte) []byte {
			return hwEdit(t, b, `"`+strings.Repeat("9", 64)+`"`, `"`+hvFlip(strings.Repeat("9", 64))+`"`)
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			s.put(row.flag, row.edit(t, s.read(row.flag)))
			s.want(nil, nil, hvExitRefuse, "REFUSE "+row.want)
		})
	}
}

// ---- 9: the words of every public text of the command ----

var hvWords = []*regexp.Regexp{
	regexp.MustCompile(`(?i)independen`), regexp.MustCompile(`(?i)\bproof\b`), regexp.MustCompile(`(?i)two boxes`),
	regexp.MustCompile(`(?i)safe`), regexp.MustCompile(`(?i)pass`), regexp.MustCompile(`(?i)verdict`), regexp.MustCompile(`(?i)accept`),
	regexp.MustCompile(`(?i)count`),
}

// The one code that holds one of these words is the checker's own reason; it
// is the checker's, not new text of this command.
func hvStrip(text string) string {
	return strings.ReplaceAll(text, "runs-not-independent", "")
}

func TestHopVerifyTextHasNoClaimWords(t *testing.T) {
	s := newHvSetup(t)
	if rc, out, _ := s.call(nil, nil); rc != hvExitAdmit || !strings.HasPrefix(out, "ADMIT ") {
		t.Fatalf("the command does not admit the fixture: exit %d, stdout %q", rc, out)
	}
	var all []string
	for _, c := range []struct {
		drop   []string
		change map[string]string
	}{
		{nil, nil}, {[]string{"--run-b", "--record"}, nil}, {[]string{"--run-b"}, nil}, {nil, map[string]string{"--run-a": s.dir + "/absent.json"}},
		{[]string{"--registry"}, nil}, {nil, map[string]string{"--network": "x"}},
	} {
		rc, out, errs := s.call(c.drop, c.change)
		_ = rc
		all = append(all, out, strings.ReplaceAll(errs, s.dir, ""))
	}
	var out, errs bytes.Buffer
	run([]string{"verify", "-h"}, &out, &errs)
	run([]string{"verify"}, &out, &errs)
	all = append(all, out.String(), errs.String())
	joined := hvStrip(strings.Join(all, "\n"))
	if strings.TrimSpace(joined) == "" {
		t.Fatal("the command printed nothing at all")
	}
	for _, w := range hvWords {
		if loc := w.FindStringIndex(joined); loc != nil {
			t.Errorf("the text of the command holds %q", joined[loc[0]:loc[1]])
		}
	}
}
