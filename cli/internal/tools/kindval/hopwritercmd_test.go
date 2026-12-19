// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// hwSetup writes a claims file with one pinned hop, the tool pins file and two
// runs of two clusters that agree, and returns the flags that name them.
type hwSetup struct {
	dir   string
	claim Claim
	args  map[string]string
}

func newHwSetup(t *testing.T) hwSetup {
	t.Helper()
	dir := t.TempDir()
	c := hopClaim("example.hop.1.0.0-to-2.0.0.default", ExpectHopReady, "")
	setEnd(&c, "from", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "1.0.0", SHA256: testDigest("a")}, "1.0.0")
	setEnd(&c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0", SHA256: testDigest("b")}, "2.0.0")
	claims := v4Claims(t, []string{"1.32"}, c)
	s := hwSetup{dir: dir, claim: c, args: map[string]string{
		"--claims": filepath.Join(dir, "claims.json"), "--id": c.ID, "--tooling": filepath.Join(dir, "tooling.json"),
		"--run-a": filepath.Join(dir, "run-a.json"), "--run-b": filepath.Join(dir, "run-b.json"),
		"--runner-a": "runner-one", "--runner-b": "runner-two", "--writer": "writer-one", "--out": filepath.Join(dir, "record.json"),
	}}
	if err := writeJSON(s.args["--claims"], claims); err != nil {
		t.Fatal(err)
	}
	h := hopReady(c)
	h.Images = HopImages{From: []HopImage{{Image: "registry.example.io/example:1.0.0", ImageID: testDigest("c")}}, To: []HopImage{{Image: "registry.example.io/example:2.0.0", ImageID: testDigest("d")}}}
	runA := hopRunOf("cluster-a", "1.32", "2026-12-05T13:00:00Z", h)
	runB := hopRunOf("cluster-b", "1.32", "2026-12-05T13:05:00Z", h)
	for flag, run := range map[string]HopRun{"--run-a": runA, "--run-b": runB} {
		if err := writeJSON(s.args[flag], run); err != nil {
			t.Fatal(err)
		}
	}
	tool := hwToolPins{DependencySetSHA256: strings.Repeat("d", 64), NodeImageDigest: imageDigest(runA.Image), Tooling: hwTooling{
		KindVersion: "v0.30.0", KindSHA256: strings.Repeat("1", 64), HelmVersion: "v3.18.0", HelmSHA256: strings.Repeat("2", 64),
		KubectlVersion: "v1.32.0", KubectlSHA256: strings.Repeat("3", 64), ClusterConfigSHA256: strings.Repeat("9", 64), HarnessSHA256: strings.Repeat("4", 64)}}
	if err := writeJSON(s.args["--tooling"], tool); err != nil {
		t.Fatal(err)
	}
	return s
}

// call runs `kindval record` with the setup's flags, less the dropped ones and
// with the given ones changed.
func (s hwSetup) call(drop []string, change map[string]string) (int, string, string) {
	args := []string{"record"}
	for flag, v := range s.args {
		if w, ok := change[flag]; ok {
			v = w
		}
		skip := false
		for _, d := range drop {
			skip = skip || d == flag
		}
		if !skip {
			args = append(args, flag, v)
		}
	}
	var out, errs bytes.Buffer
	rc := run(args, &out, &errs)
	return rc, out.String(), errs.String()
}

func noWords(t *testing.T, text string) {
	t.Helper()
	for _, w := range []string{"safe", "pass", "count", "verdict", "accept"} {
		if strings.Contains(strings.ToLower(text), w) {
			t.Errorf("output holds %q: %q", w, text)
		}
	}
}

func TestRecordSubcommandWritesForTwoRunners(t *testing.T) {
	s := newHwSetup(t)
	rc, out, errs := s.call(nil, nil)
	if rc != 0 || out != "" || errs != "" {
		t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
	}
	b, err := os.ReadFile(s.args["--out"])
	if err != nil {
		t.Fatal(err)
	}
	var rec hwRecord
	if err := decodeJSON(b, &rec); err != nil {
		t.Fatal(err)
	}
	if again, err := hwSeal(rec); err != nil || !bytes.Equal(again, b) {
		t.Fatalf("the record is not its own sealed form: %v", err)
	}
	if strings.Join(rec.Runners, ",") != "runner-one,runner-two" || rec.Writer != "writer-one" || rec.Pair.ChartFrom != "1.0.0" || rec.Pair.ChartTo != "2.0.0" {
		t.Fatalf("record does not say what the inputs say: %+v", rec)
	}
	if len(rec.Probes) != 1 || rec.Probes[0].ObjectRef != "v1 Service example" {
		t.Fatalf("probes are not the claim's: %+v", rec.Probes)
	}
	st, err := os.Stat(s.args["--out"])
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("record mode: %v %v", st, err)
	}
}

func TestRecordSubcommandHolds(t *testing.T) {
	s := newHwSetup(t)
	rows := []struct {
		name   string
		drop   []string
		change map[string]string
		hold   string
	}{
		{"one run", []string{"--run-b", "--runner-b"}, nil, "second-run-missing"},
		{"equal runner names", nil, map[string]string{"--runner-b": "runner-one"}, "runners-not-distinct"},
		{"runner is the writer", nil, map[string]string{"--writer": "runner-two"}, "runners-not-distinct"},
		{"identical files", nil, map[string]string{"--run-b": s.args["--run-a"]}, "runs-identical"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			rc, out, errs := s.call(row.drop, row.change)
			if rc != 0 || out != "HOLD "+row.hold+"\n" || errs != "" {
				t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
			}
			noWords(t, out)
			if _, err := os.Stat(s.args["--out"]); err == nil {
				t.Fatal("a record was written for a hold")
			}
		})
	}
}

func TestRecordSubcommandBadInput(t *testing.T) {
	s := newHwSetup(t)
	missing := filepath.Join(s.dir, "absent.json")
	rows := []struct {
		name   string
		drop   []string
		change map[string]string
	}{
		{"no run flag", []string{"--run-a"}, nil},
		{"no claims flag", []string{"--claims"}, nil},
		{"no id flag", []string{"--id"}, nil},
		{"no tooling flag", []string{"--tooling"}, nil},
		{"no first runner", []string{"--runner-a"}, nil},
		{"no writer", []string{"--writer"}, nil},
		{"no out", []string{"--out"}, nil},
		{"run file missing", nil, map[string]string{"--run-a": missing}},
		{"claims file missing", nil, map[string]string{"--claims": missing}},
		{"tooling file missing", nil, map[string]string{"--tooling": missing}},
		{"claim id unknown", nil, map[string]string{"--id": "other.claim"}},
		{"a control is no hop of this claim", nil, map[string]string{"--id": "control.addon-hop.ready"}},
		{"second runner without a second run", []string{"--run-b"}, nil},
		{"runner name with a capital", nil, map[string]string{"--runner-a": "Runner"}},
		{"claims file is a run", nil, map[string]string{"--claims": s.args["--run-a"]}},
		{"tooling file is a run", nil, map[string]string{"--tooling": s.args["--run-a"]}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			rc, out, errs := s.call(row.drop, row.change)
			if rc == 0 || out != "" || errs == "" {
				t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
			}
			noWords(t, errs)
			if _, err := os.Stat(s.args["--out"]); err == nil {
				t.Fatal("a record was written for bad input")
			}
		})
	}
	t.Run("unknown flag", func(t *testing.T) {
		if rc := run([]string{"record", "--network"}, &bytes.Buffer{}, &bytes.Buffer{}); rc == 0 {
			t.Fatal("an unknown flag was accepted")
		}
	})
}

// The probe list of the pins is the list the runner reports: the probes of
// the claim in order, then one create-after entry per after-seed.
func TestHopPinsFromClaimsFollowTheRunnerOrder(t *testing.T) {
	c := hopClaim("example.hop.1.0.0-to-2.0.0.default", ExpectHopReady, "")
	setEnd(&c, "from", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "1.0.0", SHA256: testDigest("a")}, "1.0.0")
	setEnd(&c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0", SHA256: testDigest("b")}, "2.0.0")
	seeded(`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"hop-seed"}}`,
		`{"apiVersion":"v1","kind":"ConfigMap","metadata":{"name":"hop-seed-after"},"after":true}`)(&c)
	c.Subject.Probes = []HopProbe{
		{Probe: ProbeWritable, When: WhenFrom, APIVersion: "v1", Kind: "ConfigMap", Name: "hop-seed"},
		{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "example", Namespace: "other"},
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "claims.json")
	if err := writeJSON(path, v4Claims(t, []string{"1.32"}, c)); err != nil {
		t.Fatal(err)
	}
	p, err := hwPinsFromClaims(path, c.ID)
	if err != nil {
		t.Fatal(err)
	}
	want := newHopResult(c).Probes
	if len(p.Probes) != len(want) || len(want) != 3 {
		t.Fatalf("%d pinned probes, runner reports %d", len(p.Probes), len(want))
	}
	hex64 := regexp.MustCompile(`^[0-9a-f]{64}$`)
	ids := map[string]bool{}
	for i, q := range p.Probes {
		if q.Kind != want[i].Kind || q.When != want[i].When || q.ObjectRef != want[i].Target {
			t.Errorf("probe %d: %+v, runner reports %+v", i, q, want[i])
		}
		ids[q.ID] = true
		if !hex64.MatchString(q.DefinitionSHA256) {
			t.Errorf("probe %d definition digest %q", i, q.DefinitionSHA256)
		}
	}
	if len(ids) != 3 || p.Probes[0].ID != "p01-writable-from" || p.ProbeListSHA256 != strings.TrimPrefix(probesDigest(c.Subject), "sha256:") {
		t.Errorf("ids %v, probe list digest %s", ids, p.ProbeListSHA256)
	}
	data, _ := os.ReadFile(path)
	if p.ClaimsSHA256 != hwHexOf(data) || p.ClaimDigest != strings.TrimPrefix(claimDigest(c), "sha256:") {
		t.Errorf("claims digests do not bind the file and the claim")
	}
	// A claim that leaves its charts unpinned gives no pins.
	bare := hopClaim("example.bare", ExpectHopReady, "")
	if err := writeJSON(path, v4Claims(t, []string{"1.32"}, bare)); err != nil {
		t.Fatal(err)
	}
	if _, err := hwPinsFromClaims(path, bare.ID); err == nil {
		t.Fatal("pins were made from a claim that pins no chart")
	}
}

// A record file that was there before is never touched: the command refuses
// to start whatever the inputs are, a hold or bad input or a good pair. Only a
// fresh path is written, whole, with mode 0600, leaving no temporary file.
func TestRecordSubcommandOutFileIsNeverReplaced(t *testing.T) {
	s := newHwSetup(t)
	out := s.args["--out"]
	if err := os.WriteFile(out, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(out, 0o644); err != nil {
		t.Fatal(err)
	}
	unchanged := func(when string) {
		t.Helper()
		b, err := os.ReadFile(out)
		st, serr := os.Stat(out)
		if err != nil || serr != nil || string(b) != "old\n" || st.Mode().Perm() != 0o644 {
			t.Fatalf("%s touched the old record file: %q %v", when, b, err)
		}
	}
	if rc, _, _ := s.call([]string{"--run-b", "--runner-b"}, nil); rc == 0 {
		t.Fatal("the command started with an old file at --out")
	}
	unchanged("a hold")
	if rc, _, _ := s.call(nil, map[string]string{"--run-a": filepath.Join(s.dir, "absent.json")}); rc == 0 {
		t.Fatal("bad input accepted")
	}
	unchanged("bad input")
	if rc, _, _ := s.call(nil, nil); rc == 0 {
		t.Fatal("a good pair replaced an old record file")
	}
	unchanged("a good pair")
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}
	if rc, _, errs := s.call(nil, nil); rc != 0 {
		t.Fatalf("write rc %d: %s", rc, errs)
	}
	st, serr := os.Stat(out)
	if serr != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("the record file is not whole with mode 0600: %v", serr)
	}
	entries, err := os.ReadDir(s.dir)
	if err != nil || len(entries) != 5 {
		t.Fatalf("the directory holds %d entries after the write, want 5 (no temporary file): %v", len(entries), err)
	}
}

// The tooling file is read as strictly as a run file, and each digest and
// version in it is checked: anything else is bad input and writes nothing.
func TestRecordSubcommandToolingFileIsStrict(t *testing.T) {
	d, k := strings.Repeat("d", 64), strings.Repeat("1", 64)
	rows := []struct{ name, old, repl string }{
		{"empty dependency digest", d, ""},
		{"upper case dependency digest", d, strings.ToUpper(d)},
		{"short dependency digest", d, "dd"},
		{"upper case tool digest", k, strings.Repeat("A", 64)},
		{"short harness digest", strings.Repeat("4", 64) + `"`, `44"`},
		{"empty tool version", `"v0.30.0"`, `""`},
		{"empty helm version", `"v3.18.0"`, `""`},
		{"node image not a digest", `"sha256:44`, `"kindest/44`},
		{"member twice", "{\n", `{"dependencySetSha256": "` + d + "\",\n"},
		{"case variant member", `"tooling"`, `"Tooling"`},
		{"unknown member", "{\n", "{\"extra\": 1,\n"},
		{"data after the file", "\n}\n", "\n}\n{}"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHwSetup(t)
			b, err := os.ReadFile(s.args["--tooling"])
			if err != nil || strings.Count(string(b), row.old) < 1 {
				t.Fatalf("%q is not in the tooling file: %v", row.old, err)
			}
			if err := os.WriteFile(s.args["--tooling"], []byte(strings.Replace(string(b), row.old, row.repl, 1)), 0o600); err != nil {
				t.Fatal(err)
			}
			rc, out, errs := s.call(nil, nil)
			if rc == 0 || out != "" || errs == "" {
				t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
			}
			noWords(t, errs)
			if _, err := os.Stat(s.args["--out"]); err == nil {
				t.Fatal("a record was written for a bad tooling file")
			}
		})
	}
}

// A claim with no probe gives no record: a record lists the probes that were
// met, and an empty list says nothing was.
func TestRecordSubcommandZeroProbesIsBadInput(t *testing.T) {
	s := newHwSetup(t)
	c := s.claim
	c.Subject.Probes = nil
	if err := writeJSON(s.args["--claims"], v4Claims(t, []string{"1.32"}, c)); err != nil {
		t.Fatal(err)
	}
	if _, err := hwPinsFromClaims(s.args["--claims"], c.ID); err == nil {
		t.Fatal("pins were made from a claim with no probe")
	}
	rc, out, errs := s.call(nil, nil)
	if rc == 0 || out != "" || errs == "" {
		t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
	}
	if _, err := os.Stat(s.args["--out"]); err == nil {
		t.Fatal("a record was written for a claim with no probe")
	}
}

func TestRecordSubcommandRefusesPositionalArguments(t *testing.T) {
	s := newHwSetup(t)
	args := []string{"record"}
	for flag, v := range s.args {
		args = append(args, flag, v)
	}
	args = append(args, "stray")
	if rc := run(args, &bytes.Buffer{}, &bytes.Buffer{}); rc == 0 {
		t.Fatal("a positional argument was accepted")
	}
	if _, err := os.Stat(s.args["--out"]); err == nil {
		t.Fatal("a record was written")
	}
}

// Two runs whose probe order differs from the claim's, or from each other's,
// are a hold, never a record: the pinned list is the one order.
func TestRecordSubcommandProbeOrderDiffersIsAHold(t *testing.T) {
	c := hopClaim("example.hop.1.0.0-to-2.0.0.default", ExpectHopReady, "")
	setEnd(&c, "from", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "1.0.0", SHA256: testDigest("a")}, "1.0.0")
	setEnd(&c, "to", HopChart{Repository: "https://charts.example.io", Name: "example", Version: "2.0.0", SHA256: testDigest("b")}, "2.0.0")
	c.Subject.Probes = append(c.Subject.Probes, HopProbe{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "other"})
	s := newHwSetup(t)
	dir := t.TempDir()
	claimsPath := filepath.Join(dir, "claims.json")
	if err := writeJSON(claimsPath, v4Claims(t, []string{"1.32"}, c)); err != nil {
		t.Fatal(err)
	}
	h := hopReady(c)
	h.Images = HopImages{From: []HopImage{{Image: "registry.example.io/example:1.0.0", ImageID: testDigest("c")}}, To: []HopImage{{Image: "registry.example.io/example:2.0.0", ImageID: testDigest("d")}}}
	swapped := h
	swapped.Probes = []HopProbeResult{h.Probes[1], h.Probes[0]}
	write := func(name string, run HopRun) string {
		path := filepath.Join(dir, name)
		if err := writeJSON(path, run); err != nil {
			t.Fatal(err)
		}
		return path
	}
	inOrder := write("a.json", hopRunOf("cluster-a", "1.32", "2026-12-05T13:00:00Z", h))
	inOrderToo := write("b.json", hopRunOf("cluster-b", "1.32", "2026-12-05T13:05:00Z", h))
	reordered := write("c.json", hopRunOf("cluster-c", "1.32", "2026-12-05T13:05:00Z", swapped))
	for name, change := range map[string]map[string]string{
		"second run reordered": {"--run-a": inOrder, "--run-b": reordered},
		"both runs reordered":  {"--run-a": reordered, "--run-b": write("d.json", hopRunOf("cluster-d", "1.32", "2026-12-05T13:09:00Z", swapped))},
	} {
		change["--claims"], change["--id"] = claimsPath, c.ID
		rc, out, errs := s.call(nil, change)
		if rc != 0 || out != "HOLD run-differs-from-claims\n" || errs != "" {
			t.Errorf("%s: rc %d, stdout %q, stderr %q", name, rc, out, errs)
		}
	}
	// Control: the same two runs in claim order write a record.
	rc, out, errs := s.call(nil, map[string]string{"--run-a": inOrder, "--run-b": inOrderToo, "--claims": claimsPath, "--id": c.ID})
	if rc != 0 || out != "" || errs != "" {
		t.Errorf("control: rc %d, stdout %q, stderr %q", rc, out, errs)
	}
	var generic map[string]any
	if b, err := os.ReadFile(s.args["--out"]); err != nil || json.Unmarshal(b, &generic) != nil {
		t.Errorf("control wrote no record: %v", err)
	}
}
