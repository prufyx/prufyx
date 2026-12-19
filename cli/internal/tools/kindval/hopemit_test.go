// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Tests of the writer's new rules (`kindval record`): it creates --out only by
// a successful emit and never replaces anything (condition 9), and the five
// cases the checker refuses are printed with the checker's reason and are not
// called HOLD (condition 10). They drive the writer through run().

func (s *hvSetup) out() string { return filepath.Join(s.dir, "out.json") }

// emit runs `kindval record` over the setup's files, less the dropped flags and
// with the given ones changed.
func (s *hvSetup) emit(drop []string, change map[string]string) (int, string, string) {
	flags := map[string]string{"--claims": s.flags["--claims"], "--id": s.flags["--id"], "--tooling": s.flags["--tooling"],
		"--run-a": s.flags["--run-a"], "--run-b": s.flags["--run-b"], "--runner-a": "runner-one", "--runner-b": "runner-two",
		"--writer": "writer-one", "--out": s.out()}
	args := []string{"record"}
	for flag, v := range flags {
		if w, ok := change[flag]; ok {
			v = w
		}
		if !slices.Contains(drop, flag) {
			args = append(args, flag, v)
		}
	}
	var out, errs bytes.Buffer
	rc := run(args, &out, &errs)
	return rc, out.String(), errs.String()
}

// ---- 9: --out is created by a successful emit and never replaced ----

func TestRecordCreatesOutOnlyByEmitting(t *testing.T) {
	s := newHvSetup(t)
	rc, out, errs := s.emit(nil, nil)
	if rc != 0 || out != "" || errs != "" {
		t.Fatalf("rc %d, stdout %q, stderr %q", rc, out, errs)
	}
	got, err := os.ReadFile(s.out())
	if err != nil || !bytes.Equal(got, s.record) {
		t.Fatalf("the written record is not the fixture record: %v", err)
	}
	if st, err := os.Stat(s.out()); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st, err)
	}
	names := []string{}
	ents, _ := os.ReadDir(s.dir)
	for _, e := range ents {
		names = append(names, e.Name())
	}
	for _, n := range names {
		if strings.HasPrefix(n, ".record-") {
			t.Fatalf("a temporary file is left: %v", names)
		}
	}
}

func TestRecordNeverReplacesAnExistingOut(t *testing.T) {
	for name, content := range map[string][]byte{"another file": []byte("old\n"), "an empty file": nil} {
		t.Run(name, func(t *testing.T) {
			s := newHvSetup(t)
			if err := os.WriteFile(s.out(), content, 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(s.out(), 0o644); err != nil {
				t.Fatal(err)
			}
			before := hvSnap(t, s.dir)
			rc, out, errs := s.emit(nil, nil)
			if rc == 0 || out != "" || errs == "" {
				t.Fatalf("rc %d, stdout %q, stderr %q; want a refusal to start", rc, out, errs)
			}
			noWords(t, errs)
			if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
				t.Fatal("the command created, changed or removed a file")
			}
			if st, err := os.Stat(s.out()); err != nil || st.Mode().Perm() != 0o644 {
				t.Fatalf("the old file's mode changed: %v %v", st, err)
			}
		})
	}
}

func TestRecordSecondEmitNeverReplaces(t *testing.T) {
	s := newHvSetup(t)
	if rc, _, errs := s.emit(nil, nil); rc != 0 {
		t.Fatalf("first emit rc %d: %s", rc, errs)
	}
	before := hvSnap(t, s.dir)
	if rc, out, _ := s.emit(nil, nil); rc == 0 || out != "" {
		t.Fatalf("second emit rc %d, stdout %q", rc, out)
	}
	if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatal("the second emit changed a file")
	}
}

// A hold writes nothing and removes nothing, with or without an old file.
func TestRecordHoldTouchesNothing(t *testing.T) {
	s := newHvSetup(t)
	before := hvSnap(t, s.dir)
	rc, out, _ := s.emit([]string{"--run-b", "--runner-b"}, nil)
	if rc != 0 || out != "HOLD second-run-missing\n" || !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatalf("rc %d, stdout %q, or a file changed", rc, out)
	}
	if err := os.WriteFile(s.out(), []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before = hvSnap(t, s.dir)
	s.emit([]string{"--run-b", "--runner-b"}, nil)
	if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatal("a hold with an old file at --out changed a file")
	}
}

// L2 of the earlier review: --out equal to an input is never written.
func TestRecordOutEqualToAnInputIsRefused(t *testing.T) {
	for _, flag := range []string{"--claims", "--tooling", "--run-a", "--run-b"} {
		t.Run(flag, func(t *testing.T) {
			s := newHvSetup(t)
			before := hvSnap(t, s.dir)
			rc, out, errs := s.emit(nil, map[string]string{"--out": s.flags[flag]})
			if rc == 0 || out != "" || errs == "" || !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
				t.Fatalf("rc %d, stdout %q, stderr %q, or an input changed", rc, out, errs)
			}
		})
	}
	t.Run("the same file by another name", func(t *testing.T) {
		s := newHvSetup(t)
		alias := filepath.Join(s.dir, "alias.json")
		if err := os.Link(s.flags["--run-a"], alias); err != nil {
			t.Fatal(err)
		}
		before := hvSnap(t, s.dir)
		rc, _, _ := s.emit(nil, map[string]string{"--out": alias})
		if rc == 0 || !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
			t.Fatalf("rc %d, or an input changed", rc)
		}
	})
}

// A link at --out is something that exists: the command does not start, and
// does not write through the link.
func TestRecordOutThatIsALinkIsRefused(t *testing.T) {
	s := newHvSetup(t)
	target := filepath.Join(s.dir, "target.json")
	if err := os.Symlink(target, s.out()); err != nil {
		t.Fatal(err)
	}
	before := hvSnap(t, s.dir)
	if rc, out, _ := s.emit(nil, nil); rc == 0 || out != "" || !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
		t.Fatalf("rc %d, stdout %q, or a file changed", rc, out)
	}
	if _, err := os.Lstat(target); err == nil {
		t.Fatal("the command wrote through a link")
	}
}

// ---- 10: the five cases the checker refuses are not HOLD ----

func TestRecordPrintsTheCheckersReasonForTheFiveRefusedCases(t *testing.T) {
	probeOrder := func(c *Claim) {
		c.Subject.Probes = append(c.Subject.Probes, HopProbe{Probe: ProbeReadable, APIVersion: "v1", Kind: "Service", Name: "other"})
	}
	rows := []struct {
		name, want string
		mod        func(*Claim)
		edit       func(t *testing.T, s *hvSetup) map[string]string
	}{
		{"equal runner names", "runs-not-independent", nil, func(t *testing.T, s *hvSetup) map[string]string {
			return map[string]string{"--runner-b": "runner-one"}
		}},
		{"runner is the writer", "runs-not-independent", nil, func(t *testing.T, s *hvSetup) map[string]string {
			return map[string]string{"--writer": "runner-two"}
		}},
		{"identical run files", "runs-not-independent", nil, func(t *testing.T, s *hvSetup) map[string]string {
			return map[string]string{"--run-b": s.flags["--run-a"]}
		}},
		{"same cluster", "runs-not-independent", nil, func(t *testing.T, s *hvSetup) map[string]string {
			var a HopRun
			if err := decodeJSON(s.runA, &a); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(s.dir, "run-c.json")
			if err := os.WriteFile(p, hwMutate(t, s.runB, func(r *HopRun, h *HopResult) { r.ClusterUID = a.ClusterUID }), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"--run-b": p}
		}},
		{"run differs from the pins", "run-differs-from-pins", nil, func(t *testing.T, s *hvSetup) map[string]string {
			p := filepath.Join(s.dir, "run-c.json")
			if err := os.WriteFile(p, hwMutate(t, s.runB, func(r *HopRun, h *HopResult) { h.ValuesDigest = testDigest("e") }), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"--run-b": p}
		}},
		{"probe order differs", "probe-list-differs", probeOrder, func(t *testing.T, s *hvSetup) map[string]string {
			p := filepath.Join(s.dir, "run-c.json")
			swap := func(r *HopRun, h *HopResult) { h.Probes[0], h.Probes[1] = h.Probes[1], h.Probes[0] }
			if err := os.WriteFile(p, hwMutate(t, s.runB, swap), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"--run-b": p}
		}},
		{"first run probe order, second run values: the first run's reason", "probe-list-differs", probeOrder, func(t *testing.T, s *hvSetup) map[string]string {
			pa, pb := filepath.Join(s.dir, "run-c.json"), filepath.Join(s.dir, "run-d.json")
			swap := func(r *HopRun, h *HopResult) { h.Probes[0], h.Probes[1] = h.Probes[1], h.Probes[0] }
			values := func(r *HopRun, h *HopResult) { h.ValuesDigest = testDigest("e") }
			if err := os.WriteFile(pa, hwMutate(t, s.runA, swap), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pb, hwMutate(t, s.runB, values), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"--run-a": pa, "--run-b": pb}
		}},
		{"image ids that are no digest ids", "bad-run", nil, func(t *testing.T, s *hvSetup) map[string]string {
			pa, pb := filepath.Join(s.dir, "run-c.json"), filepath.Join(s.dir, "run-d.json")
			none := func(r *HopRun, h *HopResult) { h.Images.To = []HopImage{} }
			if err := os.WriteFile(pa, hwMutate(t, s.runA, none), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(pb, hwMutate(t, s.runB, none), 0o600); err != nil {
				t.Fatal(err)
			}
			return map[string]string{"--run-a": pa, "--run-b": pb}
		}},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			var mods []func(*Claim)
			if row.mod != nil {
				mods = append(mods, row.mod)
			}
			s := newHvSetup(t, mods...)
			change := row.edit(t, s)
			before := hvSnap(t, s.dir)
			rc, out, _ := s.emit(nil, change)
			if rc == 0 || out != "REFUSE "+row.want+"\n" {
				t.Fatalf("rc %d, stdout %q; want a non-zero exit and %q", rc, out, "REFUSE "+row.want+"\n")
			}
			if strings.Contains(strings.ToUpper(out), "HOLD") {
				t.Fatal("a case the checker refuses is called a hold")
			}
			if !reflect.DeepEqual(before, hvSnap(t, s.dir)) {
				t.Fatal("a record was written for a refused case")
			}
		})
	}
}

// The writer's own holds stay holds: they are the checker's holds too.
func TestRecordHoldsThatTheCheckerHoldsStayHolds(t *testing.T) {
	rows := []struct {
		name, hold string
		edit       func(t *testing.T, s *hvSetup) []string
	}{
		{"upgrade skipped", "upgrade-skipped", func(t *testing.T, s *hvSetup) []string {
			s.mutateRun("--run-a", func(r *HopRun, h *HopResult) { h.Stages.Upgrade = StageSkipped })
			return nil
		}},
		{"readiness not reached", "readiness-not-reached", func(t *testing.T, s *hvSetup) []string {
			s.mutateRun("--run-b", func(r *HopRun, h *HopResult) { h.Stages.Ready = StageNotReady })
			return nil
		}},
		{"runs disagree", "run-disagreement", func(t *testing.T, s *hvSetup) []string {
			s.mutateRun("--run-b", func(r *HopRun, h *HopResult) { h.Images.To[0].ImageID = testDigest("9") })
			return nil
		}},
		{"second run missing", "second-run-missing", func(t *testing.T, s *hvSetup) []string { return []string{"--run-b", "--runner-b"} }},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			s := newHvSetup(t)
			drop := row.edit(t, s)
			rc, out, _ := s.emit(drop, nil)
			if rc != 0 || out != "HOLD "+row.hold+"\n" {
				t.Fatalf("rc %d, stdout %q", rc, out)
			}
			if _, err := os.Stat(s.out()); err == nil {
				t.Fatal("a record was written for a hold")
			}
		})
	}
}
