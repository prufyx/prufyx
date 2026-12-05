// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRun writes a run file under a runs directory, by a name that says
// nothing: runs are read by their schema.
func writeRun(t *testing.T, dir string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "zzz-run.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// runFile is the bytes a run file has when the tool writes it.
func runFile(t *testing.T, run HopRun) []byte {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(run); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// A hop run is read whatever its file name, bound to the bytes it was read
// from, and refused whole when it breaks its contract: its results would be
// read as evidence. A run of an unknown schema, the v1 draft among them, is
// refused too.
func TestLoadRunsReadsHopRunsBySchema(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	run := hopRunOn("1.32", hopReady(claim))
	data := runFile(t, run)
	dir := t.TempDir()
	writeRun(t, dir, data)
	runs, err := loadRuns(dir)
	if err != nil || len(runs.Hops) != 1 || len(runs.Hops[0].Hops) != 1 || runs.Hops[0].Hops[0].ID != claim.ID || runs.Hops[0].fileDigest != run.RunDigest {
		t.Fatalf("runs %+v, %v", runs.Hops, err)
	}
	unknown := bytes.Replace(data, []byte(`"nodes":`), []byte(`"extra":1,"nodes":`), 1)
	stage := bytes.Replace(data, []byte(`"install": "installed"`), []byte(`"install": "done"`), 1)
	failure := bytes.Replace(data, []byte(`"fromChart":`), []byte(`"failure":"boom","fromChart":`), 1)
	draft := bytes.Replace(data, []byte(HopRunSchema), []byte("prufyx.io/kind-val-hop-run/v1"), 1)
	short := bytes.Replace(data, []byte(`"takenAt": "2026-12-05T13:00:00Z"`), []byte(`"takenAt": "yesterday"`), 1)
	for name, broken := range map[string][]byte{"unknown member": unknown, "stage out of the list": stage, "failure out of the list": failure, "v1 draft": draft, "takenAt not RFC 3339": short} {
		other := t.TempDir()
		writeRun(t, other, broken)
		if _, err := loadRuns(other); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Every member of a hop result is checked as it is read: the closed lists,
// the digests, the rejections, the not-ready entries, and the free text,
// which is bounded and redacted.
func TestHopResultValidation(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	with := func(change func(h *HopResult)) HopRun {
		h := hopReady(claim)
		change(&h)
		return hopRunOn("1.32", h)
	}
	if err := with(func(h *HopResult) { h.Failure = ReasonOOMKilled }).validate(); err != nil {
		t.Fatalf("oom-killed refused: %v", err)
	}
	for _, tc := range []struct {
		// name of the case.
		name string
		// change breaks the result.
		change func(*HopResult)
	}{
		{"failure out of the list", func(h *HopResult) { h.Failure = "boom" }},
		{"stage out of the list", func(h *HopResult) { h.Stages.Upgrade = "done" }},
		{"cleanBefore unknown", func(h *HopResult) { h.CleanBefore = "clean" }},
		{"repositoryCheck unknown", func(h *HopResult) { h.RepositoryCheck = "public-ish" }},
		{"claim digest malformed", func(h *HopResult) { h.ClaimDigest = "sha256:" }},
		{"probe outcome out of list", func(h *HopResult) { h.Probes[0].Outcome = "failed" }},
		{"probe without when", func(h *HopResult) { h.Probes[0].When = "" }},
		{"rejection dishonest", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "Invalid", Object: "", Deterministic: true}}
		}},
		{"rejection without reason", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "", Object: "x"}}
		}},
		{"restarts agree under three", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "c", Terminations: 2, RestartsAgree: true}}
		}},
		{"unready without workload", func(h *HopResult) { h.Unready = []UnreadyWorkload{{Container: "c"}} }},
		{"too many unready", func(h *HopResult) {
			for i := 0; i < MaxUnready+1; i++ {
				h.Unready = append(h.Unready, UnreadyWorkload{Workload: "Deployment/example"})
			}
		}},
		{"detail too long", func(h *HopResult) { h.Detail = strings.Repeat("x", MaxDetail+1) }},
		{"error too long", func(h *HopResult) { h.Error = strings.Repeat("x", MaxFreeText+1) }},
		{"cleanupError too long", func(h *HopResult) { h.CleanupError = strings.Repeat("x", MaxFreeText+1) }},
		{"probe detail too long", func(h *HopResult) { h.Probes[0].Detail = strings.Repeat("x", MaxFreeText+1) }},
		{"unready message too long", func(h *HopResult) {
			h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Message: strings.Repeat("x", MaxFreeText+1)}}
		}},
		{"rejection object too long", func(h *HopResult) {
			h.Rejections = []HopRejection{{Stage: "upgrade", Reason: "Failed", Object: strings.Repeat("x", MaxFreeText+1)}}
		}},
		{"seed message too long", func(h *HopResult) {
			h.SeedObjects = []SeedObjectResult{{API: "v1 ConfigMap", Name: "x", Outcome: "created", Message: strings.Repeat("x", MaxFreeText+1)}}
		}},
		{"detail with a path", func(h *HopResult) { h.Detail = "open /home/someone/kc failed" }},
		{"error with an address", func(h *HopResult) { h.Error = "dial 10.0.0.5:6443: refused" }},
		{"error with a user at a host", func(h *HopResult) { h.Error = "ssh pivot@build.internal" }},
		{"error with a scheme host", func(h *HopResult) { h.Error = "Get https://charts.example.io/x" }},
	} {
		if err := with(tc.change).validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	sound := with(func(h *HopResult) {
		h.Detail = strings.Repeat("x", MaxDetail)
		h.Error = "the server refused it"
		h.Probes[0].Detail = "dial <redacted>:6443"
		h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "c", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true}}
	})
	if err := sound.validate(); err != nil {
		t.Errorf("bounded, redacted text refused: %v", err)
	}
	// The run itself.
	for _, tc := range []struct {
		// name of the case.
		name string
		// change breaks the run.
		change func(*HopRun)
	}{
		{"no architecture", func(run *HopRun) { run.Architecture = "" }},
		{"no runtime", func(run *HopRun) { run.ContainerRuntimeVersion = "" }},
		{"config digest malformed", func(run *HopRun) { run.ClusterConfigDigest = "" }},
		{"run digest malformed", func(run *HopRun) { run.RunDigest = "sha256:x" }},
		{"no nodes", func(run *HopRun) { run.Nodes = nil }},
		{"node with a host name", func(run *HopRun) {
			run.Nodes = []HopNode{{Name: "kindval-control-plane", Roles: []string{"control-plane"}}}
		}},
		{"node against its role", func(run *HopRun) { run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"worker"}}} }},
		{"nodes out of order", func(run *HopRun) {
			run.Nodes = []HopNode{{Name: "worker-0", Roles: []string{"worker"}}, {Name: "control-plane-0", Roles: []string{"control-plane"}}}
		}},
		{"takenAt not RFC 3339", func(run *HopRun) { run.TakenAt = "2026-12-05" }},
	} {
		run := hopRunOn("1.32", hopReady(claim))
		tc.change(&run)
		if err := run.validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
}

// The digests of a run are the ones the evaluation recomputes: a sealed run
// written to a file and read back agrees with itself, and a byte changed
// after sealing does not.
func TestRunDigestIsRecomputed(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	run := hopRunOn("1.32", hopReady(claim))
	if computedRunDigest(run) != run.RunDigest {
		t.Fatalf("in memory %s, sealed %s", computedRunDigest(run), run.RunDigest)
	}
	dir := t.TempDir()
	writeRun(t, dir, runFile(t, run))
	runs, err := loadRuns(dir)
	if err != nil || runs.Hops[0].RunDigest != run.RunDigest || computedRunDigest(runs.Hops[0]) != run.RunDigest {
		t.Fatalf("read back %+v, %v", runs.Hops, err)
	}
	edited := bytes.Replace(runFile(t, run), []byte(`"helmVersion": "v3.18.0"`), []byte(`"helmVersion": "v3.19.0"`), 1)
	other := t.TempDir()
	writeRun(t, other, edited)
	runs, err = loadRuns(other)
	if err != nil || computedRunDigest(runs.Hops[0]) == run.RunDigest {
		t.Fatalf("an edited file keeps the digest: %+v, %v", runs.Hops, err)
	}
}

// Two results of one claim are two results, each with its own run; the
// observation digest leaves out what two runs of one failure need not share.
func TestHopResultsKeepEveryRun(t *testing.T) {
	claim := hopClaim("example.hop", ExpectHopReady, "")
	first := hopRunOnAt("1.32", "2026-12-05T13:00:00Z", hopReady(claim))
	second := hopRunOnAt("1.32", "2026-12-05T13:30:00Z", hopReady(claim))
	byLine := hopResults(Runs{Hops: []HopRun{first, second}})
	if len(byLine["1.32"][claim.ID]) != 2 || len(hopLines(byLine)) != 1 {
		t.Fatalf("results by line %+v", byLine)
	}
	if flat := flatHops(byLine); len(flat[claim.ID]) != 2 || flat[claim.ID][1].run.TakenAt != second.TakenAt {
		t.Fatalf("flat results %+v", flat[claim.ID])
	}
	if first.RunDigest == second.RunDigest {
		t.Fatal("two runs taken at different times have one digest")
	}
	// The observation digest covers what was observed, not when, which pod
	// or what was said.
	a, b := hopReady(claim), hopReady(claim)
	a.Stages.After, a.Detail, a.Unready = StageNotReady, "slow", []UnreadyWorkload{{Workload: "Deployment/example", Container: "c", Reason: "Slow", ExitCode: 1, Terminations: 2, Message: "pod-abc"}}
	b.Stages.After, b.Detail, b.Unready = StageNotReady, "slower", []UnreadyWorkload{{Workload: "Deployment/example", Container: "c", Reason: "Slow", ExitCode: 1, Terminations: 2, Message: "pod-xyz", RestartsAgree: false}}
	if observationDigest(a) != observationDigest(b) {
		t.Error("two runs of one failure do not agree")
	}
	b.Unready[0].Terminations = 3
	b.Unready[0].RestartsAgree = true
	if observationDigest(a) == observationDigest(b) {
		t.Error("the terminations are not in the observation digest")
	}
	c := hopReady(claim)
	c.Probes[0].Detail = "late"
	if observationDigest(c) != observationDigest(hopReady(claim)) {
		t.Error("a probe detail is in the observation digest")
	}
	c.Probes[0].Outcome = ProbeUnmet
	if observationDigest(c) == observationDigest(hopReady(claim)) {
		t.Error("a probe outcome is not in the observation digest")
	}
}

// Free text is redacted by one function: an absolute path, an IPv4 or IPv6
// address, a user at a host, a host named as such (after a scheme, or
// before a port) and the name of a build or gate box become <redacted>; a
// dotted object name is kept. The strict reader refuses what it would
// still change.
func TestRedaction(t *testing.T) {
	redactBoxes = []string{"buildbox"}
	defer func() { redactBoxes = []string{} }()
	for _, tc := range []struct {
		// raw is the text; want its redacted form.
		raw, want string
	}{
		{"open /home/someone/kc failed", "open <redacted> failed"},
		{"written to /tmp/x/", "written to <redacted>/"},
		{"dial 10.0.0.5:6443: refused", "dial <redacted>:6443: refused"},
		{"at 2001:db8::1 port", "at <redacted> port"},
		{"at 2001:0db8:0000:0000:0000:0000:0000:0001", "at <redacted>"},
		{"as admin@registry.example.com", "as <redacted>"},
		{"from https://charts.example.io/x", "from https://<redacted>/x"},
		{"oci://ghcr.io/prufyx/charts", "oci://<redacted><redacted>"},
		{"registry.example.io:5000/x", "<redacted>:5000/x"},
		{"on buildbox and on BUILDBOX", "on <redacted> and on BUILDBOX"},
		{"certificates.cert-manager.io is kept", "certificates.cert-manager.io is kept"},
		{"at 13:00:00Z", "at 13:00:00Z"},
		{"the pod example-abc in namespace hop", "the pod example-abc in namespace hop"},
		{"run.log and values.yaml", "run.log and values.yaml"},
		{"sha256:1111111111111111", "sha256:1111111111111111"},
		{"and/or either", "and/or either"},
	} {
		if got := redactFreeText(tc.raw); got != tc.want {
			t.Errorf("%q: %q, want %q", tc.raw, got, tc.want)
		}
		if got := holdsRedactable(tc.raw); got != (tc.want != tc.raw) {
			t.Errorf("%q: holdsRedactable %v", tc.raw, got)
		}
	}
	// A run's free text is redacted before it is written, and nothing else
	// of the run is touched.
	claim := hopClaim("example.hop", ExpectHopReady, "")
	h := hopReady(claim)
	h.Detail, h.Error = "kubeconfig /home/someone/kc", "dial 10.0.0.5:6443"
	h.Probes[0].Detail = "Get https://charts.example.io/x"
	run := hopRunOn("1.32", h)
	redactRun(&run)
	got := run.Hops[0]
	if got.Detail != "kubeconfig <redacted>" || got.Error != "dial <redacted>:6443" || got.Probes[0].Detail != "Get https://<redacted>/x" || got.Probes[0].Target != "v1 Service example" || got.FromChart.Repository != "https://charts.example.io" {
		t.Fatalf("redacted run %+v", got)
	}
	if err := run.validate(); err != nil {
		t.Errorf("a redacted run is refused: %v", err)
	}
}
