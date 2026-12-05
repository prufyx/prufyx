// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"io"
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
	// A run file without the identity of its cluster, and one whose image
	// stands on a private address, are refused whole.
	noIdentity := hopRunOn("1.32", hopReady(claim))
	noIdentity.ClusterUID = ""
	privateImage := hopRunOn("1.32", hopReady(claim))
	privateImage.Hops[0].Images = HopImages{From: []HopImage{{Image: "10.0.0.1/pause:3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}}
	for name, broken := range map[string][]byte{"unknown member": unknown, "stage out of the list": stage, "failure out of the list": failure, "v1 draft": draft, "takenAt not RFC 3339": short, "no clusterUID": runFile(t, noIdentity), "image on a private address": runFile(t, privateImage)} {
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
		// Images: a validator of their own, which admits a numeric tag and
		// refuses what is no image reference.
		{"image on a private address", func(h *HopResult) {
			h.Images.From = []HopImage{{Image: "10.0.0.1/pause:3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image on localhost", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "localhost:5000/pause:3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image with a space", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause :3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image with an empty path segment", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io//pause:3.10", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image with a malformed tag", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause:-", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image with a malformed digest", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause@sha256:abc", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image too long", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/" + strings.Repeat("p", MaxImageRef), ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image empty", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "", ImageID: "sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image ID undigested", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "registry.k8s.io/pause:3.10"}}
		}},
		{"image ID with a scheme but no digest", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "docker-pullable://registry.k8s.io/pause:3.10"}}
		}},
		{"image ID without a scheme", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: "registry.k8s.io/pause@sha256:" + strings.Repeat("a", 64)}}
		}},
		{"image ID empty", func(h *HopResult) {
			h.Images.To = []HopImage{{Image: "registry.k8s.io/pause:3.10", ImageID: ""}}
		}},
		// The shape of what is copied without one: ids, versions, targets
		// and definitions are bounded.
		{"id longer than 100 characters", func(h *HopResult) { h.ID = strings.Repeat("a", MaxID+1) }},
		{"chart version with whitespace", func(h *HopResult) { h.FromChart.AppVersion = "1.0.0 " }},
		{"chart version too long", func(h *HopResult) { h.ToChart.Version = strings.Repeat("1", MaxVersion+1) }},
		{"probe target too long", func(h *HopResult) { h.Probes[0].Target = strings.Repeat("t", MaxTarget+1) }},
		{"probe target with a colon", func(h *HopResult) { h.Probes[0].Target = "v1 Service x:y" }},
		{"definition name not a DNS subdomain", func(h *HopResult) {
			h.CRDs.From = []HopCRDRef{{Name: "Gadgets.Example.io", Versions: []string{"v1"}}}
		}},
		{"definition name too long", func(h *HopResult) {
			h.CRDs.From = []HopCRDRef{{Name: strings.Repeat("a.", MaxCRDName/2) + "io", Versions: []string{"v1"}}}
		}},
		{"definition version too long", func(h *HopResult) {
			h.CRDs.To = []HopCRDRef{{Name: "gadgets.example.io", Versions: []string{strings.Repeat("v", MaxCRDVersion+1)}}}
		}},
		{"definition version with a space", func(h *HopResult) {
			h.CRDs.To = []HopCRDRef{{Name: "gadgets.example.io", Versions: []string{"v1 beta"}}}
		}},
	} {
		if err := with(tc.change).validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	sound := with(func(h *HopResult) {
		h.Detail = strings.Repeat("x", MaxDetail)
		h.Error = "the server refused it"
		h.Probes[0].Detail = "dial <redacted>:6443"
		h.ID = strings.Repeat("a", MaxID)
		h.ToChart.Version, h.ToChart.AppVersion = strings.Repeat("1", MaxVersion), "2.0.0+build_1"
		h.Probes[0].Target = "example.io/v1 Gadget " + strings.Repeat("x", MaxTarget-23)
		h.Unready = []UnreadyWorkload{{Workload: "Deployment/example", Container: "c", Reason: "CrashLoopBackOff", ExitCode: 1, Terminations: 3, RestartsAgree: true}}
		h.Images = HopImages{
			From: []HopImage{{Image: "registry.k8s.io/pause:3.10@sha256:" + strings.Repeat("a", 64), ImageID: "sha256:" + strings.Repeat("b", 64)}},
			To:   []HopImage{{Image: "quay.io/jetstack/cert-manager-controller:v1.20.5", ImageID: "docker-pullable://quay.io/jetstack/cert-manager-controller@sha256:" + strings.Repeat("c", 64)}},
		}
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
		{"no clusterUID", func(run *HopRun) { run.ClusterUID = "" }},
		{"clusterUID too long", func(run *HopRun) { run.ClusterUID = strings.Repeat("u", MaxClusterUID+1) }},
		{"clusterUID with a space", func(run *HopRun) { run.ClusterUID = "two identities" }},
		{"clusterUID with a control character", func(run *HopRun) { run.ClusterUID = "uid\x7f" }},
		// The shape of the run: a line is major.minor, the versions are
		// bounded, and a node's roles are control-plane or worker, in order,
		// once each.
		{"line with a patch", func(run *HopRun) { run.Line = "1.32.3" }},
		{"line without a minor", func(run *HopRun) { run.Line = "1" }},
		{"line not a number", func(run *HopRun) { run.Line = "latest" }},
		{"serverVersion with a space", func(run *HopRun) { run.ServerVersion = "v1.32.0 x" }},
		{"serverVersion with a slash", func(run *HopRun) { run.ServerVersion = "v1.32.0/kind" }},
		{"helmVersion too long", func(run *HopRun) { run.HelmVersion = strings.Repeat("v", MaxVersion+1) }},
		{"node with an unknown role", func(run *HopRun) {
			run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane", "master"}}}
		}},
		{"node roles out of order", func(run *HopRun) {
			run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"worker", "control-plane"}}}
		}},
		{"node role twice", func(run *HopRun) {
			run.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane", "control-plane"}}}
		}},
	} {
		run := hopRunOn("1.32", hopReady(claim))
		tc.change(&run)
		if err := run.validate(); err == nil {
			t.Errorf("%s: accepted", tc.name)
		}
	}
	// The bounds themselves are fine: both roles on one node, a helm
	// version with a build suffix, and an id of 100 characters.
	shaped := hopRunOn("1.32", hopReady(claim))
	shaped.Nodes = []HopNode{{Name: "control-plane-0", Roles: []string{"control-plane", "worker"}}, {Name: "worker-0", Roles: []string{"worker"}}}
	shaped.HelmVersion, shaped.ServerVersion = "v3.18.0+gabcdef_1", strings.Repeat("v", MaxVersion)
	if err := shaped.validate(); err != nil {
		t.Errorf("a run of its shape refused: %v", err)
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
// address, a user at a host (a name with an underscore allowed, or a
// bracketed address), a host named as such (after a scheme, or before a
// port; an underscore allowed) and the
// name of a build or gate box, in any case, become <redacted>; a dotted
// object name is kept. A user at a host goes before the scheme. A path of
// one segment is redacted when its slash begins the text or follows a space
// or an opening bracket. A marker that stands in the input is text and
// changes nothing more. The strict reader refuses what redaction would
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
		{"on buildbox and on BUILDBOX", "on <redacted> and on <redacted>"},
		{"certificates.cert-manager.io is kept", "certificates.cert-manager.io is kept"},
		{"at 13:00:00Z", "at 13:00:00Z"},
		{"the pod example-abc in namespace hop", "the pod example-abc in namespace hop"},
		{"run.log and values.yaml", "run.log and values.yaml"},
		{"sha256:1111111111111111", "sha256:1111111111111111"},
		{"and/or either", "and/or either"},
		// A user at a host goes first, and takes a bracketed host.
		{"https://alice@internal.example.com/x", "https://<redacted>/x"},
		{"oci://bob@charts.example.com/a/b", "oci://<redacted><redacted>"},
		{"ssh user@[::1]", "ssh <redacted>"},
		{"ssh user@[2001:db8::1]:22", "ssh <redacted>:22"},
		// The host of a user at a host takes an underscore and a dash, whole.
		{"as admin@my_registry.example.com", "as <redacted>"},
		{"login deploy@build-1.my_registry.example.com", "login <redacted>"},
		{"as deploy@[fd00::1]", "as <redacted>"},
		// An underscore is a character of a host.
		{"https://my_registry.example.com/x", "https://<redacted>/x"},
		{"my_registry.example.com:5000/x", "<redacted>:5000/x"},
		// A path of one segment: at the start, after a space or an opening
		// bracket; not inside a word, and not after a marker.
		{"/root", "<redacted>"},
		{"(see /root)", "(see <redacted>)"},
		{"[warn] /etc/config was read", "[warn] <redacted> was read"},
		{"{\"path\": \"/etc/config\"}", "{\"path\": \"<redacted>\"}"},
		{"a/root stays", "a/root stays"},
		{"https://charts.example.io/x", "https://<redacted>/x"},
		{"was <redacted> already", "was <redacted> already"},
		{"dial <redacted>:6443", "dial <redacted>:6443"},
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

// --redact-box, repeatable, adds the names of build or gate boxes to the
// ones the reader refuses and the writer redacts, in any case, for the one
// evaluation; without it such a text stands. A name that is in no free text
// changes nothing there, and the writer redacts it from the detail of a
// record.
func TestRedactBoxFlag(t *testing.T) {
	if len(redactBoxes) != 0 {
		t.Fatalf("boxes set before the test: %v", redactBoxes)
	}
	defer func() { redactBoxes = []string{} }()
	dir := t.TempDir()
	claim := hopClaim("example.hop", ExpectHopReady, "")
	setEnd(&claim, "from", HopChart{Repository: "https://charts.example.io", Name: "buildbox"}, "1.0.0")
	claims := v4Claims(t, []string{"1.32"}, claim)
	named := hopReady(claim)
	named.Detail = "ran on buildbox and on gatebox"
	out := filepath.Join(dir, "results.json")
	if err := os.MkdirAll(filepath.Join(dir, "case"), 0o700); err != nil {
		t.Fatal(err)
	}
	evaluate := func(hop HopRun, args ...string) int {
		claimsPath, runsDir := writeHopRunFiles(t, filepath.Join(dir, "case"), claims, hop)
		return run(append([]string{"evaluate", "--claims", claimsPath, "--runs", runsDir, "--out", out, "--prufyx", claimsPath, "--log", claimsPath}, args...), io.Discard, os.Stderr)
	}
	// Each run holds the controls as expected, so that the claim is decided.
	withControls := func(h HopResult) HopRun { return hopRunOn("1.32", append(hopControlResults(), h)...) }
	if code := evaluate(withControls(named)); code != 0 {
		t.Fatalf("without the flag: exit %d", code)
	}
	for _, args := range [][]string{
		{"--redact-box", "buildbox"},
		{"--redact-box", "gatebox"},
		{"--redact-box", "buildbox", "--redact-box", "gatebox"},
		{"--redact-box", "BUILDBOX"},
	} {
		if code := evaluate(withControls(named), args...); code != 1 {
			t.Errorf("%v: exit %d", args, code)
		}
		if len(redactBoxes) != 0 {
			t.Errorf("%v: the flag outlived the command: %v", args, redactBoxes)
		}
	}
	// The writer redacts the name from the detail of a record: there it
	// stands as the name of the from chart.
	records := filepath.Join(dir, "records")
	if code := evaluate(withControls(hopReady(claim)), "--records", records, "--redact-box", "buildbox"); code != 0 {
		t.Fatalf("a name in no free text: exit %d", code)
	}
	data, err := os.ReadFile(filepath.Join(records, "example.hop.json"))
	if err != nil {
		t.Fatal(err)
	}
	rec, err := decodeTestRecord(data)
	if err != nil || !strings.HasPrefix(rec.Detail, "<redacted> from 1.0.0 to 2.0.0 under profile default on line 1.32: ready after the upgrade") || rec.From.Chart != "buildbox" {
		t.Errorf("the record of a redacted box: %q, %v", rec.Detail, err)
	}
	// The reader of a record refuses the name too.
	redactBoxes = []string{"buildbox"}
	rec.Detail = "buildbox from 1.0.0"
	if data, err := json.Marshal(rec); err != nil {
		t.Fatal(err)
	} else if _, err := decodeTestRecord(data); err == nil {
		t.Error("the reader admitted a record naming the box")
	}
}
