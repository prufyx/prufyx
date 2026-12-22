// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// Tests of the rules the production wiring relies on: what the build pin covers,
// how strictly the audit log is read, when the log is opened and checked, the
// order of the pause and key checks, the key directory separation and the
// canonical encoding of the draft.

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"
)

const helperDir = "cli/internal/maintainer/botsigner/"

// The pinned list holds every non-test source file of the package and of the
// command: a helper built before a fix in any of them must not keep signing.
func TestPinnedBlobsCoverEveryHelperSource(t *testing.T) {
	have := map[string]int{}
	for _, p := range PinnedGateBlobs {
		have[p]++
	}
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range ents {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		n++
		if have[helperDir+name] != 1 {
			t.Errorf("source file %s must be pinned exactly once (listed %d times)", name, have[helperDir+name])
		}
	}
	if have["cli/cmd/prufyx-bot-signer/main.go"] != 1 {
		t.Error("the command's main.go must be pinned exactly once")
	}
	strict, err := filepath.Glob(filepath.Join("..", "..", "strictjson", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	m := 0
	for _, p := range strict {
		if name := filepath.Base(p); !strings.HasSuffix(name, "_test.go") {
			m++
			if have["cli/internal/strictjson/"+name] != 1 {
				t.Errorf("source file %s of strictjson must be pinned exactly once", name)
			}
		}
	}
	if m == 0 {
		t.Error("no source file of strictjson was found")
	}
	if want := 6 + n + m + 1; len(PinnedGateBlobs) != want {
		t.Errorf("%d pinned paths, want %d (six gate files, %d helper files, %d of strictjson, main.go)", len(PinnedGateBlobs), want, n, m)
	}
	for _, p := range PinnedGateBlobs {
		if _, err := os.Stat(filepath.Join("..", "..", "..", "..", filepath.FromSlash(p))); err != nil {
			t.Errorf("pinned path %s does not exist in the tree: %v", p, err)
		}
	}
	sorted := append([]string(nil), PinnedGateBlobs...)
	sort.Strings(sorted)
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			t.Errorf("%s is listed twice", sorted[i])
		}
	}
}

// A stale helper (one gate-side blob equal, one helper-side blob different) is
// refused through the same single comparison.
func TestPinnedHelperBlobDifferenceRefusesTheBuild(t *testing.T) {
	o := newOfx(t)
	o.git.eq = false
	o.refuse("a helper blob differs", o.request(nil), ExitPolicy, LineBuild)
	got := o.git.blobCalls[0]
	if len(got) != len(PinnedGateBlobs) || got[len(got)-1] != "cli/cmd/prufyx-bot-signer/main.go" {
		t.Fatalf("the comparison did not cover the helper files: %v", got)
	}
}

// ---- audit log: every member present, typed and known ----

func TestOnboardingAuditLineMembersAreStrict(t *testing.T) {
	at := testNow.Add(-time.Hour).Format(tsLayout)
	line := func(kind, result, batch, projects string) string {
		return fmt.Sprintf(`{"time":%q,"kind":%s,"result":%s,"batchId":%s,"projects":%s}`, at, kind, result, batch, projects)
	}
	const ok1, ok2, ok3, ok4 = `"onboarding"`, `"signed"`, `"ob-20261201-1"`, `3`
	cases := []struct{ name, line string }{
		{"null kind", line(`null`, ok2, ok3, ok4)},
		{"null result", line(ok1, `null`, ok3, ok4)},
		{"null batch id", line(ok1, ok2, `null`, ok4)},
		{"null projects", line(ok1, ok2, ok3, `null`)},
		{"unknown kind", line(`"Onboarding"`, ok2, ok3, ok4)},
		{"empty kind", line(`""`, ok2, ok3, ok4)},
		{"unknown result", line(ok1, `"Signed"`, ok3, ok4)},
		{"empty result", line(ok1, `""`, ok3, ok4)},
		{"signed with 0", line(ok1, ok2, ok3, `0`)},
		{"result failed", line(ok1, `"failed"`, ok3, ok4)},
		{"batch id of no shape", line(ok1, ok2, `"x"`, ok4)},
		{"missing result", fmt.Sprintf(`{"time":%q,"kind":"onboarding","batchId":"ob-20261201-1","projects":3}`, at)},
		{"missing projects", fmt.Sprintf(`{"time":%q,"kind":"onboarding","result":"signed","batchId":"ob-20261201-1"}`, at)},
		{"null time", `{"time":null,"kind":"onboarding","result":"signed","batchId":"ob-20261201-1","projects":3}`},
	}
	for _, c := range cases {
		o := newOfx(t)
		o.seedAudit(c.line)
		o.refuse(c.name, o.request(nil), ExitInternal, LineAudit)
		if len(o.git.fetches) != 0 {
			t.Fatalf("%s: git was reached", c.name)
		}
	}
	// A refused line of the kind is counted for the reused id only.
	o := newOfx(t)
	o.seedAudit(line(ok1, `"refused"`, ok3, `0`))
	o.mustSign("a refused line with 0 projects", o.request(nil))
	// A line of an approval kind needs no result or batch id, but a known kind.
	o = newOfx(t)
	o.seedAudit(fmt.Sprintf(`{"time":%q,"kind":"rule","head":"x"}`, at))
	o.mustSign("an approval line", o.request(nil))
	o = newOfx(t)
	o.seedAudit(fmt.Sprintf(`{"time":%q,"kind":"null","head":"x"}`, at), fmt.Sprintf(`{"time":%q,"kind":null}`, at))
	o.refuse("an approval line with a null kind", o.request(nil), ExitInternal, LineAudit)
}

// ---- audit log: never created, same file at the end ----

func TestOnboardingAuditLogIsNeverCreated(t *testing.T) {
	o := newOfx(t)
	o.git.onFetch = func() { os.Remove(o.ocfg.AuditLog) }
	if res := o.run(o.request(nil)); res.Code != ExitInternal || res.Line != LineAudit || len(res.Out) != 0 || o.sup.calls != 0 {
		t.Fatalf("the log disappears after it was counted: code %d line %q calls %d", res.Code, res.Line, o.sup.calls)
	}
	if _, err := os.Lstat(o.ocfg.AuditLog); !os.IsNotExist(err) {
		t.Fatal("a missing audit log was created")
	}
	o = newOfx(t)
	os.Remove(o.ocfg.AuditLog)
	o.refuse("no log at the start", o.request(nil), ExitInternal, LineAudit)
	if _, err := os.Lstat(o.ocfg.AuditLog); !os.IsNotExist(err) {
		t.Fatal("a missing audit log was created at the start")
	}
}

// The log counted is the log appended to.
func TestOnboardingAuditLogReplacedAfterCountingIsRefused(t *testing.T) {
	replace := func(o *ofx) {
		old := o.ocfg.AuditLog + ".old"
		if err := os.Rename(o.ocfg.AuditLog, old); err != nil {
			o.t.Fatal(err)
		}
		o.write("audit.log", "", 0o600)
	}
	o := newOfx(t)
	o.git.onFetch = func() { replace(o) }
	if res := o.run(o.request(nil)); res.Code != ExitInternal || res.Line != LineAudit || len(res.Out) != 0 || o.sup.calls != 0 {
		t.Fatalf("replaced before the supervisor: code %d line %q out %d calls %d", res.Code, res.Line, len(res.Out), o.sup.calls)
	}
	o = newOfx(t)
	o.deps.Sup = hookSup{o.sup, func() { replace(o) }}
	res := o.run(o.request(nil))
	if res.Code != ExitInternal || res.Line != LineAudit || len(res.Out) != 0 {
		t.Fatalf("replaced during the supervisor: code %d line %q out %d", res.Code, res.Line, len(res.Out))
	}
	// A link in place of the file is not the file either.
	o = newOfx(t)
	o.deps.Sup = hookSup{o.sup, func() {
		os.Rename(o.ocfg.AuditLog, o.ocfg.AuditLog+".old")
		os.Symlink(o.ocfg.AuditLog+".old", o.ocfg.AuditLog)
	}}
	if res := o.run(o.request(nil)); res.Code != ExitInternal || res.Line != LineAudit || len(res.Out) != 0 {
		t.Fatalf("link in place of the log: code %d line %q", res.Code, res.Line)
	}
	// The unchanged log signs.
	o = newOfx(t)
	o.mustSign("unchanged log", o.request(nil))
}

type hookSup struct {
	*fakeSup
	on func()
}

func (h hookSup) Run(in SupervisorInput) ([]byte, error) {
	h.on()
	return h.fakeSup.Run(in)
}

// The line says what was signed: the digest of the batch file that was released.
func TestOnboardingAuditLineNamesTheOutput(t *testing.T) {
	o := newOfx(t)
	res := o.mustSign("signed", o.request(nil))
	lines := strings.Split(strings.TrimSuffix(string(o.auditBytes()), "\n"), "\n")
	var m map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &m); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(res.Out)
	if m["outputDigest"] != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("outputDigest %v is not the digest of the released bytes", m["outputDigest"])
	}
}

// ---- order: the pause is read before the key is opened ----

func TestOnboardingPausedKindDoesNotOpenTheKey(t *testing.T) {
	o := newOfx(t)
	o.write("pause", "onboarding\n", 0o600)
	// A key directory that cannot load would answer refused: key if it were read first.
	if err := os.Remove(filepath.Join(o.ocfg.OnboardingKeyDir, "bot")); err != nil {
		t.Fatal(err)
	}
	o.refuse("paused with a broken key", o.request(nil), ExitPolicy, LinePaused)
	o = newOfx(t)
	o.write("pause", "not-a-kind\n", 0o600)
	os.Remove(filepath.Join(o.ocfg.OnboardingKeyDir, "bot"))
	o.refuse("a garbage pause list with a broken key", o.request(nil), ExitPolicy, LinePaused)
}

// ---- the three key directories are different, absolute and clean ----

func TestOnboardingKeyDirectoriesAreSeparate(t *testing.T) {
	good := func(o *ofx) {
		if o.ocfg.GatePathsKeyDir == "" {
			t.Fatal("the fixture must configure the gate paths key directory")
		}
	}
	for name, mut := range map[string]func(*ofx){
		"gate paths dir is the onboarding dir": func(o *ofx) { o.ocfg.GatePathsKeyDir = o.ocfg.OnboardingKeyDir },
		"approval dir is the onboarding dir":   func(o *ofx) { o.ocfg.ApprovalKeyDir = o.ocfg.OnboardingKeyDir },
		"approval dir is the gate paths dir":   func(o *ofx) { o.ocfg.ApprovalKeyDir = o.ocfg.GatePathsKeyDir },
		"approval dir empty":                   func(o *ofx) { o.ocfg.ApprovalKeyDir = "" },
		"gate paths dir empty":                 func(o *ofx) { o.ocfg.GatePathsKeyDir = "" },
		"approval dir unclean":                 func(o *ofx) { o.ocfg.ApprovalKeyDir += "/" },
		"gate paths dir relative":              func(o *ofx) { o.ocfg.GatePathsKeyDir = "gatepaths" },
		"onboarding dir unclean":               func(o *ofx) { o.ocfg.OnboardingKeyDir = o.ocfg.OnboardingKeyDir + "/./" },
		"onboarding dir relative":              func(o *ofx) { o.ocfg.OnboardingKeyDir = "onboarding" },
	} {
		o := newOfx(t)
		good(o)
		mut(o)
		o.refuse(name, o.request(nil), ExitPolicy, LineKey)
		if len(o.git.fetches) != 0 {
			t.Fatalf("%s: git was reached", name)
		}
	}
	o := newOfx(t)
	good(o)
	o.mustSign("three different directories", o.request(nil))
}

// ---- the draft has one encoding ----

func TestOnboardingDraftEncodingIsCanonical(t *testing.T) {
	o := newOfx(t)
	enc := base64.StdEncoding.EncodeToString(o.draft)
	withBreaks := enc[:40] + "\n" + enc[40:]
	withCR := enc[:40] + "\r\n" + enc[40:]
	for name, v := range map[string]string{"line break": withBreaks, "carriage return": withCR, "trailing line break": enc + "\n"} {
		if _, err := ParseOnboardingRequest(o.request(func(r *OnboardingRequest) { r.Draft = v })); err == nil {
			t.Errorf("%s: the parser accepted a second encoding of the draft", name)
		}
		o.refuse(name, o.request(func(r *OnboardingRequest) { r.Draft = v }), ExitPolicy, LineRequest)
	}
	o.mustSign("canonical encoding", o.request(nil))
}
