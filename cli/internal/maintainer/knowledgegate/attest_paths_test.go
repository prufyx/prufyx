// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// A target file that attests decides which release lines may be attested
// later, and those lines arrive by re-derivation with no approval. Such a
// change is therefore a gate change. Every key here is generated for the test.

func attestTargetPath(slug string) string {
	return DefaultLayout().Onboarding.TargetsDir + "/target-" + slug + ".json"
}

// attestTarget is a loadable target of slug; extra is added inside "target".
func attestTarget(slug, extra string) string {
	name := strings.ReplaceAll(slug, "-", "_")
	return fmt.Sprintf(`{"schema": "prufyx.io/crd-version-target/v1", "target": {"project": %q, "name": %q,
  "repo": "github.com/acme/%s", "component": "pkg:github/acme/%s", "factProject": %q,
  "tagPrefixes": ["v"], "minFrom": "1.0", %s "paths": [{"path": "crds/widgets.yaml"}]}}
`, slug, slug, slug, slug, name, extra)
}

const attestOn = `"attest": true,`

// The cases below are about what a target says, so the fixture has to load.
func TestAttestTargetFixtureLoads(t *testing.T) {
	t.Parallel()
	for extra, want := range map[string]bool{"": false, attestOn: true, `"Attest": true,`: true, attestOn + ` "declaredChannel": "",`: true} {
		target, err := crdversions.LoadTarget("target-acme.json", []byte(attestTarget("acme", extra)))
		if err != nil || target.Attest != want {
			t.Fatalf("%q: attest=%v err=%v", extra, target.Attest, err)
		}
	}
}

// targetsChange is a change of target files: each map is slug to content, and
// a slug missing from a side has no file there.
func targetsChange(t *testing.T, base, head map[string]string) gatePathFixture {
	t.Helper()
	b, h := trees(t)
	f := gatePathFixture{signFixture: pinFixture(t, b, h, "unused"), file: attestTargetPath("acme")}
	for _, side := range []struct {
		tr    Tree
		files map[string]string
	}{{f.base, base}, {f.head, head}} {
		for slug, content := range side.files {
			writeFile(t, filepath.Join(side.tr.Root, filepath.FromSlash(attestTargetPath(slug))), []byte(content))
		}
	}
	return f
}

// attestChange is a change of one target file: base "" is a new file, head ""
// a removed one.
func attestChange(t *testing.T, base, head string) gatePathFixture {
	t.Helper()
	one := func(content string) map[string]string {
		if content == "" {
			return nil
		}
		return map[string]string{"acme": content}
	}
	return targetsChange(t, one(base), one(head))
}

func gatePathsCheckOf(t *testing.T, r *Report) Check {
	t.Helper()
	chk, ok := check(r, checkGatePaths)
	if !ok {
		t.Fatal("no gate-paths check")
	}
	return chk
}

// requireGateRefusal wants the gate-paths check to fail and to name the file.
func requireGateRefusal(t *testing.T, r *Report, file string) {
	t.Helper()
	chk := gatePathsCheckOf(t, r)
	if chk.OK || !strings.Contains(chk.Detail, file) {
		t.Fatalf("gate-paths ok=%v detail %q, want a refusal naming %s", chk.OK, chk.Detail, file)
	}
	if r.Passed() {
		t.Fatal("the run passed")
	}
}

func requireNoGateFile(t *testing.T, r *Report) {
	t.Helper()
	chk := gatePathsCheckOf(t, r)
	if !chk.OK || !strings.HasPrefix(chk.Detail, "0 gate files changed") {
		t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
	}
}

func TestAttestingTargetNeedsAnApproval(t *testing.T) {
	t.Parallel()
	off, on := attestTarget("acme", ""), attestTarget("acme", attestOn)
	for _, tc := range []struct{ name, base, head string }{
		{"attestation turned on", off, on},
		{"a new attesting target", "", on},
		{"an attesting target changes", on, strings.Replace(on, `"path": "crds/`, `"path": "deploy/`, 1)},
		{"a member name in other case", off, attestTarget("acme", `"Attest": true,`)},
		{"the member twice, the last one on", off, attestTarget("acme", `"attest": false, `+attestOn)},
		{"a target that does not load", off, "{"},
		{"an unknown member", off, attestTarget("acme", `"later": true,`)},
		{"an emptied file", off, " "},
		{"an empty object", off, "{}"},
		{"a new empty object", "", "{}"},
		{"trailing data", off, off + "{}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requireGateRefusal(t, attestChange(t, tc.base, tc.head).run(t, "pr-42"), "target-acme.json")
		})
	}
}

// A file of no bytes is a change of its own, and it does not load.
func TestEmptyNewTargetNeedsAnApproval(t *testing.T) {
	t.Parallel()
	f := targetsChange(t, nil, map[string]string{"acme": ""})
	requireGateRefusal(t, f.run(t, "pr-42"), "target-acme.json")
}

// A renamed target is a removed one and a new one; the new one is judged.
func TestRenamedAttestingTargetNeedsAnApproval(t *testing.T) {
	t.Parallel()
	on := attestTarget("acme", attestOn)
	for _, tc := range []struct{ name, content string }{
		{"the same bytes under another name", on},
		{"renamed with its project", attestTarget("acme-two", attestOn)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := targetsChange(t, map[string]string{"acme": on}, map[string]string{"acme-two": tc.content})
			requireGateRefusal(t, f.run(t, "pr-42"), "target-acme-two.json")
		})
	}
}

// Removing an attesting target and adding it again in a later change meets the
// approval at the second change. In one change the two are one edit, or none.
func TestReAddedAttestingTargetNeedsAnApproval(t *testing.T) {
	t.Parallel()
	on := attestTarget("acme", attestOn)
	requireNoGateFile(t, attestChange(t, on, "").run(t, "pr-42"))
	requireGateRefusal(t, attestChange(t, "", on).run(t, "pr-43"), "target-acme.json")

	f := attestChange(t, on, on)
	rel := filepath.Join(f.head.Root, filepath.FromSlash(attestTargetPath("acme")))
	if err := os.Remove(rel); err != nil {
		t.Fatal(err)
	}
	writeFile(t, rel, []byte(on))
	requireNoGateFile(t, f.run(t, "pr-42"))
}

// What cannot attest stays a data change.
func TestTargetThatDoesNotAttestStaysData(t *testing.T) {
	t.Parallel()
	off, on := attestTarget("acme", ""), attestTarget("acme", attestOn)
	for _, tc := range []struct{ name, base, head string }{
		{"a new target", "", off},
		{"a target changes", off, strings.Replace(off, `"path": "crds/`, `"path": "deploy/`, 1)},
		{"attestation turned off", on, off},
		{"an attesting target removed", on, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			requireNoGateFile(t, attestChange(t, tc.base, tc.head).run(t, "pr-42"))
		})
	}
}

func TestAttestingTargetOwnerApproval(t *testing.T) {
	t.Parallel()
	change := func() gatePathFixture {
		return attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	}
	f := change()
	f.sign(t, "pr-42")
	r := f.run(t, "pr-42")
	if chk := gatePathsCheckOf(t, r); !chk.OK || !strings.Contains(chk.Detail, "owner approval verified") {
		t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
	}
	if recs, ok := check(r, "knowledge-records"); ok && !recs.OK {
		t.Fatalf("knowledge-records: %s", recs.Detail)
	}
	// The approval binds the bytes: a target edited after it is refused.
	f.write(t, f.head, attestTarget("acme", attestOn+` "declaredChannel": "",`))
	requireGateRefusal(t, f.run(t, "pr-42"), "target-acme.json")
	// An approval of another pull request admits nothing.
	other := change()
	other.sign(t, "pr-41")
	requireGateRefusal(t, other.run(t, "pr-42"), "target-acme.json")
	// A second attesting target beside the signed one is not covered.
	more := change()
	more.sign(t, "pr-42")
	writeFile(t, filepath.Join(more.head.Root, filepath.FromSlash(attestTargetPath("beta"))), []byte(attestTarget("beta", attestOn)))
	requireGateRefusal(t, more.run(t, "pr-42"), "target-beta.json")
}

// A batch that is not admitted exempts nothing.
func TestAttestingTargetWithARefusedOnboardingFile(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir), "ob-20261224-1.json"), []byte("{}\n"))
	requireGateRefusal(t, f.run(t, "pr-42"), "target-acme.json")
}

// An admitted batch decides the targets it lists (TestOnboardingAttestFlip
// passes through it); a target beside it is still a gate change.
func TestAdmittedBatchDoesNotCoverAnotherAttestingTarget(t *testing.T) {
	t.Parallel()
	f := attestFixture(t, nil)
	f.sign(t, f.record(t))
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(attestTargetPath("acme"))), []byte(attestTarget("acme", attestOn)))
	r := f.gate(t)
	requireGateRefusal(t, r, "target-acme.json")
}

// attestRun is a bot approval, complete in every core control, of a change
// that turns attestation on for acme; withCore keeps the workflow change of
// the fixture beside it.
func attestRun(t *testing.T, withCore bool) *coreRun {
	t.Helper()
	return newCoreRun(t, func(base, head Tree) {
		if !withCore {
			writeFile(t, filepath.Join(head.Root, filepath.FromSlash(coreFile)), []byte("name: old\n"))
		}
		rel := filepath.FromSlash(attestTargetPath("acme"))
		writeFile(t, filepath.Join(base.Root, rel), []byte(attestTarget("acme", "")))
		writeFile(t, filepath.Join(head.Root, rel), []byte(attestTarget("acme", attestOn)))
		// The published blocks follow the targets, as a real change carries them.
		regenerateBlocks(t, base)
		regenerateBlocks(t, head)
	})
}

// No bot approval admits an attesting target, alone or beside a core file.
func TestBotApprovalNeverAdmitsAnAttestingTarget(t *testing.T) {
	t.Parallel()
	for name, withCore := range map[string]bool{"the target alone": false, "beside a core file": true} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			attestRun(t, withCore).refused(t, "approved by an owner key only", nil)
		})
	}
}

// The owner's signing tool and the gate read the same files.
func TestAttestingTargetIsInTheSigningSubject(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	_, st, err := GatePathsApprovalSubject(DefaultLayout(), f.base, f.head, "pr-42")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(st.Files)
	if len(st.Files) != 1 || st.Files[0].Path != attestTargetPath("acme") {
		t.Fatalf("files %s", raw)
	}
}
