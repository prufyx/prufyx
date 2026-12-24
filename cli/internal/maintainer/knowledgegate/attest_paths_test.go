// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// attestChange is a change of one target file: base "" is a new file, head ""
// a removed one.
func attestChange(t *testing.T, base, head string) gatePathFixture {
	t.Helper()
	b, h := trees(t)
	f := gatePathFixture{signFixture: pinFixture(t, b, h, "unused"), file: attestTargetPath("acme")}
	for _, side := range []struct {
		tr      Tree
		content string
	}{{f.base, base}, {f.head, head}} {
		if side.content == "" {
			_ = os.Remove(filepath.Join(side.tr.Root, filepath.FromSlash(f.file)))
			continue
		}
		f.write(t, side.tr, side.content)
	}
	return f
}

func gatePathsCheckOf(t *testing.T, r *Report) Check {
	t.Helper()
	chk, ok := check(r, checkGatePaths)
	if !ok {
		t.Fatal("no gate-paths check")
	}
	return chk
}

func TestAttestingTargetNeedsAnApproval(t *testing.T) {
	t.Parallel()
	off, on := attestTarget("acme", ""), attestTarget("acme", attestOn)
	for _, tc := range []struct{ name, base, head string }{
		{"attestation turned on", off, on},
		{"a new attesting target", "", on},
		{"an attesting target changes", on, strings.Replace(on, `"path": "crds/`, `"path": "deploy/`, 1)},
		{"a member name in other case", off, attestTarget("acme", `"Attest": true,`)},
		{"a target that does not load", off, "{"},
		{"an unknown member", off, attestTarget("acme", `"later": true,`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := attestChange(t, tc.base, tc.head).run(t, "pr-42")
			chk := gatePathsCheckOf(t, r)
			if chk.OK || !strings.Contains(chk.Detail, "target-acme.json") {
				t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
			}
			if r.Passed() {
				t.Fatal("the run passed")
			}
		})
	}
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
			chk := gatePathsCheckOf(t, attestChange(t, tc.base, tc.head).run(t, "pr-42"))
			if !chk.OK || !strings.HasPrefix(chk.Detail, "0 gate files changed") {
				t.Fatalf("gate-paths ok=%v detail %q", chk.OK, chk.Detail)
			}
		})
	}
}

func TestAttestingTargetOwnerApproval(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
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
	if chk := gatePathsCheckOf(t, f.run(t, "pr-42")); chk.OK {
		t.Fatal("an edited target passed on the old approval")
	}
}

// A batch that is not admitted exempts nothing.
func TestAttestingTargetWithARefusedOnboardingFile(t *testing.T) {
	t.Parallel()
	f := attestChange(t, attestTarget("acme", ""), attestTarget("acme", attestOn))
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir), "ob-20261224-1.json"), []byte("{}\n"))
	if chk := gatePathsCheckOf(t, f.run(t, "pr-42")); chk.OK {
		t.Fatalf("gate-paths passed beside a refused onboarding file: %q", chk.Detail)
	}
}

// attestRun is a bot approval, complete in every core control, of a change
// that turns attestation on for the projects and changes nothing else.
func attestRun(t *testing.T, slugs ...string) *coreRun {
	t.Helper()
	return newCoreRun(t, func(base, head Tree) {
		// Undo the fixture's workflow change: the targets alone are the change.
		writeFile(t, filepath.Join(head.Root, filepath.FromSlash(coreFile)), []byte("name: old\n"))
		for _, s := range slugs {
			rel := filepath.FromSlash(attestTargetPath(s))
			writeFile(t, filepath.Join(base.Root, rel), []byte(attestTarget(s, "")))
			writeFile(t, filepath.Join(head.Root, rel), []byte(attestTarget(s, attestOn)))
		}
		// The published blocks follow the targets, as a real change carries them.
		regenerateBlocks(t, base)
		regenerateBlocks(t, head)
	})
}

func switchedOn(o *Options) { o.BotAttest = true }

func TestBotAttestApprovalAdmitted(t *testing.T) {
	t.Parallel()
	c := attestRun(t, "acme")
	chk, r := c.run(t, switchedOn)
	requirePass(t, r)
	if !strings.Contains(chk.Detail, "bot approval of core files verified") {
		t.Fatalf("detail %q", chk.Detail)
	}
	if !strings.Contains(r.CoreAnnouncement, attestTargetPath("acme")) {
		t.Fatalf("the announcement does not name the target: %q", r.CoreAnnouncement)
	}
}

func TestBotAttestApprovalRefused(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want string
		slugs      []string
		break_     func(c *coreRun)
		opts       func(o *Options)
	}{
		{name: "switched off unless the run says otherwise", want: "KNOWLEDGE_BOT_ATTEST", opts: func(o *Options) { o.BotAttest = false }},
		{name: "the gate kind is paused", want: "paused", opts: func(o *Options) { o.BotSignerPausedKinds = "gatePaths" }},
		{name: "the bot signer is paused", want: "paused", opts: func(o *Options) { o.BotSignerPaused = true }},
		{name: "inside the waiting time", want: "has stood for 12h0m0s", break_: func(c *coreRun) {
			c.evidence.Comments[0] = c.announcementAt(gateNow.Add(-11 * time.Hour))
		}},
		{name: "no announcement", want: "announce", break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[1:] }},
		{name: "one reading", want: "reading", break_: func(c *coreRun) { c.evidence.Comments = c.evidence.Comments[:2] }},
		{name: "a merge queue run", want: "pull_request_target", opts: func(o *Options) { o.EventName = "merge_group" }},
		{name: "over the attest cap", want: "at most 5", slugs: []string{"a1", "a2", "a3", "a4", "a5", "a6"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			slugs := tc.slugs
			if slugs == nil {
				slugs = []string{"acme"}
			}
			c := attestRun(t, slugs...)
			if tc.break_ != nil {
				tc.break_(c)
			}
			c.refused(t, tc.want, func(o *Options) {
				switchedOn(o)
				if tc.opts != nil {
					tc.opts(o)
				}
			})
		})
	}
}

func TestBotAttestCapIsInclusive(t *testing.T) {
	t.Parallel()
	_, r := attestRun(t, "a1", "a2", "a3", "a4", "a5").run(t, switchedOn)
	requirePass(t, r)
}

// The switch does not loosen a core change that attests nothing, and only the
// word "on" turns it on.
func TestBotAttestSwitch(t *testing.T) {
	t.Parallel()
	_, r := newCoreRun(t).run(t, nil)
	requirePass(t, r)
	for value, want := range map[string]bool{"on": true, "": false, "ON": false, "true": false, "1": false, " on": false, "off": false} {
		if got := botAttestOn(value); got != want {
			t.Errorf("botAttestOn(%q) = %v", value, got)
		}
	}
}
