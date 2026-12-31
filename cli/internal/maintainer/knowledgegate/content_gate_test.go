// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
	"github.com/prufyx/prufyx/cli/internal/maintainer/docstables"
)

// A content-bound change is admitted on the base it was made on, and it is
// the same one-batch admission as v1 for what follows (pack member, alarm, no
// automatic merge).
func TestContentBatchAdmits(t *testing.T) {
	t.Parallel()
	f, item, _ := newContentFixture(t)
	r := f.gateContent(t, f.base, f.head)
	requirePass(t, r)
	c, ok := check(r, CheckOnboarding)
	if !ok || !c.OK || !strings.Contains(c.Detail, "admits 1 projects") || !strings.Contains(c.Detail, strings.TrimSuffix(contentFileName(item.ChangeDigest), ".json")) {
		t.Fatalf("onboarding check %+v", c)
	}
	members := 0
	for _, ch := range r.Changes {
		if ch.Member != "" {
			members++
			if !ch.OK || ch.Proof != ProofOnboarding {
				t.Fatalf("member change %+v", ch)
			}
		}
	}
	if members != 1 || len(r.Changes) != 1 {
		t.Fatalf("changes %+v", r.Changes)
	}
	if r.AutoMerge.Eligible || !strings.Contains(strings.Join(r.Alarms, ";"), "onboarding batch (admitted)") {
		t.Fatalf("auto merge %+v alarms %v", r.AutoMerge, r.Alarms)
	}
}

// Without the content-bound change the same data fails as it does for v1.
func TestContentChangeWithoutEnvelopeFails(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	requireFail(t, f.gateContent(t, f.base, f.head), "admit/cncf")
}

// Condition 4: the run must state that its base is the tip, fail closed; the
// same trees pass with it (TestContentBatchAdmits). L9: this is the branch of
// runOnboarding that admits a content file, and every refusal before it is
// pinned by the tests of this file.
func TestContentRefusedWithoutBaseIsTip(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	r := f.gateContent(t, f.base, f.head, func(o *Options) { o.ContentBaseIsTip = false })
	requireContentFail(t, r, "base is the tip")
	if c, _ := check(r, CheckOnboarding); c.OK {
		t.Fatal("the onboarding check passed without the base-is-tip statement")
	}
	// The bot statement is not the content statement at the Options level: the
	// command line sets both from the one flag, and nothing else sets either.
	requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.ContentBaseIsTip = false; o.BotBaseIsTip = true }), "base is the tip")
	// A gate run with no run flags at all (the default of every caller that does
	// not state the tip) refuses a content-bound file as well.
	requireContentFail(t, runGate(t, Options{Base: f.base, Head: f.head, Source: f.src, Author: obOwner, Sender: obOwner}), "base is the tip")
}

// Condition 4b: the report carries the base the gate judged, and a content
// approval is not admitted without one.
func TestContentReportCarriesBaseSHA(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	r := f.gateContent(t, f.base, f.head)
	requirePass(t, r)
	if r.BaseSHA != contentBaseSHA {
		t.Fatalf("report base sha %q, want %q", r.BaseSHA, contentBaseSHA)
	}
	for _, sha := range []string{"", "main", strings.ToUpper(contentBaseSHA), contentBaseSHA[:39], contentBaseSHA + "0"} {
		requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.BaseSHA = sha }), "base commit")
	}
	// A change that adds no content-bound file reports the sha it was given and
	// needs none.
	g := newOnboardingFixture(t)
	v1 := runGate(t, Options{Base: g.base, Head: g.head, Source: g.src, Author: obOwner, Sender: obOwner})
	if v1.BaseSHA != "" {
		t.Fatalf("a run that was given no base sha reports %q", v1.BaseSHA)
	}
}

// The command line: --base-sha is read, the report carries it, and without the
// flag the report has no base sha (nothing is defaulted).
func TestGateVerifyBaseSHAFlag(t *testing.T) {
	t.Parallel()
	_, with, stderr := verifyCLI(t, "--base-is-tip", "--base-sha", contentBaseSHA)
	if !strings.Contains(with, `"baseSha": "`+contentBaseSHA+`"`) {
		t.Fatalf("the report does not carry the base sha: %.400s %s", with, stderr)
	}
	_, without, _ := verifyCLI(t, "--base-is-tip")
	if strings.Contains(without, "baseSha") {
		t.Fatalf("a run given no base sha reports one: %.400s", without)
	}
}

// The kill switch is global: it stops a content-bound change as it stops v1.
func TestContentKillSwitchRefuses(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	for _, tr := range []Tree{f.base, f.head} {
		writeFile(t, filepath.Join(tr.Root, "factory", "PAUSE"), []byte("stop\n"))
	}
	requireContentFail(t, f.gateContent(t, f.base, f.head), "kill switch")
}

// L9: the gate verifies the signature itself before it reads anything else of
// a content-bound file: a flipped signature, an unpinned key, an expired file
// and a bot-tier key each refuse, and the same file passes unaltered.
func TestContentGateVerifiesTheSignature(t *testing.T) {
	t.Parallel()
	t.Run("a flipped signature", func(t *testing.T) {
		f, item, raw := newContentFixture(t)
		s := string(raw)
		at := strings.Index(s, `"signature": "`) + len(`"signature": "`)
		flip := "A"
		if s[at] == 'A' {
			flip = "B"
		}
		f.writeContent(t, f.head, item.ChangeDigest, []byte(s[:at]+flip+s[at+1:]))
		requireContentFail(t, f.gateContent(t, f.base, f.head), "O1")
	})
	t.Run("an unpinned key", func(t *testing.T) {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		f.writeContent(t, f.head, item.ChangeDigest, newApprovalKey(t).signContent(t, f.contentRecord(item)))
		requireContentFail(t, f.gateContent(t, f.base, f.head), "O1")
	})
	t.Run("a bot-tier key", func(t *testing.T) {
		f := newOnboardingFixture(t)
		bot := f.pinBot(t, "2027-01-01T00:00:00Z")
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		rec := f.contentRecord(item)
		for _, identity := range []string{botLogin, obOwner} {
			rec.Identity = identity
			f.writeContent(t, f.head, item.ChangeDigest, bot.signContent(t, rec))
			requireContentFail(t, f.gateContent(t, f.base, f.head), "O1")
		}
	})
	t.Run("expired", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.Now = f.signedAt.Add(ContentSignerValidity + time.Hour) }), "expired")
	})
	t.Run("an owner identity under the owner key passes", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		requirePass(t, f.gateContent(t, f.base, f.head))
	})
}

// K1: no other kind of approval moves to content-v1. A content file of another
// kind does not decode, so it is no decision at the gate.
func TestContentOtherKindsNotMoved(t *testing.T) {
	t.Parallel()
	for _, kind := range []string{"rule", "lineAttestation", "pathPolicy", "repinBaseline", "member", "gatePaths", "batch"} {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		rec := f.contentRecord(item)
		rec.Kind = kind
		if _, err := SignedContentBytes(rec); err == nil {
			t.Fatalf("a content-v1 record of kind %s was signed", kind)
		}
		raw := f.key.signContent(t, f.contentRecord(item))
		raw = []byte(strings.Replace(string(raw), `"kind": "onboarding"`, `"kind": "`+kind+`"`, 1))
		f.writeContent(t, f.head, item.ChangeDigest, raw)
		requireContentFail(t, f.gateContent(t, f.base, f.head), "O1")
	}
}

// v1 and v2 are unchanged: the owner batch (v1) passes the gate as it did
// without any content-bound file, with the run flags absent or present, and a
// v1 file is no content file for the new branch.
func TestV1BatchUnchangedByTheContentBranch(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	f.sign(t, f.record(t))
	requirePass(t, f.gate(t))
	requirePass(t, f.gateContent(t, f.base, f.head))
	requirePass(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.BaseSHA = "" }))
}

// Condition 4 (C3): a path the approval names moved on main since it was
// signed: refused as stale, with the path, and not as an error.
func TestStaleSignedBaseBlobRefused(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	ol := DefaultLayout().Onboarding
	moved := copyTree(t, f.base)
	writeFile(t, filepath.Join(moved.Root, filepath.FromSlash(targetPath(ol, obSlug))), []byte(strings.Replace(obTargetJSON, `"minFrom": "1.0"`, `"minFrom": "1.1"`, 1)))
	f.signedContent(t, f.head, item)
	r := f.gateContent(t, moved, f.head)
	requireContentFail(t, r, "stale: "+targetPath(ol, obSlug)+" moved on main since the approval")
	// The same trees with the signed base pass.
	requirePass(t, f.gateContent(t, f.base, f.head))
}

// Files the change does not touch are never examined (section 3): main moved
// in a file that is the same in the head.
func TestUnrelatedMainMoveKeepsApproval(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	for _, tr := range []Tree{f.base, f.head} {
		writeFile(t, filepath.Join(tr.Root, "docs", "unrelated-note.txt"), []byte("main moved here\n"))
	}
	f.signedContent(t, f.head, item)
	requirePass(t, f.gateContent(t, f.base, f.head))
}

// Section 2 and the ruling's two tests: A is signed on M0, B lands first with
// its own target, row and every derived file, A is rebased and regenerated,
// and the same signature passes.
func TestSignatureSurvivesRebaseOverUnrelatedBatch(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	writeCounts(t, f.base)
	writeCounts(t, f.head)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	raw := f.signedContent(t, f.head, item)
	requirePass(t, f.gateContent(t, f.base, f.head))

	m1 := copyTree(t, f.base)
	f.landOther(t, m1, obOtherGroup, nil)
	writeCounts(t, m1)
	h1 := copyTree(t, m1)
	f.onboardOn(t, m1, h1, nil)
	writeCounts(t, h1)
	f.writeContent(t, h1, item.ChangeDigest, raw)
	r := f.gateContent(t, m1, h1)
	requirePass(t, r)
	// The change really moved under the signature: the table differs in the
	// whole, and the entry set is the same.
	m0Table, _ := f.base.Read(DefaultLayout().Onboarding.TablePath, MaxFileBytes)
	m1Table, _ := m1.Read(DefaultLayout().Onboarding.TablePath, MaxFileBytes)
	if string(m0Table) == string(m1Table) {
		t.Fatal("main did not move")
	}
}

// Condition 21: the set of derived files may differ after a rebase, whatever
// the signature said: one derived file more than at signing passes, and a
// stale one refuses.
func TestDerivedSetMayDifferAfterRebase(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	more := copyTree(t, f.head)
	writeCounts(t, more)
	again := f.contentItem(t, f.base, more, f.draft.Projects)
	if again.ChangeDigest != item.ChangeDigest {
		t.Fatalf("a derived file that moved changed the change digest: %s vs %s", again.ChangeDigest, item.ChangeDigest)
	}
	f.signedContent(t, more, item)
	requirePass(t, f.gateContent(t, f.base, more))
	// One derived file fewer than at signing: the same file, signed where the
	// counts file differed, judged where it does not exist.
	raw := mustRead(t, filepath.Join(more.Root, filepath.FromSlash(contentPath(item.ChangeDigest))))
	fewer := copyTree(t, f.head)
	f.writeContent(t, fewer, item.ChangeDigest, raw)
	requirePass(t, f.gateContent(t, f.base, fewer))
	// Derived files are checked whether or not the change touches them: a
	// counts file of the base that no longer follows the head's table refuses.
	stale := copyTree(t, f.head)
	writeFile(t, filepath.Join(stale.Root, filepath.FromSlash(DefaultLayout().Onboarding.CountsPath)), []byte("{}\n"))
	f.signedContent(t, stale, item)
	requireContentFail(t, f.gateContent(t, f.base, stale), "coverage-counts")
}

// The whole path the owner takes: sign with the signer, let main move under
// an unrelated data change, and the gate still admits the same file.
func TestSignThenMainMovesGateStillAdmits(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	writeCounts(t, f.base)
	writeCounts(t, f.head)
	dir := t.TempDir()
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, mustJSON(t, f.draft))
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	env := signerEnv(t, f, func(string) (string, error) { return contentConfirmToken(item.ChangeDigest), nil })
	var out, errOut strings.Builder
	code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner, "--schema", ContentSchemaFlag), env, DefaultLayout(), &out, &errOut)
	if code != 0 {
		t.Fatalf("sign: %d %s %s", code, out.String(), errOut.String())
	}
	written := mustRead(t, filepath.Join(f.head.Root, filepath.FromSlash(contentPath(item.ChangeDigest))))
	requirePass(t, f.gateContent(t, f.base, f.head))

	// Main moves: an unrelated project lands first, with its own derived files.
	m1 := copyTree(t, f.base)
	f.landOther(t, m1, obOtherGroup, nil)
	writeCounts(t, m1)
	h1 := copyTree(t, m1)
	f.onboardOn(t, m1, h1, nil)
	writeCounts(t, h1)
	writeFile(t, filepath.Join(m1.Root, "docs", "unrelated-note.txt"), []byte("main moved here\n"))
	writeFile(t, filepath.Join(h1.Root, "docs", "unrelated-note.txt"), []byte("main moved here\n"))
	f.writeContent(t, h1, item.ChangeDigest, written)
	requirePass(t, f.gateContent(t, m1, h1))
	// And a signed path that moved is refused as stale, not as an error.
	moved := copyTree(t, m1)
	writeFile(t, filepath.Join(moved.Root, filepath.FromSlash(targetPath(DefaultLayout().Onboarding, obSlug))), []byte(obTargetJSON+" "))
	requireContentFail(t, f.gateContent(t, moved, h1), "stale: "+targetPath(DefaultLayout().Onboarding, obSlug))
}

// The signer writes cb-<change digest>.json at the path the gate reads, with a
// 24 hour window unless told otherwise (72 hours at most), prints the sign
// block, and never replaces a file.
func TestContentSignerWritesTheFile(t *testing.T) {
	t.Parallel()
	for _, validFor := range []string{"", "72h", "1h"} {
		f := newOnboardingFixture(t)
		dir := t.TempDir()
		draftPath := filepath.Join(dir, "draft.json")
		writeFile(t, draftPath, mustJSON(t, f.draft))
		keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
		keysRaw := mustRead(t, keysPath)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		var prompt string
		run := func() (int, string) {
			env := signerEnv(t, f, func(p string) (string, error) { prompt = p; return contentConfirmToken(item.ChangeDigest), nil })
			var extra []string
			if validFor != "" {
				extra = []string{"--valid-for", validFor}
			}
			var out, errOut strings.Builder
			code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner, append([]string{"--schema", ContentSchemaFlag}, extra...)...), env, DefaultLayout(), &out, &errOut)
			return code, out.String() + errOut.String()
		}
		code, out := run()
		if code != 0 {
			t.Fatalf("sign (%q): %d %s", validFor, code, out)
		}
		if !strings.Contains(out, "valid on any main until") || !strings.Contains(out, "It names no commit") || !strings.Contains(prompt, contentConfirmToken(item.ChangeDigest)) {
			t.Fatalf("the sign block or the prompt is incomplete:\n%s\n%s", out, prompt)
		}
		written := mustRead(t, filepath.Join(f.head.Root, filepath.FromSlash(contentPath(item.ChangeDigest))))
		env, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), written)
		if err != nil {
			t.Fatal(err)
		}
		decided, _ := time.Parse(time.RFC3339, env.Record.DecidedAt)
		notAfter, _ := time.Parse(time.RFC3339, env.Record.NotAfter)
		want := ContentSignerValidity
		if validFor != "" {
			want, _ = time.ParseDuration(validFor)
		}
		if notAfter.Sub(decided) != want || env.Schema != ContentSchema {
			t.Fatalf("window %s schema %q, want %s", notAfter.Sub(decided), env.Schema, want)
		}
		requirePass(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.Now = f.signedAt.Add(time.Minute) }))
		if code, _ := run(); code == 0 {
			t.Fatal("an existing file was replaced")
		}
		if got := mustRead(t, filepath.Join(f.head.Root, filepath.FromSlash(contentPath(item.ChangeDigest)))); string(got) != string(written) {
			t.Fatal("the existing file changed")
		}
	}
}

// The signer refuses a change the class table refuses: nothing is signed for
// a path with no class.
func TestContentSignerRefusesUnclassedChange(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	writeFile(t, filepath.Join(f.head.Root, "cli", "extra-note.txt"), []byte("note\n"))
	dir := t.TempDir()
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, mustJSON(t, f.draft))
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	env := signerEnv(t, f, func(string) (string, error) { return "x", nil })
	var out, errOut strings.Builder
	code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner, "--schema", ContentSchemaFlag), env, DefaultLayout(), &out, &errOut)
	if code == 0 || !strings.Contains(out.String()+errOut.String(), "has no content class") {
		t.Fatalf("an unclassed change was signed: %d %s %s", code, out.String(), errOut.String())
	}
	entries, _ := os.ReadDir(filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir)))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "cb-") {
			t.Fatalf("a refused signing wrote %s", e.Name())
		}
	}
}

// Condition 18: another batch lists a group of the signed row on main; the
// signed row's bytes did not move, its meaning did.
func TestGroupNeighbourMoveRefuses(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	f.editTable(t, func(projects []customresources.Project) []customresources.Project {
		for i := range projects {
			if projects[i].Slug == obSlug {
				projects[i].Groups[0].Kinds = []string{obWidget}
			}
		}
		return projects
	})
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	raw := f.key.signContent(t, f.contentRecord(item))

	m1 := copyTree(t, f.base)
	f.landOther(t, m1, obGroup, []string{obGadget})
	h1 := copyTree(t, m1)
	f.onboardOn(t, m1, h1, []string{obWidget})
	moved := f.contentItem(t, m1, h1, f.draft.Projects)
	f.writeContent(t, h1, item.ChangeDigest, raw)
	r := f.gateContent(t, m1, h1)
	requireContentFail(t, r, "stale: "+DefaultLayout().Onboarding.TablePath+" (row:"+obSlug+") moved on main since the approval")
	// The row's own digest is unchanged: the head is the signed one.
	for i, e := range item.Entries {
		if e.Key == "row:"+obSlug && (moved.Entries[i].Head != e.Head || moved.Entries[i].Base == e.Base) {
			t.Fatalf("the row's head digest must not move and its base digest must: %+v vs %+v", moved.Entries[i], e)
		}
	}
}

// Section 3: a row that is signed moved on main; the second batch's own
// entry sees it.
func TestOverlappingRowMoveRefuses(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	other := copyTree(t, f.base)
	g := &onboardingFixture{base: f.base, head: other}
	g.editTable(t, func(projects []customresources.Project) []customresources.Project {
		return append(projects, customresources.Project{Slug: obSlug, Catalog: customresources.CatalogCNCF, FactProject: strings.ReplaceAll(obSlug, "-", "_"),
			Component: obComp, Groups: []customresources.Group{{Name: "other.synthetic.example.io", Source: "https://github.com/" + obOwnerRepo + "/blob/" + obTo + "/" + obCRD}}})
	})
	f.signedContent(t, f.head, item)
	r := f.gateContent(t, other, f.head)
	requireContentFail(t, r, "stale: "+DefaultLayout().Onboarding.TablePath+" (row:"+obSlug+")")
}

// One approval, two pull requests: the shared table file differs in the whole
// between the two mains, while each row entry is bound alone.
func TestSharedEntryBoundPerRowNotPerFile(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	m1 := copyTree(t, f.base)
	f.landOther(t, m1, obOtherGroup, nil)
	h1 := copyTree(t, m1)
	f.onboardOn(t, m1, h1, nil)
	moved := f.contentItem(t, m1, h1, f.draft.Projects)
	if moved.ChangeDigest != item.ChangeDigest {
		t.Fatalf("an unrelated row on main changed the change digest")
	}
	var tableEntries int
	for _, e := range item.Entries {
		if e.Path == DefaultLayout().Onboarding.TablePath {
			tableEntries++
			if e.Class != ContentClassEntry || !strings.HasPrefix(e.Key, "row:") {
				t.Fatalf("the table is bound as %+v, want a row entry", e)
			}
		}
	}
	if tableEntries != 1 {
		t.Fatalf("%d table entries, want exactly the one row", tableEntries)
	}
}

// Conditions of C2: the change set is exactly the signed list.
func TestChangeSetMustEqualSignedList(t *testing.T) {
	t.Parallel()
	ol := DefaultLayout().Onboarding
	t.Run("a path the list does not name", func(t *testing.T) {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		var trimmed []ContentEntry
		for _, e := range item.Entries {
			if e.Path != targetPath(ol, obSlug) {
				trimmed = append(trimmed, e)
			}
		}
		short := f.reseal(t, f.base, f.head, ContentChange{Entries: trimmed, Projects: item.Projects})
		f.signedContent(t, f.head, short)
		requireContentFail(t, f.gateContent(t, f.base, f.head), targetPath(ol, obSlug)+" is not in the signed list")
	})
	t.Run("a path the change does not make", func(t *testing.T) {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		extra := ContentEntry{Path: coveragereport.PinnedTagsDir + "/" + coveragereport.TagFileName(obSlug), Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"}
		entries := append(append([]ContentEntry(nil), item.Entries...), extra)
		sortContentEntries(entries)
		more := f.reseal(t, f.base, f.head, ContentChange{Entries: entries, Projects: item.Projects})
		f.signedContent(t, f.head, more)
		requireContentFail(t, f.gateContent(t, f.base, f.head), extra.Path+" is signed but not changed")
	})
	t.Run("a mode the list does not name", func(t *testing.T) {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		f.signedContent(t, f.head, item)
		if err := os.Chmod(filepath.Join(f.head.Root, filepath.FromSlash(targetPath(ol, obSlug))), 0o755); err != nil {
			t.Fatal(err)
		}
		requireContentFail(t, f.gateContent(t, f.base, f.head), targetPath(ol, obSlug)+" differs from the signed head")
	})
	t.Run("a changed blob", func(t *testing.T) {
		f := newOnboardingFixture(t)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		f.signedContent(t, f.head, item)
		writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(targetPath(ol, obSlug))), []byte(strings.Replace(obTargetJSON, `"minFrom": "1.0"`, `"minFrom": "1.1"`, 1)))
		requireContentFail(t, f.gateContent(t, f.base, f.head), targetPath(ol, obSlug)+" differs from the signed head")
	})
}

// Condition 20: a path with no row in the class table refuses, whatever the
// list says.
func TestUnknownPathClassRefused(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	for label, rel := range map[string]string{
		"an unrelated file":   "cli/extra-note.txt",
		"another target":      targetPath(DefaultLayout().Onboarding, obOtherSlug),
		"the approval keys":   DefaultLayout().ApprovalKeysPath + ".new",
		"a second onboarding": DefaultLayout().Onboarding.Dir + "/ob-20261003-9.json",
	} {
		head := copyTree(t, f.head)
		writeFile(t, filepath.Join(head.Root, filepath.FromSlash(rel)), []byte("{}\n"))
		f.signedContent(t, head, item)
		r := f.gateContent(t, f.base, head)
		if r.Passed() {
			t.Fatalf("%s: a path with no class passed", label)
		}
		// A target file that does not load stops the run earlier (O4), and a
		// second onboarding file is refused by the records rule.
		if label != "a second onboarding" && label != "another target" {
			requireContentFail(t, r, rel+" has no content class")
		}
	}
}

// Condition 20: the signer cannot declare a path derived or owned: a signed
// class that is not the gate's refuses.
func TestSignerCannotDeclareContentDerived(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	ol := DefaultLayout().Onboarding
	forged := ContentChange{Projects: item.Projects}
	for _, e := range item.Entries {
		if e.Path == targetPath(ol, obSlug) {
			e.Class, e.Key, e.BaseMode, e.HeadMode = ContentClassEntry, "row:"+obSlug, "", ""
		}
		forged.Entries = append(forged.Entries, e)
	}
	sortContentEntries(forged.Entries)
	forged = f.reseal(t, f.base, f.head, forged)
	f.signedContent(t, f.head, forged)
	// The class is the gate's: the target file it computes is an owned file with
	// no key, the signed one is an entry of a table row, so the two lists differ.
	r := f.gateContent(t, f.base, f.head)
	requireContentFail(t, r, targetPath(ol, obSlug)+" is not in the signed list")
	requireContentFail(t, r, targetPath(ol, obSlug)+" (row:"+obSlug+") is signed but not changed")
	// A derived path in the signed list is signed but not changed by the class
	// table's account: derived paths are never members.
	derived := ContentEntry{Path: ol.CountsPath, Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"}
	entries := append(append([]ContentEntry(nil), item.Entries...), derived)
	sortContentEntries(entries)
	head := copyTree(t, f.head)
	if err := os.Remove(filepath.Join(head.Root, filepath.FromSlash(contentPath(forged.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	more := f.reseal(t, f.base, head, ContentChange{Entries: entries, Projects: item.Projects})
	f.signedContent(t, head, more)
	requireContentFail(t, f.gateContent(t, f.base, head), ol.CountsPath+" is signed but not changed")
}

// Condition 3: recipe files are refused in content-v1.
func TestContentRecipeFilesRefused(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	paths := recipePaths(obSlug)
	if len(paths) == 0 {
		t.Fatal("no recipe path")
	}
	f.signedContent(t, f.head, item)
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(paths[0])), []byte("{}\n"))
	requireContentFail(t, f.gateContent(t, f.base, f.head), paths[0]+" has no content class")
}

// Condition 1: tag files and additions entries only for a slug of the batch.
func TestContentTagFilesAndAdditionsOnlyForBatchSlugs(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	layout := DefaultLayout()
	state := func(head Tree) *onboardingState {
		cls, err := Classify(layout, f.base, head)
		if err != nil {
			t.Fatal(err)
		}
		paths, err := ChangedPaths(f.base, head)
		if err != nil {
			t.Fatal(err)
		}
		st, err := newOnboardingState(layout, f.base, head, cls, paths)
		if err != nil {
			t.Fatal(err)
		}
		return st
	}
	slugs := map[string]bool{obSlug: true}

	own := copyTree(t, f.head)
	putAdditions(t, own, "2026-10-01", obSlug)
	entries, problems := state(own).contentEntries(slugs, "")
	// The fixture README is not regenerated for the additions this test adds:
	// that derived file is the regeneration check's, not this test's.
	var rest []string
	for _, p := range problems {
		if !strings.HasPrefix(p, "README.md has no content class") {
			rest = append(rest, p)
		}
	}
	problems = rest
	if len(problems) > 0 {
		t.Fatalf("the batch's own addition is refused: %v", problems)
	}
	var tag, add bool
	for _, e := range entries {
		switch {
		case e.Path == coveragereport.PinnedTagsDir+"/"+coveragereport.TagFileName(obSlug) && e.Class == ContentClassOwned:
			tag = true
		case e.Path == coveragereport.PinnedAdditionsPath && e.Class == ContentClassEntry && e.Key == "addition:"+obSlug:
			add = true
		}
	}
	if !tag || !add {
		t.Fatalf("entries %+v lack the tag file (%v) or the addition (%v)", entries, tag, add)
	}

	foreign := copyTree(t, f.head)
	putAdditions(t, foreign, "2026-10-01", obOtherSlug)
	if _, problems := state(foreign).contentEntries(slugs, ""); len(problems) == 0 || !strings.Contains(strings.Join(problems, ";"), "outside the batch") {
		t.Fatalf("an addition and tag file of another slug: %v", problems)
	}
	tagOnly := copyTree(t, f.head)
	writeFile(t, filepath.Join(tagOnly.Root, filepath.FromSlash(coveragereport.PinnedTagsDir), coveragereport.TagFileName(obOtherSlug)), []byte(addTags))
	if _, problems := state(tagOnly).contentEntries(slugs, ""); len(problems) == 0 || !strings.Contains(strings.Join(problems, ";"), "outside the batch") {
		t.Fatalf("a tag file of another slug: %v", problems)
	}
	if _, problems := state(tagOnly).contentEntries(map[string]bool{obOtherSlug: true, obSlug: true}, ""); len(problems) != 0 {
		t.Fatalf("the tag file of a batch slug is refused: %v", problems)
	}
}

// Condition 21 (rows h to l): a derived file is checked against the base's
// regeneration of the head, never against the signature.
func TestDerivedFileMustEqualRegeneration(t *testing.T) {
	t.Parallel()
	ol := DefaultLayout().Onboarding
	for label, rel := range map[string]string{
		"crd targets table":        ol.DocsDir + "/" + docstables.CRDTargetsPath,
		"custom resources table":   ol.DocsDir + "/" + docstables.CustomResourcesPath,
		"support inventory (md)":   inventoryMD,
		"support inventory (json)": inventoryJSON,
		"corpus attestation":       cncfAttestPath,
	} {
		f, _, _ := newContentFixture(t)
		path := filepath.Join(f.head.Root, filepath.FromSlash(rel))
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		writeFile(t, path, append(raw, []byte(" \n")...))
		if r := f.gateContent(t, f.base, f.head); r.Passed() {
			t.Fatalf("%s: a derived file that is not its regeneration passed", label)
		}
	}
}

// Condition 6: a counts file that is not the regeneration refuses.
func TestContentStaleCountsRefused(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	writeCounts(t, f.base)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	f.signedContent(t, f.head, item)
	writeCounts(t, f.head)
	requirePass(t, f.gateContent(t, f.base, f.head))
	stale := copyTree(t, f.head)
	writeFile(t, filepath.Join(stale.Root, filepath.FromSlash(DefaultLayout().Onboarding.CountsPath)), []byte("{\"stale\": true}\n"))
	requireContentFail(t, f.gateContent(t, f.base, stale), "coverage-counts")
}

// Condition 5: the head pack is the base pack with only the registryDigest
// value replaced; a spelling edit the member-wise comparison cannot see
// refuses.
func TestContentPackWhitespaceEditRefused(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	path := filepath.Join(f.head.Root, filepath.FromSlash(cncfRulesPath))
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, append(raw, '\n'))
	requireContentFail(t, f.gateContent(t, f.base, f.head), "pack file")
}

// Condition 2: the head table is canonical(main + the signed entries), as a
// comparison of bytes, with a position that is fixed by the slug order.
func TestContentTableIsMainPlusSignedEntries(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	layout := DefaultLayout()
	cls, err := Classify(layout, f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ChangedPaths(f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newOnboardingState(layout, f.base, f.head, cls, paths)
	if err != nil {
		t.Fatal(err)
	}
	entries, problems := st.contentEntries(map[string]bool{obSlug: true}, "")
	if len(problems) > 0 {
		t.Fatal(problems)
	}
	if why := st.contentTableProblem(entries); why != "" {
		t.Fatalf("the table of the fixture is not main plus its entries: %s", why)
	}
	var withoutRow []ContentEntry
	for _, e := range entries {
		if e.Key != "row:"+obSlug {
			withoutRow = append(withoutRow, e)
		}
	}
	if why := st.contentTableProblem(withoutRow); why == "" {
		t.Fatal("a table with a row that no entry names matched main plus the entries")
	}
	wrongHead := append([]ContentEntry(nil), entries...)
	for i := range wrongHead {
		if wrongHead[i].Key == "row:"+obSlug {
			wrongHead[i].Head = obLedger
		}
	}
	if why := st.contentTableProblem(wrongHead); why == "" {
		t.Fatal("an entry whose head digest is not the head row matched")
	}
}

// Condition 2: two rows swapped is not a table the loader reads.
func TestContentTwoRowsSwappedRefused(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	ol := DefaultLayout().Onboarding
	raw, err := f.head.Read(ol.TablePath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	projects, reserved, err := customresources.LoadTable(raw)
	if err != nil {
		t.Fatal(err)
	}
	for i := range projects {
		if projects[i].Slug == obSlug {
			j := i - 1
			if i == 0 {
				j = 1
			}
			if j < len(projects) {
				projects[i], projects[j] = projects[j], projects[i]
			}
			break
		}
	}
	swapped, err := customresources.CanonicalTable(projects, reserved)
	if err != nil {
		t.Fatal(err)
	}
	if string(swapped) == string(raw) {
		t.Fatal("the fixture row is first: nothing to swap")
	}
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(ol.TablePath)), swapped)
	r := f.gateContent(t, f.base, f.head)
	if r.Passed() {
		t.Fatal("a table with two rows swapped passed")
	}
	if c, _ := check(r, CheckOnboarding); c.OK {
		t.Fatalf("the onboarding check passed: %+v", c)
	}
}

// Section 5: the entry of one pull request is not the entry of another; a file
// that names a change digest the pull request does not produce refuses.
func TestBundleEntryUsedInOtherPRRefused(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	ol := DefaultLayout().Onboarding
	itemA := f.contentItem(t, f.base, f.head, f.draft.Projects)
	hB := copyTree(t, f.base)
	f.landOther(t, hB, obOtherGroup, nil)
	other := &onboardingFixture{base: f.base, head: hB}
	projB := other.project(obOtherSlug, OnboardingKindNew, obOtherGroup)
	itemB := f.contentItem(t, f.base, hB, []OnboardingProject{projB})
	if itemA.ChangeDigest == itemB.ChangeDigest {
		t.Fatal("two different changes, one digest")
	}
	raw := f.key.signContent(t, f.contentRecord(itemA, itemB))
	// Pull request A, under its own name: its entry is the signed one.
	f.writeContent(t, f.head, itemA.ChangeDigest, raw)
	requirePass(t, f.gateContent(t, f.base, f.head))
	// Pull request A carrying the file of B: the name says B's change, the
	// change is A's.
	asB := copyTree(t, f.head)
	if err := os.Remove(filepath.Join(asB.Root, filepath.FromSlash(contentPath(itemA.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	f.writeContent(t, asB, itemB.ChangeDigest, raw)
	r := f.gateContent(t, f.base, asB)
	// The signed entries are B's, so the change set differs from the signed
	// list before the digest comparison is reached: the refusal names the
	// path with no class or the entry that is not signed.
	requireContentFail(t, r, "has no content class")
	// A file that names no entry of its bundle.
	none := copyTree(t, f.head)
	if err := os.Remove(filepath.Join(none.Root, filepath.FromSlash(contentPath(itemA.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(none.Root, filepath.FromSlash(ol.Dir+"/cb-"+strings.Repeat("9", 64)+".json")), raw)
	if r := f.gateContent(t, f.base, none); r.Passed() {
		t.Fatal("a file named after no entry of its bundle passed")
	}
}

// The envelope is consumed when its file is in the base (condition 25): the
// same change cannot be admitted twice, and another entry of the same signed
// bundle is not affected.
func TestContentSameChangeCannotLandTwice(t *testing.T) {
	t.Parallel()
	f, item, _ := newContentFixture(t)
	requirePass(t, f.gateContent(t, f.base, f.head))
	// Main now holds the file; the same change again is refused.
	landed := copyTree(t, f.head)
	again := copyTree(t, landed)
	if err := os.Remove(filepath.Join(again.Root, filepath.FromSlash(contentPath(item.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	// Replayed after a revert: base holds the file, head adds nothing new.
	requireContentFail(t, f.gateContent(t, landed, again), "may not be removed")
	hB := copyTree(t, f.base)
	f.landOther(t, hB, obOtherGroup, nil)
	other := &onboardingFixture{base: f.base, head: hB}
	itemB := f.contentItem(t, f.base, hB, []OnboardingProject{other.project(obOtherSlug, OnboardingKindNew, obOtherGroup)})
	two := f.key.signContent(t, f.contentRecord(item, itemB))
	envA, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), two)
	if err != nil {
		t.Fatal(err)
	}
	envB, err := decodeOnboardingFile(contentFileName(itemB.ChangeDigest), two)
	if err != nil {
		t.Fatal(err)
	}
	baseFiles := map[string][]byte{contentFileName(item.ChangeDigest): two}
	if why := refuseOnboarding(envA, baseFiles); !strings.Contains(why, "already in the base") {
		t.Fatalf("the same change twice: %q", why)
	}
	if why := refuseOnboarding(envB, baseFiles); why != "" {
		t.Fatalf("another change of the same bundle is refused: %q", why)
	}
	if len(envA.Record.Projects) != 1 || envA.Record.Projects[0].Slug != obSlug || len(envB.Record.Projects) != 1 || envB.Record.Projects[0].Slug != obOtherSlug {
		t.Fatalf("a file is scoped to its own change: %+v / %+v", envA.Record.Projects, envB.Record.Projects)
	}
}

// Condition 7: every reader of onboarding files decodes content-bound ones.
func TestContentReadersDispatch(t *testing.T) {
	t.Parallel()
	f, item, raw := newContentFixture(t)
	name := contentFileName(item.ChangeDigest)
	env, err := decodeOnboardingFile(name, raw)
	if err != nil {
		t.Fatal(err)
	}
	keys := fixtureKeys(t, f)
	// Replay, forward-only rule and bot caps (onboarding_gate.go, onboarding_bot.go).
	if why := botOnboardingLimits(env, keys, map[string][]byte{name: raw}, gateNow, false); why != "" {
		t.Fatalf("an owner content-bound file counts as a bot batch: %q", why)
	}
	later, _ := f.tryRecord(t)
	later.BatchID = "ob-20261003-2"
	later.DecidedAt = f.signedAt.Add(time.Hour).UTC().Format("2006-01-02T15:04:05Z")
	later.NotAfter = f.signedAt.Add(time.Hour + ContentSignerValidity).UTC().Format("2006-01-02T15:04:05Z")
	baseFiles := map[string][]byte{"ob-20261003-2.json": f.key.signOnboarding(t, later)}
	if why := refuseOnboarding(env, baseFiles); !strings.Contains(why, "same time or later") {
		t.Fatalf("a v1 batch decided later in the base does not refuse the content-bound change: %q", why)
	}
	// Retention (onboarding_gate.go): the file stays 14 days after notAfter.
	base := copyTree(t, f.head)
	head := copyTree(t, f.base)
	opts := Options{Layout: DefaultLayout(), Base: base, Head: head, Now: gateNow, ApprovalKeysDigest: pinnedKeysDigest(t, base)}
	if why := onboardingPathReason(opts, contentPath(item.ChangeDigest), nil); !strings.Contains(why, "14 days") {
		t.Fatalf("an unexpired content-bound file may be removed: %q", why)
	}
	opts.Now = f.signedAt.Add(ContentSignerValidity + OnboardingRetention + time.Hour)
	if why := onboardingPathReason(opts, contentPath(item.ChangeDigest), nil); why != "" {
		t.Fatalf("a content-bound file after its retention may not be removed: %q", why)
	}
	// An unreadable file under the content schema is not removable (fail closed).
	broken := copyTree(t, f.base)
	writeFile(t, filepath.Join(broken.Root, filepath.FromSlash(contentPath(item.ChangeDigest))), []byte(strings.Replace(string(raw), `"kind": "onboarding"`, `"kind": "onboardinx"`, 1)))
	opts = Options{Layout: DefaultLayout(), Base: broken, Head: head, Now: f.signedAt.Add(ContentSignerValidity + OnboardingRetention + time.Hour)}
	if why := onboardingPathReason(opts, contentPath(item.ChangeDigest), nil); why == "" {
		t.Fatal("a content-bound file that does not decode was removable")
	}
}

// Condition 19: a dependency entry names a thing that must not move; it is
// stale when it moved on main and refused when the change moves it.
func TestContentDependencyEntryMustNotChange(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	layout := DefaultLayout()
	cls, err := Classify(layout, f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	paths, err := ChangedPaths(f.base, f.head)
	if err != nil {
		t.Fatal(err)
	}
	st, err := newOnboardingState(layout, f.base, f.head, cls, paths)
	if err != nil {
		t.Fatal(err)
	}
	existing := st.base.projects[0].Slug
	dep, err := st.contentDependency("row:" + existing)
	if err != nil {
		t.Fatal(err)
	}
	if problems := st.contentDependencyProblems([]ContentEntry{dep}); len(problems) != 0 {
		t.Fatalf("an unmoved dependency is refused: %v", problems)
	}
	moved := dep
	moved.Base, moved.Head = obLedger, obLedger
	if problems := st.contentDependencyProblems([]ContentEntry{moved}); len(problems) == 0 || !strings.Contains(strings.Join(problems, ";"), "stale") {
		t.Fatalf("a dependency that moved on main: %v", problems)
	}
	changed := dep
	changed.Head = obLedger
	if err := changed.validate(); err == nil {
		t.Fatal("a dependency whose head is not its base validated")
	}
	if err := dep.validate(); err != nil {
		t.Fatal(err)
	}
}

// L7 (a): one path holds either an owned entry or entry-class entries, never
// both: the class table decides a path once.
func TestContentPathHoldsOneClass(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	ol := DefaultLayout().Onboarding
	mixed := []ContentEntry{
		{Path: ol.TablePath, Key: "", Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"},
		{Path: ol.TablePath, Key: "row:" + obSlug, Class: ContentClassEntry, Base: ContentAbsent, Head: obLedger},
	}
	sortContentEntries(mixed)
	bad := item
	bad.Entries = mixed
	bad.EntryCount = len(mixed)
	bad.ChangeDigest, _ = ContentChangeDigest(mixed)
	bad.Sample, _ = contentSample(bad.ChangeDigest, obNonce, bad.Projects)
	if _, err := SignedContentBytes(f.contentRecord(bad)); err == nil || !strings.Contains(err.Error(), "one class") {
		t.Fatalf("a path with an owned entry beside an entry-class entry: %v", err)
	}
	// Two entry-class entries of one path (two rows of the table) are fine.
	two := []ContentEntry{
		{Path: ol.TablePath, Key: "row:aaa", Class: ContentClassEntry, Base: ContentAbsent, Head: obLedger},
		{Path: ol.TablePath, Key: "row:bbb", Class: ContentClassEntry, Base: ContentAbsent, Head: obLedger},
	}
	ok := item
	ok.Entries = two
	ok.EntryCount = len(two)
	ok.ChangeDigest, _ = ContentChangeDigest(two)
	ok.Sample, _ = contentSample(ok.ChangeDigest, obNonce, ok.Projects)
	if _, err := SignedContentBytes(f.contentRecord(ok)); err != nil {
		t.Fatalf("two rows of one table: %v", err)
	}
}

// L7 (b): a dependency pins a thing that is there. A dependency that pins
// absent to absent names nothing and is refused.
func TestContentDependencyMustPinSomething(t *testing.T) {
	t.Parallel()
	ol := DefaultLayout().Onboarding
	dep := ContentEntry{Path: ol.TablePath, Key: "row:aaa", Class: ContentClassDependency, Base: ContentAbsent, Head: ContentAbsent}
	if err := dep.validate(); err == nil {
		t.Fatal("a dependency of absent to absent validated")
	}
	dep.Base, dep.Head = obLedger, obLedger
	if err := dep.validate(); err != nil {
		t.Fatalf("a dependency that pins a digest: %v", err)
	}
}

// L8: the caps of a bundle fit the file cap: a bundle at every limit encodes to
// at most the size the readers accept, and one entry more than the whole
// bundle may hold refuses by count, not by size.
func TestContentBundleCapsFitTheFileCap(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	ol := DefaultLayout().Onboarding
	longPath := ol.Dir + "/" + strings.Repeat("a", 480) + ".json"
	build := func(perChange, changes int) ContentRecord {
		var bundle []ContentChange
		for c := 0; c < changes; c++ {
			var entries []ContentEntry
			for i := 0; i < perChange; i++ {
				entries = append(entries, ContentEntry{Path: longPath[:len(longPath)-5-4] + string(rune('a'+c)) + string(rune('a'+i/26)) + string(rune('a'+i%26)) + ".json", Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"})
			}
			sortContentEntries(entries)
			ch := item
			ch.Entries, ch.EntryCount = entries, len(entries)
			ch.ChangeDigest, _ = ContentChangeDigest(entries)
			ch.Sample, _ = contentSample(ch.ChangeDigest, obNonce, ch.Projects)
			bundle = append(bundle, ch)
		}
		return f.contentRecord(bundle...)
	}
	max := build(MaxContentBundleEntries/MaxContentBundle, MaxContentBundle)
	raw, err := SignedContentBytes(max)
	if err != nil {
		t.Fatalf("a bundle at the entry cap: %v", err)
	}
	file := f.key.signContent(t, max)
	if len(file) > maxOnboardingBytes || len(raw) > maxOnboardingBytes {
		t.Fatalf("a bundle at its caps is %d bytes, over the file cap %d", len(file), maxOnboardingBytes)
	}
	if _, err := SignedContentBytes(build(MaxContentBundleEntries/MaxContentBundle+1, MaxContentBundle)); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("a bundle over the entry cap: %v", err)
	}
	one := build(MaxContentEntries, 1)
	if _, err := SignedContentBytes(one); err != nil {
		t.Fatalf("one change at the per-change cap: %v", err)
	}
	if len(f.key.signContent(t, one)) > maxOnboardingBytes {
		t.Fatal("a change at the per-change cap does not fit the file cap")
	}
}
