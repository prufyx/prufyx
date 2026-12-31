// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// numberedContentItem is the i-th distinct change of the fixture's project.
func (f *onboardingFixture) numberedContentItem(t *testing.T, item ContentChange, i int) ContentChange {
	t.Helper()
	out := item
	out.Entries = append(append([]ContentEntry(nil), item.Entries...), ContentEntry{Path: fmt.Sprintf("cli/knowledge/extra-fixture-%02d.json", i), Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"})
	sortContentEntries(out.Entries)
	out.EntryCount = len(out.Entries)
	var err error
	if out.ChangeDigest, err = ContentChangeDigest(out.Entries); err != nil {
		t.Fatal(err)
	}
	if out.Sample, err = contentSample(out.ChangeDigest, obNonce, out.Projects); err != nil {
		t.Fatal(err)
	}
	return out
}

// The file is the canonical encoding of its envelope, decodes by schema with
// its own file name and is scoped to the one change its name carries.
func TestContentEnvelopeRoundTripAndCanonical(t *testing.T) {
	t.Parallel()
	f, item, raw := signedFile(t)
	name := contentFileName(item.ChangeDigest)
	env, err := decodeOnboardingFile(name, raw)
	if err != nil {
		t.Fatal(err)
	}
	if env.Schema != ContentSchema || env.Record.BatchID != strings.TrimSuffix(name, ".json") || len(env.Record.Projects) != 1 || env.Record.Projects[0].Slug != obSlug {
		t.Fatalf("view %+v", env.Record)
	}
	if err := verifyOnboardingSignature(env, fixtureKeys(t, f), gateNow); err != nil {
		t.Fatalf("a valid content-bound file does not verify: %v", err)
	}
	for label, mutated := range map[string][]byte{
		"compact":         compactJSON(t, raw),
		"no newline":      bytes.TrimSuffix(raw, []byte("\n")),
		"extra newline":   append(append([]byte(nil), raw...), '\n'),
		"extra space":     bytes.Replace(raw, []byte("  \"schema\""), []byte("   \"schema\""), 1),
		"tab indentation": bytes.ReplaceAll(raw, []byte("  "), []byte("\t")),
		"unknown member":  bytes.Replace(raw, []byte("\"keyId\""), []byte("\"extra\": 1,\n  \"keyId\""), 1),
	} {
		if _, err := decodeOnboardingFile(name, mutated); err == nil {
			t.Fatalf("%s: a file that is not the canonical encoding of its envelope decoded", label)
		}
	}
	// The change digest is stable: the same entries digest the same.
	again, err := ContentChangeDigest(item.Entries)
	if err != nil || again != item.ChangeDigest {
		t.Fatalf("change digest %q (%v), want %q", again, err, item.ChangeDigest)
	}
	moved := append([]ContentEntry(nil), item.Entries...)
	moved[0].Head = "sha256:" + strings.Repeat("2", 64)
	if other, _ := ContentChangeDigest(moved); other == item.ChangeDigest {
		t.Fatal("a changed entry kept the change digest")
	}
}

// The file name is fixed by the change digest: a file under any other name does
// not decode, and the unnamed decoder refuses content-bound files so a reader
// that was not moved fails closed.
func TestContentEnvelopeNameMustBeChangeDigest(t *testing.T) {
	t.Parallel()
	_, item, raw := signedFile(t)
	for _, name := range []string{
		"ob-20261003-1.json", "cb-" + strings.Repeat("0", 64) + ".json", contentFileName(item.ChangeDigest) + ".bak",
		strings.ToUpper(contentFileName(item.ChangeDigest)), "cb-" + strings.TrimPrefix(item.ChangeDigest, "sha256:") + ".JSON",
	} {
		if _, err := decodeOnboardingFile(name, raw); err == nil {
			t.Fatalf("decoded under the name %q", name)
		}
	}
	if _, err := decodeOnboarding(raw); err == nil {
		t.Fatal("the unnamed decoder accepted a content-bound file")
	}
	if got := contentConfirmToken(item.ChangeDigest); got != "cb-"+strings.TrimPrefix(item.ChangeDigest, "sha256:")[:12] {
		t.Fatalf("confirmation token %q", got)
	}
}

// v1, v2 and content-v1 files verify side by side, each in its own domain.
func TestSchemasVerifySideBySide(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	keys := fixtureKeys(t, f)
	v1 := f.key.signOnboarding(t, f.record(t))
	item := f.syntheticContentItem(t)
	content := f.key.signContent(t, f.contentRecord(item))
	v1env, err := decodeOnboardingFile("ob-20261003-1.json", v1)
	if err != nil {
		t.Fatal(err)
	}
	cenv, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), content)
	if err != nil {
		t.Fatal(err)
	}
	for label, env := range map[string]OnboardingEnvelope{"v1": v1env, "content-v1": cenv} {
		if err := verifyOnboardingSignature(env, keys, gateNow); err != nil {
			t.Fatalf("%s no longer verifies beside the other schema: %v", label, err)
		}
	}
	if v1env.content != nil || cenv.content == nil {
		t.Fatal("the schemas were not told apart")
	}
	msg, err := SignedContentBytes(f.contentRecord(item))
	if err != nil || !bytes.HasPrefix(msg, []byte(ContentDomain)) {
		t.Fatalf("content domain missing: %v", err)
	}
	v1msg, err := SignedOnboardingBytes(v1env.Record)
	if err != nil || bytes.HasPrefix(v1msg, []byte(ContentDomain)) {
		t.Fatal("a v1 message in the content domain")
	}
	// The present v1 envelope type cannot read a content-bound file: an old gate
	// fails closed on one.
	var old OnboardingEnvelope
	if err := strictDecode(bytes.TrimSuffix(content, []byte("\n")), &old); err == nil {
		t.Fatal("the v1 envelope type decodes a content-bound file")
	}
}

// A signature made in one domain does not verify in the other: a v1 signature
// inside a content-v1 envelope, and the reverse.
func TestSignaturesDoNotCrossSchemas(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	keys := fixtureKeys(t, f)
	item := f.syntheticContentItem(t)
	crec := f.contentRecord(item)
	v1rec := f.record(t)
	v1env := envelopeOf(t, f.key, v1rec)
	cmsg, err := SignedContentBytes(crec)
	if err != nil {
		t.Fatal(err)
	}
	contentSig := base64.StdEncoding.EncodeToString(ed25519.Sign(f.key.private, cmsg))
	// v1 signature under a content-v1 envelope.
	cenvRaw, err := marshalContentEnvelope(ContentEnvelope{Schema: ContentSchema, Record: crec, KeyID: ApprovalKeyID(f.key.public), Signature: v1env.Signature})
	if err != nil {
		t.Fatal(err)
	}
	cenv, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), cenvRaw)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOnboardingSignature(cenv, keys, gateNow); err == nil {
		t.Fatal("a v1 signature verified inside a content-v1 envelope")
	}
	// content-v1 signature under a v1 envelope.
	v1env.Signature = contentSig
	if err := verifyOnboardingSignature(v1env, keys, gateNow); err == nil {
		t.Fatal("a content-v1 signature verified inside a v1 envelope")
	}
	// A content-v1 record under the v1 schema name, and the reverse, is a strict
	// decode error (mixed members refuse).
	content := f.key.signContent(t, crec)
	if _, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), bytes.Replace(content, []byte(ContentSchema), []byte(OnboardingSchema), 1)); err == nil {
		t.Fatal("a content-bound record under the v1 schema decoded")
	}
	v1 := f.key.signOnboarding(t, f.record(t))
	if _, err := decodeOnboardingFile("ob-20261003-1.json", bytes.Replace(v1, []byte(OnboardingSchema), []byte(ContentSchema), 1)); err == nil {
		t.Fatal("a v1 record under the content-bound schema decoded")
	}
	if _, err := decodeContent(v1); err == nil {
		t.Fatal("a v1 file decodes as content-bound")
	}
	// Members of both schemas in one file refuse.
	mixed := bytes.Replace(content, []byte("\"decidedAt\""), []byte("\"batchId\": \"ob-20261003-1\",\n    \"decidedAt\""), 1)
	if _, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), mixed); err == nil {
		t.Fatal("a file with members of both schemas decoded")
	}
}

// The class of a path is the gate's: a signed entry may not declare one the
// format does not admit, and the shape of every entry is bounded.
func TestContentEntryShapeRefused(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	resign := func(entries []ContentEntry) error {
		bad := item
		sortContentEntries(entries)
		bad.Entries = entries
		bad.EntryCount = len(entries)
		bad.ChangeDigest, _ = ContentChangeDigest(entries)
		bad.Sample, _ = contentSample(bad.ChangeDigest, obNonce, bad.Projects)
		_, err := SignedContentBytes(f.contentRecord(bad))
		return err
	}
	for _, class := range []string{"derived", "owned ", "", "Owned", "refused", "recipe"} {
		entries := append([]ContentEntry(nil), item.Entries...)
		entries[0].Class = class
		if err := resign(entries); err == nil {
			t.Fatalf("a signed entry of class %q was accepted", class)
		}
	}
	mutate := map[string]func(*ContentEntry){
		"mode 100755":        func(e *ContentEntry) { e.HeadMode = "100755" },
		"owned with a key":   func(e *ContentEntry) { e.Class, e.Key, e.HeadMode = ContentClassOwned, "row:x", "100644" },
		"absent with a mode": func(e *ContentEntry) { e.Head, e.HeadMode = ContentAbsent, "100644" },
		"unchanged file":     func(e *ContentEntry) { e.Base, e.BaseMode, e.Head, e.HeadMode = obLedger, "100644", obLedger, "100644" },
		"bad digest":         func(e *ContentEntry) { e.Head = "sha256:xyz" },
		"bad path":           func(e *ContentEntry) { e.Path = "../escape.json" },
		"bad key":            func(e *ContentEntry) { e.Key = "table:x" },
	}
	for label, edit := range mutate {
		entries := append([]ContentEntry(nil), item.Entries...)
		edit(&entries[1])
		if err := resign(entries); err == nil {
			t.Fatalf("%s: a malformed entry was accepted", label)
		}
	}
	// A dependency changes nothing: base equals head.
	dep := ContentEntry{Path: DefaultLayout().Onboarding.TablePath, Key: "row:other", Class: ContentClassDependency, Base: obLedger, Head: obLedger}
	if err := resign(append(append([]ContentEntry(nil), item.Entries...), dep)); err != nil {
		t.Fatalf("a valid dependency is refused: %v", err)
	}
	dep.Head = ContentAbsent
	if err := resign(append(append([]ContentEntry(nil), item.Entries...), dep)); err == nil {
		t.Fatal("a dependency that changes was accepted")
	}
}

// A bundle, an entry list and the strings in them have bounds, and a duplicate,
// an unsorted list or a wrong count refuses.
func TestContentBundleAndListBounds(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	rec := f.contentRecord(item)
	if _, err := SignedContentBytes(rec); err != nil {
		t.Fatalf("a valid record is refused: %v", err)
	}
	over := rec
	over.Bundle = nil
	for i := 0; i <= MaxContentBundle; i++ {
		over.Bundle = append(over.Bundle, f.numberedContentItem(t, item, i))
	}
	sortBundle := func(r *ContentRecord) { *r = f.contentRecord(r.Bundle...) }
	sortBundle(&over)
	if _, err := SignedContentBytes(over); err == nil || !strings.Contains(err.Error(), "bundle") {
		t.Fatalf("a bundle over the cap: %v", err)
	}
	over.Bundle = over.Bundle[:MaxContentBundle]
	if _, err := SignedContentBytes(over); err != nil {
		t.Fatalf("a bundle at the cap is refused: %v", err)
	}
	empty := rec
	empty.Bundle = nil
	if _, err := SignedContentBytes(empty); err == nil || !strings.Contains(err.Error(), "bundle") {
		t.Fatalf("an empty bundle: %v", err)
	}
	long := item
	long.Entries = nil
	for i := 0; i <= MaxContentEntries; i++ {
		long.Entries = append(long.Entries, ContentEntry{Path: fmt.Sprintf("cli/internal/extract/crdversions/target-x%04d.json", i), Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"})
	}
	long.EntryCount = len(long.Entries)
	long.ChangeDigest, _ = ContentChangeDigest(long.Entries)
	if _, err := SignedContentBytes(f.contentRecord(long)); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("an entry list over the cap: %v", err)
	}
	twice := item
	twice.Entries = append(append([]ContentEntry(nil), item.Entries...), item.Entries[0])
	sortContentEntries(twice.Entries)
	twice.EntryCount = len(twice.Entries)
	twice.ChangeDigest, _ = ContentChangeDigest(twice.Entries)
	if _, err := SignedContentBytes(f.contentRecord(twice)); err == nil {
		t.Fatal("a duplicate entry was accepted")
	}
	unsorted := item
	unsorted.Entries = append([]ContentEntry(nil), item.Entries...)
	unsorted.Entries[0], unsorted.Entries[1] = unsorted.Entries[1], unsorted.Entries[0]
	unsorted.ChangeDigest, _ = ContentChangeDigest(unsorted.Entries)
	if _, err := SignedContentBytes(f.contentRecord(unsorted)); err == nil {
		t.Fatal("an unsorted entry list was accepted")
	}
	count := item
	count.EntryCount++
	if _, err := SignedContentBytes(f.contentRecord(count)); err == nil {
		t.Fatal("an entry count that is not the list length was accepted")
	}
	wrong := item
	wrong.ChangeDigest = "sha256:" + strings.Repeat("1", 64)
	if _, err := SignedContentBytes(f.contentRecord(wrong)); err == nil {
		t.Fatal("a change digest that is not the digest of the entries was accepted")
	}
	if _, err := SignedContentBytes(f.contentRecord(item, item)); err == nil {
		t.Fatal("the same change twice in one bundle was accepted")
	}
	for _, kind := range []string{"rule", "lineAttestation", "gatePaths", "batch", "", "Onboarding"} {
		bad := f.contentRecord(item)
		bad.Kind = kind
		if _, err := SignedContentBytes(bad); err == nil {
			t.Fatalf("kind %q was accepted", kind)
		}
	}
	badSample := item
	badSample.Sample = []int{99}
	if _, err := SignedContentBytes(f.contentRecord(badSample)); err == nil {
		t.Fatal("a sample out of range was accepted")
	}
}

// A bundle of two changes: each file names its own change and reads as that
// change alone; a file whose name is not an entry of its bundle does not decode.
func TestContentBundleFilesAreScopedToTheirName(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	a := f.syntheticContentItem(t)
	b := f.numberedContentItem(t, a, 1)
	raw := f.key.signContent(t, f.contentRecord(a, b))
	for _, item := range []ContentChange{a, b} {
		env, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), raw)
		if err != nil {
			t.Fatal(err)
		}
		if env.Record.ChangeSetDigest != item.ChangeDigest || env.content == nil || env.content.env.Record.Bundle[env.content.item].ChangeDigest != item.ChangeDigest {
			t.Fatalf("the view of %s is not scoped to its change: %+v", item.ChangeDigest, env.Record)
		}
	}
	if _, err := decodeOnboardingFile(contentFileName("sha256:"+strings.Repeat("9", 64)), raw); err == nil {
		t.Fatal("a file named after no change of its bundle decoded")
	}
	envA, _ := decodeOnboardingFile(contentFileName(a.ChangeDigest), raw)
	envB, _ := decodeOnboardingFile(contentFileName(b.ChangeDigest), raw)
	if sameOnboarding(envA, envB) {
		t.Fatal("two changes of one signature are the same decision")
	}
	if !sameOnboarding(envA, envA) {
		t.Fatal("a change is not the same decision as itself")
	}
}

// Owner tier only, one pinned key, the window of at most 72 hours and the clock.
func TestContentSignatureRules(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	keys := fixtureKeys(t, f)
	name := contentFileName(item.ChangeDigest)
	verify := func(rec ContentRecord, key testApprovalKey, at time.Time) error {
		raw := key.signContent(t, rec)
		env, err := decodeOnboardingFile(name, raw)
		if err != nil {
			return err
		}
		return verifyOnboardingSignature(env, keys, at)
	}
	rec := f.contentRecord(item)
	if err := verify(rec, f.key, gateNow); err != nil {
		t.Fatalf("a valid signature is refused: %v", err)
	}
	if err := verify(rec, newApprovalKey(t), gateNow); err == nil {
		t.Fatal("a signature by a key that is not pinned verified")
	}
	late := rec
	late.NotAfter = f.signedAt.Add(MaxOnboardingValidity + time.Second).UTC().Format("2006-01-02T15:04:05Z")
	if err := verify(late, f.key, gateNow); err == nil {
		t.Fatal("a window over 72 hours verified")
	}
	if err := verify(rec, f.key, f.signedAt.Add(ContentSignerValidity)); err == nil {
		t.Fatal("an expired approval verified")
	}
	if err := verify(rec, f.key, f.signedAt.Add(-time.Hour)); err == nil {
		t.Fatal("an approval decided in the future verified")
	}
	other := rec
	other.Identity = "not-an-owner"
	if err := verify(other, f.key, gateNow); err == nil {
		t.Fatal("an identity that is not an owner verified")
	}
	declined := rec
	declined.Decision = "reject"
	if err := verify(declined, f.key, gateNow); err == nil {
		t.Fatal("a decision other than approve verified")
	}
}

// A content-bound file under a bot-tier key refuses whatever the identity: the
// bot tier is not accepted by content-v1.
func TestContentUnderBotKeyRefused(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	bot := newApprovalKey(t)
	pinTiers(t, f.key, bot, f.base, f.head)
	keys := fixtureKeys(t, f)
	for _, identity := range []string{botLogin, obOwner} {
		rec := f.contentRecord(item)
		rec.Identity = identity
		env, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), bot.signContent(t, rec))
		if err != nil {
			t.Fatal(err)
		}
		if err := verifyOnboardingSignature(env, keys, gateNow); err == nil || !strings.Contains(err.Error(), "owner") {
			t.Fatalf("a content-bound approval under a bot-tier key (identity %s) verified: %v", identity, err)
		}
	}
	rec := f.contentRecord(item)
	rec.Identity = botLogin
	env, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), f.key.signContent(t, rec))
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyOnboardingSignature(env, keys, gateNow); err == nil {
		t.Fatal("a bot identity under an owner key verified")
	}
}

// A v2 bot batch is admitted beside a content-v1 owner file in the base: the
// history readers decode it and the counts agree.
func TestV2BotBatchAdmittedBesideContentFile(t *testing.T) {
	t.Parallel()
	var name string
	a := newAdmissionFixture(t, func(f *onboardingFixture, bot testApprovalKey) {
		item := f.syntheticContentItem(t)
		name = contentFileName(item.ChangeDigest)
		raw := f.key.signContent(t, f.contentRecord(item))
		writeContent(t, f.base, item.ChangeDigest, raw)
		writeContent(t, f.head, item.ChangeDigest, raw)
	})
	if _, base, err := onboardingFiles(a.opts); err != nil || len(base) != 1 {
		t.Fatalf("the base files: %d (%v)", len(base), err)
	}
	if err := checkBotAdmission(context.Background(), a.env, a.keys, a.opts, true); err != nil {
		t.Fatalf("a v2 bot batch is refused beside a content-v1 file (%s): %v", name, err)
	}
	a.commitApproval(t)
	r := runGate(t, a.opts)
	requirePass(t, r)
}

// The bot caps count a content-v1 file by its key tier: one under a bot key
// counts as a bot batch, one under an owner key does not.
func TestBotCapsCountContentFilesByTier(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	bot := f.pinBot(t, "2027-01-01T00:00:00Z")
	keys := fixtureKeys(t, f)
	item := f.syntheticContentItem(t)
	files := func(key testApprovalKey, n int) map[string][]byte {
		out := map[string][]byte{}
		for i := 0; i < n; i++ {
			it := f.numberedContentItem(t, item, i)
			rec := f.contentRecord(it)
			if key.public.Equal(bot.public) {
				rec.Identity = botLogin
			}
			out[contentFileName(it.ChangeDigest)] = key.signContent(t, rec)
		}
		return out
	}
	rec := f.record(t)
	rec.Identity = botLogin
	env := envelopeOf(t, bot, rec)
	if why := botOnboardingLimits(env, keys, files(f.key, MaxBotBatchesWeek), gateNow, false); why != "" {
		t.Fatalf("owner-signed content-v1 files were counted as bot batches: %s", why)
	}
	if why := botOnboardingLimits(env, keys, files(bot, MaxBotBatchesWeek), gateNow, false); !strings.Contains(why, "O8c") {
		t.Fatalf("bot-signed content-v1 files were not counted: %q", why)
	}
	if why := botOnboardingLimits(env, keys, files(bot, MaxBotBatchesWeek-1), gateNow, false); why != "" {
		t.Fatalf("one batch under the cap is refused: %q", why)
	}
}

// A content-v1 file in the base refuses replay: the same change again, and a
// v1 batch for one of its projects decided at the same time or earlier.
func TestContentFileInBaseRefusesReplay(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	raw := f.key.signContent(t, f.contentRecord(item))
	name := contentFileName(item.ChangeDigest)
	baseFiles := map[string][]byte{name: raw}
	same, err := decodeOnboardingFile(name, raw)
	if err != nil {
		t.Fatal(err)
	}
	if why := refuseOnboarding(same, baseFiles); !strings.Contains(why, "already in the base") {
		t.Fatalf("the same content-bound change again: %q", why)
	}
	rec := f.record(t)
	rec.DecidedAt = f.signedAt.UTC().Format("2006-01-02T15:04:05Z")
	v1 := envelopeOf(t, f.key, rec)
	if why := refuseOnboarding(v1, baseFiles); !strings.Contains(why, "same time or later") {
		t.Fatalf("a v1 batch decided at the same time as a base content-v1 change: %q", why)
	}
	rec.DecidedAt = f.signedAt.Add(time.Minute).UTC().Format("2006-01-02T15:04:05Z")
	if why := refuseOnboarding(envelopeOf(t, f.key, rec), baseFiles); why != "" {
		t.Fatalf("a later v1 batch is refused: %q", why)
	}
	// A base file under a name that is not its change digest is no decision.
	if why := refuseOnboarding(same, map[string][]byte{"cb-" + strings.Repeat("0", 64) + ".json": raw}); strings.Contains(why, "already in the base") {
		t.Fatalf("a base file under a wrong name counted: %q", why)
	}
}

// Retention: a content-v1 file in the base stays 14 days after its notAfter;
// one that does not decode is never removed.
func TestContentFileRetention(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	raw := f.key.signContent(t, f.contentRecord(item))
	path := contentPath(item.ChangeDigest)
	base := copyTree(t, f.head)
	writeContent(t, base, item.ChangeDigest, raw)
	opts := Options{Layout: DefaultLayout(), Base: base, Head: copyTree(t, f.base), Now: gateNow, ApprovalKeysDigest: pinnedKeysDigest(t, base)}
	if why := onboardingPathReason(opts, path, nil); !strings.Contains(why, "14 days") {
		t.Fatalf("an unexpired content-bound file may be removed: %q", why)
	}
	opts.Now = f.signedAt.Add(ContentSignerValidity + OnboardingRetention + time.Hour)
	if why := onboardingPathReason(opts, path, nil); why != "" {
		t.Fatalf("a content-bound file after its retention may not be removed: %q", why)
	}
	broken := copyTree(t, f.head)
	writeContent(t, broken, item.ChangeDigest, []byte(strings.Replace(string(raw), `"kind": "onboarding"`, `"kind": "onboardinx"`, 1)))
	opts = Options{Layout: DefaultLayout(), Base: broken, Head: copyTree(t, f.base), Now: f.signedAt.Add(ContentSignerValidity + OnboardingRetention + time.Hour)}
	if why := onboardingPathReason(opts, path, nil); why == "" {
		t.Fatal("a content-bound file that does not decode was removable")
	}
	same := copyTree(t, base)
	opts = Options{Layout: DefaultLayout(), Base: base, Head: same, Now: gateNow}
	if why := onboardingPathReason(opts, path, nil); !strings.Contains(why, "never changed") {
		t.Fatalf("a content-bound file in both trees: %q", why)
	}
}

// The trust-material rule counts an undecodable onboarding file as a bot
// signature and an owner content-bound file as none.
func TestContentTrustMaterialRule(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	raw := f.key.signContent(t, f.contentRecord(item))
	writeContent(t, f.head, item.ChangeDigest, raw)
	keysPath := filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	writeFile(t, keysPath, append(keysRaw, '\n'))
	r := f.gate(t)
	if c, ok := check(r, CheckBotApprovals); !ok || !c.OK {
		t.Fatalf("an owner content-bound file beside a trust change counted as a bot signature: %+v", c)
	}
	writeContent(t, f.head, item.ChangeDigest, []byte(strings.Replace(string(raw), `"kind": "onboarding"`, `"kind": "onboardinx"`, 1)))
	r = f.gate(t)
	if c, ok := check(r, CheckBotApprovals); !ok || c.OK {
		t.Fatalf("an undecodable content-bound file beside a trust change was not counted: %+v", c)
	}
}

// The gate admits a content-v1 file only for the change it binds: a valid,
// owner-signed file whose entries match no tree of this change refuses, with
// the reason of the comparison, and without the run's tip statement it refuses
// before any comparison. The guard of the car that added the format ("is not
// admitted by this gate") is gone.
func TestGateRefusesContentFileThatBindsAnotherChange(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	raw := f.key.signContent(t, f.contentRecord(item))
	writeContent(t, f.head, item.ChangeDigest, raw)
	r := f.gate(t)
	if r.Passed() {
		t.Fatal("a content-bound file passed the gate as an approval")
	}
	c, ok := check(r, CheckOnboarding)
	if !ok || c.OK || !strings.Contains(c.Detail, "base is the tip") || strings.Contains(c.Detail, "is not admitted by this gate") {
		t.Fatalf("a run without the tip statement does not refuse the content-bound file by that reason: %+v", c)
	}
	r = f.gateContent(t, f.base, f.head)
	if r.Passed() {
		t.Fatal("a content-bound file that binds another change passed")
	}
	if c, ok := check(r, CheckOnboarding); !ok || c.OK || !strings.Contains(c.Detail, "signed head") {
		t.Fatalf("the onboarding check does not refuse the file by the comparison: %+v", c)
	}
	// With the file removed again, only the batch it would have approved is left
	// unapproved: the gate refuses the onboarding for lack of any approval.
	if err := os.Remove(filepath.Join(f.head.Root, filepath.FromSlash(contentPath(item.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	if r := f.gate(t); r.Passed() {
		t.Fatal("an onboarding change without any approval passed")
	}
	// The file also refuses when its name is not its change digest.
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir+"/ob-20261003-1.json")), raw)
	if r := f.gate(t); r.Passed() {
		t.Fatal("a content-bound file under a v1 name passed")
	}
}

func contentSignCLI(f *onboardingFixture, draftPath, keysPath string, keysRaw []byte, identity string, extra ...string) []string {
	return append([]string{"sign", "--onboarding", draftPath, "--base", f.base.Root, "--head", f.head.Root, "--keys", keysPath, "--keys-digest", pinnedDigest(keysRaw), "--identity", identity, "--key-stdin"}, extra...)
}

// The signer: content-v1 only with the explicit flag, off by default; an
// unknown schema and a non-owner identity refuse and write nothing.
func TestContentSignerFlag(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	ol := DefaultLayout().Onboarding
	dir := t.TempDir()
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, mustJSON(t, f.draft))
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	listing := func() []string {
		entries, err := os.ReadDir(filepath.Join(f.head.Root, filepath.FromSlash(ol.Dir)))
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		var out []string
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}
	cbFiles := func() []string {
		var out []string
		for _, n := range listing() {
			if strings.HasPrefix(n, "cb-") {
				out = append(out, n)
			}
		}
		return out
	}
	before := strings.Join(listing(), ",")
	outPath := filepath.Join(dir, ol.Dir, "never.json")
	var keyReader *bytes.Reader
	run := func(identity string, extra ...string) (int, string) {
		env := signerEnv(t, f, func(string) (string, error) { return f.draft.BatchID, nil })
		keyReader = env.stdin.(*bytes.Reader)
		full := int64(keyReader.Len())
		var out, errOut strings.Builder
		code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, identity, extra...), env, DefaultLayout(), &out, &errOut)
		if code != 0 {
			// A refusal never touches the key input (no key is read).
			if got := int64(keyReader.Len()); got != full {
				t.Fatalf("a refused signing consumed the key input: %d of %d bytes left", got, full)
			}
		}
		return code, out.String() + errOut.String()
	}
	if code, out := run(obOwner, "--schema", "v3"); code == 0 || !strings.Contains(out, "schema") {
		t.Fatalf("an unknown schema: %d %s", code, out)
	}
	if code, out := run(obOwner, "--schema", ""); code == 0 {
		t.Fatalf("an empty schema: %d %s", code, out)
	}
	if code, out := run("not-an-owner", "--schema", ContentSchemaFlag); code == 0 || !strings.Contains(out, "owner") {
		t.Fatalf("a non-owner identity signed content-v1: %d %s", code, out)
	}
	if code, out := run(botLogin, "--schema", ContentSchemaFlag); code == 0 || !strings.Contains(out, "owner") {
		t.Fatalf("a bot identity signed content-v1: %d %s", code, out)
	}
	if code, out := run(obOwner, "--schema", ContentSchemaFlag, "--admission-source", "github"); code == 0 || !strings.Contains(out, "admission") {
		t.Fatalf("content-v1 took a bot admission flag: %d %s", code, out)
	}
	if got := cbFiles(); len(got) != 0 {
		t.Fatalf("a refused signing wrote %v", got)
	}
	// The owner's own request, answered with anything but the confirmation
	// token, signs nothing: nothing is written and the key is never read.
	if code, out := run(obOwner, "--schema", ContentSchemaFlag); code == 0 || !strings.Contains(out, "not confirmed") {
		t.Fatalf("an unconfirmed signing: %d %s", code, out)
	}
	if got := cbFiles(); len(got) != 0 {
		t.Fatalf("the signer wrote %v", got)
	}
	// The approval target is never created, and the directory is unchanged as a
	// whole, whatever the refusal. (The review summary is written before the
	// confirmation, by design, and is not an approval.)
	for _, extra := range [][]string{
		{"--schema", ContentSchemaFlag, "--output", outPath},
		{"--schema", ContentSchemaFlag, "--output", outPath, "--valid-for", "1h"},
		{"--schema", ContentSchemaFlag, "--output", outPath, "--valid-for", "73h"},
		{"--schema", ContentSchemaFlag, "--output", outPath, "--valid-for", "10s"},
	} {
		if code, _ := run(obOwner, extra...); code == 0 {
			t.Fatalf("the signer succeeded for %v", extra)
		}
	}
	if _, err := os.Lstat(outPath); err == nil {
		t.Fatalf("a refused signing created %s", outPath)
	}
	if after := strings.Join(listing(), ","); after != before {
		t.Fatalf("the onboarding directory changed: %q to %q", before, after)
	}
	// Supervised mode refuses content-v1 before anything else.
	env := signerEnv(t, f, func(string) (string, error) { return f.draft.BatchID, nil })
	env.supervised = &supervisedInputs{}
	var out strings.Builder
	if code, err := cmdOnboardingSign(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner, "--schema", ContentSchemaFlag)[1:], env, DefaultLayout(), &out); code == 0 || err == nil || !strings.Contains(err.Error(), "supervised") {
		t.Fatalf("supervised mode: %d %v", code, err)
	}
	if after := strings.Join(listing(), ","); after != before {
		t.Fatalf("supervised refusal changed the directory: %q to %q", before, after)
	}
}

// Without the flag the signer writes v1 and nothing content-bound.
func TestContentSignerDefaultOff(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	dir := t.TempDir()
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, mustJSON(t, f.draft))
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	env := signerEnv(t, f, func(string) (string, error) { return f.draft.BatchID, nil })
	var out, errOut strings.Builder
	code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner), env, DefaultLayout(), &out, &errOut)
	if code != 0 {
		t.Fatalf("sign: %d %s %s", code, out.String(), errOut.String())
	}
	files, err := os.ReadDir(filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir)))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range files {
		if strings.HasPrefix(e.Name(), "cb-") {
			t.Fatalf("a content-bound file without the flag: %s", e.Name())
		}
	}
	raw := mustRead(t, filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir), f.draft.BatchID+".json"))
	if !strings.Contains(string(raw), OnboardingSchema) || strings.Contains(string(raw), ContentSchema) {
		t.Fatal("the default signer did not write the v1 file")
	}
}
