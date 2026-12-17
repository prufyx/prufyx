// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// signedFile builds, signs and returns a content-bound file for the fixture's
// own project, without touching a tree.
func signedFile(t *testing.T) (*onboardingFixture, ContentChange, []byte) {
	t.Helper()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	return f, item, f.key.signContent(t, f.contentRecord(item))
}

func fixtureKeys(t *testing.T, f *onboardingFixture) ApprovalKeys {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := ParseApprovalKeysAt(raw, gateNow)
	if err != nil {
		t.Fatal(err)
	}
	return keys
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
	var ce ContentEnvelope
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &ce); err != nil {
		t.Fatal(err)
	}
	for label, mutated := range map[string][]byte{
		"compact":         compactJSON(t, raw),
		"no newline":      bytes.TrimSuffix(raw, []byte("\n")),
		"extra newline":   append(append([]byte(nil), raw...), '\n'),
		"extra space":     bytes.Replace(raw, []byte("  \"schema\""), []byte("   \"schema\""), 1),
		"tab indentation": bytes.ReplaceAll(raw, []byte("  "), []byte("\t")),
	} {
		if _, err := decodeOnboardingFile(name, mutated); err == nil {
			t.Fatalf("%s: a file that is not the canonical encoding of its envelope decoded", label)
		}
	}
}

func compactJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return append(buf.Bytes(), '\n')
}

// The envelope path is fixed by the change digest (condition 25): a file under
// any other name does not decode, and the unnamed decoder refuses content-bound
// files so a reader that was not moved fails closed.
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
}

// The old reader refuses a content-bound file and the content reader refuses a
// v1 file (the downgrade case of the design: an old gate fails closed), and a
// record that mixes the members of both is a strict-decode error.
func TestKindsFromBothTiersStillVerify(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	keys := fixtureKeys(t, f)
	v1 := f.key.signOnboarding(t, f.record(t))
	content := f.key.signContent(t, f.contentRecord(f.contentItem(t, f.base, f.head, f.draft.Projects)))
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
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
	var old OnboardingEnvelope
	if err := strictDecode(bytes.TrimSuffix(content, []byte("\n")), &old); err == nil {
		t.Fatal("the present v1 envelope type decodes a content-bound file: an old gate would not fail closed")
	}
	if _, err := decodeContent(v1); err == nil {
		t.Fatal("a v1 file decodes as content-bound")
	}
	mixed := bytes.Replace(content, []byte(ContentSchema), []byte(OnboardingSchema), 1)
	if _, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), mixed); err == nil {
		t.Fatal("a content-bound record under the v1 schema decoded")
	}
	mixed = bytes.Replace(v1, []byte(OnboardingSchema), []byte(ContentSchema), 1)
	if _, err := decodeOnboardingFile("ob-20261003-1.json", mixed); err == nil {
		t.Fatal("a v1 record under the content-bound schema decoded")
	}
}

// The class of a path is the gate's (condition 20): a signed entry may not
// declare one the gate does not admit, whatever the digest says.
func TestSignerCannotDeclareContentDerived(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	for _, class := range []string{"derived", "owned ", "", "Owned", "refused", "recipe"} {
		entries := append([]ContentEntry(nil), item.Entries...)
		entries[0].Class = class
		bad := item
		bad.Entries = entries
		bad.ChangeDigest, _ = ContentChangeDigest(entries)
		if _, err := SignedContentBytes(f.contentRecord(bad)); err == nil {
			t.Fatalf("a signed entry of class %q was accepted", class)
		}
	}
	derived := ContentEntry{Path: DefaultLayout().Onboarding.CountsPath, Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"}
	entries := append(append([]ContentEntry(nil), item.Entries...), derived)
	sortContentEntries(entries)
	bad := f.reseal(t, f.base, f.head, ContentChange{Entries: entries, Projects: item.Projects})
	head := copyTree(t, f.head)
	f.signedContent(t, head, bad)
	requireContentFail(t, f.gateContent(t, f.base, head), "is signed but not changed")
}

// A bundle, an entry list and the strings in them have bounds (condition 25).
func TestContentBundleCaps(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	rec := f.contentRecord(item)
	if _, err := SignedContentBytes(rec); err != nil {
		t.Fatalf("a valid record is refused: %v", err)
	}
	bundle := func(n int) ContentRecord {
		r := rec
		r.Bundle = nil
		for i := 0; i < n; i++ {
			c := item
			c.ChangeDigest = "sha256:" + strings.Repeat(string(rune('a'+i)), 64)
			r.Bundle = append(r.Bundle, c)
		}
		return r
	}
	if _, err := SignedContentBytes(bundle(MaxContentBundle + 1)); err == nil || !strings.Contains(err.Error(), "bundle") {
		t.Fatalf("a bundle over the cap: %v", err)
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
}

// The same entry twice, an unsorted list and a count that is not the length
// are refused (condition 25: no optional member, no duplicate).
func TestContentSameEntryTwiceRefused(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	twice := item
	twice.Entries = append(append([]ContentEntry(nil), item.Entries...), item.Entries[0])
	sortContentEntries(twice.Entries)
	twice.EntryCount = len(twice.Entries)
	twice.ChangeDigest, _ = ContentChangeDigest(twice.Entries)
	if _, err := SignedContentBytes(f.contentRecord(twice)); err == nil {
		t.Fatal("a duplicate entry was accepted")
	}
	if len(item.Entries) < 2 {
		t.Fatalf("the fixture change has %d entries, want at least two", len(item.Entries))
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
	dup := f.contentRecord(item, item)
	if _, err := SignedContentBytes(dup); err == nil {
		t.Fatal("the same change twice in one bundle was accepted")
	}
}

// Scope (condition 24): this car signs the onboarding kind only.
func TestContentOnlyOnboardingKind(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	for _, kind := range []string{"rule", "lineAttestation", "gatePaths", "batch", "", "Onboarding"} {
		rec := f.contentRecord(item)
		rec.Kind = kind
		if _, err := SignedContentBytes(rec); err == nil {
			t.Fatalf("kind %q was accepted", kind)
		}
	}
}

// Owner tier only, one pinned key, the window of at most 72 hours and the
// clock (conditions 8 and 26).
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

// A bundle under a bot key refuses whatever its length (verdict section 5): the
// bot tier is not accepted by content-v1.
func TestContentBundleUnderBotKeyRefused(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	bot := newApprovalKey(t)
	pinTiers(t, f.key, bot, f.base, f.head)
	keys := fixtureKeys(t, f)
	for _, identity := range []string{botLogin, obOwner} {
		rec := f.contentRecord(item)
		rec.Identity = identity
		raw := bot.signContent(t, rec)
		env, err := decodeOnboardingFile(contentFileName(item.ChangeDigest), raw)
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

// The sample and the summary are functions of the content, never of a base
// (condition 9): the same change on two mains draws and shows the same.
func TestContentSampleAndSummaryIndependentOfBase(t *testing.T) {
	t.Parallel()
	f, item, _ := signedFile(t)
	m1 := copyTree(t, f.base)
	f.landOther(t, m1, obOtherGroup, nil)
	h1 := copyTree(t, m1)
	f.onboardOn(t, m1, h1, nil)
	again := f.contentItem(t, m1, h1, f.draft.Projects)
	if again.ChangeDigest != item.ChangeDigest || again.SummaryDigest != item.SummaryDigest || !equalInts(again.Sample, item.Sample) {
		t.Fatalf("the change on a moved main differs: %+v vs %+v", again, item)
	}
}
