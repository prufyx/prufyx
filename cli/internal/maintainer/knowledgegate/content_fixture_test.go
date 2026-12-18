// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"
)

// The content-bound approval fixtures: the onboarding fixture of
// onboarding_fixture_test.go plus a synthetic change. The change is a list of
// entries with made-up digests: this revision decides nothing about a tree, so
// the entries need not match one.

// syntheticContentItem is a format-valid content-bound change for the
// fixture's own project whose digests are made up: it matches no tree.
// contentItem (content_gate_fixture_test.go) computes the real one.
func (f *onboardingFixture) syntheticContentItem(t *testing.T) ContentChange {
	t.Helper()
	ol := DefaultLayout().Onboarding
	entries := []ContentEntry{
		{Path: ol.TablePath, Key: "row:" + obSlug, Class: ContentClassEntry, Base: ContentAbsent, Head: obLedger},
		{Path: targetPath(ol, obSlug), Class: ContentClassOwned, Base: ContentAbsent, Head: obLedger, HeadMode: "100644"},
	}
	sortContentEntries(entries)
	digest, err := ContentChangeDigest(entries)
	if err != nil {
		t.Fatal(err)
	}
	item := ContentChange{ChangeDigest: digest, EntryCount: len(entries), Entries: entries, Projects: f.draft.Projects, SummaryDigest: CandidateDigest([]byte("summary"))}
	if item.Sample, err = contentSample(digest, obNonce, item.Projects); err != nil {
		t.Fatal(err)
	}
	return item
}

// contentRecord is the record of a bundle signed at the fixture's time.
func (f *onboardingFixture) contentRecord(items ...ContentChange) ContentRecord {
	bundle := append([]ContentChange(nil), items...)
	sort.Slice(bundle, func(i, j int) bool { return bundle[i].ChangeDigest < bundle[j].ChangeDigest })
	return ContentRecord{
		Bundle: bundle, DecidedAt: f.signedAt.UTC().Format("2006-01-02T15:04:05Z"), Decision: ApprovalDecisionApprove, Identity: obOwner,
		Kind: ContentKindOnboarding, Nonce: obNonce, NotAfter: f.signedAt.Add(ContentSignerValidity).UTC().Format("2006-01-02T15:04:05Z"),
	}
}

// signContent returns the committed file of a content-bound approval signed
// by the key.
func (k testApprovalKey) signContent(t *testing.T, r ContentRecord) []byte {
	t.Helper()
	msg, err := SignedContentBytes(r)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := marshalContentEnvelope(ContentEnvelope{Schema: ContentSchema, Record: r, KeyID: ApprovalKeyID(k.public), Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(k.private, msg))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// signedFile builds and signs a content-bound file for the fixture's own
// project, without touching a tree.
func signedFile(t *testing.T) (*onboardingFixture, ContentChange, []byte) {
	t.Helper()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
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

// contentPath is the envelope path of a change digest.
func contentPath(digest string) string {
	return DefaultLayout().Onboarding.Dir + "/" + contentFileName(digest)
}

// writeContent adds a content-bound file of the change digest to tr.
func writeContent(t *testing.T, tr Tree, digest string, raw []byte) {
	t.Helper()
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(contentPath(digest))), raw)
}

func compactJSON(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		t.Fatal(err)
	}
	return append(buf.Bytes(), '\n')
}

// pinTiers pins an owner key and a bot-tier key in both trees.
func pinTiers(t *testing.T, owner, bot testApprovalKey, trs ...Tree) {
	t.Helper()
	pinKeys(t, tieredKeys(owner, bot, rfc(gateNow.Add(30*24*time.Hour))), trs...)
}

// signerEnv is the environment of the signing command: the fixture's owner
// key on standard input, the fixture's clock, a random nonce and the answer
// the caller gives at the prompt.
func signerEnv(t *testing.T, f *onboardingFixture, confirm func(string) (string, error)) approvalEnv {
	t.Helper()
	return approvalEnv{stdin: bytes.NewReader(f.key.pemKey(t)), now: func() time.Time { return f.signedAt }, checkStdin: func(io.Reader) error { return nil }, confirm: confirm, random: rand.Reader}
}
