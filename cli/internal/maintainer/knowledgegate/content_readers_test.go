// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

const contentUnknownSchema = "prufyx.io/knowledge-approval/content-v2"

// botHistoryError builds the admission fixture by hand, with the history the
// callback leaves in the base and head trees, and returns the error of the bot
// admission preparation (which reads that history).
func botHistoryError(t *testing.T, history func(*onboardingFixture)) error {
	t.Helper()
	f := newOnboardingFixture(t)
	bot := f.pinBot(t, "2027-01-01T00:00:00Z")
	history(f)
	repo := t.TempDir()
	gitIn(t, repo, "init", "--bare", "-q")
	base := admissionCommit(t, repo, f.base, "")
	head := admissionCommit(t, repo, f.head, base)
	gitIn(t, repo, "update-ref", admissionBaseRef, base)
	gitIn(t, repo, "update-ref", admissionHeadRef, head)
	paused := false
	zero := 0
	keyRaw := mustRead(t, filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)))
	keys, err := ParseApprovalKeys(keyRaw)
	if err != nil {
		t.Fatal(err)
	}
	g := &OnboardingGitContext{GitDir: repo, BaseCommit: base, HeadCommit: head, DailyCommits: []DailyCommit{}, Paused: &paused, ObservedAt: gateNow}
	opts := Options{Layout: DefaultLayout(), Base: f.base, Head: f.head, Source: f.src, Now: gateNow, OnboardingGit: g, ApprovalKeysDigest: pinnedDigest(keyRaw), BotLogin: DefaultBotLogin, MaxLoosening: 200, MaxWithdrawPercent: 5, MaxWithdrawProject: 20, MaxDailyLoosening: 50, DailyLoosening: &zero, AdmissionRESTBudget: 900, Author: botLogin, Sender: botLogin}
	rec, _, err := prepareOnboarding(opts.Layout, f.base, f.head, f.draft, obNonce, opts.Layout.Onboarding.Dir+"/"+f.draft.BatchID+".json")
	if err != nil {
		t.Fatal(err)
	}
	rec.Identity, rec.Decision = botLogin, ApprovalDecisionApprove
	rec.DecidedAt, rec.NotAfter = rfc(gateNow), rfc(gateNow.Add(MaxOnboardingValidity))
	patch, err := admissionGit(context.Background(), g, "diff", "--no-ext-diff", "--no-textconv", "--no-color", "--no-renames", base, head, "--")
	if err != nil {
		t.Fatal(err)
	}
	export := OnboardingExportBinding{PlanDigest: CandidateDigest([]byte("plan fixture")), ManifestDigest: CandidateDigest([]byte("manifest fixture")), DraftDigest: CandidateDigest([]byte("draft fixture")), FactsDigest: CandidateDigest([]byte("facts fixture")), BundleDigest: CandidateDigest([]byte("bundle fixture")), ExportLineHash: onboardingLineHash(patch), PublicLineHash: onboardingLineHash(patch)}
	_, err = prepareBotAdmission(context.Background(), opts, keys, rec, export, ApprovalKeyID(bot.public))
	return err
}

// A content-v1 file in the base that does not decode, or is not under its
// change digest name, makes the bot history fail closed.
func TestV2BotHistoryFailsClosedOnBadContentFile(t *testing.T) {
	t.Parallel()
	for label, build := range map[string]func(name string, raw []byte) (string, []byte){
		"undecodable": func(name string, raw []byte) (string, []byte) {
			return name, []byte(strings.Replace(string(raw), `"kind": "onboarding"`, `"kind": "onboardinx"`, 1))
		},
		"misnamed as a batch":  func(_ string, raw []byte) (string, []byte) { return "ob-20261003-9.json", raw },
		"another digest name":  func(_ string, raw []byte) (string, []byte) { return "cb-" + strings.Repeat("0", 64) + ".json", raw },
		"truncated":            func(name string, raw []byte) (string, []byte) { return name, raw[:len(raw)/2] },
		"not the canonical":    func(name string, raw []byte) (string, []byte) { return name, bytes.TrimSuffix(raw, []byte("\n")) },
		"bundle name mismatch": func(_ string, raw []byte) (string, []byte) { return contentFileName(ContentAbsent), raw },
	} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			err := botHistoryError(t, func(f *onboardingFixture) {
				item := f.syntheticContentItem(t)
				name, raw := build(contentFileName(item.ChangeDigest), f.key.signContent(t, f.contentRecord(item)))
				for _, tr := range []Tree{f.base, f.head} {
					writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir), name), raw)
				}
			})
			if err == nil || !strings.Contains(err.Error(), "unreadable historical batch") {
				t.Fatalf("a bad content-v1 file in the base did not fail the bot history closed: %v", err)
			}
		})
	}
}

// The trust-material rule counts a content-v1 file under a bot-tier key and one
// under an unpinned key as a bot signature.
func TestContentTrustMaterialCountsBotAndUnpinnedKeys(t *testing.T) {
	t.Parallel()
	for _, label := range []string{"bot-tier key", "unpinned key"} {
		t.Run(label, func(t *testing.T) {
			t.Parallel()
			f := newOnboardingFixture(t)
			bot := f.pinBot(t, "2027-01-01T00:00:00Z")
			signer, identity := bot, botLogin
			if label == "unpinned key" {
				signer, identity = newApprovalKey(t), obOwner
			}
			item := f.syntheticContentItem(t)
			rec := f.contentRecord(item)
			rec.Identity = identity
			writeContent(t, f.head, item.ChangeDigest, signer.signContent(t, rec))
			keysPath := filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
			writeFile(t, keysPath, append(mustRead(t, keysPath), '\n'))
			r := f.gate(t)
			if c, ok := check(r, CheckBotApprovals); !ok || c.OK {
				t.Fatalf("a content-v1 file under a %s beside a trust change was not counted: %+v", label, c)
			}
		})
	}
}

// An unknown schema of the family (content-v2) is no content-v1 file: every
// reader treats it as it treats any file that does not decode.
func TestUnknownContentSchemaThroughTheReaders(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	name := contentFileName(item.ChangeDigest)
	unknown := func(raw []byte) []byte {
		return bytes.Replace(raw, []byte(ContentSchema), []byte(contentUnknownSchema), 1)
	}
	raw := unknown(f.key.signContent(t, f.contentRecord(item)))
	if contentProbe(raw) {
		t.Fatal("an unknown schema was probed as content-v1")
	}
	if _, err := decodeOnboardingFile(name, raw); err == nil {
		t.Fatal("an unknown schema decoded")
	}
	// Replay: it is no decision, so it refuses nothing.
	rec := f.record(t)
	if why := refuseOnboarding(envelopeOf(t, f.key, rec), map[string][]byte{name: raw}); why != "" {
		t.Fatalf("an undecodable base file refused a replay: %q", why)
	}
	// Retention: removable even before its time, as any file that does not decode.
	base := copyTree(t, f.head)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(contentPath(item.ChangeDigest))), raw)
	opts := Options{Layout: DefaultLayout(), Base: base, Head: copyTree(t, f.base), Now: gateNow}
	if why := onboardingPathReason(opts, contentPath(item.ChangeDigest), nil); why != "" {
		t.Fatalf("retention of an unknown-schema file: %q", why)
	}
	// Caps: not counted.
	bot := f.pinBot(t, "2027-01-01T00:00:00Z")
	keys := fixtureKeys(t, f)
	files := map[string][]byte{}
	for i := 0; i < MaxBotBatchesWeek; i++ {
		it := f.numberedContentItem(t, item, i)
		r := f.contentRecord(it)
		r.Identity = botLogin
		files[contentFileName(it.ChangeDigest)] = unknown(bot.signContent(t, r))
	}
	brec := f.record(t)
	brec.Identity = botLogin
	if why := botOnboardingLimits(envelopeOf(t, bot, brec), keys, files, gateNow, false); why != "" {
		t.Fatalf("unknown-schema files were counted: %q", why)
	}
}

// The remaining two readers of the unknown schema: the bot history refuses it
// and the trust-material rule counts it.
func TestUnknownContentSchemaHistoryAndTrustMaterial(t *testing.T) {
	t.Parallel()
	err := botHistoryError(t, func(f *onboardingFixture) {
		item := f.syntheticContentItem(t)
		raw := bytes.Replace(f.key.signContent(t, f.contentRecord(item)), []byte(ContentSchema), []byte(contentUnknownSchema), 1)
		for _, tr := range []Tree{f.base, f.head} {
			writeContent(t, tr, item.ChangeDigest, raw)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "unreadable historical batch") {
		t.Fatalf("an unknown-schema base file did not fail the bot history closed: %v", err)
	}
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	writeContent(t, f.head, item.ChangeDigest, bytes.Replace(f.key.signContent(t, f.contentRecord(item)), []byte(ContentSchema), []byte(contentUnknownSchema), 1))
	keysPath := filepath.Join(f.head.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	writeFile(t, keysPath, append(mustRead(t, keysPath), '\n'))
	if c, ok := check(f.gate(t), CheckBotApprovals); !ok || c.OK {
		t.Fatalf("an unknown-schema file beside a trust change was not counted: %+v", c)
	}
}

// A well-formed sample that is not the draw of the signed content refuses: the
// sample is a pure function of the record.
func TestContentSampleMustBeTheDraw(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.syntheticContentItem(t)
	item.Projects = nil
	for i := 0; i < 25; i++ {
		p := f.draft.Projects[0]
		p.Slug = fmt.Sprintf("zz-spread-%02d", i)
		item.Projects = append(item.Projects, p)
	}
	var err error
	if item.Sample, err = contentSample(item.ChangeDigest, obNonce, item.Projects); err != nil {
		t.Fatal(err)
	}
	if len(item.Sample) < 2 {
		t.Fatalf("the sample of 25 projects holds %d, want at least 2", len(item.Sample))
	}
	if _, err := SignedContentBytes(f.contentRecord(item)); err != nil {
		t.Fatalf("the drawn sample is refused: %v", err)
	}
	k := len(item.Sample)
	alt := make([]int, k)
	for i := range alt {
		alt[i] = i
	}
	if equalInts(alt, item.Sample) {
		for i := range alt {
			alt[i] = len(item.Projects) - k + i
		}
	}
	wrong := item
	wrong.Sample = alt
	if _, err := SignedContentBytes(f.contentRecord(wrong)); err == nil || !strings.Contains(err.Error(), "not the draw") {
		t.Fatalf("a well-formed sample that is not the draw: %v", err)
	}
	// The same sample under another change digest is not the draw either.
	moved := f.numberedContentItem(t, f.syntheticContentItem(t), 1)
	other := item
	other.ChangeDigest, other.Entries, other.EntryCount = moved.ChangeDigest, moved.Entries, moved.EntryCount
	if _, err := SignedContentBytes(f.contentRecord(other)); err == nil {
		t.Fatal("a sample drawn for another change was accepted")
	}
}
