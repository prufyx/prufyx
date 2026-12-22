// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Content-bound approvals (schema content-v1): the format of the file. One
// owner signature binds the content of a change, never a commit, a tree or the
// sha of main: a digest of the entries the change makes, each with the digest
// of what it replaces and the digest of what it becomes. This file holds the
// envelope, its canonical encoding, the strict decode, its own signature
// domain and the change digest. It decides nothing about a tree: the gate does
// not admit a content-bound file in this revision (onboarding_gate.go refuses
// it), and the checks that would admit one are a later change.
//
// An envelope holds a bundle: the signed list of the changes (one per pull
// request) a single signature covers. Every pull request adds its own copy of
// the file at cb-<its change digest>.json.
const (
	// ContentSchema is the schema of the committed file.
	ContentSchema = "prufyx.io/knowledge-approval/content-v1"
	// ContentSchemaFlag is the signer's name for the schema.
	ContentSchemaFlag = "content-v1"
	// ContentDomain prefixes the signed bytes. It is shared with no other
	// signature domain, so a content-bound signature never verifies as an
	// onboarding batch, an approval or a batch, and the reverse.
	ContentDomain = "prufyx.approval.content.v1\x00"
	// ContentKindOnboarding is the one kind this schema signs.
	ContentKindOnboarding = "onboarding"
	// ContentAbsent is the digest of a file or entry that does not exist on
	// one side. No content hashes to it.
	ContentAbsent = "sha256:0000000000000000000000000000000000000000000000000000000000000000"
	// MaxContentBundle bounds the changes one signature covers; MaxContentEntries
	// bounds the entries of one change; MaxContentBundleEntries bounds the
	// entries of the whole file. They are constants, not settings.
	MaxContentBundle        = 8
	MaxContentEntries       = 512
	MaxContentBundleEntries = 512
	// ContentSignerValidity is the window the signer signs for unless told
	// otherwise; MaxOnboardingValidity (72 hours) is the cap the gate holds.
	ContentSignerValidity = 24 * time.Hour

	// ContentRevokedDir is the directory, inside the onboarding directory, of
	// the revocation files (content_gate.go).
	ContentRevokedDir = "revoked"

	// The classes of a signed entry. The class of a path is decided by the
	// gate, never by the signer; the format admits exactly these three.
	ContentClassOwned      = "owned"
	ContentClassEntry      = "entry"
	ContentClassDependency = "dependency"

	contentRegularMode  = "100644"
	contentChangeDomain = "prufyx.approval.content.v1/change\x00"
	contentEntryDomain  = "prufyx.approval.content.v1/entry\x00"
	contentSampleDomain = "prufyx.approval.content.v1/sample\x00"
)

var (
	contentFileRE    = regexp.MustCompile(`^cb-([0-9a-f]{64})\.json$`)
	contentRevokedRE = regexp.MustCompile(`^[0-9a-f]{64}\.revoked$`)
	contentKeyRE     = regexp.MustCompile(`^(row|reserved|addition):[a-z0-9][a-z0-9.-]{0,252}$`)
	// contentBaseSHARE is the form of the base commit a run reports.
	contentBaseSHARE = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// ContentEntry is one thing a change makes: a file it owns, or one entry of a
// shared file (a table row, a reserved record, an addition), or a dependency
// that must not move. Base is what main holds now, Head what the change
// leaves; both are digests, ContentAbsent for nothing.
type ContentEntry struct {
	Base     string `json:"base"`
	BaseMode string `json:"baseMode"`
	Class    string `json:"class"`
	Head     string `json:"head"`
	HeadMode string `json:"headMode"`
	Key      string `json:"key"`
	Path     string `json:"path"`
}

// ContentChange is the signed content of one pull request.
type ContentChange struct {
	ChangeDigest  string              `json:"changeDigest"`
	EntryCount    int                 `json:"entryCount"`
	Entries       []ContentEntry      `json:"entries"`
	Projects      []OnboardingProject `json:"projects"`
	Sample        []int               `json:"sample"`
	SummaryDigest string              `json:"summaryDigest"`
}

// ContentRecord is the signed content: a bundle of changes. It carries no
// base or head commit, tree or sha of main.
type ContentRecord struct {
	Bundle    []ContentChange `json:"bundle"`
	DecidedAt string          `json:"decidedAt"`
	Decision  string          `json:"decision"`
	Identity  string          `json:"identity"`
	Kind      string          `json:"kind"`
	Nonce     string          `json:"nonce"`
	NotAfter  string          `json:"notAfter"`
}

// ContentEnvelope is the committed file.
type ContentEnvelope struct {
	Schema    string        `json:"schema"`
	Record    ContentRecord `json:"record"`
	KeyID     string        `json:"keyId"`
	Signature string        `json:"signature"`
}

// contentView is a content-bound file read for one pull request: the whole
// envelope and the index of the bundle item the file name names.
type contentView struct {
	env  ContentEnvelope
	item int
}

func contentFileName(digest string) string {
	return "cb-" + strings.TrimPrefix(digest, "sha256:") + ".json"
}

// contentDigestOfName returns the change digest a file name names.
func contentDigestOfName(name string) (string, bool) {
	m := contentFileRE.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	return "sha256:" + m[1], true
}

// contentConfirmToken is what the owner types to sign: the start of the
// change digest, so the confirmation names the change and not a counter.
func contentConfirmToken(digest string) string {
	return "cb-" + strings.TrimPrefix(digest, "sha256:")[:12]
}

func contentEntryLess(a, b ContentEntry) bool {
	if a.Path != b.Path {
		return a.Path < b.Path
	}
	return a.Key < b.Key
}

func sortContentEntries(entries []ContentEntry) {
	sort.Slice(entries, func(i, j int) bool { return contentEntryLess(entries[i], entries[j]) })
}

// ContentChangeDigest is the digest of a sorted entry list under the content
// domain. It does not validate the list.
func ContentChangeDigest(entries []ContentEntry) (string, error) {
	raw, err := json.Marshal(entries)
	if err != nil {
		return "", err
	}
	return CandidateDigest(append([]byte(contentChangeDomain), raw...)), nil
}

// contentSample draws the sample of one change: the change digest and the
// bundle's nonce seed it, and nothing that depends on a base.
func contentSample(changeDigest, nonce string, projects []OnboardingProject) ([]int, error) {
	raw, err := json.Marshal(struct {
		ChangeDigest string              `json:"changeDigest"`
		Nonce        string              `json:"nonce"`
		Projects     []OnboardingProject `json:"projects"`
	}{changeDigest, nonce, projects})
	if err != nil {
		return nil, err
	}
	return onboardingSampleBytes(raw, contentSampleDomain, len(projects))
}

func (e ContentEntry) validate() error {
	if !validOnboardingPath(e.Path) || !validBatchDigest(e.Base) || !validBatchDigest(e.Head) {
		return errors.New("content entry field out of range")
	}
	for _, m := range []string{e.BaseMode, e.HeadMode} {
		if m != "" && m != contentRegularMode {
			return fmt.Errorf("content entry %s: mode %q is not admitted", logSafe(e.Path), logSafe(m))
		}
	}
	switch e.Class {
	case ContentClassOwned:
		// A file: a mode exactly when there is a side, and a change.
		if e.Key != "" || (e.Base == ContentAbsent) != (e.BaseMode == "") || (e.Head == ContentAbsent) != (e.HeadMode == "") ||
			(e.Base == e.Head && e.BaseMode == e.HeadMode) {
			return fmt.Errorf("content entry %s: an owned file entry is out of range", logSafe(e.Path))
		}
	case ContentClassEntry:
		if !contentKeyRE.MatchString(e.Key) || e.BaseMode != "" || e.HeadMode != "" || e.Base == e.Head {
			return fmt.Errorf("content entry %s: an entry of a shared file is out of range", logSafe(e.Path))
		}
	case ContentClassDependency:
		// A dependency is checked for staleness and changes nothing, and it
		// pins something: a dependency of absent to absent names nothing.
		if !contentKeyRE.MatchString(e.Key) || e.BaseMode != "" || e.HeadMode != "" || e.Base != e.Head {
			return fmt.Errorf("content entry %s: a dependency must not change", logSafe(e.Path))
		}
		if e.Base == ContentAbsent {
			return fmt.Errorf("content entry %s: a dependency pins nothing (absent to absent)", logSafe(e.Path))
		}
	default:
		return fmt.Errorf("content entry class %q is not admitted", logSafe(e.Class))
	}
	return nil
}

func (c ContentChange) validate() error {
	if !validBatchDigest(c.ChangeDigest) || !validBatchDigest(c.SummaryDigest) {
		return errors.New("content change field out of range")
	}
	if len(c.Entries) < 1 || len(c.Entries) > MaxContentEntries {
		return fmt.Errorf("a content-bound change holds 1 to %d entries, this one %d", MaxContentEntries, len(c.Entries))
	}
	if c.EntryCount != len(c.Entries) {
		return errors.New("the entry count is not the length of the entry list")
	}
	for i, e := range c.Entries {
		if err := e.validate(); err != nil {
			return err
		}
		if i > 0 && !contentEntryLess(c.Entries[i-1], e) {
			return errors.New("content entries are not strictly sorted by path and key")
		}
	}
	// A path has one class: an owned file is the whole file, an entry or a
	// dependency is one thing in a shared file, and the class table decides a
	// path once. (Entries of one path are adjacent: the list is sorted.)
	for i := 1; i < len(c.Entries); i++ {
		a, b := c.Entries[i-1], c.Entries[i]
		if a.Path == b.Path && (a.Class == ContentClassOwned) != (b.Class == ContentClassOwned) {
			return fmt.Errorf("content entry %s: a path holds one class, not an owned file beside entries of it", logSafe(a.Path))
		}
	}
	if digest, err := ContentChangeDigest(c.Entries); err != nil || digest != c.ChangeDigest {
		return errors.New("the change digest is not the digest of the entries")
	}
	if len(c.Projects) < 1 || len(c.Projects) > MaxOnboardingProjects {
		return fmt.Errorf("a content-bound change holds 1 to %d projects, this one %d", MaxOnboardingProjects, len(c.Projects))
	}
	for i, p := range c.Projects {
		if err := p.validate(); err != nil {
			return fmt.Errorf("project %d: %w", i, err)
		}
		if i > 0 && c.Projects[i-1].Slug >= p.Slug {
			return errors.New("content projects are not strictly sorted by slug")
		}
	}
	if len(c.Sample) != batchSampleSize(len(c.Projects)) {
		return errors.New("content sample has the wrong size")
	}
	for i, s := range c.Sample {
		if s < 0 || s >= len(c.Projects) || (i > 0 && c.Sample[i-1] >= s) {
			return errors.New("content sample out of range")
		}
	}
	return nil
}

// validate checks the record's shape: every bound, alphabet and ordering.
// What the entries must equal in a tree is not checked here.
func (r ContentRecord) validate() error {
	if r.Kind != ContentKindOnboarding {
		return fmt.Errorf("content-bound approvals are signed for the %s kind only, not %q", ContentKindOnboarding, logSafe(r.Kind))
	}
	if !approvalTokenRE.MatchString(r.Decision) || !approvalLoginRE.MatchString(r.Identity) || !batchNonceRE.MatchString(r.Nonce) ||
		!approvalTimeRE.MatchString(r.DecidedAt) || !approvalTimeRE.MatchString(r.NotAfter) {
		return errors.New("content record field out of range")
	}
	if len(r.Bundle) < 1 || len(r.Bundle) > MaxContentBundle {
		return fmt.Errorf("a content-bound bundle holds 1 to %d changes, this one %d", MaxContentBundle, len(r.Bundle))
	}
	// The whole file holds at most MaxContentBundleEntries entries: the entries
	// of a file at its limits fit the size the readers accept
	// (maxOnboardingBytes). The projects and their scan findings may not (eight
	// changes of fifty projects can exceed it); such a file fails closed, in the
	// signer and in every reader, which refuse a file over that size.
	total := 0
	for _, c := range r.Bundle {
		total += len(c.Entries)
	}
	if total > MaxContentBundleEntries {
		return fmt.Errorf("a content-bound file holds at most %d entries in all, this one %d", MaxContentBundleEntries, total)
	}
	for i, c := range r.Bundle {
		if err := c.validate(); err != nil {
			return fmt.Errorf("bundle change %d: %w", i, err)
		}
		// The sample is a pure function of the record: a well-formed sample
		// that is not the draw is refused.
		if want, err := contentSample(c.ChangeDigest, r.Nonce, c.Projects); err != nil || !equalInts(want, c.Sample) {
			return fmt.Errorf("bundle change %d: the sample is not the draw of the signed content", i)
		}
		if i > 0 && r.Bundle[i-1].ChangeDigest >= c.ChangeDigest {
			return errors.New("the bundle is not strictly sorted by change digest")
		}
	}
	return nil
}

// SignedContentBytes returns the exact bytes a content-bound signature
// covers.
func SignedContentBytes(r ContentRecord) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(ContentDomain), raw...), nil
}

// marshalContentEnvelope is the one encoding a committed file has. Every
// string in it comes from a restricted alphabet, so no encoder escapes.
func marshalContentEnvelope(e ContentEnvelope) ([]byte, error) {
	raw, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(raw, '\n'), nil
}

// decodeContent decodes a content-bound file without verifying it: strict
// JSON, the schema, the record's shape and the canonical encoding.
func decodeContent(raw []byte) (ContentEnvelope, error) {
	var env ContentEnvelope
	if len(raw) > maxOnboardingBytes {
		return env, errors.New("content-bound approval too large")
	}
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &env); err != nil {
		return env, fmt.Errorf("content-bound approval: %w", err)
	}
	if env.Schema != ContentSchema {
		return env, errors.New("content-bound approval: wrong schema")
	}
	if err := env.Record.validate(); err != nil {
		return env, fmt.Errorf("content-bound approval: %w", err)
	}
	canonical, err := marshalContentEnvelope(env)
	if err != nil || !bytes.Equal(canonical, raw) {
		return env, errors.New("content-bound approval: the file is not the canonical encoding of its envelope")
	}
	return env, nil
}

// contentProbe reports whether a file declares the content-bound schema. A
// file that does is read only as one, never as a batch of another schema.
func contentProbe(raw []byte) bool {
	var s struct {
		Schema string `json:"schema"`
	}
	return json.Unmarshal(raw, &s) == nil && s.Schema == ContentSchema
}

// decodeOnboardingFile decodes an onboarding file of any schema by its name:
// every reader of the onboarding directory goes through it. A content-bound
// file is scoped to the one change its name names, so a file that was signed
// for a bundle is a decision about that change and no other.
func decodeOnboardingFile(name string, raw []byte) (OnboardingEnvelope, error) {
	if !contentProbe(raw) {
		return decodeOnboarding(raw)
	}
	digest, ok := contentDigestOfName(name)
	if !ok {
		return OnboardingEnvelope{}, fmt.Errorf("content-bound approval: the file name %q is not cb-<change digest>.json", logSafe(name))
	}
	env, err := decodeContent(raw)
	if err != nil {
		return OnboardingEnvelope{}, err
	}
	for i, c := range env.Record.Bundle {
		if c.ChangeDigest == digest {
			return contentOnboardingView(env, i), nil
		}
	}
	return OnboardingEnvelope{}, errors.New("content-bound approval: the file name is not the digest of a change in its bundle")
}

// contentOnboardingView is the onboarding envelope a content-bound file is
// read as: what every reader of the directory looks at (identity, times,
// projects, signature), scoped to one change of the bundle. Its states are
// empty on purpose: nothing in it is a base or a head.
func contentOnboardingView(env ContentEnvelope, item int) OnboardingEnvelope {
	r, c := env.Record, env.Record.Bundle[item]
	return OnboardingEnvelope{
		Schema: env.Schema, KeyID: env.KeyID, Signature: env.Signature,
		content: &contentView{env: env, item: item},
		Record: OnboardingRecord{
			BatchID: strings.TrimSuffix(contentFileName(c.ChangeDigest), ".json"), CandidateID: ContentSchemaFlag, ChangeSetDigest: c.ChangeDigest,
			DecidedAt: r.DecidedAt, Decision: r.Decision, Identity: r.Identity, Nonce: r.Nonce, NotAfter: r.NotAfter,
			Projects: c.Projects, Sample: c.Sample, SummaryDigest: c.SummaryDigest,
		},
	}
}

// contentTierOK is the one tier rule of content-bound approvals: an owner key
// and an owner identity. A bot tier of its own is a later design and changes
// only this function.
func contentTierOK(key ApprovalKey, keys ApprovalKeys, identity string) error {
	switch {
	case !key.ownerTier():
		return errors.New("content-bound approval: signed by a key that is not an owner key")
	case keys.isBot(identity):
		return fmt.Errorf("content-bound approval: %s is a bot identity and cannot sign with an owner key", logSafe(identity))
	case !keys.isOwner(identity):
		return fmt.Errorf("content-bound approval: %s is not an owner", logSafe(identity))
	}
	return nil
}

// verifyContentSignature checks the envelope against the pinned keys at now:
// a pinned, unexpired owner key, the signature over the domain-separated
// record, the approve decision and a window of at most 72 hours. It checks
// nothing about the trees.
func verifyContentSignature(env OnboardingEnvelope, keys ApprovalKeys, now time.Time) error {
	if env.content == nil {
		return errors.New("content-bound approval: not a content-bound file")
	}
	ce := env.content.env
	r := ce.Record
	signed, err := SignedContentBytes(r)
	if err != nil {
		return fmt.Errorf("content-bound approval: %w", err)
	}
	key := keys.keyByID(ce.KeyID)
	if key == nil {
		return errors.New("content-bound approval: signed by a key that is not pinned")
	}
	now = now.UTC()
	keyNotAfter, err := time.Parse(time.RFC3339, key.NotAfter)
	if err != nil || !now.Before(keyNotAfter) {
		return errors.New("content-bound approval: signing key has expired")
	}
	pub, err := hex.DecodeString(key.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return errors.New("content-bound approval: the pinned key is not an Ed25519 public key")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(ce.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
		return errors.New("content-bound approval: signature does not verify")
	}
	if err := contentTierOK(*key, keys, r.Identity); err != nil {
		return err
	}
	if r.Decision != ApprovalDecisionApprove {
		return fmt.Errorf("content-bound approval: decision is %q", logSafe(r.Decision))
	}
	decided, err1 := time.Parse(time.RFC3339, r.DecidedAt)
	notAfter, err2 := time.Parse(time.RFC3339, r.NotAfter)
	switch {
	case err1 != nil || err2 != nil:
		return errors.New("content-bound approval: decidedAt or notAfter")
	case !notAfter.After(decided) || notAfter.Sub(decided) > MaxOnboardingValidity:
		return errors.New("content-bound approval: notAfter must lie after decidedAt and at most 72 hours after it")
	case decided.After(now.Add(approvalClockSkew)):
		return errors.New("content-bound approval: decided in the future")
	case !now.Before(notAfter):
		return fmt.Errorf("content-bound approval: expired at %s", r.NotAfter)
	}
	return nil
}
