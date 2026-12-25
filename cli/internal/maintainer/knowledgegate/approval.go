// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// Owner approval records. An approval is the owner's signed decision that
// one exact pack entry may replace one exact base state (an earlier entry,
// or no entry) as a reviewed rule. The signing key is the web-approval key;
// its public half is pinned in the base tree and its file digest in the
// gate's configuration, so a change cannot bring its own key.
//
// Version 2 binds the base state. Version 1 records, which bound only the
// proposed entry and could be replayed after the rule was withdrawn, are
// refused.
//
// An approval may also cover one line attestation record of a pack: it
// then names the subject lineAttestation, the record ID in ruleId and the
// record's scope ("<component> <factFamily> <line>"), and its digests are
// those of the record (canonical JSON). A rule approval names no subject
// and no scope, so one never verifies as the other. A third record subject,
// pathPolicy, covers one reviewed path policy: its scope is the component's
// package URL, and its base state is absent (a NEW record) or the digest of
// the base record (the RENEWAL of that record, owner keys only).
const (
	ApprovalSchema     = "prufyx.io/knowledge-approval/v2"
	ApprovalKeysSchema = "prufyx.io/web-approval-keys/v1"
	ApprovalKeyRole    = "web-approval"
	// ApprovalDomain prefixes the signed bytes, so an approval signature
	// can never be mistaken for any other signature made with the key.
	ApprovalDomain = "prufyx.io/knowledge-approval/v2\x00"
	// ApprovalBaseAbsent is the base digest of an approval for a rule the
	// base does not hold.
	ApprovalBaseAbsent = "absent"
	// ApprovalDecisionApprove is the only decision that admits a change.
	ApprovalDecisionApprove = "approve"
	// MaxApprovalAge is how long an approval stays usable.
	MaxApprovalAge = 14 * 24 * time.Hour
	// approvalClockSkew tolerates a signer clock slightly ahead of the gate.
	approvalClockSkew = 5 * time.Minute
	maxApprovalBytes  = 16 << 10
)

// ApprovalRecord is the signed content. Every field is plain ASCII from a
// restricted alphabet, so its canonical form is unambiguous in any JSON
// implementation.
type ApprovalRecord struct {
	// BaseDigest is the digest of the base entry the approval replaces
	// (see CandidateDigest), or ApprovalBaseAbsent for a new rule.
	BaseDigest      string `json:"baseDigest"`
	CandidateDigest string `json:"candidateDigest"`
	CandidateID     string `json:"candidateId"`
	DecidedAt       string `json:"decidedAt"`
	Decision        string `json:"decision"`
	Identity        string `json:"identity"`
	Pack            string `json:"pack"`
	RuleID          string `json:"ruleId"`
	// Scope and Subject are set only on a record approval (see
	// ApprovalSubjectLineAttestation); a rule approval has neither, and its
	// signed bytes do not contain them.
	Scope   string `json:"scope,omitempty"`
	Subject string `json:"subject,omitempty"`
}

// ApprovalEnvelope is the committed file: the record, the signing key id
// and the Ed25519 signature (standard base64) over ApprovalDomain followed
// by the record's compact JSON with keys in the order above.
type ApprovalEnvelope struct {
	Schema    string         `json:"schema"`
	Record    ApprovalRecord `json:"record"`
	KeyID     string         `json:"keyId"`
	Signature string         `json:"signature"`
}

// ApprovalKeys is the pinned key file.
type ApprovalKeys struct {
	Schema string `json:"schema"`
	Role   string `json:"role"`
	// Owners are the identities whose approvals count (GitHub logins).
	Owners []string `json:"owners"`
	// Bots are the identities of the onboarding-bot tier. A bot identity
	// signs only with an onboarding-bot key, an owner only with an owner
	// key; the two lists never overlap. Absent in a key file without a bot.
	Bots []string      `json:"bots,omitempty"`
	Keys []ApprovalKey `json:"keys"`

	// bot is the gate run's context for approval-bot keys (pause, clock, the
	// tip rule). It is set only by the gate's own key loader; without it an
	// approval-bot key verifies nothing (fail closed).
	bot *botGateContext
}

const (
	// ApprovalTierOwner is the tier of every key without a tier field.
	ApprovalTierOwner = "owner"
	// ApprovalTierOnboardingBot is the tier whose signature the gate accepts
	// for a kind-new onboarding batch only, inside the caps (onboarding_bot.go).
	ApprovalTierOnboardingBot = "onboarding-bot"
	maxApprovalBots           = 8
)

// ApprovalKey is one pinned public key. KeyID is "sha256:" and the hex
// sha256 of the raw 32-byte public key.
type ApprovalKey struct {
	KeyID     string `json:"keyId"`
	PublicKey string `json:"publicKey"` // hex, 32 bytes
	NotAfter  string `json:"notAfter"`
	// Tier is "owner" (or absent), "onboarding-bot" or "approval-bot". Any
	// other value matches no tier, so every path refuses such a key.
	Tier string `json:"tier,omitempty"`
	// Kinds are the approval kinds an approval-bot key may sign (bot_approval.go).
	// Forbidden on every other tier.
	Kinds []string `json:"kinds,omitempty"`
	// Identity is the one bot login an approval-bot key signs as; it is
	// required on an approval-bot key, optional on an onboarding-bot key (absent:
	// any login in the file's bots), and forbidden on an owner key.
	Identity string `json:"identity,omitempty"`
}

// ownerTier reports whether the key is an owner key (no tier counts as one).
func (k ApprovalKey) ownerTier() bool {
	return k.Tier == "" || k.Tier == ApprovalTierOwner
}

// botTier reports whether the key is an onboarding-bot key.
func (k ApprovalKey) botTier() bool { return k.Tier == ApprovalTierOnboardingBot }

// errBotTierKey is the refusal of every path that only an owner key may
// sign: approvals (outside the gate's bot path), knowledge batches, signing
// commands.
func errBotTierKey(prefix string, k ApprovalKey) error {
	switch {
	case k.botTier():
		return fmt.Errorf("%s: signed by a bot-tier key, which signs only a kind-new onboarding batch", prefix)
	case k.approvalBotTier():
		return fmt.Errorf("%s: signed by an approval-bot key, which signs only through the gate's bot approval path", prefix)
	}
	return fmt.Errorf("%s: the key has no owner tier", prefix)
}

func (k ApprovalKeys) isOwner(login string) bool {
	for _, o := range k.Owners {
		if o == login {
			return true
		}
	}
	return false
}

func (k ApprovalKeys) isBot(login string) bool {
	for _, b := range k.Bots {
		if b == login {
			return true
		}
	}
	return false
}

// keyByID returns the pinned key with the id, or nil.
func (k ApprovalKeys) keyByID(id string) *ApprovalKey {
	for i := range k.Keys {
		if k.Keys[i].KeyID == id {
			return &k.Keys[i]
		}
	}
	return nil
}

var (
	approvalTokenRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
	approvalLoginRE  = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	approvalDigestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	approvalTimeRE   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	// approvalScopeRE is a line attestation scope: a package URL, a fact
	// family and a minor line, separated by single spaces.
	// approvalRepoScopeRE is the scope of a repinBaseline approval: the
	// repository, owner/repo.
	// approvalPolicyScopeRE is a path policy scope: the component's package URL.
	approvalPolicyScopeRE = regexp.MustCompile(`^pkg:[a-z0-9][a-z0-9+._/-]{0,199}$`)
	approvalRepoScopeRE   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9]|-[A-Za-z0-9]){0,38}/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	approvalScopeRE       = regexp.MustCompile(`^pkg:[a-z0-9][a-z0-9+._/-]{0,199} [a-z0-9][a-z0-9._-]{0,127} (0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
)

// SignedApprovalBytes returns the exact bytes an approval signature covers.
func SignedApprovalBytes(r ApprovalRecord) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(ApprovalDomain), raw...), nil
}

func (r ApprovalRecord) validate() error {
	if (r.BaseDigest != ApprovalBaseAbsent && !approvalDigestRE.MatchString(r.BaseDigest)) || !approvalDigestRE.MatchString(r.CandidateDigest) || !approvalTokenRE.MatchString(r.CandidateID) || !approvalTimeRE.MatchString(r.DecidedAt) ||
		!approvalTokenRE.MatchString(r.Decision) || !approvalLoginRE.MatchString(r.Identity) || !approvalTokenRE.MatchString(r.Pack) || !approvalTokenRE.MatchString(r.RuleID) {
		return errors.New("approval record field out of range")
	}
	switch r.Subject {
	case "":
		if r.Scope != "" {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectLineAttestation:
		if !approvalScopeRE.MatchString(r.Scope) {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectPathPolicy:
		// The base state is absent (a new record) or the digest of the record
		// being renewed, which differs from the renewed one.
		if !approvalPolicyScopeRE.MatchString(r.Scope) || r.BaseDigest == r.CandidateDigest {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectReleaseNotes:
		// The id is the one the scope's component maps to (NotesApprovalID),
		// never a path, so two components never share an approval; the base
		// state is absent (a new record) or the digest of the record the
		// change replaces, which differs from the new one.
		id, err := NotesApprovalID(r.Scope)
		if err != nil || id != r.RuleID || r.BaseDigest == r.CandidateDigest {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectRepinBaseline:
		if !approvalRepoScopeRE.MatchString(r.Scope) {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectRegistry:
		if r.Scope != RegistryApprovalScope || r.RuleID != RegistryApprovalID || r.BaseDigest == ApprovalBaseAbsent {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectServed:
		// The member is introduced where the base has none: no base digest.
		if r.Scope != ServedApprovalScope || r.RuleID != ServedApprovalID || r.BaseDigest != ApprovalBaseAbsent {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectDistributions:
		// The member is introduced where the base has none: no base digest.
		if r.Scope != DistributionsApprovalScope || r.RuleID != DistributionsApprovalID || r.BaseDigest != ApprovalBaseAbsent {
			return errors.New("approval record field out of range")
		}
	case ApprovalSubjectGatePaths:
		// One approval per pull request: the rule id is the candidate id.
		if r.Scope != GatePathsScope || r.Pack != GatePathsPack || !gateCandidateRE.MatchString(r.RuleID) || r.CandidateID != r.RuleID || r.BaseDigest != ApprovalBaseAbsent {
			return errors.New("approval record field out of range")
		}
	default:
		return errors.New("approval record field out of range")
	}
	return nil
}

// ApprovalKeyID is the key id of a raw Ed25519 public key.
func ApprovalKeyID(public ed25519.PublicKey) string {
	sum := sha256.Sum256(public)
	return "sha256:" + hex.EncodeToString(sum[:])
}

// CandidateDigest is the digest an approval binds: sha256 of the entry's
// canonical JSON (keys sorted, two-space indent, one final newline), the
// entry read as admission reads it.
func CandidateDigest(canonicalEntry []byte) string {
	sum := sha256.Sum256(canonicalEntry)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func strictDecode(raw []byte, v any) error {
	if err := strictjson.Check(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

// ParseApprovalKeys parses and checks the pinned key file without a clock: the
// lifetime limit of bot keys (MaxBotKeyLifetime) needs the gate's clock and is
// checked only by ParseApprovalKeysAt, which every gate path uses.
func ParseApprovalKeys(raw []byte) (ApprovalKeys, error) {
	return parseApprovalKeys(raw, time.Time{})
}

// ParseApprovalKeysAt is ParseApprovalKeys plus the lifetime limit: a bot key
// (either tier) whose notAfter lies more than MaxBotKeyLifetime after now is
// refused, and with it the whole file.
func ParseApprovalKeysAt(raw []byte, now time.Time) (ApprovalKeys, error) {
	if now.IsZero() {
		return ApprovalKeys{}, errors.New("approval keys: no clock")
	}
	return parseApprovalKeys(raw, now.UTC())
}

func parseApprovalKeys(raw []byte, now time.Time) (ApprovalKeys, error) {
	var k ApprovalKeys
	if err := strictDecode(raw, &k); err != nil {
		return ApprovalKeys{}, fmt.Errorf("approval keys: %w", err)
	}
	if k.Schema != ApprovalKeysSchema || k.Role != ApprovalKeyRole || len(k.Owners) == 0 || len(k.Keys) == 0 {
		return ApprovalKeys{}, errors.New("approval keys: wrong schema, role, or no owners or keys")
	}
	for _, o := range k.Owners {
		if !approvalLoginRE.MatchString(o) {
			return ApprovalKeys{}, fmt.Errorf("approval keys: owner %q", o)
		}
	}
	if len(k.Bots) > maxApprovalBots {
		return ApprovalKeys{}, errors.New("approval keys: too many bots")
	}
	botSeen := map[string]bool{}
	for _, b := range k.Bots {
		if !approvalLoginRE.MatchString(b) || botSeen[b] || k.isOwner(b) {
			return ApprovalKeys{}, fmt.Errorf("approval keys: bot %q", b)
		}
		botSeen[b] = true
	}
	seen := map[string]bool{}
	for _, key := range k.Keys {
		if err := checkKeyTier(k, key); err != nil {
			return ApprovalKeys{}, err
		}
		pub, err := hex.DecodeString(key.PublicKey)
		if err != nil || len(pub) != ed25519.PublicKeySize || key.KeyID != ApprovalKeyID(pub) || seen[key.KeyID] || !approvalTimeRE.MatchString(key.NotAfter) {
			return ApprovalKeys{}, fmt.Errorf("approval keys: key %q", key.KeyID)
		}
		if !now.IsZero() && !key.ownerTier() {
			until, err := time.Parse(time.RFC3339, key.NotAfter)
			if err != nil || until.After(now.Add(MaxBotKeyLifetime)) {
				return ApprovalKeys{}, fmt.Errorf("approval keys: bot key %q is valid for more than %d days", key.KeyID, int(MaxBotKeyLifetime/(24*time.Hour)))
			}
		}
		seen[key.KeyID] = true
	}
	return k, nil
}

// VerifyApproval checks one approval envelope for one proposed entry: the
// signature under a pinned, unexpired key; an approving decision by a
// pinned owner; the pack and rule id; a decision time not in the future
// and at most MaxApprovalAge old; a candidate digest equal to the digest
// of the proposed entry's canonical bytes; and a base digest equal to the
// digest of the base entry's canonical bytes (baseEntry nil: the base has
// no such rule, and the record must say ApprovalBaseAbsent).
func VerifyApproval(raw []byte, keys ApprovalKeys, pack, ruleID string, baseEntry, canonicalEntry []byte, now time.Time) error {
	return verifyApproval(raw, keys, pack, "", ruleID, "", baseEntry, canonicalEntry, now)
}

// VerifyBaselineApproval is VerifyApproval for one owner baseline entry:
// the approval names subject repinBaseline, the pack name of the baselines
// approvals, the entry's approval id as the rule id and the repository as
// its scope; its digests are those of the base entry (nil: the base has no
// entry for the repository) and the proposed entry, each in canonical JSON.
func VerifyBaselineApproval(raw []byte, keys ApprovalKeys, approvalID, repository string, baseEntry, canonicalEntry []byte, now time.Time) error {
	return verifyApproval(raw, keys, repinbaselines.ApprovalPack, ApprovalSubjectRepinBaseline, approvalID, repository, baseEntry, canonicalEntry, now)
}

// VerifyRecordApproval is VerifyApproval for one record of a pack: the
// approval must name subject, the record ID and the record's scope, and its
// digests are those of the base record (nil: the base has no such record)
// and the proposed record, each in canonical JSON.
func VerifyRecordApproval(raw []byte, keys ApprovalKeys, pack, subject, recordID, scope string, baseRecord, canonicalRecord []byte, now time.Time) error {
	if subject == "" || scope == "" {
		return errors.New("approval: a record approval names a subject and a scope")
	}
	return verifyApproval(raw, keys, pack, subject, recordID, scope, baseRecord, canonicalRecord, now)
}

func verifyApproval(raw []byte, keys ApprovalKeys, pack, subject, ruleID, scope string, baseEntry, canonicalEntry []byte, now time.Time) error {
	if len(raw) > maxApprovalBytes {
		return errors.New("approval too large")
	}
	var env ApprovalEnvelope
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &env); err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	if env.Schema != ApprovalSchema {
		return errors.New("approval: wrong schema")
	}
	signed, err := SignedApprovalBytes(env.Record)
	if err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	var key *ApprovalKey
	for i := range keys.Keys {
		if keys.Keys[i].KeyID == env.KeyID {
			key = &keys.Keys[i]
		}
	}
	if key == nil {
		return errors.New("approval: signed by a key that is not pinned")
	}
	if !key.ownerTier() && !key.approvalBotTier() {
		return errBotTierKey("approval", *key)
	}
	// The renewal of a path policy is the owner's decision alone: no
	// approval-bot key, whatever kinds it names.
	renewal := subject == ApprovalSubjectPathPolicy && baseEntry != nil
	if renewal && !key.ownerTier() {
		return errors.New("approval: the renewal of a path policy is approved by an owner key only")
	}
	// A release notes record is approved by a person: an owner key alone, in
	// every mode, whatever the key's kinds or the subject the caller expects.
	// This is an explicit refusal, not the lack of a bot kind.
	if (subject == ApprovalSubjectReleaseNotes || env.Record.Subject == ApprovalSubjectReleaseNotes) && !key.ownerTier() {
		return errors.New("approval: a release notes record is approved by an owner key only")
	}
	now = now.UTC()
	notAfter, err := time.Parse(time.RFC3339, key.NotAfter)
	if err != nil || !now.Before(notAfter) {
		return errors.New("approval: signing key has expired")
	}
	pub, _ := hex.DecodeString(key.PublicKey)
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
		return errors.New("approval: signature does not verify")
	}
	r := env.Record
	owner := false
	for _, o := range keys.Owners {
		if o == r.Identity {
			owner = true
		}
	}
	isBot := key.approvalBotTier()
	if isBot {
		if err := keys.checkBotSigner(*key, r); err != nil {
			return err
		}
	}
	switch {
	case !isBot && !owner:
		return fmt.Errorf("approval: %s is not an owner", r.Identity)
	case r.Decision != ApprovalDecisionApprove:
		return fmt.Errorf("approval: decision is %q", r.Decision)
	case r.Subject != subject:
		return errors.New("approval: approves a different kind of subject")
	case r.Pack != pack || r.RuleID != ruleID || r.Scope != scope:
		return errors.New("approval: approves a different rule")
	}
	decided, err := time.Parse(time.RFC3339, r.DecidedAt)
	if err != nil {
		return errors.New("approval: decidedAt")
	}
	if decided.After(now.Add(approvalClockSkew)) {
		return errors.New("approval: decided in the future")
	}
	if isBot && now.Sub(decided) > BotApprovalMaxAge {
		return errors.New("approval: a bot approval is older than 3 days")
	}
	if now.Sub(decided) > MaxApprovalAge {
		return errors.New("approval: older than 14 days")
	}
	if r.CandidateDigest != CandidateDigest(canonicalEntry) {
		return errors.New("approval: candidate digest does not match the proposed entry")
	}
	wantBase := ApprovalBaseAbsent
	if baseEntry != nil {
		wantBase = CandidateDigest(baseEntry)
	}
	if r.BaseDigest != wantBase {
		return errors.New("approval: base digest does not match the rule the change replaces")
	}
	if renewal {
		// The renewed review must have happened when the owner decided. With
		// the record's own window limit this also bounds how far ahead of the
		// gate's clock a renewal can reach.
		var record struct {
			Evidence struct {
				ReviewedAt string `json:"reviewedAt"`
			} `json:"evidence"`
		}
		if err := json.Unmarshal(canonicalEntry, &record); err != nil {
			return errors.New("approval: the renewed record cannot be read")
		}
		reviewed, err := time.Parse(time.RFC3339, record.Evidence.ReviewedAt)
		if err != nil {
			return errors.New("approval: the renewed record has no readable reviewedAt")
		}
		if reviewed.After(decided) {
			return errors.New("approval: the renewed record's reviewedAt is after the owner's decision")
		}
	}
	return nil
}
