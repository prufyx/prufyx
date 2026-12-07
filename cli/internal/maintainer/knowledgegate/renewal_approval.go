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
	"slices"
	"strings"
	"time"
)

// The renewal procedure approval and its switch.
//
// The switch (RenewalSwitchPath) is off while the file is absent or says so.
// While it is off nothing about the factory automation's changes differs. Once
// on, it cannot be turned off, and the gate refuses every loosening change of
// any automated or unidentified producer, except renewals of the renewal
// automation the switch names under an owner signed approval that binds the
// pinned code (renewal_pins.go), the renewal classes and an expiry, and the
// factory automation's changes that are no renewals (renewal_additions.go).
//
// Both files are read from the base tree only, so a change is never judged by
// its own approval. Nothing here admits a change: every change still needs the
// proof it needed before, and these checks can only refuse it.
const (
	RenewalDir          = "cli/knowledge/renewal"
	RenewalSwitchPath   = RenewalDir + "/switch.json"
	RenewalApprovalPath = RenewalDir + "/approval.json"

	RenewalSwitchSchema   = "prufyx.io/renewal-switch/v1"
	RenewalApprovalSchema = "prufyx.io/renewal-procedure-approval/v1"
	// RenewalApprovalDomain prefixes the signed bytes.
	RenewalApprovalDomain = RenewalApprovalSchema + "\x00"
	// RenewalDecisionRevoke withdraws every earlier approval; the other
	// decision is ApprovalDecisionApprove.
	RenewalDecisionRevoke = "revoke"
	// MaxRenewalApprovalLife bounds notAfter after decidedAt.
	MaxRenewalApprovalLife = 90 * 24 * time.Hour
	// MaxRenewedLease bounds a renewed record's validUntil after its
	// derivedAt.
	MaxRenewedLease = 90 * 24 * time.Hour
	// RenewalAlarmAhead is how long before an approval stops being usable
	// the gate starts to raise an alarm.
	RenewalAlarmAhead = 21 * 24 * time.Hour

	// RenewalStatement is the text the owner signs: it states what the
	// approval enforces and what it does not.
	RenewalStatement = "This approval enforces the pinned gate and derivation code, the listed renewal classes and the expiry on pull requests authored by automation. " +
		"It does not prove which run produced a change. Pull requests of other authors and repository administrators are not bound by it."

	// The renewal classes: a mechanical record whose times alone moved under
	// the same extractor build, and a custom-resource version or listed
	// changelog line attestation, outside Kubernetes, re-derived by a new
	// build of the same extractor with equal sources, a version that is not
	// lower and another code digest (renewal_newbuild.go).
	RenewalClassNewBuild = "mechanical-new-build"
	RenewalClassTimeOnly = "mechanical-time-only"

	mergeQueueLogin = "github-merge-queue[bot]"

	AlarmRenewalApproval = "renewal-approval"
	checkRenewal         = "renewal-approval"
	checkRenewalControl  = "renewal-control"
)

// RenewalClasses is the fixed, sorted set an approval must list exactly: an
// approval signed for another set (before a class was added, say) is invalid.
func RenewalClasses() []string { return []string{RenewalClassNewBuild, RenewalClassTimeOnly} }

var (
	factoryLoginRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$`)
	// A renewal identity is an application account. A person's login cannot
	// carry the suffix, so naming one can never turn a person into automation.
	renewalLoginRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\[bot\]$`)
)

// renewalLogin reports whether login can be a renewal identity: an application
// account that is neither shared by every workflow, nor GitHub's own, nor the
// default factory account.
func renewalLogin(login string) bool {
	return renewalLoginRE.MatchString(login) &&
		!foldIn(login, []string{DefaultBotLogin, mergeQueueLogin, "github-actions[bot]", "dependabot[bot]"})
}

// RenewalSwitch is the switch file.
type RenewalSwitch struct {
	Schema  string `json:"schema"`
	Enabled bool   `json:"enabled"`
	// FactoryIdentity is the factory automation; RenewalIdentity the only
	// automation whose renewals the approval can cover.
	FactoryIdentity string `json:"factoryIdentity"`
	RenewalIdentity string `json:"renewalIdentity"`
}

// RenewalApprovalRecord is the signed content; the signed bytes are
// RenewalApprovalDomain and its compact JSON with keys in this order.
type RenewalApprovalRecord struct {
	Classes         []string `json:"classes"`
	DecidedAt       string   `json:"decidedAt"`
	Decision        string   `json:"decision"`
	FactoryIdentity string   `json:"factoryIdentity"`
	Identity        string   `json:"identity"`
	NotAfter        string   `json:"notAfter"`
	PinsDigest      string   `json:"pinsDigest"`
	RenewalIdentity string   `json:"renewalIdentity"`
	Statement       string   `json:"statement"`
}

// RenewalApproval is the committed file.
type RenewalApproval struct {
	Schema    string                `json:"schema"`
	Record    RenewalApprovalRecord `json:"record"`
	KeyID     string                `json:"keyId"`
	Signature string                `json:"signature"`
}

func distinctIdentities(factory, renewal string) bool {
	return factoryLoginRE.MatchString(factory) && renewalLogin(renewal) &&
		!strings.EqualFold(factory, renewal) && !strings.EqualFold(factory, mergeQueueLogin) &&
		!strings.EqualFold(factory, DefaultOwnerLogin)
}

// decodeRenewalSwitch decodes a switch file without judging its identities.
// The enabled member must be present: its absence is never read as off.
func decodeRenewalSwitch(raw []byte) (RenewalSwitch, error) {
	var wire struct {
		Schema          string `json:"schema"`
		Enabled         *bool  `json:"enabled"`
		FactoryIdentity string `json:"factoryIdentity"`
		RenewalIdentity string `json:"renewalIdentity"`
	}
	if len(raw) > maxApprovalBytes {
		return RenewalSwitch{}, errors.New("renewal switch too large")
	}
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &wire); err != nil {
		return RenewalSwitch{}, fmt.Errorf("renewal switch: %w", err)
	}
	if wire.Schema != RenewalSwitchSchema {
		return RenewalSwitch{}, errors.New("renewal switch: wrong schema")
	}
	if wire.Enabled == nil {
		return RenewalSwitch{}, errors.New("renewal switch: enabled is missing")
	}
	return RenewalSwitch{Schema: wire.Schema, Enabled: *wire.Enabled, FactoryIdentity: wire.FactoryIdentity, RenewalIdentity: wire.RenewalIdentity}, nil
}

// ParseRenewalSwitch parses and checks a switch file.
func ParseRenewalSwitch(raw []byte) (RenewalSwitch, error) {
	s, err := decodeRenewalSwitch(raw)
	if err != nil {
		return RenewalSwitch{}, err
	}
	if !distinctIdentities(s.FactoryIdentity, s.RenewalIdentity) {
		return RenewalSwitch{}, errors.New("renewal switch: it names a factory identity that is not the owner and a separate renewal identity ending in [bot]")
	}
	return s, nil
}

// validate checks the shape every approval record has, whatever its decision.
func (r RenewalApprovalRecord) validate() error {
	decided, errD := time.Parse(time.RFC3339, r.DecidedAt)
	until, errU := time.Parse(time.RFC3339, r.NotAfter)
	switch {
	case !approvalTimeRE.MatchString(r.DecidedAt) || !approvalTimeRE.MatchString(r.NotAfter) || errD != nil || errU != nil:
		return errors.New("decidedAt and notAfter are UTC times")
	case !until.After(decided) || until.Sub(decided) > MaxRenewalApprovalLife:
		return errors.New("notAfter is after decidedAt and at most 90 days later")
	case r.Decision != ApprovalDecisionApprove && r.Decision != RenewalDecisionRevoke:
		return errors.New("the decision is approve or revoke")
	case !approvalLoginRE.MatchString(r.Identity):
		return errors.New("identity out of range")
	case !approvalDigestRE.MatchString(r.PinsDigest):
		return errors.New("pinsDigest is not a digest")
	case !distinctIdentities(r.FactoryIdentity, r.RenewalIdentity):
		return errors.New("the record names a factory identity that is not the owner and a separate renewal identity ending in [bot]")
	case !slices.Equal(r.Classes, RenewalClasses()):
		return errors.New("the classes are not exactly the classes this gate verifies")
	case r.Statement != RenewalStatement:
		return errors.New("the statement is not the text this gate enforces")
	}
	return nil
}

// SignedRenewalApprovalBytes returns the exact bytes a signature covers.
func SignedRenewalApprovalBytes(r RenewalApprovalRecord) ([]byte, error) {
	if err := r.validate(); err != nil {
		return nil, fmt.Errorf("renewal approval: %w", err)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return append([]byte(RenewalApprovalDomain), raw...), nil
}

func decodeRenewalApproval(raw []byte) (RenewalApproval, error) {
	var a RenewalApproval
	if len(raw) > maxApprovalBytes {
		return a, errors.New("renewal approval too large")
	}
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &a); err != nil {
		return RenewalApproval{}, fmt.Errorf("renewal approval: %w", err)
	}
	if a.Schema != RenewalApprovalSchema {
		return RenewalApproval{}, errors.New("renewal approval: wrong schema")
	}
	return a, nil
}

// verifyRenewalSignature checks a record's shape, its signature under a
// pinned unexpired owner key, that a pinned owner made it, that no identity it
// names is an owner and that it was not decided in the future. It returns the
// key's end and says nothing about whether the approval is still usable.
func verifyRenewalSignature(raw []byte, keys ApprovalKeys, now time.Time) (RenewalApproval, time.Time, error) {
	a, err := decodeRenewalApproval(raw)
	if err != nil {
		return a, time.Time{}, err
	}
	signed, err := SignedRenewalApprovalBytes(a.Record)
	if err != nil {
		return a, time.Time{}, err
	}
	key := keys.keyByID(a.KeyID)
	if key == nil {
		return a, time.Time{}, errors.New("renewal approval: signed by a key that is not pinned")
	}
	if !key.ownerTier() {
		return a, time.Time{}, errBotTierKey("renewal approval", *key)
	}
	keyEnd, err := time.Parse(time.RFC3339, key.NotAfter)
	if err != nil || !now.Before(keyEnd) {
		return a, time.Time{}, errors.New("renewal approval: signing key has expired")
	}
	pub, err := hex.DecodeString(key.PublicKey)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return a, time.Time{}, errors.New("renewal approval: unreadable pinned key")
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(a.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(pub), signed, sig) {
		return a, time.Time{}, errors.New("renewal approval: signature does not verify")
	}
	if !keys.isOwner(a.Record.Identity) {
		return a, time.Time{}, fmt.Errorf("renewal approval: %s is not an owner", a.Record.Identity)
	}
	if foldIn(a.Record.FactoryIdentity, keys.Owners) || foldIn(a.Record.RenewalIdentity, keys.Owners) {
		return a, time.Time{}, errors.New("renewal approval: an owner is not an automation identity")
	}
	decided, err := time.Parse(time.RFC3339, a.Record.DecidedAt)
	if err != nil || decided.After(now.Add(approvalClockSkew)) {
		return a, time.Time{}, errors.New("renewal approval: decided in the future")
	}
	return a, keyEnd, nil
}

// usableRenewalApproval decides whether the base's approval covers renewals
// of the switch's renewal automation now, and when it stops doing so.
func usableRenewalApproval(opts Options, sw RenewalSwitch, loadKeys func() (*ApprovalKeys, error)) (time.Time, error) {
	if opts.Base.Exists(opts.Layout.PausePath) {
		return time.Time{}, errors.New("the kill switch is set")
	}
	raw, err := opts.Base.ReadOptional(RenewalApprovalPath, maxApprovalBytes+1)
	if err != nil {
		return time.Time{}, fmt.Errorf("renewal approval: %w", err)
	}
	if raw == nil {
		return time.Time{}, errors.New("the base holds no renewal approval")
	}
	keys, err := loadKeys()
	if err != nil {
		return time.Time{}, err
	}
	a, keyEnd, err := verifyRenewalSignature(raw, *keys, opts.Now)
	if err != nil {
		return time.Time{}, err
	}
	until, err := time.Parse(time.RFC3339, a.Record.NotAfter)
	switch {
	case err != nil:
		return time.Time{}, errors.New("renewal approval: notAfter")
	case a.Record.Decision != ApprovalDecisionApprove:
		return time.Time{}, errors.New("the renewal approval is revoked")
	case !opts.Now.Before(until):
		return time.Time{}, errors.New("the renewal approval has expired")
	case a.Record.RenewalIdentity != sw.RenewalIdentity || a.Record.FactoryIdentity != sw.FactoryIdentity:
		return time.Time{}, errors.New("the renewal approval names other identities than the switch")
	case sw.FactoryIdentity != opts.BotLogin:
		return time.Time{}, errors.New("the switch's factory identity is not the automation account this gate is configured with")
	}
	digest, err := checkRenewalPins(opts.Base)
	if err != nil {
		return time.Time{}, err
	}
	if digest != a.Record.PinsDigest {
		return time.Time{}, errors.New("the renewal approval binds other pins than the base holds")
	}
	if keyEnd.Before(until) {
		until = keyEnd
	}
	return until, nil
}

// renewalState is what the base says about renewals.
type renewalState struct {
	// on is true when the base switch is on, or is there and cannot be read
	// (which is never taken for off).
	on  bool
	sw  RenewalSwitch
	err error
	// factory and renewal are the further automation identities named. No
	// owner is ever among them.
	factory, renewal []string
}

// applySwitch takes a decoded switch into the state. A switch that is off
// contributes only a renewal identity that cannot be a person: its factory
// name is ignored, so a switch that does nothing can lock nobody out.
func (s *renewalState) applySwitch(sw RenewalSwitch, owners []string) {
	if renewalLogin(sw.RenewalIdentity) {
		s.renewal = append(s.renewal, sw.RenewalIdentity)
	}
	if !sw.Enabled {
		return
	}
	s.sw, s.on = sw, true
	if factoryLoginRE.MatchString(sw.FactoryIdentity) && !foldIn(sw.FactoryIdentity, owners) {
		s.factory = append(s.factory, sw.FactoryIdentity)
	}
	if !distinctIdentities(sw.FactoryIdentity, sw.RenewalIdentity) || foldIn(sw.FactoryIdentity, owners) {
		s.err = errors.New("renewal switch: its identities are not a factory account apart from the owner and a separate renewal identity")
	}
}

// applyApproval takes the renewal identity an approval names, whether or not
// the approval still verifies: the name only ever makes the gate stricter.
func (s *renewalState) applyApproval(a RenewalApproval) {
	if renewalLogin(a.Record.RenewalIdentity) {
		s.renewal = append(s.renewal, a.Record.RenewalIdentity)
	}
}

// loadRenewalState reads the base's switch and approval. owners are the logins
// that are never taken for automation.
func loadRenewalState(base Tree, owners []string) renewalState {
	var s renewalState
	raw, err := base.ReadOptional(RenewalSwitchPath, maxApprovalBytes+1)
	switch {
	case err != nil:
		s.on, s.err = true, fmt.Errorf("renewal switch: %w", err)
	case raw != nil:
		if sw, err := decodeRenewalSwitch(raw); err != nil {
			s.on, s.err = true, err
		} else {
			s.applySwitch(sw, owners)
		}
	}
	if raw, err := base.ReadOptional(RenewalApprovalPath, maxApprovalBytes+1); err == nil && raw != nil {
		if a, err := decodeRenewalApproval(raw); err == nil {
			s.applyApproval(a)
		}
	}
	return s
}

// ownerLogins are the logins never taken for automation: the configured owner,
// the default owner and the owners of the base's pinned key file.
func ownerLogins(opts Options, loadKeys func() (*ApprovalKeys, error)) []string {
	out := []string{DefaultOwnerLogin, opts.Owner}
	if keys, err := loadKeys(); err == nil {
		out = append(out, keys.Owners...)
	}
	return out
}
