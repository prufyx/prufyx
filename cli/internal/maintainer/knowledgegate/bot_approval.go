// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The approval-bot tier: a key tier of the owner-signed key file whose
// signature the gate accepts for a closed list of approval kinds (the key's
// `kinds`), under caps counted from the base tree, a gate-side pause per kind,
// and a ledger entry for every approval. The knowledge gate, not the signer,
// is the boundary: the signer's own checks raise the cost of a mistake, never
// of a forgery. Everything in this file is a core gate file. Its change needs a
// gatePaths approval: from an owner, or, only while the repository variable
// KNOWLEDGE_BOT_CORE is "on", from the approval bot under the controls of
// bot_core.go. So a bot approval can change this file.
//
// Nothing here is reachable until an owner-signed key file change registers an
// approval-bot key, and the gate refuses every bot approval while the cap
// check is not known to run against the tip of the base branch
// (Options.BotBaseIsTip, set only by the gate's own flag).
const (
	// ApprovalTierApprovalBot is the tier of an approval-bot key.
	ApprovalTierApprovalBot = "approval-bot"

	// MaxBotKeyLifetime is how far past the gate's clock a bot key's notAfter
	// may lie, for both bot tiers.
	MaxBotKeyLifetime = 90 * 24 * time.Hour
	// BotApprovalMaxAge is how old a bot approval may be at the gate's clock
	// (an owner approval may be MaxApprovalAge old). The signer chooses
	// decidedAt; this bounds how far back it can lie.
	BotApprovalMaxAge = 3 * 24 * time.Hour
	// BotCountWindow is the span the weekly caps count over; BotDayWindow the
	// span of the per-day cap. A ledger entry is counted while its decidedAt is
	// newer than now minus the window plus BotApprovalMaxAge, because an
	// approval admitted at time T has decidedAt in [T-BotApprovalMaxAge, T+5m]:
	// backdating cannot move an approval out of its window, and spreading
	// decidedAt over the age bound cannot beat the per-day cap.
	BotCountWindow = 7 * 24 * time.Hour
	BotDayWindow   = 24 * time.Hour

	// BotLedgerDir is the append-only ledger directory under the approval
	// directory; BotLedgerSchema the schema of one entry.
	BotLedgerDir    = "bot-ledger"
	BotLedgerSchema = "prufyx.io/bot-approval-ledger/v1"

	// CheckBotApprovals names the check in a gate report; AlarmBotApproval the
	// alarm raised whenever a change carries a bot approval or ledger entry.
	CheckBotApprovals = "bot-approvals"
	AlarmBotApproval  = "bot-approval"

	maxBotLedgerEntries = 8192
)

// The closed list of kinds an approval-bot key may name. batch is parsed and
// counted, but the gate admits no bot-signed knowledge batch yet (batch.go
// refuses every key without the owner tier): it is a stage 2 kind. pathPolicy
// is parsed and counted too, but no key file may name it or batch (see
// botKindKeyAdmissible) until a review-bot tier exists.
const (
	BotKindRule            = "rule"
	BotKindLineAttestation = "lineAttestation"
	BotKindMember          = "member"
	BotKindRepinBaseline   = "repinBaseline"
	BotKindPathPolicy      = "pathPolicy"
	BotKindBatch           = "batch"
	BotKindGatePaths       = "gatePaths"
)

var botKinds = []string{BotKindRule, BotKindLineAttestation, BotKindMember, BotKindRepinBaseline, BotKindPathPolicy, BotKindBatch, BotKindGatePaths}

func knownBotKind(kind string) bool {
	for _, k := range botKinds {
		if k == kind {
			return true
		}
	}
	return false
}

// botKindForSubject is the one function that maps an approval record's subject
// to a bot kind. It is false for a subject it does not know, which every caller
// refuses.
func botKindForSubject(subject string) (string, bool) {
	switch subject {
	case "":
		return BotKindRule, true
	case ApprovalSubjectLineAttestation:
		return BotKindLineAttestation, true
	case ApprovalSubjectPathPolicy:
		return BotKindPathPolicy, true
	case ApprovalSubjectRepinBaseline:
		return BotKindRepinBaseline, true
	case ApprovalSubjectRegistry, ApprovalSubjectServed, ApprovalSubjectDistributions:
		return BotKindMember, true
	case ApprovalSubjectGatePaths:
		return BotKindGatePaths, true
	}
	return "", false
}

// approvalBotTier reports whether the key is an approval-bot key.
func (k ApprovalKey) approvalBotTier() bool { return k.Tier == ApprovalTierApprovalBot }

func (k ApprovalKey) hasKind(kind string) bool {
	for _, x := range k.Kinds {
		if x == kind {
			return true
		}
	}
	return false
}

// botKindKeyAdmissible reports whether an approval-bot key may name the kind.
// pathPolicy and batch need a second, independent reviewer signature that no
// code provides yet: a key that names either does not parse. The kinds stay
// known (pause tokens, ledger kinds, caps); only the key file refuses them. The
// owner tier signs them as before.
func botKindKeyAdmissible(kind string) bool {
	return kind != BotKindPathPolicy && kind != BotKindBatch
}

// checkKeyTier is the key file's tier rules: kinds and identity belong to the
// approval-bot tier (identity is optional on the onboarding-bot tier, so the
// key file that exists today parses unchanged), an unknown tier refuses the
// whole file.
func checkKeyTier(file ApprovalKeys, key ApprovalKey) error {
	switch {
	case key.ownerTier():
		if key.Kinds != nil || key.Identity != "" {
			return fmt.Errorf("approval keys: owner key %q may not name kinds or an identity", key.KeyID)
		}
	case key.botTier():
		if key.Kinds != nil {
			return fmt.Errorf("approval keys: onboarding-bot key %q may not name kinds", key.KeyID)
		}
		if key.Identity != "" && (!approvalLoginRE.MatchString(key.Identity) || !file.isBot(key.Identity)) {
			return fmt.Errorf("approval keys: onboarding-bot key %q names an identity that is not in bots", key.KeyID)
		}
	case key.approvalBotTier():
		if len(key.Kinds) == 0 {
			return fmt.Errorf("approval keys: approval-bot key %q names no kinds", key.KeyID)
		}
		seen := map[string]bool{}
		for _, kind := range key.Kinds {
			if !knownBotKind(kind) || seen[kind] {
				return fmt.Errorf("approval keys: approval-bot key %q has an unknown or repeated kind", key.KeyID)
			}
			if !botKindKeyAdmissible(kind) {
				return fmt.Errorf("approval keys: approval-bot key %q names kind %s, which no approval-bot key may sign until a review-bot tier exists", key.KeyID, kind)
			}
			seen[kind] = true
		}
		if seen[BotKindGatePaths] && len(key.Kinds) != 1 {
			return fmt.Errorf("approval keys: approval-bot key %q shares kind %s with another kind", key.KeyID, BotKindGatePaths)
		}
		if !approvalLoginRE.MatchString(key.Identity) || !file.isBot(key.Identity) {
			return fmt.Errorf("approval keys: approval-bot key %q has no identity in bots", key.KeyID)
		}
	default:
		return fmt.Errorf("approval keys: key %q has an unknown tier", key.KeyID)
	}
	return nil
}

// botGateContext is what a gate run tells the key set about itself.
type botGateContext struct {
	pause botPause
	// onTip is set only when the run states that its base is the tip of the
	// branch the change merges into (the caps are counted from that base).
	onTip bool
}

// checkBotSigner is the signer-side rules of an approval-bot key, run once the
// signature verified: the gate run's context, the kind in the key's kinds, the
// key's one identity, and the pause.
func (k ApprovalKeys) checkBotSigner(key ApprovalKey, r ApprovalRecord) error {
	ctx := k.bot
	if ctx == nil {
		return errors.New("approval: an approval-bot key is accepted only inside a gate run")
	}
	if !ctx.onTip {
		return errors.New("approval: bot approvals are refused while the caps are not counted against the tip of the base branch")
	}
	kind, ok := botKindForSubject(r.Subject)
	if !ok {
		return errors.New("approval: no bot kind for this subject")
	}
	if !key.hasKind(kind) {
		return fmt.Errorf("approval: the approval-bot key does not sign kind %s", kind)
	}
	if key.Identity == "" || r.Identity != key.Identity || !k.isBot(r.Identity) || k.isOwner(r.Identity) {
		return fmt.Errorf("approval: %s is not the identity of this approval-bot key", r.Identity)
	}
	if ctx.pause.paused(kind) {
		return fmt.Errorf("approval: the bot signer is paused for kind %s", kind)
	}
	return nil
}

// Pause. KNOWLEDGE_BOT_SIGNER_PAUSED pauses every bot kind; the kinds list
// (KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS) pauses the named ones. Both fail closed:
// a list that is not exactly comma-separated known tokens pauses ALL kinds. An
// empty list pauses nothing, as an unset variable does.
type botPause struct {
	all       bool
	malformed bool
	kinds     map[string]bool
}

func botPauseTokens() []string {
	return append(append([]string{}, botKinds...), "onboarding", "automation")
}

func parseBotPause(all bool, list string) botPause {
	p := botPause{all: all, kinds: map[string]bool{}}
	if list == "" {
		return p
	}
	known := map[string]bool{}
	for _, t := range botPauseTokens() {
		known[t] = true
	}
	for _, tok := range strings.Split(list, ",") {
		if !known[tok] {
			p.malformed = true
			continue
		}
		p.kinds[tok] = true
	}
	return p
}

func (p botPause) paused(kind string) bool { return p.all || p.malformed || p.kinds[kind] }

func (o Options) botPause() botPause { return parseBotPause(o.BotSignerPaused, o.BotSignerPausedKinds) }

// Caps. All constants are core gate constants: raising one is an owner-signed
// change of this file. Derivation and the table: the delegated signing design.
type botCap struct{ week, day, change int }

// botCapGroup maps a kind to the group whose cap counts it. A kind with no
// cap is refused.
func botCapGroup(kind string) string {
	switch kind {
	case BotKindRule, BotKindLineAttestation:
		return "rule+lineAttestation"
	case BotKindMember, BotKindRepinBaseline:
		return "member+repinBaseline"
	}
	return kind
}

var botCaps = map[string]botCap{
	"rule+lineAttestation": {week: 40, day: 12, change: 15},
	"member+repinBaseline": {week: 10},
	BotKindPathPolicy:      {week: 5, change: 1},
	BotKindGatePaths:       {week: 10, change: 1},
	BotKindBatch:           {week: 2, change: 15},
}

// Gate files a bot key may approve under kind gatePaths with no further
// control than the caps and the ledger: data only, exact files, no directory
// prefix. Every other gate file is core. A bot approval of a core file is
// refused unless the repository variable KNOWLEDGE_BOT_CORE is "on"; then
// botCoreAdmission (bot_core.go) can admit it, the gate's build closure, the
// signer and this package included, so a bot-signed Go file can be part of the
// next gate. Changes under .github/ or scripts/, trust material and attesting
// targets are never admitted with a bot signature.
// TestBotGatePathsAllowListIsDataOnly pins this list.
//
// The authority file is on the list under a row rule: a bot approval covers it
// only as an append of rows (botAuthorityRowsRule), and only alone.
var botGatePathsAllowList = []string{
	"cli/internal/cncfcheck/data/cncf-subprojects.json",
	RepositoryAuthorityPath,
}

// botAuthorityRowsCap is the most rows one bot-signed change may append to the
// repository authority file. 20 is far above the 8 pin rows of the file's first
// batch (the rows of its additions slugs are refused) and stays near the cap of 15 of the other row-bearing kinds; with
// the gatePaths cap of 10 changes a week a bot adds at most 200 rows a week,
// every one a new slug that no bound pin entry or base row names.
const botAuthorityRowsCap = 20

// botGatePathAllowed reports whether a bot gatePaths approval may cover rel.
func botGatePathAllowed(rel string) bool {
	if path.Clean(rel) != rel || strings.HasSuffix(rel, "/") || !strings.HasSuffix(rel, ".json") {
		return false
	}
	for _, a := range botGatePathsAllowList {
		if a == rel {
			return true
		}
	}
	return false
}

// botRuleKindRefusal says why a verified rule approval may not admit a change
// when a bot-tier key signed it: an empty-subject approval names the rule and
// its digests, not what kind of loosening the change is, so the gate reads the
// change's kinds itself. A bot key may admit a new rule, a renewal, a repin, a
// withdrawal, an expiry or an unpin; every other kind (and any kind added to
// the classifier later) is an owner decision. An approval that cannot be
// decoded counts as a bot's. Empty means no objection.
func botRuleKindRefusal(raw []byte, keys *ApprovalKeys, kinds []string) string {
	if env, err := decodeApproval(raw); err == nil && !approvalSignedByBot(keys, env.KeyID) {
		return ""
	}
	for _, k := range kinds {
		switch k {
		case KindNew, KindRenew, KindRepin, KindWithdraw, KindExpire, KindUnpin:
			continue
		}
		return "a bot-tier approval may not admit a " + k + " change: only an owner approval decides it"
	}
	return ""
}

// approvalSignedByBot reports whether an approval file is signed by anything
// but a pinned owner key: an approval-bot or onboarding-bot key, an unpinned
// key (a key that is no longer pinned counts as a bot key) or, with no key set,
// anything at all (fail closed).
func approvalSignedByBot(keys *ApprovalKeys, keyID string) bool {
	if keys == nil {
		return true
	}
	k := keys.keyByID(keyID)
	return k == nil || !k.ownerTier()
}

// The ledger. One entry per bot approval event, append-only, named by the
// sha256 of its own bytes. The gate admits an approval and its entry only
// together; the count of the caps reads this directory (not the approval
// directories, whose files can be overwritten or removed).
type BotLedgerEntry struct {
	Schema          string `json:"schema"`
	KeyID           string `json:"keyId"`
	Kind            string `json:"kind"`
	Subject         string `json:"subject"`
	Pack            string `json:"pack"`
	RuleID          string `json:"ruleId"`
	DecidedAt       string `json:"decidedAt"`
	CandidateDigest string `json:"candidateDigest"`
}

var botLedgerNameRE = regexp.MustCompile(`^[0-9a-f]{64}\.json$`)

func (e BotLedgerEntry) validate() error {
	kind, ok := botKindForSubject(e.Subject)
	if e.Schema != BotLedgerSchema || !approvalDigestRE.MatchString(e.KeyID) || !ok || kind != e.Kind || !approvalTokenRE.MatchString(e.Pack) || !approvalTokenRE.MatchString(e.RuleID) ||
		!approvalTimeRE.MatchString(e.DecidedAt) || !approvalDigestRE.MatchString(e.CandidateDigest) {
		return errors.New("ledger entry field out of range")
	}
	return nil
}

// File returns the entry's file name and bytes (compact JSON, one newline).
func (e BotLedgerEntry) File() (string, []byte, error) {
	if err := e.validate(); err != nil {
		return "", nil, err
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return "", nil, err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) + ".json", append(raw, '\n'), nil
}

// BotLedgerEntryOf is the ledger entry a bot approval needs.
func BotLedgerEntryOf(env ApprovalEnvelope) (BotLedgerEntry, error) {
	kind, ok := botKindForSubject(env.Record.Subject)
	if !ok {
		return BotLedgerEntry{}, errors.New("no bot kind for this subject")
	}
	e := BotLedgerEntry{Schema: BotLedgerSchema, KeyID: env.KeyID, Kind: kind, Subject: env.Record.Subject, Pack: env.Record.Pack, RuleID: env.Record.RuleID, DecidedAt: env.Record.DecidedAt, CandidateDigest: env.Record.CandidateDigest}
	if err := e.validate(); err != nil {
		return BotLedgerEntry{}, err
	}
	return e, nil
}

func decodeBotLedgerEntry(raw []byte) (BotLedgerEntry, error) {
	var e BotLedgerEntry
	if len(raw) > maxApprovalBytes {
		return e, errors.New("ledger entry too large")
	}
	if err := strictDecode(bytes.TrimSuffix(raw, []byte("\n")), &e); err != nil {
		return e, err
	}
	return e, nil
}

// botFile is one approval file as read for the bot check.
type botFile struct {
	present bool
	ok      bool // decodes as an approval envelope
	env     ApprovalEnvelope
	raw     []byte
}

func readBotFile(tr Tree, p string) (botFile, error) {
	raw, err := tr.ReadOptional(p, maxApprovalBytes+1)
	if err != nil {
		return botFile{}, err
	}
	if raw == nil {
		return botFile{}, nil
	}
	env, derr := decodeApproval(raw)
	return botFile{present: true, ok: derr == nil, env: env, raw: raw}, nil
}

// decidedAt returns the approval's decision time; false when it cannot be read.
func (f botFile) decidedAt() (time.Time, bool) {
	if !f.ok {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, f.env.Record.DecidedAt)
	return at, err == nil
}

// inBotWindow reports whether a base approval is still inside the span the
// caps count over. A file that cannot be read, or whose time cannot, is inside.
func (f botFile) inBotWindow(now time.Time) bool {
	at, ok := f.decidedAt()
	return !ok || at.After(now.Add(-(BotCountWindow + BotApprovalMaxAge)))
}

// botApprovalCheck is the gate's bot rule over the whole change. It always runs
// and says what it saw. It refuses:
//   - a bot approval (new or replacing one) without exactly one matching new
//     ledger entry, and a ledger entry without its approval;
//   - any change of an existing ledger entry, or its removal; an entry or
//     approval file of the base that does not decode is counted and protected;
//   - the removal of a bot approval of the base inside the count window, and
//     its replacement by an approval not decided strictly later;
//   - a new entry above the weekly, daily or per-change cap of its kind,
//     counted from the base's ledger; an entry dated outside the bot age bound;
//   - a bot approval or entry of a paused kind, or while the base is not
//     known to be the tip of the base branch;
//   - a bot signature in a change of trust material.
func (r *Report) botApprovalCheck(opts Options, loadKeys func() (*ApprovalKeys, error)) {
	layout := opts.Layout
	ledgerDir := layout.ApprovalDir + "/" + BotLedgerDir
	var approvalPaths, ledgerPaths, onboardingPaths []string
	trustChanged := false
	for _, p := range r.ChangedPaths {
		switch {
		case layout.trustPath(p):
			trustChanged = true
		case strings.HasPrefix(p, ledgerDir+"/"):
			ledgerPaths = append(ledgerPaths, p)
		case layout.BatchDir != "" && strings.HasPrefix(p, layout.BatchDir+"/"):
			// A bot-signed knowledge batch is refused by the batch gate.
		case strings.HasPrefix(p, layout.ApprovalDir+"/"):
			approvalPaths = append(approvalPaths, p)
		case layout.Onboarding.Dir != "" && strings.HasPrefix(p, layout.Onboarding.Dir+"/"):
			onboardingPaths = append(onboardingPaths, p)
		}
	}
	if len(approvalPaths) == 0 && len(ledgerPaths) == 0 && !(trustChanged && len(onboardingPaths) > 0) {
		r.add(CheckBotApprovals, true, "0 bot approvals, 0 ledger entries")
		return
	}
	keys, kerr := loadKeys()
	if kerr != nil {
		keys = nil
	}
	pause := opts.botPause()
	now := opts.Now
	var problems []string
	problem := func(p, why string) { problems = append(problems, logSafe(p)+" ("+why+")") }

	type needEntry struct {
		path string
		name string
	}
	var needs []needEntry
	botApprovals := 0
	botSignaturePresent := false

	sort.Strings(approvalPaths)
	for _, p := range approvalPaths {
		base, err := readBotFile(opts.Base, p)
		if err != nil {
			problem(p, "base: "+logSafe(err.Error()))
			continue
		}
		head, err := readBotFile(opts.Head, p)
		if err != nil {
			problem(p, "head: "+logSafe(err.Error()))
			continue
		}
		if base.present && head.present && bytes.Equal(base.raw, head.raw) {
			continue
		}
		baseProtected := base.present && (!base.ok || approvalSignedByBot(keys, base.env.KeyID))
		headBot := head.present && head.ok && approvalSignedByBot(keys, head.env.KeyID)
		if baseProtected && base.inBotWindow(now) {
			baseAt, baseKnown := base.decidedAt()
			headAt, headKnown := head.decidedAt()
			switch {
			case !head.present:
				problem(p, "a bot approval may not be removed inside the count window")
			case !head.ok || !headKnown || !baseKnown:
				problem(p, "a bot approval inside the count window may be replaced only by a readable approval decided strictly later")
			case !headAt.After(baseAt):
				problem(p, "a bot approval inside the count window may be replaced only by an approval decided strictly later")
			}
		}
		if !headBot {
			continue
		}
		botApprovals++
		botSignaturePresent = true
		kind, ok := botKindForSubject(head.env.Record.Subject)
		if !ok {
			problem(p, "no bot kind for this subject")
			continue
		}
		if want := layout.ApprovalDir + "/" + head.env.Record.Pack + "/" + head.env.Record.RuleID + ".json"; p != want {
			problem(p, "the approval file is not at the path its record names")
			continue
		}
		if pause.paused(kind) {
			problem(p, "the bot signer is paused for kind "+kind)
		}
		if botHeadBoundKind(kind) {
			if err := botHeadBinding(opts, head.env.Record.CandidateID, p); err != nil {
				problem(p, logSafe(err.Error()))
			}
		}
		e, err := BotLedgerEntryOf(head.env)
		if err != nil {
			problem(p, logSafe(err.Error()))
			continue
		}
		name, _, err := e.File()
		if err != nil {
			problem(p, logSafe(err.Error()))
			continue
		}
		needs = append(needs, needEntry{path: p, name: name})
	}

	// New ledger entries, and refusal of any change of an old one.
	newEntries := map[string]BotLedgerEntry{}
	sort.Strings(ledgerPaths)
	for _, p := range ledgerPaths {
		name := strings.TrimPrefix(p, ledgerDir+"/")
		if !botLedgerNameRE.MatchString(name) {
			problem(p, "not <sha256>.json")
			continue
		}
		baseRaw, err := opts.Base.ReadOptional(p, maxApprovalBytes+1)
		if err != nil {
			problem(p, "base: "+logSafe(err.Error()))
			continue
		}
		if baseRaw != nil {
			problem(p, "a ledger entry is append-only: it may not be changed or removed")
			continue
		}
		raw, err := opts.Head.ReadOptional(p, maxApprovalBytes+1)
		if err != nil || raw == nil {
			problem(p, "head: unreadable ledger entry")
			continue
		}
		e, err := decodeBotLedgerEntry(raw)
		if err != nil {
			problem(p, "does not decode: "+logSafe(err.Error()))
			continue
		}
		wantName, wantRaw, err := e.File()
		if err != nil || wantName != name || !bytes.Equal(wantRaw, raw) {
			problem(p, "not the canonical file of its entry, or not named by its digest")
			continue
		}
		at, err := time.Parse(time.RFC3339, e.DecidedAt)
		if err != nil || at.Before(now.Add(-BotApprovalMaxAge)) || at.After(now.Add(approvalClockSkew)) {
			problem(p, "decidedAt is outside the bot age bound of the gate's clock")
			continue
		}
		if pause.paused(e.Kind) {
			problem(p, "the bot signer is paused for kind "+e.Kind)
		}
		newEntries[name] = e
	}

	// Approval and entry arrive together, one for one.
	wanted := map[string]string{}
	for _, n := range needs {
		if _, ok := newEntries[n.name]; !ok {
			problem(n.path, "a bot approval needs exactly one matching new ledger entry")
		}
		wanted[n.name] = n.path
	}
	names := make([]string, 0, len(newEntries))
	for name := range newEntries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if _, ok := wanted[name]; !ok {
			problem(ledgerDir+"/"+name, "a ledger entry without its matching approval")
		}
	}

	if (botApprovals > 0 || len(newEntries) > 0) && !opts.BotBaseIsTip {
		problem(ledgerDir, "bot approvals are refused while the caps are not counted against the tip of the base branch")
	}

	// Caps, counted from the base ledger.
	groupCounts := map[string]int{}
	if len(newEntries) > 0 {
		baseEntries, err := opts.Base.Dir(ledgerDir, maxApprovalBytes+1, maxBotLedgerEntries)
		if err != nil {
			problem(ledgerDir, "base ledger unreadable: "+logSafe(err.Error()))
		} else {
			week, day := map[string]int{}, map[string]int{}
			groups := map[string]bool{}
			for _, e := range newEntries {
				groups[botCapGroup(e.Kind)] = true
			}
			bnames := make([]string, 0, len(baseEntries))
			for n := range baseEntries {
				bnames = append(bnames, n)
			}
			sort.Strings(bnames)
			for _, n := range bnames {
				be, derr := decodeBotLedgerEntry(baseEntries[n])
				at, terr := time.Parse(time.RFC3339, be.DecidedAt)
				if derr != nil || be.validate() != nil || terr != nil {
					// An entry that cannot be read counts everywhere.
					for g := range groups {
						week[g]++
						day[g]++
					}
					continue
				}
				g := botCapGroup(be.Kind)
				if at.After(now.Add(-(BotCountWindow + BotApprovalMaxAge))) {
					week[g]++
				}
				if at.After(now.Add(-(BotDayWindow + BotApprovalMaxAge))) {
					day[g]++
				}
			}
			for _, e := range newEntries {
				groupCounts[botCapGroup(e.Kind)]++
			}
			gs := make([]string, 0, len(groupCounts))
			for g := range groupCounts {
				gs = append(gs, g)
			}
			sort.Strings(gs)
			for _, g := range gs {
				c, ok := botCaps[g]
				if !ok {
					problem(ledgerDir, "no cap for kind group "+g)
					continue
				}
				n := groupCounts[g]
				switch {
				case c.change > 0 && n > c.change:
					problem(ledgerDir, fmt.Sprintf("%s: %d entries in one change, at most %d", g, n, c.change))
				case week[g]+n > c.week:
					problem(ledgerDir, fmt.Sprintf("%s: this would be %d inside the weekly window, at most %d", g, week[g]+n, c.week))
				case c.day > 0 && day[g]+n > c.day:
					problem(ledgerDir, fmt.Sprintf("%s: this would be %d inside the daily window, at most %d", g, day[g]+n, c.day))
				}
			}
		}
	}

	// Trust material never travels with a bot signature.
	if trustChanged {
		for _, p := range onboardingPaths {
			raw, err := opts.Head.ReadOptional(p, maxOnboardingBytes+1)
			if err != nil {
				problem(p, "head: "+logSafe(err.Error()))
				continue
			}
			if raw == nil {
				continue
			}
			env, err := decodeOnboardingFile(path.Base(p), raw)
			if err != nil || approvalSignedByBot(keys, env.KeyID) {
				botSignaturePresent = true
			}
		}
		if len(newEntries) > 0 {
			botSignaturePresent = true
		}
		if botSignaturePresent {
			problem(layout.ApprovalKeysPath, "a change of trust material may not carry a bot signature")
		}
	}

	if botApprovals > 0 || len(newEntries) > 0 {
		r.alarm(AlarmBotApproval, "the change carries %d bot approvals and %d new ledger entries (%s)", botApprovals, len(newEntries), map[bool]string{true: "admitted", false: "refused"}[len(problems) == 0])
	}
	r.add(CheckBotApprovals, len(problems) == 0, "%d bot approvals, %d new ledger entries%s", botApprovals, len(newEntries), listDetail(problems))
}
