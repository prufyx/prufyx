// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"
)

// The binding checks of a bot approval over a core gate file (every gate file
// that is not on botGatePathsAllowList). Each control is its own function; the
// approval is admitted only when every one of them answers. A missing or
// unreadable answer refuses.
const (
	// MaxBotCoreChangesInWindow refuses a bot approval of a core gate file when
	// the base ledger holds this many gatePaths entries decided within
	// BotDayWindow plus BotApprovalMaxAge (four days); every gatePaths entry
	// counts, data ones included (the entry does not say which it was). The
	// count goes by decidedAt, which may be up to BotApprovalMaxAge (three days)
	// in the past at admission, so an entry can leave the count one day after it
	// was admitted: this is not a limit of two per four days. The weekly cap of
	// 10 gatePaths approvals (botCaps) holds besides.
	MaxBotCoreChangesInWindow = 2

	botCoreEventName = "pull_request_target"
	gitModeRegular   = "100644"
)

// botTouchesCore reports whether any of the gate files is a core file.
func botTouchesCore(touched []string) bool {
	for _, p := range touched {
		if !botGatePathAllowed(p) {
			return true
		}
	}
	return false
}

// botCoreSwitch is the one value of the run's switch that admits a bot approval
// of a core gate file.
const botCoreSwitch = "on"

func botCoreOn(value string) bool { return value == botCoreSwitch }

// botCoreSwitchControl refuses every bot approval of a core gate file unless the
// run was switched on.
func botCoreSwitchControl(on bool) error {
	if !on {
		return fmt.Errorf("a bot approval of a core gate file is switched off: it needs the repository variable KNOWLEDGE_BOT_CORE set to %q", botCoreSwitch)
	}
	return nil
}

// botCoreOwnCheckDirs are the directories the required checks are made of: the
// workflows and the scripts they run.
var botCoreOwnCheckDirs = []string{".github", "scripts"}

// botCoreOwnChecksControl refuses a change of anything under .github/ or
// scripts/: the required checks of the unsigned head come from workflows and
// scripts the change itself could rewrite. The object store's list counts too:
// it sees a change of mode.
func botCoreOwnChecksControl(changed []string, changes []TreeChange) error {
	paths := append([]string(nil), changed...)
	for _, c := range changes {
		paths = append(paths, c.Path)
	}
	for _, p := range paths {
		lower := strings.ToLower(p)
		for _, dir := range botCoreOwnCheckDirs {
			if lower == dir || strings.HasPrefix(lower, dir+"/") {
				return fmt.Errorf("a change that touches %s/ is approved by the owner only, it may not carry a bot signature: %s", dir, logSafe(p))
			}
		}
	}
	return nil
}

// botReaderLoginRE is a GitHub login, of a person or of an App.
var botReaderLoginRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}(\[bot\])?$`)

// botReaderControl requires the account the readings come from to be configured
// and to be none of reserved: the owners, the bots and the Actions app, which
// every workflow speaks as. GitHub logins differ in more than case.
func botReaderControl(configured string, reserved []string) error {
	if !botReaderLoginRE.MatchString(configured) {
		return errors.New("the readings have no account of their own: the repository variable KNOWLEDGE_BOT_READER_LOGIN is unset or is no login")
	}
	for _, login := range reserved {
		if strings.EqualFold(configured, login) {
			return errors.New("the repository variable KNOWLEDGE_BOT_READER_LOGIN names the owner, a bot or the Actions app: the readings need an account of their own")
		}
	}
	return nil
}

// botCoreTrustControl refuses trust material with any bot signature.
func botCoreTrustControl(layout Layout, changed []string) error {
	for _, p := range changed {
		if layout.trustPath(p) {
			return fmt.Errorf("a change of trust material may not carry a bot signature: %s", logSafe(p))
		}
	}
	return nil
}

// botCoreEventControl refuses every run but the pull request run: a merge-queue
// run takes its workflow definition from the queued commit.
func botCoreEventControl(event string) error {
	if event != botCoreEventName {
		return errors.New("a bot approval of a core gate file is admitted only in a " + botCoreEventName + " run")
	}
	return nil
}

// botCoreCapControl counts the base ledger's gatePaths entries of the four-day
// window. An entry that cannot be read counts.
func botCoreCapControl(layout Layout, base Tree, now time.Time) error {
	entries, err := base.Dir(layout.ApprovalDir+"/"+BotLedgerDir, maxApprovalBytes+1, maxBotLedgerEntries)
	if err != nil {
		return errors.New("the base ledger is unreadable: " + logSafe(err.Error()))
	}
	n := 0
	for _, raw := range entries {
		e, derr := decodeBotLedgerEntry(raw)
		at, terr := time.Parse(time.RFC3339, e.DecidedAt)
		if derr != nil || e.validate() != nil || terr != nil {
			n++
			continue
		}
		if e.Kind == BotKindGatePaths && at.After(now.Add(-(BotDayWindow + BotApprovalMaxAge))) {
			n++
		}
	}
	if n >= MaxBotCoreChangesInWindow {
		return fmt.Errorf("%d bot gate changes already inside the four-day window, at most %d", n, MaxBotCoreChangesInWindow)
	}
	return nil
}

// botApprovalCommit requires the commit the gate checks to have exactly one
// parent and to change only the paths allowed says it may: the value is the
// statuses git may report for that path. It returns the parent, which is the
// unsigned head the approval was made for.
func botApprovalCommit(commit *HeadCommit, headSHA string, allowed func(path string) string) (string, error) {
	switch {
	case commit == nil:
		return "", errors.New("the run could not read the head commit")
	case !shaRE.MatchString(headSHA) || commit.SHA != headSHA:
		return "", errors.New("the head commit read is not the commit the gate checks")
	case len(commit.Parents) != 1 || !shaRE.MatchString(commit.Parents[0]):
		return "", fmt.Errorf("the approval commit must have exactly one parent, it has %d", len(commit.Parents))
	case len(commit.Changes) == 0:
		return "", errors.New("the approval commit changes nothing")
	}
	var bad []string
	for _, c := range commit.Changes {
		if len(c.Status) != 1 || !strings.Contains(allowed(c.Path), c.Status) || c.Mode != gitModeRegular {
			bad = append(bad, logSafe(c.Path))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return "", errors.New("the approval commit may add only the approval and its ledger entry, not" + listDetail(bad))
	}
	return commit.Parents[0], nil
}

// botCoreApprovalCommit is the approval commit of a core change: it adds exactly
// the approval file and the ledger entry of that approval.
func botCoreApprovalCommit(commit *HeadCommit, headSHA, approvalPath, ledgerPath string) (string, error) {
	parent, err := botApprovalCommit(commit, headSHA, func(p string) string {
		if p == approvalPath || p == ledgerPath {
			return "A"
		}
		return ""
	})
	if err != nil {
		return "", err
	}
	added := map[string]bool{}
	for _, c := range commit.Changes {
		added[c.Path] = true
	}
	if !added[approvalPath] || !added[ledgerPath] {
		return "", errors.New("the approval commit must add the approval and its ledger entry")
	}
	return parent, nil
}

// botHeadBinding is the head check of the bot kinds whose candidate id names a
// head (rule, lineAttestation, member): the id must be this pull request and
// the one parent of the commit the gate checks, and that commit may carry only
// approvals and ledger entries.
func botHeadBinding(opts Options, candidateID, approvalPath string) error {
	if !gateCandidateRE.MatchString(opts.CandidateID) {
		return errors.New("the change has no reference (pr-<number>)")
	}
	ledgerDir := opts.Layout.ApprovalDir + "/" + BotLedgerDir + "/"
	seen := false
	parent, err := botApprovalCommit(opts.HeadCommit, opts.HeadSHA, func(p string) string {
		switch {
		case opts.Layout.trustPath(p):
			return ""
		case strings.HasPrefix(p, ledgerDir):
			return "A"
		case strings.HasPrefix(p, opts.Layout.ApprovalDir+"/"):
			return "AM"
		}
		return ""
	})
	if err != nil {
		return err
	}
	for _, c := range opts.HeadCommit.Changes {
		seen = seen || c.Path == approvalPath
	}
	if !seen {
		return errors.New("the approval does not arrive in the approval commit")
	}
	if candidateID != opts.CandidateID+"-"+parent {
		return errors.New("the approval is not for this pull request at the unsigned head")
	}
	return nil
}

// botHeadBoundKind lists the kinds botHeadBinding applies to. repinBaseline's
// candidate id is its rule id, so its signature names no head.
func botHeadBoundKind(kind string) bool {
	return kind == BotKindRule || kind == BotKindLineAttestation || kind == BotKindMember
}

// botCoreAdmission runs every control over a core change. envelope is the
// approval file as committed. It returns what the report line says on success.
func botCoreAdmission(opts Options, keys *ApprovalKeys, changed []string, raw []byte) (string, error) {
	if err := botCoreSwitchControl(opts.BotCore); err != nil {
		return "", err
	}
	if err := botCoreTrustControl(opts.Layout, changed); err != nil {
		return "", err
	}
	if err := botCoreEventControl(opts.EventName); err != nil {
		return "", err
	}
	if err := botCoreOwnChecksControl(changed, opts.TreeChanges); err != nil {
		return "", err
	}
	reserved := append([]string{opts.Owner, opts.BotLogin, announcerLogin}, keys.Owners...)
	if err := botReaderControl(opts.BotReaderLogin, append(reserved, keys.Bots...)); err != nil {
		return "", err
	}
	if err := botAttestControl(opts.Layout, opts.Head, changed); err != nil {
		return "", err
	}
	if err := botCoreCapControl(opts.Layout, opts.Base, opts.Now); err != nil {
		return "", err
	}
	by, err := botAnnouncerFor(opts.AnnouncerAppID)
	if err != nil {
		return "", err
	}
	env, err := decodeApproval(raw)
	if err != nil {
		return "", err
	}
	entry, err := BotLedgerEntryOf(env)
	if err != nil {
		return "", err
	}
	name, _, err := entry.File()
	if err != nil {
		return "", err
	}
	parent, err := botCoreApprovalCommit(opts.HeadCommit, opts.HeadSHA, gatePathsApprovalPath(opts.Layout, opts.CandidateID), opts.Layout.ApprovalDir+"/"+BotLedgerDir+"/"+name)
	if err != nil {
		return "", err
	}
	st, statement, err := gatePathsStatementV2(opts.Layout, opts.Base, opts.Head, opts.CandidateID, parent, changed)
	if err != nil {
		return "", err
	}
	// The signature, the key's tier and kind, the identity, the age and the
	// pause are the record check's.
	if err := VerifyRecordApproval(raw, *keys, GatePathsPack, ApprovalSubjectGatePaths, opts.CandidateID, GatePathsScope, nil, statement, opts.Now); err != nil {
		return "", err
	}
	content, paths, err := coreContent(opts.TreeChanges, changed, coreExclusions(opts))
	if err != nil {
		return "", err
	}
	ev, err := decodeBotCoreEvidence(opts.CoreEvidence)
	if err != nil {
		return "", err
	}
	statementDigest := CandidateDigest(statement)
	announced := func(commit string) (string, error) {
		return botAnnouncementBody(keys.Owners, opts.Repository, content, commit, paths)
	}
	if len(st.Files) == 0 {
		return "", errors.New("the change touches no gate file")
	}
	for _, control := range []func() error{
		func() error { return botEvidenceBinding(ev, opts.CandidateID, parent) },
		func() error { return botRequiredChecksControl(ev) },
		func() error { return botOnlyGateOpenControl(ev, opts.BaseSHA) },
		func() error { return botReadingsControl(ev, keys, opts.BotReaderLogin, statementDigest, content) },
		func() error { return botAnnouncedControl(ev, by, content, announced, opts.Now) },
	} {
		if err := control(); err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("; bot approval of core files verified, two readings are claimed, statement %s of unsigned head %s, content %s", statementDigest, parent, content), nil
}
