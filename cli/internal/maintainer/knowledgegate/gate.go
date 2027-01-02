// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/evidencereattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgetargets"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetdraft"
)

// Defaults.
const (
	ReportSchema        = "prufyx.io/knowledge-gate-report/v1"
	DefaultMaxLoosening = 200
	DefaultBotLogin     = "prufyx-factory[bot]"
	// SizeAlarmPercent is the share of a size cap at which the gate raises
	// an alarm, and fails a change that loosens and grows the pack.
	SizeAlarmPercent = 80
	// Circuit breaker and daily limit defaults.
	DefaultMaxWithdrawPercent = 5
	DefaultMaxWithdrawProject = 20
	DefaultMaxDailyLoosening  = 50
)

// Proofs.
const (
	ProofNoneRequired  = "none-required"
	ProofRederived     = "rederived"
	ProofReattestation = "reattestation"
	ProofApproval      = "approval"
	// ProofSchemaLevel is the proof of a pack schema change to the lowest
	// level the head's content requires (schema.go).
	ProofSchemaLevel = "schema-level"
)

// Options configures a gate run.
type Options struct {
	Layout Layout
	// Base is the checkout the change is proposed against; Head the
	// proposed checkout. Nothing in Head is executed.
	Base, Head Tree
	// Source serves pinned upstream bytes for re-derivation. Nil fails
	// every mechanical loosening change.
	Source Source
	// Catalog is the extractor catalog; nil means extractcli.Catalog().
	Catalog     map[string]extractcli.Spec
	Concurrency int
	// Now is the gate's clock; Verify refuses a zero Now (Limits and the
	// onboarding pre-key admission still read zero as time.Now()).
	Now time.Time
	// Author is the change's author login; Sender the login of the
	// account whose action triggered this run; BotLogin the automation's.
	Author, Sender, BotLogin string
	// CandidateID names the change an owner approval of a gate-path change
	// is bound to ("pr-<number>"). Empty: a change of a gate path is refused.
	CandidateID string
	// Owner is the repository owner's login; empty means
	// DefaultOwnerLogin. Only the owner's own change (author and sender)
	// may supersede a reviewed rule.
	Owner string
	// HeadSHA is the head commit the gate checks; Commits the change's
	// commit range (base..head) with authors, committers and signature
	// verification. Both are required for automatic-merge eligibility.
	HeadSHA string
	Commits *CommitList
	// MaxLoosening caps loosening changes; 0 means DefaultMaxLoosening.
	MaxLoosening int
	// TrustRootDigest pins the reattestation trust root read from Base.
	TrustRootDigest string
	// ApprovalKeysDigest pins the owner-approval key file read from Base
	// (sha256 of the file without its trailing newline). Without it no
	// approval is accepted.
	ApprovalKeysDigest string
	// RerunWorklist is the worklist this job's own evidence repin run
	// produced, required to admit a reattestation statement.
	RerunWorklist []byte
	// TreeChanges is git's own list from BaseSHA to HeadSHA and Repository the
	// "owner/name" the run belongs to; the announcement of a core change needs
	// both.
	TreeChanges []TreeChange
	Repository  string
	// RederiveAll re-derives every active mechanical rule of the head,
	// changed or not (the scheduled run on the main branch).
	RederiveAll bool
	// Shard limits RederiveAll to the extractors of one shard (see Shard).
	// A rule whose extractor cannot be identified is always included: it
	// fails without any upstream request.
	Shard Shard
	// ShardState is what earlier runs recorded per shard (see ShardState);
	// nil when the caller keeps no state. With it, a shard that has not
	// passed within its schedule raises a shard-stale alarm.
	ShardState ShardState
	// MaxWithdrawPercent and MaxWithdrawProject are the withdrawal circuit
	// breakers: a change that withdraws more than this percent of a pack's
	// active rules, or more than this many rules of one project, fails. 0
	// means the defaults.
	MaxWithdrawPercent, MaxWithdrawProject int
	// Shadow computes everything as usual but never makes the change
	// eligible for automatic merging.
	Shadow bool
	// BotSignerPaused refuses every onboarding batch signed with an
	// onboarding-bot key (owner batches are unaffected).
	BotSignerPaused bool
	// BotSignerPausedKinds is the raw value of the per-kind pause list
	// (KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS). Empty pauses nothing; a value that
	// is not exactly comma-separated known tokens pauses every bot kind
	// (bot_approval.go).
	BotSignerPausedKinds string
	// BotBaseIsTip states that Base is the tip of the branch the change merges
	// into, so the caps counted from it are the caps of the merge. It is set
	// only by "gate verify --base-is-tip"; without it the gate admits no
	// approval-bot signature and no bot ledger entry.
	BotBaseIsTip bool
	// BotCore admits a bot approval of a core gate file (bot_core.go). It is off
	// unless "gate verify --bot-core on". BotReaderLogin is the repository
	// variable KNOWLEDGE_BOT_READER_LOGIN: the account the two readings of such
	// an approval come from. Without one no such approval is admitted.
	BotCore        bool
	BotReaderLogin string
	// ContentBaseIsTip is the same statement for content-bound approvals
	// (content_gate.go). It is never signed. The command line sets it from the
	// one --base-is-tip flag, and nothing else sets it.
	ContentBaseIsTip bool
	// BaseSHA is the base commit the run judged (40 lower-case hex digits). A
	// content-bound approval is admitted only with one, and the report carries
	// it so the merge step can compare it with the tip it merges into.
	BaseSHA string
	// HeadCommit is what git says about HeadSHA; EventName the workflow event
	// of the run; CoreEvidence the file the hosted job collected from GitHub.
	// A bot approval of a head-bound kind is admitted only with the first; a
	// bot approval of a core gate file only with all three (bot_core.go).
	HeadCommit   *HeadCommit
	EventName    string
	CoreEvidence []byte
	// AnnouncerAppID is the repository variable KNOWLEDGE_CHECK_APP_ID, as the
	// workflow read it: the own App that posts the announcement of a core
	// change. Empty means GitHub's Actions app posts it.
	AnnouncerAppID string
	// ContentPause is the raw value of the repository variable
	// KNOWLEDGE_CONTENT_APPROVALS_PAUSED, as the workflow read it. Empty and
	// "false" pause nothing; any other value pauses every content-bound
	// approval, so a typo pauses and never resumes.
	ContentPause string
	// ContentPauseRead states that the run read the variable at all (the
	// command line sets it whenever --content-pause is given). A run that did
	// not read it admits no content-bound approval.
	ContentPauseRead bool
	// OnboardingGit is mandatory for new bot-v2 admission; its refs and API
	// observations come from the trusted fetch boundary, never the candidate.
	OnboardingGit       *OnboardingGitContext
	AdmissionRESTBudget int64
	// OnboardingAdmissionInProcess is the run-time lock of the onboarding
	// admission seam. Its only setter is the "gate verify
	// --onboarding-admission=inprocess" flag; the compiled
	// Layout.OnboardingAdmission.Enabled is the other lock, and either one
	// off reports the decision "disabled". There is no verify-pr result
	// input: the seam derives the result itself, in this process.
	OnboardingAdmissionInProcess bool
	// AdmissionEvent is the authenticated event name of the run, set only by
	// "gate verify --admission-event" from the BASE-controlled workflow. The
	// seam accepts only AdmissionEventPullRequestTarget.
	AdmissionEvent string
	// AdmissionRunner is the upstream (ls-remote) runner of the seam. Nil
	// means the gate's own fixed-environment runner. The command line never
	// sets it.
	AdmissionRunner targetdraft.LsRemoteRunner
	// AdmissionVerifier replaces the in-process verifier. Nil means
	// targetdraft.VerifyOnboarding. The command line never sets it.
	AdmissionVerifier func(targetdraft.OnboardingVerifyInput) targetdraft.OnboardingVerifyResult
	// DailyLoosening is the number of loosening changes already merged by
	// the automation in the last day, counted by the caller. Nil means it
	// is unknown: the change is then never eligible for automatic merging.
	DailyLoosening *int
	// MaxDailyLoosening caps DailyLoosening plus this change; 0 means
	// DefaultMaxDailyLoosening.
	MaxDailyLoosening int
	// Citations verifies the sources of every added or changed rule, path
	// policy and line attestation against upstream (see citationCheck).
	// Nil means no upstream is available: a change that cites sources then
	// fails the citations check, it is never skipped.
	Citations CitationChecker
	// Excerpts is where provider rows are re-derived from committed
	// excerpts (see distribution_gate.go). Nil refuses every provider row.
	Excerpts *ExcerptStore
	// derivers replaces the compiled provider derivers (tests only).
	derivers map[string]ProviderDeriver
}

// CitationChecker verifies citation items against upstream; the production
// implementation is *rulecheck.CitationVerifier.
type CitationChecker interface {
	VerifyItems(ctx context.Context, items []rulecheck.CitationItem) (rulecheck.CitationReport, error)
}

// Check is one named pass/fail check.
type Check struct {
	Name   string `json:"name"`
	OK     bool   `json:"ok"`
	Detail string `json:"detail,omitempty"`
}

// Totals counts changes by class.
type Totals struct {
	Tightening int `json:"tightening"`
	Loosening  int `json:"loosening"`
}

// LimitReport reports the loosening cap.
type LimitReport struct {
	MaxLoosening int  `json:"maxLoosening"`
	Loosening    int  `json:"loosening"`
	OK           bool `json:"ok"`
}

// AutoMerge reports whether the change would be eligible for automatic
// merging. The gate never merges.
type AutoMerge struct {
	Eligible bool     `json:"eligible"`
	Reasons  []string `json:"reasons,omitempty"`
}

// Report is the gate's result.
type Report struct {
	Schema  string      `json:"schema"`
	Result  string      `json:"result"`
	Paused  bool        `json:"paused"`
	Totals  Totals      `json:"totals"`
	Limits  LimitReport `json:"limits"`
	Changes []*Change   `json:"changes"`
	// Supersedes lists the supersede pairs: the removed reviewed rule
	// and the added mechanical rule that replaces it.
	Supersedes []Supersede `json:"supersedes"`
	Checks     []Check     `json:"checks"`
	Alarms     []string    `json:"alarms"`
	// Mode is "enforce" or "shadow".
	Mode string `json:"mode"`
	// BaseSHA is the base commit the run judged, when one was given.
	BaseSHA       string      `json:"baseSha,omitempty"`
	Breakers      []Breaker   `json:"breakers"`
	Daily         DailyReport `json:"daily"`
	ChangedPaths  []string    `json:"changedPaths"`
	ChainsChanged []string    `json:"chainsChanged"`
	// CoreContentDigest names what a change of core gate files does and
	// CoreAnnouncement is the comment the hosted job posts about it.
	CoreContentDigest string `json:"coreContentDigest,omitempty"`
	CoreAnnouncement  string `json:"coreAnnouncement,omitempty"`
	// AnnouncerAppID is the own App this run takes the announcement from, empty
	// when it takes GitHub's Actions app. The job that writes the verdict as the
	// own App compares it with the id it uses.
	AnnouncerAppID string    `json:"announcerAppId,omitempty"`
	AutoMerge      AutoMerge `json:"autoMerge"`
	Author         string    `json:"author,omitempty"`
	Sender         string    `json:"sender,omitempty"`
	// HeadSHA is the head commit this result is for. A merge must be made
	// with exactly this commit.
	HeadSHA string `json:"headSha,omitempty"`

	// baselineApprovalsUsed names (by approval id) the baseline approval
	// files this change's baseline check admitted entries with.
	baselineApprovalsUsed map[string]bool

	// alarmKinds runs parallel to Alarms.
	alarmKinds []string
	// registryDefinitions holds, by pack, the head fact definitions of a
	// registryDigest change admitted with an owner approval: that pack is
	// admitted and attested under them.
	registryDefinitions map[string][]constraintengine.FactDefinition
	// servedIntroduced names the packs whose servedAPIs member this change
	// introduces with an owner approval (admitServedIntroduction).
	servedIntroduced map[string]bool
	// distributionsIntroduced names the packs whose distributions member
	// this change introduces with an owner approval.
	distributionsIntroduced map[string]bool
	// batch is the decision on the batch approval the change adds (nil:
	// none).
	batch *batchResult
	// onboarding is the decision on the onboarding batch the change adds
	// (nil: none).
	onboarding *onboardingResult
	// OnboardingAdmission is the admission decision, set only for a change
	// that adds an onboarding batch. It never touches AutoMerge.
	OnboardingAdmission *OnboardingAdmission `json:"onboardingAdmission,omitempty"`
	// citationFindings are the findings of the citations check, by item.
	citationFindings []rulecheck.CitationFinding

	// rederivedUnchanged counts rules re-derived by --rederive-all: every
	// active mechanical rule the change did not already re-derive (see
	// rederiveAll).
	rederivedUnchanged int
	// rederiveLines is every finding of the --rederive-all pass, one line
	// each (a log line is cut at 512 bytes): every failure, then the line attestations accepted
	// beyond an exact match (see rederiveFacts).
	rederiveLines []string
	// Upstream reports what the run asked GitHub for; nil when the source
	// does not count requests. Shard is the --rederive-all shard ("all"
	// when not sharded).
	Upstream *UpstreamReport `json:"upstream,omitempty"`
	Shard    string          `json:"shard,omitempty"`
	// CouldNotRun is set when the run was cut short because the GitHub
	// request budget ran out. Such a run never passes.
	CouldNotRun string `json:"couldNotRun,omitempty"`
}

// UpstreamReport is the GitHub request accounting of one run.
type UpstreamReport struct {
	RESTRequests int64 `json:"restRequests"`
	CommitCalls  int64 `json:"commitCalls"`
	TreeCalls    int64 `json:"treeCalls"`
	RawFetches   int64 `json:"rawFetches"`
	CacheHits    int64 `json:"cacheHits"`
	DiskTreeHits int64 `json:"diskTreeHits"`
	DiskBlobHits int64 `json:"diskBlobHits"`
	// GitFetches and GitReads are the anonymous git operations done for
	// IP allow-listed organisations (IPAllowListed); not REST requests.
	GitFetches         int64    `json:"gitFetches,omitempty"`
	GitReads           int64    `json:"gitReads,omitempty"`
	IPAllowListed      []string `json:"ipAllowListed,omitempty"`
	RateLimitRemaining int64    `json:"rateLimitRemaining"`
	BudgetExhausted    bool     `json:"budgetExhausted"`
	BudgetReason       string   `json:"budgetReason,omitempty"`
}

// statsSource is implemented by a Source that counts its upstream requests.
type statsSource interface{ Stats() GitHubStats }

// budgetCheck records the request accounting and fails closed when the
// budget ran out: whatever the individual rules say, a run that was starved
// of upstream data proves nothing.
func (r *Report) budgetCheck(opts Options) {
	ss, ok := opts.Source.(statsSource)
	if !ok {
		return
	}
	st := ss.Stats()
	r.Upstream = &UpstreamReport{
		RESTRequests: st.APIRequests, CommitCalls: st.CommitCalls, TreeCalls: st.TreeCalls, RawFetches: st.RawFetches,
		CacheHits: st.RawCacheHits, DiskTreeHits: st.DiskTreeHits, DiskBlobHits: st.DiskBlobHits,
		GitFetches: st.GitFetches, GitReads: st.GitReads, IPAllowListed: st.IPAllowListed,
		RateLimitRemaining: st.RateLimitRemaining, BudgetExhausted: st.BudgetExhausted, BudgetReason: st.BudgetReason,
	}
	if st.BudgetExhausted {
		r.CouldNotRun = "the GitHub REST budget ran out: " + st.BudgetReason
		r.add("rest-budget", false, "could not run: %s (%d REST requests used); nothing here is a pass, rerun after the limit resets or with a smaller shard", st.BudgetReason, st.APIRequests)
		// A starved run is not a verdict about the knowledge, so it must not
		// only turn a job red: it raises an alarm, like the other breakers.
		r.alarm(AlarmCouldNotRun, "the gate could not run: %s (%d REST requests used, shard %s); the rules of that run were not checked", st.BudgetReason, st.APIRequests, opts.Shard)
		return
	}
	if len(st.IPAllowListed) > 0 {
		r.add("rest-budget", true, "%d REST requests (%d commit, %d tree), %d raw fetches; %d git fetches and %d git reads for IP allow-listed organisations (%s)", st.APIRequests, st.CommitCalls, st.TreeCalls, st.RawFetches, st.GitFetches, st.GitReads, strings.Join(st.IPAllowListed, ", "))
		return
	}
	r.add("rest-budget", true, "%d REST requests (%d commit, %d tree), %d raw fetches", st.APIRequests, st.CommitCalls, st.TreeCalls, st.RawFetches)
}

// Passed reports whether every change was admitted and every check passed.
func (r *Report) Passed() bool { return r.Result == "pass" }

func (c *Change) fail(detail string) {
	c.OK, c.Detail = false, detail
}

func (o *Options) defaults() {
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	o.Now = o.Now.UTC()
	if o.MaxLoosening <= 0 {
		o.MaxLoosening = DefaultMaxLoosening
	}
	if o.MaxWithdrawPercent <= 0 {
		o.MaxWithdrawPercent = DefaultMaxWithdrawPercent
	}
	if o.MaxWithdrawProject <= 0 {
		o.MaxWithdrawProject = DefaultMaxWithdrawProject
	}
	if o.MaxDailyLoosening <= 0 {
		o.MaxDailyLoosening = DefaultMaxDailyLoosening
	}
	if o.BotLogin == "" {
		o.BotLogin = DefaultBotLogin
	}
	if o.Owner == "" {
		o.Owner = DefaultOwnerLogin
	}
	if o.Catalog == nil {
		o.Catalog = extractcli.Catalog()
	}
}

// Limits classifies the change and applies only the loosening cap and the
// kill switch.
func Limits(opts Options) (*Report, error) {
	opts.defaults()
	cls, err := Classify(opts.Layout, opts.Base, opts.Head)
	if err != nil {
		return nil, err
	}
	r := newReport(cls, opts)
	r.limitChecks(cls, opts)
	r.finish(false)
	return r, nil
}

func newReport(cls *Classification, opts Options) *Report {
	t, l := cls.Counts()
	mode := ModeEnforce
	if opts.Shadow {
		mode = ModeShadow
	}
	return &Report{
		Mode: mode, Breakers: []Breaker{}, Schema: ReportSchema, Paused: cls.Paused, Totals: Totals{Tightening: t, Loosening: l},
		Limits:  LimitReport{MaxLoosening: opts.MaxLoosening, Loosening: l, OK: l <= opts.MaxLoosening},
		Changes: cls.Changes, Supersedes: supersedeReport(cls), Checks: []Check{}, Alarms: []string{}, ChangedPaths: []string{}, ChainsChanged: append([]string{}, cls.ChainsChanged...),
		Author: opts.Author, Sender: opts.Sender, HeadSHA: opts.HeadSHA, BaseSHA: opts.BaseSHA,
		AnnouncerAppID: ownAnnouncerAppID(opts.AnnouncerAppID),
	}
}

func (r *Report) add(name string, ok bool, format string, args ...any) {
	r.Checks = append(r.Checks, Check{Name: name, OK: ok, Detail: fmt.Sprintf(format, args...)})
}

func (r *Report) limitChecks(cls *Classification, opts Options) {
	r.add("limits", r.Limits.OK, "%d loosening changes, cap %d", r.Limits.Loosening, r.Limits.MaxLoosening)
	if !r.Limits.OK {
		r.alarm(AlarmLooseningCap, "loosening cap exceeded: %d > %d", r.Limits.Loosening, r.Limits.MaxLoosening)
	}
	if len(cls.DataRows) > 0 {
		named := make([]string, len(cls.DataRows))
		for i, row := range cls.DataRows {
			named[i] = logSafe(row)
		}
		r.add("data-rows", true, "%d added, removed or changed rows of verdict data counted as loosening%s", len(named), listDetail(named))
	}
	r.dailyCheck(opts)
	r.breakerChecks(cls, opts)
	if cls.Paused {
		ok := r.Totals.Loosening == 0
		r.add("kill-switch", ok, "the kill switch is set; %d loosening changes", r.Totals.Loosening)
	}
}

// finish sets the result: every check must pass and, when changes is set,
// every change must have been admitted.
func (r *Report) finish(changes bool) {
	pass := true
	for _, c := range r.Checks {
		pass = pass && c.OK
	}
	for _, c := range r.Changes {
		pass = pass && (c.OK || !changes)
	}
	r.Result = "fail"
	if pass {
		r.Result = "pass"
	}
}

// Verify runs the whole gate.
//
// The gate's clock must be given: a zero Now is refused before the defaults
// run (they would replace it with the host's wall clock, which bounds the line
// attestation and capture times). Limits and the onboarding pre-key admission
// are not the admission verdict and keep the zero-means-wall-clock default.
func Verify(ctx context.Context, opts Options) (*Report, error) {
	if opts.Now.IsZero() {
		return nil, errors.New("the gate has no clock: Options.Now must be set, the host clock is never used for the admission verdict")
	}
	opts.defaults()
	cls, err := Classify(opts.Layout, opts.Base, opts.Head)
	if err != nil {
		return nil, err
	}
	r := newReport(cls, opts)
	if r.ChangedPaths, err = ChangedPaths(opts.Base, opts.Head); err != nil {
		return nil, err
	}
	// Nothing under cli/ may be a link or a special file: every reader of
	// the head refuses them, and this states it once for the whole tree.
	special, err := opts.Head.SpecialFiles(cliDir)
	if err != nil {
		return nil, err
	}
	r.add("tree", len(special) == 0, "%d links or special files under %s/%s", len(special), cliDir, listDetail(special))

	// Statements appended to a chain are verified whether or not a rule
	// change needs them: the chain is published knowledge too.
	statements := map[string]statementResult{}
	specs := map[string]PackSpec{}
	for _, spec := range opts.Layout.Packs {
		specs[spec.Name] = spec
	}
	for _, name := range cls.ChainsChanged {
		res := verifyStatement(opts.Layout, specs[name], opts.Base, opts.Head, cls.base[name], cls.head[name], opts)
		statements[name] = res
		detail := res.Detail
		if res.OK {
			detail = fmt.Sprintf("statement %s signed by role %s renews %d rules", res.Stem, res.Role, len(res.Renewed))
		}
		r.add("reattestation/"+name, res.OK, "%s", detail)
	}

	var approvalKeys *ApprovalKeys
	var approvalKeysErr error
	keysLoaded := false
	loadKeys := func() (*ApprovalKeys, error) {
		if !keysLoaded {
			keysLoaded = true
			raw, err := opts.Base.Read(opts.Layout.ApprovalKeysPath, maxApprovalBytes*4)
			if err != nil {
				approvalKeysErr = fmt.Errorf("no owner approval key is pinned in the base: %v", err)
			} else if opts.ApprovalKeysDigest == "" {
				approvalKeysErr = errors.New("no owner approval key digest is configured")
			} else if pinnedDigest(raw) != opts.ApprovalKeysDigest {
				approvalKeysErr = errors.New("the owner approval key file in the base does not match the pinned digest")
			} else if k, err := ParseApprovalKeysAt(raw, opts.Now); err != nil {
				approvalKeysErr = err
			} else {
				k.bot = &botGateContext{pause: opts.botPause(), onTip: opts.BotBaseIsTip}
				approvalKeys = &k
			}
		}
		return approvalKeys, approvalKeysErr
	}

	// The extractor run a reviewed line attestation is cross-checked
	// against, made once per fact family and component at the gate's
	// clock.
	attesterRuns := map[[2]string]*attesterRun{}
	crossCheck := func(pack string, rec *record, botSigned bool) error {
		a := rec.attestation
		if a == nil {
			return errors.New("not a line attestation")
		}
		key := [2]string{a.FactFamily, a.Component}
		run := attesterRuns[key]
		if run == nil {
			run = &attesterRun{}
			run.out, run.floor, run.err = runAttester(ctx, opts.Source, opts.Catalog, opts.Concurrency, a.FactFamily, a.Component, opts.Now)
			attesterRuns[key] = run
		}
		if run.err != nil {
			return run.err
		}
		if botSigned && run.floor != "" && lineattest.LineLess(a.Line, run.floor) {
			// Before the extractor floor the approval alone decides, and a bot
			// signature is not that decision: the owner key signs those.
			return fmt.Errorf("line %s is before the extractor floor %s: only an owner approval decides it", logSafe(a.Line), logSafe(run.floor))
		}
		return crossCheckAttestation(run.out, run.floor, *a, cls.head[pack])
	}

	// The base's approvals, decoded once for every record change.
	approvals := &baseApprovals{opts: opts}

	// A batch approval the change adds is decided once, all or nothing,
	// before any change: with one present, it alone decides the change's
	// reviewed entries.
	batch := runBatch(ctx, opts, cls, r.ChangedPaths, loadKeys, approvals)
	r.batch = batch
	// An onboarding batch is decided the same way, before any change: it
	// alone admits the pack members it moves (onboarding_gate.go).
	onboarding := runOnboarding(ctx, opts, cls, r.ChangedPaths, loadKeys)
	r.onboarding = onboarding

	var mechanical, removals, schemaChanges, registryChanges, distChanges []*Change
	consensusChecks := &consensusRun{}
	defer consensusChecks.close()
	for _, c := range cls.Changes {
		if c.Class == ClassTightening {
			c.OK, c.Proof = true, ProofNoneRequired
			continue
		}
		if cls.Paused {
			c.fail("the kill switch is set: no loosening change is admitted")
			continue
		}
		if c.Member == "schema" {
			// Decided once every other change of the pack has been.
			schemaChanges = append(schemaChanges, c)
			continue
		}
		if onboarding.admitsMember(opts.Layout, c) {
			c.OK, c.Proof = true, ProofOnboarding
			continue
		}
		if c.Member == registryMember && registrySpec(opts.Layout, c.Pack) {
			if onboarding != nil {
				// An onboarding batch and a registry-member change are two
				// registry-change paths; they are never combined.
				c.fail(RegistryPathsConflict)
				continue
			}
			// Decided once every other change has been classified.
			registryChanges = append(registryChanges, c)
			continue
		}
		if c.Member != "" {
			c.fail("only the pack's entries and records may change through this gate; the top-level member " + logSafe(c.Member) + " changed")
			continue
		}
		if c.Section != "" {
			// A record: mechanical ones only by re-derivation, never
			// through a statement or an approval.
			switch {
			case c.Section == sectionDistributions:
				// Provider facts: re-derived from the committed excerpts,
				// never through a statement, a batch or an approval.
				if err := distributionPre(c, cls.base[c.Pack], cls.head[c.Pack], opts); err != nil {
					c.fail(err.Error())
					continue
				}
				distChanges = append(distChanges, c)
			case c.rhead != nil && c.rhead.served != nil:
				// Re-derived from the line's pinned specification, never
				// through a statement or an approval.
				if err := servedPre(c, opts); err != nil {
					c.fail(err.Error())
					continue
				}
				mechanical = append(mechanical, c)
			case c.rhead != nil && c.rhead.mechanical() && c.Section != sectionAttestations:
				c.fail("no extractor derives path policies: a mechanical path policy cannot be re-derived")
			case c.rhead != nil && c.rhead.mechanical():
				if err := emptyListPre(c, opts); err != nil {
					c.fail(err.Error())
					continue
				}
				if err := freshRecordDerivation(c.rhead, opts.Now); err != nil {
					c.fail(err.Error())
					continue
				}
				mechanical = append(mechanical, c)
			default:
				admitRecord(c, statements[c.Pack], loadKeys, crossCheck, approvals, batch, opts)
			}
			continue
		}
		if c.head == nil {
			if c.supersededBy != nil {
				// Decided once the added rule has been re-derived.
				removals = append(removals, c)
				continue
			}
			c.fail("a rule may not be removed (it can turn BLOCKED into a scope-complete PASS); withdraw it instead, or replace a reviewed rule through a supersede: an owner change that adds a re-derived mechanical rule with an equal constraint key covering its region")
			continue
		}
		// A change that touches a pinned lease is decided here and nowhere
		// else: no approval, batch or re-derivation admits it (pinned.go).
		if pinnedPre(c, statements[c.Pack], opts) {
			continue
		}
		switch c.Basis {
		case constraintengine.BasisMechanical:
			if err := freshDerivation(c.head, opts.Now); err != nil {
				c.fail(err.Error())
				continue
			}
			mechanical = append(mechanical, c)
		case constraintengine.BasisReviewed:
			admitReviewed(c, statements[c.Pack], loadKeys, batch, approvals, opts)
		case constraintengine.BasisConsensus:
			c.fail("consensus evidence has no verifier in this gate; not admitted")
			consensusChecks.report(ctx, c, opts)
		case constraintengine.BasisEmpirical:
			// Empirical evidence may pass, so it needs a reproduction proof
			// this gate cannot check yet.
			c.fail("empirical evidence cannot be verified by this gate yet; not admitted")
		case constraintengine.BasisLead:
			c.fail("a lead is never published through this gate")
		default:
			c.fail(fmt.Sprintf("evidence basis %q is not admitted", c.Basis))
		}
	}
	if batch != nil {
		r.add(CheckBatch, batch.ok, "%s", batch.detail)
		r.alarm(AlarmBatch, "the change carries a batch approval (%s): %s", map[bool]string{true: "admitted", false: "refused"}[batch.ok], batch.detail)
	}
	if onboarding != nil {
		r.add(CheckOnboarding, onboarding.ok, "%s", onboarding.detail)
		r.alarm(AlarmOnboarding, "the change carries an onboarding batch (%s): %s", map[bool]string{true: "admitted", false: "refused"}[onboarding.ok], onboarding.detail)
	}
	rederive(ctx, opts.Source, opts.Catalog, opts.Concurrency, opts.Layout, mechanical)
	for _, c := range cls.Changes {
		if hp := cls.head[c.Pack]; hp != nil {
			c.headRecords = hp.Records
		}
	}
	emptyListPost(cls.Changes, opts)
	rederiveDistributions(opts, distChanges)
	r.servedIntroduced = admitServedIntroduction(cls, opts, loadKeys, approvals)
	r.distributionsIntroduced = admitDistributionIntroduction(cls, opts, loadKeys, approvals)
	for _, c := range removals {
		admitSupersede(c, opts)
	}
	r.Supersedes = supersedeReport(cls)
	admitSchemaChanges(cls, schemaChanges, r.ChangedPaths, opts)
	r.registryDefinitions = admitRegistryChanges(cls, registryChanges, r.ChangedPaths, opts, loadKeys, approvals)

	if opts.RederiveAll {
		r.rederiveAll(ctx, cls, mechanical, opts)
	}
	r.packChecks(cls, opts)
	r.generatedChecks(opts)
	r.blockChecks(opts)
	r.coverageFloorCheck(opts)
	r.trustCheck(opts)
	r.recordsTrustCheck(cls, opts)
	r.gatePathCheck(opts, loadKeys)
	r.modeCheck(opts)
	r.baselineApprovalsUsed = r.baselinesCheck(opts, loadKeys, approvals)
	r.recordCheck(cls, statements, opts)
	r.botApprovalCheck(opts, loadKeys)
	r.onboardingRecordsCheck(opts, onboarding)
	r.citationCheck(ctx, cls, opts)
	r.emptyListCitations(cls)
	// After the citation check: its GitHub calls draw on the same budget, so
	// a run starved during citations is reported as could not run too.
	r.budgetCheck(opts)
	r.shardStaleCheck(opts)
	r.limitChecks(cls, opts)
	r.finish(true)
	r.autoMerge(opts)
	r.admitOnboarding(ctx, opts)
	return r, nil
}

func baseCanonical(c *Change) []byte {
	if c.base == nil {
		return nil
	}
	return c.base.Canonical
}

func admitReviewed(c *Change, stmt statementResult, loadKeys func() (*ApprovalKeys, error), batch *batchResult, approvals *baseApprovals, opts Options) {
	if batch != nil {
		if batch.admits(c) {
			c.OK, c.Proof = true, ProofBatchApproval
			return
		}
		c.fail("a reviewed rule may loosen only with a verified reattestation statement or owner approval: " + batch.refusal(c))
		return
	}
	var reasons []string
	if stmt.OK {
		// The statement verified against exactly this base and head pack
		// (V1 binds the whole next pack), so every change in the pack is
		// its effect; the rule must still be one it renews.
		if stmt.Renewed[c.RuleID] {
			// A change of a cited place is the renewal class only as the
			// moved row of this verified statement states it.
			why := movedRenewalProblem(c, stmt.Statement)
			if why == "" {
				c.OK, c.Proof = true, ProofReattestation
				return
			}
			reasons = append(reasons, "moved citation: "+why)
		} else {
			reasons = append(reasons, "the reattestation statement does not renew this rule")
		}
	} else if stmt.Detail != "" {
		reasons = append(reasons, "reattestation: "+stmt.Detail)
	} else {
		reasons = append(reasons, "no reattestation statement")
	}
	raw, err := opts.Head.ReadOptional(opts.Layout.ApprovalDir+"/"+c.Pack+"/"+c.RuleID+".json", maxApprovalBytes+1)
	switch {
	case err != nil:
		reasons = append(reasons, "approval: "+err.Error())
	case raw == nil:
		reasons = append(reasons, "no owner approval")
	default:
		keys, err := loadKeys()
		if err != nil {
			reasons = append(reasons, err.Error())
		} else if err := VerifyApproval(raw, *keys, c.Pack, c.RuleID, baseCanonical(c), c.head.Canonical, opts.Now); err != nil {
			reasons = append(reasons, err.Error())
		} else if why := botRuleKindRefusal(raw, keys, c.Kinds); why != "" {
			reasons = append(reasons, why)
		} else if why, err := ruleApprovalBehindBatch(raw, c, approvals); err != nil {
			reasons = append(reasons, err.Error())
		} else if why != "" {
			reasons = append(reasons, why)
		} else {
			c.OK, c.Proof = true, ProofApproval
			return
		}
	}
	c.fail("a reviewed rule may loosen only with a verified reattestation statement or owner approval: " + strings.Join(reasons, "; "))
}

// ruleApprovalBehindBatch says why a verified per-entry approval of a rule
// may not be used: the base holds a batch entry for the same rule decided at
// the same time or later. Decisions only move forward for rules as for
// records, in both directions between the two mechanisms.
func ruleApprovalBehindBatch(raw []byte, c *Change, approvals *baseApprovals) (string, error) {
	if approvals == nil {
		return "", nil
	}
	env, err := decodeApproval(raw)
	if err != nil {
		return "", err
	}
	at, atErr := time.Parse(time.RFC3339, env.Record.DecidedAt)
	return approvals.batchRecordDecision(BatchSubjectRule, c.Pack, c.RuleID, at, atErr)
}

// rederiveAll re-derives every active mechanical head rule the change did
// not already re-derive. A changed rule handed to rederive is skipped whether
// its re-derivation passed or failed: a failure is reported once, on the
// change, and is not counted here. Every other active mechanical rule is
// re-derived and counted, including a changed one that never reached
// rederive: a tightening edit (an earlier validUntil, admitted without
// proof) and a change stopped by the kill switch or a stale derivation. For
// a tightening edit this is the only re-derivation it gets, so it must stay.
func (r *Report) rederiveAll(ctx context.Context, cls *Classification, rederived []*Change, opts Options) {
	done := map[string]bool{}
	for _, c := range rederived {
		done[c.Pack+"\x00"+c.RuleID] = true
	}
	var all []*Change
	skipped := 0
	for _, spec := range opts.Layout.Packs {
		h := cls.head[spec.Name]
		for _, id := range h.Order {
			e := h.Entries[id]
			if e.effectiveBasis() != constraintengine.BasisMechanical || e.Evidence.State != "active" || done[spec.Name+"\x00"+id] {
				continue
			}
			if x := e.Evidence.Extractor; x != nil && !opts.Shard.Has(x.ID) {
				skipped++
				continue
			}
			all = append(all, &Change{Pack: spec.Name, RuleID: id, head: e})
		}
		// Mechanical line attestations, too. They have no state: one in
		// the pack is in force.
		for _, id := range h.RecordOrder {
			rec := h.Records[id]
			if !rec.mechanical() || (rec.attestation == nil && rec.served == nil) || done[spec.Name+"\x00"+id] {
				continue
			}
			if x := rec.Extractor; x != nil && !opts.Shard.Has(x.ID) {
				skipped++
				continue
			}
			all = append(all, &Change{Pack: spec.Name, RuleID: id, Section: rec.Section, rhead: rec})
		}
	}
	// A rule or record some change touches is judged exactly as the request
	// path judges it (rederive); the facts classes apply only to those no
	// change touches.
	touched := map[string]bool{}
	for _, ch := range cls.Changes {
		if ch.RuleID != "" {
			touched[ch.Pack+"\x00"+ch.RuleID] = true
		}
	}
	var strict, untouched []*Change
	for _, c := range all {
		if touched[c.Pack+"\x00"+c.RuleID] {
			strict = append(strict, c)
		} else {
			untouched = append(untouched, c)
		}
	}
	rederive(ctx, opts.Source, opts.Catalog, opts.Concurrency, opts.Layout, strict)
	accepted := rederiveFacts(ctx, opts.Source, opts.Catalog, opts.Concurrency, opts.Layout, untouched)
	var failed, failLines, noteLines, newerLines []string
	attestations, served := 0, 0
	for _, c := range all {
		if c.rhead != nil && c.rhead.served != nil {
			served++
		} else if c.rhead != nil {
			attestations++
		}
		name := c.Pack + "/" + c.RuleID
		switch f, isAccepted := accepted[c]; {
		case !c.OK:
			failed = append(failed, name+": "+c.Detail)
			failLines = append(failLines, "FAIL rederive "+name+": "+c.Detail)
		case isAccepted && f.class == nightNote:
			noteLines = append(noteLines, "NOTE rederive "+name+": "+f.text)
		case isAccepted && f.class == nightNewerReleases:
			newerLines = append(newerLines, "NEWER-RELEASES rederive "+name+": "+f.text)
		}
	}
	r.rederiveLines = append(append(failLines, newerLines...), noteLines...)
	r.rederivedUnchanged = len(all)
	shardNote := ""
	r.Shard = opts.Shard.String()
	if !opts.Shard.All() {
		shardNote = fmt.Sprintf(" in shard %s (%d rules of other shards left to their own runs)", opts.Shard, skipped)
	}
	records := ""
	if attestations > 0 {
		records = fmt.Sprintf(" (%d of them line attestations)", attestations)
	}
	if served > 0 {
		records += fmt.Sprintf(" (%d of them served-API lists)", served)
	}
	equal := len(all) - len(failed) - len(noteLines) - len(newerLines)
	classes := fmt.Sprintf(" (equal %d, notes %d, newer-releases %d, red %d)", equal, len(noteLines), len(newerLines), len(failed))
	more := ""
	if len(failed) > 10 {
		more = " (every failure is listed on its own line below the checks and in the summary)"
	}
	r.add("rederive-all", len(failed) == 0, "%d mechanical rules re-derived, %d failed%s%s%s%s%s", len(all), len(failed), classes, records, shardNote, more, listDetail(failed))
}

func listDetail(items []string) string {
	if len(items) == 0 {
		return ""
	}
	const max = 10
	more := ""
	if len(items) > max {
		more = fmt.Sprintf(" (and %d more)", len(items)-max)
		items = items[:max]
	}
	return ": " + strings.Join(items, "; ") + more
}

func (r *Report) packChecks(cls *Classification, opts Options) {
	r.packChecksWith(cls, opts, func(spec PackSpec) (AdmitOpts, bool) { return r.packOpts(spec, opts) })
}

// packChecksWith also validates an unsigned onboarding proposal against its
// checked proposed table. Selecting data here never admits a change or signature.
func (r *Report) packChecksWith(cls *Classification, opts Options, selectOpts func(PackSpec) (AdmitOpts, bool)) {
	loosenedWeeks := map[string]map[string]bool{}
	for _, c := range cls.Changes {
		if c.Class != ClassLoosening || c.head == nil || c.head.Evidence.State != "active" || staggerExempt(c.head) {
			continue
		}
		if c.base != nil && c.base.Evidence.ValidUntil == c.head.Evidence.ValidUntil {
			continue
		}
		until, err := time.Parse(time.RFC3339, c.head.Evidence.ValidUntil)
		if err != nil {
			continue // the admission check rejects it
		}
		if loosenedWeeks[c.Pack] == nil {
			loosenedWeeks[c.Pack] = map[string]bool{}
		}
		loosenedWeeks[c.Pack][evidencereattest.ISOWeek(until)] = true
	}
	loosening := map[string]int{}
	for _, c := range cls.Changes {
		if c.Class == ClassLoosening {
			loosening[c.Pack]++
		}
	}
	for _, spec := range opts.Layout.Packs {
		b, h := cls.base[spec.Name], cls.head[spec.Name]
		if !h.Present {
			r.add("admit/"+spec.Name, !b.Present, "the pack file is missing")
			continue
		}
		admission, selected := selectOpts(spec)
		var stats PackStats
		var err error
		if selected {
			stats, err = spec.AdmitWith(opts.Head, admission)
		} else {
			stats, err = spec.Admit(opts.Head)
		}
		if err != nil {
			r.add("admit/"+spec.Name, false, "the engine does not admit the pack: %v", err)
		} else {
			r.add("admit/"+spec.Name, true, "%d entries admitted", stats.Entries)
			r.add("registry/"+spec.Name, stats.RegistryFacts <= stats.MaxRegistryFacts, "%d of %d facts", stats.RegistryFacts, stats.MaxRegistryFacts)
			r.sizeCheck(spec, stats, len(b.Raw), len(h.Raw), loosening[spec.Name] > 0)
			if stats.Split {
				r.targetsCheck(spec, stats, len(b.Raw), len(h.Raw), loosening[spec.Name] > 0)
			}
		}
		r.rulecheck(spec, h)
		r.attestationRulecheck(spec, h)
		r.pinnedCheck(spec, h)
		r.staggerCheck(spec, h, loosenedWeeks[spec.Name])
		r.recordStaggerCheck(cls, spec, b, h, loosenedWeeks[spec.Name])
		var want []byte
		if selected {
			want, err = spec.AttestWith(opts.Head, admission)
		} else {
			want, err = spec.Attest(opts.Head)
		}
		r.attestationCheck(spec, opts, want, err)
		r.basisCheck(spec, h)
	}
}

// packOpts is what a pack is admitted against: the head table of an
// admitted onboarding batch (the onboarding pack), the head fact definitions
// of an admitted registry-member change, or neither (the registry and table
// compiled into the gate). A change never carries both: an admitted
// onboarding batch refuses any registry-member change and registry path in
// the change, and a registry-member change is refused beside a batch.
func (r *Report) packOpts(spec PackSpec, opts Options) (AdmitOpts, bool) {
	if r.onboarding != nil && r.onboarding.ok && spec.Name == opts.Layout.Onboarding.Pack {
		return onboardingOpts(r.onboarding), true
	}
	if definitions, ok := r.registryDefinitions[spec.Name]; ok {
		return AdmitOpts{Definitions: definitions}, true
	}
	return AdmitOpts{}, false
}

func (r *Report) sizeCheck(spec PackSpec, stats PackStats, baseLen, headLen int, loosens bool) {
	pct := 0
	if stats.MaxTargetBytes > 0 {
		pct = stats.TargetBytes * 100 / stats.MaxTargetBytes
	}
	if stats.Split {
		// A split pack is published as per-project targets, which
		// targetsCheck judges (each target and their total). The single
		// bundle is no longer published: its size is a re-serialization
		// with a sentinel revision, reported here for information and
		// never failing or alarming.
		r.add("size/"+spec.Name, true, "single-target layout, informational only: target %d of %d bytes (%d percent, sentinel revision); the verdict is targets/%s", stats.TargetBytes, stats.MaxTargetBytes, pct, spec.Name)
		return
	}
	alarm := stats.TargetBytes*100 >= SizeAlarmPercent*stats.MaxTargetBytes
	ok := stats.TargetBytes <= stats.MaxTargetBytes && !(alarm && loosens && headLen > baseLen)
	detail := fmt.Sprintf("target %d of %d bytes (%d percent)", stats.TargetBytes, stats.MaxTargetBytes, pct)
	if alarm {
		r.alarm(AlarmSize, "%s target is at %d percent of its size cap", spec.Name, pct)
		if !ok {
			detail += fmt.Sprintf("; at or above %d percent a change may not loosen and grow the pack", SizeAlarmPercent)
		}
	}
	r.add("size/"+spec.Name, ok, "%s", detail)
}

func (r *Report) rulecheck(spec PackSpec, h *loadedPack) {
	entries := make([]json.RawMessage, 0, len(h.Order))
	for _, id := range h.Order {
		entries = append(entries, h.Entries[id].Raw)
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		r.add("rulecheck/"+spec.Name, false, "%v", err)
		return
	}
	res, err := rulecheck.Validate(raw, rulecheck.Options{AllowRange: true})
	if err != nil {
		r.add("rulecheck/"+spec.Name, false, "%v", err)
		return
	}
	var findings []string
	for _, f := range res.Findings {
		findings = append(findings, fmt.Sprintf("%s %s: %s", f.RuleID, f.Check, f.Message))
	}
	r.add("rulecheck/"+spec.Name, res.Valid && len(findings) == 0, "%d entries, %d findings%s", res.EntryCount, len(findings), listDetail(findings))
}

// staggerCheck applies the V7 cap to every ISO week a loosening change
// moves a lease into: at most StaggerCap(total) rules of the pack may have
// their validUntil in that week.
func (r *Report) staggerCheck(spec PackSpec, h *loadedPack, weeks map[string]bool) {
	if len(weeks) == 0 {
		r.add("stagger/"+spec.Name, true, "no lease moved")
		return
	}
	counts := map[string]int{}
	for _, e := range h.Entries {
		if staggerExempt(e) {
			continue
		}
		until, err := time.Parse(time.RFC3339, e.Evidence.ValidUntil)
		if err != nil {
			continue
		}
		if w := evidencereattest.ISOWeek(until); weeks[w] {
			counts[w]++
		}
	}
	limit := evidencereattest.StaggerCap(len(h.Entries))
	var over []string
	for w, n := range counts {
		if n > limit {
			over = append(over, fmt.Sprintf("%s holds %d", w, n))
		}
	}
	sort.Strings(over)
	r.add("stagger/"+spec.Name, len(over) == 0, "cap %d rules per ISO week%s", limit, listDetail(over))
}

func (r *Report) attestationCheck(spec PackSpec, opts Options, want []byte, err error) {
	if err != nil {
		r.add("attestation/"+spec.Name, false, "cannot regenerate the corpus attestation: %v", err)
		return
	}
	have, err := opts.Head.Read(spec.AttestationPath, MaxFileBytes)
	if err != nil {
		r.add("attestation/"+spec.Name, false, "%v", err)
		return
	}
	r.add("attestation/"+spec.Name, bytes.Equal(want, have), "committed corpus attestation %s regeneration", map[bool]string{true: "matches its", false: "differs from its"}[bytes.Equal(want, have)])
}

// basisCheck enforces, from the engine's own basis flags, that every active
// rule's basis is known, that a consensus rule may only ever block and that a
// lead never takes part in a verdict. It fails if the engine ever lets
// consensus pass or a lead decide.
func (r *Report) basisCheck(spec PackSpec, h *loadedPack) {
	var bad []string
	for _, id := range h.Order {
		e := h.Entries[id]
		if e.Evidence.State != "active" {
			continue
		}
		b := e.effectiveBasis()
		if !constraintengine.KnownBasis(b) || (b == constraintengine.BasisConsensus && !constraintengine.BasisBlockOnly(b)) || (b == constraintengine.BasisLead && !constraintengine.BasisVerdictNeutral(b)) {
			bad = append(bad, id)
		}
	}
	r.add("block-only/"+spec.Name, len(bad) == 0, "%d active rules whose basis is unknown, or that the engine does not evaluate as block-only (consensus) or verdict-neutral (lead)%s", len(bad), listDetail(bad))
}

func (r *Report) generatedChecks(opts Options) {
	for _, g := range opts.Layout.Generated {
		name := "generated/" + g.JSONPath
		wantJSON, wantMD, err := g.Generate(opts.Head)
		if err != nil {
			r.add(name, false, "cannot regenerate: %v", err)
			continue
		}
		haveJSON, err1 := opts.Head.Read(g.JSONPath, MaxFileBytes)
		haveMD, err2 := opts.Head.Read(g.MarkdownPath, MaxFileBytes)
		ok := err1 == nil && err2 == nil && bytes.Equal(wantJSON, haveJSON) && string(haveMD) == wantMD
		r.add(name, ok, "committed output %s its regeneration", map[bool]string{true: "matches", false: "differs from"}[ok])
	}
}

func (r *Report) autoMerge(opts Options) {
	blocks := opts.Layout.admittedBlocks(opts.Base, opts.Head, false)
	var reasons []string
	if !r.Passed() {
		reasons = append(reasons, "the gate did not pass")
	}
	if opts.Author == "" || opts.Author != opts.BotLogin {
		reasons = append(reasons, fmt.Sprintf("author %q is not the automation account %q", logSafe(opts.Author), logSafe(opts.BotLogin)))
	}
	if opts.Sender != opts.BotLogin {
		reasons = append(reasons, fmt.Sprintf("the run was triggered by %q, not the automation account", logSafe(opts.Sender)))
	}
	reasons = append(reasons, commitReasons(opts)...)
	if r.batch != nil {
		reasons = append(reasons, "the change carries a batch approval; batch approvals are merged by the owner, never automatically")
	}
	if r.onboarding != nil {
		reasons = append(reasons, "the change carries an onboarding batch; onboarding batches are merged by the owner, never automatically")
	}
	for _, c := range r.Changes {
		if c.isSupersede() {
			reasons = append(reasons, "the change supersedes a reviewed rule; that is made and merged by the owner, never automatically")
			break
		}
	}
	for _, c := range r.Changes {
		if c.Member == registryMember && c.OK {
			reasons = append(reasons, "the change adds fact definitions to a pack's registry; that is merged by the owner, never automatically")
			break
		}
	}
	for _, c := range r.Changes {
		if c.Proof == ProofSchemaLevel {
			reasons = append(reasons, "the change moves the schema level of a pack; that is merged by the owner, never automatically")
			break
		}
	}
	if len(r.Changes) == 0 && len(r.ChainsChanged) == 0 {
		reasons = append(reasons, "the change holds no knowledge change")
	}
	var outside []string
	for _, p := range r.ChangedPaths {
		if !opts.Layout.autoMergePath(p) && !blocks[p] {
			outside = append(outside, p)
		}
	}
	if len(outside) > 0 {
		reasons = append(reasons, "the change touches files outside the knowledge files"+listDetail(outside))
	}
	if opts.Shadow {
		reasons = append(reasons, "shadow mode: nothing merges automatically")
	}
	if opts.DailyLoosening == nil {
		reasons = append(reasons, "the number of loosening changes merged by the automation in the last day is unknown")
	}
	r.AutoMerge = AutoMerge{Eligible: len(reasons) == 0, Reasons: reasons}
}

// modeCheck refuses an executable bit on a knowledge file the automation
// may change, and any change of the bit on one: knowledge files are data.
func (r *Report) modeCheck(opts Options) {
	var bad []string
	for _, p := range r.ChangedPaths {
		if !opts.Layout.autoMergePath(p) && !opts.Layout.blockPath(p) {
			continue
		}
		if opts.Head.executable(p) || opts.Base.executable(p) {
			bad = append(bad, p)
		}
	}
	r.add("file-modes", len(bad) == 0, "%d knowledge files with an executable bit%s", len(bad), listDetail(bad))
}

// targetsCheck sizes the per-project targets and the index a split pack is
// published as, with the limits of "knowledge-targets check-size": every
// target against the per-target cap and its alarm, and their sum against
// the package bound. Over a cap fails; at or above an alarm raises one and
// fails a change that loosens and grows the pack.
func (r *Report) targetsCheck(spec PackSpec, stats PackStats, baseLen, headLen int, loosens bool) {
	name := "targets/" + spec.Name
	if stats.SplitErr != nil {
		r.add(name, false, "the pack cannot be split into per-project targets: %v", stats.SplitErr)
		return
	}
	limit := knowledgetargets.DefaultLimit()
	var over []string
	largest := knowledgetargets.Target{}
	for _, t := range stats.Targets {
		if t.Bytes > limit.Cap {
			over = append(over, fmt.Sprintf("%s is %d bytes", t.Path, t.Bytes))
		}
		if t.Bytes > largest.Bytes {
			largest = t
		}
	}
	alarmed := knowledgetargets.Alarms(stats.Targets, limit)
	total, totalAlarm := knowledgetargets.TotalAlarmed(stats.Targets, limit)
	for _, t := range alarmed {
		r.alarm(AlarmSize, "%s target %s is at or above %d bytes", spec.Name, t.Path, limit.Alarm)
	}
	if totalAlarm {
		r.alarm(AlarmSize, "%s targets total %d bytes, at or above %d", spec.Name, total, limit.TotalAlarm)
	}
	grows := loosens && headLen > baseLen
	ok := len(over) == 0 && total <= limit.TotalCap && !((len(alarmed) > 0 || totalAlarm) && grows)
	detail := fmt.Sprintf("%d targets, largest %s %d of %d bytes, total %d of %d bytes%s", len(stats.Targets), largest.Path, largest.Bytes, limit.Cap, total, limit.TotalCap, listDetail(over))
	if !ok && len(over) == 0 && total <= limit.TotalCap {
		detail += "; at or above an alarm a change may not loosen and grow the pack"
	}
	r.add(name, ok, "%s", detail)
}
