// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/maintainer/rulecheck"
	"github.com/prufyx/prufyx/cli/internal/maintainer/targetdraft"
)

const usage = `usage:
	prufyx-maintainer gate prepare-onboarding-metadata --git-dir DIR --base SHA --head SHA
  prufyx-maintainer gate export   --git-dir DIR --commit SHA --out DIR
  prufyx-maintainer gate classify --base DIR --head DIR [--json]
  prufyx-maintainer gate daily-count --git-dir DIR --commits FILE [--bot-login LOGIN]
  prufyx-maintainer gate queue-context --repo OWNER/NAME --ref REF --run-sha SHA --head-ref REF --head-sha SHA
                                  --base-ref REF --base-sha SHA --git-dir DIR --pr-json FILE --out FILE
  prufyx-maintainer gate nightly  --runs FILE --now RFC3339 [--select [--pr-runs FILE --pr-head SHA]] [--fix --pr-head SHA --nightly-jobs FILE --pr-runs FILE --pr-jobs FILE]
  prufyx-maintainer gate limits   --base DIR --head DIR [--max-loosening N] [--json]
                                  [--max-withdraw-percent N] [--max-withdraw-project N]
                                  [--daily-loosening-count N] [--max-daily-loosening N]
  prufyx-maintainer gate verify   --base DIR --head DIR [--source github|fixture:DIR]
                                  [--candidate-id pr-N] [--author LOGIN] [--sender LOGIN] [--owner-login LOGIN] [--bot-login LOGIN]
                                  [--head-sha SHA] [--commits FILE] [--max-loosening N]
                                  [--trust-root-digest sha256:...] [--approval-keys-digest sha256:...]
                                  [--rerun-worklist FILE]
                                  [--rederive-all [--shard all|i/n|day/n|least/n] [--shard-state FILE] [--git-objects]] [--rest-budget N] [--cache-dir DIR] [--concurrency N] --now RFC3339
                                  [--max-withdraw-percent N] [--max-withdraw-project N]
                                  [--daily-loosening-count N] [--max-daily-loosening N] [--shadow]
                                  [--report FILE] [--summary FILE]
                                  [--metrics FILE] [--alarms FILE] [--alarms-markdown FILE]
                                  [--head-git-dir DIR] [--event-name NAME] [--core-evidence FILE]
                                  [--announcer-app-id ID]
  prufyx-maintainer gate paths-statement --base DIR --head DIR --head-commit SHA --candidate-id pr-N
  prufyx-maintainer gate bot-ledger --approval FILE`

// Main runs a "gate" subcommand (args exclude the word "gate"). getenv
// supplies GITHUB_TOKEN or GH_TOKEN for the GitHub source. It returns 0
// when the gate passes, 1 when it fails, 2 on rejected input or an error.
func Main(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	return mainWith(args, getenv, stdout, stderr, DefaultLayout())
}

func mainWith(args []string, getenv func(string) string, stdout, stderr io.Writer, layout Layout) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	var code int
	var err error
	switch args[0] {
	case "prepare-onboarding-metadata":
		code, err = cmdOnboardingMetadata(args[1:], layout, stdout)
	case "export":
		code, err = cmdExport(args[1:])
	case "classify":
		code, err = cmdClassify(args[1:], layout, stdout)
	case "daily-count":
		code, err = cmdDailyCount(args[1:], layout, stdout)
	case "limits":
		code, err = cmdLimits(args[1:], layout, stdout)
	case "verify":
		code, err = cmdVerify(args[1:], layout, getenv, stdout)
	case "queue-context":
		code, err = cmdQueueContext(args[1:], stdout)
	case "paths-statement":
		code, err = cmdPathsStatement(args[1:], layout, stdout)
	case "bot-ledger":
		code, err = cmdBotLedger(args[1:], layout, stdout)
	case "nightly":
		code, err = cmdNightly(args[1:], stdout)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, usage)
		return 0
	default:
		fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "gate: %s\n", logSafe(err.Error()))
		return 2
	}
	return code
}

type treeFlags struct {
	base, head string
	asJSON     bool
}

func newFlags(name string, t *treeFlags) *flag.FlagSet {
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&t.base, "base", "", "checkout the change is proposed against")
	f.StringVar(&t.head, "head", "", "proposed checkout")
	f.BoolVar(&t.asJSON, "json", false, "print JSON")
	return f
}

func (t treeFlags) trees() (Tree, Tree, error) {
	if t.base == "" || t.head == "" {
		return Tree{}, Tree{}, errors.New("--base and --head are required\n" + usage)
	}
	var out [2]Tree
	for i, dir := range []string{t.base, t.head} {
		abs, err := filepath.Abs(dir)
		if err != nil {
			return Tree{}, Tree{}, err
		}
		if info, err := os.Stat(abs); err != nil || !info.IsDir() {
			return Tree{}, Tree{}, fmt.Errorf("%s is not a directory", dir)
		}
		out[i] = Tree{Root: abs}
	}
	return out[0], out[1], nil
}

func parse(f *flag.FlagSet, args []string) error {
	if err := f.Parse(args); err != nil || f.NArg() != 0 {
		return errors.New("command rejected\n" + usage)
	}
	return nil
}

func cmdExport(args []string) (int, error) {
	var o ExportOptions
	f := flag.NewFlagSet("gate export", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.GitDir, "git-dir", "", "repository holding the commit")
	f.StringVar(&o.Commit, "commit", "", "full commit id to export")
	f.StringVar(&o.Out, "out", "", "directory to create")
	if err := parse(f, args); err != nil {
		return 2, err
	}
	if o.GitDir == "" || o.Commit == "" || o.Out == "" {
		return 2, errors.New("--git-dir, --commit and --out are required\n" + usage)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := Export(ctx, o); err != nil {
		return 2, err
	}
	return 0, nil
}

// ClassifyOutput is the JSON form of "gate classify".
type ClassifyOutput struct {
	Schema        string    `json:"schema"`
	Paused        bool      `json:"paused"`
	Totals        Totals    `json:"totals"`
	ChainsChanged []string  `json:"chainsChanged"`
	Changes       []*Change `json:"changes"`
}

func cmdClassify(args []string, layout Layout, stdout io.Writer) (int, error) {
	var t treeFlags
	f := newFlags("gate classify", &t)
	if err := parse(f, args); err != nil {
		return 2, err
	}
	base, head, err := t.trees()
	if err != nil {
		return 2, err
	}
	cls, err := Classify(layout, base, head)
	if err != nil {
		return 2, err
	}
	tight, loose := cls.Counts()
	if t.asJSON {
		changes := cls.Changes
		if changes == nil {
			changes = []*Change{}
		}
		out := ClassifyOutput{Schema: "prufyx.io/knowledge-gate-classification/v1", Paused: cls.Paused, Totals: Totals{tight, loose}, ChainsChanged: append([]string{}, cls.ChainsChanged...), Changes: changes}
		return 0, writeJSON(stdout, out)
	}
	for _, c := range cls.Changes {
		fmt.Fprintf(stdout, "%-10s %s %s [%s] basis=%s\n", c.Class, c.Pack, c.subject(), strings.Join(c.Kinds, ","), logSafe(c.Basis))
	}
	for _, p := range cls.ChainsChanged {
		fmt.Fprintf(stdout, "chain      %s reattestation statement chain changed\n", p)
	}
	fmt.Fprintf(stdout, "%d tightening, %d loosening; kill switch %s\n", tight, loose, onOff(cls.Paused))
	return 0, nil
}

func onOff(b bool) string {
	if b {
		return "set"
	}
	return "not set"
}

func cmdLimits(args []string, layout Layout, stdout io.Writer) (int, error) {
	var t treeFlags
	var max int
	var m monitorFlags
	f := newFlags("gate limits", &t)
	f.IntVar(&max, "max-loosening", DefaultMaxLoosening, "cap on loosening changes")
	m.register(f)
	if err := parse(f, args); err != nil {
		return 2, err
	}
	if max < 1 {
		return 2, errors.New("--max-loosening must be at least 1")
	}
	if err := m.validate(); err != nil {
		return 2, err
	}
	base, head, err := t.trees()
	if err != nil {
		return 2, err
	}
	opts := Options{Layout: layout, Base: base, Head: head, MaxLoosening: max}
	m.apply(&opts)
	r, err := Limits(opts)
	if err != nil {
		return 2, err
	}
	if t.asJSON {
		if err := writeJSON(stdout, r); err != nil {
			return 2, err
		}
	} else {
		printChecks(stdout, r)
	}
	return exitFor(r), nil
}

// ExitCouldNotRun is the exit status of a run cut short by the GitHub
// request budget; it is never 0.
const ExitCouldNotRun = 3

func exitFor(r *Report) int {
	if r.Passed() {
		return 0
	}
	if r.CouldNotRun != "" {
		return ExitCouldNotRun
	}
	return 1
}

// parseOnboardingAdmissionFlag is the run-time lock: empty is off, the single
// value "inprocess" is on and needs the authenticated git context; anything
// else is a usage error. The flag carries no data.
func parseOnboardingAdmissionFlag(value, gitDir string) (bool, error) {
	switch value {
	case "":
		return false, nil
	case targetdraft.OnboardingVerifyMode:
		if gitDir == "" {
			return false, errors.New("--onboarding-admission needs the authenticated admission context (--admission-git-dir ...)")
		}
		return true, nil
	}
	return false, fmt.Errorf("--onboarding-admission accepts only %q", targetdraft.OnboardingVerifyMode)
}

func cmdVerify(args []string, layout Layout, getenv func(string) string, stdout io.Writer) (int, error) {
	var t treeFlags
	var admission admissionFlags
	var candidateID, source, author, sender, owner, bot, headSHA, commits, digest, keysDigest, rerun, now, report, summary string
	var onboardingAdmission, admissionEvent, botPausedKinds, botCore, botReader string
	var baseIsTip bool
	var baseSHA, contentPause string
	var contentPauseRead bool
	var max, concurrency int
	var citeTimeout time.Duration
	var all, shadow, botPaused, gitObjects bool
	var shardSpec, cacheDir, shardState string
	var restBudget int64
	var metricsFile, alarmsFile, alarmsMD string
	var m monitorFlags
	var bound botRunFlags
	f := newFlags("gate verify", &t)
	bound.register(f)
	admission.register(f)
	m.register(f)
	f.StringVar(&onboardingAdmission, "onboarding-admission", "", "run-time lock of the onboarding admission: only the value inprocess turns it on (the compiled layout flag is the other lock); it carries no data and needs the complete authenticated admission context")
	f.StringVar(&admissionEvent, "admission-event", "", "the workflow event name, passed by the base-controlled workflow (never from the change): the in-process onboarding admission accepts only pull_request_target and refuses every other value, including none")
	f.BoolVar(&shadow, "shadow", false, "shadow mode: compute everything, never be eligible for automatic merging")
	f.BoolVar(&botPaused, "bot-signer-paused", false, "refuse every approval and onboarding batch signed with a bot-tier key")
	f.StringVar(&botPausedKinds, "bot-signer-paused-kinds", "", "comma-separated bot kinds to pause (rule, lineAttestation, member, repinBaseline, pathPolicy, batch, gatePaths, onboarding, automation); empty pauses none, anything unreadable pauses all")
	f.StringVar(&botCore, "bot-core", "", "\"on\" admits a bot approval of a core gate file; anything else refuses it")
	f.StringVar(&botReader, "bot-reader-login", "", "the login the two readings of a bot approval of a core gate file come from, not the owner's or a bot's; without it none is admitted")
	f.BoolVar(&baseIsTip, "base-is-tip", false, "state that the base is the tip of the branch the change merges into; without it no approval-bot signature and no content-bound approval is admitted")
	f.StringVar(&baseSHA, "base-sha", "", "the base commit the run judged (40 lower-case hex digits); a content-bound approval is admitted only with one, and the report carries it")
	f.Func("content-pause", "the raw value of the repository variable KNOWLEDGE_CONTENT_APPROVALS_PAUSED, empty value included; empty and false pause nothing, any other value pauses every content-bound approval, and a run that does not give the flag admits none", func(v string) error {
		contentPause, contentPauseRead = v, true
		return nil
	})
	f.StringVar(&metricsFile, "metrics", "", "write the metrics JSON to this file")
	f.StringVar(&alarmsFile, "alarms", "", "write the alarms JSON to this file")
	f.StringVar(&alarmsMD, "alarms-markdown", "", "write the alarms as a Markdown list to this file")
	f.StringVar(&source, "source", "", "upstream source for re-derivation: github or fixture:DIR")
	f.StringVar(&author, "author", "", "the change's author login")
	f.StringVar(&candidateID, "candidate-id", "", "the change's reference, pr-<number>, that an owner approval of a gate-path change is bound to")
	f.StringVar(&sender, "sender", "", "the login of the account whose action triggered this run")
	f.StringVar(&headSHA, "head-sha", "", "the head commit being checked")
	f.StringVar(&commits, "commits", "", "the change's commit list (GitHub compare API JSON)")
	f.StringVar(&keysDigest, "approval-keys-digest", "", "pinned digest of the owner approval key file")
	f.StringVar(&owner, "owner-login", DefaultOwnerLogin, "the repository owner's login; only the owner's change may supersede a reviewed rule")
	f.StringVar(&bot, "bot-login", DefaultBotLogin, "the automation account's login")
	f.IntVar(&max, "max-loosening", DefaultMaxLoosening, "cap on loosening changes")
	f.StringVar(&digest, "trust-root-digest", "", "pinned digest of the reattestation trust root")
	f.StringVar(&rerun, "rerun-worklist", "", "worklist from this job's own evidence repin run")
	f.BoolVar(&all, "rederive-all", false, "re-derive every active mechanical rule and mechanical line attestation")
	f.BoolVar(&gitObjects, "git-objects", false, "with --rederive-all and --source github: read upstream commits and trees over anonymous git instead of the REST API")
	f.StringVar(&shardSpec, "shard", "", "with --rederive-all: re-derive only one deterministic slice of the extractors: all, i/n (0 <= i < n) or day/n (slice = UTC day number mod n)")
	f.StringVar(&shardState, "shard-state", "", "with --shard: file that records the last attempt and last success of each shard (read before, rewritten after the run); needed for least/n and for the shard-stale alarm")
	f.Int64Var(&restBudget, "rest-budget", 0, "cap on api.github.com requests for this run (0: GitHub's own limit only); when it runs out the gate reports \"could not run\" and fails")
	f.StringVar(&cacheDir, "cache-dir", "", "directory that keeps verified git trees and small blobs between runs")
	f.IntVar(&concurrency, "concurrency", 0, "concurrent upstream reads for re-derivation")
	f.DurationVar(&citeTimeout, "citations-timeout", rulecheck.DefaultCitationTimeout, "overall deadline of the citation verification; a run that does not finish in time fails the citations check")
	f.StringVar(&now, "now", "", "the gate's clock, RFC 3339 UTC (required)")
	f.StringVar(&report, "report", "", "write the JSON report to this file")
	f.StringVar(&summary, "summary", "", "append a Markdown summary to this file")
	if err := parse(f, args); err != nil {
		return 2, err
	}
	if err := m.validate(); err != nil {
		return 2, err
	}
	base, head, err := t.trees()
	if err != nil {
		return 2, err
	}
	if max < 1 || concurrency < 0 || concurrency > 64 || citeTimeout <= 0 {
		return 2, errors.New("--max-loosening must be at least 1, --concurrency 0-64 and --citations-timeout positive")
	}
	if restBudget < 0 {
		return 2, errors.New("--rest-budget must not be negative")
	}
	// The gate's clock bounds the line attestation and capture times and is
	// recorded with the run: it is always given (the workflow passes the
	// runner's observation time), never the host's clock by default.
	if now == "" {
		return 2, errors.New("--now is required: the gate does not default to the host clock")
	}
	opts := Options{Layout: layout, Base: base, Head: head, CandidateID: candidateID, Author: author, Sender: sender, Owner: owner, BotLogin: bot, HeadSHA: headSHA, MaxLoosening: max, TrustRootDigest: digest, ApprovalKeysDigest: keysDigest, RederiveAll: all, Concurrency: concurrency, Shadow: shadow, BotSignerPaused: botPaused, BotSignerPausedKinds: botPausedKinds, BotBaseIsTip: baseIsTip, BotCore: botCoreOn(botCore), BotReaderLogin: botReader, ContentBaseIsTip: baseIsTip, BaseSHA: baseSHA, ContentPause: contentPause, ContentPauseRead: contentPauseRead}
	opts.AdmissionRESTBudget = restBudget
	opts.AdmissionEvent = admissionEvent
	if opts.OnboardingAdmissionInProcess, err = parseOnboardingAdmissionFlag(onboardingAdmission, admission.gitDir); err != nil {
		return 2, err
	}
	if admission.gitDir != "" {
		if opts.OnboardingGit, err = admission.context(); err != nil {
			return 2, err
		}
		if opts.OnboardingGit.HeadCommit != headSHA {
			return 2, errors.New("admission HEAD differs from checked head")
		}
	}
	m.apply(&opts)
	bound.apply(&opts)
	if shardSpec != "" && !all {
		return 2, errors.New("--shard needs --rederive-all")
	}
	clock := opts.Now
	if clock.IsZero() {
		clock = time.Now()
	}
	if t, err := time.Parse(time.RFC3339, now); err == nil {
		clock = t
	}
	if opts.Shard, err = ParseShard(shardSpec, clock); err != nil {
		return 2, err
	}
	if shardState != "" && opts.Shard.All() {
		return 2, errors.New("--shard-state needs a --shard other than all")
	}
	if opts.Shard.Least && shardState == "" {
		return 2, errors.New("--shard least/n needs --shard-state")
	}
	if shardState != "" {
		raw, err := readBoundedFile(shardState, 1<<20)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return 2, err
		}
		if opts.ShardState, err = ParseShardState(raw); err != nil {
			return 2, err
		}
		opts.Shard = opts.Shard.Resolve(opts.ShardState)
	}
	if commits != "" {
		raw, err := readBoundedFile(commits, maxCommitListBytes)
		if err != nil {
			return 2, err
		}
		if opts.Commits, err = ParseCommitList(raw); err != nil {
			return 2, err
		}
	}
	if now != "" {
		if opts.Now, err = time.Parse(time.RFC3339, now); err != nil || !strings.HasSuffix(now, "Z") {
			return 2, errors.New("--now must be RFC 3339 UTC")
		}
		if opts.Now.IsZero() {
			return 2, errors.New("--now must not be the zero time")
		}
	}
	if opts.Source, opts.Citations, err = sourceFlag(source, citeTimeout, getenv); err != nil {
		return 2, err
	}
	if gh, ok := opts.Source.(*GitHubSource); ok {
		gh.MaxRESTRequests, gh.CacheDir = restBudget, cacheDir
		defer gh.Close()
	}
	if gitObjects {
		if err := useGitObjects(opts.Source, all); err != nil {
			return 2, err
		}
	}
	if rerun != "" {
		if opts.RerunWorklist, err = readBoundedFile(rerun, MaxFileBytes); err != nil {
			return 2, err
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	started := time.Now()
	r, err := Verify(ctx, opts)
	if err != nil {
		return 2, err
	}
	if shardState != "" {
		raw, err := opts.ShardState.Update(r, opts.Shard, clockOf(opts, clock)).Marshal()
		if err != nil {
			return 2, err
		}
		if err := os.WriteFile(shardState, append(raw, '\n'), 0o644); err != nil {
			return 2, err
		}
	}
	if metricsFile != "" {
		raw, err := marshalFile(NewMetrics(r, time.Since(started)))
		if err != nil {
			return 2, err
		}
		if err := os.WriteFile(metricsFile, raw, 0o644); err != nil {
			return 2, err
		}
	}
	if alarmsFile != "" || alarmsMD != "" {
		doc := NewAlarmsDocument(r)
		if alarmsFile != "" {
			raw, err := marshalFile(doc)
			if err != nil {
				return 2, err
			}
			if err := os.WriteFile(alarmsFile, raw, 0o644); err != nil {
				return 2, err
			}
		}
		if alarmsMD != "" {
			var b bytes.Buffer
			WriteAlarmsMarkdown(&b, doc)
			if err := os.WriteFile(alarmsMD, b.Bytes(), 0o644); err != nil {
				return 2, err
			}
		}
	}
	if report != "" {
		raw, err := json.MarshalIndent(r, "", "  ")
		if err != nil {
			return 2, err
		}
		if err := os.WriteFile(report, append(raw, '\n'), 0o644); err != nil {
			return 2, err
		}
	}
	if summary != "" {
		sf, err := os.OpenFile(summary, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return 2, err
		}
		writeSummary(sf, r)
		if err := sf.Close(); err != nil {
			return 2, err
		}
	}
	if t.asJSON {
		if err := writeJSON(stdout, r); err != nil {
			return 2, err
		}
	} else {
		printChecks(stdout, r)
	}
	return exitFor(r), nil
}

// clockOf is the time a run is recorded at: the --now value when given.
func clockOf(opts Options, fallback time.Time) time.Time {
	if !opts.Now.IsZero() {
		return opts.Now
	}
	return fallback
}

// readBoundedFile reads a file this job produced, up to limit bytes.
func readBoundedFile(name string, limit int64) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, fmt.Errorf("%s exceeds %d bytes", name, limit)
	}
	return raw, nil
}

func writeJSON(w io.Writer, v any) error {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	_, err = w.Write(append(raw, '\n'))
	return err
}

// subject names what a change concerns, safe to print.
func (c *Change) subject() string {
	if c.Member != "" {
		return "member:" + logSafe(c.Member)
	}
	if c.Section != "" {
		return logSafe(c.Section) + ":" + logSafe(c.RuleID)
	}
	return logSafe(c.RuleID)
}

func mark(ok bool) string {
	if ok {
		return "ok  "
	}
	return "FAIL"
}

func printChecks(w io.Writer, r *Report) {
	for _, c := range r.Changes {
		detail := c.Proof
		if !c.OK {
			detail = c.Detail
		}
		fmt.Fprintf(w, "%s %-10s %s %s [%s] basis=%s: %s\n", mark(c.OK), c.Class, c.Pack, c.subject(), strings.Join(c.Kinds, ","), logSafe(c.Basis), logSafe(detail))
	}
	for _, c := range r.Checks {
		fmt.Fprintf(w, "%s check %s: %s\n", mark(c.OK), c.Name, logSafe(c.Detail))
	}
	// Every finding of a --rederive-all pass on its own line (each line cut at
	// 512 bytes by logSafe): the check above shows the first ten only.
	for _, l := range r.rederiveLines {
		fmt.Fprintln(w, logSafe(l))
	}
	for _, p := range r.Supersedes {
		fmt.Fprintf(w, "%s supersede %s: %s -> %s\n", mark(p.OK), p.Pack, logSafe(p.Old), logSafe(p.New))
	}
	for _, a := range r.Alarms {
		fmt.Fprintf(w, "ALARM %s\n", logSafe(a))
	}
	fmt.Fprintf(w, "gate: %s (%d tightening, %d loosening; kill switch %s; mode %s)\n", strings.ToUpper(r.Result), r.Totals.Tightening, r.Totals.Loosening, onOff(r.Paused), r.Mode)
	if r.AutoMerge.Eligible {
		fmt.Fprintln(w, "auto-merge: eligible")
	} else if r.Schema != "" && r.AutoMerge.Reasons != nil {
		fmt.Fprintf(w, "auto-merge: not eligible (%s)\n", logSafe(strings.Join(r.AutoMerge.Reasons, "; ")))
	}
}

func mdEscape(s string) string {
	// Pipes, HTML, code spans, line breaks, and link or image syntax from
	// the proposed change are neutralised.
	return strings.NewReplacer("&", "&amp;", "|", "\\|", "<", "&lt;", ">", "&gt;", "`", "'", "\n", " ", "\r", " ",
		"[", "\\[", "]", "\\]", "(", "\\(", ")", "\\)", "!", "\\!").Replace(s)
}

func writeSummary(w io.Writer, r *Report) {
	fmt.Fprintf(w, "## Knowledge gate: %s\n\n", strings.ToUpper(r.Result))
	if r.Mode == ModeShadow {
		fmt.Fprint(w, "Shadow mode: this change is never eligible for automatic merging.\n\n")
	}
	if r.CouldNotRun != "" {
		fmt.Fprintf(w, "**Could not run:** %s. This is not a pass.\n\n", mdEscape(r.CouldNotRun))
	}
	if r.Upstream != nil {
		fmt.Fprintf(w, "GitHub REST requests: %d (%d commit, %d tree)", r.Upstream.RESTRequests, r.Upstream.CommitCalls, r.Upstream.TreeCalls)
		if r.Shard != "" {
			fmt.Fprintf(w, "; re-derivation shard %s", mdEscape(r.Shard))
		}
		fmt.Fprint(w, ".\n\n")
	}
	fmt.Fprintf(w, "%d tightening, %d loosening (cap %d); kill switch %s.\n\n", r.Totals.Tightening, r.Totals.Loosening, r.Limits.MaxLoosening, onOff(r.Paused))
	if len(r.Changes) > 0 {
		fmt.Fprintln(w, "| | Class | Pack | Rule | Kinds | Basis | Proof or reason |\n|---|---|---|---|---|---|---|")
		for _, c := range r.Changes {
			detail := c.Proof
			if !c.OK {
				detail = c.Detail
			}
			fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %s | %s |\n", strings.TrimSpace(mark(c.OK)), c.Class, c.Pack, mdEscape(c.subject()), strings.Join(c.Kinds, ", "), mdEscape(c.Basis), mdEscape(detail))
		}
		fmt.Fprintln(w)
	}
	if len(r.Supersedes) > 0 {
		fmt.Fprintln(w, "| | Superseded rule | Replaced by |\n|---|---|---|")
		for _, p := range r.Supersedes {
			fmt.Fprintf(w, "| %s | %s | %s |\n", strings.TrimSpace(mark(p.OK)), mdEscape(p.Pack+"/"+p.Old), mdEscape(p.New))
		}
		fmt.Fprintln(w)
	}
	fmt.Fprintln(w, "| | Check | Detail |\n|---|---|---|")
	for _, c := range r.Checks {
		fmt.Fprintf(w, "| %s | %s | %s |\n", strings.TrimSpace(mark(c.OK)), c.Name, mdEscape(c.Detail))
	}
	fmt.Fprintln(w)
	if len(r.rederiveLines) > 0 {
		fmt.Fprintln(w, "Re-derivation findings (every one, one line each):")
		fmt.Fprintln(w)
		for _, l := range r.rederiveLines {
			fmt.Fprintf(w, "- %s\n", mdEscape(l))
		}
		fmt.Fprintln(w)
	}
	for _, a := range r.Alarms {
		fmt.Fprintf(w, "- Alarm: %s\n", mdEscape(a))
	}
	if r.onboarding != nil && r.onboarding.summary != "" {
		// The batch's review summary as the gate renders it, verbatim in a
		// code block (backticks neutralised), so nothing in it is read as
		// Markdown.
		fmt.Fprintf(w, "\nOnboarding batch review summary (rendered by the gate):\n\n````text\n%s\n````\n", strings.ReplaceAll(r.onboarding.summary, "`", "'"))
	}
	if r.AutoMerge.Eligible {
		fmt.Fprintln(w, "\nAutomatic merge: eligible.")
	} else {
		fmt.Fprintf(w, "\nAutomatic merge: not eligible (%s).\n", mdEscape(strings.Join(r.AutoMerge.Reasons, "; ")))
	}
}

// maxLogField bounds one proposed-change string in the gate's text output.
const maxLogField = 512

// logSafe makes a string from the proposed change safe to print in a CI
// log: no line breaks or other control characters (so it can never start
// a line, and so never form a workflow command), "%" and "::" escaped, and
// the length capped.
func logSafe(s string) string {
	var b strings.Builder
	for i, r := range s {
		if b.Len() >= maxLogField {
			b.WriteString(fmt.Sprintf("...(%d more bytes)", len(s)-i))
			break
		}
		switch {
		case r == '%':
			b.WriteString("%25")
		case r == ':' && strings.HasPrefix(s[i:], "::"):
			b.WriteString("%3A")
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0x2028 || r == 0x2029 || r == 0x85:
			b.WriteString(fmt.Sprintf("%%%02X", r))
		case r == utf8.RuneError && !strings.HasPrefix(s[i:], "�"):
			b.WriteString("%FF")
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// monitorFlags are the breaker and daily-limit flags shared by "limits"
// and "verify".
type monitorFlags struct {
	withdrawPercent, withdrawProject, dailyCount, maxDaily int
}

func (m *monitorFlags) register(f *flag.FlagSet) {
	f.IntVar(&m.withdrawPercent, "max-withdraw-percent", DefaultMaxWithdrawPercent, "breaker: percent of a pack's active rules one change may withdraw")
	f.IntVar(&m.withdrawProject, "max-withdraw-project", DefaultMaxWithdrawProject, "breaker: rules of one project one change may withdraw")
	f.IntVar(&m.dailyCount, "daily-loosening-count", -1, "loosening changes the automation merged in the last day (default: unknown)")
	f.IntVar(&m.maxDaily, "max-daily-loosening", DefaultMaxDailyLoosening, "cap on the daily count plus this change")
}

func (m monitorFlags) validate() error {
	switch {
	case m.withdrawPercent < 1 || m.withdrawPercent > 100:
		return errors.New("--max-withdraw-percent must be 1-100")
	case m.withdrawProject < 1:
		return errors.New("--max-withdraw-project must be at least 1")
	case m.maxDaily < 1:
		return errors.New("--max-daily-loosening must be at least 1")
	case m.dailyCount < -1 || m.dailyCount > 1_000_000:
		return errors.New("--daily-loosening-count must be 0-1000000")
	}
	return nil
}

func (m monitorFlags) apply(o *Options) {
	o.MaxWithdrawPercent, o.MaxWithdrawProject, o.MaxDailyLoosening = m.withdrawPercent, m.withdrawProject, m.maxDaily
	if m.dailyCount >= 0 {
		n := m.dailyCount
		o.DailyLoosening = &n
	}
}

func cmdDailyCount(args []string, layout Layout, stdout io.Writer) (int, error) {
	var gitDir, commits, bot string
	f := flag.NewFlagSet("gate daily-count", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&gitDir, "git-dir", "", "repository holding the commits and their parents")
	f.StringVar(&commits, "commits", "", "the main branch's commits of the last day (JSON)")
	f.StringVar(&bot, "bot-login", DefaultBotLogin, "the automation account's login")
	if err := parse(f, args); err != nil {
		return 2, err
	}
	if gitDir == "" || commits == "" {
		return 2, errors.New("--git-dir and --commits are required\n" + usage)
	}
	raw, err := readBoundedFile(commits, maxDailyCommitsFile)
	if err != nil {
		return 2, err
	}
	list, err := ParseDailyCommits(raw)
	if err != nil {
		return 2, err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	n, err := DailyCount(ctx, layout, gitDir, list, bot)
	if err != nil {
		return 2, err
	}
	fmt.Fprintln(stdout, n)
	return 0, nil
}

// sourceFlag turns --source into the gate's upstream reader and citation
// checker: github installs the real ones (the same token for both), fixture
// the offline pair (whose citation mode never passes), and no source leaves
// both nil, which fails closed.
func sourceFlag(source string, citeTimeout time.Duration, getenv func(string) string) (Source, CitationChecker, error) {
	switch {
	case source == "":
		return nil, nil, nil
	case source == "github":
		token := getenv("GITHUB_TOKEN")
		if token == "" {
			token = getenv("GH_TOKEN")
		}
		src := &GitHubSource{Token: token}
		// The citation verifier's GitHub API calls use the same token, so
		// they are counted against the same budget.
		objects := rulecheck.NewGitHubObjects(token)
		objects.Admit, objects.Observe, objects.ObserveAnon = src.CitationAdmit, src.CitationObserve, src.CitationObserveAnon
		objects.Git = src.CitationGit()
		return src, &rulecheck.CitationVerifier{Resolver: objects, Fetcher: rulecheck.HTTPFetcher{}, Concurrency: 4, Timeout: citeTimeout}, nil
	case strings.HasPrefix(source, "fixture:") && len(source) > len("fixture:"):
		return extract.FixtureReader{Root: strings.TrimPrefix(source, "fixture:")}, OfflineCitations{}, nil
	}
	return nil, nil, errors.New("--source must be github or fixture:DIR")
}
