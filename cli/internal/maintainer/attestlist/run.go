// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const (
	maxTargetFiles = 4096
	maxPrintedSlug = 64
)

// placeholderLedger fills the claims digest of the throwaway draft the dry
// run is given. The dry run never reads claims (the gate's checks of the
// claims run elsewhere), and the draft is never written or signed.
var placeholderLedger = "sha256:" + strings.Repeat("0", 64)

var (
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	slugRE   = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	tagRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$`)
	shaRE    = regexp.MustCompile(`^[0-9a-f]{40,64}$`)
	classRE  = regexp.MustCompile(`^[a-z][a-z-]{0,31}$`)
)

type row struct {
	slug     string // raw, for ordering
	printed  string // log-safe
	outcome  string
	forecast int
	pair     string
	scan     string
}

// logSafe prints printable ASCII as it is and every other byte, and the
// percent sign, as %XX; long names are cut.
func logSafe(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if b.Len() >= maxPrintedSlug {
			fmt.Fprintf(&b, "...(%d more bytes)", len(s)-i)
			break
		}
		c := s[i]
		if c > 0x20 && c < 0x7f && c != '%' {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// Run prints the report to out, or returns an error and prints nothing.
func Run(ctx context.Context, opts Options, out io.Writer) error {
	refuse := func(code string) error { return &RefusedError{Code: code} }
	if opts.Source == nil {
		return refuse(CodeNoSource)
	}
	if _, ok := opts.Source.(statsSource); !ok {
		return refuse(CodeSourceWithoutStats)
	}
	if !commitRE.MatchString(opts.BaseCommit) {
		return refuse(CodeBadBaseCommit)
	}
	if opts.DryRun == nil {
		return refuse(CodeNoDryRun)
	}
	if opts.Probe == nil {
		return refuse(CodeNoProbe)
	}
	load := opts.LoadTarget
	if load == nil {
		load = crdversions.LoadTarget
	}
	if info, err := os.Stat(opts.BaseDir); err != nil || !info.IsDir() {
		return refuse(CodeBaseUnreadable)
	}
	base := knowledgegate.Tree{Root: opts.BaseDir}
	ol := opts.Layout.Onboarding

	tableRaw, err := base.Read(ol.TablePath, knowledgegate.MaxFileBytes)
	if err != nil {
		return refuse(CodeTableUnreadable)
	}
	projects, _, err := customresources.LoadTable(tableRaw)
	if err != nil {
		return refuse(CodeTableUnreadable)
	}
	rowsBySlug := map[string]customresources.Project{}
	for _, p := range projects {
		rowsBySlug[p.Slug] = p
	}
	index := customresources.NewIndex(projects)

	entries, err := os.ReadDir(filepath.Join(opts.BaseDir, filepath.FromSlash(ol.TargetsDir)))
	if err != nil {
		return refuse(CodeBaseUnreadable)
	}
	if len(entries) > maxTargetFiles {
		return refuse(CodeBaseUnreadable)
	}
	var names []string
	for _, e := range entries {
		if ok, _ := path.Match("target-*.json", e.Name()); ok {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return refuse(CodeNoTargets)
	}
	sort.Slice(names, func(i, j int) bool { return slugOf(names[i]) < slugOf(names[j]) })
	raws := map[string][]byte{}
	digest := sha256.New()
	for _, n := range names {
		raw, err := base.Read(ol.TargetsDir+"/"+n, knowledgegate.MaxFileBytes)
		if err != nil {
			return refuse(CodeBaseUnreadable)
		}
		raws[n] = raw
		sum := sha256.Sum256(raw)
		fmt.Fprintf(digest, "%s\x00%x\n", n, sum)
	}

	w := &walker{opts: opts, base: base, load: load, index: index, rows: rowsBySlug, raws: raws}
	defer w.close()
	var report []row
	for _, n := range names {
		if err := ctx.Err(); err != nil {
			return refuse("cancelled")
		}
		r, err := w.target(ctx, n)
		if err != nil {
			return err
		}
		report = append(report, r)
	}
	return render(out, opts, fmt.Sprintf("sha256:%x", digest.Sum(nil)), report)
}

func slugOf(name string) string {
	return strings.TrimSuffix(strings.TrimPrefix(name, "target-"), ".json")
}

// walker holds what one run shares between targets: the one scratch head
// tree, made when the first eligible target needs it.
type walker struct {
	opts    Options
	base    knowledgegate.Tree
	load    LoadTargetFunc
	index   customresources.Index
	rows    map[string]customresources.Project
	raws    map[string][]byte
	scratch string
}

func (w *walker) close() {
	if w.scratch != "" {
		_ = os.RemoveAll(w.scratch)
	}
}

func (w *walker) head() (knowledgegate.Tree, error) {
	if w.scratch == "" {
		dir, err := os.MkdirTemp(w.opts.TempRoot, "attestlist-")
		if err != nil {
			return knowledgegate.Tree{}, &RefusedError{Code: CodeScratchFailed}
		}
		w.scratch = dir
		if err := copyTree(w.opts.BaseDir, dir); err != nil {
			return knowledgegate.Tree{}, &RefusedError{Code: CodeScratchFailed}
		}
	}
	return knowledgegate.Tree{Root: w.scratch}, nil
}

func notEligible(slug, code string) row {
	return row{slug: slug, printed: logSafe(slug), outcome: PrefixNotEligible + code}
}

// target decides one target file. An error means the whole run is refused.
func (w *walker) target(ctx context.Context, name string) (row, error) {
	slug := slugOf(name)
	if !slugRE.MatchString(slug) || len(slug) > 100 {
		return notEligible(slug, "bad-slug"), nil
	}
	raw := w.raws[name]
	tgt, err := w.load(name, raw)
	if err != nil || tgt.Project != slug {
		return notEligible(slug, "target-unreadable"), nil
	}
	proj, hasRow := w.rows[slug]
	switch {
	case tgt.Attest:
		return notEligible(slug, "already-attesting"), nil
	case tgt.Remote != nil:
		return notEligible(slug, "remote"), nil
	case len(tgt.Exclude) > 0:
		return notEligible(slug, "has-exclusions"), nil
	case len(tgt.Channels) > 0 || tgt.DeclaredChannel != "":
		return notEligible(slug, "channels"), nil
	case !hasRow:
		return notEligible(slug, "no-table-row"), nil
	case tgt.ProfileAttestation || tgt.ConstructorProfile != "" || len(tgt.SourceGrants) > 0:
		return row{slug: slug, printed: logSafe(slug), outcome: OutcomeProfileUnsupported}, nil
	}
	flipped, err := flipAttest(raw)
	if err != nil {
		return notEligible(slug, "target-layout"), nil
	}
	flippedTarget, err := w.load(name, flipped)
	if err != nil || !flippedTarget.Attest || flippedTarget.Project != slug {
		return notEligible(slug, "target-layout"), nil
	}
	r := row{slug: slug, printed: logSafe(slug)}

	probe, err := w.opts.Probe(ctx, flippedTarget, w.index, w.opts.Source)
	switch {
	case errors.Is(err, ErrProbeBudget):
		r.outcome = OutcomeBudgetStop
		return r, nil
	case err != nil:
		r.outcome = PrefixRefused + "probe-failed"
		return r, nil
	}
	pair := probe.Pair
	if !tagRE.MatchString(pair.FromTag) || !tagRE.MatchString(pair.ToTag) || !shaRE.MatchString(pair.FromCommit) || !shaRE.MatchString(pair.ToCommit) || probe.WouldAttest < 0 {
		r.outcome = PrefixRefused + "probe-failed"
		return r, nil
	}
	scan := append([]knowledgegate.OnboardingFinding(nil), probe.Scan...)
	sort.Slice(scan, func(i, j int) bool { return findingKey(scan[i]) < findingKey(scan[j]) })

	head, err := w.head()
	if err != nil {
		return r, err
	}
	rel := w.opts.Layout.Onboarding.TargetsDir + "/" + name
	file := filepath.Join(head.Root, filepath.FromSlash(rel))
	if err := os.WriteFile(file, flipped, 0o600); err != nil {
		return r, &RefusedError{Code: CodeScratchFailed}
	}
	groups := make([]string, 0, len(proj.Groups))
	for _, g := range proj.Groups {
		groups = append(groups, g.Name)
	}
	draft := knowledgegate.OnboardingDraft{
		BatchID:     "ob-00000000-1",
		CandidateID: "pr-1",
		Projects: []knowledgegate.OnboardingProject{{
			Artifacts: []knowledgegate.OnboardingArtifact{{Path: rel, Digest: knowledgegate.CandidateDigest(flipped)}},
			Catalog:   string(proj.Catalog),
			Facts:     []string{proj.FactID()},
			Groups:    groups,
			Kind:      knowledgegate.OnboardingKindAttest,
			Proof: knowledgegate.OnboardingProof{
				Claims: knowledgegate.OnboardingClaims{Ledger: placeholderLedger},
				Pair:   pair,
				Scan:   scan,
			},
			Slug: slug,
		}},
	}
	results, err := w.opts.DryRun(ctx, w.opts.Layout, w.base, head, draft, w.opts.Source, max(w.opts.Concurrency, 1), w.opts.Now)
	// The scratch tree is put back whatever the dry run says.
	if restoreErr := os.WriteFile(file, raw, 0o600); restoreErr != nil {
		return r, &RefusedError{Code: CodeScratchFailed}
	}
	switch {
	case err != nil:
		r.outcome = PrefixRefused + "run-failed"
	case len(results) != 1:
		return r, &RefusedError{Code: CodeDryRunInconsistent}
	case results[0].DryRunPassed && results[0].Reason == "":
		r.outcome = OutcomeWouldPass
		r.forecast = probe.WouldAttest
		r.pair = fmt.Sprintf("%s %s -> %s %s", pair.FromTag, pair.FromCommit, pair.ToTag, pair.ToCommit)
		r.scan = scanSummary(scan)
	default:
		// A pass that carries a reason, or a refusal: refused, never passed.
		r.outcome = ReasonCode(results[0].Reason)
		if results[0].DryRunPassed || r.outcome == OutcomeWouldPass {
			r.outcome = PrefixRefused + "other"
		}
	}
	return r, nil
}

func findingKey(f knowledgegate.OnboardingFinding) string {
	return f.Path + "\x00" + f.Class + "\x00" + f.SHA256
}

func scanSummary(scan []knowledgegate.OnboardingFinding) string {
	if len(scan) == 0 {
		return "none"
	}
	counts := map[string]int{}
	for _, f := range scan {
		c := f.Class
		if !classRE.MatchString(c) {
			c = "other"
		}
		counts[c]++
	}
	var classes []string
	for c := range counts {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	parts := make([]string, 0, len(classes))
	for _, c := range classes {
		parts = append(parts, fmt.Sprintf("%s=%d", c, counts[c]))
	}
	return strings.Join(parts, ",")
}

func render(out io.Writer, opts Options, targets string, report []row) error {
	var b bytes.Buffer
	kind, build := opts.SourceKind, opts.Build
	if kind == "" {
		kind = "unknown"
	}
	if build == "" {
		build = "unknown"
	}
	fmt.Fprintf(&b, "# attest-batch list base=%s targets=%s source=%s build=%s\n", opts.BaseCommit, targets, logSafe(kind), logSafe(build))
	b.WriteString("slug\toutcome\twould attest\tnewest pair\tscan findings\n")
	var wouldPass, refused, budget, profile, notElig, forecast int
	for _, r := range report {
		switch {
		case r.outcome == OutcomeWouldPass:
			wouldPass++
			forecast += r.forecast
			fmt.Fprintf(&b, "%s\t%s\t%d\t%s\t%s\n", r.printed, r.outcome, r.forecast, r.pair, r.scan)
			continue
		case r.outcome == OutcomeBudgetStop:
			budget++
		case r.outcome == OutcomeProfileUnsupported:
			profile++
		case strings.HasPrefix(r.outcome, PrefixRefused):
			refused++
		default:
			notElig++
		}
		fmt.Fprintf(&b, "%s\t%s\t-\t-\t-\n", r.printed, r.outcome)
	}
	eligible := len(report) - notElig - profile
	fmt.Fprintf(&b, "# sums targets=%d eligible=%d would-pass=%d refused=%d budget-stop=%d profile-unsupported=%d not-eligible=%d would attest=%d\n",
		len(report), eligible, wouldPass, refused, budget, profile, notElig, forecast)
	if _, err := out.Write(b.Bytes()); err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
