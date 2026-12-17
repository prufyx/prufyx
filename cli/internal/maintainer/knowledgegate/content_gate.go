// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// maxRevokedBytes bounds a revocation file.
const maxRevokedBytes = 256

// contentRevokedPath is the revocation file of a change digest.
func contentRevokedPath(ol OnboardingLayout, digest string) string {
	return ol.Dir + "/" + ContentRevokedDir + "/" + strings.TrimPrefix(digest, "sha256:") + ".revoked"
}

// onboardingDirFiles lists the regular files directly inside the onboarding
// directory, by name, mapped to their bytes. The revocation directory is the
// one subdirectory it may hold and is not a batch file; anything else that is
// not a regular file is refused, as Tree.Dir does.
func onboardingDirFiles(t Tree, dir string) (map[string][]byte, error) {
	d, err := t.openDir(dir)
	if errors.Is(err, ErrMissing) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(maxOnboardingFiles + 1)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxOnboardingFiles {
		return nil, fmt.Errorf("%s holds more than %d entries", dir, maxOnboardingFiles)
	}
	out := map[string][]byte{}
	for _, name := range names {
		if name == ContentRevokedDir {
			if sub, err := t.openDir(dir + "/" + name); err == nil {
				sub.Close()
				continue
			}
		}
		raw, err := t.Read(dir+"/"+name, maxOnboardingBytes+1)
		if err != nil {
			return nil, err
		}
		out[name] = raw
	}
	return out, nil
}

// revokedPathReason is the records rule of the revocation directory: a file
// may be added, with no signature (it can only refuse), under the name of a
// change digest and holding at most a short plain text; it is never changed
// and never removed.
func revokedPathReason(opts Options, p, name string) string {
	inBase, inHead := opts.Base.Exists(p), opts.Head.Exists(p)
	switch {
	case inBase && inHead:
		return "a revocation file is never changed"
	case inBase:
		return "a revocation file is never removed"
	}
	if !contentRevokedRE.MatchString(name) {
		return "a revocation file is named after a change digest: 64 lower-case hex digits and .revoked"
	}
	raw, err := opts.Head.Read(p, maxRevokedBytes+1)
	if err != nil {
		return "a revocation file must be a plain file of at most 256 bytes: " + logSafe(err.Error())
	}
	for _, c := range raw {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return "a revocation file holds printable ASCII only"
		}
	}
	return ""
}

// splitContentEntries separates the signed dependencies from the entries of
// the change set: a dependency is not changed, so it is checked by
// contentDependencyProblems and left out of the comparison with the change.
func splitContentEntries(list []ContentEntry) (deps, rest []ContentEntry) {
	for _, e := range list {
		if e.Class == ContentClassDependency {
			deps = append(deps, e)
		} else {
			rest = append(rest, e)
		}
	}
	return deps, rest
}

func contentLabel(e ContentEntry) string {
	if e.Key == "" {
		return logSafe(e.Path)
	}
	return logSafe(e.Path + " (" + e.Key + ")")
}

// contentCompare compares the signed entries of the change with the computed
// ones, path by path: the change set equals the signed list (C2), what main
// holds now equals the signed base (C3, stale), and what the head holds equals
// the signed head (C4).
func contentCompare(signed, computed []ContentEntry) []string {
	index := func(list []ContentEntry) map[string]ContentEntry {
		out := map[string]ContentEntry{}
		for _, e := range list {
			out[e.Path+"\x00"+e.Key] = e
		}
		return out
	}
	sm, cm := index(signed), index(computed)
	var problems []string
	for _, k := range unionKeys(sm, cm) {
		s, sok := sm[k]
		c, cok := cm[k]
		switch {
		case cok && !sok:
			problems = append(problems, contentLabel(c)+" is not in the signed list")
		case sok && !cok:
			problems = append(problems, contentLabel(s)+" is signed but not changed")
		default:
			if s.Class != c.Class {
				problems = append(problems, fmt.Sprintf("%s: the signed class %q is not the gate's %q", contentLabel(c), logSafe(s.Class), c.Class))
			}
			if s.Base != c.Base || s.BaseMode != c.BaseMode {
				problems = append(problems, "stale: "+contentLabel(c)+" moved on main since the approval")
			}
			if s.Head != c.Head || s.HeadMode != c.HeadMode {
				problems = append(problems, contentLabel(c)+" differs from the signed head")
			}
		}
	}
	return problems
}

// contentSummary is the review summary of one change of a bundle: rendered
// from the signed content and the head's data only, so it is the same on
// every main the change can land on.
func (st *onboardingState) contentSummary(item ContentChange, nonce string) string {
	rec := OnboardingRecord{
		BatchID: strings.TrimSuffix(contentFileName(item.ChangeDigest), ".json"), CandidateID: ContentSchemaFlag, ChangeSetDigest: item.ChangeDigest,
		Nonce: nonce, Projects: item.Projects, Sample: item.Sample,
	}
	var b strings.Builder
	b.WriteString(st.summary(rec))
	fmt.Fprintf(&b, "\n## Signed entries (%d)\n\nThe approval stays valid on any main until it expires, unless a path or entry below moves on main. Derived files (the pack member, attestation, inventory, documentation tables, README blocks, counts) are regenerated by the gate and are not signed.\n\n", len(item.Entries))
	b.WriteString("| Class | Path | Key | Base | Head |\n| --- | --- | --- | --- | --- |\n")
	for _, e := range item.Entries {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", cell(e.Class), cell(e.Path), cell(e.Key), cell(shortDigest(e.Base)), cell(shortDigest(e.Head)))
	}
	return b.String()
}

// contentRecordOf is the onboarding record the checks of the batch run on for
// a content-bound change: its states are the gate's own, so every comparison
// of a state is true by construction. What binds the change is the entry
// list, compared separately.
func (st *onboardingState) contentRecordOf(rec OnboardingRecord) OnboardingRecord {
	rec.Base, rec.Head, rec.ChangeSetDigest = st.base.state, st.head.state, st.changeSetDigest
	return rec
}

// onboardingDryRuns runs O6 for every project of rec on the head's data and
// returns the first refusal, or "".
func onboardingDryRuns(ctx context.Context, opts Options, st *onboardingState, rec OnboardingRecord, res *onboardingResult) string {
	rows := projectsBySlug(st.head.projects)
	index := customresources.NewIndex(st.head.projects)
	for _, p := range rec.Projects {
		file := crdversions.TargetFileName(p.Slug)
		target, err := crdversions.LoadTarget(file, st.head.targets[file])
		if err != nil {
			return fmt.Sprintf("O6: %s: %s", logSafe(p.Slug), logSafe(err.Error()))
		}
		used, err := onboardingDryRun(ctx, opts.Source, opts.Concurrency, target, index, rows[p.Slug], p, opts.Now)
		res.restRequests[p.Slug] = used
		if err != nil {
			return fmt.Sprintf("O6: %s: %s", logSafe(p.Slug), err.Error())
		}
	}
	return ""
}

// runContentOnboarding decides the content-bound onboarding change a pull
// request adds, all or nothing. The file is the one the pull request adds;
// its name names the change of the bundle this pull request must produce.
//
//	C1  envelope: schema, owner key, window, pause, base-is-tip, revocation
//	C2  the change set computed from the trees equals the signed list
//	C3  nothing the list names moved on main (stale)
//	C4  what the head holds is the signed head: owned files, entries, the
//	    table as canonical(main + entries), derived files by regeneration
//	C5  the kind's own checks (O2 to O6), on the current main, no cache
//	C6  replay: the file is not in the base, the forward-only rule, the sample
//	    and the summary are the content's
func runContentOnboarding(ctx context.Context, opts Options, cls *Classification, changedPaths []string, loadKeys func() (*ApprovalKeys, error), res *onboardingResult, name string, raw []byte, baseFiles map[string][]byte) *onboardingResult {
	ol := opts.Layout.Onboarding
	fail := func(format string, args ...any) *onboardingResult {
		res.ok, res.detail = false, fmt.Sprintf(format, args...)
		return res
	}
	if opts.ContentApprovalsPaused {
		return fail("O8: content-bound approvals are paused (KNOWLEDGE_CONTENT_APPROVALS_PAUSED): no content-bound change is admitted")
	}
	if !opts.ContentBaseIsTip {
		return fail("O12: a content-bound approval is admitted only when the run states that its base is the tip of the branch the change merges into (--content-base-is-tip); this run does not")
	}
	if !contentBaseSHARE.MatchString(opts.BaseSHA) {
		return fail("O12: a content-bound approval is admitted only when the run reports the base commit it judged (--base-sha, 40 lower-case hex digits); none was given")
	}
	env, err := decodeOnboardingFile(name, raw)
	if err != nil {
		return fail("O1: %s", logSafe(err.Error()))
	}
	rec := env.Record
	res.id = rec.BatchID
	item := env.content.env.Record.Bundle[env.content.item]
	keys, err := loadKeys()
	if err != nil {
		return fail("O1: %v", err)
	}
	if err := verifyOnboardingSignature(env, *keys, opts.Now); err != nil {
		return fail("O1: %s", logSafe(err.Error()))
	}
	revoked := contentRevokedPath(ol, item.ChangeDigest)
	if opts.Base.Exists(revoked) || opts.Head.Exists(revoked) {
		return fail("O8: the change digest %s is revoked (%s)", logSafe(item.ChangeDigest), logSafe(revoked))
	}
	if why := refuseOnboarding(env, baseFiles); why != "" {
		return fail("O1: %s", why)
	}
	st, err := newOnboardingState(opts.Layout, opts.Base, opts.Head, cls, changedPaths)
	if err != nil {
		return fail("O4: %s", logSafe(err.Error()))
	}
	res.summary = st.contentSummary(item, rec.Nonce)

	var problems []string
	slugs := map[string]bool{}
	for _, p := range rec.Projects {
		slugs[p.Slug] = true
	}
	computed, entryProblems := st.contentEntries(slugs, res.path)
	problems = append(problems, entryProblems...)
	deps, signed := splitContentEntries(item.Entries)
	if len(entryProblems) == 0 {
		problems = append(problems, contentCompare(signed, computed)...)
		all := append(append([]ContentEntry(nil), computed...), deps...)
		sortContentEntries(all)
		if digest, err := ContentChangeDigest(all); err != nil || digest != item.ChangeDigest {
			problems = append(problems, "the change is not the change this file is named after: its entries digest to "+logSafe(digest)+", the file names "+logSafe(item.ChangeDigest))
		}
	}
	problems = append(problems, st.contentDependencyProblems(deps)...)
	if why := st.contentTableProblem(item.Entries); why != "" {
		problems = append(problems, why)
	}
	if why := st.contentPackProblem(); why != "" {
		problems = append(problems, why)
	}
	if why := st.contentCountsProblem(); why != "" {
		problems = append(problems, why)
	}
	problems = append(problems, st.check(st.contentRecordOf(rec), res.path)...)
	if sample, err := contentSample(item.ChangeDigest, rec.Nonce, item.Projects); err != nil || !equalInts(sample, item.Sample) {
		problems = append(problems, "O7: the sample is not the one drawn from the signed content")
	}
	if CandidateDigest([]byte(res.summary)) != item.SummaryDigest {
		problems = append(problems, "O7: the summary digest does not match the summary of this change")
	}
	if why := onboardingModes(opts, changedPaths); why != "" {
		problems = append(problems, "O2: "+why)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return fail("%d problems%s", len(problems), listDetail(problems))
	}
	if why := onboardingDryRuns(ctx, opts, st, rec, res); why != "" {
		return fail("%s", why)
	}
	res.ok = true
	res.headTable, res.headRevision, res.headRegistry = st.head.table, st.head.revision, st.head.registryDigest
	res.detail = fmt.Sprintf("content-bound onboarding change %s by %s admits %d projects (sample %d read in full), %d signed entries, valid until %s, base %s", rec.BatchID, rec.Identity, len(rec.Projects), len(rec.Sample), len(item.Entries), rec.NotAfter, opts.BaseSHA)
	return res
}
