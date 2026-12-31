// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// The undo of an onboarding batch: a change that removes exactly the table
// rows and target files of one named batch of the base, with their entries in
// guard.json, and nothing else. The batch file stays, so the batch cannot be
// replayed. It is admitted only with an owner approval of subject
// onboardingUndo, the file <approvals>/onboarding-undo/<batch id>.json, bound
// to the batch file and to every file the change touches. An undo is refused
// when a rule, a record, a remaining row or a later batch depends on a removed
// row. The gate has no other path for a refused undo, for the owner either.
const (
	ApprovalSubjectOnboardingUndo = "onboardingUndo"
	OnboardingUndoPack            = "onboarding-undo"
	OnboardingUndoScope           = "onboarding-undo"
	OnboardingUndoSchema          = "prufyx.io/onboarding-undo/v1"
	CheckOnboardingUndo           = "onboarding-undo"
	AlarmOnboardingUndo           = "onboarding-undo"
	// ProofOnboardingUndo is the proof of the pack member change of an undo.
	// It is its own, so that it admits no approval file of another kind.
	ProofOnboardingUndo = "onboarding-undo"

	// The schema and reason bounds of guard.json (package targetguard, which
	// the gate does not depend on).
	undoGuardSchema  = "prufyx.io/custom-resource-guard/v1"
	undoReasonMin    = 12
	undoReasonMax    = 300
	undoAbsentDigest = "absent"
)

type undoFile struct {
	Path string `json:"path"`
	Base string `json:"base"`
	Head string `json:"head"`
}

// undoStatement is what the owner's approval of an undo binds.
type undoStatement struct {
	Schema      string     `json:"schema"`
	BatchID     string     `json:"batchId"`
	BatchDigest string     `json:"batchDigest"`
	Removed     []string   `json:"removed"`
	Files       []undoFile `json:"files"`
}

type undoPlan struct {
	batch, statement []byte
	removed          []string
	head             onboardingSide
}

type undoGuard struct {
	Schema   string             `json:"schema"`
	Removals []undoGuardRemoval `json:"removals"`
	NoTarget []struct {
		Project string `json:"project"`
		Reason  string `json:"reason"`
	} `json:"noTarget"`
}

type undoGuardRemoval struct {
	Kind    string `json:"kind"`
	Project string `json:"project"`
	Detail  string `json:"detail"`
	Seq     int    `json:"seq"`
	Reason  string `json:"reason"`
}

func undoApprovalDir(layout Layout) string { return layout.ApprovalDir + "/" + OnboardingUndoPack }

// OnboardingUndoApprovalSubject is the subject of the owner's approval of the
// undo of batch id that turns base into head. It refuses any change the gate
// would refuse for its content.
func OnboardingUndoApprovalSubject(layout Layout, base, head Tree, id string) (ApprovalSubject, error) {
	changed, err := ChangedPaths(base, head)
	if err != nil {
		return ApprovalSubject{}, err
	}
	plan, err := planUndo(layout, base, head, nil, changed, id)
	if err != nil {
		return ApprovalSubject{}, err
	}
	return plan.subject(id), nil
}

func (p undoPlan) subject(id string) ApprovalSubject {
	return ApprovalSubject{Kind: ApprovalSubjectOnboardingUndo, Pack: OnboardingUndoPack, RuleID: id, Scope: OnboardingUndoScope, Base: p.batch, Candidate: p.statement}
}

// planUndo decides everything about an undo but the approval. cls may be nil:
// it is then taken from the trees, after the checks that need no pack loader.
func planUndo(layout Layout, base, head Tree, cls *Classification, changedPaths []string, id string) (undoPlan, error) {
	var none undoPlan
	ol := layout.Onboarding
	if ol.Dir == "" || ol.GuardPath == "" || layout.ApprovalDir == "" || !onboardingIDRE.MatchString(id) {
		return none, errors.New("no onboarding batch can be undone under this name or layout")
	}
	name := id + ".json"
	baseBatches, err := onboardingDirFiles(base, ol.Dir)
	if err != nil {
		return none, fmt.Errorf("the onboarding directory of the base cannot be read: %v", logSafe(err.Error()))
	}
	batch, ok := baseBatches[name]
	if !ok {
		return none, fmt.Errorf("the batch %s is not in the base", id)
	}
	if kept, err := head.ReadOptional(ol.Dir+"/"+name, MaxFileBytes); err != nil || !bytes.Equal(kept, batch) {
		return none, errors.New("the batch file stays: an undo neither removes nor changes it")
	}
	env, err := decodeOnboardingFile(name, batch)
	if err != nil || env.content != nil || env.Record.BatchID != id {
		return none, fmt.Errorf("the batch %s cannot be read as an onboarding batch", id)
	}
	decided, err := time.Parse(time.RFC3339, env.Record.DecidedAt)
	if err != nil {
		return none, fmt.Errorf("the batch %s cannot be read as an onboarding batch", id)
	}
	baseTable, err := readTableTree(base, ol.TablePath)
	if err != nil {
		return none, err
	}
	headTable, err := readTableTree(head, ol.TablePath)
	if err != nil {
		return none, err
	}
	baseTargets, err := treeTargets(base, ol.TargetsDir)
	if err != nil {
		return none, err
	}
	headTargets, err := treeTargets(head, ol.TargetsDir)
	if err != nil {
		return none, err
	}

	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, logSafe(fmt.Sprintf(format, args...))) }

	// The rows and targets of the batch, still as the batch added them.
	rows := projectsBySlug(baseTable.projects)
	removed := map[string]bool{}
	var slugs []string
	var gone []customresources.Project
	wantTargets := map[string][]byte{}
	for n, raw := range baseTargets {
		wantTargets[n] = raw
	}
	for _, p := range env.Record.Projects {
		if p.Kind != OnboardingKindNew {
			bad("only a batch of new projects can be undone (%s is %s)", p.Slug, p.Kind)
			continue
		}
		row, ok := rows[p.Slug]
		if !ok {
			bad("the base has no row for %s", p.Slug)
			continue
		}
		removed[p.Slug], slugs, gone = true, append(slugs, p.Slug), append(gone, row)
		var groups []string
		for _, g := range row.Groups {
			groups = append(groups, g.Name)
			if g.Kinds != nil {
				bad("the row of %s changed since the batch: it names kinds", p.Slug)
			}
		}
		sort.Strings(groups)
		if !slices.Equal(groups, p.Groups) || len(p.Facts) != 1 || row.FactID() != p.Facts[0] || string(row.Catalog) != p.Catalog {
			bad("the row of %s changed since the batch", p.Slug)
		}
		file, path := crdversions.TargetFileName(p.Slug), targetPath(ol, p.Slug)
		raw, ok := baseTargets[file]
		same := false
		for _, a := range p.Artifacts {
			same = same || ok && a.Path == path && a.Digest == CandidateDigest(raw)
		}
		if !same {
			bad("the target of %s changed since the batch", p.Slug)
		}
		delete(wantTargets, file)
	}

	// Nothing may depend on what is removed.
	for _, r := range baseTable.reserved {
		if removed[r.Owner] {
			bad("the reserved group record of %s depends on the removed row of %s", r.Name, r.Owner)
		}
	}
	var remaining []customresources.Project
	for _, row := range baseTable.projects {
		if !removed[row.Slug] {
			remaining = append(remaining, row)
		}
	}
	for _, slug := range dependentRows(remaining, gone) {
		bad("the row of %s depends on a removed row (%s)", slug, strings.Join(slugs, ", "))
	}
	names := make([]string, 0, len(baseBatches))
	for n := range baseBatches {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if n == name {
			continue
		}
		other, err := decodeOnboardingFile(n, baseBatches[n])
		if err != nil {
			bad("the batch %s of the base cannot be read", n)
			continue
		}
		at, err := time.Parse(time.RFC3339, other.Record.DecidedAt)
		for _, p := range other.Record.Projects {
			if removed[p.Slug] && (err != nil || !at.Before(decided)) {
				bad("a later batch %s decided about %s", n, p.Slug)
			}
		}
	}
	for _, spec := range layout.Packs {
		for _, tree := range []Tree{base, head} {
			raw, err := tree.ReadOptional(spec.Path, MaxFileBytes)
			if err != nil {
				bad("%s cannot be read", spec.Path)
				continue
			}
			if raw == nil {
				continue
			}
			found, err := removedReferences(raw, gone)
			if err != nil {
				bad("%s cannot be read", spec.Path)
			} else if len(found) > 0 {
				bad("%s depends on a removed row (%s)", spec.Path, strings.Join(found, ", "))
			}
		}
	}

	// Exactly the rows, the targets and the guard entries of the batch.
	wantTable, err := customresources.CanonicalTable(remaining, baseTable.reserved)
	if err != nil || !bytes.Equal(wantTable, headTable.raw) {
		bad("the table does not hold exactly the rows of the batch removed and nothing else changed")
	}
	if !reflect.DeepEqual(wantTargets, headTargets) {
		bad("the target files are not exactly those of the base without the batch's")
	}
	if why := undoGuardProblem(base, head, ol.GuardPath, slugs); why != "" {
		bad("%s: %s", ol.GuardPath, why)
	}
	if len(problems) > 0 {
		problems = slices.Compact(problems)
		return none, fmt.Errorf("%d problems%s", len(problems), listDetail(problems))
	}

	// The change as a whole.
	if cls == nil {
		if cls, err = Classify(layout, base, head); err != nil {
			return none, err
		}
	}
	approvals := undoApprovalDir(layout) + "/"
	var paths []string
	for _, p := range changedPaths {
		if p != approvals+name {
			paths = append(paths, p)
		}
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		return none, errors.New(logSafe(err.Error()))
	}
	allowed := map[string]bool{ol.TablePath: true, ol.GuardPath: true}
	for _, spec := range layout.Packs {
		if spec.Name == ol.Pack {
			allowed[spec.Path], allowed[spec.AttestationPath] = true, true
		}
	}
	for _, g := range layout.Generated {
		allowed[g.JSONPath], allowed[g.MarkdownPath] = true, true
	}
	for _, slug := range slugs {
		allowed[targetPath(ol, slug)] = true
	}
	for rel, want := range st.docs() {
		allowed[rel] = true
		if have, err := head.ReadOptional(rel, MaxFileBytes); err != nil || string(have) != want {
			bad("%s differs from its regeneration from the head's targets and table", rel)
		}
	}
	for rel := range layout.admittedBlocks(base, head, true) {
		allowed[rel] = true
	}
	var outside []string
	for _, p := range paths {
		switch {
		case ol.CountsPath != "" && p == ol.CountsPath:
			if why := st.countsProblem(); why != "" {
				bad("%s", why)
			}
		case !allowed[p]:
			outside = append(outside, logSafe(p))
		}
	}
	if len(outside) > 0 {
		bad("an undo changes other files than the rows, targets, guard entries and what is generated from them%s", listDetail(outside))
	}
	if why := onboardingModes(Options{Base: base, Head: head}, changedPaths); why != "" {
		bad("%s", why)
	}
	members := 0
	for _, c := range cls.Changes {
		if c.Pack == ol.Pack && c.Member == registryMember {
			members++
			continue
		}
		bad("an undo changes nothing in a pack but the registryDigest of %s (%s %s%s changes)", ol.Pack, c.Pack, c.Member, c.RuleID)
	}
	if members != 1 {
		bad("the %s pack member %s does not change", ol.Pack, registryMember)
	}
	if len(cls.ChainsChanged) > 0 {
		bad("an undo changes no reattestation statement chain")
	}
	if st.base.state.RegistryDigest != st.base.registryDigest || st.head.state.RegistryDigest != st.head.registryDigest {
		bad("a pack's registryDigest is not the registry compiled from its table")
	}
	if st.base.revision != st.head.revision {
		bad("the pack revision may not change in an undo")
	}
	if len(problems) > 0 {
		return none, fmt.Errorf("%d problems%s", len(problems), listDetail(problems))
	}

	statement := undoStatement{Schema: OnboardingUndoSchema, BatchID: id, BatchDigest: CandidateDigest(batch), Removed: slugs, Files: []undoFile{}}
	digest := func(t Tree, p string) (string, error) {
		raw, err := t.ReadOptional(p, MaxFileBytes)
		if err != nil || raw == nil {
			return undoAbsentDigest, err
		}
		return CandidateDigest(raw), nil
	}
	sort.Strings(paths)
	for _, p := range paths {
		f := undoFile{Path: p}
		if f.Base, err = digest(base, p); err != nil {
			return none, errors.New(logSafe(err.Error()))
		}
		if f.Head, err = digest(head, p); err != nil {
			return none, errors.New(logSafe(err.Error()))
		}
		statement.Files = append(statement.Files, f)
	}
	raw, err := extract.Canonical(statement)
	if err != nil {
		return none, err
	}
	return undoPlan{batch: batch, statement: raw, removed: slugs, head: st.head}, nil
}

// dependentRows are the slugs of the remaining rows that share a group, a fact
// project or a component with a removed row.
func dependentRows(rows, gone []customresources.Project) []string {
	groups, facts, components := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, p := range gone {
		for _, g := range p.Groups {
			groups[g.Name] = true
		}
		facts[p.FactProject], components[p.Component] = true, true
	}
	delete(facts, "")
	delete(components, "")
	var out []string
	for _, row := range rows {
		depends := facts[row.FactProject] || components[row.Component]
		for _, g := range row.Groups {
			depends = depends || groups[g.Name]
		}
		if depends {
			out = append(out, row.Slug)
		}
	}
	return out
}

// removedReferences lists what in a pack names a removed row: its fact, its
// component (alone or followed by a space or @), a project member holding its
// slug, or a rule or record id under its slug. It reads every string and
// member name of the document and errs on the side of refusing.
func removedReferences(raw []byte, gone []customresources.Project) ([]string, error) {
	if err := strictjson.Check(raw); err != nil {
		return nil, err
	}
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	found := map[string]bool{}
	match := func(key, s string) {
		for _, p := range gone {
			switch {
			case p.FactProject != "" && strings.Contains(s, p.FactID()),
				p.Component != "" && (s == p.Component || strings.HasPrefix(s, p.Component+" ") || strings.HasPrefix(s, p.Component+"@")),
				key == "project" && s == p.Slug,
				(key == "id" || key == "ruleId") && (strings.HasPrefix(s, p.Slug+".") || strings.HasPrefix(s, p.Slug+"-")):
				found[p.Slug] = true
			}
		}
	}
	var walk func(key string, v any)
	walk = func(key string, v any) {
		switch x := v.(type) {
		case string:
			match(key, x)
		case []any:
			for _, e := range x {
				walk(key, e)
			}
		case map[string]any:
			for k, e := range x {
				match("", k)
				walk(k, e)
			}
		}
	}
	walk("", doc)
	out := make([]string, 0, len(found))
	for slug := range found {
		out = append(out, slug)
	}
	sort.Strings(out)
	return out, nil
}

// readUndoGuard reads guard.json of a tree strictly: the schema and both lists
// must be there.
func readUndoGuard(t Tree, path string) (undoGuard, error) {
	var g undoGuard
	raw, err := t.Read(path, MaxFileBytes)
	if err != nil {
		return g, err
	}
	if err := strictDecode(raw, &g); err != nil {
		return g, err
	}
	if g.Schema != undoGuardSchema || g.Removals == nil || g.NoTarget == nil {
		return g, errors.New("wrong schema or a missing list")
	}
	return g, nil
}

// undoGuardProblem says why the head's guard.json is not the base's with
// exactly one project entry and one target entry appended for each removed
// slug, or "".
func undoGuardProblem(base, head Tree, path string, slugs []string) string {
	b, err := readUndoGuard(base, path)
	if err != nil {
		return "the base file cannot be read"
	}
	h, err := readUndoGuard(head, path)
	if err != nil {
		return "the head file cannot be read"
	}
	if !reflect.DeepEqual(b.NoTarget, h.NoTarget) {
		return "noTarget changes"
	}
	if len(h.Removals) < len(b.Removals) || !slices.Equal(b.Removals, h.Removals[:len(b.Removals)]) {
		return "an entry of the base is changed or dropped"
	}
	want := map[undoGuardRemoval]bool{}
	for _, slug := range slugs {
		for _, kind := range []string{"project", "target"} {
			entry := undoGuardRemoval{Kind: kind, Project: slug}
			for _, r := range b.Removals {
				if r.Kind == kind && r.Project == slug && r.Detail == "" {
					entry.Seq++
				}
			}
			want[entry] = true
		}
	}
	for _, r := range h.Removals[len(b.Removals):] {
		reason := r.Reason
		r.Reason = ""
		if !want[r] {
			return "an entry that does not belong to the batch, or is listed twice"
		}
		delete(want, r)
		if strings.TrimSpace(reason) != reason || len(reason) < undoReasonMin || len(reason) > undoReasonMax {
			return "an entry without a reason of 12 to 300 characters"
		}
	}
	if len(want) != 0 {
		return "the project and target entries of every removed project are not all there"
	}
	return ""
}

// undoResult is the gate's decision about the undo a change carries.
type undoResult struct {
	ok           bool
	detail, path string
	// headTable is what the onboarding pack is admitted against once the undo
	// is admitted.
	headTable []byte
	// uncounted is the number of loosening changes of an admitted undo that the
	// daily limit leaves out: the table rows it removes and the registryDigest
	// change it must make.
	uncounted int
}

func (u *undoResult) admitsMember(layout Layout, c *Change) bool {
	return u != nil && u.ok && c.Pack == layout.Onboarding.Pack && c.Member == registryMember
}

// runUndo decides the undo a change carries. It returns nil when the change
// adds no undo approval.
func runUndo(opts Options, cls *Classification, changedPaths []string, loadKeys func() (*ApprovalKeys, error), onboarding bool) *undoResult {
	layout := opts.Layout
	if layout.Onboarding.Dir == "" || layout.ApprovalDir == "" {
		return nil
	}
	prefix := undoApprovalDir(layout) + "/"
	var added []string
	for _, p := range changedPaths {
		if strings.HasPrefix(p, prefix) && !opts.Base.Exists(p) && opts.Head.Exists(p) {
			added = append(added, p)
		}
	}
	if len(added) == 0 {
		return nil
	}
	res := &undoResult{}
	fail := func(format string, args ...any) *undoResult {
		res.ok, res.detail = false, fmt.Sprintf(format, args...)
		return res
	}
	if len(added) > 1 {
		return fail("a change may undo one onboarding batch, this one adds %d undo approvals", len(added))
	}
	res.path = added[0]
	id, ok := strings.CutSuffix(strings.TrimPrefix(res.path, prefix), ".json")
	if !ok || !onboardingIDRE.MatchString(id) {
		return fail("the undo approval is not named after a batch id")
	}
	if onboarding {
		return fail("a change never adds an onboarding batch and undoes one")
	}
	if cls.Paused {
		return fail("the kill switch is set: no undo is admitted")
	}
	plan, err := planUndo(layout, opts.Base, opts.Head, cls, changedPaths, id)
	if err != nil {
		return fail("%s", logSafe(err.Error()))
	}
	raw, err := opts.Head.Read(res.path, maxApprovalBytes+1)
	if err != nil {
		return fail("the undo approval cannot be read: %s", logSafe(err.Error()))
	}
	keys, err := loadKeys()
	if err != nil {
		return fail("%v", err)
	}
	if err := VerifyApprovalSubject(raw, *keys, plan.subject(id), opts.Now); err != nil {
		return fail("%s", logSafe(err.Error()))
	}
	res.ok, res.headTable = true, plan.head.table
	// Never more than one row per removed project: any other row still counts.
	res.uncounted = min(len(cls.DataRows), len(plan.removed))
	for _, c := range cls.Changes {
		if res.admitsMember(layout, c) && c.Class == ClassLoosening {
			res.uncounted++
		}
	}
	res.detail = fmt.Sprintf("the onboarding batch %s is undone: %d rows and targets removed, the batch file stays", id, len(plan.removed))
	return res
}

// undoApprovalReason is the records rule of the undo approvals: one is only
// ever added, and only as the approval of the undo this run admitted.
func undoApprovalReason(opts Options, p string, u *undoResult) string {
	if opts.Base.Exists(p) {
		return "an undo approval is never changed or removed"
	}
	if u == nil || !u.ok || u.path != p {
		return "not the approval of an admitted undo"
	}
	return ""
}
