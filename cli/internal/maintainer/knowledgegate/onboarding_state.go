// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"reflect"
	"sort"
	"strings"
	"testing/fstest"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/docstables"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// OnboardingLayout names the files an onboarding batch may change. An empty
// Dir disables onboarding batches.
type OnboardingLayout struct {
	// Dir holds the onboarding batches as <batch id>.json.
	Dir string
	// Pack is the pack whose registryDigest moves with the table.
	Pack string
	// TargetsDir holds the CRD version targets, target-<slug>.json.
	TargetsDir string
	// TablePath is the reviewed custom-resource table.
	TablePath string
	// DocsDir is the directory of the generated documentation tables
	// (package docstables) the targets and the table are rendered to.
	DocsDir string
	// CountsPath is the generated coverage counts file; a batch may change it
	// only to its regeneration from the head. Empty admits no change of it.
	CountsPath string
	// GuardPath is the reviewed removals list an undo of a batch appends to
	// (onboarding_undo.go); a batch may not change it. Empty admits no undo.
	GuardPath string
	// LandscapePath and PriorityPath are the CNCF catalog files the pack is
	// admitted with.
	LandscapePath, PriorityPath string
}

func defaultOnboardingLayout() OnboardingLayout {
	return OnboardingLayout{
		Dir:           "cli/knowledge/onboarding",
		Pack:          "cncf",
		TargetsDir:    "cli/internal/extract/crdversions",
		TablePath:     defaultTablePath,
		DocsDir:       "cli",
		CountsPath:    "cli/docs/generated/coverage-counts.json",
		GuardPath:     "cli/internal/customresources/guard.json",
		LandscapePath: "cli/internal/cncfcheck/data/landscape-projects.json",
		PriorityPath:  "cli/internal/cncfcheck/data/priority-portfolio.json",
	}
}

const maxTargetFiles = 4096

// treeTargets reads the target files (target-*.json) directly inside dir,
// by name. Nothing else in the directory is opened.
func treeTargets(t Tree, dir string) (map[string][]byte, error) {
	d, err := t.openDir(dir)
	if errors.Is(err, ErrMissing) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(maxTargetFiles + 1)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxTargetFiles {
		return nil, fmt.Errorf("%s holds more than %d entries", dir, maxTargetFiles)
	}
	out := map[string][]byte{}
	for _, name := range names {
		if ok, _ := path.Match("target-*.json", name); !ok {
			continue
		}
		raw, err := t.Read(dir+"/"+name, MaxFileBytes)
		if err != nil {
			return nil, err
		}
		out[name] = raw
	}
	return out, nil
}

// onboardingSide is what the gate reads from one tree.
type onboardingSide struct {
	targets  map[string][]byte
	loaded   []crdversions.Target
	table    []byte
	projects []customresources.Project
	reserved []customresources.ReservedGroup
	state    OnboardingState
	// members are the pack's revision and registryDigest members (the
	// revision is read to require that it does not change).
	revision, registryDigest string
	// guard is guard.json, read for the base only; nil when it cannot be
	// read, which refuses a bot-tier batch (botRowProblems).
	guard *undoGuard
}

// onboardingState is what an onboarding batch is checked against, computed
// from the base and head trees and their classification only.
type onboardingState struct {
	layout          Layout
	base, head      onboardingSide
	cls             *Classification
	changedPaths    []string
	baseTree        Tree
	headTree        Tree
	changeSetDigest string
	// landscape maps a CNCF slug to its repository URL.
	landscape map[string]string
	// recipeFiles are the recipe files of the batch's one project that the
	// gate found added or modified as plain files, when both admission locks
	// are on (onboarding_recipes.go). Nil is the allow-list without any.
	recipeFiles map[string]bool
}

func targetsDigest(targets map[string][]byte) (string, error) {
	type item struct {
		Digest string `json:"digest"`
		Name   string `json:"name"`
	}
	list := make([]item, 0, len(targets))
	for name, raw := range targets {
		list = append(list, item{Digest: CandidateDigest(raw), Name: name})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	return domainDigest(onboardingTargetsDomain, list)
}

// readOnboardingSide reads one tree with the base's loaders: every target
// file (strict JSON, then crdversions.LoadTargets), the table (strict JSON,
// then customresources.LoadTable), the registry the base's code compiles
// from the table, and the pack members.
func readOnboardingSide(ol OnboardingLayout, t Tree, p *loadedPack) (onboardingSide, error) {
	var s onboardingSide
	var err error
	if s.targets, err = treeTargets(t, ol.TargetsDir); err != nil {
		return s, err
	}
	fsys := fstest.MapFS{}
	for name, raw := range s.targets {
		if err := strictjson.Check(raw); err != nil {
			return s, fmt.Errorf("%s: %v", logSafe(name), err)
		}
		fsys[name] = &fstest.MapFile{Data: raw}
	}
	if s.loaded, err = crdversions.LoadTargets(fsys); err != nil {
		return s, fmt.Errorf("the CRD version targets do not load: %v", logSafe(err.Error()))
	}
	tr, err := readTableTree(t, ol.TablePath)
	if err != nil {
		return s, err
	}
	s.table, s.projects, s.reserved = tr.raw, tr.projects, tr.reserved
	if s.state.RegistryDigest, err = cncfcheck.TableRegistryDigest(s.table); err != nil {
		return s, fmt.Errorf("the registry does not compile from the custom-resource table: %v", err)
	}
	s.state.TableDigest = CandidateDigest(s.table)
	if s.state.TargetsDigest, err = targetsDigest(s.targets); err != nil {
		return s, err
	}
	if p == nil || !p.Present {
		return s, errors.New("the pack file is missing")
	}
	for _, m := range []struct {
		name string
		dst  *string
	}{{"revision", &s.revision}, {"registryDigest", &s.registryDigest}} {
		raw, ok := p.Members[m.name]
		if !ok || json.Unmarshal(raw, m.dst) != nil {
			return s, fmt.Errorf("the pack has no string member %s", m.name)
		}
	}
	s.state.PackRevision = s.revision
	return s, nil
}

// onboardingChangeSet is the change as the change-set digest binds it: the
// gate's classification and every changed path.
type onboardingChangeSet struct {
	Changes       []changeSetItem `json:"changes"`
	ChainsChanged []string        `json:"chainsChanged"`
	Paths         []string        `json:"paths"`
	Paused        bool            `json:"paused"`
}

// newOnboardingState reads both trees. An error means the change cannot be
// read as an onboarding change at all.
func newOnboardingState(layout Layout, base, head Tree, cls *Classification, changedPaths []string) (*onboardingState, error) {
	ol := layout.Onboarding
	st := &onboardingState{layout: layout, cls: cls, changedPaths: changedPaths, baseTree: base, headTree: head, landscape: map[string]string{}}
	var err error
	if st.base, err = readOnboardingSide(ol, base, cls.base[ol.Pack]); err != nil {
		return nil, fmt.Errorf("base: %w", err)
	}
	if st.head, err = readOnboardingSide(ol, head, cls.head[ol.Pack]); err != nil {
		return nil, fmt.Errorf("head: %w", err)
	}
	if g, err := readUndoGuard(base, ol.GuardPath); err == nil {
		st.base.guard = &g
	}
	raw, err := base.Read(ol.LandscapePath, MaxFileBytes)
	if err != nil {
		return nil, err
	}
	var landscape struct {
		Projects []struct {
			Slug          string `json:"slug"`
			RepositoryURL string `json:"repositoryURL"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(raw, &landscape); err != nil {
		return nil, fmt.Errorf("the landscape does not decode: %v", err)
	}
	for _, p := range landscape.Projects {
		st.landscape[p.Slug] = p.RepositoryURL
	}
	set := onboardingChangeSet{Changes: []changeSetItem{}, ChainsChanged: append([]string{}, cls.ChainsChanged...), Paths: []string{}, Paused: cls.Paused}
	for _, c := range cls.Changes {
		b, h := c.canonicalSides()
		set.Changes = append(set.Changes, changeSetItem{Pack: c.Pack, Section: c.Section, Member: c.Member, ID: c.RuleID, Class: c.Class, Kinds: c.Kinds, Basis: c.Basis, Project: c.Project, Base: canonicalDigest(b), Head: canonicalDigest(h)})
	}
	for _, p := range changedPaths {
		// The batch file itself is not part of what it signs.
		if !strings.HasPrefix(p, ol.Dir+"/") {
			set.Paths = append(set.Paths, p)
		}
	}
	if st.changeSetDigest, err = domainDigest(onboardingChangeDomain, set); err != nil {
		return nil, err
	}
	return st, nil
}

// docs are the generated documentation tables an onboarding change moves,
// by repository path, as the base's code renders them from the head.
func (st *onboardingState) docs() map[string]string {
	dir := st.layout.Onboarding.DocsDir
	if dir == "" {
		return nil
	}
	return map[string]string{
		dir + "/" + docstables.CRDTargetsPath:      docstables.CRDTargets(st.head.loaded),
		dir + "/" + docstables.CustomResourcesPath: docstables.CustomResources(st.head.projects, st.head.reserved),
	}
}

func targetPath(ol OnboardingLayout, slug string) string {
	return ol.TargetsDir + "/" + crdversions.TargetFileName(slug)
}

// allowedPaths are the only paths an onboarding change may touch.
func (st *onboardingState) allowedPaths(rec OnboardingRecord, batchPath string) map[string]bool {
	ol := st.layout.Onboarding
	allowed := map[string]bool{batchPath: true, ol.TablePath: true}
	for _, spec := range st.layout.Packs {
		if spec.Name == ol.Pack {
			allowed[spec.Path], allowed[spec.AttestationPath] = true, true
		}
	}
	for _, g := range st.layout.Generated {
		allowed[g.JSONPath], allowed[g.MarkdownPath] = true, true
	}
	for _, p := range rec.Projects {
		allowed[targetPath(ol, p.Slug)] = true
	}
	for rel := range st.docs() {
		allowed[rel] = true
	}
	for rel := range st.layout.admittedBlocks(st.baseTree, st.headTree, true) {
		allowed[rel] = true
	}
	// The additions file and its <slug>.tags files (see batchAllowedPaths).
	for rel := range additionsAllowedPaths(st.headTree) {
		allowed[rel] = true
	}
	// The batch's one project's recipe files (both admission locks on).
	for rel := range st.recipeAllowedPaths(rec) {
		allowed[rel] = true
	}
	return allowed
}

// countsProblem says why the head's coverage counts file is not admitted, or
// "": it must be a plain, non-executable file holding exactly the bytes the
// base's code computes from the head's data. Every error refuses.
func (st *onboardingState) countsProblem() string {
	ol := st.layout.Onboarding
	if st.headTree.executable(ol.CountsPath) {
		return ol.CountsPath + " has an executable bit"
	}
	have, err := st.headTree.Read(ol.CountsPath, MaxFileBytes)
	if err != nil {
		return fmt.Sprintf("%s cannot be read from the head: %v", ol.CountsPath, logSafe(err.Error()))
	}
	want, err := countsOfTree(st.headTree, ol.TablePath)
	if err != nil {
		return fmt.Sprintf("%s cannot be regenerated from the head: %v", ol.CountsPath, logSafe(err.Error()))
	}
	if !bytes.Equal(have, want) {
		return ol.CountsPath + " differs from its regeneration from the head"
	}
	return ""
}

// groupListing is one project's listing of an API group in the head table.
type groupListing struct {
	slug  string
	kinds []string
}

// newRowGroups are the groups, by name, that a new project of the batch lists
// with kinds in the head table: the groups the batch may share.
func newRowGroups(rec OnboardingRecord, headRows map[string]customresources.Project) map[string]bool {
	out := map[string]bool{}
	for _, p := range rec.Projects {
		row, ok := headRows[p.Slug]
		if p.Kind != OnboardingKindNew || !ok {
			continue
		}
		for _, g := range row.Groups {
			if len(g.Kinds) > 0 {
				out[g.Name] = true
			}
		}
	}
	return out
}

// kindsChange is one listing an amendment gives kinds.
type kindsChange struct {
	Slug, Group string
	Kinds       []string
}

// kindsAmendment reports whether the head row of an existing project is its
// base row with kinds added to whole listings of groups the batch shares
// (the groups of sharing), and nothing else. The kinds only narrow what the
// listing attributes: an object of a kind no project lists is attributed to
// none and keeps every set incomplete.
func kindsAmendment(base, head customresources.Project, sharing map[string]bool) ([]kindsChange, bool) {
	if len(base.Groups) != len(head.Groups) {
		return nil, false
	}
	rest := head
	rest.Groups = make([]customresources.Group, len(head.Groups))
	var changes []kindsChange
	for i, g := range head.Groups {
		rest.Groups[i] = g
		b := base.Groups[i]
		if !reflect.DeepEqual(b.Kinds, g.Kinds) {
			if b.Kinds != nil || len(g.Kinds) == 0 || !sharing[g.Name] {
				return nil, false
			}
			changes = append(changes, kindsChange{Slug: head.Slug, Group: g.Name, Kinds: g.Kinds})
		}
		rest.Groups[i].Kinds = b.Kinds
	}
	return changes, len(changes) > 0 && reflect.DeepEqual(base, rest)
}

// amendments are the kinds the batch adds to existing rows, ordered by slug
// and group. check refuses every other change of an existing row.
func (st *onboardingState) amendments(rec OnboardingRecord) []kindsChange {
	baseRows, headRows := projectsBySlug(st.base.projects), projectsBySlug(st.head.projects)
	sharing := newRowGroups(rec, headRows)
	var out []kindsChange
	for _, p := range st.head.projects {
		b, ok := baseRows[p.Slug]
		if !ok || reflect.DeepEqual(b, p) {
			continue
		}
		if changes, ok := kindsAmendment(b, p, sharing); ok {
			out = append(out, changes...)
		}
	}
	return out
}

func projectsBySlug(list []customresources.Project) map[string]customresources.Project {
	out := map[string]customresources.Project{}
	for _, p := range list {
		out[p.Slug] = p
	}
	return out
}

// check runs O2 to O5 for rec: what the change touches, what the batch
// says about the two states, what the base's loaders read from the head and
// what the base's code registers. It returns every problem found.
func (st *onboardingState) check(rec OnboardingRecord, batchPath string) []string {
	ol := st.layout.Onboarding
	var problems []string
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	// O2: the path allow-list over the whole change.
	allowed := st.allowedPaths(rec, batchPath)
	var outside []string
	// The counts file is admitted by its bytes only, judged below once every
	// other check holds.
	countsChanged := false
	for _, p := range st.changedPaths {
		if ol.CountsPath != "" && p == ol.CountsPath {
			countsChanged = true
			continue
		}
		if !allowed[p] {
			outside = append(outside, logSafe(p))
		}
	}
	if len(outside) > 0 {
		bad("O2: an onboarding change may change only the batch file, the listed projects' target files, the custom-resource table, the %s pack file, its corpus attestation, the generated support inventory and the regenerated README coverage block, CNCF source preview counts and coverage counts file; it also changes %d other files%s", ol.Pack, len(outside), listDetail(outside))
	}
	// O2: the classification holds, with a new project, the pack's
	// registryDigest; nothing else. The pack's revision never changes: it is
	// a release step, not part of a data change.
	newProjects := 0
	for _, p := range rec.Projects {
		if p.Kind == OnboardingKindNew {
			newProjects++
		}
	}
	wantMembers := map[string]bool{}
	if newProjects > 0 {
		wantMembers["registryDigest"] = true
	}
	seenMembers := map[string]bool{}
	for _, c := range st.cls.Changes {
		if c.Pack == ol.Pack && c.Member != "" && wantMembers[c.Member] && !seenMembers[c.Member] {
			seenMembers[c.Member] = true
			continue
		}
		what := "rule " + logSafe(c.RuleID)
		switch {
		case c.Member != "":
			what = "member " + logSafe(c.Member)
		case c.Section != "":
			what = c.Section + " record " + logSafe(c.RuleID)
		}
		bad("O2: an onboarding change may not change %s of the %s pack", what, c.Pack)
	}
	for m := range wantMembers {
		if !seenMembers[m] {
			bad("O2: the %s pack member %s does not change", ol.Pack, m)
		}
	}
	if len(st.cls.ChainsChanged) > 0 {
		bad("O2: an onboarding change may not change a reattestation statement chain")
	}

	// O2: the generated documentation tables are the base's rendering of
	// the head's targets and table.
	for rel, want := range st.docs() {
		have, err := st.headTree.ReadOptional(rel, MaxFileBytes)
		if err != nil || string(have) != want {
			bad("O2: %s differs from its regeneration from the head's targets and table", rel)
		}
	}

	// O3: the two states.
	if rec.Base != st.base.state {
		bad("O3: the base state differs from the one the batch was signed for")
	}
	if rec.Head != st.head.state {
		bad("O3: the head state differs from the one the batch was signed for")
	}
	if st.base.state.RegistryDigest != st.base.registryDigest {
		bad("O3: the base pack's registryDigest is not the registry the base's code compiles from the base table")
	}
	if st.head.state.RegistryDigest != st.head.registryDigest {
		bad("O3: the head pack's registryDigest is not the registry the base's code compiles from the head table")
	}
	if st.head.revision != st.base.revision || rec.Head.PackRevision != rec.Base.PackRevision {
		bad("O3: the pack revision may not change in an onboarding change; it moves in a release step of its own")
	}

	// O4 and O5, per project.
	baseRows, headRows := projectsBySlug(st.base.projects), projectsBySlug(st.head.projects)
	listed := map[string]OnboardingProject{}
	for _, p := range rec.Projects {
		listed[p.Slug] = p
	}
	for _, msg := range reservedChanges(rec, st.base.reserved, st.head.reserved, baseRows, headRows) {
		bad("%s", msg)
	}
	sharing := newRowGroups(rec, headRows)
	for slug, b := range baseRows {
		h, ok := headRows[slug]
		switch {
		case !ok:
			bad("O2: the table row of %s is removed", logSafe(slug))
		case !reflect.DeepEqual(b, h):
			if _, ok := kindsAmendment(b, h, sharing); !ok {
				bad("O2: the table row of %s changes; an onboarding batch only adds rows, and amends a row only by adding kinds to a whole listing of a group a new project of the batch shares", logSafe(slug))
			}
		}
	}
	for slug := range headRows {
		if _, inBase := baseRows[slug]; !inBase {
			if p, ok := listed[slug]; !ok || p.Kind != OnboardingKindNew {
				bad("O2: the table adds a row for %s, which the batch does not list as a new project", logSafe(slug))
			}
		}
	}
	for _, msg := range catalogSplitProblems(rec, st.base.projects, st.head.projects) {
		bad("%s", msg)
	}
	for name := range st.base.targets {
		if _, ok := st.head.targets[name]; !ok {
			bad("O2: the target file %s is removed", logSafe(name))
		}
	}
	for name, raw := range st.head.targets {
		slug := strings.TrimSuffix(strings.TrimPrefix(name, "target-"), ".json")
		if b, ok := st.base.targets[name]; ok && bytes.Equal(b, raw) {
			continue
		}
		if _, ok := listed[slug]; !ok {
			bad("O2: the target file %s changes for a project the batch does not list", logSafe(name))
		}
	}
	factOwners := map[string][]string{}
	for _, p := range st.head.projects {
		factOwners[p.FactProject] = append(factOwners[p.FactProject], p.Slug)
	}
	for fp, owners := range factOwners {
		if len(owners) > 1 {
			bad("O4: the fact project %s is used by %s", logSafe(fp), logSafe(strings.Join(owners, ", ")))
		}
	}
	groupOwners := map[string][]groupListing{}
	for _, p := range st.head.projects {
		for _, g := range p.Groups {
			groupOwners[g.Name] = append(groupOwners[g.Name], groupListing{slug: p.Slug, kinds: g.Kinds})
		}
	}
	baseDefs := map[string]constraintengine.FactDefinition{}
	for _, d := range cncfcheck.TableDefinitions(st.base.projects) {
		baseDefs[d.ID] = d
	}
	headDefs := map[string]constraintengine.FactDefinition{}
	for _, d := range cncfcheck.TableDefinitions(st.head.projects) {
		headDefs[d.ID] = d
	}
	added := map[string]constraintengine.FactDefinition{}
	for id, h := range headDefs {
		b, ok := baseDefs[id]
		switch {
		case !ok:
			added[id] = h
		case !reflect.DeepEqual(b, h):
			bad("O5: the fact %s is redefined", logSafe(id))
		}
	}
	for id := range baseDefs {
		if _, ok := headDefs[id]; !ok {
			bad("O5: the fact %s is no longer registered", logSafe(id))
		}
	}
	wantAdded := map[string]bool{}
	for _, p := range rec.Projects {
		// The claims counts are the proposal's own. They are required here,
		// of a batch under decision, and not in validate: batches already
		// merged without a confirmed claim must keep loading as history.
		if p.Proof.Claims.Confirmed < 1 {
			bad("O4: %s: the proposal reports no confirmed claim", logSafe(p.Slug))
		}
		if n := p.Proof.Claims.Refuted; n != 0 {
			bad("O4: %s: the proposal reports %d refuted claims; a batch admits a project with none", logSafe(p.Slug), n)
		}
		problems = append(problems, st.checkProject(p, baseRows, headRows, groupOwners)...)
		if p.Kind == OnboardingKindNew {
			if row, ok := headRows[p.Slug]; ok {
				wantAdded[row.FactID()] = true
				if d, ok := added[row.FactID()]; !ok || d.Type != constraintengine.FactSet || d.Component != row.Component || len(d.EnumTokens) != 0 {
					bad("O5: %s: the registry does not gain exactly its custom-resource version set", logSafe(p.Slug))
				}
			}
		}
	}
	for id := range added {
		if !wantAdded[id] {
			bad("O5: the head registers the fact %s, which is not the custom-resource version set of a new project of the batch", logSafe(id))
		}
	}
	if countsChanged && len(problems) == 0 {
		if why := st.countsProblem(); why != "" {
			bad("O2: %s", why)
		}
	}
	sort.Strings(problems)
	return problems
}

// checkProject runs O3 (artifacts) and O4 (what the base's loaders read)
// for one project.
func (st *onboardingState) checkProject(p OnboardingProject, baseRows, headRows map[string]customresources.Project, groupOwners map[string][]groupListing) []string {
	ol := st.layout.Onboarding
	var problems []string
	bad := func(format string, args ...any) {
		problems = append(problems, logSafe(p.Slug)+": "+fmt.Sprintf(format, args...))
	}
	name := crdversions.TargetFileName(p.Slug)
	headRaw, inHead := st.head.targets[name]
	baseRaw, inBase := st.base.targets[name]
	if !inHead {
		bad("O4: the head has no target file %s", name)
		return problems
	}
	if len(p.Artifacts) != 1 || p.Artifacts[0].Path != targetPath(ol, p.Slug) {
		bad("O3: the artifacts must be exactly the target file %s", targetPath(ol, p.Slug))
	} else if p.Artifacts[0].Digest != CandidateDigest(headRaw) {
		bad("O3: the target file differs from the one the batch was signed for")
	}
	head, err := crdversions.LoadTarget(name, headRaw)
	if err != nil {
		bad("O4: %v", logSafe(err.Error()))
		return problems
	}
	row, hasRow := headRows[p.Slug]
	if !hasRow {
		bad("O4: the custom-resource table has no row for the project")
		return problems
	}
	var groups []string
	for _, g := range row.Groups {
		groups = append(groups, g.Name)
	}
	if !reflect.DeepEqual(groups, p.Groups) {
		bad("O4: the groups differ from the table row's")
	}
	if len(p.Facts) != 1 || p.Facts[0] != row.FactID() {
		bad("O5: the facts must be exactly %s", row.FactID())
	}
	if head.Catalog != string(row.Catalog) {
		bad("O4: the target and the table row name different catalogs")
	}
	if p.Catalog != string(row.Catalog) {
		bad("O4: the batch names another catalog than the table row's")
	}
	// Defence in depth: targets.go and customresources.go already force the
	// target and the row to agree, so this is not expected to fire.
	if head.FactProject != row.FactProject || head.Component != row.Component {
		bad("O4: the target and the table row name different facts or components")
	}
	switch p.Kind {
	case OnboardingKindNew:
		if inBase {
			bad("O4: kind new, but the base already holds the target file")
		}
		if _, ok := baseRows[p.Slug]; ok {
			bad("O4: kind new, but the base table already holds the project")
		}
		_, inLandscape := st.landscape[p.Slug]
		switch row.Catalog {
		case customresources.CatalogCommunity:
			// A community project is outside the landscape: its identity is
			// the table row's upstream record, which the target must name.
			if inLandscape {
				bad("O4: a community catalog project may not be in the CNCF landscape catalog")
			}
			if row.Upstream.Repository == "" || "https://"+head.Repo != row.Upstream.Repository {
				bad("O4: the target repository %s is not the table row's upstream repository", logSafe(head.Repo))
			}
		default:
			if !inLandscape {
				bad("O4: the project is not in the CNCF landscape catalog")
			}
		}
		if head.Attest {
			bad("O4: a new target may not attest; attestation is turned on by a later batch for a project of the base")
		}
		if head.Remote != nil || len(head.Channels) > 0 || head.DeclaredChannel != "" {
			bad("O4: a remote source or install channels are reviewed per project, never in an onboarding batch")
		}
		if len(head.Exclude) > 0 {
			// An exclusion does nothing while the target does not attest and
			// everything once it does: it is reviewed per project, never
			// admitted blind by an onboarding batch.
			bad("O4: a new target may not exclude files from the full-tree scan (%d exclusions); exclusions are reviewed per project", len(head.Exclude))
		}
		if repo := st.landscape[p.Slug]; row.Catalog != customresources.CatalogCommunity && !sameLandscapeRepo(repo, head.Repo) {
			bad("O4: the target repository %s is not the landscape repository %s", logSafe(head.Repo), logSafe(repo))
		}
		for _, g := range row.Groups {
			// Defence in depth: the table does not load with such a group
			// unless a reviewed ownership record lists it.
			// A reserved-namespace group is listed whole only when the head's
			// reserved list carries the record for exactly this slug and
			// repository (the record itself is checked by reservedChanges).
			// The compiled-in list is not consulted: a record the batch adds
			// is not in it. Every other Kubernetes group is refused.
			if customresources.ReservedNamespace(g.Name) {
				if g.Kinds != nil || !headOwnsReserved(st.head.reserved, g.Name, p.Slug, rowRepository(row)) {
					bad("O4: the group %s is reserved, and the head's reserved list has no record of it for this project and its repository", logSafe(g.Name))
				}
			} else if customresources.KubernetesGroup(g.Name) {
				bad("O4: the group %s is a Kubernetes group; a Kubernetes group is never listed", logSafe(g.Name))
			}
			// A shared group is allowed when every listing of it, the new
			// row's own included, names kinds. The head table has loaded, so
			// the kind sets are disjoint (Validate).
			if owners := groupOwners[g.Name]; len(owners) != 1 {
				var slugs, whole []string
				for _, l := range owners {
					slugs = append(slugs, l.slug)
					if len(l.kinds) == 0 {
						whole = append(whole, l.slug)
					}
				}
				if len(whole) > 0 {
					bad("O4: the group %s is shared with %s, and the listing of %s names no kinds; a shared group is listed with disjoint kinds by every project", logSafe(g.Name), logSafe(strings.Join(slugs, ", ")), logSafe(strings.Join(whole, ", ")))
				}
			}
		}
	case OnboardingKindAttest:
		if !inBase {
			bad("O4: kind attest, but the base holds no target file for the project")
			return problems
		}
		base, err := crdversions.LoadTarget(name, baseRaw)
		if err != nil {
			bad("O4: the base target does not load: %v", logSafe(err.Error()))
			return problems
		}
		if len(head.Exclude) > 0 || head.Remote != nil || len(head.Channels) > 0 || head.DeclaredChannel != "" {
			bad("O4: a target with scan exclusions, a remote source or install channels is never turned on for attestation by a batch (%d exclusions)", len(head.Exclude))
		}
		if base.Attest || !head.Attest {
			bad("O4: kind attest turns attestation on: the base target must not attest and the head target must")
		}
		if why := onlyAttestChanged(baseRaw, headRaw); why != "" {
			bad("O4: %s", why)
		}
		if b, ok := baseRows[p.Slug]; !ok || !reflect.DeepEqual(b, row) {
			bad("O4: kind attest leaves the project's table row unchanged")
		}
		if p.Proof.Claims.Refuted != 0 {
			bad("O4: attestation is turned on only for a project with no refuted claim (as the proposal reports it; the gate's own evidence is the attested dry-run pair)")
		}
	}
	return problems
}

// onlyAttestChanged says why the head target is not the base target with
// attest turned on, or "" when it is: both decode to the same document once
// the head's attest member is set back to false.
func onlyAttestChanged(baseRaw, headRaw []byte) string {
	var b, h map[string]any
	if json.Unmarshal(baseRaw, &b) != nil || json.Unmarshal(headRaw, &h) != nil {
		return "the target files do not decode"
	}
	ht, ok := h["target"].(map[string]any)
	if !ok {
		return "the head target file has no target"
	}
	if v, ok := ht["attest"].(bool); !ok || !v {
		return "the head target does not attest"
	}
	ht["attest"] = false
	if bt, ok := b["target"].(map[string]any); ok {
		if _, has := bt["attest"]; !has {
			delete(ht, "attest")
		}
	}
	if !reflect.DeepEqual(b, h) {
		return "kind attest may change only the target's attest member"
	}
	return ""
}

// sameLandscapeRepo reports whether the landscape's repository URL names the
// target's repository. A target repository is always lowercase (the target
// loader and extract.ParseRepo lower it, as GitHub owner and repository names
// are case-insensitive), while the landscape keeps the spelling of the
// project. The comparison therefore folds ASCII case only: both sides must be
// ASCII, the scheme and host must match exactly, and nothing else is
// loosened (no trailing slash, no other host, no Unicode folding).
func sameLandscapeRepo(landscapeURL, targetRepo string) bool {
	want := "https://" + targetRepo
	if landscapeURL == "" || targetRepo == "" || !isASCII(landscapeURL) || !isASCII(want) {
		return false
	}
	// Both sides are ASCII here, so EqualFold is an ASCII case fold.
	return strings.EqualFold(landscapeURL, want)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// catalogSplitProblems is the two-sided equality of the catalog split, held
// independently of the batch's per-project checks and of the README: the
// community rows of the head are exactly the base's community rows plus the
// batch's new projects of the community catalog, and the CNCF rows of the
// head are exactly the base's CNCF rows plus the batch's new projects of the
// CNCF catalog. A removed row, a flip in either direction (with or without
// adjusted provenance) and a row the batch does not list under its own
// catalog all break one equality; a base row also keeps its groups. The
// published community and CNCF counts are rendered from the head table, so
// this is what holds them to the signed batch.
func catalogSplitProblems(rec OnboardingRecord, base, head []customresources.Project) []string {
	var problems []string
	bad := func(format string, args ...any) {
		problems = append(problems, fmt.Sprintf("O2: catalog split: "+format, args...))
	}
	split := func(rows []customresources.Project) (community, cncf map[string]bool) {
		community, cncf = map[string]bool{}, map[string]bool{}
		for _, p := range rows {
			if p.Community() {
				community[p.Slug] = true
			} else {
				cncf[p.Slug] = true
			}
		}
		return community, cncf
	}
	baseCommunity, baseCNCF := split(base)
	headCommunity, headCNCF := split(head)
	wantCommunity, wantCNCF := map[string]bool{}, map[string]bool{}
	for slug := range baseCommunity {
		wantCommunity[slug] = true
	}
	for slug := range baseCNCF {
		wantCNCF[slug] = true
	}
	for _, p := range rec.Projects {
		if p.Kind != OnboardingKindNew {
			continue
		}
		switch p.Catalog {
		case string(customresources.CatalogCommunity):
			wantCommunity[p.Slug] = true
		case string(customresources.CatalogCNCF):
			wantCNCF[p.Slug] = true
		}
	}
	diff := func(name string, have, want map[string]bool) {
		for slug := range have {
			if !want[slug] {
				bad("the head table has %s as a %s row, which the base table and the batch's new %s projects do not give it", logSafe(slug), name, name)
			}
		}
		for slug := range want {
			if !have[slug] {
				bad("the head table lacks %s as a %s row, which the base table or the batch's new %s projects give it", logSafe(slug), name, name)
			}
		}
	}
	diff("community", headCommunity, wantCommunity)
	diff("cncf", headCNCF, wantCNCF)
	headRows := projectsBySlug(head)
	for _, b := range base {
		h, ok := headRows[b.Slug]
		if !ok {
			continue
		}
		if b.Catalog != h.Catalog {
			bad("the row of %s moves from the %s catalog to the %s catalog", logSafe(b.Slug), logSafe(string(b.Catalog)), logSafe(string(h.Catalog)))
		}
		var bg, hg []string
		for _, g := range b.Groups {
			bg = append(bg, g.Name)
		}
		for _, g := range h.Groups {
			hg = append(hg, g.Name)
		}
		if !reflect.DeepEqual(bg, hg) {
			bad("the row of %s changes its groups", logSafe(b.Slug))
		}
	}
	return problems
}

// rowRepository is the upstream repository a row's component names.
func rowRepository(row customresources.Project) string {
	return "https://github.com/" + strings.TrimPrefix(row.Component, "pkg:github/")
}

// headOwnsReserved reports whether the list carries exactly one record of
// the group, for that owner and repository.
func headOwnsReserved(records []customresources.ReservedGroup, group, owner, repository string) bool {
	n := 0
	for _, r := range records {
		if r.Name != group {
			continue
		}
		n++
		if r.Owner != owner || r.Repository != repository {
			return false
		}
	}
	return n == 1
}

// reservedChanges refuses every change of the reserved-group ownership list
// except the addition of records born together with their owner: each added
// record is owned by a project row the batch adds as new, names that row's
// repository, and the row lists the group whole. No record of the base
// changes or goes. The records are part of the table bytes, whose digest the
// owner's signature covers (the head state's tableDigest).
func reservedChanges(rec OnboardingRecord, base, head []customresources.ReservedGroup, baseRows, headRows map[string]customresources.Project) []string {
	var out []string
	headBy := map[string]customresources.ReservedGroup{}
	for _, r := range head {
		headBy[r.Name] = r
	}
	baseBy := map[string]bool{}
	for _, r := range base {
		baseBy[r.Name] = true
		h, ok := headBy[r.Name]
		switch {
		case !ok:
			out = append(out, "O4: the reserved group record of "+logSafe(r.Name)+" is removed")
		case h != r:
			out = append(out, "O4: the reserved group record of "+logSafe(r.Name)+" changes")
		}
	}
	newSlugs := map[string]bool{}
	for _, p := range rec.Projects {
		if p.Kind == OnboardingKindNew {
			newSlugs[p.Slug] = true
		}
	}
	for _, r := range head {
		if baseBy[r.Name] {
			continue
		}
		row, ok := headRows[r.Owner]
		if _, inBase := baseRows[r.Owner]; !ok || inBase || !newSlugs[r.Owner] {
			out = append(out, "O4: the reserved group record of "+logSafe(r.Name)+" is owned by "+logSafe(r.Owner)+", which is not a new project row of the batch; a record is added only together with its owner's new row")
			continue
		}
		if r.Repository != rowRepository(row) {
			out = append(out, "O4: the reserved group record of "+logSafe(r.Name)+" names a repository other than its owner row's")
		}
		whole := false
		for _, g := range row.Groups {
			if g.Name == r.Name && g.Kinds == nil {
				whole = true
			}
		}
		if !whole {
			out = append(out, "O4: the owner row of the reserved group record of "+logSafe(r.Name)+" does not list the group whole")
		}
	}
	return out
}
