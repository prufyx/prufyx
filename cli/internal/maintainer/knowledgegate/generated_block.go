// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing/fstest"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract/changelogentries"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// readmePath is the file whose coverage block is generated.
const readmePath = "README.md"

// PreviewPath is the document whose rule-count sentences are generated.
const PreviewPath = "cli/docs/CNCF-SOURCE-PREVIEW.md"

// GeneratedBlock is a region of a prose file, between two marker lines, that
// must equal a rendering of the change's own data. A file may hold more
// regions (More); the file then equals its prose with every region rendered.
// The prose outside the markers is never generated and never changes in an
// automatic change.
type GeneratedBlock struct {
	Path, Begin, End string
	// Render returns the text between the markers from the data of a tree.
	// ol names where the tree keeps the files the text is computed from
	// (the custom-resource table).
	Render func(t Tree, ol OnboardingLayout) (string, error)
	// More are further regions of the same file.
	More []BlockRegion
	// Sources are the repository files of the renderer of this block. A
	// change that moves one is checked by the head's own test (the base
	// gate renders with the base's code, which cannot know the new
	// renderer); it is never admitted as an automatic change.
	Sources []string
	// HeadTest names the test of the head that verifies the block.
	HeadTest string
}

// BlockRegion is one more generated region of a GeneratedBlock's file.
type BlockRegion struct {
	Begin, End string
	Render     func(t Tree, ol OnboardingLayout) (string, error)
}

// Want returns the file as it must read: the prose of the prose tree with
// every block rendered from the data tree.
func (g GeneratedBlock) Want(prose, data Tree, ol OnboardingLayout) ([]byte, error) {
	doc, err := prose.Read(g.Path, MaxFileBytes)
	if err != nil {
		return nil, err
	}
	regions := append([]BlockRegion{{Begin: g.Begin, End: g.End, Render: g.Render}}, g.More...)
	for _, r := range regions {
		block, err := r.Render(data, ol)
		if err != nil {
			return nil, err
		}
		if doc, err = coveragereport.SpliceBlock(doc, r.Begin, r.End, block); err != nil {
			return nil, err
		}
	}
	return doc, nil
}

// matches reports whether the head file is a regular file, without an
// executable bit in the base or the head, that equals the base's prose
// spliced with the block rendered from the head's data.
func (g GeneratedBlock) matches(base, head Tree, ol OnboardingLayout) bool {
	if head.executable(g.Path) || base.executable(g.Path) {
		return false
	}
	want, err := g.Want(base, head, ol)
	if err != nil {
		return false
	}
	have, err := head.Read(g.Path, MaxFileBytes)
	return err == nil && bytes.Equal(want, have)
}

// blockPath reports whether rel is the file of a generated block.
func (l Layout) blockPath(rel string) bool {
	for _, g := range l.GeneratedBlocks {
		if g.Path == rel {
			return true
		}
	}
	return false
}

// admittedBlocks returns the generated-block files that an automatic change
// (an auto-merge, a batch, an onboarding batch) may carry: the head file
// equals the base file with only its block regenerated from the head's data.
// A prose edit, a damaged or duplicated marker, a link or an executable bit
// makes the file not admitted.
//
// The block is rendered from the head's custom-resource table. Only an
// onboarding change may move that table (tableMayChange); for every other
// caller a head table that is unreadable or differs from the base's bytes
// admits nothing, so no other kind of change can carry a table edit and a
// README that matches it. Whether an onboarding change may move the table is
// not decided here: the onboarding checks (the signed batch, the row and
// catalog checks) judge it independently of this function.
func (l Layout) admittedBlocks(base, head Tree, tableMayChange bool) map[string]bool {
	out := map[string]bool{}
	if !tableMayChange && !l.tableUnchanged(base, head) {
		return out
	}
	for _, g := range l.GeneratedBlocks {
		if g.matches(base, head, l.Onboarding) {
			out[g.Path] = true
		}
	}
	return out
}

// tableUnchanged reports whether the custom-resource table is readable in
// both trees and has the same bytes in both.
func (l Layout) tableUnchanged(base, head Tree) bool {
	b, err := base.Read(l.Onboarding.TablePath, MaxFileBytes)
	if err != nil {
		return false
	}
	h, err := head.Read(l.Onboarding.TablePath, MaxFileBytes)
	return err == nil && bytes.Equal(b, h)
}

// sourceChanged returns the renderer source files of the block that the
// change moves.
func (g GeneratedBlock) sourceChanged(changed []string) []string {
	var out []string
	for _, p := range changed {
		if slices.Contains(g.Sources, p) {
			out = append(out, p)
		}
	}
	return out
}

// blockChecks checks, for every change, that each generated block of the
// head equals the rendering of the head's own data. When the change moves
// the renderer of a block, the gate (built from the base code) cannot judge
// the block; the check does not fail then and the head's test
// (TestCoverageBlockMatchesRepositoryREADME or its preview twin) verifies it.
func (r *Report) blockChecks(opts Options) {
	for _, g := range opts.Layout.GeneratedBlocks {
		name := "generated/" + g.Path
		if moved := g.sourceChanged(r.ChangedPaths); len(moved) > 0 {
			r.add(name, true, "renderer changed in this change; verified by the head's %s", g.HeadTest)
			continue
		}
		want, err := g.Want(opts.Head, opts.Head, opts.Layout.Onboarding)
		if err != nil {
			r.add(name, false, "cannot regenerate the block: %v", logSafe(err.Error()))
			continue
		}
		have, err := opts.Head.Read(g.Path, MaxFileBytes)
		ok := err == nil && bytes.Equal(want, have)
		r.add(name, ok, "the block of %s %s its regeneration", g.Path, map[bool]string{true: "matches", false: "differs from"}[ok])
	}
}

// coverageBlock renders the README coverage block from a tree's data: its
// CNCF rule pack, the pinned lines snapshot, the generated support
// inventory and the reviewed CRD version targets. Every input is read
// through the tree (no links, bounded sizes). The evaluation time is the
// snapshot's evaluation date (or the latest capture date of an addition) at
// 12:00:00Z, so nothing depends on the clock.
func coverageBlock(t Tree, ol OnboardingLayout) (string, error) {
	report, inventory, now, err := reportThrough(ol.memo, t, ol.TablePath)
	if err != nil {
		return "", err
	}
	return coveragereport.RenderREADMEBlock(report, inventory, now)
}

// crdBlock renders the README sentence about the CRD version targets from
// the same report.
func crdBlock(t Tree, ol OnboardingLayout) (string, error) {
	report, _, _, err := reportThrough(ol.memo, t, ol.TablePath)
	if err != nil {
		return "", err
	}
	return coveragereport.RenderCRDCatalogue(report)
}

// treeEvalClock is the evaluation clock of a tree, as coverageReportOf uses
// it: EvaluationClockFromPack over the tree's pinned snapshot, additions and
// both rule packs.
func treeEvalClock(t Tree) (time.Time, error) {
	linesRaw, err := t.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return time.Time{}, err
	}
	return evalClockWith(t, linesRaw)
}

// evalClockWith is treeEvalClock with linesRaw as the pinned snapshot.
func evalClockWith(t Tree, linesRaw []byte) (time.Time, error) {
	pack, err := t.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		return time.Time{}, err
	}
	community, err := t.Read(commRulesPath, MaxFileBytes)
	if err != nil {
		return time.Time{}, err
	}
	lines, err := coveragereport.ParseLines(linesRaw)
	if err != nil {
		return time.Time{}, err
	}
	additions, _, _, err := treeAdditions(t)
	if err != nil {
		return time.Time{}, fmt.Errorf("the additions file: %w", err)
	}
	return coveragereport.EvaluationClockFromPack(lines, additions, pack, community)
}

// coverageReportOf computes the report the README regions are rendered from,
// with the support inventory it is paired with and its evaluation time. The
// time is treeEvalClock, the one function the merge gate uses too.
//
// The community or CNCF split of every project is read from the tree's own
// custom-resource table at tablePath (readTableTree, the reader the
// onboarding checks use), never from the table embedded in the gate's binary,
// which is the base's and cannot know a row the change adds. A table that
// cannot be read is an error; there is no fallback.
func coverageReportOf(t Tree, tablePath string) (coveragereport.Report, []byte, time.Time, error) {
	return reportThrough(nil, t, tablePath)
}

// reportThrough is coverageReportOf within the Verify call that owns m.
func reportThrough(m *verifyMemo, t Tree, tablePath string) (coveragereport.Report, []byte, time.Time, error) {
	linesRaw, err := t.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		return coveragereport.Report{}, nil, time.Time{}, err
	}
	return m.report(readReportInputs(t, tablePath, linesRaw))
}

// coverageReportWith is coverageReportOf with linesRaw as the pinned snapshot:
// the producer of a re-pin computes with it what the gate would compute for a
// tree that carries that snapshot.
func coverageReportWith(t Tree, tablePath string, linesRaw []byte) (coveragereport.Report, []byte, time.Time, error) {
	return (*verifyMemo)(nil).report(readReportInputs(t, tablePath, linesRaw))
}

// reportInputs is everything a coverage report is computed from: the bytes
// read from one tree, and for each input the error of its read. compute takes
// nothing else, so it cannot read an input that is not here.
type reportInputs struct {
	lines, pack, inventory, community, additions, changelog []byte
	// targets are the CRD version target files, by name.
	targets map[string][]byte
	table   tableRead

	packErr, inventoryErr, communityErr, additionsErr, targetsErr, changelogErr, tableErr error
}

// readReportInputs reads the inputs of a report once. A failed read is kept
// and reported by compute, at the place that input is used.
func readReportInputs(t Tree, tablePath string, linesRaw []byte) *reportInputs {
	in := &reportInputs{lines: linesRaw}
	in.pack, in.packErr = t.Read(cncfRulesPath, MaxFileBytes)
	in.inventory, in.inventoryErr = t.Read(inventoryJSON, MaxFileBytes)
	in.community, in.communityErr = t.Read(commRulesPath, MaxFileBytes)
	// The additions file is optional: absent or empty is the empty set and the
	// clock is the pinned one. Present but unreadable or invalid fails.
	_, in.additions, _, in.additionsErr = treeAdditions(t)
	in.targets, in.targetsErr = treeTargets(t, defaultOnboardingLayout().TargetsDir)
	in.changelog, in.changelogErr = t.ReadOptional(changelogentries.TargetsPath, MaxFileBytes)
	in.table, in.tableErr = readTableTree(t, tablePath)
	return in
}

// compute computes the report and its evaluation time from the inputs alone.
func (in *reportInputs) compute() (coveragereport.Report, time.Time, error) {
	fail := func(err error) (coveragereport.Report, time.Time, error) {
		return coveragereport.Report{}, time.Time{}, err
	}
	for _, err := range []error{in.packErr, in.inventoryErr, in.communityErr} {
		if err != nil {
			return fail(err)
		}
	}
	if in.additionsErr != nil {
		return fail(fmt.Errorf("the additions file: %w", in.additionsErr))
	}
	lines, err := coveragereport.ParseLines(in.lines)
	if err != nil {
		return fail(err)
	}
	additions, err := coveragereport.ParseAdditions(in.additions)
	if err != nil {
		return fail(fmt.Errorf("the additions file: %w", err))
	}
	now, err := coveragereport.EvaluationClockFromPack(lines, additions, in.pack, in.community)
	if err != nil {
		return fail(err)
	}
	if in.targetsErr != nil {
		return fail(in.targetsErr)
	}
	crd, err := crdComponentsOf(in.targets)
	if err != nil {
		return fail(err)
	}
	changelog, err := changelogComponentsOf(in.changelog, in.changelogErr)
	if err != nil {
		return fail(err)
	}
	if in.tableErr != nil {
		return fail(in.tableErr)
	}
	report, err := coveragereport.Compute(coveragereport.Input{Pack: in.pack, Lines: in.lines, Additions: in.additions, Now: now, CRDVersionProjects: len(crd), CRDTargetComponents: crd, ChangelogTargetComponents: changelog, CommunityPack: in.community, V2: true, Catalog: coveragereport.NewCatalogSet(in.table.projects)})
	if err != nil {
		return fail(err)
	}
	return report, now, nil
}

// basisBlock and validityBlock render the README sentences about how the
// rules were established and when they stop being valid, from both packs.
func basisBlock(t Tree, _ OnboardingLayout) (string, error) {
	return claimsRegion(t, coveragereport.RenderBasisSentence)
}

func validityBlock(t Tree, _ OnboardingLayout) (string, error) {
	return claimsRegion(t, coveragereport.RenderValiditySentence)
}

func claimsRegion(t Tree, render func(packs ...[]byte) (string, error)) (string, error) {
	pack, err := t.Read(cncfRulesPath, MaxFileBytes)
	if err != nil {
		return "", err
	}
	community, err := t.Read(commRulesPath, MaxFileBytes)
	if err != nil {
		return "", err
	}
	return render(pack, community)
}

// previewIntro and previewPack render the two rule-count regions of the
// CNCF source preview from the tree's generated support inventory.
func previewIntro(t Tree, _ OnboardingLayout) (string, error) {
	return previewRegion(t, coveragereport.RenderPreviewIntro)
}

func previewPack(t Tree, _ OnboardingLayout) (string, error) {
	return previewRegion(t, coveragereport.RenderPreviewPack)
}

func previewRegion(t Tree, render func([]byte) (string, error)) (string, error) {
	inventory, err := t.Read(inventoryJSON, MaxFileBytes)
	if err != nil {
		return "", err
	}
	return render(inventory)
}

// crdComponentsOf maps the projects among the CRD version targets (the target
// files of a tree) to their target components, loaded as the onboarding gate
// loads them.
func crdComponentsOf(targets map[string][]byte) (map[string]string, error) {
	fsys := fstest.MapFS{}
	for name, raw := range targets {
		fsys[name] = &fstest.MapFile{Data: raw}
	}
	loaded, err := crdversions.LoadTargets(fsys)
	if err != nil {
		return nil, fmt.Errorf("the CRD version targets do not load: %v", logSafe(err.Error()))
	}
	out := map[string]string{}
	for _, tg := range loaded {
		coveragereport.SetTargetComponent(out, tg.Project, tg.Component)
	}
	return out, nil
}

// changelogProjectComponents maps every project with a reviewed changelog row
// of the tree (not of the binary: the rows a change adds count at once) to the
// pack component derived from the row's repository. A table that cannot be
// read or does not satisfy the schema is an error; there is no fallback. A
// tree without the file has no rows.
func changelogProjectComponents(t Tree) (map[string]string, error) {
	return changelogComponentsOf(t.ReadOptional(changelogentries.TargetsPath, MaxFileBytes))
}

// changelogComponentsOf is changelogProjectComponents of the table's bytes and
// the error of their read; nil bytes mean the tree has no table.
func changelogComponentsOf(raw []byte, err error) (map[string]string, error) {
	if err != nil {
		return nil, fmt.Errorf("the changelog targets: %w", err)
	}
	if raw == nil {
		// A tree without the table has no changelog row: no project is a
		// member and nothing is listed. That only ever claims less.
		return map[string]string{}, nil
	}
	rows, err := changelogentries.ParseTargets(raw)
	if err != nil {
		return nil, fmt.Errorf("the changelog targets do not load: %v", logSafe(err.Error()))
	}
	return changelogentries.ComponentsOf(rows), nil
}

// RegenerateBlocks rewrites the generated blocks of the tree rooted at root
// with the default layout, or only checks them when check is set. Only the
// files named in only are handled; none named means every block. It returns
// the paths that were stale (check) or rewritten.
func RegenerateBlocks(root string, check bool, only ...string) ([]string, error) {
	tree := Tree{Root: root}
	layout := DefaultLayout()
	var changed []string
	for _, g := range layout.GeneratedBlocks {
		if len(only) > 0 && !slices.Contains(only, g.Path) {
			continue
		}
		want, err := g.Want(tree, tree, layout.Onboarding)
		if err != nil {
			return changed, fmt.Errorf("%s: %w", g.Path, err)
		}
		have, err := tree.Read(g.Path, MaxFileBytes)
		if err != nil {
			return changed, err
		}
		if bytes.Equal(want, have) {
			continue
		}
		changed = append(changed, g.Path)
		if check {
			continue
		}
		// Read refused a link or a special file, so this is a regular file.
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(g.Path)), want, 0o644); err != nil {
			return changed, err
		}
	}
	return changed, nil
}
