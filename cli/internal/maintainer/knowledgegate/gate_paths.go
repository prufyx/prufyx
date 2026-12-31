// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Gate paths. The files that define the required checks (workflows, the
// merge-policy scripts, the code owners file, the gate code) are trust
// paths for the change itself: a queued run executes the workflow file of
// the proposed commit, so a change to them could rewrite its own checks.
// The gate that judges the change is built from the base, so it is the one
// place such a change can be stopped. A change of any of them is admitted
// only with an owner approval of subject gatePaths that binds the pull
// request ("pr-<number>") and the exact bytes of every gate file the change
// touches. The approval is signed with the same pinned owner key flow as a
// rule approval; the pinned key file is read from the base, so a change
// cannot bring its own key and a GitHub review is never a substitute.
const (
	// ApprovalSubjectGatePaths is the subject of the approval of a change to
	// gate files.
	ApprovalSubjectGatePaths = "gatePaths"
	// GatePathsPack is the pack name such an approval names; the approval
	// file is <approvals>/gate-paths/<candidate id>.json.
	GatePathsPack = "gate-paths"
	// GatePathsScope is the scope such an approval names.
	GatePathsScope = "gate-paths"
	// GatePathsSchema is the schema of the statement such an approval binds.
	GatePathsSchema = "prufyx.io/gate-paths-change/v1"
	checkGatePaths  = "gate-paths"
)

var gateCandidateRE = regexp.MustCompile(`^pr-[1-9][0-9]{0,8}$`)

// defaultGatePaths is the default list: an entry ending in "/" is a prefix,
// any other an exact file.
func defaultGatePaths() []string {
	return []string{
		".github/workflows/",
		".github/CODEOWNERS",
		".github/actions/",
		"action.yml",
		"action.yaml",
		// Every script a workflow calls, and any added later.
		"scripts/",
		// The queue builds the head tree: a dependency, toolchain or vendored
		// source edit changes what runs.
		"cli/go.mod",
		"cli/go.sum",
		"cli/vendor/",
		"go.mod",
		"go.sum",
		"go.work",
		"go.work.sum",
		"cli/internal/maintainer/knowledgegate/",
		"cli/internal/maintainer/mergepolicy/",
		"cli/internal/maintainer/releasedocs/",
		// The signing bot: its code, its command and its root-side tools.
		"cli/internal/maintainer/botsigner/",
		"cli/cmd/prufyx-bot-signer/",
		"tools/bot-signer/",
		// The renderers behind the blocks and counts the gates compare.
		// Their tests, testdata/ and data/ are left out on purpose: a data
		// change is judged by the gate itself. A new code file there must be
		// listed (TestRendererCodeFilesAreGatePaths).
		"cli/internal/maintainer/releasenotes/block.go",
		"cli/internal/maintainer/releasenotes/counts.go",
		"cli/internal/maintainer/releasenotes/diff.go",
		"cli/internal/maintainer/releasenotes/prs.go",
		"cli/internal/maintainer/releasenotes/report.go",
		"cli/internal/maintainer/releasenotes/snapshot.go",
		"cli/internal/maintainer/releasenotes/tree.go",
		"cli/internal/maintainer/coveragereport/additions.go",
		"cli/internal/maintainer/coveragereport/baseline.go",
		"cli/internal/maintainer/coveragereport/catalog.go",
		"cli/internal/maintainer/coveragereport/changelog.go",
		"cli/internal/maintainer/coveragereport/claims.go",
		"cli/internal/maintainer/coveragereport/complete.go",
		"cli/internal/maintainer/coveragereport/declared.go",
		"cli/internal/maintainer/coveragereport/families.go",
		"cli/internal/maintainer/coveragereport/forms.go",
		"cli/internal/maintainer/coveragereport/lines.go",
		"cli/internal/maintainer/coveragereport/preview.go",
		"cli/internal/maintainer/coveragereport/readme.go",
		"cli/internal/maintainer/coveragereport/render.go",
		"cli/internal/maintainer/coveragereport/report.go",
		"cli/internal/maintainer/coveragereport/v2.go",
		// The repository authority names the repository a project's release list
		// is read from: a data file, but the trust anchor of the pinned lines.
		// Every replacement or removal of a row is owner-signed; a bot approval
		// covers only an append of rows (botAuthorityRowsRule).
		RepositoryAuthorityPath,
		"cli/internal/maintainer/verifyprworkflow/",
		"cli/internal/maintainer/targetdraft/classify.go",
		"cli/cmd/prufyx-maintainer/gate.go",
		"cli/cmd/prufyx-maintainer/release_docs.go",
		// The CNCF sub-project overlay: its data, its loader, the network
		// tool that re-checks its citations, and the classifier rule that
		// keeps a factory export from writing it. Every change is signed.
		"cli/internal/cncfcheck/data/cncf-subprojects.json",
		"cli/internal/cncfcheck/subprojects.go",
		"cli/internal/cncfcheck/subprojects_test.go",
		"cli/cmd/prufyx-maintainer/subprojects_test.go",
		"cli/cmd/prufyx-maintainer/subprojects.go",
		"cli/internal/maintainer/knowledgepacket/classify.go",
		"cli/internal/maintainer/knowledgepacket/classify_overlay_test.go",
		// Embedded data that decides a verdict and that no automation
		// writes. What the automation does write is counted row by row
		// (verdict_data.go).
		"cli/internal/certmanagervalues/source-contract-v1-latest.json",
		"cli/internal/certmanagervalues/source-contract-v1.json",
		"cli/internal/chartidentity/data/chart-app-versions.json",
		"cli/internal/cloudeventsstructuredjson/data/capability.json",
		"cli/internal/cloudeventsstructuredjson/data/profile.json",
		"cli/internal/cncfcheck/data/landscape-components.json",
		"cli/internal/cncfcheck/data/landscape-projects.json",
		"cli/internal/cncfcheck/data/priority-portfolio.json",
		"cli/internal/cncfprepare/cloudcustodian_latest_source_contract.json",
		"cli/internal/cncfprepare/opencost_latest_source_contract.json",
		"cli/internal/extract/helmvalues/targets.json",
		"cli/internal/extract/supersedefixture/reviewed-kubernetes-entries.json",
		"cli/internal/imageidentity/data/image-sources.json",
		"cli/internal/knowledgepin/root.json",
		// What the collector reads from a cluster.
		"cli/internal/localcollector/assets/component-configuration-adapters-v3.json",
		"cli/internal/localcollector/assets/component-configuration-adapters.json",
		"cli/internal/projectcheck/data/projects.json",
		"cli/internal/prometheusmode/expected-vectors-v1.json",
		"cli/internal/prometheusmode/source-contract-v1.json",
		"cli/internal/scanlisted/data/readme-projects.json",
		"cli/internal/scanrun/data/kubernetes-removed.json",
		"cli/internal/spiffex509svid/data/capability.json",
		"cli/internal/spiffex509svid/data/profile.json",
		"cli/internal/tikvgcpv2/data/capability.json",
		"cli/internal/tikvgcpv2/data/profile.json",
		// The loader of the extra components of a catalog project (they grant
		// published scope and coverage).
		"cli/internal/cncfcheck/components.go",
		// Shipped data the commands report from (the removed Kubernetes APIs
		// and features, the configuration adapters) and the pinned knowledge
		// root with its loader. Every change is owner-signed.
		"cli/internal/localcollector/assets/component-configuration-adapters-v3.json",
		"cli/internal/scanrun/data/kubernetes-removed.json",
		"cli/internal/localcollector/assets/component-configuration-adapters.json",
		"cli/internal/knowledgepin/root.json",
		"cli/internal/knowledgepin/pin.go",
		// The landscape catalog: the bot tier takes a project's repository,
		// and so the owner its group must name, from it.
		"cli/internal/cncfcheck/data/landscape-projects.json",
	}
}

// gatePath reports whether rel is a gate file.
func (l Layout) gatePath(rel string) bool {
	// Module and action files of any directory (the repository holds more
	// than one module), whatever the list says.
	switch path.Base(rel) {
	case "go.mod", "go.sum", "go.work", "go.work.sum", "action.yml", "action.yaml":
		return true
	}
	// The code the gate is built from, whatever the list says (gate_build.go).
	if gateBuildFile(rel) {
		return true
	}
	for _, p := range l.GatePaths {
		if strings.HasSuffix(p, "/") && strings.HasPrefix(rel, p) || rel == p {
			return true
		}
	}
	return false
}

func (l Layout) guardPath() string {
	if l.Onboarding.GuardPath != "" {
		return l.Onboarding.GuardPath
	}
	// A layout that names no file does not switch the rule off.
	return defaultOnboardingLayout().GuardPath
}

// guardTakesProject reports whether rel is guard.json and a project entry of
// the base is not in the head exactly: such an entry keeps the bot tier from
// adding a removed project again, so taking one away or rewriting one is a
// gate change. A side that cannot be read counts as taking one.
func (l Layout) guardTakesProject(base, head Tree, rel string) bool {
	if rel != l.guardPath() {
		return false
	}
	b, err := readUndoGuard(base, rel)
	if err != nil {
		return true
	}
	h, err := readUndoGuard(head, rel)
	if err != nil {
		return true
	}
	left := map[undoGuardRemoval]int{}
	for _, r := range h.Removals {
		left[r]++
	}
	for _, r := range b.Removals {
		if r.Kind != "project" {
			continue
		}
		if left[r] == 0 {
			return true
		}
		left[r]--
	}
	return false
}

// guardUnreadable refuses a change that leaves guard.json deleted or
// unreadable: no approval admits it.
func (l Layout) guardUnreadable(head Tree, rel string) error {
	if rel != l.guardPath() {
		return nil
	}
	if _, err := readUndoGuard(head, rel); err != nil {
		return fmt.Errorf("no readable guard.json in the change: %s", logSafe(err.Error()))
	}
	return nil
}

// GatePathsChange is the statement an approval of subject gatePaths binds
// (its canonical JSON is the candidate).
type GatePathsChange struct {
	Schema      string          `json:"schema"`
	CandidateID string          `json:"candidateId"`
	Files       []GatePathsFile `json:"files"`
}

// GatePathsFile is one gate file the change touches, with the digest of its
// bytes in the head ("absent" when the change deletes it).
type GatePathsFile struct {
	Path   string `json:"path"`
	Digest string `json:"digest"`
}

func gatePathsStatement(layout Layout, base, head Tree, candidateID string) (GatePathsChange, []byte, error) {
	if !gateCandidateRE.MatchString(candidateID) {
		return GatePathsChange{}, nil, errors.New("the candidate id is not pr-<number>")
	}
	changed, err := ChangedPaths(base, head)
	if err != nil {
		return GatePathsChange{}, nil, err
	}
	return gatePathsStatementOf(layout, base, head, candidateID, changed)
}

func gatePathsStatementOf(layout Layout, base, head Tree, candidateID string, changed []string) (GatePathsChange, []byte, error) {
	st := GatePathsChange{Schema: GatePathsSchema, CandidateID: candidateID, Files: []GatePathsFile{}}
	for _, p := range changed {
		if !layout.gateChange(base, head, p) {
			continue
		}
		if err := layout.guardUnreadable(head, p); err != nil {
			return GatePathsChange{}, nil, err
		}
		raw, err := head.ReadOptional(p, MaxFileBytes)
		if err != nil {
			return GatePathsChange{}, nil, fmt.Errorf("%s: %v", logSafe(p), err)
		}
		d := "absent"
		if raw != nil {
			d = CandidateDigest(raw)
		}
		st.Files = append(st.Files, GatePathsFile{Path: p, Digest: d})
	}
	if len(st.Files) == 0 {
		return GatePathsChange{}, nil, errors.New("the change touches no gate file")
	}
	sort.Slice(st.Files, func(i, j int) bool { return st.Files[i].Path < st.Files[j].Path })
	canonical, err := extract.Canonical(st)
	if err != nil {
		return GatePathsChange{}, nil, err
	}
	return st, canonical, nil
}

// GatePathsApprovalSubject reads the gate-file change between a base and a
// head checkout exactly as the gate reads it, for the owner to sign or check.
func GatePathsApprovalSubject(layout Layout, base, head Tree, candidateID string) (ApprovalSubject, GatePathsChange, error) {
	st, canonical, err := gatePathsStatement(layout, base, head, candidateID)
	if err != nil {
		return ApprovalSubject{}, GatePathsChange{}, err
	}
	return ApprovalSubject{Kind: ApprovalSubjectGatePaths, Pack: GatePathsPack, RuleID: candidateID, Scope: GatePathsScope, Candidate: canonical}, st, nil
}

func (s *subjectFlags) loadGatePaths(layout Layout) (ApprovalSubject, ApprovalKeys, error) {
	if s.baseRoot == "" || s.headRoot == "" || s.keys == "" || s.keysDigest == "" || s.candidateID == "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject gatePaths takes --candidate-id, --base-root, --head-root, --keys and --keys-digest"}
	}
	if s.pack != "" || s.rule != "" || s.record != "" || s.basePack != "" || s.headPack != "" || s.repository != "" || s.baseBaselines != "" || s.headBaselines != "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject gatePaths takes --candidate-id, --base-root and --head-root only"}
	}
	keysRaw, err := readBoundedFile(s.keys, maxApprovalBytes*4)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	keys, err := LoadApprovalKeys(keysRaw, s.keysDigest)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	subject, _, err := GatePathsApprovalSubject(layout, Tree{Root: s.baseRoot}, Tree{Root: s.headRoot}, s.candidateID)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	return subject, keys, nil
}

// gatePathsApprovalPath is where a change carries its gate-path approval.
func gatePathsApprovalPath(layout Layout, candidateID string) string {
	return layout.ApprovalDir + "/" + GatePathsPack + "/" + candidateID + ".json"
}

// gatePathsApprovalReason is the records check of one file under the
// gate-paths approval directory: only this change's own approval, and only
// next to a gate file change, belongs there.
func gatePathsApprovalReason(name string, opts Options, changed []string, onboarded bool) string {
	if !gateCandidateRE.MatchString(opts.CandidateID) || name != opts.CandidateID+".json" {
		return "not the approval of this change (" + GatePathsPack + "/pr-<number>.json)"
	}
	if len(gateChanges(opts.Layout, opts.Base, opts.Head, changed, onboarded)) > 0 {
		return ""
	}
	return "a gate-paths approval without a change to a gate file"
}

// onboarded reports whether the run admitted an onboarding batch.
func (r *Report) onboarded() bool { return r.onboarding != nil && r.onboarding.ok }

// gatePathCheck refuses a change to a gate file unless an owner approval of
// subject gatePaths for this change arrives with it, verifies under the
// base's pinned owner keys and binds the exact bytes of every gate file the
// change touches. It always runs and says what it saw.
func (r *Report) gatePathCheck(opts Options, loadKeys func() (*ApprovalKeys, error)) {
	touched := gateChanges(opts.Layout, opts.Base, opts.Head, r.ChangedPaths, r.onboarded())
	if len(touched) == 0 {
		r.add(checkGatePaths, true, "0 gate files changed")
		return
	}
	fail := func(why string) {
		r.add(checkGatePaths, false, "%d gate files changed%s; they need an owner approval of subject gatePaths bound to this change: %s", len(touched), listDetail(touched), why)
	}
	if !gateCandidateRE.MatchString(opts.CandidateID) {
		fail("the change has no reference (pr-<number>)")
		return
	}
	_, statement, err := gatePathsStatementOf(opts.Layout, opts.Base, opts.Head, opts.CandidateID, r.ChangedPaths)
	if err != nil {
		fail(logSafe(err.Error()))
		return
	}
	raw, err := opts.Head.ReadOptional(gatePathsApprovalPath(opts.Layout, opts.CandidateID), maxApprovalBytes+1)
	switch {
	case err != nil:
		fail("approval: " + logSafe(err.Error()))
		return
	case raw == nil:
		fail("no owner approval")
		return
	}
	keys, err := loadKeys()
	if err != nil {
		fail(logSafe(err.Error()))
		return
	}
	// A bot gatePaths approval covers allow-listed data files only; every other
	// gate file (core) needs an owner-tier signature.
	bot := false
	var appended []authorityRow
	if env, derr := decodeApproval(raw); derr == nil && approvalSignedByBot(keys, env.KeyID) {
		bot = true
		for _, p := range touched {
			if !botGatePathAllowed(p) {
				fail("a bot-tier approval may cover allow-listed data files only, not " + logSafe(p))
				return
			}
			if p != RepositoryAuthorityPath {
				continue
			}
			if len(touched) != 1 {
				fail("a bot-tier approval covers the repository authority file alone, not together with another gate file")
				return
			}
			rows, err := botAuthorityRowsRule(opts.Base, opts.Head)
			if err != nil {
				fail("a bot-tier approval of the repository authority file may only append rows: " + logSafe(err.Error()))
				return
			}
			appended = rows
		}
	}
	for _, p := range touched {
		if p != RepositoryAuthorityPath {
			continue
		}
		// The rule of a source token holds its rows whoever signs the change.
		if err := authorityRowSourceRules(opts.Base, opts.Head, len(touched)); err != nil {
			fail("the repository authority file: " + logSafe(err.Error()))
			return
		}
	}
	if err := VerifyRecordApproval(raw, *keys, GatePathsPack, ApprovalSubjectGatePaths, opts.CandidateID, GatePathsScope, nil, statement, opts.Now); err != nil {
		fail(logSafe(err.Error()))
		return
	}
	if bot {
		// A bot approval is not the owner's: the line says so and names every
		// row it appended with its repository, so an admission leaves a trace.
		extra := ""
		if len(appended) > 0 {
			extra = botAuthorityAppendedDetail(appended)
		}
		r.add(checkGatePaths, true, "%d gate files changed%s; bot approval verified%s", len(touched), listDetail(touched), extra)
		return
	}
	r.add(checkGatePaths, true, "%d gate files changed%s; owner approval verified", len(touched), listDetail(touched))
}
