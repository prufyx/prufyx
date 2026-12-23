// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"time"

	"github.com/prufyx/prufyx/cli/internal/chartidentity"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// The container argument reader decides the rules about removed flags of a
// project from the workloads of the supplied manifests. It finds the
// project's container by its image and hands its command and args to the
// preparer that `prufyx check cncf` uses for that project, which alone
// decides whether a removed flag is there. A rule passes only when every place the manifests run the
// project was read and none holds the flag; a flag read in any one of them
// blocks. The component is never covered.

// argsProject is a project whose removed flags have a preparer.
type argsProject struct {
	// fact is the preparer's flag fact; facts are all the facts it declares.
	fact  string
	facts []string
	// currentFlags is the fact of the rules about the flags set now.
	currentFlags string
	prepare      func(raw []byte, from, to string) (cncfprepare.Prepared, error)
	// officialImage, with the target version appended, and probeCommands are
	// what an unmatched container's args are tried beside ("" is no command).
	officialImage string
	probeCommands []string
	// subcommands are the only ones the preparer reads; none for a program
	// without subcommands.
	subcommands []string
}

var argsProjects = map[string]argsProject{
	"cortex": {
		fact:         cncfprepare.CortexFact,
		facts:        []string{cncfprepare.CortexDistributionFact, cncfprepare.CortexSurfaceFact, cncfprepare.CortexFact},
		currentFlags: "component.cortex.cli_flags_set",
		prepare:      cncfprepare.PrepareCortex,

		officialImage: "quay.io/cortexproject/cortex:v",
		probeCommands: []string{""},
	},
	"thanos": {
		fact:         cncfprepare.ThanosFact,
		facts:        []string{cncfprepare.ThanosFact},
		currentFlags: "component.thanos.cli_flags_set",
		prepare:      cncfprepare.PrepareThanos,

		officialImage: "quay.io/thanos/thanos:v",
		probeCommands: []string{"", "thanos"},
		subcommands:   []string{"receive", "store"},
	},
}

// Why a workload, or the manifests, decide no rule.
const (
	argsNoWorkload = "no supplied workload has a container of it"
	argsOtherImage = "the container image is not the target version"
	argsTwo        = "two containers of one pod match it"
	argsOtherKind  = "it also runs in a workload kind that is not read"
	argsNamespace  = "the workload has no metadata.namespace"
	argsForm       = "its image, command or args are not in the literal form prepare reads"
	argsUnread     = "some documents could not be read, and one of them may hold the flag"
	argsInit       = "it also runs in an init container, which is not read"
	argsLooks      = "a container not matched by image or name looks like it runs the project"
	// These two have their own gaps: literal args would not help.
	argsSubcommand = "subcommand"
	argsFrom       = "from"
)

// argsFindings is what the manifests say about the flags.
type argsFindings struct {
	// present are the workloads whose args hold a removed flag.
	present []scanreport.Location
	// input is the prepared input to evaluate: one with the flag when any
	// workload has it, else one without it. It is nil when why is set.
	input []byte
	// why says why no input can be evaluated.
	why string
	// read is true when the flags of some workload were read.
	read bool
}

// containerArgs adds what the container args of the manifests decide to the
// report of a component that is otherwise not covered. It changes nothing
// when no rule of the project about its flags applies to the pair.
func containerArgs(knowledge Knowledge, now time.Time, report *scanreport.Report, workspace intake.Workspace, component scanreport.Component, changeListed bool, policy cncfcheck.TrustPolicy) error {
	slug, from, to := component.Name, component.Current, component.Target
	project, ok := argsProjects[slug]
	if !ok || from == "" {
		return nil
	}
	plan := upgradepath.PlanPath(component.Component, from, to, nil)
	if plan.Gap != upgradepath.GapNone || len(plan.Hops) != 1 || !plan.Hops[0].From.Exact() || !plan.Hops[0].To.Exact() {
		return nil
	}
	planned := plan.Hops[0]

	rules := knowledge.Rules(slug)
	byID := map[string]cncfcheck.ScanRule{}
	var proposed, current []cncfcheck.ScanRule
	for _, rule := range rules {
		if _, dup := byID[rule.Scope.ID]; dup {
			return ErrIntegrity
		}
		byID[rule.Scope.ID] = rule
		if rule.Notice || rule.Basis == constraintengine.BasisLead || rule.Chart != nil || rule.Scope.Component != component.Component || !planned.Overlaps(rule.Scope.Transition) {
			continue
		}
		switch {
		case slices.Contains(rule.Facts, project.fact):
			proposed = append(proposed, rule)
		case rule.SetFact == project.currentFlags:
			current = append(current, rule)
		}
	}
	if len(proposed)+len(current) == 0 {
		return nil
	}

	ref := scanreport.HopRef{Index: planned.Index, From: planned.From.String(), To: planned.To.String()}
	at := slices.IndexFunc(report.Paths, func(p scanreport.Path) bool { return p.Component == slug })
	// A change-list path keeps its own hops; a result then belongs to its one
	// hop, or to the whole upgrade.
	if changeListed && at >= 0 && len(report.Paths[at].Hops) != 1 {
		ref.WholeUpgrade = true
	}
	var reasons []string
	gap := func(key scanreport.GapKey, args ...any) {
		reasons = append(reasons, gapOf(report, slug, &ref, key, args...))
	}

	found := argsFindings{why: argsNoWorkload}
	if len(proposed) > 0 {
		var err error
		if found, err = readContainerArgs(project, workspace, slug, from, to); err != nil {
			return err
		}
	}
	claims := map[string]constraintengine.Claim{}
	if found.input != nil {
		evaluation, err := knowledge.Evaluate(policy, slug, project.facts, found.input, now)
		switch {
		case errors.Is(err, ErrRefused):
			// Nothing is selected: every rule is named undecided below.
		case err != nil:
			return ErrIntegrity
		default:
			if report.Provenance.EngineContractDigest == "" {
				report.Provenance.EngineContractDigest = evaluation.EngineContractDigest
			}
		}
		for _, claim := range evaluation.Claims {
			rule, known := byID[claim.RuleID]
			if _, dup := claims[claim.RuleID]; dup || !known || !customResourceClaimValid(rule, claim, policy) {
				return ErrIntegrity
			}
			if (claim.Status == "PASS" || claim.Status == "BLOCKED") && !planned.Overlaps(rule.Scope.Transition) {
				return ErrIntegrity
			}
			claims[claim.RuleID] = claim
		}
	}

	blocked, passed, excluded := false, false, 0
	for _, rule := range proposed {
		switch {
		case !planned.CoveredBy(rule.Scope.Transition):
			gap(scanreport.GapIntermediateLine, rule.Scope.ID)
			continue
		case !policy.Admits(rule.Basis):
			excluded++
			gap(scanreport.GapRuleTrustPolicy, rule.Scope.ID, rule.Basis)
			continue
		}
		claim, decided := claims[rule.Scope.ID]
		switch {
		case found.why == argsSubcommand:
			gap(scanreport.GapContainerArgsSubcommand, rule.Scope.ID, slug)
		case found.why == argsFrom:
			gap(scanreport.GapContainerArgsFrom, rule.Scope.ID, slug)
		case found.why != "":
			gap(scanreport.GapContainerArgs, rule.Scope.ID, found.why, slug)
		case !decided:
			gap(scanreport.GapRuleNeedsOtherEvidence, rule.Scope.ID, slug)
		case claim.Status == "BLOCKED" && len(found.present) > 0:
			blocked = true
			report.Findings = append(report.Findings, argsFinding(slug, rule, claim, ref, found.present))
		case claim.Status == "PASS" && len(found.present) == 0:
			passed = true
			report.Passes = append(report.Passes, scanreport.Pass{RuleID: rule.Scope.ID, Component: slug, Hop: ref})
		case claim.Status == constraintengine.StatusNoKnownIssue:
			gap(scanreport.GapRuleNoKnownIssue, rule.Scope.ID, rule.Basis)
		case reasonOutcomes[claim.ReasonCode].gap == scanreport.GapEvidenceExpired:
			gap(scanreport.GapEvidenceExpired, rule.Scope.ID, claim.EvidenceFreshness)
		default:
			gap(scanreport.GapRuleNotDecided, rule.Scope.ID, claim.ReasonCode)
		}
	}
	for _, rule := range current {
		gap(scanreport.GapContainerArgsCurrent, rule.Scope.ID, slug)
	}

	// "Not evaluated by scan" gives way to what is left unchecked.
	generic := scanreport.NewGap(slug, nil, scanreport.GapComponentNotCovered, slug).Detail
	report.Gaps = slices.DeleteFunc(report.Gaps, func(g scanreport.Gap) bool {
		return g.Component == slug && g.Hop == nil && g.Detail == generic
	})
	only := gapOf(report, slug, nil, scanreport.GapContainerArgsOnly, slug)
	if excluded > 0 {
		if report.TrustPolicy == nil {
			report.TrustPolicy = &scanreport.TrustPolicy{RequiredBasis: policy.Bases()}
		}
		report.TrustPolicy.ExcludedRules += excluded
	}

	status := scanreport.HopNoData
	switch {
	case blocked:
		status = scanreport.HopBlocked
	case passed || found.read:
		status = scanreport.HopPartial
	}
	if ref.WholeUpgrade {
		return nil
	}
	hop := scanreport.Hop{
		Index:  planned.Index,
		From:   scanreport.Endpoint{Version: planned.From.Version},
		To:     scanreport.Endpoint{Version: planned.To.Version},
		Status: status,
	}
	switch {
	case changeListed && at >= 0:
		kept := &report.Paths[at].Hops[0]
		kept.Status = status
		kept.Reasons = uniqueStrings(append(append(kept.Reasons, only), reasons...))
	default:
		hop.Reasons = uniqueStrings(append([]string{only}, reasons...))
		direct := scanreport.Path{Component: slug, From: from, To: to, Hops: []scanreport.Hop{hop}}
		if at >= 0 {
			report.Paths[at] = direct
		} else {
			report.Paths = append(report.Paths, direct)
		}
	}
	return nil
}

// argsFinding is the finding of a BLOCKED claim, at the workloads whose args
// hold the flag.
func argsFinding(slug string, rule cncfcheck.ScanRule, claim constraintengine.Claim, ref scanreport.HopRef, locations []scanreport.Location) scanreport.Finding {
	finding := scanreport.Finding{
		RuleID: rule.Scope.ID, Component: slug, Hop: ref, Title: title(rule.Description), Fix: rule.NextAction, Match: "anchor",
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
		RuleDigest: claim.RuleDigest, Locations: append([]scanreport.Location{}, locations...),
	}
	if claim.SubjectMatch != nil {
		finding.Match = claim.SubjectMatch.Mode
	}
	if claim.EvidenceExtractor != nil {
		finding.Extractor = claim.EvidenceExtractor.ID + "@" + claim.EvidenceExtractor.Version
	}
	return finding
}

// readContainerArgs reads every place the manifests run the project.
func readContainerArgs(project argsProject, workspace intake.Workspace, slug, from, to string) (argsFindings, error) {
	var out argsFindings
	var absent, present []byte
	why := ""
	refuse := func(reason string) {
		if why == "" {
			why = reason
		}
	}
	paginated := false
	for _, document := range workspace.Documents {
		if metadata, ok := document.ListMetadata.(map[string]any); ok && document.Source.Item >= 0 {
			next, _ := metadata["continue"].(string)
			paginated = paginated || next != "" || metadata["remainingItemCount"] != nil
		}
		// Init containers, native sidecars included, are never read.
		for _, container := range podContainers(document, "initContainers") {
			if isProjectContainer(container, slug) || looksLikeProject(project, container, slug, from, to) {
				refuse(argsInit)
			}
		}
		readable := workloadKinds[document.Kind] && document.APIVersion == "apps/v1"
		if !readable {
			if runsElsewhere(document, slug) {
				refuse(argsOtherKind)
			}
			for _, container := range podContainers(document, "containers") {
				if !isProjectContainer(container, slug) && looksLikeProject(project, container, slug, from, to) {
					refuse(argsLooks)
				}
			}
			continue
		}
		var matched []map[string]any
		for _, container := range containersAt(document.Value, "spec", "template", "spec", "containers") {
			switch {
			case isProjectContainer(container, slug):
				matched = append(matched, container)
			case looksLikeProject(project, container, slug, from, to):
				refuse(argsLooks)
			}
		}
		switch {
		case len(matched) == 0:
			continue
		case len(matched) > 1:
			refuse(argsTwo)
			continue
		}
		program := readProgram(matched[0])
		raw, err := argsObjectJSON(document, program, slug)
		if err != nil {
			return argsFindings{}, ErrIntegrity
		}
		prepared, err := project.prepare(raw, from, to)
		if err != nil && !errors.Is(err, cncfprepare.ErrInvalid) {
			return argsFindings{}, ErrIntegrity
		}
		flag, declared := false, false
		if err == nil && prepared.State == cncfprepare.StatePrepared {
			flag, declared = preparedFlag(prepared.CanonicalInputJSON, project.fact)
		}
		switch {
		case !declared:
			refuse(whyNotPrepared(document, project, program, prepared.Reason, to))
		case flag:
			present = prepared.CanonicalInputJSON
			out.present = append(out.present, scanreport.Location{File: document.Source.Display, Document: document.Source.Document, Item: document.Source.Item, Line: document.Source.Line, Kind: document.Kind, Namespace: document.Namespace, Name: document.Name})
		default:
			absent = prepared.CanonicalInputJSON
		}
	}
	out.read = present != nil || absent != nil
	switch {
	case present != nil:
		// A flag that was read blocks, whatever else was not.
		out.input = present
	case why != "":
		out.why = why
	case absent == nil:
		out.why = argsNoWorkload
	case paginated || len(workspace.Omissions) > 0 || cncfprepare.KubernetesApplySetReason(workspace) != "":
		out.why = argsUnread
	default:
		out.input = absent
	}
	return out, nil
}

// podContainers lists the containers of one list name ("containers" or
// "initContainers") wherever a pod spec may hold it.
func podContainers(document intake.Document, list string) []map[string]any {
	var out []map[string]any
	for _, keys := range [][]string{{"spec", "template", "spec"}, {"spec", "jobTemplate", "spec", "template", "spec"}, {"spec"}} {
		out = append(out, containersAt(document.Value, append(keys, list)...)...)
	}
	return out
}

// looksLikeProject reports a container that runs the project by another sign
// than its image or name: its program is named like the project, or the
// preparer reads a removed flag in its args when they are put beside the
// official target image. It only ever stops a pass.
func looksLikeProject(project argsProject, container map[string]any, slug, from, to string) bool {
	command, _ := container["command"].([]any)
	if len(command) > 0 {
		if first, ok := command[0].(string); ok && path.Base(first) == slug {
			return true
		}
	}
	args, ok := container["args"]
	if !ok {
		return false
	}
	for _, probe := range project.probeCommands {
		program := containerProgram{Image: project.officialImage + to, written: map[string]any{"args": args}}
		if probe != "" {
			program.written["command"] = []any{probe}
		}
		raw, err := argsObjectJSON(intake.Document{APIVersion: "apps/v1", Kind: "Deployment", Name: "probe", Namespace: "probe"}, program, slug)
		if err != nil {
			return true
		}
		prepared, err := project.prepare(raw, from, to)
		if err != nil || prepared.State != cncfprepare.StatePrepared {
			continue
		}
		if flag, declared := preparedFlag(prepared.CanonicalInputJSON, project.fact); declared && flag {
			return true
		}
	}
	return false
}

// isProjectContainer reports a container that may be the project's: its image
// repository ends in the project name (also on a mirror), or the container
// carries the name. Whether it can be read is the preparer's decision.
func isProjectContainer(container map[string]any, slug string) bool {
	if container["name"] == slug {
		return true
	}
	image, _ := container["image"].(string)
	return isProjectImage(image, slug)
}

func isProjectImage(image, slug string) bool {
	repo, ok := repositoryOf(image)
	return image != "" && ok && path.Base(repo) == slug
}

func containersAt(root map[string]any, keys ...string) []map[string]any {
	var node any = root
	for _, key := range keys {
		object, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		node = object[key]
	}
	list, _ := node.([]any)
	var out []map[string]any
	for _, item := range list {
		if container, ok := item.(map[string]any); ok {
			out = append(out, container)
		}
	}
	return out
}

// runsElsewhere reports the project in a document whose kind is not read.
func runsElsewhere(document intake.Document, slug string) bool {
	for _, keys := range [][]string{{"spec", "template", "spec", "containers"}, {"spec", "jobTemplate", "spec", "template", "spec", "containers"}, {"spec", "containers"}} {
		for _, container := range containersAt(document.Value, keys...) {
			if isProjectContainer(container, slug) {
				return true
			}
		}
	}
	spec, _ := document.Value["spec"].(map[string]any)
	image, _ := spec["image"].(string)
	return isProjectImage(image, slug)
}

// argsObjectJSON is the workload the preparer reads: the workload's identity
// and the one container found, with its image, command and args as written,
// under the name the preparer selects.
func argsObjectJSON(document intake.Document, program containerProgram, slug string) ([]byte, error) {
	selected := map[string]any{"name": slug, "image": program.Image}
	for key, value := range program.written {
		selected[key] = value
	}
	metadata := map[string]any{"name": document.Name}
	if document.Namespace != "" {
		metadata["namespace"] = document.Namespace
	}
	return json.Marshal(map[string]any{
		"apiVersion": document.APIVersion, "kind": document.Kind, "metadata": metadata,
		"spec": map[string]any{"template": map[string]any{"spec": map[string]any{"containers": []any{selected}}}},
	})
}

// preparedFlag reads the flag fact of a prepared input.
func preparedFlag(canonical []byte, fact string) (value, declared bool) {
	var input struct {
		Proposed struct {
			Components []struct {
				Facts []struct {
					ID        string `json:"id"`
					State     string `json:"state"`
					BoolValue *bool  `json:"boolValue"`
				} `json:"facts"`
			} `json:"components"`
		} `json:"proposed"`
	}
	if json.Unmarshal(canonical, &input) != nil {
		return false, false
	}
	for _, component := range input.Proposed.Components {
		for _, item := range component.Facts {
			if item.ID == fact && item.State == "declared" && item.BoolValue != nil {
				return *item.BoolValue, true
			}
		}
	}
	return false, false
}

// whyNotPrepared names why the preparer read no flag fact. It only words the
// gap: the preparer alone decides what is read.
func whyNotPrepared(document intake.Document, project argsProject, program containerProgram, reason cncfprepare.Reason, to string) string {
	// The tag is read as a version and ordered against the target; no rule is
	// matched here.
	version, versioned := chartidentity.NormalizeVersion(program.Tag)
	order, comparable := constraintengine.CompareVersions(version, to)
	switch {
	case reason == cncfprepare.ReasonCortexTransitionUnsupported || reason == cncfprepare.ReasonThanosTransitionUnsupported:
		return argsFrom
	case !versioned || !comparable || order != 0:
		return argsOtherImage
	case program.Unreadable == argsShell:
		return argsShell
	case len(project.subcommands) > 0 && len(program.Subcommand) > 0 && !slices.Contains(project.subcommands, program.Subcommand[0]):
		return argsSubcommand
	case program.Unreadable == argsSecret, program.Unreadable == argsVariable:
		return program.Unreadable
	case document.Namespace == "":
		return argsNamespace
	}
	return argsForm
}
