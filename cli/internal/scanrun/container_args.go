// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"errors"
	"path"
	"slices"
	"strconv"
	"strings"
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
	// officialImage is the repository the preparer admits.
	officialImage string
	// removedFlags are the flags the preparer looks for. Scan only searches
	// for their names, to refuse a pass.
	removedFlags []string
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

		officialImage: "quay.io/cortexproject/cortex",
		removedFlags:  []string{"querier.at-modifier-enabled"},
	},
	"thanos": {
		fact:         cncfprepare.ThanosFact,
		facts:        []string{cncfprepare.ThanosFact},
		currentFlags: "component.thanos.cli_flags_set",
		prepare:      cncfprepare.PrepareThanos,

		officialImage: "quay.io/thanos/thanos",
		removedFlags:  []string{"shipper.ignore-unequal-block-size", "debug.advertise-compatibility-label"},
		subcommands:   []string{"receive", "store"},
	},
}

// Why a workload, or the manifests, decide no rule.
const (
	argsNoWorkload = "no supplied workload is recognised as it"
	argsHidden     = "a container's command or args cannot be followed, and it may run the project"
	argsMention    = "the removed flag is written elsewhere in the manifests"
	argsGenerator  = "a custom resource may create workloads of it that are not in the manifests"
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
	// Only the declared reading would pass the rule.
	argsOnDeclaration = "only your --project-image declaration says a workload is it, and no rule passes on a declaration alone"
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
	// recognised are the workloads that run the project; unrecognised are the
	// containers of no known project.
	recognised, unrecognised []string
	// notRead are the recognised workloads whose flags were not all read;
	// declared are those recognised through --project-image.
	notRead, declared map[string]bool
	// presentDeclared is true when every workload holding a flag is one the
	// user declared.
	presentDeclared bool
	// onWord are the workloads recognised only through --project-image: they
	// are not counted as read.
	onWord map[string]bool
}

// containerArgs adds what the container args of the manifests decide to the
// report of a component that is otherwise not covered. It changes nothing
// when no rule of the project about its flags applies to the pair.
//
// A --project-image may be wrong, so it only adds: the manifests are read
// without the declarations and with them, a finding of either reading stands,
// and a rule passes only when both pass it. With alone the declared reading is
// the only one: compare, which keeps the two readings apart itself.
func containerArgs(knowledge Knowledge, now time.Time, report *scanreport.Report, workspace intake.Workspace, component scanreport.Component, changeListed bool, policy cncfcheck.TrustPolicy, images ProjectImages, alone, redact bool) error {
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

	// found holds the declarations; plain is what stands without them.
	found, err := readContainerArgs(project, workspace, images, slug, from, to, now)
	if err != nil {
		return err
	}
	plain := found
	if len(images) > 0 && !alone {
		if plain, err = readContainerArgs(project, workspace, nil, slug, from, to, now); err != nil {
			return err
		}
	}
	evaluate := func(input []byte) (map[string]constraintengine.Claim, error) {
		claims := map[string]constraintengine.Claim{}
		if input == nil {
			return claims, nil
		}
		evaluation, err := knowledge.Evaluate(policy, slug, project.facts, input, now)
		switch {
		case errors.Is(err, ErrRefused):
			// Nothing is selected: every rule is named undecided below.
		case err != nil:
			return nil, ErrIntegrity
		default:
			if report.Provenance.EngineContractDigest == "" {
				report.Provenance.EngineContractDigest = evaluation.EngineContractDigest
			}
		}
		for _, claim := range evaluation.Claims {
			rule, known := byID[claim.RuleID]
			if _, dup := claims[claim.RuleID]; dup || !known || !customResourceClaimValid(rule, claim, policy) {
				return nil, ErrIntegrity
			}
			if (claim.Status == "PASS" || claim.Status == "BLOCKED") && !planned.Overlaps(rule.Scope.Transition) {
				return nil, ErrIntegrity
			}
			claims[claim.RuleID] = claim
		}
		return claims, nil
	}
	claims, err := evaluate(plain.input)
	if err != nil {
		return err
	}
	declaredClaims, err := evaluate(found.input)
	if err != nil {
		return err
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
		id := rule.Scope.ID
		claim, decided := claims[id]
		declaredClaim := declaredClaims[id]
		blocks := claim.Status == "BLOCKED" && len(plain.present) > 0
		declaredBlocks := declaredClaim.Status == "BLOCKED" && len(found.present) > 0
		passes := claim.Status == "PASS" && len(plain.present) == 0
		declaredPasses := declaredClaim.Status == "PASS" && len(found.present) == 0
		// The reading that names what is missing: the plain one, unless only
		// the declared one falls short of a pass.
		// The declared reading also names it where the plain one recognised
		// nothing: it says why the declared image was not read.
		short, shortClaim, shortDecided := plain, claim, decided
		if passes || plain.why == argsNoWorkload {
			short = found
			shortClaim, shortDecided = declaredClaims[id]
		}
		switch {
		case blocks || declaredBlocks:
			blocked = true
			evidence, at, onClaim := plain.presentDeclared, plain.present, claim
			if !blocks {
				evidence, at, onClaim = true, nil, declaredClaim
			}
			if declaredBlocks {
				at = append(slices.Clone(at), slices.DeleteFunc(slices.Clone(found.present), func(l scanreport.Location) bool {
					return slices.Contains(at, l)
				})...)
			}
			finding := argsFinding(slug, rule, onClaim, ref, at)
			if evidence {
				finding.DeclaredEvidence = scanreport.DeclaredEvidenceProjectImage
			}
			report.Findings = append(report.Findings, finding)
		case passes && declaredPasses:
			passed = true
			pass := scanreport.Pass{RuleID: id, Component: slug, Hop: ref}
			// A pass rests on every workload it read.
			if len(found.declared) > 0 {
				pass.DeclaredEvidence = scanreport.DeclaredEvidenceProjectImage
			}
			report.Passes = append(report.Passes, pass)
		case declaredPasses:
			gap(scanreport.GapContainerArgs, id, argsOnDeclaration, slug)
		case short.why == argsNoWorkload:
			gap(scanreport.GapContainerArgsNone, id, slug)
		case short.why == argsSubcommand:
			gap(scanreport.GapContainerArgsSubcommand, id, slug)
		case short.why == argsFrom:
			gap(scanreport.GapContainerArgsFrom, id, slug)
		case short.why != "":
			gap(scanreport.GapContainerArgs, id, short.why, slug)
		case !shortDecided:
			gap(scanreport.GapRuleNeedsOtherEvidence, id, slug)
		case shortClaim.Status == constraintengine.StatusNoKnownIssue:
			gap(scanreport.GapRuleNoKnownIssue, id, rule.Basis)
		case reasonOutcomes[shortClaim.ReasonCode].gap == scanreport.GapEvidenceExpired:
			gap(scanreport.GapEvidenceExpired, id, shortClaim.EvidenceFreshness)
		default:
			gap(scanreport.GapRuleNotDecided, id, shortClaim.ReasonCode)
		}
	}
	for _, workload := range found.recognised {
		if !slices.Contains(plain.recognised, workload) {
			found.onWord[workload] = true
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
	only := gapOf(report, slug, nil, scanreport.GapContainerArgsOnly, slug, recognisedList(found, redact), readShare(found))
	if n := len(found.unrecognised); n > 0 {
		gapOf(report, slug, nil, scanreport.GapContainerArgsUnrecognised, n, listed(found.unrecognised, redact), slug)
	}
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
	case passed || plain.read:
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

// readContainerArgs reads every place the manifests run the project, and
// refuses the pass for every place it cannot show to be free of the flags.
func readContainerArgs(project argsProject, workspace intake.Workspace, images ProjectImages, slug, from, to string, now time.Time) (argsFindings, error) {
	out := argsFindings{notRead: map[string]bool{}, declared: map[string]bool{}, onWord: map[string]bool{}}
	var absent, present []byte
	ownPresent := false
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
		workload := document.Name
		if document.Namespace != "" {
			workload = document.Namespace + "/" + document.Name
		}
		recognise := func(image string) {
			if !slices.Contains(out.recognised, workload) {
				out.recognised = append(out.recognised, workload)
			}
			if images.Has(slug, image) {
				out.declared[workload] = true
			}
		}
		// unread refuses the pass for a recognised container that is not read.
		unread := func(reason string) {
			out.notRead[workload] = true
			refuse(reason)
		}
		readable := workloadKinds[document.Kind] && document.APIVersion == "apps/v1"
		var matched []map[string]any
		for _, container := range everyContainer(document) {
			if container.value == nil {
				refuse(argsHidden)
				continue
			}
			image, _ := container.value["image"].(string)
			if isProjectContainer(container.value, slug) || images.Has(slug, image) {
				recognise(image)
				switch {
				case container.init:
					unread(argsInit)
				case readable && container.template:
					matched = append(matched, container.value)
				default:
					unread(argsOtherKind)
				}
				continue
			}
			if !images.Tied(image) && !knownImage(image, now) {
				name, _ := container.value["name"].(string)
				out.unrecognised = append(out.unrecognised, workload+" ("+name+")")
			}
			switch {
			case runsByName(project, container.value, slug):
				refuse(argsLooks)
			case unfollowed(container.value):
				refuse(argsHidden)
			}
		}
		spec, _ := document.Value["spec"].(map[string]any)
		if image, _ := spec["image"].(string); isProjectImage(image, slug) || images.Has(slug, image) {
			recognise(image)
			unread(argsOtherKind)
		}
		if mayGenerate(document) {
			refuse(argsGenerator)
		}
		switch {
		case len(matched) > 1:
			unread(argsTwo)
		case len(matched) == 1:
			program := readProgram(matched[0])
			declaredImage := images.Has(slug, program.Image)
			if declaredImage {
				program.Image = tiedImage(project, program)
			}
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
				unread(whyNotPrepared(document, project, program, prepared.Reason, to))
			case flag:
				present = prepared.CanonicalInputJSON
				ownPresent = ownPresent || !declaredImage
				out.present = append(out.present, scanreport.Location{File: document.Source.Display, Document: document.Source.Document, Item: document.Source.Item, Line: document.Source.Line, Kind: document.Kind, Namespace: document.Namespace, Name: document.Name})
			default:
				absent = prepared.CanonicalInputJSON
			}
		}
		if !isDefinition(document) && written(document.Value, func(text string) bool { return namesFlag(project, text) }) {
			refuse(argsMention)
		}
	}
	out.read = present != nil || absent != nil
	out.presentDeclared = present != nil && !ownPresent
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

// tiedImage is the image the preparer is given for a repository the user tied
// to the project: the official repository with the tag and digest as written.
func tiedImage(project argsProject, program containerProgram) string {
	image := project.officialImage
	if program.Tag != "" {
		image += ":" + program.Tag
	}
	if program.Digest != "" {
		image += "@" + program.Digest
	}
	return image
}

// recognisedList names the recognised workloads, each marked when it was not
// read or was recognised only on the user's word; marked ones come first.
func recognisedList(found argsFindings, redact bool) string {
	var marked, plain []string
	for _, workload := range found.recognised {
		var marks []string
		if found.declared[workload] {
			marks = append(marks, "declared")
		}
		if found.notRead[workload] {
			marks = append(marks, "not read")
		}
		name := workload
		if redact {
			name = scanreport.RedactShort(name)
		}
		if len(marks) > 0 {
			marked = append(marked, name+" ("+strings.Join(marks, ", ")+")")
		} else {
			plain = append(plain, name)
		}
	}
	return listed(append(marked, plain...), false)
}

// readShare says how many of the recognised workloads were read.
func readShare(found argsFindings) string {
	total := len(found.recognised)
	read := 0
	for _, workload := range found.recognised {
		if !found.notRead[workload] && !found.onWord[workload] {
			read++
		}
	}
	switch {
	case read == 0:
		return "none"
	case read == total:
		return "all"
	default:
		return strconv.Itoa(read) + " of " + strconv.Itoa(total)
	}
}

// listed names the first entries of a list and counts the rest, as digests
// under --redact. Entries are workload and container names only.
func listed(entries []string, redact bool) string {
	if len(entries) == 0 {
		return "none"
	}
	const first = 3
	var shown []string
	for _, entry := range entries[:min(first, len(entries))] {
		if redact {
			entry = scanreport.RedactShort(entry)
		}
		shown = append(shown, entry)
	}
	out := strings.Join(shown, ", ")
	if len(entries) > first {
		out += " and " + strconv.Itoa(len(entries)-first) + " more"
	}
	return out
}

// isProjectContainer reports a container that may be the project\x27s: its image
// repository ends in the project name (also on a mirror), or the container
// carries the name. Whether it can be read is the preparer\x27s decision.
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
