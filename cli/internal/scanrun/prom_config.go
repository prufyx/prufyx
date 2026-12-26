// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"slices"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The Prometheus configuration-key rules are decided from the prometheus.yml
// that the Prometheus container of the manifests really mounts (see
// prom_config_find.go). The readers of cncfprepare judge every value. Where a
// rule needs the caller's selection (a job, an alertmanager mapping, a
// remote_write entry, the HTTP/2 requirement), it is decided only when every
// candidate gives the same PASS or BLOCKED; nothing is chosen for the caller.
// This never covers the component: the scan keeps its not-covered gap, so the
// answer is BLOCKED or UNKNOWN, never a pass of the upgrade.

const promConfigSlug = "prometheus"

// promDeclaredImage labels a result that rests on the user tying an image to
// Prometheus: scan did not recognise the image itself. Its text is the one the
// container-args reader uses.
const promDeclaredImage = "rests on your --project-image declaration, not on a recognised image"

const (
	promWhyParse     = "prometheus.yml is not one plain YAML mapping (aliases, anchors and repeated keys are not read)"
	promWhyScrape    = "not every scrape job gives the same answer; name yours: prufyx check cncf --project prometheus --scrape-job. Job files are not followed"
	promWhyAlert     = "not every alertmanager mapping gives the same answer; check yours: prufyx check cncf --project prometheus --alertmanager-config"
	promWhyRemote    = "HTTP/2 need not declared: prufyx check cncf --project prometheus --prometheus-rule remote-write-http2-default --prometheus-remote-write-http2-required"
	promWhyReader    = "the reader does not support this entry of prometheus.yml (neither reviewed key, a variable or another form)"
	promWhyNone      = "prometheus.yml has no scrape job, alertmanager mapping or named remote_write entry this rule can be read from"
	promWhyKnowledge = "the knowledge cannot evaluate the configuration key"
	promWhyOmitted   = "some documents were not read, so another Prometheus or configuration may be among them"
	// Only the declared reading would pass the rule.
	promWhyOnDeclaration = "only your --project-image declaration says this is Prometheus, so no pass is given on it alone"
	promNote             = "prometheus: only reviewed keys of the mounted prometheus.yml were read; the rest of the upgrade was not checked"
)

// promRule is one configuration-key rule of the planned pair.
type promRule struct {
	rule cncfcheck.ScanRule
	fact string
}

// promReading is the configuration one reading of the manifests gives: with the
// --project-image declarations or without them.
type promReading struct {
	config   promMounted
	sections cncfprepare.PrometheusSections
	why      string
}

func readPromConfig(documents []intake.Document, candidates []promCandidate, from string) promReading {
	var out promReading
	out.config, out.why = promMountedConfig(documents, candidates, from)
	if out.why == "" {
		var ok bool
		if out.sections, ok = cncfprepare.SplitPrometheusConfig(out.config.raw); !ok {
			out.why = promWhyParse
		}
	}
	return out
}

// promAnswer is what one reading decides of one rule: status is BLOCKED, PASS or
// "" with the reason in why, or an expired claim.
type promAnswer struct {
	status, why, contract string
	claim                 constraintengine.Claim
	expired               bool
}

// promConfigScan adds what the mounted configuration decides. A --project-image
// only adds, as for the container args: a finding of the reading without the
// declarations or with them stands, and a pass needs both. With alone the
// declared reading is the only one.
func promConfigScan(knowledge Knowledge, now time.Time, report *scanreport.Report, workspace intake.Workspace, slug, component, from, to string, policy cncfcheck.TrustPolicy, ties ProjectImages, alone, redact bool) error {
	if slug != promConfigSlug || from == "" || to == "" {
		return nil
	}
	facts := []string{cncfprepare.PrometheusScrapeKeyFact, cncfprepare.PrometheusAlertmanagerAPIVersionFact, cncfprepare.PrometheusRemoteWriteHTTP2UnsatisfiedFact}
	var rules []promRule
	for _, rule := range knowledge.Rules(slug) {
		if rule.Scope.Component != component || rule.Notice || rule.Basis == constraintengine.BasisLead || rule.Scope.Transition.Match(from, to) == constraintengine.MatchNone {
			continue
		}
		for _, fact := range facts {
			if slices.Contains(rule.Facts, fact) {
				rules = append(rules, promRule{rule, fact})
				break
			}
		}
	}
	if len(rules) == 0 {
		return nil
	}
	ref := scanreport.HopRef{From: from, To: to, WholeUpgrade: true}
	candidates := promCandidates(workspace.Documents, ties)
	report.Notes = append(report.Notes, promScopeNotes(workspace.Documents, candidates, ties, redact)...)
	found := readPromConfig(workspace.Documents, candidates, from)
	plain := found
	if len(ties) > 0 && !alone {
		plain = readPromConfig(workspace.Documents, promCandidates(workspace.Documents, nil), from)
	}
	gap := func(key scanreport.GapKey, args ...any) {
		report.Gaps = append(report.Gaps, scanreport.NewGap(slug, &ref, key, args...))
	}
	judge := func(item promRule, reading promReading) (promAnswer, error) {
		id := item.rule.Scope.ID
		if reading.why != "" {
			return promAnswer{why: reading.why}, nil
		}
		inputs, mixed := promInputs(item.fact, reading.config.raw, reading.sections, from, to)
		var claims []constraintengine.Claim
		var out promAnswer
		for _, input := range inputs {
			result, err := knowledge.Evaluate(policy, slug, []string{item.fact}, input, now)
			if errors.Is(err, ErrRefused) {
				claims, mixed = nil, promWhyKnowledge
				break
			}
			if err != nil {
				return promAnswer{}, ErrIntegrity
			}
			out.contract = result.EngineContractDigest
			for _, claim := range result.Claims {
				if claim.RuleID == id {
					claims = append(claims, claim)
				}
			}
		}
		out.why = mixed
		if len(claims) > 0 {
			out.claim = claims[0]
			status := claims[0].Status
			for _, claim := range claims {
				if claim.Status != status {
					status = ""
				}
			}
			if len(claims) == len(inputs) && (status == "BLOCKED" || status == "PASS") {
				out.status = status
			} else if outcome, known := reasonOutcomes[claims[0].ReasonCode]; known && outcome.gap == scanreport.GapEvidenceExpired {
				out.expired = true
			}
		}
		// A pass needs every candidate to have been read.
		if out.status == "PASS" {
			switch {
			case promIncomplete(workspace):
				out.status, out.why = "", promWhyOmitted
			case reading.config.unread != "":
				out.status, out.why = "", reading.config.unread
			}
		}
		return out, nil
	}
	decided, excluded := false, 0
	for _, item := range rules {
		id := item.rule.Scope.ID
		if !policy.Admits(item.rule.Basis) {
			excluded++
			gap(scanreport.GapRuleTrustPolicy, id, item.rule.Basis)
			continue
		}
		base, err := judge(item, plain)
		if err != nil {
			return err
		}
		declared, err := judge(item, found)
		if err != nil {
			return err
		}
		used, config := base, plain.config
		if base.status != "BLOCKED" && declared.status == "BLOCKED" {
			used, config = declared, found.config
		}
		switch {
		case used.status == "BLOCKED":
			finding := promFinding(item.rule, used.claim, ref, config.locations)
			if config.declared {
				finding.DeclaredEvidence = promDeclaredImage
			}
			report.Findings = append(report.Findings, finding)
		case base.status == "PASS" && declared.status == "PASS":
			evidence := ""
			if config.declared {
				evidence = promDeclaredImage
			}
			report.Passes = append(report.Passes, scanreport.Pass{RuleID: id, Component: slug, Hop: ref, DeclaredEvidence: evidence})
		default:
			// The reading that names what is missing: the plain one, unless it
			// passes, or only asks for the declaration that was made.
			short := base
			switch {
			case base.status == "PASS":
				short = declared
			case declared.status == "PASS":
				short = promAnswer{why: promWhyOnDeclaration}
			case plain.why == promWhyImage || plain.why == promWhyNoContainer:
				short = declared
			}
			if short.expired {
				gap(scanreport.GapEvidenceExpired, id, short.claim.EvidenceFreshness)
			} else {
				gap(scanreport.GapRuleNotDecided, id, short.why)
			}
			continue
		}
		if report.Provenance.EngineContractDigest == "" {
			report.Provenance.EngineContractDigest = used.contract
		}
		decided = true
	}
	if decided {
		report.Notes = append(report.Notes, promNote)
	}
	if excluded > 0 {
		if report.TrustPolicy == nil {
			report.TrustPolicy = &scanreport.TrustPolicy{RequiredBasis: policy.Bases()}
		}
		report.TrustPolicy.ExcludedRules += excluded
	}
	return nil
}

// promIncomplete reports whether part of the manifests was not read: an omitted
// document, a list with more items elsewhere, or an object holding unflattened
// items.
func promIncomplete(workspace intake.Workspace) bool {
	if len(workspace.Omissions) > 0 {
		return true
	}
	for _, document := range workspace.Documents {
		if _, items := document.Value["items"].([]any); items {
			return true
		}
		if document.Source.Item >= 0 && cncfprepare.ListMayBeIncomplete(document.ListMetadata) {
			return true
		}
	}
	return false
}

// promInputs are the prepared engine inputs of every candidate the fact has,
// and the reason to give when they are not decided alike. An entry a reader
// does not support gives that reason; a reader error makes the list empty.
func promInputs(fact string, raw []byte, sections cncfprepare.PrometheusSections, from, to string) ([][]byte, string) {
	var prepared []cncfprepare.Prepared
	var failed bool
	add := func(p cncfprepare.Prepared, err error) {
		failed = failed || err != nil
		prepared = append(prepared, p)
	}
	why := promWhyRemote
	switch fact {
	case cncfprepare.PrometheusScrapeKeyFact:
		why = promWhyScrape
		for i, entry := range sections.ScrapeConfigs {
			add(cncfprepare.PreparePrometheusScrapeConfig(entry, sections.ScrapeJobs[i], from, to, true, true))
		}
	case cncfprepare.PrometheusAlertmanagerAPIVersionFact:
		why = promWhyAlert
		for _, entry := range sections.Alertmanagers {
			add(cncfprepare.PreparePrometheusAlertmanagerConfig(entry, from, to, true, true))
		}
	default:
		// The requirement is the caller's: both values are candidates.
		// The file is parsed once, not once for each entry.
		file := cncfprepare.ReadPrometheusRemoteWrites(raw)
		for _, name := range sections.RemoteWriteNames {
			for _, required := range []bool{true, false} {
				add(file.Prepare(name, from, to, true, true, &required))
			}
		}
	}
	if len(prepared) == 0 {
		return nil, promWhyNone
	}
	if failed {
		return nil, promWhyReader
	}
	// Each input is evaluated once, however many entries give it.
	var out [][]byte
	seen := map[string]bool{}
	for _, p := range prepared {
		if p.State != cncfprepare.StatePrepared {
			why = promWhyReader
		}
		if !seen[string(p.CanonicalInputJSON)] {
			seen[string(p.CanonicalInputJSON)] = true
			out = append(out, p.CanonicalInputJSON)
		}
	}
	return out, why
}

func promFinding(rule cncfcheck.ScanRule, claim constraintengine.Claim, ref scanreport.HopRef, locations []scanreport.Location) scanreport.Finding {
	finding := scanreport.Finding{
		RuleID: rule.Scope.ID, Component: promConfigSlug, Hop: ref, Title: title(rule.Description), Fix: rule.NextAction, Match: "anchor",
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
		RuleDigest: claim.RuleDigest, Locations: append([]scanreport.Location{}, locations...),
	}
	if claim.SubjectMatch != nil {
		finding.Match = claim.SubjectMatch.Mode
	}
	markCrossing(&finding, rule, claim, false)
	if claim.EvidenceExtractor != nil {
		finding.Extractor = claim.EvidenceExtractor.ID + "@" + claim.EvidenceExtractor.Version
	}
	return finding
}
