// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// A configuration check reads one fact from the manifests: whether they
// configure a certain setting. Scan holds no rule and no verdict: the rules
// that read the fact, and what they say about which release, come from the
// knowledge the scan selected, and without such a rule nothing is read. Like a
// project check it can only add a blocker or name what stays open:
//
//   - the setting is read only from what a workload in the input really reads,
//     and that workload runs a known image at the current or the target release
//     line;
//   - only a setting that was seen is declared to the rule. Its absence is
//     never declared, so there is no pass and the component is never covered;
//   - every doubt leaves the rule open. No configuration value is written to
//     the report.

const (
	unreadNoLineWorkload  = "no workload in the input runs the reviewed image at the current or the target release line"
	unreadNoArgoConfig    = "argocd-cm is not in the input in the namespace of the workload"
	unreadArgoLabel       = "argocd-cm does not carry the label Argo CD requires to read it"
	unreadArgoRepoSecrets = "the input holds repository Secrets, so the setting may already be migrated"
)

// configReader reads one fact from the manifests: the objects that show the
// setting, and why something could not be read.
type configReader func(manifests intake.Workspace, u UnknownComponent) (found []scanreport.Location, unread []string)

// configReaders are the facts scan can read, by fact id.
var configReaders = map[string]configReader{
	"component.argo_cd.config_map_repositories_configured": readArgoRepositories,
}

// runConfigChecks evaluates the knowledge rules that apply to the declared
// pair and read one fact scan can read. It returns false, and changes nothing,
// when there is no such rule.
func runConfigChecks(report *scanreport.Report, knowledge Knowledge, manifests intake.Workspace, slug, component, from, to string, policy cncfcheck.TrustPolicy, now time.Time) (bool, error) {
	if from == "" || to == "" {
		return false, nil
	}
	u := UnknownComponent{Component: slug, current: from, target: to}
	command := "prufyx check cncf --project " + slug + " --input FILE --now TIME"
	ran := false
	for _, rule := range knowledge.Rules(slug) {
		if len(rule.Facts) != 1 || rule.Notice || rule.Chart != nil || rule.Scope.Component != component || rule.Scope.Transition.Match(from, to) == constraintengine.MatchNone {
			continue
		}
		fact := rule.Facts[0]
		read, fed := configReaders[fact]
		if !fed {
			continue
		}
		ran = true
		var unread []string
		leave := func(reason string) {
			if !slices.Contains(unread, reason) {
				unread = append(unread, reason)
				report.Gaps = append(report.Gaps, scanreport.NewGap(slug, nil, scanreport.GapProjectCheckOpen, rule.Scope.ID, reason, command))
			}
		}
		if !policy.Admits(rule.Basis) {
			report.Gaps = append(report.Gaps, scanreport.NewGap(slug, nil, scanreport.GapRuleTrustPolicy, rule.Scope.ID, rule.Basis))
			continue
		}
		if !rendered(manifests) {
			leave(unreadNotRendered)
			continue
		}
		found, reasons := read(manifests, u)
		for _, reason := range reasons {
			leave(reason)
		}
		if len(found) == 0 {
			continue
		}
		input, err := cncfprepare.PrepareConfiguredSetting(component, from, to, fact)
		if err != nil {
			return false, ErrIntegrity
		}
		evaluation, err := knowledge.Evaluate(policy, slug, []string{fact}, input, now)
		if errors.Is(err, ErrRefused) {
			leave(unreadNoAnswer)
			continue
		}
		if err != nil {
			return false, ErrIntegrity
		}
		decided := false
		for _, claim := range evaluation.Claims {
			if claim.RuleID != rule.Scope.ID {
				continue
			}
			if !customResourceClaimValid(rule, claim, policy) {
				return false, ErrIntegrity
			}
			decided = true
			switch {
			case claim.Status == "BLOCKED":
				finding := scanreport.Finding{
					RuleID: claim.RuleID, Component: slug, Hop: scanreport.HopRef{Index: 1, From: from, To: to},
					Title: title(rule.Description), Fix: claim.NextAction, Match: "anchor",
					Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
					RuleDigest: claim.RuleDigest, Locations: found,
				}
				if claim.SubjectMatch != nil {
					finding.Match = claim.SubjectMatch.Mode
				}
				report.Findings = append(report.Findings, finding)
			case reasonOutcomes[claim.ReasonCode].gap == scanreport.GapEvidenceExpired:
				report.Gaps = append(report.Gaps, scanreport.NewGap(slug, nil, scanreport.GapEvidenceExpired, rule.Scope.ID, claim.ReasonCode))
			default:
				leave(unreadNoAnswer + " (" + claim.ReasonCode + ")")
			}
		}
		if !decided {
			leave(unreadNoAnswer)
		}
	}
	return ran, nil
}

// lineContainers is runningContainers for any release of the current or the
// target line: the image tag is X.Y.Z, with or without a leading "v".
func lineContainers(manifests intake.Workspace, u UnknownComponent, repositories ...string) []runningContainer {
	line := func(version string) string {
		if !validVersion(version) {
			return ""
		}
		parts := strings.SplitN(version, ".", 3)
		return parts[0] + "." + parts[1]
	}
	lines := []string{line(u.current), line(u.target)}
	var out []runningContainer
	for _, document := range manifests.Documents {
		if document.APIVersion != "apps/v1" || !workloadKinds[document.Kind] {
			continue
		}
		spec, _ := document.Value["spec"].(map[string]any)
		template, _ := spec["template"].(map[string]any)
		pod, _ := template["spec"].(map[string]any)
		containers, _ := pod["containers"].([]any)
		for _, item := range containers {
			container, _ := item.(map[string]any)
			image, _ := container["image"].(string)
			repository, ok := repositoryOf(image)
			if !ok || !slices.Contains(repositories, repository) {
				continue
			}
			name, _, _ := strings.Cut(image, "@")
			colon := strings.LastIndexByte(name, ':')
			if colon <= strings.LastIndexByte(name, '/') {
				continue
			}
			tag := line(strings.TrimPrefix(name[colon+1:], "v"))
			if tag == "" || !slices.Contains(lines, tag) {
				continue
			}
			out = append(out, runningContainer{workload: document, container: container, pod: pod})
		}
	}
	return out
}

const argoRepositorySecretLabel = "argocd.argoproj.io/secret-type"

// holdsArgoRepositorySecret reports that some object of the input is, or
// writes, a repository Secret: its label stands somewhere in the object.
func holdsArgoRepositorySecret(manifests intake.Workspace) bool {
	held := false
	for _, document := range manifests.Documents {
		walkMaps(document.Value, 0, func(object map[string]any) {
			if value, ok := object[argoRepositorySecretLabel].(string); ok && (value == "repository" || value == "repo-creds") {
				held = true
			}
		})
	}
	return held
}

// readArgoRepositories reads the repositories key of argocd-cm in the
// namespace of an Argo CD workload.
func readArgoRepositories(manifests intake.Workspace, u UnknownComponent) (found []scanreport.Location, unread []string) {
	containers := lineContainers(manifests, u, "quay.io/argoproj/argocd", "docker.io/argoproj/argocd", "ghcr.io/argoproj/argo-cd/argocd")
	if len(containers) == 0 {
		return nil, []string{unreadNoLineWorkload}
	}
	seen := map[string]bool{}
	for _, running := range containers {
		namespace := running.workload.Namespace
		if repeated(manifests, running.workload) {
			unread = append(unread, unreadRepeated)
			continue
		}
		if seen[namespace] {
			continue
		}
		seen[namespace] = true
		present := false
		for _, document := range manifests.Documents {
			if document.APIVersion != "v1" || document.Kind != "ConfigMap" || document.Name != "argocd-cm" || document.Namespace != namespace {
				continue
			}
			present = true
			if repeated(manifests, document) {
				unread = append(unread, unreadRepeated)
				continue
			}
			metadata, _ := document.Value["metadata"].(map[string]any)
			labels, _ := metadata["labels"].(map[string]any)
			if labels["app.kubernetes.io/part-of"] != "argocd" {
				unread = append(unread, unreadArgoLabel)
				continue
			}
			data, _ := document.Value["data"].(map[string]any)
			value, set := data["repositories"]
			if !set {
				unread = append(unread, unreadNothingBlocking)
				continue
			}
			configured, ok := argoRepositoryList(value)
			switch {
			case !ok:
				unread = append(unread, unreadShape)
			case !configured:
				unread = append(unread, unreadNothingBlocking)
			case holdsArgoRepositorySecret(manifests):
				unread = append(unread, unreadArgoRepoSecrets)
			default:
				found = append(found, documentLocation(running.workload), documentLocation(document))
			}
		}
		if !present {
			unread = append(unread, unreadNoArgoConfig)
		}
	}
	return found, unread
}

// argoRepositoryList reads the YAML list the repositories key holds. configured
// is true only when every entry names a repository URL; ok is false for any
// other form than that or an empty list.
func argoRepositoryList(value any) (configured, ok bool) {
	text, isText := value.(string)
	if !isText {
		return false, false
	}
	var list []map[string]any
	if yaml.Unmarshal([]byte(text), &list) != nil {
		return false, false
	}
	for _, entry := range list {
		if url, isURL := entry["url"].(string); !isURL || url == "" {
			return false, false
		}
	}
	return len(list) > 0, true
}
