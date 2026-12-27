// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/projectcheck"
	"github.com/prufyx/prufyx/cli/internal/projectprepare"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Scan runs the project checks (`check project`) of a component on what the
// manifests hold. It can only add a blocker or name what stays open:
//
//   - a claim that blocks becomes a finding, and only when the facts were read
//     from the objects a workload in the input really reads;
//   - every other claim becomes a gap. Scan makes no pass from these checks and
//     the component is never covered.
//
// Nothing is assumed: an image default, a default setting, a Secret, a file the
// input does not hold and anything that could override what was read leave the
// check undecided. No configuration value is ever written to the report.

// The reasons a check is not decided. They are fixed texts: none holds a name
// or a value of the input.
const (
	unreadNotFed          = "scan does not read the facts of this check from manifests"
	unreadNotRendered     = "the input is not rendered or not fully read (kustomization, chart, template, variable, patches, link or list), so what is applied is not known"
	unreadRepeated        = "an object is in the input more than once, so which one is applied is not known"
	unreadNoWorkload      = "no workload in the input runs the reviewed image at the current or the target version"
	unreadCommand         = "the container sets its own command or arguments, so what it reads is not known"
	unreadEnvironment     = "the container environment can change what is read (envFrom, valueFrom or a configuration variable)"
	unreadNotMounted      = "no ConfigMap is mounted at the configuration file the workload reads"
	unreadNotConfigMap    = "what is mounted at the configuration file is not a ConfigMap volume"
	unreadMounts          = "the volume mounts over the configuration file cannot be resolved"
	unreadNoConfigMap     = "the mounted ConfigMap is not in the input with that key in the workload's namespace"
	unreadShape           = "the configuration was found but the check cannot read it exactly (form, version pair or an omitted setting)"
	unreadNoResource      = "no MariaDB resource of k8s.mariadb.com is in the input"
	unreadNothingBlocking = "what the workload reads was read and this rule found nothing to block, which is not a pass"
	unreadNoAnswer        = "what the workload reads was read; the rule neither blocked nor passed"
	// Grafana applies an environment variable only over a key its configuration
	// already holds, and its defaults hold no [alerting] section.
	unreadVariableNoFile = "; GF_ALERTING_ENABLED takes effect only over an [alerting] enabled key of that file, so it decides nothing"
	unreadVariableNoKey  = "GF_ALERTING_ENABLED is set, but the grafana.ini the workload reads has no [alerting] enabled key for it to override, so the setting is not decided"
)

// projectReading is one set of facts read from the manifests: the canonical
// input of the check and the objects it was read from.
type projectReading struct {
	input     []byte
	locations []scanreport.Location
}

// projectRun is what the project checks of one component did.
type projectRun struct {
	component string
	// named is set when a reviewed check names the declared pair, or the
	// target of a component without a current version; evaluated when a rule
	// was evaluated on what the manifests hold.
	named, evaluated bool
	// blocked are the rules that gave a finding; excluded the rules whose
	// blocker the trust policy left out.
	blocked, excluded []string
}

// noteProjectChecks words, for a component scan already reports on, what its
// project checks did. generic is the line "not evaluated by scan", when the
// component has one: it gives way. A component another check read has none, and
// is only told that no project check was run.
func noteProjectChecks(report *scanreport.Report, run projectRun, declared UnknownComponent, generic string) {
	// Without a current version a check is named but not run, and its own gap
	// says so.
	if !run.named || declared.current == "" {
		return
	}
	at := slices.IndexFunc(report.Gaps, func(g scanreport.Gap) bool {
		return g.Component == run.component && g.Hop == nil && g.Detail == generic
	})
	var key scanreport.GapKey
	switch {
	case at >= 0 && run.evaluated:
		key = scanreport.GapProjectChecksOnly
	case at >= 0:
		key = scanreport.GapProjectChecksNotRun
	case !run.evaluated:
		key, at = scanreport.GapProjectChecksNotRunBeside, len(report.Gaps)
		report.Gaps = append(report.Gaps, scanreport.Gap{})
	default:
		return
	}
	report.Gaps[at] = scanreport.NewGap(run.component, nil, key, run.component, spanOf(declared))
}

// finishProjectChecks does what needs every component evaluated. A project
// check names the whole pair, so on a path of several hops its finding is one
// of the whole upgrade, not of the first hop. The rules the trust policy left
// out are counted here, after every other count is set.
func finishProjectChecks(report *scanreport.Report, runs []projectRun, policy cncfcheck.TrustPolicy) {
	for _, run := range runs {
		if len(run.excluded) > 0 {
			if report.TrustPolicy == nil {
				report.TrustPolicy = &scanreport.TrustPolicy{RequiredBasis: policy.Bases()}
			}
			report.TrustPolicy.ExcludedRules += len(run.excluded)
		}
		if !slices.ContainsFunc(report.Paths, func(p scanreport.Path) bool { return p.Component == run.component && len(p.Hops) > 1 }) {
			continue
		}
		for i := range report.Findings {
			finding := &report.Findings[i]
			if finding.Component == run.component && slices.Contains(run.blocked, finding.RuleID) {
				finding.Hop.WholeUpgrade = true
			}
		}
	}
}

// runProjectChecks runs the project checks of a component. Its result is not
// named, and nothing changes, when no reviewed check names the declared pair.
// listed is set for a component scan already reports on (its custom-resource
// versions): its inventory entry and its own gaps stand. Without it the
// component has no other scan knowledge and is added here.
func runProjectChecks(report *scanreport.Report, manifests intake.Workspace, u UnknownComponent, listed bool, now time.Time, policy cncfcheck.TrustPolicy) (projectRun, error) {
	run := projectRun{component: u.Component}
	if u.target == "" || u.chart != "" {
		return run, nil
	}
	identities, err := projectcheck.EmbeddedRuleIdentities()
	if err != nil {
		return run, ErrIntegrity
	}
	var rules []projectcheck.RuleIdentity
	toTarget := false
	for _, identity := range identities {
		if identity.Project != u.Component || identity.Kind != "" {
			continue
		}
		toTarget = toTarget || identity.To == u.target
		if u.current != "" && identity.Transition().Match(u.current, u.target) != constraintengine.MatchNone {
			rules = append(rules, identity)
		}
	}
	if u.current == "" {
		if !toTarget {
			return run, nil
		}
		// One line says what happened: not the general "no knowledge" one.
		if !listed {
			addProjectComponent(report, u)
		}
		report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapProjectCheckNoCurrent, u.Component, u.target))
		run.named = true
		return run, nil
	}
	if len(rules) == 0 {
		return run, nil
	}
	run.named = true
	descriptions, err := projectcheck.EmbeddedRuleDescriptions()
	if err != nil {
		return run, ErrIntegrity
	}
	// only is the gap that says what ran, worded once the rules are through.
	only := -1
	if !listed {
		addProjectComponent(report, u)
		only = len(report.Gaps)
		report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapProjectChecksOnly, u.Component, spanOf(u)))
		addSetAsideOrderLimit(report, u)
	}

	// open collects the rules left open, by reason and command, so that one
	// gap names all of them.
	type openKey struct{ reason, command string }
	var order []openKey
	open := map[openKey][]string{}
	leave := func(rule, reason string) {
		key := openKey{reason, projectCommand(u, rule)}
		if _, seen := open[key]; !seen {
			order = append(order, key)
		}
		if !slices.Contains(open[key], rule) {
			open[key] = append(open[key], rule)
		}
	}
	packNoted := false
	// fields are the settings the read configurations hold that no check reads.
	fields := map[string]bool{}
	for _, rule := range rules {
		readings, unread := readProjectFacts(manifests, u, rule.RuleID, fields)
		for _, reason := range unread {
			leave(rule.RuleID, reason)
		}
		var finding *scanreport.Finding
		for _, reading := range readings {
			checked, err := evaluateProjectRule(u.Component, rule.RuleID, reading.input, now)
			if err != nil {
				return run, err
			}
			run.evaluated = true
			if !packNoted {
				packNoted = true
				report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteProjectCheckPack, u.Component, checked.KnowledgePackDigest))
			}
			decided := false
			for _, claim := range checked.Check.Claims {
				if claim.RuleID != rule.RuleID || claim.IsVerdictNeutral() {
					continue
				}
				decided = true
				switch {
				case claim.Status == "BLOCKED" && !policy.Admits(claim.EvidenceBasis):
					if !slices.Contains(run.excluded, rule.RuleID) {
						run.excluded = append(run.excluded, rule.RuleID)
					}
					report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapRuleTrustPolicy, rule.RuleID, constraintengine.EffectiveBasis(claim.EvidenceBasis)))
				case claim.Status == "BLOCKED":
					if finding == nil {
						report.Findings = append(report.Findings, projectFinding(u, claim, descriptions[rule.RuleID]))
						finding = &report.Findings[len(report.Findings)-1]
						run.blocked = append(run.blocked, rule.RuleID)
					}
					for _, location := range reading.locations {
						if !slices.Contains(finding.Locations, location) {
							finding.Locations = append(finding.Locations, location)
						}
					}
				case claim.Status == "PASS" || claim.ReasonCode == "RULE_APPLICABILITY_NOT_MATCHED":
					leave(rule.RuleID, unreadNothingBlocking)
				case reasonOutcomes[claim.ReasonCode].gap == scanreport.GapEvidenceExpired:
					report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapEvidenceExpired, rule.RuleID, claim.ReasonCode))
				default:
					// The facts were read, and the engine still gives no
					// answer (an order limit withholds every pass, say).
					leave(rule.RuleID, unreadNoAnswer+" ("+claim.ReasonCode+")")
				}
			}
			if !decided {
				leave(rule.RuleID, unreadShape)
			}
		}
	}
	for _, field := range slices.Sorted(maps.Keys(fields)) {
		report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapProjectFieldNotRead, u.Component, field))
	}
	for _, key := range order {
		names := open[key][0]
		if n := len(open[key]); n > 1 {
			names += " and " + strconv.Itoa(n-1) + " more"
		}
		report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapProjectCheckOpen, names, key.reason, key.command))
	}
	if only >= 0 && !run.evaluated {
		report.Gaps[only] = scanreport.NewGap(u.Component, nil, scanreport.GapProjectChecksNotRun, u.Component, spanOf(u))
	}
	return run, nil
}

// addProjectComponent puts a component that only a project check knows in the
// inventory, never covered.
func addProjectComponent(report *scanreport.Report, u UnknownComponent) {
	component := scanreport.Component{
		Name: u.Component, Current: u.current, CurrentSource: u.currentSource,
		Target: u.target, TargetSource: u.targetSource,
	}
	if isCommunity(u.Component) {
		component.Catalog = cncfcheck.CatalogCommunity
		report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteCommunityCatalog, u.Component))
	}
	report.Inventory = append(report.Inventory, component)
}

// declaredOfComponent is the declaration of an inventory entry.
func declaredOfComponent(slug string, component scanreport.Component) UnknownComponent {
	return UnknownComponent{
		Component: slug, current: component.Current, currentSource: component.CurrentSource,
		target: component.Target, targetSource: component.TargetSource,
	}
}

// evaluateProjectRule evaluates the check as `check project` does.
func evaluateProjectRule(slug, rule string, input []byte, now time.Time) (projectcheck.Report, error) {
	var checked projectcheck.Report
	var err error
	if slug == projectprepare.LokiProject {
		checked, err = projectcheck.CheckRule(slug, input, now, rule)
	} else {
		checked, err = projectcheck.CheckNative(slug, input, now)
	}
	if err != nil {
		return projectcheck.Report{}, ErrIntegrity
	}
	if _, err := projectcheck.MarshalReport(checked); err != nil {
		return projectcheck.Report{}, ErrIntegrity
	}
	return checked, nil
}

func projectFinding(u UnknownComponent, claim constraintengine.Claim, description string) scanreport.Finding {
	finding := scanreport.Finding{
		RuleID: claim.RuleID, Component: u.Component, Hop: scanreport.HopRef{Index: 1, From: u.current, To: u.target},
		Title: title(description), Fix: claim.NextAction, Match: "anchor",
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
		RuleDigest: claim.RuleDigest, Locations: []scanreport.Location{},
	}
	if claim.SubjectMatch != nil {
		finding.Match = claim.SubjectMatch.Mode
	}
	if claim.EvidenceExtractor != nil {
		finding.Extractor = claim.EvidenceExtractor.ID + "@" + claim.EvidenceExtractor.Version
	}
	return finding
}

// projectCommand is the `check project` call that decides the rule from a
// file the user supplies.
func projectCommand(u UnknownComponent, rule string) string {
	input, declarations := "--effective-config FILE", "--effective-config-complete --precedence-resolved"
	switch u.Component {
	case projectprepare.LokiProject:
		if rule == projectprepare.LokiStructuredMetadataRuleID {
			input = "--loki-schema-config FILE"
		}
	case projectprepare.ArgoWorkflowsProject:
		input, declarations = "--workload FILE", "--workload-complete"
	case projectprepare.MariaDBOperatorProject:
		input, declarations = "--mariadb-resource FILE", "--resource-complete"
		if !projectprepare.IsMariaDBOperatorCRDPair(u.current, u.target) {
			declarations += " --pre-operator-update"
		}
	case projectprepare.MariaDBProject:
		declarations += " --upstream-distribution --require-innodb-defragmentation true|false"
	case projectprepare.CephProject:
		input, declarations = "--selected-osd-metadata FILE --selected-osd-id ID", "--selected-osd-metadata-complete"
	case projectprepare.FluentBitProject:
		declarations = "--effective-config-complete --current-default-was-used --preserve-http2-enabled"
		if strings.HasPrefix(u.target, "5.") {
			declarations = "--effective-config-complete --require-http2"
		}
	case projectprepare.KibanaProject:
		if u.target == "9.5.3" {
			declarations += " --full-status-without-monitor-required"
		}
	}
	return "prufyx check project --project " + u.Component + " " + input + " --from " + u.current + " --to " + u.target + " " + declarations + " --now TIME"
}

// readProjectFacts reads the facts of one rule from the manifests: the inputs
// to evaluate, and why something could not be read.
func readProjectFacts(manifests intake.Workspace, u UnknownComponent, rule string, fields map[string]bool) ([]projectReading, []string) {
	var read func() ([]projectReading, []string)
	switch {
	case u.Component == projectprepare.GrafanaProject:
		read = func() ([]projectReading, []string) { return readGrafana(manifests, u) }
	case u.Component == projectprepare.LokiProject:
		read = func() ([]projectReading, []string) { return readLoki(manifests, u, rule, fields) }
	case u.Component == projectprepare.ArgoWorkflowsProject:
		read = func() ([]projectReading, []string) { return readArgoWorkflows(manifests, u) }
	case u.Component == projectprepare.MariaDBOperatorProject && projectprepare.IsMariaDBOperatorCRDPair(u.current, u.target):
		read = func() ([]projectReading, []string) { return readMariaDBResources(manifests, u) }
	default:
		return nil, []string{unreadNotFed}
	}
	if !rendered(manifests) || overriddenByValues(manifests, u.Component) {
		return nil, []string{unreadNotRendered}
	}
	return read()
}

// rendered reports that nothing in the input says the manifests are not what
// is applied: no kustomization and no chart, read or not; no values file and no
// template file; no entry left unread that may override or repeat what was read
// (template or variable syntax, a removing patch, a link, a special file, a
// list that is not flattened); no template action that may write YAML; no
// deployer object that patches what it applies; and no read document whose text
// may still be substituted.
func rendered(manifests intake.Workspace) bool {
	if len(manifests.Auxiliary) > 0 || manifests.MayWrite {
		return false
	}
	for _, omission := range manifests.Omissions {
		if omission.OpenAction || omission.Overrides || overridingName(omission.Source.Display) || slices.Contains(holdingReasons, omission.Reason) {
			return false
		}
	}
	for _, document := range manifests.Documents {
		if overridingName(document.Source.Display) || strings.HasPrefix(document.APIVersion, "kustomize.config.k8s.io/") || carriesPatches(document) || maySubstitute(document) {
			return false
		}
	}
	return true
}

// overridingName reports a file name that says the file may change what is
// applied, whatever was read of it.
func overridingName(display string) bool {
	return intake.AuxiliaryName(display) || intake.ValuesName(display) || intake.TemplateName(display)
}

// overriddenByValues reports a deployer object whose Helm values may override
// what the component reads. Values taken from elsewhere are not known, so any
// such object counts; inline values count when the object names the component.
func overriddenByValues(manifests intake.Workspace, component string) bool {
	name := component
	switch component {
	case projectprepare.ArgoWorkflowsProject:
		name = "workflows"
	case projectprepare.MariaDBOperatorProject:
		name = "mariadb"
	}
	for _, document := range manifests.Documents {
		inline, outside := helmValues(document)
		if outside || inline && (mentions(document.Name, name) || mentions(document.Value["spec"], name)) {
			return true
		}
	}
	return false
}

// helmValues reports whether a Flux HelmRelease, an Argo CD Application or
// ApplicationSet, or a k3s HelmChart or HelmChartConfig carries Helm values
// inline, or takes them from outside the object.
func helmValues(document intake.Document) (inline, outside bool) {
	spec, _ := document.Value["spec"].(map[string]any)
	set := func(object map[string]any, fields ...string) bool {
		return slices.ContainsFunc(fields, func(field string) bool { _, ok := object[field]; return ok })
	}
	switch {
	case document.Kind == "HelmRelease" && strings.HasPrefix(document.APIVersion, "helm.toolkit.fluxcd.io/"):
		return set(spec, "values"), set(spec, "valuesFrom")
	case (document.Kind == "HelmChart" || document.Kind == "HelmChartConfig") && strings.HasPrefix(document.APIVersion, "helm.cattle.io/"):
		return set(spec, "valuesContent", "set"), set(spec, "valuesSecrets")
	case (document.Kind == "Application" || document.Kind == "ApplicationSet") && strings.HasPrefix(document.APIVersion, "argoproj.io/"):
		var walk func(any)
		walk = func(value any) {
			switch typed := value.(type) {
			case map[string]any:
				helm, _ := typed["helm"].(map[string]any)
				inline = inline || set(helm, "values", "valuesObject", "parameters")
				outside = outside || set(helm, "valueFiles", "fileParameters")
				for _, child := range typed {
					walk(child)
				}
			case []any:
				for _, child := range typed {
					walk(child)
				}
			}
		}
		walk(spec)
	}
	return inline, outside
}

// mentions reports whether a key or a string of value holds name, in any case.
func mentions(value any, name string) bool {
	switch typed := value.(type) {
	case string:
		return strings.Contains(strings.ToLower(typed), name)
	case map[string]any:
		for key, child := range typed {
			if mentions(key, name) || mentions(child, name) {
				return true
			}
		}
	case []any:
		return slices.ContainsFunc(typed, func(child any) bool { return mentions(child, name) })
	}
	return false
}

// holdingReasons are the reasons of an entry left unread that may override what
// was read, or hide a second copy of an object.
var holdingReasons = []intake.Reason{
	intake.ReasonTemplated, intake.ReasonUnparseable, intake.ReasonSymlinkNotFollowed,
	intake.ReasonNotRegularFile, intake.ReasonNestedList, intake.ReasonListShape,
}

// carriesPatches reports a Flux Kustomization, a Flux HelmRelease or an Argo CD
// Application that patches, with kustomize, what it applies.
func carriesPatches(document intake.Document) bool {
	spec, _ := document.Value["spec"].(map[string]any)
	switch {
	case document.Kind == "HelmRelease" && strings.HasPrefix(document.APIVersion, "helm.toolkit.fluxcd.io/"):
		renderers, _ := spec["postRenderers"].([]any)
		for _, item := range renderers {
			renderer, _ := item.(map[string]any)
			kustomize, _ := renderer["kustomize"].(map[string]any)
			for _, field := range []string{"patches", "patchesStrategicMerge", "patchesJson6902"} {
				if _, set := kustomize[field]; set {
					return true
				}
			}
		}
	case document.Kind == "Kustomization" && strings.HasPrefix(document.APIVersion, "kustomize.toolkit.fluxcd.io/"):
		for _, field := range []string{"patches", "patchesStrategicMerge", "patchesJson6902"} {
			if _, set := spec[field]; set {
				return true
			}
		}
	case document.Kind == "Application" && strings.HasPrefix(document.APIVersion, "argoproj.io/"):
		sources, _ := spec["sources"].([]any)
		for _, item := range append([]any{spec["source"]}, sources...) {
			source, _ := item.(map[string]any)
			kustomize, _ := source["kustomize"].(map[string]any)
			if _, set := kustomize["patches"]; set {
				return true
			}
		}
	}
	return false
}

// maySubstitute reports a read document that still holds syntax something may
// substitute before it is applied: a variable or a placeholder in the data of a
// ConfigMap, or a variable in a PrometheusRule. Alert templates in braces are
// Prometheus's own.
func maySubstitute(document intake.Document) bool {
	switch {
	case document.APIVersion == "v1" && document.Kind == "ConfigMap":
		return holdsText(document.Value["data"], "${", "{{")
	case document.Kind == "PrometheusRule" && strings.HasPrefix(document.APIVersion, "monitoring.coreos.com/"):
		return holdsText(document.Value, "${")
	}
	return false
}

// holdsText reports whether a string value holds one of the marks.
func holdsText(value any, marks ...string) bool {
	switch typed := value.(type) {
	case string:
		return slices.ContainsFunc(marks, func(mark string) bool { return strings.Contains(typed, mark) })
	case map[string]any:
		for _, child := range typed {
			if holdsText(child, marks...) {
				return true
			}
		}
	case []any:
		for _, child := range typed {
			if holdsText(child, marks...) {
				return true
			}
		}
	}
	return false
}

// repeated reports that another document may be the same object: same group,
// kind and name, in the same namespace or with one namespace left out.
func repeated(manifests intake.Workspace, object intake.Document) bool {
	group := func(apiVersion string) string {
		name, _, found := strings.Cut(apiVersion, "/")
		if !found {
			return ""
		}
		return name
	}
	count := 0
	for _, document := range manifests.Documents {
		if document.Kind == object.Kind && document.Name == object.Name && group(document.APIVersion) == group(object.APIVersion) &&
			(document.Namespace == object.Namespace || document.Namespace == "" || object.Namespace == "") {
			count++
		}
	}
	return count > 1
}

func documentLocation(document intake.Document) scanreport.Location {
	source := document.Source
	return scanreport.Location{File: source.Display, Document: source.Document, Item: source.Item, Line: source.Line, Kind: document.Kind, Namespace: document.Namespace, Name: document.Name}
}

// runningContainer is one regular container of a workload that runs a reviewed
// image at the current or the target version.
type runningContainer struct {
	workload  intake.Document
	container map[string]any
	pod       map[string]any
}

// runningContainers finds the containers of apps/v1 Deployments, StatefulSets
// and DaemonSets whose image is one of the repositories, tagged exactly with
// the current or the target version.
func runningContainers(manifests intake.Workspace, u UnknownComponent, repositories ...string) []runningContainer {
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
			if tag := name[colon+1:]; tag != u.current && tag != u.target {
				continue
			}
			out = append(out, runningContainer{workload: document, container: container, pod: pod})
		}
	}
	return out
}

// mountedFile returns the content of the file at target as the container reads
// it from a ConfigMap of the input, and that ConfigMap. reason is why it is not
// known; every doubt is a reason.
func mountedFile(manifests intake.Workspace, running runningContainer, target string) (content string, source intake.Document, reason string) {
	mounts, ok := objectList(running.container["volumeMounts"])
	if !ok {
		return "", source, unreadMounts
	}
	var mount map[string]any
	best := ""
	for _, candidate := range mounts {
		at, ok := candidate["mountPath"].(string)
		if !ok || !path.IsAbs(at) || path.Clean(at) != at {
			return "", source, unreadMounts
		}
		if at != target && !strings.HasPrefix(target, strings.TrimSuffix(at, "/")+"/") {
			continue
		}
		switch {
		case len(at) > len(best):
			mount, best = candidate, at
		case at == best:
			return "", source, unreadMounts
		}
	}
	if mount == nil {
		return "", source, unreadNotMounted
	}
	if _, set := mount["subPathExpr"]; set {
		return "", source, unreadMounts
	}
	// relative is the path of the file inside the volume.
	relative := ""
	subPath, hasSubPath := mount["subPath"]
	switch {
	case best == target:
		text, ok := subPath.(string)
		if !ok || text == "" {
			return "", source, unreadMounts
		}
		relative = text
	case best == path.Dir(target) && (!hasSubPath || subPath == ""):
		relative = path.Base(target)
	default:
		return "", source, unreadMounts
	}
	volumes, ok := objectList(running.pod["volumes"])
	if !ok {
		return "", source, unreadMounts
	}
	var volume map[string]any
	for _, candidate := range volumes {
		volumeName, named := candidate["name"].(string)
		mountName, _ := mount["name"].(string)
		if named && volumeName == mountName {
			if volume != nil {
				return "", source, unreadMounts
			}
			volume = candidate
		}
	}
	configMap, ok := volume["configMap"].(map[string]any)
	if !ok || len(volume) != 2 {
		return "", source, unreadNotConfigMap
	}
	name, ok := configMap["name"].(string)
	if !ok || name == "" {
		return "", source, unreadNotConfigMap
	}
	key := relative
	if raw, set := configMap["items"]; set {
		items, ok := objectList(raw)
		if !ok {
			return "", source, unreadMounts
		}
		key = ""
		for _, item := range items {
			if item["path"] == relative {
				if key != "" {
					return "", source, unreadMounts
				}
				key, _ = item["key"].(string)
			}
		}
		if key == "" {
			return "", source, unreadNoConfigMap
		}
	}
	found := false
	for _, document := range manifests.Documents {
		if document.APIVersion != "v1" || document.Kind != "ConfigMap" || document.Name != name || document.Namespace != running.workload.Namespace {
			continue
		}
		if repeated(manifests, document) {
			return "", source, unreadRepeated
		}
		data, _ := document.Value["data"].(map[string]any)
		if content, found = data[key].(string); found {
			source = document
		}
	}
	if !found {
		return "", intake.Document{}, unreadNoConfigMap
	}
	return content, source, ""
}

// objectList reads an absent value as an empty list and refuses anything but a
// list of objects.
func objectList(value any) ([]map[string]any, bool) {
	if value == nil {
		return nil, true
	}
	list, ok := value.([]any)
	if !ok {
		return nil, false
	}
	out := make([]map[string]any, 0, len(list))
	for _, item := range list {
		object, ok := item.(map[string]any)
		if !ok {
			return nil, false
		}
		out = append(out, object)
	}
	return out, true
}

// collect runs one reader over every running container: one reading or one
// reason each.
func collect(manifests intake.Workspace, containers []runningContainer, one func(runningContainer) (projectReading, string)) (readings []projectReading, unread []string) {
	if len(containers) == 0 {
		return nil, []string{unreadNoWorkload}
	}
	for _, running := range containers {
		if repeated(manifests, running.workload) {
			unread = append(unread, unreadRepeated)
			continue
		}
		reading, reason := one(running)
		if reason != "" {
			unread = append(unread, reason)
			continue
		}
		readings = append(readings, reading)
	}
	return readings, unread
}

const grafanaConfigPath = "/etc/grafana/grafana.ini"

// grafanaAlertingVariable reads the container environment: the value of
// GF_ALERTING_ENABLED, which overrides a key the file holds, when it is set
// literally.
// reason is set when the environment can change what is read in a way the
// manifests do not show.
func grafanaAlertingVariable(container map[string]any) (value, reason string) {
	if from, ok := objectList(container["envFrom"]); !ok || len(from) > 0 {
		return "", unreadEnvironment
	}
	variables, ok := objectList(container["env"])
	if !ok {
		return "", unreadEnvironment
	}
	seen := false
	for _, variable := range variables {
		name, ok := variable["name"].(string)
		literal, isText := variable["value"].(string)
		_, indirect := variable["valueFrom"]
		switch {
		case !ok:
			return "", unreadEnvironment
		case name == "GF_ALERTING_ENABLED":
			if seen || indirect || !isText || literal != "true" && literal != "false" {
				return "", unreadEnvironment
			}
			seen, value = true, literal
		case strings.HasPrefix(name, "GF_ALERTING_ENABLED"):
			return "", unreadEnvironment
		case name == "GF_PATHS_CONFIG":
			if indirect || literal != grafanaConfigPath {
				return "", unreadEnvironment
			}
		case strings.HasPrefix(name, "GF_PATHS_CONFIG"):
			return "", unreadEnvironment
		}
	}
	return value, ""
}

func readGrafana(manifests intake.Workspace, u UnknownComponent) ([]projectReading, []string) {
	containers := runningContainers(manifests, u, "docker.io/grafana/grafana", "docker.io/grafana/grafana-oss", "docker.io/grafana/grafana-enterprise")
	return collect(manifests, containers, func(running runningContainer) (projectReading, string) {
		_, command := running.container["command"]
		arguments, ok := running.container["args"].([]any)
		if command || running.container["args"] != nil && (!ok || len(arguments) > 0) {
			return projectReading{}, unreadCommand
		}
		variable, reason := grafanaAlertingVariable(running.container)
		if reason != "" {
			return projectReading{}, reason
		}
		content, source, reason := mountedFile(manifests, running, grafanaConfigPath)
		if reason != "" {
			if variable != "" {
				reason += unreadVariableNoFile
			}
			return projectReading{}, reason
		}
		reading := projectReading{locations: []scanreport.Location{documentLocation(running.workload), documentLocation(source)}}
		if variable != "" {
			present, err := projectprepare.GrafanaAlertingKeyPresent([]byte(content))
			if err != nil {
				return projectReading{}, unreadShape
			}
			if !present {
				return projectReading{}, unreadVariableNoKey
			}
			// The variable wins over the value of the key.
			content = "[alerting]\nenabled = " + variable + "\n"
		}
		prepared, err := projectprepare.PrepareEffectiveConfig(u.Component, []byte(content), u.current, u.target, true, true)
		if err != nil || prepared.State != "PREPARED" {
			return projectReading{}, unreadShape
		}
		reading.input = prepared.CanonicalInputJSON
		return reading, ""
	})
}

const lokiImageConfigPath = "/etc/loki/local-config.yaml"

// lokiConfigPath is the configuration file the container's arguments name. Any
// argument that can override a setting of the file is a doubt, so only the
// file, the target and the environment expansion switch are accepted. The
// image's default file is read only without any argument: arguments replace the
// image's default arguments, which are what name that file.
func lokiConfigPath(container map[string]any) (string, bool) {
	if _, command := container["command"]; command {
		return "", false
	}
	if container["args"] == nil {
		return lokiImageConfigPath, true
	}
	list, ok := container["args"].([]any)
	if !ok {
		return "", false
	}
	file := ""
	for index := 0; index < len(list); index++ {
		argument, ok := list[index].(string)
		if !ok || strings.Contains(argument, "$") {
			return "", false
		}
		name, value, inline := strings.Cut(argument, "=")
		name = strings.TrimPrefix(strings.TrimPrefix(name, "-"), "-")
		if !strings.HasPrefix(argument, "-") {
			return "", false
		}
		switch name {
		case "config.file":
			if !inline {
				if index+1 >= len(list) {
					return "", false
				}
				index++
				if value, ok = list[index].(string); !ok || strings.Contains(value, "$") {
					return "", false
				}
			}
			if file != "" || !path.IsAbs(value) || path.Clean(value) != value {
				return "", false
			}
			file = value
		case "target", "config.expand-env":
			if !inline {
				return "", false
			}
		default:
			return "", false
		}
	}
	if file == "" {
		if len(list) > 0 {
			return "", false
		}
		file = lokiImageConfigPath
	}
	return file, true
}

// lokiUnreadFields notes the shipper settings of the shared store, which the
// reviewed rule (the compactor mapping only) does not read. Only the fixed
// field names are kept, never a value.
func lokiUnreadFields(content string, fields map[string]bool) {
	var config map[string]any
	if yaml.Unmarshal([]byte(content), &config) != nil {
		return
	}
	storage, _ := config["storage_config"].(map[string]any)
	for _, shipper := range []string{"boltdb_shipper", "tsdb_shipper"} {
		settings, _ := storage[shipper].(map[string]any)
		for _, name := range []string{"shared_store", "shared_store_key_prefix"} {
			if _, set := settings[name]; set {
				fields["storage_config."+shipper+"."+name] = true
			}
		}
	}
}

func readLoki(manifests intake.Workspace, u UnknownComponent, rule string, fields map[string]bool) ([]projectReading, []string) {
	containers := runningContainers(manifests, u, "docker.io/grafana/loki")
	return collect(manifests, containers, func(running runningContainer) (projectReading, string) {
		file, ok := lokiConfigPath(running.container)
		if !ok {
			return projectReading{}, unreadCommand
		}
		content, source, reason := mountedFile(manifests, running, file)
		if reason != "" {
			return projectReading{}, reason
		}
		lokiUnreadFields(content, fields)
		var prepared projectprepare.Prepared
		var err error
		if rule == projectprepare.LokiStructuredMetadataRuleID {
			// The target default of an omitted setting is never assumed.
			prepared, err = projectprepare.PrepareLokiStructuredMetadata([]byte(content), u.current, u.target, true, true, false)
		} else {
			prepared, err = projectprepare.PrepareEffectiveConfig(u.Component, []byte(content), u.current, u.target, true, true)
		}
		if err != nil || prepared.State != "PREPARED" {
			return projectReading{}, unreadShape
		}
		return projectReading{input: prepared.CanonicalInputJSON, locations: []scanreport.Location{documentLocation(running.workload), documentLocation(source)}}, ""
	})
}

// readArgoWorkflows reads the argo-server Deployment itself; the preparation
// holds its image to the exact target release.
func readArgoWorkflows(manifests intake.Workspace, u UnknownComponent) (readings []projectReading, unread []string) {
	for _, document := range manifests.Documents {
		if document.APIVersion != "apps/v1" || document.Kind != "Deployment" {
			continue
		}
		raw, err := json.Marshal(document.Value)
		if err != nil {
			continue
		}
		prepared, err := projectprepare.PrepareWorkload(u.Component, raw, u.current, u.target, true)
		switch {
		case err != nil || prepared.State != "PREPARED":
			if hasArgoServer(document) {
				unread = append(unread, unreadShape)
			}
		case repeated(manifests, document):
			unread = append(unread, unreadRepeated)
		default:
			readings = append(readings, projectReading{input: prepared.CanonicalInputJSON, locations: []scanreport.Location{documentLocation(document)}})
		}
	}
	if len(readings) == 0 && len(unread) == 0 {
		unread = []string{unreadNoWorkload}
	}
	return readings, unread
}

// hasArgoServer reports that the Deployment holds the server's container.
func hasArgoServer(document intake.Document) bool {
	spec, _ := document.Value["spec"].(map[string]any)
	template, _ := spec["template"].(map[string]any)
	pod, _ := template["spec"].(map[string]any)
	containers, _ := pod["containers"].([]any)
	for _, item := range containers {
		container, _ := item.(map[string]any)
		if container["name"] == "argo-server" {
			return true
		}
	}
	return false
}

// readMariaDBResources reads every MariaDB resource of the input for the field
// checks of one CRD-family pair.
func readMariaDBResources(manifests intake.Workspace, u UnknownComponent) (readings []projectReading, unread []string) {
	for _, document := range manifests.Documents {
		if document.Kind != "MariaDB" || !strings.HasPrefix(document.APIVersion, "k8s.mariadb.com/") {
			continue
		}
		if repeated(manifests, document) {
			unread = append(unread, unreadRepeated)
			continue
		}
		raw, err := json.Marshal(document.Value)
		// A null or a patch directive under spec deletes the field it names.
		spec, set := document.Value["spec"]
		if err != nil || set && intake.RemovesSetting(spec) {
			unread = append(unread, unreadShape)
			continue
		}
		prepared, err := projectprepare.PrepareMariaDBOperatorResource(raw, u.current, u.target, true, false)
		if err != nil || prepared.State != "PREPARED" {
			unread = append(unread, unreadShape)
			continue
		}
		readings = append(readings, projectReading{input: prepared.CanonicalInputJSON, locations: []scanreport.Location{documentLocation(document)}})
	}
	if len(readings) == 0 && len(unread) == 0 {
		unread = []string{unreadNoResource}
	}
	return readings, unread
}
