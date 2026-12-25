// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// HumanOptions selects the optional human sections.
type HumanOptions struct {
	ShowPasses bool
	Verbose    bool
}

// maxLocations is how many locations a finding prints before collapsing.
const maxLocations = 5

// MarshalJSON renders the report as one line of JSON and a newline.
func MarshalJSON(report Report) ([]byte, error) {
	raw, err := json.Marshal(report)
	if err != nil {
		return nil, err
	}
	return append(escapeJSON(raw), '\n'), nil
}

// DecodeJSON reads a report strictly: unknown members and trailing data are
// errors.
func DecodeJSON(raw []byte) (Report, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var report Report
	if err := decoder.Decode(&report); err != nil {
		return Report{}, err
	}
	if decoder.More() {
		return Report{}, fmt.Errorf("trailing data after the report")
	}
	return report, nil
}

// Human renders the report for a terminal. The headline comes first. No
// colour is used.
func Human(report Report, options HumanOptions) []byte {
	var out bytes.Buffer
	line := func(format string, args ...any) { fmt.Fprintf(&out, format+"\n", sanitizeArgs(args)...) }
	line("%s", report.Headline)
	if policy := report.TrustPolicy; policy != nil {
		if policy.ExcludedRules > 0 {
			line(labelTrustExcluded, strings.Join(policy.RequiredBasis, ", "), policy.ExcludedRules)
		}
		if policy.ExcludedLeadRules > 0 {
			line(labelTrustLeads, policy.ExcludedLeadRules)
		}
	}
	consensus := 0
	for _, finding := range report.Findings {
		if finding.Basis == "consensus" {
			consensus++
		}
	}
	if consensus > 0 {
		line(labelConsensus, consensus)
	}

	for _, path := range report.Paths {
		line("")
		line("%s", pathLabel(report, path))
		// The answer of a step that is not allowed comes before anything a
		// part of the way says.
		refused := path.Jump != nil && path.Jump.StepNotAllowed != ""
		if refused {
			for _, text := range JumpLines(path.Component, path.From, path.To, *path.Jump) {
				line("%s", text)
			}
		}
		if options.Verbose {
			for _, hop := range path.Hops {
				status := hop.Status
				if len(hop.Reasons) > 0 {
					status += " (" + strings.Join(hop.Reasons, ", ") + ")"
				}
				line(labelHopStatus, hop.Index, hop.From.String(), hop.To.String(), status)
			}
		}
		for _, finding := range report.Findings {
			if finding.Component == path.Component {
				writeFinding(&out, finding, options, sharedCitations(report.Findings))
			}
		}
		for _, text := range familyLines(path) {
			line("%s", text)
		}
		for _, text := range patchStepStatements(path) {
			line("  %s", text)
		}
		if path.Jump != nil && !refused {
			for _, text := range JumpLines(path.Component, path.From, path.To, *path.Jump) {
				line("%s", text)
			}
		}
	}
	for _, finding := range report.Findings {
		if !hasPath(report.Paths, finding.Component) {
			writeFinding(&out, finding, options, sharedCitations(report.Findings))
		}
	}

	if len(report.Gaps) > 0 {
		line("")
		line(labelNotChecked, len(report.Gaps))
		for _, gap := range report.Gaps {
			line("  %s   %s - %s", gapScope(gap), gap.Detail, gap.Action)
		}
	}
	if dropped := droppedDocuments(report); len(dropped) > 0 {
		line("")
		line(labelDroppedDocuments, len(dropped))
		for _, d := range dropped {
			object := d.object
			if object != "" {
				object = "  " + object
			}
			line("  %s%s   %s", d.place, object, d.status)
		}
	}
	if len(report.CustomResources) > 0 {
		line("")
		line("CUSTOM RESOURCES (%d)", len(report.CustomResources))
		for i, cr := range report.CustomResources {
			if i == maxCustomResourceLines {
				line("  and %d more (see --format json)", len(report.CustomResources)-i)
				break
			}
			name := short(cr.Name)
			if name == "" {
				name = labelNoName
			}
			if cr.Namespace != "" {
				name = short(cr.Namespace) + "/" + name
			}
			state := cr.Status
			if cr.Verdict != "" {
				state += " " + cr.Verdict
			}
			if cr.Reason != "" {
				state += " (" + cr.Reason + ")"
			}
			line("  %s %s %s   %s - %s", cr.APIVersion, cr.Kind, name, state, cr.Next)
		}
	}
	if len(report.Notices) > 0 {
		line("")
		line(labelNotices, len(report.Notices))
		for _, notice := range report.Notices {
			if notice.Established {
				line("  %s %s   "+labelNoticeRule, notice.Component, hopLabel(notice.Hop), notice.RuleID)
				line("    "+labelNoticeBefore, notice.Text)
			} else {
				line("  %s %s   "+labelNoticeUnresolved, notice.Component, hopLabel(notice.Hop), notice.RuleID, notice.Reason)
				line("    "+labelNoticeNext, notice.Text)
			}
		}
	}
	if len(report.Unsupported) > 0 {
		line("")
		line(labelUnsupported, len(report.Unsupported))
		for _, entry := range report.Unsupported {
			line("  %s %s   "+labelUnsupportedRule, entry.Component, hopLabel(entry.Hop), entry.RuleID, entry.Reason)
			line("    "+labelFix, entry.Fix)
		}
	}
	if len(report.Leads) > 0 {
		line("")
		line(labelLeads, len(report.Leads))
		for _, lead := range report.Leads {
			line("  %s %s   "+labelLeadRule, lead.Component, hopLabel(lead.Hop), lead.RuleID)
			line("    "+labelLeadCheck, lead.Text)
		}
	}
	if provider := ProviderLines(report.Provider, options.Verbose); len(provider) > 0 {
		line("")
		for _, text := range provider {
			line("%s", text)
		}
	}
	if options.ShowPasses && len(report.Passes) > 0 {
		line("")
		line(labelPassed, len(report.Passes))
		for _, pass := range report.Passes {
			line("  %s %s   %s%s", pass.Component, hopLabel(pass.Hop), pass.RuleID, declaredSuffix(pass.DeclaredEvidence))
		}
	}
	if options.Verbose {
		if shared := sharedCitationList(report.Findings); len(shared) > 0 {
			line("")
			line(labelSharedSources)
			for _, source := range shared {
				line("  "+labelSource, source.URL, source.StartLine, source.EndLine, source.Revision, source.ContentDigest)
			}
		}
	}

	line("")
	checked := checkedLine(report)
	switch {
	case report.Summary.Passes == 1:
		checked += labelPassCountOne
	case report.Summary.Passes > 1:
		checked += fmt.Sprintf(labelPassCount, report.Summary.Passes)
	}
	line("%s", checked)
	if len(report.Omissions) > 0 {
		line(labelNotEvaluated, strings.Join(report.Omissions, "; "))
	}
	for _, note := range report.Notes {
		line("%s", note)
	}
	line("%s", evidenceFooter(report))
	p := report.Provenance
	line(labelProvenance, p.EvaluatedAt, p.InputDigest, p.KnowledgeOrigin, p.KnowledgeRevision, p.KnowledgeDigest)
	for _, text := range knowledgeStoreLines(p.KnowledgeStore) {
		line("%s", text)
	}
	for _, text := range helmValuesLines(p.HelmValues) {
		line("%s", text)
	}
	if text := kubeletVersionsLine(p.KubeletVersions); text != "" {
		line("%s", text)
	}
	return out.Bytes()
}

// kubeletVersionsLine is the provenance line of declared kubelet versions;
// empty when none were declared.
func kubeletVersionsLine(v *KubeletVersions) string {
	if v == nil {
		return ""
	}
	highest := ""
	if v.Maximum != "" {
		highest = " (max " + v.Maximum + ")"
	}
	return Text(labelKubeletVersions, v.Minimum, highest, v.Source)
}

// declaredSuffix is the label a result that rests on declared input carries.
func declaredSuffix(declared string) string {
	if declared == "" {
		return ""
	}
	return "   [" + declared + "]"
}

// helmValuesLines are the provenance lines of the values supplied for
// declared charts; empty when no chart was declared.
func helmValuesLines(values []HelmValues) []string {
	var lines []string
	for _, v := range values {
		lines = append(lines, fmt.Sprintf(labelHelmValues, v.Component, v.Chart, len(v.Files), v.Sets, v.Digest))
	}
	return lines
}

// knowledgeStoreLines are the provenance lines that name a knowledge
// database: the database and selected target, then each project target. They
// are empty for the embedded knowledge.
func knowledgeStoreLines(store *KnowledgeStore) []string {
	if store == nil {
		return nil
	}
	lines := []string{fmt.Sprintf(labelKnowledgeStore, store.Path, store.Layout, store.TargetPath, store.TrustReceiptDigest)}
	if store.Compat {
		lines = append(lines, fmt.Sprintf(labelKnowledgeCompat, len(store.UnreadableProjects)))
	}
	for _, project := range store.Projects {
		if project.Status == "unreadable_target" {
			lines = append(lines, fmt.Sprintf("knowledge for %s: signed target %s (%s), semantic identity unverified", project.Project, project.TargetPath, project.Digest))
			continue
		}
		if project.Status != "present" {
			lines = append(lines, fmt.Sprintf(labelKnowledgeProjectAbsent, project.Project))
			continue
		}
		lines = append(lines, fmt.Sprintf(labelKnowledgeProject, project.Project, project.TargetPath, project.Revision, project.Digest))
	}
	return lines
}

// checkedLine says what the scan read and how far it got. "With rules" is
// not "fully evaluated": a hop can still be PARTIAL, so a report that is not
// a complete pass says so.
func checkedLine(report Report) string {
	summary := report.Summary
	components := fmt.Sprintf(labelComponentsRulesMany, summary.ComponentsWithRules, summary.ComponentsDetected)
	if summary.ComponentsDetected == 1 {
		components = fmt.Sprintf(labelComponentsRulesOne, summary.ComponentsWithRules)
	}
	switch {
	case report.Verdict == VerdictPass:
	case somethingRan(report):
		components += labelPartiallyEvaluated
	case len(report.Findings) > 0:
		// A check found a problem, so something was evaluated.
		var names []string
		for _, finding := range report.Findings {
			if !slices.Contains(names, finding.Component) {
				names = append(names, finding.Component)
			}
		}
		slices.Sort(names)
		components += fmt.Sprintf(labelBlockerChecksEvaluated, strings.Join(names, ", "))
	default:
		components += labelNothingEvaluated
	}
	line := fmt.Sprintf(labelChecked, count(summary.DocumentsRead, labelDocumentOne, labelDocuments), count(summary.Hops, labelHopOne, labelHops), components)
	if summary.DocumentsAllowlistSkipped > 0 {
		line += fmt.Sprintf(labelAllowlistSkipped, summary.DocumentsAllowlistSkipped)
	}
	return line
}

func count(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return fmt.Sprintf(many, n)
}

// familyLines state every family result of a path's hops, with the
// family's scope: what was decided and what was not checked.
func familyLines(path Path) []string {
	var out []string
	for _, hop := range path.Hops {
		for _, f := range hop.Families {
			from, to := hop.From.String(), hop.To.String()
			scope, unchecked := splitPathMark(f.Scope)
			switch f.Status {
			case FamilyPass:
				out = append(out, Sanitize(fmt.Sprintf(labelFamilyPass, path.Component, from, to, f.Family, f.Line, f.Basis, path.Component, to)+unchecked))
			case FamilyBlocked:
				out = append(out, Sanitize(fmt.Sprintf(labelFamilyBlocked, path.Component, from, to, f.Family, f.Line, f.Basis)+unchecked))
			default:
				continue
			}
			out = append(out, Sanitize(fmt.Sprintf(labelFamilyScope, scope, path.Component)))
		}
	}
	return out
}

// patchStepStatements state every patch step of a path.
func patchStepStatements(path Path) []string {
	var out []string
	for _, hop := range path.Hops {
		if hop.PatchStep != nil {
			out = append(out, hop.PatchStep.Statement)
		}
	}
	return out
}

// pathLabel is the heading of a path: a chart path names the chart, so its
// versions never read as application versions.
func pathLabel(report Report, path Path) string {
	if path.Chart != nil {
		return fmt.Sprintf(labelChartPath, path.Component, path.Chart.Name, path.From, path.To, pathSummary(path))
	}
	label := fmt.Sprintf(labelPath, path.Component, path.From, path.To, pathSummary(path))
	for _, component := range report.Inventory {
		if component.Name == path.Component && component.CurrentSource == currentDetected {
			return label + labelDetectedCurrent
		}
	}
	return label
}

// currentDetected is the currentSource of a version read from the manifests.
const currentDetected = "detected"

func pathSummary(path Path) string {
	if path.Gap != "" {
		return fmt.Sprintf(labelNoPath, path.Gap)
	}
	hops := count(len(path.Hops), labelHopOne, labelHops)
	if path.Chart != nil {
		return hops
	}
	if path.Policy == "" {
		return fmt.Sprintf(labelNoPolicy, hops)
	}
	return fmt.Sprintf(labelPolicy, hops, path.Policy)
}

func hasPath(paths []Path, component string) bool {
	for _, path := range paths {
		if path.Component == component {
			return true
		}
	}
	return false
}

func hopLabel(hop HopRef) string {
	if hop.Chart != "" {
		return fmt.Sprintf(labelChartHop, hop.Chart, hop.From, hop.To)
	}
	if hop.WholeUpgrade {
		return labelWholeUpgrade + " " + hop.From + " -> " + hop.To
	}
	return hop.From + " -> " + hop.To
}

func gapScope(gap Gap) string {
	if gap.Hop == nil {
		return gap.Component
	}
	return gap.Component + " " + hopLabel(*gap.Hop)
}

func writeFinding(out *bytes.Buffer, finding Finding, options HumanOptions, shared map[string]bool) {
	label := "  " + Sanitize(hopLabel(finding.Hop))
	indent := strings.Repeat(" ", len(label)+3)
	fmt.Fprintf(out, "%s   %s\n", sanitizeArgs([]any{label, finding.Title})...)
	for index, location := range finding.Locations {
		if index == maxLocations {
			fmt.Fprintf(out, "%s"+labelMore+"\n", sanitizeArgs([]any{indent, len(finding.Locations) - maxLocations})...)
			break
		}
		fmt.Fprintf(out, "%s%s\n", sanitizeArgs([]any{indent, locationText(location)})...)
	}
	if finding.DeclaredEvidence != "" {
		fmt.Fprintf(out, "%s%s\n", sanitizeArgs([]any{indent, finding.DeclaredEvidence})...)
	}
	if finding.Computed != "" {
		fmt.Fprintf(out, "%s%s\n", sanitizeArgs([]any{indent, finding.Computed})...)
	}
	if len(finding.Keys) > 0 {
		fmt.Fprintf(out, "%s"+labelKeys+"\n", sanitizeArgs([]any{indent, strings.Join(finding.Keys, ", ")})...)
	}
	fmt.Fprintf(out, "%s"+labelFix+"\n", sanitizeArgs([]any{indent, finding.Fix})...)
	if !options.Verbose {
		return
	}
	if finding.Basis == "mechanical" {
		fmt.Fprintf(out, "%s"+labelEvidenceMech+"\n", sanitizeArgs([]any{indent, finding.Extractor})...)
	} else if IsSeenRefusalRule(finding.RuleID) {
		fmt.Fprintf(out, "%s%s\n", sanitizeArgs([]any{indent, labelEvidenceRefusal})...)
	} else {
		fmt.Fprintf(out, "%s%s\n", sanitizeArgs([]any{indent, labelEvidenceReviewed})...)
	}
	for _, source := range finding.Citations {
		if !shared[citationKey(source)] {
			fmt.Fprintf(out, "%s"+labelSource+"\n", sanitizeArgs([]any{indent, source.URL, source.StartLine, source.EndLine, source.Revision, source.ContentDigest})...)
		}
	}
}

func citationKey(source constraintengine.SourceEvidence) string {
	return source.URL + "\x00" + strconv.Itoa(source.StartLine) + "\x00" + strconv.Itoa(source.EndLine) + "\x00" + source.ContentDigest
}

// sharedCitations marks citations that more than one finding carries; they
// print once, in a footer.
func sharedCitations(findings []Finding) map[string]bool {
	seen, shared := map[string]int{}, map[string]bool{}
	for _, finding := range findings {
		inFinding := map[string]bool{}
		for _, source := range finding.Citations {
			key := citationKey(source)
			if !inFinding[key] {
				inFinding[key] = true
				seen[key]++
			}
		}
	}
	for key, n := range seen {
		if n > 1 {
			shared[key] = true
		}
	}
	return shared
}

func sharedCitationList(findings []Finding) []constraintengine.SourceEvidence {
	shared := sharedCitations(findings)
	printed := map[string]bool{}
	var out []constraintengine.SourceEvidence
	for _, finding := range findings {
		for _, source := range finding.Citations {
			key := citationKey(source)
			if shared[key] && !printed[key] {
				printed[key] = true
				out = append(out, source)
			}
		}
	}
	return out
}

// LocationText is the text scan prints for a location; the check report
// prints its object lines the same way.
func LocationText(location Location) string { return locationText(location) }

// RedactLocation is the location with its file, namespace and name replaced
// by their digests, as Redact does for a scan report.
func RedactLocation(location Location) Location {
	location.File, location.Namespace, location.Name = RedactValue(location.File), RedactValue(location.Namespace), RedactValue(location.Name)
	return location
}

// RedactShort is the short form of the digest that replaces a value (the
// first twelve hex characters), as the location lines print it.
func RedactShort(value string) string { return short(RedactValue(value)) }

// maxNameBytes bounds a workload name in WorkloadText.
const maxNameBytes = 60

// shortenName cuts a name longer than maxNameBytes to its first maxNameBytes
// bytes, on a rune boundary, and adds "...". A digest is never cut.
func shortenName(name string) string {
	if len(name) <= maxNameBytes || strings.HasPrefix(name, digestPrefix) {
		return name
	}
	cut := maxNameBytes
	for cut > 0 && !utf8.RuneStart(name[cut]) {
		cut--
	}
	return name[:cut] + "..."
}

// WorkloadText names the first of total workloads for a note: with one
// workload "Kind namespace/name in file" (only the name without a namespace);
// with several "N workloads, the first is Kind namespace/name in file", as the
// others may be in other files. The count stands before the workload. A name
// over 60 bytes is cut to its first 60 and "...", so that a namespace of up to
// 63 bytes and a long name still leave the start of the file in a note bound
// to MaxText. Redacted values print as the short digest prefix, as the
// location lines do.
func WorkloadText(location Location, total int) string {
	name := shortenName(short(location.Name))
	if name == "" {
		name = labelNoName
	}
	if location.Namespace != "" {
		name = short(location.Namespace) + "/" + name
	}
	text := location.Kind + " " + name + " in " + short(location.File)
	if total > 1 {
		text = strconv.Itoa(total) + " workloads, the first is " + text
	}
	return text
}

// SortLocations orders locations as a scan report lists them.
func SortLocations(locations []Location) { sortLocations(locations) }

// locationText is "file:line" when the line is known, else "file#document"
// with "/item" for a List item, then the kind and namespace/name. Digests
// print as a short prefix.
func locationText(location Location) string {
	place := short(location.File) + "#" + strconv.Itoa(location.Document)
	if location.Item >= 0 {
		place += "/" + strconv.Itoa(location.Item)
	}
	if location.Line > 0 {
		place = short(location.File) + ":" + strconv.Itoa(location.Line)
	}
	name := short(location.Name)
	if name == "" {
		name = labelNoName
	}
	if location.Namespace != "" {
		name = short(location.Namespace) + "/" + name
	}
	return place + "  " + location.Kind + " " + name
}

// maxCustomResourceLines bounds the text listing; JSON lists every object.
const maxCustomResourceLines = 50

const digestPrefix = "sha256:"

// short prints a redacted digest as its first twelve hex characters.
func short(value string) string {
	if strings.HasPrefix(value, digestPrefix) && len(value) == len(digestPrefix)+64 {
		return value[:len(digestPrefix)+12]
	}
	return value
}

// RedactValue is the digest that replaces a path, name or namespace.
func RedactValue(value string) string {
	if value == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(value))
	return digestPrefix + hex.EncodeToString(sum[:])
}

// Redact replaces every file path, object name and namespace in the report,
// and the knowledge database path, with its digest. Notes and omissions never
// carry them. A gap that names a file (another scan configuration in the
// input) is redacted where it is made, not here. Locations and omitted
// documents are then ordered again by their redacted values, so their order
// does not reveal how the hidden paths sort. Ties keep their earlier order, which never depended
// on a redacted value: the sort keys are the file, document, item and reason,
// and equal digests mean equal paths.
func Redact(report *Report) {
	for f := range report.Findings {
		for l := range report.Findings[f].Locations {
			report.Findings[f].Locations[l] = RedactLocation(report.Findings[f].Locations[l])
		}
		sortLocations(report.Findings[f].Locations)
	}
	report.Anchor = RedactValue(report.Anchor)
	for o := range report.Omitted {
		report.Omitted[o].File = RedactValue(report.Omitted[o].File)
	}
	sortOmitted(report.Omitted)
	for c := range report.CustomResources {
		report.CustomResources[c].File = RedactValue(report.CustomResources[c].File)
		report.CustomResources[c].Namespace = RedactValue(report.CustomResources[c].Namespace)
		report.CustomResources[c].Name = RedactValue(report.CustomResources[c].Name)
	}
	sortCustomResources(report.CustomResources)
	if store := report.Provenance.KnowledgeStore; store != nil {
		redacted := *store
		redacted.Path = RedactValue(store.Path)
		report.Provenance.KnowledgeStore = &redacted
	}
	for v := range report.Provenance.HelmValues {
		files := make([]HelmValuesFile, len(report.Provenance.HelmValues[v].Files))
		for f, file := range report.Provenance.HelmValues[v].Files {
			files[f] = HelmValuesFile{File: RedactValue(file.File), Digest: file.Digest}
		}
		report.Provenance.HelmValues[v].Files = files
	}
}
