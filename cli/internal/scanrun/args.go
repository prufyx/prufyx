// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/k8sversion"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// Request is a parsed scan command line.
type Request struct {
	Paths  []string
	Config string
	// From and To are COMPONENT=VERSION flags; nil when none was given.
	From, To              map[string]string
	Distribution          *string
	ResourceScopeComplete *bool
	TargetApplyRequired   *bool
	// KubeletVersionMin and KubeletVersionMax are --kubelet-version-min and
	// --kubelet-version-max: declared, not observed, kubelet versions.
	KubeletVersionMin, KubeletVersionMax *string
	// Charts are the --chart PROJECT=NAME[@SOURCE] declarations; nil when
	// none was given.
	Charts map[string]string
	// ProjectImages are the --project-image declarations; nil when none was
	// given (see project_image.go).
	ProjectImages ProjectImages
	// ProjectImagesAlone asks the readers for the answer of the declarations
	// alone. Only compare sets it, which reads without them too and keeps both;
	// no command line does.
	ProjectImagesAlone bool
	// NewestCovered lists the components whose target is the newest release
	// line the knowledge has a current reviewed list for (--to C=newest-covered
	// in prufyx plan); scan itself never sets it.
	NewestCovered []string
	// HelmValues and HelmSet are the --helm-values files and --helm-set
	// assignments in the order given; HelmValuesComplete is
	// --helm-values-complete. They belong to the one declared chart.
	HelmValues         []string
	HelmSet            []string
	HelmValuesComplete *bool
	Format             string
	// FailOn is the --fail-on policy: unknown (default), blocked or none.
	FailOn string
	// OnlyBlocked is --only-blocked: human and markdown list only BLOCKED findings.
	OnlyBlocked         bool
	ShowPasses, Verbose bool
	Redact              bool
	Permissions         intake.PermissionPolicy
	PermissionsName     string
	// MemoryProfile is --max-memory-profile: "" or default keeps the built-in
	// input limits, small lowers them. It can only lower them.
	MemoryProfile string
	// TrustPolicy is the --require-basis policy; the zero value is the
	// default policy.
	TrustPolicy cncfcheck.TrustPolicy
	// Now is the evaluation instant; zero means the current time.
	Now time.Time
	// KnowledgeDB is the --knowledge-db directory; empty means the embedded
	// knowledge.
	KnowledgeDB string
	// KnowledgeMode is "" or "auto" (use the verified default local
	// database when one is installed) or "embedded" (force the embedded
	// knowledge).
	KnowledgeMode string
	Help          bool
}

// The --fail-on policies.
const (
	FailOnUnknown = "unknown"
	FailOnBlocked = "blocked"
	FailOnNone    = "none"
)

// ExitCode maps the scan's verdict exit code to the process exit code under
// --fail-on. Only the verdict codes (blocked, unknown) are ever changed;
// usage and integrity errors never reach this and are never suppressed. A
// report that carries an API_VERSION_NOT_SERVED gap (manifests use an API
// version the target no longer serves) or a REMOVED_IN_TARGET gap (they use
// something else it removed) always keeps its verdict code: those are the
// gaps the GitHub Action also fails on, whatever fail-on says. A finding of a
// removed option or feature gate keeps it too: no --fail-on value hides a
// component that will not start. An UNKNOWN report that checked nothing of the
// input, or that has a template document not read in full, keeps exit 11 under
// blocked too: only none passes it.
func (r Request) ExitCode(report scanreport.Report, verdict int) int {
	removedOption := slices.ContainsFunc(report.Findings, func(f scanreport.Finding) bool {
		return scanreport.IsSeenRefusalRule(f.RuleID)
	})
	if verdict == scanreport.ExitPass || removedOption || ReportHasNotServedGap(report) {
		return verdict
	}
	switch {
	case r.FailOn == FailOnNone:
		return scanreport.ExitPass
	case r.FailOn == FailOnBlocked && verdict == scanreport.ExitUnknown && !report.Summary.NothingChecked && report.Summary.UnrenderedDocuments == 0:
		return scanreport.ExitPass
	}
	return verdict
}

// ExitNote returns the one-line standard error note to print when --fail-on
// changed a non-zero verdict exit code, or kept it under blocked because
// nothing was checked; "" otherwise.
func (r Request) ExitNote(report scanreport.Report, verdict int) string {
	code := r.ExitCode(report, verdict)
	if code == verdict {
		if r.FailOn == FailOnBlocked && verdict == scanreport.ExitUnknown && report.Summary.NothingChecked && !ReportHasNotServedGap(report) {
			return "prufyx: note: nothing of the input was checked, so --fail-on blocked keeps exit 11; only --fail-on none reports it as exit 0. Custom resources and chart values usually count only when declared complete (--resource-scope-complete, --helm-values-complete, or prufyx.yaml); declare only what is true"
		}
		return ""
	}
	return fmt.Sprintf("prufyx: note: verdict %s (exit %d) reported as exit %d by --fail-on %s; this is not a PASS", report.Verdict, verdict, code, r.FailOn)
}

// ReportHasNotServedGap reports whether the report has an
// API_VERSION_NOT_SERVED or a REMOVED_IN_TARGET gap: the manifests hold
// something the target does not have.
func ReportHasNotServedGap(report scanreport.Report) bool {
	for _, gap := range report.Gaps {
		if gap.Reason == scanreport.ReasonAPIVersionNotServed || gap.Reason == scanreport.ReasonRemovedInTarget {
			return true
		}
	}
	return false
}

// UsageError is a command line or input the scan does not accept. Its text
// comes from the message catalog.
type UsageError struct{ Message string }

func (e *UsageError) Error() string { return e.Message }

// ErrIntegrity reports knowledge or report integrity failure.
var ErrIntegrity = errors.New(scanreport.UsageIntegrity)

func usage(format string, args ...any) error {
	return &UsageError{Message: scanreport.Text(format, args...)}
}

// maxArgs bounds the command line.
const maxArgs = 4096

// ParseArgs reads the scan command line. Flags and paths may be mixed;
// "--" ends the flags and "-" is standard input. A flag takes its value as
// the next argument or after "=". Boolean flags accept "=true" and "=false".
func ParseArgs(args []string) (Request, error) {
	request := Request{Format: "human", FailOn: FailOnUnknown, Permissions: intake.RefuseWritable, PermissionsName: "refuse-writable"}
	if len(args) > maxArgs {
		return Request{}, usage(scanreport.UsageBadValue, "arguments")
	}
	seen := map[string]bool{}
	once := func(name string) error {
		if seen[name] {
			return usage(scanreport.UsageRepeated, name)
		}
		seen[name] = true
		return nil
	}
	flagsDone := false
	for index := 0; index < len(args); index++ {
		arg := args[index]
		if flagsDone || arg == "-" || !strings.HasPrefix(arg, "-") {
			if strings.IndexByte(arg, 0) >= 0 || arg == "" {
				return Request{}, usage(scanreport.UsageBadValue, "PATH")
			}
			request.Paths = append(request.Paths, arg)
			continue
		}
		if arg == "--" {
			flagsDone = true
			continue
		}
		name, value, hasValue := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(arg, "-"), "-"), "=")
		display := "--" + name
		if len(display) > 64 {
			display = display[:64]
		}
		next := func() (string, error) {
			if hasValue {
				return value, nil
			}
			if index+1 >= len(args) {
				return "", usage(scanreport.UsageFlagValue, display)
			}
			index++
			return args[index], nil
		}
		boolean := func() (bool, error) {
			if !hasValue {
				return true, nil
			}
			switch value {
			case "true":
				return true, nil
			case "false":
				return false, nil
			}
			return false, usage(scanreport.UsageBadValue, display)
		}
		switch name {
		case "h", "help":
			request.Help = true
		case "config":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v == "" || strings.IndexByte(v, 0) >= 0 {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.Config = v
		case "from", "to":
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			target := &request.From
			if name == "to" {
				target = &request.To
			}
			if err := addVersion(target, display, v); err != nil {
				return Request{}, err
			}
		case "chart":
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if err := addChart(&request.Charts, v); err != nil {
				return Request{}, err
			}
		case "project-image":
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if err := addProjectImage(&request.ProjectImages, v); err != nil {
				return Request{}, err
			}
			if err := CheckProjectImageOwners(request.ProjectImages); err != nil {
				return Request{}, err
			}
		case "helm-values", "helm-set":
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v == "" || strings.IndexByte(v, 0) >= 0 || len(v) > 4096 {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			if name == "helm-values" {
				if v == "-" {
					return Request{}, usage(scanreport.UsageBadValue, display)
				}
				request.HelmValues = append(request.HelmValues, v)
			} else {
				request.HelmSet = append(request.HelmSet, v)
			}
			if len(request.HelmValues) > scanconfig.MaxHelmValues || len(request.HelmSet) > scanconfig.MaxHelmValues {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
		case "helm-values-complete":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := boolean()
			if err != nil {
				return Request{}, err
			}
			request.HelmValuesComplete = &v
		case "set-string", "set-file", "set-json", "set-literal", "values", "f", "set":
			// Helm's own spellings are refused by name: scan reads only the
			// subset it can read exactly, through its own flags.
			return Request{}, usage(scanreport.UsageUnknownFlag, display)
		case "distribution":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if !scanconfig.ValidDistribution(v) {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.Distribution = &v
		case "kubelet-version-min", "kubelet-version-max":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if name == "kubelet-version-min" {
				request.KubeletVersionMin = &v
			} else {
				request.KubeletVersionMax = &v
			}
		case "resource-scope-complete", "target-api-apply-required":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := boolean()
			if err != nil {
				return Request{}, err
			}
			if name == "resource-scope-complete" {
				request.ResourceScopeComplete = &v
			} else {
				request.TargetApplyRequired = &v
			}
		case "format":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if !slices.Contains(scanreport.Formats(), v) {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.Format = v
		case "fail-on":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v != FailOnUnknown && v != FailOnBlocked && v != FailOnNone {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.FailOn = v
		case "show-passes", "verbose", "redact", "only-blocked":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := boolean()
			if err != nil {
				return Request{}, err
			}
			switch name {
			case "show-passes":
				request.ShowPasses = v
			case "verbose":
				request.Verbose = v
			case "only-blocked":
				request.OnlyBlocked = v
			default:
				request.Redact = v
			}
		case "input-permissions":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			switch v {
			case "strict":
				request.Permissions = intake.Strict
			case "refuse-writable":
				request.Permissions = intake.RefuseWritable
			default:
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.PermissionsName = v
		case "max-memory-profile":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v != "default" && v != "small" {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.MemoryProfile = v
		case "now":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			now, parseErr := time.Parse(time.RFC3339, v)
			if parseErr != nil || now.Location() != time.UTC || now.Format(time.RFC3339) != v || !strings.HasSuffix(v, "Z") {
				return Request{}, usage(scanreport.UsageNow)
			}
			request.Now = now
		case "require-basis":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			policy, parseErr := cncfcheck.ParseTrustPolicy(v)
			if parseErr != nil {
				return Request{}, usage(scanreport.UsageRequireBasis)
			}
			request.TrustPolicy = policy
		case "knowledge-db":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v == "" || len(v) > 4096 || !printable(v) {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.KnowledgeDB = v
		case "knowledge":
			if err := once(display); err != nil {
				return Request{}, err
			}
			v, err := next()
			if err != nil {
				return Request{}, err
			}
			if v != "auto" && v != "embedded" {
				return Request{}, usage(scanreport.UsageBadValue, display)
			}
			request.KnowledgeMode = v
		default:
			return Request{}, usage(scanreport.UsageUnknownFlag, display)
		}
	}
	stdin := 0
	for _, path := range request.Paths {
		if path == "-" {
			stdin++
		}
	}
	if stdin > 1 {
		return Request{}, usage(scanreport.UsageStdinTwice)
	}
	if request.KnowledgeDB != "" && request.KnowledgeMode == "embedded" {
		return Request{}, usage(scanreport.UsageKnowledgeEmbeddedDB)
	}
	if request.KnowledgeDB != "" && !request.Now.IsZero() {
		return Request{}, usage(scanreport.UsageKnowledgeDBNow)
	}
	return request, nil
}

// printable reports valid UTF-8 text without control characters (C0, DEL,
// C1), line or paragraph separators, or format characters (direction marks,
// overrides and isolates, zero-width characters, the byte order mark), so it
// can be shown in a terminal and in the report as given.
func printable(text string) bool {
	if !utf8.ValidString(text) {
		return false
	}
	for _, r := range text {
		if unicode.IsControl(r) || r == 0x2028 || r == 0x2029 || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// addVersion records COMPONENT=VERSION. The component name is checked
// against the catalog later; the version must be X.Y.Z here. The same
// component twice is accepted only with the same version.
func addVersion(target *map[string]string, flagName, value string) error {
	component, version, ok := strings.Cut(value, "=")
	if !ok || component == "" || version == "" || len(component) > 128 || len(version) > 64 {
		return usage(scanreport.UsageComponentVersion, flagName)
	}
	// Only Kubernetes takes a pre-release X.Y.0-(alpha|beta|rc).N.
	if !validVersion(version) && !(component == kubernetesSlug && k8sPreRelease(version)) && !(component != kubernetesSlug && scanconfig.SchemeToken(version)) {
		return usage(scanreport.UsageVersion, quote(version), quote(component))
	}
	if *target == nil {
		*target = map[string]string{}
	}
	if existing, found := (*target)[component]; found && existing != version {
		return usage(scanreport.UsageConflict, flagName, quote(component))
	}
	(*target)[component] = version
	return nil
}

// addChart records PROJECT=NAME[@SOURCE]. The project is checked against
// the catalog and the chart against the reviewed chart-source table later.
// The same project twice is accepted only with the same chart.
func addChart(target *map[string]string, value string) error {
	project, chart, ok := strings.Cut(value, "=")
	name, _, _ := strings.Cut(chart, "@")
	if !ok || project == "" || name == "" || len(project) > 128 || len(chart) > 512 || !printable(chart) || strings.ContainsAny(chart, " \t") {
		return usage(scanreport.UsageChartFlag)
	}
	if project == kubernetesSlug {
		return usage(scanreport.UsageChartKubernetes)
	}
	if *target == nil {
		*target = map[string]string{}
	}
	if existing, found := (*target)[project]; found && existing != chart {
		return usage(scanreport.UsageConflict, "--chart", quote(project))
	}
	(*target)[project] = chart
	return nil
}

// validVersion is X.Y.Z with decimal parts, no leading zeros and at most
// nine digits each: the version grammar of the configuration file.
func validVersion(version string) bool {
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" || len(part) > 9 || (len(part) > 1 && part[0] == '0') {
			return false
		}
		for _, c := range part {
			if c < '0' || c > '9' {
				return false
			}
		}
	}
	return true
}

// k8sPreRelease reports a Kubernetes pre-release version X.Y.0-(alpha|beta|rc).N.
func k8sPreRelease(version string) bool {
	_, ok := k8sversion.ParsePreRelease(version)
	return ok
}

// quote shows user text in a message, bounded and with control characters
// escaped.
func quote(text string) string {
	if len(text) > 48 {
		text = text[:48]
	}
	var out strings.Builder
	out.WriteByte('"')
	for _, r := range text {
		if r < 0x20 || r == 0x7f || r == '"' || r == '\\' {
			out.WriteString("?")
			continue
		}
		out.WriteRune(r)
	}
	out.WriteByte('"')
	return out.String()
}
