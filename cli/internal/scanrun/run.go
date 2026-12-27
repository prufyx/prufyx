// SPDX-License-Identifier: AGPL-3.0-only

// Package scanrun runs one scan: it reads the configuration and the inputs,
// plans each targeted component's upgrade, evaluates every hop with the
// unchanged engine against one knowledge snapshot, classifies the hops and
// assembles the report. It never uses the network.
//
// A hop is COVERED only when every rule that overlaps it covers it and is
// decided, and a current line review lists exactly the rules that decide it.
// Every hop that is not COVERED or BLOCKED is explained by a named gap, and
// any gap keeps the whole answer from PASS.
package scanrun

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfknowledge"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	knowledgestore "github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/knowledgepin"
	"github.com/prufyx/prufyx/cli/internal/projectfile"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanlisted"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/validation"
)

// Options are the parts of a scan that do not come from the command line.
type Options struct {
	// SkipUnknown sets aside a component the catalog does not name, or that
	// has no scan knowledge yet, instead of refusing the whole scan: it is
	// returned in Result.Unknown and every other component is evaluated.
	// Malformed input is still refused.
	SkipUnknown bool
	// Stdin is read for the path "-".
	Stdin io.Reader
	// RenderedInput says that the inputs are the output of a renderer (see
	// intake.DecodeRendered). Only the comparison of two renders sets it: a
	// scan of a user's files never does.
	RenderedInput bool
	// Knowledge, when nil, is the embedded knowledge.
	Knowledge Knowledge
	// Clock gives the current time when the request has no --now.
	Clock func() time.Time
	// Build, when nil, is this binary's build identity.
	Build *buildidentity.Identity
	// AutoLocalDB lets a scan with no --knowledge-db and no --now use the
	// verified database of the default store location (see knowledgeauto).
	AutoLocalDB bool
	// PinnedRoot gives the pinned initial root digest of a knowledge
	// profile; nil means the product pin (knowledgepin.Digest).
	PinnedRoot func(profile string) string
	// OpenStore, CompareEmbedded and ExpiredRoot are test seams; nil means
	// OpenStore, cncfcheck.CompareWithEmbedded and
	// knowledge.ExpiredStoreRootDigest.
	OpenStore       func(path string, projects []string) (*Store, error)
	CompareEmbedded func(map[string]cncfcheck.ExternalBundle) (cncfcheck.EmbeddedComparison, error)
	ExpiredRoot     func(storeRoot string) (string, error)
}

// Result is a finished scan.
type Result struct {
	Report scanreport.Report
	Exit   int
	// KnowledgeAge is a one-line note for standard error, without the
	// "prufyx: " prefix: some of the knowledge used has expired or expires
	// within 30 days of the evaluation instant. It is empty otherwise and is
	// never part of the report.
	KnowledgeAge string
	// PinnedNowWarning is a one-line warning for standard error, without the
	// "prufyx: " prefix: --now is earlier than the real time and knowledge
	// rules have expired in between. The report then holds a gap, so it cannot
	// pass. Empty otherwise.
	PinnedNowWarning string
	// KnowledgeSource is a one-line note for standard error saying which
	// knowledge an automatic selection used; empty when the source was
	// explicit (--knowledge-db, --now, supplied knowledge) or not automatic.
	KnowledgeSource string
	// KnowledgeNote is the staleness note of an automatic database, for
	// standard error; it changes no verdict.
	KnowledgeNote string
	// Unknown lists the components set aside under Options.SkipUnknown.
	Unknown []UnknownComponent
}

// Reasons a component is set aside.
const (
	UnknownNotInCatalog  = "COMPONENT_NOT_IN_CATALOG"
	UnknownNotCovered    = scanreport.ReasonComponentNotCovered
	UnknownVersionScheme = scanreport.ReasonVersionSchemeUnsupported
)

// UnknownComponent is a component the scan did not evaluate.
type UnknownComponent struct {
	version string
	// current, target and chart are what the call declared for the component
	// (the chart name when the versions are chart versions); the scan report of
	// a component set aside shows them.
	current, currentSource, target, targetSource, chart string
	Component                                           string
	Reason                                              string
	Detail                                              string
	Action                                              string
}

// Run performs the scan. A *UsageError is input the scan does not accept
// (exit 2); ErrIntegrity is a knowledge or report integrity failure (exit 3).
func Run(request Request, options Options) (Result, error) {
	knowledge := options.Knowledge
	knowledgeSource, knowledgeNote := "", ""
	var selection *scanreport.KnowledgeSelection
	autoStore := false
	if knowledge == nil && options.AutoLocalDB && request.KnowledgeDB == "" && request.Now.IsZero() && request.KnowledgeMode != "embedded" {
		root, present, err := knowledgeauto.Locate()
		if err != nil {
			var refused *knowledgeauto.Refused
			if errors.As(err, &refused) {
				return Result{}, &StoreError{Reason: refused.Reason, Auto: true}
			}
			return Result{}, ErrIntegrity
		}
		if present {
			request.KnowledgeDB, autoStore = root, true
		} else {
			knowledgeSource = "knowledge source: embedded, no local knowledge database installed"
			selection = &scanreport.KnowledgeSelection{Chosen: knowledgeauto.SourceEmbedded, Reason: knowledgeauto.ReasonNoStore}
		}
	} else if knowledge == nil && options.AutoLocalDB && request.KnowledgeDB == "" && request.KnowledgeMode == "embedded" {
		knowledgeSource = "knowledge source: embedded, forced by --knowledge=embedded"
		selection = &scanreport.KnowledgeSelection{Chosen: knowledgeauto.SourceEmbedded, Reason: knowledgeauto.ReasonForced}
	}
	// The catalog checks component names. With --knowledge-db it is the
	// compiled catalog alone: the database is opened once the targets are
	// known, and nothing else of the embedded knowledge is read.
	var catalog componentCatalog = knowledge
	switch {
	case knowledge != nil && request.KnowledgeDB != "" && knowledge.Store() == nil:
		// A database was asked for but the caller supplied knowledge that
		// does not come from one: never answer from it instead.
		return Result{}, ErrIntegrity
	case knowledge != nil:
	case request.KnowledgeDB != "":
		loaded, err := cncfcheck.LoadScanCatalog()
		if err != nil {
			return Result{}, ErrIntegrity
		}
		catalog = loaded
	default:
		loaded, err := LoadEmbedded()
		if err != nil {
			return Result{}, ErrIntegrity
		}
		knowledge, catalog = loaded, loaded
	}
	build := options.Build
	if build == nil {
		identity, err := buildidentity.Report()
		if err != nil {
			return Result{}, ErrIntegrity
		}
		build = &identity
	}

	config, configDir, err := loadConfig(request)
	if err != nil {
		return Result{}, err
	}
	charts, err := helmFlags(request, config)
	if err != nil {
		return Result{}, err
	}
	effective := scanconfig.Merge(config, scanconfig.FlagDeclarations{
		Inputs: request.Paths, Current: request.From, Target: request.To,
		Distribution: request.Distribution, ResourceScopeComplete: request.ResourceScopeComplete, TargetApplyRequired: request.TargetApplyRequired,
		MinimumKubeletVersion: request.KubeletVersionMin, MaximumKubeletVersion: request.KubeletVersionMax,
		Helm: charts,
	})
	var unknown []UnknownComponent
	hadTarget := len(effective.Target) > 0 || len(request.NewestCovered) > 0
	// The plan sets aside every name the catalog does not hold. The scan sets
	// aside only the names Prufyx lists (scanlisted) and refuses every other
	// name below, with the closest names: a typing error never becomes an
	// answer.
	var onlyListed func(slug string) bool
	// A name the catalog lists without a component identity (curiefense) is
	// set aside too: it used to be refused with itself as the closest name.
	if !options.SkipUnknown {
		onlyListed = func(slug string) bool { return scanlisted.Listed(slug) || slices.Contains(catalog.Projects(), slug) }
	}
	unknown = splitUnknown(catalog, &effective, request.NewestCovered, onlyListed)
	request.NewestCovered = slices.DeleteFunc(slices.Clone(request.NewestCovered), func(slug string) bool {
		return slices.ContainsFunc(unknown, func(u UnknownComponent) bool { return u.Component == slug })
	})
	if err := checkComponents(catalog, effective); err != nil {
		return Result{}, err
	}
	if err := checkCharts(effective); err != nil {
		return Result{}, err
	}
	// A version of another scheme (linkerd edge-YY.M.N) is never compared: the
	// component is set aside with a typed gap and the rest is evaluated.
	scheme := splitVersionScheme(&effective)
	if options.SkipUnknown {
		unknown = append(unknown, scheme...)
		scheme = nil
	}
	kubelet, err := kubeletDeclarationOf(effective)
	if err != nil {
		return Result{}, err
	}
	// openKnowledge opens the knowledge database a scan reads (never called
	// when knowledge was supplied). A community project named in the scan is
	// looked up right after the component names are checked, as that check
	// always answered for it before; every other scan opens the database
	// after its input, as before.
	useEmbedded := func(source string, sel *scanreport.KnowledgeSelection) error {
		loaded, err := LoadEmbedded()
		if err != nil {
			return ErrIntegrity
		}
		request.KnowledgeDB, autoStore = "", false
		knowledgeSource, selection = source, sel
		knowledge = loaded
		return nil
	}
	openKnowledge := func() error {
		targets := make([]string, 0, len(effective.Target)+len(request.NewestCovered))
		for slug := range effective.Target {
			targets = append(targets, slug)
		}
		targets = append(targets, request.NewestCovered...)
		// A community project named only as the current version is asked
		// of the database too: whether it holds data for it decides if the
		// project is known.
		for slug := range effective.Current {
			if _, named := effective.Target[slug]; !named && isCommunity(slug) {
				targets = append(targets, slug)
			}
		}
		sort.Strings(targets)
		// Every component was set aside (a listed name, a version of another
		// scheme): the database is still verified exactly as in any other scan,
		// so it is opened for Kubernetes, which no rule, review or note of this
		// scan then reads (see Store.withoutProject).
		verifyOnly := len(targets) == 0
		if verifyOnly {
			targets = []string{kubernetesSlug}
		}
		open := options.OpenStore
		if open == nil {
			open = OpenStore
		}
		pinned := options.PinnedRoot
		if pinned == nil {
			pinned = knowledgepin.Digest
		}
		opened, err := open(request.KnowledgeDB, targets)
		if err == nil && verifyOnly {
			opened = opened.withoutProject(kubernetesSlug)
		}
		var storeErr *StoreError
		if err != nil && autoStore && errors.As(err, &storeErr) && storeErr.Fallback != "" {
			// A failure that only warrants the fallback (an expired, too-new or
			// trust-advanced store): the
			// embedded knowledge is used, with a warning. The pin still
			// has to match, so a store of another trust root stays refused.
			expiredRoot := options.ExpiredRoot
			if expiredRoot == nil {
				expiredRoot = knowledgestore.ExpiredStoreRootDigest
			}
			root, rerr := expiredRoot(request.KnowledgeDB)
			switch {
			case rerr != nil:
				return &StoreError{Reason: scanreport.KnowledgeDBIntegrity, Auto: true}
			case knowledgeauto.CheckPin(pinned(knowledgeauto.Profile), root) != nil:
				return &StoreError{Reason: scanreport.KnowledgeDBPinMismatch, Auto: true}
			}
			return useEmbedded("warning: knowledge source: embedded, "+knowledgeauto.FallbackWarning(storeErr.Fallback, storeErr.FallbackMin, request.KnowledgeDB),
				&scanreport.KnowledgeSelection{Chosen: knowledgeauto.SourceEmbedded, Reason: storeErr.Fallback})
		}
		if err == nil && autoStore {
			err = knowledgeauto.CheckPin(pinned(knowledgeauto.Profile), opened.InitialRootDigest())
			if err != nil {
				err = &StoreError{Reason: scanreport.KnowledgeDBPinMismatch}
			}
		}
		if err == nil && autoStore && opened.info.Provenance.Layout != cncfknowledge.LayoutPerProject {
			err = &StoreError{Reason: scanreport.KnowledgeDBLayout}
		}
		if err != nil {
			if autoStore && errors.As(err, &storeErr) {
				storeErr.Auto = true
			}
			return err
		}
		if autoStore {
			// The store is fully verified. The newer knowledge wins.
			compare := options.CompareEmbedded
			if compare == nil {
				compare = cncfcheck.CompareWithEmbedded
			}
			cmp, cerr := compare(opened.bundles)
			if cerr != nil {
				return &StoreError{Reason: scanreport.KnowledgeDBIntegrity, Auto: true}
			}
			choice := knowledgeauto.Choose(cmp.StoreEvidenceAt, cmp.EmbeddedEvidenceAt, cmp.Identical, cmp.StaleProject)
			sel := &scanreport.KnowledgeSelection{Chosen: choice.Chosen, Reason: choice.Reason, EmbeddedEvidenceAt: cmp.EmbeddedEvidenceAt.UTC().Format(time.RFC3339), StoreEvidenceAt: cmp.StoreEvidenceAt.UTC().Format(time.RFC3339)}
			if !choice.UseStore() {
				return useEmbedded("knowledge source: embedded, "+choice.EmbeddedWhy(), sel)
			}
			selection = sel
			knowledgeNote = knowledgeauto.StalenessNote(opened.info.Provenance.ImportedVerifiedAt, "")
			knowledgeSource = "knowledge source: local-db, revision " + opened.Revision() + ", bundle digest " + opened.PackDigest() + " (" + choice.StoreDetail() + ")"
		}
		knowledge = opened
		return nil
	}
	if knowledge == nil && namesCommunity(effective) {
		if err := openKnowledge(); err != nil {
			return Result{}, err
		}
	}
	// A community project the open knowledge holds nothing for is listed: the
	// plan and the scan both set it aside.
	unknown = append(unknown, splitCommunityUnknown(knowledge, &effective)...)
	if err := checkCommunityKnown(knowledge, effective); err != nil {
		return Result{}, err
	}
	// Only unknown components were asked for: the plan evaluates nothing, so
	// the early return skips the knowledge notes (source, age) a scan would
	// print. The scan goes on: its report says, for each of them, that nothing
	// was checked, and never passes.
	allSetAside := len(effective.Target) == 0 && len(request.NewestCovered) == 0 && len(unknown) > 0 && hadTarget
	if options.SkipUnknown && allSetAside {
		return Result{Unknown: unknown}, nil
	}
	if len(effective.Target) == 0 && len(request.NewestCovered) == 0 && len(scheme) == 0 && !allSetAside {
		return Result{}, usage(scanreport.UsageNoTarget)
	}
	paths, err := inputPaths(effective, configDir)
	if err != nil {
		return Result{}, err
	}
	workspace, err := intake.Open(paths, intake.Options{Permissions: request.Permissions, Stdin: options.Stdin, Limits: renderedLimits(inputLimits(request), options), Rendered: options.RenderedInput})
	if err != nil {
		return Result{}, inputError(err, request)
	}
	if len(workspace.Documents) == 0 && len(workspace.Omissions) == 0 && len(workspace.Auxiliary) == 0 &&
		len(effective.Helm) == 0 {
		shown := strings.Join(quoteAll(paths), ", ")
		if request.Redact {
			shown = "the input"
		}
		return Result{}, usage(scanreport.UsageNoDocuments, shown)
	}
	if knowledge == nil {
		if err := openKnowledge(); err != nil {
			return Result{}, err
		}
	}
	store := knowledge.Store()
	now := request.Now
	switch {
	case store != nil && !now.IsZero():
		return Result{}, usage(scanreport.UsageKnowledgeDBNow)
	case store != nil:
		// A verified database is evaluated at the verifier's clock only.
		now = store.EvaluatedAt.UTC().Truncate(time.Second)
	case now.IsZero():
		clock := options.Clock
		if clock == nil {
			clock = time.Now
		}
		now = clock().UTC().Truncate(time.Second)
	}

	wallClock := options.Clock
	if wallClock == nil {
		wallClock = time.Now
	}
	pinnedNowWarning, pinnedNowGap := pinnedNowExpiry(knowledge, request.Now, wallClock().UTC().Truncate(time.Second))

	if err := resolveNewestCovered(&effective, request.NewestCovered, knowledge, now); err != nil {
		return Result{}, err
	}

	// Declared charts are resolved through the reviewed chart-source table
	// at the evaluation instant, and their values read, before anything is
	// evaluated.
	declaredCharts, err := resolveCharts(effective, configDir, request, now)
	if err != nil {
		return Result{}, err
	}

	report := scanreport.Report{Provenance: scanreport.Provenance{
		EvaluatedAt: now.Format(time.RFC3339), InputDigest: workspace.Digest, ConfigDigest: config.Digest,
		KnowledgeOrigin: knowledge.Origin(), KnowledgeRevision: knowledge.Revision(), KnowledgeDigest: knowledge.PackDigest(),
		Build: *build, KnowledgeSelection: selection,
	}}
	if store != nil {
		provenance := store.Provenance
		provenance.Projects = append([]scanreport.KnowledgeStoreProject(nil), store.Provenance.Projects...)
		report.Provenance.KnowledgeStore = &provenance
	}
	manifests := splitConfigDocuments(workspace, &report, config.Digest, request.Redact)
	report.Summary.DocumentsRead = len(manifests.Documents)
	report.Summary.DocumentsAllowlistSkipped = workspace.AllowlistSkipped
	readable := 0
	for _, file := range workspace.Files {
		if report.Anchor == "" && file.Policy != intake.ModeNotApplicable {
			report.Anchor = file.Display
		}
		if file.Policy == intake.ModeReadableByOthers {
			readable++
		}
	}
	// Without an input file (standard input only), results that belong to the
	// whole scan sit at the configuration file the user named, if any.
	if report.Anchor == "" && request.Config != "" {
		report.Anchor = request.Config
	}
	if readable > 0 {
		report.Notes = append(report.Notes, scanreport.PermissionNote(readable))
	}

	if err := detectCurrent(&effective, declaredCharts, manifests.Documents, now, &report, func() (chartLookup, error) { return loadEmbeddedCharts() }, request.Redact); err != nil {
		return Result{}, err
	}

	kubeletUsed := false
	// kubernetesObjects counts the Kubernetes objects of the input that the
	// Kubernetes checks looked at.
	kubernetesObjects := 0
	// valuesChecked is true once a chart rule decided over values that were
	// read.
	valuesChecked := false
	slugs := make([]string, 0, len(effective.Target)+len(effective.Current))
	inventory := map[string]*scanreport.Component{}
	for slug, value := range effective.Current {
		component := entry(inventory, knowledge, slug, &slugs)
		component.Current, component.CurrentSource = value.Value, string(value.Source)
	}
	for slug, value := range effective.Target {
		component := entry(inventory, knowledge, slug, &slugs)
		component.Target, component.TargetSource = value.Value, string(value.Source)
	}
	sort.Strings(slugs)
	for _, slug := range slugs {
		if decl, ok := declaredCharts[slug]; ok {
			inventory[slug].Chart = decl.chart.Name
			report.Provenance.HelmValues = append(report.Provenance.HelmValues, decl.provenance)
		}
	}
	// A project of the community catalog is labelled wherever it appears: in
	// the inventory and in a note every output format carries.
	if labeller, ok := knowledge.(interface{ Catalog(slug string) string }); ok {
		for _, slug := range slugs {
			if labeller.Catalog(slug) == cncfcheck.CatalogCommunity {
				inventory[slug].Catalog = cncfcheck.CatalogCommunity
				report.Notes = append(report.Notes, scanreport.Text(scanreport.NoteCommunityCatalog, slug))
			}
		}
	}
	// A pre-release Kubernetes version is labelled in the inventory and in a
	// note, and the scan can never pass: the gap holds for every path that
	// reads the version (the Kubernetes hops, a chart hop given a Kubernetes
	// version).
	if component, ok := inventory[kubernetesSlug]; ok {
		for i, version := range []string{component.Current, component.Target} {
			if !constraintengine.PreRelease(version) || i == 1 && version == component.Current {
				continue
			}
			component.VersionStage = scanreport.VersionStagePreRelease
			report.Notes = append(report.Notes, scanreport.Text(scanreport.NotePreRelease, version))
			report.Gaps = append(report.Gaps, scanreport.NewGap(kubernetesSlug, nil, scanreport.GapVersionPreRelease, version))
		}
	}
	crRuns := map[string]*customResourceRun{}
	var projectRuns []projectRun
	for _, slug := range slugs {
		component := inventory[slug]
		if component.Target == "" {
			report.Inventory = append(report.Inventory, *component)
			continue
		}
		if decl, ok := declaredCharts[slug]; ok {
			// A declared chart hop: its versions are chart versions, so no
			// application rule (custom-resource, Kubernetes) is run on them.
			report.Inventory = append(report.Inventory, *component)
			if gap, unavailable := storeGap(store, slug); unavailable {
				report.Gaps = append(report.Gaps, gap)
				if store.Absent[slug] {
					continue
				}
			}
			run := &helmChartRun{knowledge: knowledge, now: now, report: &report, workspace: manifests, slug: slug, component: component.Component, decl: decl, policy: request.TrustPolicy}
			if value, ok := effective.Current[kubernetesSlug]; ok {
				run.kubernetesFrom = value.Value
			}
			if value, ok := effective.Target[kubernetesSlug]; ok {
				run.kubernetesTo = value.Value
			}
			if run.kubernetesFrom != "" || run.kubernetesTo != "" {
				purl, known := knowledge.Component(kubernetesSlug)
				if !known {
					return Result{}, ErrIntegrity
				}
				run.kubernetes = purl
			}
			if err := run.evaluate(component.Current, component.Target); err != nil {
				return Result{}, err
			}
			valuesChecked = valuesChecked || run.valuesChecked
			continue
		}
		if run, ok := newCustomResourceRun(knowledge, now, &report, manifests, slug, component.Component, declarationsOf(effective), request.TrustPolicy); ok {
			// Checked for custom-resource versions only: never covered.
			report.Inventory = append(report.Inventory, *component)
			// A community project can have project checks too. They are
			// compiled in, so they run whatever the database holds.
			declared := declaredOfComponent(slug, *component)
			checks, err := runProjectChecks(&report, manifests, declared, true, now, request.TrustPolicy, request.Redact)
			if err != nil {
				return Result{}, err
			}
			projectRuns = append(projectRuns, checks)
			noteProjectChecks(&report, checks, declared, "")
			if gap, unavailable := storeGap(store, slug); unavailable {
				report.Gaps = append(report.Gaps, gap)
				if store.Absent[slug] {
					continue
				}
				run.rulesUnread = true
			}
			crRuns[slug] = run
			if err := run.evaluate(component.Current, component.Target); err != nil {
				return Result{}, err
			}
			continue
		}
		if slug != kubernetesSlug {
			if err := promConfigScan(knowledge, now, &report, manifests, slug, component.Component, component.Current, component.Target, request.TrustPolicy, request.ProjectImages, request.ProjectImagesAlone, request.Redact); err != nil {
				return Result{}, err
			}
			changeListPath, changeListed := changeListJump(knowledge, now, &report, slug, component.Component, component.Current, component.Target, request.TrustPolicy)
			// A project with no custom-resource table (etcd, Harbor) still
			// has its upgrade order limit named.
			if component.Current != "" {
				if refusal, refused := refusedStep(component.Component, component.Current, component.Target); refused {
					if changeListPath.Jump != nil {
						changeListPath.Jump.Refuse(refusal.sentence)
					}
					report.Gaps = append(report.Gaps, scanreport.NewGap(slug, nil, scanreport.GapUpgradeOrderLimit, refusal.action()))
				}
			}
			if changeListed {
				report.Paths = append(report.Paths, changeListPath)
			}
			report.Inventory = append(report.Inventory, *component)
			if path, ok := notCoveredPath(slug, component.Component, component.Current, component.Target); ok && !changeListed {
				report.Paths = append(report.Paths, path)
			}
			generic := scanreport.NewGap(slug, nil, scanreport.GapComponentNotCovered, slug)
			report.Gaps = append(report.Gaps, generic)
			if err := containerArgs(knowledge, now, &report, manifests, *component, changeListed, request.TrustPolicy, request.ProjectImages, request.ProjectImagesAlone, request.Redact); err != nil {
				return Result{}, err
			}
			// A database can list a component and hold nothing for it: the
			// compiled-in project checks still run.
			declared := declaredOfComponent(slug, *component)
			checks, err := runProjectChecks(&report, manifests, declared, true, now, request.TrustPolicy, request.Redact)
			if err != nil {
				return Result{}, err
			}
			projectRuns = append(projectRuns, checks)
			// Where a check names the pair, the line "not evaluated" says
			// instead whether only the project checks ran or none did.
			noteProjectChecks(&report, checks, declared, generic.Detail)
			continue
		}
		if gap, unavailable := storeGap(store, slug); unavailable {
			// The selected index has no target for the component, or its
			// target holds rules this build cannot evaluate: no rule, review
			// or policy can apply, and nothing is borrowed from the embedded
			// knowledge.
			report.Gaps = append(report.Gaps, gap)
			if store.Absent[slug] {
				report.Inventory = append(report.Inventory, *component)
				continue
			}
		}
		component.Covered = true
		report.Inventory = append(report.Inventory, *component)
		declared := declarationsOf(effective)
		declared.kubelet = kubelet
		run := &kubernetesRun{
			knowledge: knowledge, now: now, report: &report, workspace: manifests,
			component: component.Component, declarations: declared, policy: request.TrustPolicy,
			redact: request.Redact,
		}
		if err := run.evaluate(component.Current, component.Target); err != nil {
			return Result{}, err
		}
		kubernetesObjects += run.inputObjects
		skew := scanreport.OmissionNodeSkew
		if run.kubeletCompared {
			skew = scanreport.OmissionNodeSkewDeclared
		}
		report.Omissions = append(report.Omissions, skew, scanreport.OmissionKubernetesScope)
		if labels, counts := run.unevaluatedKinds(component.Target); len(labels) > 0 {
			report.Omissions = append(report.Omissions, scanreport.OmissionCustomResources(labels, counts))
		}
		kubeletUsed = true
		if kubelet.Minimum != "" {
			report.Provenance.KubeletVersions = &scanreport.KubeletVersions{Minimum: kubelet.Minimum, Maximum: kubelet.Maximum, Source: kubelet.Source}
			report.Notes = append(report.Notes, scanreport.NoteKubeletHops)
			if kubelet.Maximum == "" {
				report.Notes = append(report.Notes, scanreport.NoteKubeletMaxNotDeclared)
			}
		}
	}
	// kubeletUsed also says that the Kubernetes run read the manifests, and
	// with them the kubeadm configurations. Without it an etcd upgrade names
	// the etcd settings of those itself.
	if component, ok := inventory[etcdSlug]; ok && component.Target != "" && !kubeletUsed {
		report.Gaps = append(report.Gaps, unreadEtcdGaps(manifests.Documents, request.Redact)...)
	}
	if kubelet.Minimum != "" && !kubeletUsed {
		report.Notes = append(report.Notes, scanreport.NoteKubeletUnused)
	}

	if section, ok := providerSection(effective, knowledge, now); ok {
		report.Provider = &section
	}
	setAside := map[string]bool{}
	if !options.SkipUnknown {
		for _, u := range unknown {
			setAside[u.Component] = true
			checks, err := runProjectChecks(&report, manifests, u, false, now, request.TrustPolicy, request.Redact)
			if err != nil {
				return Result{}, err
			}
			projectRuns = append(projectRuns, checks)
			if !checks.named {
				addSetAside(&report, u)
			}
		}
	}
	finishProjectChecks(&report, projectRuns, request.TrustPolicy)
	report.CustomResources = customResourceReport(manifests, inventory, func(slug string) bool { _, ok := declaredCharts[slug]; return ok }, crRuns)
	if !options.SkipUnknown {
		noKnowledgeNext(report.CustomResources, knowledge, setAside)
	}
	dropShadowedNotDetected(&report)
	if pinnedNowGap != nil {
		report.Gaps = append(report.Gaps, *pinnedNowGap)
	}
	for _, u := range scheme {
		report.Gaps = append(report.Gaps, scanreport.NewGap(u.Component, nil, scanreport.GapVersionScheme, u.Component, u.version))
	}
	report.Summary.NothingChecked = !valuesChecked && !documentsChecked(report, kubernetesObjects)
	scanreport.Finalize(&report)
	if request.Redact {
		scanreport.Redact(&report)
	}
	return Result{Report: report, Exit: scanreport.Exit(report), KnowledgeAge: knowledgeAgeNote(knowledge, now), PinnedNowWarning: pinnedNowWarning, KnowledgeSource: knowledgeSource, KnowledgeNote: knowledgeNote, Unknown: unknown}, nil
}

// documentsChecked reports whether an object of the documents was checked: an
// object the served list of the target names or a removal matched, a manifest
// that uses something the target removed, or a custom resource the report
// lists as evaluated. It is true only on such positive evidence. A set
// that holds no object of a component may still count as complete and be
// decided, and a declaration (a version, a kubelet version) is not the input:
// neither is evidence here. Values of a declared chart are judged by the chart
// run (helmChartRun.valuesChecked).
func documentsChecked(report scanreport.Report, kubernetesObjects int) bool {
	return kubernetesObjects > 0 || ReportHasNotServedGap(report) || slices.ContainsFunc(report.CustomResources, func(resource scanreport.CustomResource) bool {
		return resource.Status == scanreport.CRStatusEvaluated
	})
}

// knowledgeAgeNote words the age note for the knowledge a scan used,
// evaluated at now. Knowledge that cannot list its rules' end dates gives
// no note.
func knowledgeAgeNote(knowledge Knowledge, now time.Time) string {
	aged, ok := knowledge.(interface {
		KnowledgeAge() []knowledgeage.Source
	})
	if !ok {
		return ""
	}
	return knowledgeage.Line(knowledgeage.Summarize(aged.KnowledgeAge(), now), now, knowledge.Store() == nil)
}

// pinnedNowExpiry finds knowledge rules that have expired at the real time
// wall but not at the --now the request pinned: the pin hides them. It
// returns the warning for standard error and the gap that stops a PASS, or
// nothing when no --now was given, --now is not earlier than wall, a
// knowledge database fixes the time, or no rule expired in between. It uses
// the same expiry count as the knowledge age note.
func pinnedNowExpiry(knowledge Knowledge, pinned, wall time.Time) (string, *scanreport.Gap) {
	if pinned.IsZero() || knowledge.Store() != nil || !pinned.Before(wall) {
		return "", nil
	}
	aged, ok := knowledge.(interface {
		KnowledgeAge() []knowledgeage.Source
	})
	if !ok {
		return "", nil
	}
	sources := aged.KnowledgeAge()
	expired := knowledgeage.Summarize(sources, wall).Expired
	if expired <= knowledgeage.Summarize(sources, pinned).Expired {
		return "", nil
	}
	return PinnedNowText(pinned, wall, expired), gapPtr(scanreport.NewGap("knowledge", nil, scanreport.GapPinnedNowStale, pinned.Format(time.RFC3339), wall.Format("2006-01-02"), expired))
}

// PinnedNowText words the warning for a --now earlier than the real time wall
// when expired knowledge rules hide behind it.
func PinnedNowText(pinned, wall time.Time, expired int) string {
	return fmt.Sprintf("warning: --now %s is earlier than today (%s) and %d knowledge rules have expired since; the pinned time hides it. Drop --now to evaluate at the real time", pinned.Format(time.RFC3339), wall.Format("2006-01-02"), expired)
}

func gapPtr(gap scanreport.Gap) *scanreport.Gap { return &gap }

// componentCatalog names the catalog's projects and their components.
type componentCatalog interface {
	Projects() []string
	Component(slug string) (string, bool)
}

func entry(inventory map[string]*scanreport.Component, knowledge componentCatalog, slug string, slugs *[]string) *scanreport.Component {
	if component, found := inventory[slug]; found {
		return component
	}
	purl, _ := knowledge.Component(slug)
	component := &scanreport.Component{Name: slug, Component: purl}
	inventory[slug] = component
	*slugs = append(*slugs, slug)
	return component
}

// loadConfig reads --config, or prufyx.yaml next to the first input (the
// current directory when no input is named). It returns the directory that
// relative inputs in the file are resolved against.
func loadConfig(request Request) (scanconfig.Config, string, error) {
	path := request.Config
	if path == "" {
		first := "."
		if len(request.Paths) > 0 {
			first = request.Paths[0]
		}
		found, ok, err := scanconfig.Discover(first)
		if err != nil {
			return scanconfig.Config{}, "", configError(err, request)
		}
		if !ok {
			return scanconfig.Config{}, "", nil
		}
		path = found
	}
	config, err := scanconfig.Load(path, request.Permissions)
	if err != nil {
		return scanconfig.Config{}, "", configError(err, request)
	}
	return config, filepath.Dir(path), nil
}

func configError(err error, request Request) error {
	var configErr interface{ Unwrap() error }
	switch {
	case errors.Is(err, intake.ErrPermissions):
		return permissionError(err, request)
	case errors.Is(err, scanconfig.ErrConfig) && errors.As(err, &configErr):
		return usage(scanreport.UsageConfig, err.Error())
	}
	return usage(scanreport.UsageInputNotAccepted, scanreport.UsageConfigNotAccepted)
}

func permissionError(err error, request Request) error {
	message := scanreport.Text(scanreport.UsagePermissions, request.PermissionsName)
	if request.Permissions == intake.RefuseWritable {
		message = scanreport.Text(scanreport.UsagePermissionsWrite)
	}
	if !request.Redact {
		message = scanreport.Text(scanreport.UsageInputDetail, message, err.Error())
	}
	return usage(scanreport.UsageInputNotAccepted, message)
}

// inputError turns an intake refusal into a usage error. The underlying
// message names the path; it is left out under --redact.
func inputError(err error, request Request) error {
	if errors.Is(err, intake.ErrPermissions) {
		return permissionError(err, request)
	}
	message := scanreport.Text(scanreport.UsageInputUnreadable)
	switch {
	case errors.Is(err, intake.ErrLimit):
		message = scanreport.Text(scanreport.UsageInputLimit)
	case errors.Is(err, intake.ErrDecode):
		var named *intake.DecodeError
		if errors.As(err, &named) {
			if request.Redact {
				return usage(scanreport.UsageInputNotAccepted, scanreport.Text(scanreport.UsageInputDetail, scanreport.Text(scanreport.UsageInputDecode), fmt.Sprintf("line %d: %s", named.Line, named.What)))
			}
			return usage(scanreport.UsageInputNotAccepted, scanreport.Text(scanreport.UsageInputRefused, named.Error()))
		}
		message = scanreport.Text(scanreport.UsageInputDecode)
	case errors.Is(err, validation.ErrUnsupportedPlatform):
		// A fixed message, shown even when paths are redacted.
		message = scanreport.Text(scanreport.UsageInputWindows)
	}
	if !request.Redact {
		message = scanreport.Text(scanreport.UsageInputDetail, message, err.Error())
	}
	return usage(scanreport.UsageInputNotAccepted, message)
}

// checkComponents refuses a component name that is not in the catalog,
// naming the closest ones.
func checkComponents(knowledge componentCatalog, effective scanconfig.Effective) error {
	names := make([]string, 0, len(effective.Current)+len(effective.Target)+len(effective.Helm))
	for slug := range effective.Current {
		names = append(names, slug)
	}
	for slug := range effective.Target {
		names = append(names, slug)
	}
	for slug := range effective.Helm {
		names = append(names, slug)
	}
	sort.Strings(names)
	for _, slug := range names {
		if _, ok := knowledge.Component(slug); !ok {
			if _, community := cncfprepare.CommunityCustomResourceProject(slug); community {
				return usage(scanreport.UsageCommunityComponent, quote(slug))
			}
			if near := closest(slug, knowledge.Projects(), 3); len(near) > 0 {
				return usage(scanreport.UsageUnknownComponent, quote(slug), strings.Join(near, ", "))
			}
			return usage(scanreport.UsageUnknownComponentNoMatch, quote(slug))
		}
	}
	return nil
}

// declaredOf is what the call declared for a component: its versions, where
// they came from, and its chart.
func declaredOf(effective scanconfig.Effective, slug string) UnknownComponent {
	declared := UnknownComponent{
		current: effective.Current[slug].Value, currentSource: string(effective.Current[slug].Source),
		target: effective.Target[slug].Value, targetSource: string(effective.Target[slug].Source),
	}
	if helm, ok := effective.Helm[slug]; ok {
		declared.chart = helm.Chart.Value
	}
	return declared
}

func dropComponent(effective *scanconfig.Effective, slug string) {
	delete(effective.Current, slug)
	delete(effective.Target, slug)
	delete(effective.Helm, slug)
}

func namedComponents(effective scanconfig.Effective) []string {
	seen := map[string]bool{}
	for slug := range effective.Current {
		seen[slug] = true
	}
	for slug := range effective.Target {
		seen[slug] = true
	}
	for slug := range effective.Helm {
		seen[slug] = true
	}
	names := make([]string, 0, len(seen))
	for slug := range seen {
		names = append(names, slug)
	}
	sort.Strings(names)
	return names
}

// splitUnknown removes from effective every component the catalog does not
// name (or that is a community project) and returns them with a typed reason.
// With only set, a name for which only returns false is left in effective, for
// the refusal of an unknown name that follows.
func splitUnknown(knowledge componentCatalog, effective *scanconfig.Effective, newest []string, only func(slug string) bool) []UnknownComponent {
	var out []UnknownComponent
	names := namedComponents(*effective)
	for _, slug := range newest {
		if !slices.Contains(names, slug) {
			names = append(names, slug)
		}
	}
	sort.Strings(names)
	for _, slug := range names {
		if _, ok := knowledge.Component(slug); ok {
			continue
		}
		if only != nil && !only(slug) {
			continue
		}
		declared := declaredOf(*effective, slug)
		if _, community := cncfprepare.CommunityCustomResourceProject(slug); community {
			declared.Component, declared.Reason = slug, UnknownNotCovered
			declared.Detail = slug + " is in the community catalog; scan reads no knowledge about community projects yet"
		} else if slices.Contains(knowledge.Projects(), slug) {
			declared.Component, declared.Reason = slug, UnknownNotCovered
			declared.Detail = slug + " is in the catalog; scan reads no knowledge about it yet"
		} else {
			detail := slug + " is not in the catalog"
			if near := closest(slug, knowledge.Projects(), 3); len(near) > 0 {
				detail += "; closest: " + strings.Join(near, ", ")
			}
			declared.Component, declared.Reason, declared.Detail = slug, UnknownNotInCatalog, detail
		}
		out = append(out, declared)
		dropComponent(effective, slug)
	}
	return out
}

// splitCommunityUnknown removes the community projects the open knowledge
// holds nothing for.
func splitCommunityUnknown(knowledge Knowledge, effective *scanconfig.Effective) []UnknownComponent {
	if knowledge == nil {
		return nil
	}
	var out []UnknownComponent
	for _, slug := range namedComponents(*effective) {
		if !isCommunity(slug) {
			continue
		}
		if _, ok := knowledge.Component(slug); !ok {
			declared := declaredOf(*effective, slug)
			declared.Component, declared.Reason = slug, UnknownNotCovered
			declared.Detail = slug + " is in the community catalog; scan reads no knowledge about it yet"
			out = append(out, declared)
			dropComponent(effective, slug)
		}
	}
	return out
}

// inputPaths are the paths given on the command line, else the inputs of the
// configuration file resolved against its directory, else ".".
func inputPaths(effective scanconfig.Effective, configDir string) ([]string, error) {
	if !effective.Inputs.Set || len(effective.Inputs.Value) == 0 {
		return []string{"."}, nil
	}
	if effective.Inputs.Source == scanconfig.FromFlag {
		return effective.Inputs.Value, nil
	}
	paths := make([]string, 0, len(effective.Inputs.Value))
	for _, input := range effective.Inputs.Value {
		joined := filepath.Join(configDir, input)
		if rel, err := filepath.Rel(configDir, joined); err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return nil, usage(scanreport.UsageInputNotAccepted, scanreport.UsageConfigInputs)
		}
		paths = append(paths, joined)
	}
	return paths, nil
}

// omittedConfigDocument is the reason a scan configuration document found
// among the inputs is not evaluated.
const omittedConfigDocument = "CONFIG_DOCUMENT"

// splitConfigDocuments drops scan configuration documents, and a maintainer's
// project file documents, from the manifests and lists them, with every intake
// omission, as omitted. A document that names itself a configuration but holds
// any other top-level key is kept and read like any other, and so is one that
// is a List item: the List's pagination mark is read from its kept items.
// Every document that names itself a configuration, kept or omitted, is named
// in a gap, unless it is omitted and is the configuration this scan reads (the
// file with configDigest): its settings are not applied. A project file
// document is matched by itself, on its exact version and kind; it also holds
// no key outside its schema and is not a List item. The returned workspace is
// the apply set the preparation reads.
func splitConfigDocuments(workspace intake.Workspace, report *scanreport.Report, configDigest string, redact bool) intake.Workspace {
	// Auxiliary documents (a chart's Chart.yaml) say which documents of a raw
	// chart may not be rendered.
	manifests := intake.Workspace{Omissions: workspace.Omissions, Auxiliary: workspace.Auxiliary, MayWrite: workspace.MayWrite, MayWriteFile: workspace.MayWriteFile, Skipped: workspace.Skipped, Digest: workspace.Digest}
	for _, document := range workspace.Documents {
		config := scanconfig.IsConfigDocument(document.APIVersion, document.Kind)
		omit := config && document.Source.Item < 0 && scanconfig.HasOnlyConfigKeys(document.Value)
		if config && !(omit && document.Source.Digest == configDigest) {
			report.Gaps = append(report.Gaps, otherConfigGap(document.Source.Display, redact))
		}
		projectFile := document.Source.Item < 0 && projectfile.IsDocument(document.APIVersion, document.Kind, document.Value)
		if omit || projectFile {
			report.Omitted = append(report.Omitted, omitted(document.Source, omittedConfigDocument))
			continue
		}
		manifests.Documents = append(manifests.Documents, document)
	}
	for _, omission := range workspace.Omissions {
		entry := omitted(omission.Source, string(omission.Reason))
		if cncfprepare.ValidObjectIdentity(omission.APIVersion, omission.Kind) {
			entry.APIVersion, entry.Kind = omission.APIVersion, omission.Kind
		}
		report.Omitted = append(report.Omitted, entry)
	}
	return manifests
}

// otherConfigGap names a configuration document that is not the one the scan
// reads. A path too long for the gap text is cut from the left, so the file
// name survives.
func otherConfigGap(path string, redact bool) scanreport.Gap {
	gap := func(name string) scanreport.Gap {
		return scanreport.NewGap("input", nil, scanreport.GapDocumentsOtherConfig, name)
	}
	if redact {
		path = scanreport.RedactValue(path)
	}
	room := scanreport.MaxText - len(gap("").Detail)
	name := strconv.Quote(path)
	if len(name) > room {
		tail := []rune(path)
		tail = tail[max(0, len(tail)-room):]
		for len(tail) > 0 && len(strconv.Quote("..."+string(tail))) > room {
			tail = tail[1:]
		}
		name = strconv.Quote("..." + string(tail))
	}
	return gap(name)
}

// omissionCounts counts the intake omissions by the gap each reason maps to;
// a reason without a mapping counts as a document shape gap. Every route
// that reads the workspace turns these into gaps, never into a pass.
func omissionCounts(omissions []intake.Omission) map[scanreport.GapKey]int {
	counts := map[scanreport.GapKey]int{}
	for _, omission := range omissions {
		outcome, known := reasonOutcomes[string(omission.Reason)]
		if !known || outcome.gap == "" {
			outcome.gap = scanreport.GapDocumentsShape
		}
		counts[outcome.gap]++
	}
	return counts
}

// omissionArgs are the arguments of the gap that counts n omissions of key:
// the templated gap also names the field of the first templated one.
func omissionArgs(key scanreport.GapKey, n int, omissions []intake.Omission) []any {
	if key != scanreport.GapDocumentsTemplated {
		return []any{n}
	}
	where := "a document that was not read"
	for _, omission := range omissions {
		if omission.Where != "" {
			where = omission.Where
			break
		}
	}
	return []any{n, where}
}

func omitted(source intake.Source, reason string) scanreport.Omitted {
	return scanreport.Omitted{File: source.Display, Document: source.Document, Item: source.Item, Line: source.Line, Reason: reason}
}

// declarations are the Kubernetes declarations after flags override the file.
type declarations struct {
	distribution    string
	distributionSet bool
	scopeComplete   bool
	applyRequired   bool
	// kubelet are the declared kubelet versions; the zero value declares none.
	kubelet cncfprepare.KubeletDeclaration
}

// kubeletDeclarationOf reads the declared kubelet versions after flags
// override the file and validates them with the check route's rules. A
// declaration that does not validate is a usage error: it is never ignored
// and never read as a pass.
func kubeletDeclarationOf(effective scanconfig.Effective) (cncfprepare.KubeletDeclaration, error) {
	minimum, maximum := effective.MinimumKubeletVersion, effective.MaximumKubeletVersion
	if !minimum.Set && !maximum.Set {
		return cncfprepare.KubeletDeclaration{}, nil
	}
	if !minimum.Set {
		// A maximum without a minimum.
		return cncfprepare.KubeletDeclaration{}, usage(scanreport.UsageKubeletVersions)
	}
	declaration := cncfprepare.KubeletDeclaration{Minimum: minimum.Value, Maximum: maximum.Value, Source: string(minimum.Source)}
	if maximum.Set && maximum.Source != minimum.Source {
		declaration.Source = "mixed"
	}
	// An empty value is "declared but empty", not "not declared".
	if declaration.Minimum == "" || maximum.Set && declaration.Maximum == "" || cncfprepare.ValidateKubeletVersionDeclarations(declaration.Minimum, declaration.Maximum) != nil {
		return cncfprepare.KubeletDeclaration{}, usage(scanreport.UsageKubeletVersions)
	}
	return declaration, nil
}

func declarationsOf(effective scanconfig.Effective) declarations {
	return declarations{
		distribution: effective.Distribution.Value, distributionSet: effective.Distribution.Set,
		scopeComplete: effective.ResourceScopeComplete.Set && effective.ResourceScopeComplete.Value,
		applyRequired: effective.TargetApplyRequired.Set && effective.TargetApplyRequired.Value,
	}
}

// isCommunity reports whether slug is a community project of the reviewed
// custom-resource table (outside the embedded CNCF landscape catalog).
func isCommunity(slug string) bool {
	_, community := cncfprepare.CommunityCustomResourceProject(slug)
	return community
}

// namesCommunity reports whether the scan names a community project.
func namesCommunity(effective scanconfig.Effective) bool {
	for slug := range effective.Current {
		if isCommunity(slug) {
			return true
		}
	}
	for slug := range effective.Target {
		if isCommunity(slug) {
			return true
		}
	}
	return false
}

// checkCommunityKnown refuses a community project the knowledge holds no
// data for, with the answer given for every community project before the
// community knowledge step. The component catalog names community projects
// when it is the compiled catalog alone (a scan with --knowledge-db); the
// knowledge they are looked up in is known only once it is open.
func checkCommunityKnown(knowledge Knowledge, effective scanconfig.Effective) error {
	if knowledge == nil {
		return nil
	}
	names := make([]string, 0, len(effective.Current)+len(effective.Target))
	for slug := range effective.Current {
		names = append(names, slug)
	}
	for slug := range effective.Target {
		names = append(names, slug)
	}
	sort.Strings(names)
	for _, slug := range names {
		if !isCommunity(slug) {
			continue
		}
		if _, ok := knowledge.Component(slug); !ok {
			return usage(scanreport.UsageCommunityComponent, quote(slug))
		}
	}
	return nil
}

// storeGap is the gap of a project the selected store cannot answer for: it
// has no target in the index, or its target holds rules this build cannot
// evaluate.
func storeGap(store *StoreInfo, slug string) (scanreport.Gap, bool) {
	if store == nil {
		return scanreport.Gap{}, false
	}
	if store.Absent[slug] {
		return scanreport.NewGap(slug, nil, scanreport.GapProjectNotInKnowledge, slug), true
	}
	if store.Unreadable[slug] {
		gap := scanreport.NewGap(slug, nil, scanreport.GapProjectRulesDeferred, slug)
		gap.Detail = "selected target semantic identity is unverified; upgrade to a compatible reader; no target-derived rule was evaluated"
		return gap, true
	}
	if n := store.Deferred[slug]; n > 0 {
		return scanreport.NewGap(slug, nil, scanreport.GapProjectRulesDeferred, slug), true
	}
	return scanreport.Gap{}, false
}

func quoteAll(paths []string) []string {
	out := make([]string, len(paths))
	for i, path := range paths {
		out[i] = strconv.QuoteToASCII(path)
	}
	return out
}

// inputLimits maps --max-memory-profile to intake limits. The zero Limits
// selects the built-in caps; the only other profile lowers them.
func inputLimits(request Request) intake.Limits {
	if request.MemoryProfile == "small" {
		return intake.SmallLimits()
	}
	return intake.Limits{}
}

// renderedStreamBytes bounds the one stream the comparison of two renders gives
// to the scan.
const renderedStreamBytes int64 = 16 << 20

// renderedLimits raises the bound of one stream for rendered input only: a scan
// of a user's files keeps its bounds.
func renderedLimits(limits intake.Limits, options Options) intake.Limits {
	if options.RenderedInput {
		limits.FileBytes = renderedStreamBytes
	}
	return limits
}

// splitVersionScheme removes from effective every component whose declared
// version is a well-formed token of a scheme other than X.Y.Z, and returns
// them with a typed reason. Kubernetes stays strict.
func splitVersionScheme(effective *scanconfig.Effective) []UnknownComponent {
	var out []UnknownComponent
	for _, slug := range namedComponents(*effective) {
		if slug == kubernetesSlug {
			continue
		}
		token := ""
		for _, value := range []string{effective.Current[slug].Value, effective.Target[slug].Value} {
			if value != "" && !validVersion(value) {
				token = value
				break
			}
		}
		if token == "" {
			continue
		}
		gap := scanreport.NewGap(slug, nil, scanreport.GapVersionScheme, slug, token)
		out = append(out, UnknownComponent{version: token, Component: slug, Reason: UnknownVersionScheme, Detail: gap.Detail, Action: gap.Action})
		dropComponent(effective, slug)
	}
	return out
}
