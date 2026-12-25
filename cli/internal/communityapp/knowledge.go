// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/certmanagervalues"
	"github.com/prufyx/prufyx/cli/internal/currentbundle"
	"github.com/prufyx/prufyx/cli/internal/knowledge"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/knowledgeauto"
	"github.com/prufyx/prufyx/cli/internal/knowledgecheck"
)

type externalCertRequest struct {
	knowledgeDB, knowledgeRevision, knowledgeBundleDigest, knowledgeTrustReceiptDigest string
	values, valuesDigest, from, to, currentDigest, targetDigest                        string
	schemaValidation, replay, format                                                   string
}

func (r runtime) database(ctx context.Context, args []string) int {
	if len(args) == 0 || help(args[0]) {
		return r.commandHelp("db")
	}
	switch args[0] {
	case "verify":
		return r.databaseVerify(args[1:])
	case "import":
		return r.databaseImport(args[1:])
	case "update":
		return r.databaseUpdate(ctx, args[1:])
	case "status":
		return r.databaseStatus(args[1:])
	case "capabilities":
		return r.databaseCapabilities(args[1:])
	default:
		return r.usage("unknown database command; use prufyx db --help")
	}
}

func (r runtime) databaseVerify(args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(r.stdout, "Usage: prufyx db verify FILE --profile cert-manager|cncf|cncf-projects|spiffe-x509-svid|cloudevents-structured-json|tikv-gcp-v2-wif-backup --bootstrap-root FILE --bootstrap-root-digest SHA256 [--expected-package-digest SHA256] [--expected-revision REVISION] [--expected-bundle-digest SHA256] [--format human|json]")
		return ExitOK
	}
	packagePath := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		packagePath = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("db verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	profile := fs.String("profile", "cert-manager", "cert-manager, cncf, cncf-projects, spiffe-x509-svid, cloudevents-structured-json, or tikv-gcp-v2-wif-backup")
	bootstrapRoot := fs.String("bootstrap-root", "", "independently trusted operator-provisioned TUF root")
	bootstrapRootDigest := fs.String("bootstrap-root-digest", "", "exact trusted root SHA-256")
	expectedPackageDigest := fs.String("expected-package-digest", "", "optional exact package SHA-256 assertion")
	expectedRevision := fs.String("expected-revision", "", "optional exact semantic revision assertion")
	expectedBundleDigest := fs.String("expected-bundle-digest", "", "optional exact bundle SHA-256 assertion")
	format := fs.String("format", "human", "human or json")
	if duplicateFlags(args) || fs.Parse(args) != nil || !validKnowledgeProfile(*profile) || (*format != "human" && *format != "json") {
		return r.usage("invalid database verify arguments; use --help")
	}
	if packagePath == "" && fs.NArg() == 1 {
		packagePath = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return r.usage("database verify requires exactly one package file")
	}
	if packagePath == "" || *bootstrapRoot == "" || *bootstrapRootDigest == "" {
		return r.usage("database verify requires one package and an explicit bootstrap-root path and digest")
	}
	req := knowledge.VerifyRequest{
		PackagePath: packagePath, BootstrapRootPath: *bootstrapRoot, BootstrapRootDigest: *bootstrapRootDigest,
		ExpectedPackageDigest: *expectedPackageDigest, ExpectedRevision: *expectedRevision, ExpectedBundleDigest: *expectedBundleDigest,
	}
	var receipt knowledge.PackageVerificationReceipt
	var err error
	if *profile == "cncf" {
		receipt, err = knowledge.VerifyConstraints(req)
	} else if *profile == "cncf-projects" {
		receipt, err = knowledge.VerifyConstraintsProjects(req)
	} else if *profile == "spiffe-x509-svid" {
		receipt, err = knowledge.VerifySPIFFEX509SVID(req)
	} else if *profile == "cloudevents-structured-json" {
		receipt, err = knowledge.VerifyCloudEventsStructuredJSON(req)
	} else if *profile == "tikv-gcp-v2-wif-backup" {
		receipt, err = knowledge.VerifyTiKVGCPV2WIFBackup(req)
	} else {
		receipt, err = knowledge.Verify(req, knowledgecheck.AdmitBundle)
	}
	if err != nil {
		return r.knowledgeErrorAbout("knowledge package verification failed", err, unsupportedNoDatabase)
	}
	if *format == "json" {
		return r.writeJSON(receipt, ExitOK)
	}
	fmt.Fprintf(r.stdout, "knowledge package verification: %s\nprofile: %s\nrevision: %s\npurpose: %s\ntrust source: %s\ninitial root digest: %s\npackage digest: %s\ntarget: %s\nbundle digest: %s\nnetwork used: false\nstore used: false\nstore changed: false\nrollback against store checked: false\nimport eligibility: NOT_EVALUATED\n", receipt.Status, receipt.Profile, receipt.KnowledgeRevision, receipt.Purpose, receipt.TrustSource, receipt.InitialRootDigest, receipt.PackageDigest, receipt.TargetPath, receipt.TargetDigest)
	for _, project := range receipt.ProjectTargets {
		fmt.Fprintf(r.stdout, "project target: %s revision %s length %d digest %s\n", project.TargetPath, project.Revision, project.Length, project.Digest)
	}
	if receipt.Purpose == "synthetic_test_only" {
		fmt.Fprintln(r.stdout, "authority: synthetic test knowledge only; no official Prufyx trust root or compatibility proof")
	}
	return ExitOK
}

func (r runtime) databaseImport(args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(r.stdout, "Usage: prufyx db import FILE --db-root DIR [--profile cert-manager|cncf|cncf-projects|spiffe-x509-svid|cloudevents-structured-json|tikv-gcp-v2-wif-backup] [--bootstrap-root FILE --bootstrap-root-digest SHA256] [--expected-revision REVISION] [--expected-bundle-digest SHA256] [--format human|json]")
		return ExitOK
	}
	packagePath := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		packagePath = args[0]
		args = args[1:]
	}
	fs := flag.NewFlagSet("db import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbRoot := fs.String("db-root", "", "private knowledge store root")
	profile := fs.String("profile", "cert-manager", "cert-manager, cncf, cncf-projects, spiffe-x509-svid, cloudevents-structured-json, or tikv-gcp-v2-wif-backup in separate directories")
	bootstrapRoot := fs.String("bootstrap-root", "", "initial operator-provisioned TUF root")
	bootstrapRootDigest := fs.String("bootstrap-root-digest", "", "exact initial root SHA-256")
	expectedRevision := fs.String("expected-revision", "", "optional exact semantic revision assertion")
	expectedBundleDigest := fs.String("expected-bundle-digest", "", "optional exact bundle SHA-256 assertion")
	format := fs.String("format", "human", "human or json")
	if duplicateFlags(args) || fs.Parse(args) != nil || *dbRoot == "" || !validKnowledgeProfile(*profile) || (*format != "human" && *format != "json") {
		return r.usage("invalid database import arguments; use --help")
	}
	if packagePath == "" && fs.NArg() == 1 {
		packagePath = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return r.usage("database import requires exactly one package file")
	}
	if packagePath == "" || (*bootstrapRoot == "") != (*bootstrapRootDigest == "") {
		return r.usage("database import requires one package and a complete optional bootstrap-root pair")
	}
	req := knowledge.ImportRequest{
		PackagePath: packagePath, StoreRoot: *dbRoot,
		BootstrapRootPath: *bootstrapRoot, BootstrapRootDigest: *bootstrapRootDigest,
		ExpectedRevision: *expectedRevision, ExpectedBundleDigest: *expectedBundleDigest,
	}
	var receipt knowledge.ImportReceipt
	var err error
	if *profile == "cncf" {
		receipt, err = knowledge.ImportConstraints(req)
	} else if *profile == "cncf-projects" {
		receipt, err = knowledge.ImportConstraintsProjects(req)
	} else if *profile == "spiffe-x509-svid" {
		receipt, err = knowledge.ImportSPIFFEX509SVID(req)
	} else if *profile == "cloudevents-structured-json" {
		receipt, err = knowledge.ImportCloudEventsStructuredJSON(req)
	} else if *profile == "tikv-gcp-v2-wif-backup" {
		receipt, err = knowledge.ImportTiKVGCPV2WIFBackup(req)
	} else {
		receipt, err = knowledge.Import(req, knowledgecheck.AdmitBundle)
	}
	if err != nil {
		if receipt.APIVersion != "" {
			return r.databaseImportRejectedForProfile(receipt, err, *format, *profile)
		}
		return r.knowledgeError("knowledge package import failed", err)
	}
	if *format == "json" {
		return r.writeJSON(receipt, ExitOK)
	}
	if *profile == "cncf" || *profile == "cncf-projects" || *profile == "spiffe-x509-svid" || *profile == "cloudevents-structured-json" || *profile == "tikv-gcp-v2-wif-backup" {
		var output bytes.Buffer
		fmt.Fprintf(&output, "%s knowledge import: %s\nrevision: %s\npurpose: %s\ntrust source: %s\ntarget: %s\nbundle digest: %s\ntrust receipt digest: %s\nnetwork used: false\n", *profile, receipt.Status, receipt.TrustReceipt.KnowledgeRevision, receipt.TrustReceipt.Purpose, receipt.TrustReceipt.TrustSource, receipt.TrustReceipt.TargetPath, receipt.TrustReceipt.TargetDigest, receipt.TrustReceiptDigest)
		if len(receipt.ProjectTargets) > 0 {
			fmt.Fprintf(&output, "project targets: %d\n", len(receipt.ProjectTargets))
		}
		if receipt.Compat {
			fmt.Fprintf(&output, "compat: feed of a later release; %d project(s) unknown to this prufyx kept unread; rules needing unknown facts stay UNKNOWN\n", len(receipt.UnreadableProjects))
		}
		if receipt.TrustReceipt.Purpose == "synthetic_test_only" {
			fmt.Fprintln(&output, "authority: synthetic test knowledge only; no official Prufyx trust root or compatibility proof")
		}
		if _, err := r.stdout.Write(output.Bytes()); err != nil {
			return ExitIntegrity
		}
		return ExitOK
	}
	fmt.Fprintf(r.stdout, "knowledge import: %s\nrevision: %s\npurpose: %s\ntrust source: %s\nbundle digest: %s\ntrust receipt digest: %s\nnetwork used: false\n", receipt.Status, receipt.TrustReceipt.KnowledgeRevision, receipt.TrustReceipt.Purpose, receipt.TrustReceipt.TrustSource, receipt.TrustReceipt.TargetDigest, receipt.TrustReceiptDigest)
	if receipt.TrustReceipt.Purpose == "synthetic_test_only" {
		fmt.Fprintln(r.stdout, "authority: synthetic test knowledge only; no official Prufyx trust root or upstream compatibility authority")
	}
	return ExitOK
}

func (r runtime) databaseStatus(args []string) int {
	if hasHelp(args) {
		fmt.Fprintln(r.stdout, "Usage: prufyx db status [--db-root DIR] [--profile cert-manager|cncf|cncf-projects|spiffe-x509-svid|cloudevents-structured-json|tikv-gcp-v2-wif-backup] [--format human|json]")
		return ExitOK
	}
	fs := flag.NewFlagSet("db status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	dbRoot := fs.String("db-root", "", "private knowledge store root")
	profile := fs.String("profile", "cert-manager", "cert-manager, cncf, cncf-projects, spiffe-x509-svid, cloudevents-structured-json, or tikv-gcp-v2-wif-backup in separate directories")
	format := fs.String("format", "human", "human or json")
	if duplicateFlags(args) || fs.Parse(args) != nil || fs.NArg() != 0 || (*dbRoot == "" && flagProvided(args, "db-root")) || !validKnowledgeProfile(*profile) || (*format != "human" && *format != "json") {
		return r.usage("invalid database status arguments; use --help")
	}
	// Without --db-root the default profile reads the default store location,
	// the one db update installs into; other profiles have none. A bare
	// `db status` therefore asks about that store, not cert-manager.
	if *dbRoot == "" {
		if !flagProvided(args, "profile") {
			*profile = knowledgeauto.Profile
		}
		if _, ok := knowledgeauto.DefaultRoot(); *profile != knowledgeauto.Profile || !ok {
			return r.usage("invalid database status arguments; use --help")
		}
		// Locate writes nothing: status must not create the default store.
		root, present, err := knowledgeauto.Locate()
		if err != nil {
			return r.knowledgeErrorAbout("knowledge database status failed", err, unsupportedStatusChangedNothing)
		}
		if !present {
			if *format == "human" {
				r.embeddedAgeStatus()
			}
			return r.fail("no verified knowledge database is selected; checks use the embedded knowledge", ExitUnknown)
		}
		*dbRoot = root
	}
	var status knowledge.Status
	var err error
	if *profile == "cncf" {
		status, err = knowledge.InspectConstraints(*dbRoot)
	} else if *profile == "cncf-projects" {
		status, err = knowledge.InspectConstraintsProjects(*dbRoot)
	} else if *profile == "spiffe-x509-svid" {
		status, err = knowledge.InspectSPIFFEX509SVID(*dbRoot)
	} else if *profile == "cloudevents-structured-json" {
		status, err = knowledge.InspectCloudEventsStructuredJSON(*dbRoot)
	} else if *profile == "tikv-gcp-v2-wif-backup" {
		status, err = knowledge.InspectTiKVGCPV2WIFBackup(*dbRoot)
	} else {
		status, err = knowledge.Inspect(*dbRoot)
	}
	if err != nil {
		if errors.Is(err, knowledge.ErrNoSelection) {
			return r.fail("no verified knowledge database is selected", ExitUnknown)
		}
		return r.knowledgeErrorAbout("knowledge database status failed", err, unsupportedStatusChangedNothing)
	}
	if *format == "json" {
		return r.writeJSON(status, databaseStatusExit(status))
	}
	if *profile == "cncf" || *profile == "cncf-projects" || *profile == "spiffe-x509-svid" || *profile == "cloudevents-structured-json" || *profile == "tikv-gcp-v2-wif-backup" {
		var output bytes.Buffer
		fmt.Fprintf(&output, "knowledge profile: %s\n", *profile)
		writeKnowledgeStatusHuman(&output, status)
		if status.Purpose == "synthetic_test_only" {
			fmt.Fprintln(&output, "authority: synthetic test knowledge only; no official Prufyx trust root or compatibility proof")
		}
		if _, err := r.stdout.Write(output.Bytes()); err != nil {
			return ExitIntegrity
		}
		return databaseStatusExit(status)
	}
	writeKnowledgeStatusHuman(r.stdout, status)
	if status.Purpose == "synthetic_test_only" {
		fmt.Fprintln(r.stdout, "authority: synthetic test knowledge only; no official Prufyx trust root or upstream compatibility authority")
	}
	return databaseStatusExit(status)
}

// embeddedAgeStatus says how old the knowledge built into this binary is: the
// earliest end date among its active rules, and the expiry note when rules
// have ended or are about to. It is the only knowledge there is when no
// database is installed.
func (r runtime) embeddedAgeStatus() {
	sources, err := batchEmbeddedAge()
	if err != nil {
		return
	}
	now := autoClock().UTC()
	var earliest time.Time
	for _, source := range sources {
		for _, end := range source.Expiries {
			if earliest.IsZero() || end.Before(earliest) {
				earliest = end
			}
		}
	}
	if !earliest.IsZero() {
		fmt.Fprintf(r.stdout, "embedded knowledge: the earliest active rule ends %s\n", earliest.UTC().Format("2006-01-02"))
	}
	if line := knowledgeage.Line(knowledgeage.Summarize(sources, now), now, true); line != "" {
		fmt.Fprintln(r.stdout, line)
	}
}

func validKnowledgeProfile(profile string) bool {
	return profile == "cert-manager" || profile == "cncf" || profile == "cncf-projects" || profile == "spiffe-x509-svid" || profile == "cloudevents-structured-json" || profile == "tikv-gcp-v2-wif-backup"
}

func writeKnowledgeStatusHuman(w io.Writer, status knowledge.Status) {
	trustFreshness := status.TrustFreshness
	if trustFreshness == "" {
		trustFreshness = status.Freshness
	}
	if status.Compat {
		defer fmt.Fprintf(w, "compat: feed of a later release; %d project(s) unknown to this prufyx kept unread; rules needing unknown facts stay UNKNOWN\n", len(status.UnreadableProjects))
	}
	fmt.Fprintf(w, "knowledge database state: %s\nreason: %s\nnext action: %s\nfreshness: %s\ntrust freshness: %s\nsource evidence freshness: %s\nsource evidence earliest expiry: %s\nchecked at: %s\ntrust source: %s\npurpose: %s\nselected revision: %s\nbundle digest: %s\ntrust receipt digest: %s\ncurrent eligible: %t\ncurrent non-revocation: %s\nnetwork used: false\nreadiness scope: selected-store integrity only; individual rules may remain UNKNOWN\n", status.State, status.Reason, status.NextAction, status.Freshness, trustFreshness, status.SourceEvidenceFreshness, status.SourceEvidenceExpiresAt, status.CheckedAt, status.TrustSource, status.Purpose, status.SelectedRevision, status.SelectedBundleDigest, status.TrustReceiptDigest, status.CurrentEligible, status.CurrentNonRevocation)
}

func databaseStatusExit(status knowledge.Status) int {
	if status.State == "INTEGRITY_FAILURE" {
		return ExitIntegrity
	}
	if !status.CurrentEligible {
		return ExitUnknown
	}
	return ExitOK
}

type rejectedImportOutput struct {
	APIVersion         string `json:"apiVersion"`
	Status             string `json:"status"`
	TrustStateAdvanced bool   `json:"trustStateAdvanced"`
	SelectionChanged   bool   `json:"selectionChanged"`
	TrustStateDigest   string `json:"trustStateDigest"`
	ReasonCode         string `json:"reasonCode"`
	NextAction         string `json:"nextAction"`
}

func (r runtime) databaseImportRejected(receipt knowledge.ImportReceipt, err error, format string) int {
	return r.databaseImportRejectedForProfile(receipt, err, format, "cert-manager")
}

func (r runtime) databaseImportRejectedForProfile(receipt knowledge.ImportReceipt, err error, format, profile string) int {
	output := rejectedKnowledgeImport(receipt, err, profile)
	code := ExitIntegrity
	if errors.Is(err, knowledge.ErrUnsupportedKnowledge) {
		code = ExitKnowledgeTooNew
	}
	if format == "json" {
		return r.writeJSON(output, code)
	}
	_, writeErr := fmt.Fprintf(r.stdout, "knowledge import: %s\ntrust state advanced: %t\nselection changed: %t\ntrust state digest: %s\nreason: %s\nnext action: %s\n", output.Status, output.TrustStateAdvanced, output.SelectionChanged, output.TrustStateDigest, output.ReasonCode, output.NextAction)
	if writeErr != nil {
		return code
	}
	return code
}

// expiredPackageNextAction says what is true after a package whose signed
// metadata has expired. When the trust state advanced (only its targets had
// expired, on a store that holds a state) the package is not used, but its
// newer timestamp and snapshot signatures were recorded, and the local
// database answers no check until a newer package is imported. Otherwise
// nothing was recorded by this run, and what the store is in depends on what
// the command knows of it (wait): a second refusal of the same package records
// nothing, and the database still waits.
func expiredPackageNextAction(advanced bool, wait storeWait, what, nothing, run string) string {
	head := "the signed metadata of the " + what + " has expired"
	if advanced {
		return head + " and the package is not used; its newer signatures were recorded, so checks against the local database wait until a newer package is imported; " + run
	}
	switch wait {
	case waitNewer:
		return head + " and the package is not used; the local database already waits for a newer package, so checks against it wait until a newer package is imported; " + run
	case waitFirstImport:
		return head + "; " + nothing + "; the local database holds an unfinished first import, so scans and checks that use it can stay refused until a newer package is imported (--knowledge=embedded uses the knowledge built into the program); " + run
	case waitUnread, waitStoppedUpdate:
		return head + "; " + nothing + " by this run, but the local database may still wait for a newer package if an earlier expired package left it waiting (`prufyx db status` shows it; add the same --db-root, if you used one); " + run
	}
	return head + "; " + nothing + "; " + run
}

// recoveryNextAction is the advice after an import that was interrupted and
// must be resumed. The same package finishes it, unless that package has
// expired: an expired package can never pass, so a newer one is the way on. A
// first import stopped after its first accepted state refuses a different
// package; this text cannot see that case and points to `db status`.
func recoveryNextAction(expired bool) string {
	if expired {
		return "an earlier import was interrupted and this package has expired, so the same package cannot finish it; import a newer signed package (`prufyx db update` later, when the feed has one), with the original bootstrap arguments, if any; if that package is refused the same way, `prufyx db status` says what is left"
	}
	return "retry the exact original signed package with the same expected revision, bundle digest, and original bootstrap arguments, if any"
}

// retainedPackageAdvice follows the recovery advice of `db update`, which keeps
// the package it downloaded. An expired package is no use for the retry.
func retainedPackageAdvice(expired bool) string {
	if expired {
		return "; the retained package has expired and is kept only to look at: a newer package is the way on"
	}
	return "; use db import with the retained local package, not another download"
}

func rejectedKnowledgeImport(receipt knowledge.ImportReceipt, err error, profile string) rejectedImportOutput {
	reason := "KNOWLEDGE_PACKAGE_REJECTED_AFTER_TRUST_VERIFICATION"
	nextAction := "inspect prufyx db status, correct the package, and retry without bootstrap flags when trust state was established"
	if errors.Is(err, knowledge.ErrRecoveryRequired) {
		reason = "KNOWLEDGE_IMPORT_RECOVERY_REQUIRED"
		nextAction = recoveryNextAction(errors.Is(err, knowledge.ErrExpired))
	} else if errors.Is(err, knowledge.ErrExpired) {
		reason = "KNOWLEDGE_TRUST_METADATA_EXPIRED"
		nextAction = expiredPackageNextAction(receipt.TrustStateAdvanced, waitUnread, "package", "nothing was accepted", "import a current signed package")
	} else if errors.Is(err, knowledge.ErrUnsupportedKnowledge) {
		reason, nextAction = unsupportedAdviceFor(err, waitUnread)
	}
	if profile == "cncf" || profile == "cncf-projects" || profile == "spiffe-x509-svid" || profile == "cloudevents-structured-json" || profile == "tikv-gcp-v2-wif-backup" {
		nextAction = strings.ReplaceAll(nextAction, "prufyx db status", "prufyx db status --profile "+profile)
		if errors.Is(err, knowledge.ErrRecoveryRequired) {
			nextAction += "; retain --profile " + profile + " and the same separate store directory"
		}
	}
	return rejectedImportOutput{
		APIVersion: "prufyx.io/knowledge-import-failure/v1", Status: receipt.Status,
		TrustStateAdvanced: receipt.TrustStateAdvanced, SelectionChanged: receipt.SelectionChanged,
		TrustStateDigest: receipt.TrustStateDigest, ReasonCode: reason, NextAction: nextAction,
	}
}

func (r runtime) externalCertManager(args externalCertRequest) int {
	req := knowledgecheck.Request{
		Selection: knowledge.SelectionRequest{
			StoreRoot: args.knowledgeDB, ExpectedRevision: args.knowledgeRevision,
			ExpectedBundleDigest:       args.knowledgeBundleDigest,
			ExpectedTrustReceiptDigest: args.knowledgeTrustReceiptDigest,
		},
		ValuesPath: args.values, ValuesDigest: args.valuesDigest,
		From: args.from, To: args.to, CurrentChartDigest: args.currentDigest,
		TargetChartDigest: args.targetDigest, SchemaValidation: args.schemaValidation,
	}
	if args.replay != "" {
		receipt, err := currentbundle.ReadBoundedFile(args.replay, 1<<20)
		if err != nil {
			if errors.Is(err, currentbundle.ErrIntegrity) {
				return r.fail("historical replay receipt identity changed", ExitIntegrity)
			}
			return r.fail("historical replay receipt failed admission", ExitUsage)
		}
		replay, err := knowledgecheck.ReplayHistorical(req, receipt)
		if err != nil {
			return r.knowledgeErrorAbout("historical external knowledge replay failed", err, unsupportedNothingEvaluated)
		}
		raw, err := knowledgecheck.MarshalHistoricalReplay(replay)
		if err != nil {
			return r.fail("historical replay encoding failed", ExitIntegrity)
		}
		if args.format == "json" {
			fmt.Fprintln(r.stdout, string(raw))
		} else {
			fmt.Fprintf(r.stdout, "historical external knowledge replay: MATCH\noriginal report digest: %s\ncurrent non-revocation: not checked offline\n", replay.OriginalReportDigest)
		}
		return certClaimExit(knowledgecheck.HistoricalClaimStatus(replay))
	}

	report, err := knowledgecheck.EvaluateCurrent(req)
	if err != nil {
		return r.knowledgeErrorAbout("external cert-manager values check failed", err, unsupportedNothingEvaluated)
	}
	raw, err := knowledgecheck.MarshalReport(report)
	if err != nil {
		return r.fail("external report encoding failed", ExitIntegrity)
	}
	if args.format == "json" {
		fmt.Fprintln(r.stdout, string(raw))
	} else {
		writeExternalCertHuman(r.stdout, report)
	}
	return certClaimExit(knowledgecheck.ClaimStatus(report))
}

func writeExternalCertHuman(w io.Writer, report knowledgecheck.Report) {
	fmt.Fprintf(w, "cert-manager removed monitor values: %s\n", scopedHeadline(report.Check.Claim.Status))
	if report.Check.Claim.Status == "PASS" {
		fmt.Fprintln(w, "Whole upgrade: not proven.")
	}
	fmt.Fprintf(w, "claim: %s\nreason: %s\n", report.Check.Claim.ReasonCode, report.Check.Claim.Reason)
	if len(report.Check.MatchedPaths) > 0 {
		fmt.Fprintf(w, "matched curated paths: %s\n", strings.Join(report.Check.MatchedPaths, ", "))
	}
	fmt.Fprintf(w, "values digest: %s\nknowledge origin: external\nknowledge revision: %s\nknowledge purpose: %s\nbundle digest: %s\ntrust source: %s\ntrust receipt digest: %s\nevidence freshness: %s\ncurrent non-revocation: %s\n", report.Check.Inputs.ValuesDigest, report.Knowledge.Revision, report.Knowledge.Purpose, report.Knowledge.BundleDigest, report.Knowledge.TrustSource, report.Knowledge.TrustReceiptDigest, report.Knowledge.EvidenceFreshness, report.Knowledge.CurrentNonRevocation)
	if report.Knowledge.Purpose == "synthetic_test_only" {
		fmt.Fprintln(w, "authority: synthetic test knowledge only; no official Prufyx trust root or upstream compatibility authority")
	}
	fmt.Fprintf(w, "scope: %s\nremediation: %s\naggregate: UNKNOWN; full target Helm schema validation remains outstanding\n", report.Check.Scope, report.Check.Claim.Remediation)
}

func certClaimExit(status string) int {
	switch status {
	case "PASS":
		return ExitOK
	case "BLOCKED":
		return ExitBlocked
	default:
		return ExitUnknown
	}
}

func (r runtime) knowledgeError(message string, err error) int {
	return r.knowledgeErrorAbout(message, err, unsupportedChangedNothing)
}

// knowledgeErrorAbout is knowledgeError with what is true of the local database
// for the command that failed, used when the package or database cannot be read
// by this build (exit 15).
func (r runtime) knowledgeErrorAbout(message string, err error, aboutDatabase string) int {
	if errors.Is(err, knowledge.ErrLayout) {
		return r.fail(message+"; "+knowledgeLayoutNextAction, ExitUsage)
	}
	if errors.Is(err, knowledge.ErrRecoveryRequired) {
		return r.fail(message+"; recovery required: retry the exact original signed package with its original assertions and bootstrap arguments", ExitIntegrity)
	}
	if capabilityMismatch(err) {
		return r.fail(message+"; KNOWLEDGE CAPABILITY MISMATCH: "+capabilityMismatchAdvice+"; "+aboutDatabase, ExitKnowledgeTooNew)
	}
	if errors.Is(err, knowledge.ErrUnsupportedKnowledge) {
		return r.fail(message+"; the knowledge is too new for this prufyx: upgrade prufyx"+tooNewVersionHint(err)+" (releases: "+upgradeReleaseURL+"); "+aboutDatabase, ExitKnowledgeTooNew)
	}
	if errors.Is(err, knowledge.ErrInvalid) || errors.Is(err, certmanagervalues.ErrInvalid) {
		return r.fail(message, ExitUsage)
	}
	return r.fail(message, ExitIntegrity)
}

func (r runtime) writeJSON(value any, code int) int {
	encoder := json.NewEncoder(r.stdout)
	encoder.SetEscapeHTML(true)
	if err := encoder.Encode(value); err != nil {
		return ExitIntegrity
	}
	return code
}

// knowledgeLayoutNextAction explains a CNCF layout mismatch between a
// package or store and the selected profile. Nothing was imported.
const knowledgeLayoutNextAction = "the package or store uses the other CNCF knowledge layout: use --profile cncf-projects for per-project packages and --profile cncf for single-target packages, each with its own store directory; nothing was imported and the selection did not change"
