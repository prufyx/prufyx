// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/currentbundle"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgepublish"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgerelease"
)

func runKnowledgePublish(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return knowledgePublishError()
	}
	switch args[0] {
	case "prepare-targets":
		return runPrepareTargets(args[1:])
	case "prepare-snapshot":
		return runPrepareSnapshot(args[1:])
	case "prepare-timestamp":
		return runPrepareTimestamp(args[1:])
	case "prepare-root-transition":
		return runPrepareRootTransition(args[1:], stdout)
	case "finalize-role":
		return runFinalizeRole(args[1:])
	case "finalize-root-transition":
		return runFinalizeRootTransition(args[1:], stdout)
	case "finalize-rotated-package":
		return runFinalizeRotatedPackage(args[1:], stdout)
	case "release":
		return runKnowledgeRelease(args[1:], stdout)
	case "finalize-package":
		return runFinalizeKnowledgePackage(args[1:], stdout)
	case "refresh-timestamp":
		return runRefreshTimestamp(args[1:], stdout)
	case "live-state":
		return runLiveState(args[1:], stdout)
	case "deploy-guard":
		return runDeployGuard(args[1:], stdout)
	case "content-digest":
		return runContentDigest(args[1:], stdout)
	case "pin-guard":
		return runPinGuard(args[1:], stdout)
	default:
		return knowledgePublishError()
	}
}

func runFinalizeRotatedPackage(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish finalize-rotated-package", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var initialRoot, initialDigest, target, targetsDir, targets, snapshot, timestamp, output, oldestClient string
	var successors []string
	flags.StringVar(&initialRoot, "initial-root", "", "independently pinned initial root")
	flags.StringVar(&initialDigest, "initial-root-digest", "", "exact initial root SHA-256")
	flags.Func("successor-root", "finalized successor root; repeat in N+1 order", func(v string) error { successors = append(successors, v); return nil })
	flags.StringVar(&target, "target", "", "retired single-target input; use --targets-dir")
	flags.StringVar(&targetsDir, "targets-dir", "", "per-project targets directory (instead of --target)")
	flags.StringVar(&oldestClient, "oldest-client", "", oldestClientHelp)
	flags.StringVar(&targets, "targets", "", "finalized targets metadata")
	flags.StringVar(&snapshot, "snapshot", "", "finalized snapshot metadata")
	flags.StringVar(&timestamp, "timestamp", "", "finalized timestamp metadata")
	flags.StringVar(&output, "output", "", "new anchored rotated package")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			if _, e := fmt.Fprintln(stdout, "usage: prufyx-maintainer knowledge-publish finalize-rotated-package --initial-root ABS --initial-root-digest sha256:... --successor-root ABS [--successor-root ABS ...] (--target ABS | --targets-dir ABS) [--oldest-client vX.Y.Z] --targets ABS --snapshot ABS --timestamp ABS --output ABS"); e != nil {
				return e
			}
			_, e := fmt.Fprintln(stdout, "supply 1-8 finalized successors in N+1..K order; the package is for a client currently trusting N. The receipt is stateless verification, not store eligibility.")
			return e
		}
		return knowledgePublishError()
	}
	if flags.NArg() != 0 || initialRoot == "" || initialDigest == "" || target != "" || targetsDir == "" || targets == "" || snapshot == "" || timestamp == "" || output == "" || !filepath.IsAbs(output) || len(successors) == 0 || len(successors) > 8 {
		return knowledgePublishError()
	}
	initialRaw, e1 := readPublishInput(initialRoot, knowledgepublish.MaxRootBytes)
	targetRaw, projects, e2 := readTargetInput(target, targetsDir, oldestClient)
	targetsRaw, e3 := readPublishInput(targets, knowledgepublish.MaxRoleBytes)
	snapshotRaw, e4 := readPublishInput(snapshot, knowledgepublish.MaxRoleBytes)
	timestampRaw, e5 := readPublishInput(timestamp, knowledgepublish.MaxRoleBytes)
	rootRaw := make([][]byte, 0, len(successors))
	for _, path := range successors {
		raw, e := readPublishInput(path, knowledgepublish.MaxRootBytes)
		if e != nil {
			return knowledgePublishError()
		}
		rootRaw = append(rootRaw, raw)
	}
	if e2 != nil && e1 == nil && e3 == nil && e4 == nil && e5 == nil {
		return publishInputError(e2)
	}
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil {
		return knowledgePublishError()
	}
	packageRaw, receipt, err := knowledgepublish.FinalizeRotatedPackage(knowledgepublish.RotatedFinalizePackageOptions{InitialRoot: initialRaw, InitialRootDigest: initialDigest, SuccessorRoots: rootRaw, Target: targetRaw, Projects: projects, Targets: targetsRaw, Snapshot: snapshotRaw, Timestamp: timestampRaw})
	if err != nil || knowledgepublish.WriteExclusive(output, packageRaw) != nil {
		return knowledgePublishError()
	}
	encoded, err := json.Marshal(receipt)
	if err != nil {
		return knowledgePublishError()
	}
	if _, err = fmt.Fprintln(stdout, string(encoded)); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: receipt output failed"}
	}
	return nil
}

func runPrepareRootTransition(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish prepare-root-transition", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var trusted, trustedDigest, template, templateDigest, output string
	flags.StringVar(&trusted, "trusted-root", "", "currently trusted signed public root")
	flags.StringVar(&trustedDigest, "trusted-root-digest", "", "independently verified trusted root SHA-256")
	flags.StringVar(&template, "successor-template", "", "self-signed public successor root template")
	flags.StringVar(&templateDigest, "successor-template-digest", "", "exact successor template SHA-256")
	flags.StringVar(&output, "output", "", "new private transition step directory")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			_, e := fmt.Fprintln(stdout, "usage: prufyx-maintainer knowledge-publish prepare-root-transition --trusted-root ABS --trusted-root-digest sha256:... --successor-template ABS --successor-template-digest sha256:... --output ABS")
			return e
		}
		return knowledgePublishError()
	}
	if flags.NArg() != 0 || trusted == "" || trustedDigest == "" || template == "" || templateDigest == "" || output == "" || !filepath.IsAbs(output) {
		return knowledgePublishError()
	}
	trustedRaw, e1 := readPublishInput(trusted, knowledgepublish.MaxRootBytes)
	templateRaw, e2 := readPublishInput(template, knowledgepublish.MaxRootBytes)
	p, err := knowledgepublish.PrepareRootTransition(knowledgepublish.RootTransitionOptions{TrustedRoot: trustedRaw, TrustedRootDigest: trustedDigest, SuccessorTemplate: templateRaw, SuccessorTemplateDigest: templateDigest})
	if e1 != nil || e2 != nil || err != nil || knowledgepublish.WritePreparation(output, knowledgepublish.Preparation{Role: "root", UnsignedMetadata: p.UnsignedMetadata, Payload: p.Payload, Request: p.Request}) != nil {
		return knowledgePublishError()
	}
	return nil
}

func runFinalizeRootTransition(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish finalize-root-transition", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var trusted, trustedDigest, template, templateDigest, unsigned, request, output string
	var signatures []string
	flags.StringVar(&trusted, "trusted-root", "", "currently trusted signed public root")
	flags.StringVar(&trustedDigest, "trusted-root-digest", "", "independently verified trusted root SHA-256")
	flags.StringVar(&template, "successor-template", "", "self-signed public successor root template")
	flags.StringVar(&templateDigest, "successor-template-digest", "", "exact successor template SHA-256")
	flags.StringVar(&unsigned, "unsigned", "", "exact prepared unsigned successor root")
	flags.StringVar(&request, "request", "", "exact prepared root-transition request")
	flags.StringVar(&output, "output", "", "new finalized successor root")
	flags.Func("signatures", "absolute root signature contribution; repeat for each contribution", func(v string) error { signatures = append(signatures, v); return nil })
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			_, e := fmt.Fprintln(stdout, "usage: prufyx-maintainer knowledge-publish finalize-root-transition --trusted-root ABS --trusted-root-digest sha256:... --successor-template ABS --successor-template-digest sha256:... --unsigned ABS --request ABS --signatures ABS [--signatures ABS ...] --output ABS")
			return e
		}
		return knowledgePublishError()
	}
	if flags.NArg() != 0 || trusted == "" || trustedDigest == "" || template == "" || templateDigest == "" || unsigned == "" || request == "" || output == "" || len(signatures) == 0 || len(signatures) > 32 || !filepath.IsAbs(output) {
		return knowledgePublishError()
	}
	tr, e1 := readPublishInput(trusted, knowledgepublish.MaxRootBytes)
	tp, e2 := readPublishInput(template, knowledgepublish.MaxRootBytes)
	un, e3 := readPublishInput(unsigned, knowledgepublish.MaxRootBytes)
	rq, e4 := readPublishInput(request, knowledgepublish.MaxEnvelopeBytes)
	all := make([][]byte, 0, len(signatures))
	for _, path := range signatures {
		raw, e := readPublishInput(path, knowledgepublish.MaxEnvelopeBytes)
		if e != nil {
			return knowledgePublishError()
		}
		all = append(all, raw)
	}
	finalized, receipt, err := knowledgepublish.FinalizeRootTransition(knowledgepublish.RootTransitionFinalizeOptions{RootTransitionOptions: knowledgepublish.RootTransitionOptions{TrustedRoot: tr, TrustedRootDigest: trustedDigest, SuccessorTemplate: tp, SuccessorTemplateDigest: templateDigest}, UnsignedMetadata: un, Request: rq, Signatures: all})
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || err != nil || knowledgepublish.WriteExclusive(output, finalized) != nil {
		return knowledgePublishError()
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return knowledgePublishError()
	}
	if _, err = fmt.Fprintln(stdout, string(raw)); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: receipt output failed"}
	}
	return nil
}

type publishCommon struct {
	root, rootDigest, target, targetsDir, output string

	oldestClient string
}

const oldestClientHelp = "version of the oldest supported client; required when the targets list a community project (the signing refuses one that client does not know)"

func bindPublishCommon(flags *flag.FlagSet, values *publishCommon, includeTarget bool) {
	flags.StringVar(&values.root, "root", "", "independently supplied signed public TUF root")
	flags.StringVar(&values.rootDigest, "root-digest", "", "independently verified public root SHA-256")
	if includeTarget {
		flags.StringVar(&values.target, "target", "", "retired single-target input; use --targets-dir")
		flags.StringVar(&values.targetsDir, "targets-dir", "", "per-project targets directory (instead of --target)")
		flags.StringVar(&values.oldestClient, "oldest-client", "", oldestClientHelp)
	}
	flags.StringVar(&values.output, "output", "", "new private output path")
}

func runPrepareTargets(args []string) error {
	flags := flag.NewFlagSet("knowledge-publish prepare-targets", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var common publishCommon
	var version int64
	var expires string
	bindPublishCommon(flags, &common, true)
	flags.Int64Var(&version, "version", 0, "positive targets metadata version")
	flags.StringVar(&expires, "expires", "", "targets expiry as exact UTC RFC3339")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !completeCommon(common, true) || version == 0 || expires == "" {
		return knowledgePublishError()
	}
	root, target, projects, err := readRootTarget(common)
	if err != nil {
		return publishInputError(err)
	}
	prepared, err := knowledgepublish.PrepareTargets(knowledgepublish.TargetsOptions{Root: root, Target: target, Projects: projects, RootDigest: common.rootDigest, Version: version, Expires: expires})
	if err != nil || knowledgepublish.WritePreparation(common.output, prepared) != nil {
		return knowledgePublishError()
	}
	return nil
}

func runPrepareSnapshot(args []string) error {
	flags := flag.NewFlagSet("knowledge-publish prepare-snapshot", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var common publishCommon
	var targets, expires string
	var version int64
	bindPublishCommon(flags, &common, true)
	flags.StringVar(&targets, "targets", "", "finalized targets metadata")
	flags.Int64Var(&version, "version", 0, "positive snapshot metadata version")
	flags.StringVar(&expires, "expires", "", "snapshot expiry as exact UTC RFC3339")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !completeCommon(common, true) || targets == "" || version == 0 || expires == "" {
		return knowledgePublishError()
	}
	root, target, projects, err := readRootTarget(common)
	if err != nil {
		return publishInputError(err)
	}
	targetsRaw, err := readPublishInput(targets, knowledgepublish.MaxRoleBytes)
	if err != nil {
		return knowledgePublishError()
	}
	prepared, err := knowledgepublish.PrepareSnapshot(knowledgepublish.SnapshotOptions{Root: root, Target: target, Projects: projects, Targets: targetsRaw, RootDigest: common.rootDigest, Version: version, Expires: expires})
	if err != nil || knowledgepublish.WritePreparation(common.output, prepared) != nil {
		return knowledgePublishError()
	}
	return nil
}

func runPrepareTimestamp(args []string) error {
	flags := flag.NewFlagSet("knowledge-publish prepare-timestamp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var common publishCommon
	var targets, snapshot, expires string
	var version int64
	bindPublishCommon(flags, &common, true)
	flags.StringVar(&targets, "targets", "", "finalized targets metadata")
	flags.StringVar(&snapshot, "snapshot", "", "finalized snapshot metadata")
	flags.Int64Var(&version, "version", 0, "positive timestamp metadata version")
	flags.StringVar(&expires, "expires", "", "timestamp expiry as exact UTC RFC3339")
	if flags.Parse(args) != nil || flags.NArg() != 0 || !completeCommon(common, true) || targets == "" || snapshot == "" || version == 0 || expires == "" {
		return knowledgePublishError()
	}
	root, target, projects, err := readRootTarget(common)
	if err != nil {
		return publishInputError(err)
	}
	targetsRaw, err1 := readPublishInput(targets, knowledgepublish.MaxRoleBytes)
	snapshotRaw, err2 := readPublishInput(snapshot, knowledgepublish.MaxRoleBytes)
	if err1 != nil || err2 != nil {
		return knowledgePublishError()
	}
	prepared, err := knowledgepublish.PrepareTimestamp(knowledgepublish.TimestampOptions{Root: root, Target: target, Projects: projects, Targets: targetsRaw, Snapshot: snapshotRaw, RootDigest: common.rootDigest, Version: version, Expires: expires})
	if err != nil || knowledgepublish.WritePreparation(common.output, prepared) != nil {
		return knowledgePublishError()
	}
	return nil
}

func runFinalizeRole(args []string) error {
	flags := flag.NewFlagSet("knowledge-publish finalize-role", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var root, rootDigest, role, unsigned, signatures, output string
	flags.StringVar(&root, "root", "", "independently supplied signed public TUF root")
	flags.StringVar(&rootDigest, "root-digest", "", "independently verified public root SHA-256")
	flags.StringVar(&role, "role", "", "targets, snapshot, or timestamp")
	flags.StringVar(&unsigned, "unsigned", "", "prepared unsigned metadata")
	flags.StringVar(&signatures, "signatures", "", "external signature envelope")
	flags.StringVar(&output, "output", "", "new finalized metadata file")
	if flags.Parse(args) != nil || flags.NArg() != 0 || root == "" || rootDigest == "" || unsigned == "" || signatures == "" || output == "" {
		return knowledgePublishError()
	}
	rootRaw, err1 := readPublishInput(root, knowledgepublish.MaxRootBytes)
	unsignedRaw, err2 := readPublishInput(unsigned, knowledgepublish.MaxRoleBytes)
	signatureRaw, err3 := readPublishInput(signatures, knowledgepublish.MaxEnvelopeBytes)
	if err1 != nil || err2 != nil || err3 != nil {
		return knowledgePublishError()
	}
	finalized, err := knowledgepublish.FinalizeRole(rootRaw, rootDigest, role, unsignedRaw, signatureRaw)
	if err != nil || knowledgepublish.WriteExclusive(output, finalized) != nil {
		return knowledgePublishError()
	}
	return nil
}

func runFinalizeKnowledgePackage(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish finalize-package", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var common publishCommon
	var targets, snapshot, timestamp, packageURL, releasePlanOutput string
	bindPublishCommon(flags, &common, true)
	flags.StringVar(&targets, "targets", "", "finalized targets metadata")
	flags.StringVar(&snapshot, "snapshot", "", "finalized snapshot metadata")
	flags.StringVar(&timestamp, "timestamp", "", "finalized timestamp metadata")
	flags.StringVar(&packageURL, "package-url", "", "exact HTTPS URL for the complete package")
	flags.StringVar(&releasePlanOutput, "release-plan-output", "", "new local release plan file")
	if flags.Parse(args) != nil {
		return knowledgePublishError()
	}
	if packageURL != "" || releasePlanOutput != "" {
		return knowledgePublishError()
	}
	if flags.NArg() != 0 || !completeCommon(common, true) || targets == "" || snapshot == "" || timestamp == "" {
		return knowledgePublishError()
	}
	root, target, projects, err := readRootTarget(common)
	if err != nil {
		return publishInputError(err)
	}
	targetsRaw, err1 := readPublishInput(targets, knowledgepublish.MaxRoleBytes)
	snapshotRaw, err2 := readPublishInput(snapshot, knowledgepublish.MaxRoleBytes)
	timestampRaw, err3 := readPublishInput(timestamp, knowledgepublish.MaxRoleBytes)
	if err1 != nil || err2 != nil || err3 != nil {
		return knowledgePublishError()
	}
	opts := knowledgepublish.FinalizePackageOptions{Root: root, Target: target, Projects: projects, Targets: targetsRaw, Snapshot: snapshotRaw, Timestamp: timestampRaw, RootDigest: common.rootDigest}
	packageRaw, receipt, err := knowledgepublish.FinalizePackage(opts)
	if err != nil || knowledgepublish.WriteExclusive(common.output, packageRaw) != nil {
		return knowledgePublishError()
	}
	receiptRaw, err := json.Marshal(receipt)
	if err != nil {
		return knowledgePublishError()
	}
	if _, err := fmt.Fprintln(stdout, string(receiptRaw)); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: receipt output failed"}
	}
	return nil
}

func writePackageAndPlan(packagePath string, packageRaw []byte, planPath string, planRaw []byte) error {
	if err := knowledgepublish.WriteExclusive(packagePath, packageRaw); err != nil {
		return err
	}
	// Publication is deliberately ordered, not crash-atomic. The already
	// durable package remains if the plan output cannot be created.
	if planPath != "" {
		return knowledgepublish.WriteExclusive(planPath, planRaw)
	}
	return nil
}

func completeCommon(values publishCommon, target bool) bool {
	// Only the project directory is a supported publication input.
	return values.root != "" && values.rootDigest != "" && values.output != "" && (!target || values.target == "" && values.targetsDir != "") && filepath.IsAbs(values.output)
}

func readRootTarget(values publishCommon) ([]byte, []byte, []knowledgepublish.Target, error) {
	root, err := readPublishInput(values.root, knowledgepublish.MaxRootBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	target, projects, err := readTargetInput(values.target, values.targetsDir, values.oldestClient)
	return root, target, projects, err
}

// readTargetInput reads only the index and project targets from --targets-dir.
// A directory that lists a community project the oldest supported client does
// not know is refused here, before any role is prepared or finalized: the
// publisher leaves such a project out of the directories it writes, and this
// holds a directory that was assembled otherwise to the same rule.
func readTargetInput(target, targetsDir, oldestClient string) ([]byte, []knowledgepublish.Target, error) {
	if target != "" || targetsDir == "" {
		return nil, nil, knowledgePublishError()
	}
	index, projects, err := readTargetsDir(targetsDir)
	if err != nil {
		return nil, nil, err
	}
	if err := cncfcheck.CheckCommunityTargetsForClient(index, oldestClient); err != nil {
		switch {
		case errors.Is(err, cncfcheck.ErrCommunityTargetTooNew):
			return nil, nil, errCommunityTargetsTooNew
		case errors.Is(err, cncfcheck.ErrCommunityClientUnknown):
			return nil, nil, errCommunityClientUnknown
		}
		return nil, nil, err
	}
	return index, projects, nil
}

// The two refusals of a targets directory that name their reason, because the
// reason is something the maintainer can act on. Every other failure keeps its
// own error.
var (
	errCommunityTargetsTooNew = &commandError{code: 2, message: "knowledge-publish: the targets list a project the oldest supported client reads differently; export the targets again with export-knowledge --oldest-client (the version of cli/knowledge/oldest-supported-client.txt) and use that directory"}
	errCommunityClientUnknown = &commandError{code: 2, message: "knowledge-publish: --oldest-client is missing, is not a version, or has no reviewed list of community projects; pass the version of cli/knowledge/oldest-supported-client.txt"}
)

// publishInputError keeps the generic refusal for every input failure except
// the two that name their reason.
func publishInputError(err error) error {
	if errors.Is(err, errCommunityTargetsTooNew) {
		return errCommunityTargetsTooNew
	}
	if errors.Is(err, errCommunityClientUnknown) {
		return errCommunityClientUnknown
	}
	return knowledgePublishError()
}

// readTargetsDir reads the tree written by "knowledge-targets build" or
// "export-knowledge --profile cncf-projects": knowledge/cncf/index.v1.json and
// every *.v1.json under knowledge/cncf/projects and, when present,
// knowledge/community/projects. Anything else in those directories is refused.
func readTargetsDir(dir string) ([]byte, []knowledgepublish.Target, error) {
	if !filepath.IsAbs(dir) {
		return nil, nil, knowledgepublish.ErrRejected
	}
	index, err := readPublishInput(filepath.Join(dir, "knowledge", "cncf", "index.v1.json"), knowledgepublish.MaxTargetBytes)
	if err != nil {
		return nil, nil, err
	}
	var projects []knowledgepublish.Target
	for _, sub := range []struct {
		rel      string
		optional bool
	}{{"cncf/projects", false}, {"community/projects", true}} {
		entries, err := os.ReadDir(filepath.Join(dir, "knowledge", filepath.FromSlash(sub.rel)))
		if errors.Is(err, os.ErrNotExist) && sub.optional {
			continue
		}
		if err != nil {
			return nil, nil, knowledgepublish.ErrRejected
		}
		for _, entry := range entries {
			if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), cncfcheck.ExternalProjectTargetSuffix) || len(projects) >= cncfcheck.MaxExternalIndexProjects {
				return nil, nil, knowledgepublish.ErrRejected
			}
			raw, err := readPublishInput(filepath.Join(dir, "knowledge", filepath.FromSlash(sub.rel), entry.Name()), knowledgepublish.MaxTargetBytes)
			if err != nil {
				return nil, nil, err
			}
			projects = append(projects, knowledgepublish.Target{Path: "knowledge/" + sub.rel + "/" + entry.Name(), Raw: raw})
		}
	}
	if len(projects) == 0 {
		return nil, nil, knowledgepublish.ErrRejected
	}
	return index, projects, nil
}

func readPublishInput(path string, limit int) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, knowledgepublish.ErrRejected
	}
	return currentbundle.ReadBoundedFile(path, limit)
}

func knowledgePublishError() error {
	return &commandError{code: 2, message: "knowledge-publish: operation rejected"}
}

func runKnowledgeRelease(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish release", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var o knowledgerelease.Options
	flags.StringVar(&o.Revision, "revision", "", "positive knowledge revision")
	flags.Int64Var(&o.Version, "version", 0, "positive TUF metadata version for targets, snapshot and timestamp")
	flags.StringVar(&o.Root, "root", "", "signed public TUF root")
	flags.StringVar(&o.RootDigest, "root-digest", "", "independently verified root SHA-256")
	flags.StringVar(&o.TargetsKey, "targets-key", "", "encrypted targets role key file")
	flags.StringVar(&o.SnapshotKey, "snapshot-key", "", "encrypted snapshot role key file")
	flags.StringVar(&o.TimestampKey, "timestamp-key", "", "encrypted timestamp role key file")
	flags.StringVar(&o.PassphraseFile, "passphrase-file", "", "file holding the key passphrase (mode 0600)")
	flags.StringVar(&o.PackageURL, "package-url", "", "retired: release plans are no longer produced")
	flags.StringVar(&o.OutputDir, "output-dir", "", "new absolute output directory")
	flags.StringVar(&o.Expires, "expires", "", "targets and snapshot expiry as exact UTC RFC3339 (max min(evidence expiry, now+21d); required in CI mode)")
	flags.StringVar(&o.TimestampExpires, "timestamp-expires", "", "optional earlier timestamp expiry as exact UTC RFC3339 (default and max min(expires, now+14d))")
	flags.StringVar(&o.ExpectContentDigest, "expect-content-digest", "", "content digest of the reviewed packet; refuses on mismatch before signing")
	flags.StringVar(&o.ExpectIndexDigest, "expect-index-digest", "", "index digest of the reviewed packet; refuses on mismatch before and after signing")
	flags.StringVar(&o.ExpectPreviousPackageDigest, "expect-previous-package-digest", "", "digest of the live package this release replaces")
	flags.StringVar(&o.PreviousPackage, "previous-package", "", "absolute path of the live package (verified against the pinned root)")
	flags.BoolVar(&o.NoLivePackage, "no-live-package", false, "no package is live at all (the very first publication); excludes --previous-package and --expect-previous-package-digest; the only way --ci may sign without a previous package")
	flags.BoolVar(&o.CI, "ci", false, "CI mode: enforce the unattended release guards (never implied by environment variables)")
	flags.StringVar(&o.Profile, "profile", "", "cncf-projects (default); single-target publication is retired")
	flags.StringVar(&o.PreviousIndex, "previous-index", "", "cncf-projects: absolute path of the committed previously published index")
	flags.StringVar(&o.OldestClient, "oldest-client", "", "version of the oldest supported client (vMAJOR.MINOR.PATCH[-pre.N], required: the package names it as its minClientVersion); below the listed-family floor listed attestations are left out of the package; below the community-target floor the targets of community projects it does not know are left out, and a client without a reviewed list is refused")
	flags.BoolVar(&o.FirstRelease, "first-release", false, "cncf-projects: start a fresh index layout (no index published yet, or an engine capability change); instead of --previous-index; says nothing about a live package")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			if _, e := fmt.Fprintln(stdout, "usage: prufyx-maintainer knowledge-publish release --revision N --version N --root ABS --root-digest sha256:... --targets-key ABS --snapshot-key ABS --timestamp-key ABS --passphrase-file ABS (--previous-index ABS | --first-release) --oldest-client vX.Y.Z --output-dir ABS [--expires UTC] [--timestamp-expires UTC] [--expect-content-digest D] [--expect-index-digest D] [--previous-package ABS --expect-previous-package-digest D | --no-live-package] [--ci]"); e != nil {
				return e
			}
			_, e := fmt.Fprintln(stdout, "cncf-projects is the default. Supply exactly one of --previous-index ABS (the committed index of the last release) or --first-release. Single-target publication and release-plan generation are retired; --package-url is rejected.")
			return e
		}
		return knowledgePublishError()
	}
	if flags.NArg() != 0 {
		return knowledgePublishError()
	}
	o.Now = time.Now().UTC()
	// CI mode is explicit: environment variables never change behaviour. The
	// run attempt is read only under --ci.
	if o.CI {
		o.RunAttempt = os.Getenv("GITHUB_RUN_ATTEMPT")
	}
	result, err := knowledgerelease.Run(o)
	if errors.Is(err, cncfcheck.ErrDistributionsNotPublishable) {
		return &commandError{code: 2, message: "knowledge-publish: the pack holds distribution records, which no per-project target carries yet; release refused"}
	}
	if err != nil {
		return knowledgePublishError()
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return knowledgePublishError()
	}
	if _, err := fmt.Fprintln(stdout, string(raw)); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: receipt output failed"}
	}
	return nil
}

func runRefreshTimestamp(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish refresh-timestamp", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var o knowledgerelease.RefreshOptions
	flags.StringVar(&o.Profile, "profile", "", "cncf-projects (default); single-target publication is retired")
	flags.StringVar(&o.LivePackage, "live-package", "", "absolute path of the live package")
	flags.StringVar(&o.ExpectLivePackageDigest, "expect-live-package-digest", "", "required: digest of the live package the refresh may sign over")
	flags.StringVar(&o.Root, "root", "", "signed public TUF root")
	flags.StringVar(&o.RootDigest, "root-digest", "", "independently verified root SHA-256")
	flags.StringVar(&o.TimestampKey, "timestamp-key", "", "encrypted timestamp role key file (the only key loaded)")
	flags.StringVar(&o.PassphraseFile, "passphrase-file", "", "file holding the key passphrase (mode 0600)")
	flags.StringVar(&o.OutputDir, "output-dir", "", "new absolute output directory")
	flags.StringVar(&o.Expires, "expires", "", "optional earlier timestamp expiry as exact UTC RFC3339")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			_, e := fmt.Fprintln(stdout, "usage: prufyx-maintainer knowledge-publish refresh-timestamp --live-package ABS --root ABS --root-digest sha256:... --timestamp-key ABS --passphrase-file ABS --output-dir ABS --expect-live-package-digest D [--profile cncf-projects] [--expires UTC]")
			return e
		}
		return knowledgePublishError()
	}
	if flags.NArg() != 0 {
		return knowledgePublishError()
	}
	o.Now = time.Now().UTC()
	result, err := knowledgerelease.Refresh(o)
	if err != nil {
		if errors.Is(err, knowledgerelease.ErrGuard) {
			// Guard text carries only role names, versions and RFC3339 times.
			return &commandError{code: 2, message: "knowledge-publish: refresh refused: " + err.Error()}
		}
		return knowledgePublishError()
	}
	return printJSON(stdout, result)
}

func runLiveState(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish live-state", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var profile, pkg, root, rootDigest, revision, targets, snapshot, packageDigest string
	flags.StringVar(&profile, "profile", "", "cncf (default) or cncf-projects")
	flags.StringVar(&pkg, "package", "", "absolute path of the package")
	flags.StringVar(&root, "root", "", "signed public TUF root")
	flags.StringVar(&rootDigest, "root-digest", "", "independently verified root SHA-256")
	flags.StringVar(&revision, "expect-revision", "", "packet revision the live state must still have")
	flags.StringVar(&targets, "expect-targets-digest", "", "digest of the live targets.json the plan saw")
	flags.StringVar(&snapshot, "expect-snapshot-digest", "", "digest of the live snapshot.json the plan saw")
	flags.StringVar(&packageDigest, "expect-package-digest", "", "optional exact package digest")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !filepath.IsAbs(pkg) || !filepath.IsAbs(root) {
		return knowledgePublishError()
	}
	state, err := knowledgerelease.InspectLive(pkg, root, rootDigest, profile, packageDigest)
	if err != nil {
		return knowledgePublishError()
	}
	if revision != "" || targets != "" || snapshot != "" {
		// State unchanged: same revision and byte-identical targets and snapshot.
		want := state
		want.Revision, want.TargetsDigest, want.SnapshotDigest = revision, targets, snapshot
		if revision == "" || targets == "" || snapshot == "" || !knowledgerelease.StateUnchanged(want, state) {
			return &commandError{code: 2, message: "knowledge-publish: the live state moved since the plan"}
		}
	}
	return printJSON(stdout, state)
}

func runDeployGuard(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish deploy-guard", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var profile, live, candidate, root, rootDigest, predecessor string
	flags.StringVar(&profile, "profile", "", "cncf (default) or cncf-projects")
	flags.StringVar(&live, "live-package", "", "absolute path of the currently served package")
	flags.StringVar(&candidate, "candidate-package", "", "absolute path of the package to deploy")
	flags.StringVar(&root, "root", "", "signed public TUF root")
	flags.StringVar(&rootDigest, "root-digest", "", "independently verified root SHA-256")
	flags.StringVar(&predecessor, "predecessor-digest", "", "package digest the candidate was built over")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 || !filepath.IsAbs(live) || !filepath.IsAbs(candidate) || !filepath.IsAbs(root) {
		return knowledgePublishError()
	}
	l, err := knowledgerelease.InspectLive(live, root, rootDigest, profile, "")
	if err != nil {
		return knowledgePublishError()
	}
	c, err := knowledgerelease.InspectLive(candidate, root, rootDigest, profile, "")
	if err != nil {
		return knowledgePublishError()
	}
	if err := knowledgerelease.CheckDeploy(l, c, predecessor, time.Now().UTC()); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: deploy refused: " + err.Error()}
	}
	return printJSON(stdout, map[string]any{"status": "OK", "liveTimestampVersion": l.TimestampVersion, "candidateTimestampVersion": c.TimestampVersion, "candidateRevision": c.Revision})
}

func runContentDigest(args []string, stdout io.Writer) error {
	flags := flag.NewFlagSet("knowledge-publish content-digest", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	var o knowledgerelease.Options
	flags.StringVar(&o.Revision, "revision", "", "positive knowledge revision")
	flags.StringVar(&o.Profile, "profile", "", "cncf-projects (default); single-target publication is retired")
	flags.StringVar(&o.PreviousIndex, "previous-index", "", "cncf-projects: absolute path of the previously published index")
	flags.StringVar(&o.OldestClient, "oldest-client", "", "version of the oldest supported client (vMAJOR.MINOR.PATCH[-pre.N], required: the package names it as its minClientVersion); below the listed-family floor listed attestations are left out of the package; below the community-target floor the targets of community projects it does not know are left out, and a client without a reviewed list is refused")
	flags.BoolVar(&o.FirstRelease, "first-release", false, "cncf-projects: start a fresh index layout")
	if err := flags.Parse(args); err != nil || flags.NArg() != 0 {
		return knowledgePublishError()
	}
	d, err := knowledgerelease.ComputeDigests(o)
	if err != nil {
		return knowledgePublishError()
	}
	return printJSON(stdout, d)
}

func printJSON(stdout io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return knowledgePublishError()
	}
	if _, err := fmt.Fprintln(stdout, string(raw)); err != nil {
		return &commandError{code: 2, message: "knowledge-publish: output failed"}
	}
	return nil
}
