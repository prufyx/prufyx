// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// contentSignArgs are the parsed inputs of "approval sign --onboarding ...
// --schema content-v1". The schema is chosen only by that flag: without it
// the signer writes the batch schema it always wrote. The owner tier only: a
// bot identity never signs a content-bound file.
type contentSignArgs struct {
	draftPath, baseDir, headDir, keysPath, keysDigest, identity, output, summaryOut string
	validFor                                                                        time.Duration
	validForSet                                                                     bool
	k                                                                               keyFlags
}

// cmdContentSignFlags is the one entry of the signer into the content-bound
// schema: the flag value must be exactly content-v1, the supervised and bot
// admission inputs are refused, and everything else is checked before any key
// is read.
func cmdContentSignFlags(schema string, provided map[string]bool, a contentSignArgs, env approvalEnv, layout Layout, stdout io.Writer, supervised bool) (int, error) {
	if schema != ContentSchemaFlag {
		return 2, fmt.Errorf("--schema %q is not known; the only value is %s", logSafe(schema), ContentSchemaFlag)
	}
	if supervised {
		return 2, errors.New("content-bound approvals are not signed in supervised mode")
	}
	for name := range provided {
		if strings.HasPrefix(name, "admission-") || name == "expected-key-id" {
			return 2, errors.New("content-bound approvals take no bot admission flag")
		}
	}
	if !a.validForSet {
		a.validFor = ContentSignerValidity
	}
	return cmdContentSign(a, env, layout, stdout)
}

func cmdContentSign(a contentSignArgs, env approvalEnv, layout Layout, stdout io.Writer) (int, error) {
	if a.draftPath == "" || a.baseDir == "" || a.headDir == "" || a.keysPath == "" || a.keysDigest == "" || a.identity == "" {
		return 2, usageError{"--onboarding, --base, --head, --keys, --keys-digest and --identity are required"}
	}
	if a.validFor < time.Minute || a.validFor > MaxOnboardingValidity {
		return 2, errors.New("--valid-for must be between 1m and 72h")
	}
	if layout.Onboarding.Dir == "" {
		return 2, errors.New("this layout has no onboarding directory")
	}
	rawDraft, err := readBoundedFile(a.draftPath, maxOnboardingBytes+1)
	if err != nil {
		return 2, err
	}
	var draft onboardingDraft
	if err := strictDecode([]byte(strings.TrimSuffix(string(rawDraft), "\n")), &draft); err != nil {
		return 2, fmt.Errorf("the draft: %w", err)
	}
	base, head, err := batchTrees(layout, a.baseDir, a.headDir)
	if err != nil {
		return 2, err
	}
	keys, err := loadKeysFile(a.keysPath, a.keysDigest)
	if err != nil {
		return 2, err
	}
	if keys.isBot(a.identity) || !keys.isOwner(a.identity) {
		return 2, errors.New("content-bound approvals are signed by an owner identity only")
	}
	if env.random == nil || env.confirm == nil {
		return 2, errors.New("no source of randomness or terminal to confirm on")
	}
	now := env.now().UTC().Truncate(time.Second)
	nonceBytes := make([]byte, batchNonceHexBytes)
	if _, err := io.ReadFull(env.random, nonceBytes); err != nil {
		return 2, errors.New("the review nonce cannot be drawn")
	}
	nonce, err := batchNonce(nonceBytes)
	if err != nil {
		return 2, err
	}
	cls, err := Classify(layout, base, head)
	if err != nil {
		return 2, err
	}
	paths, err := ChangedPaths(base, head)
	if err != nil {
		return 2, err
	}
	if why := onboardingModes(Options{Base: base, Head: head}, paths); why != "" {
		return 2, errors.New(why)
	}
	st, err := newOnboardingState(layout, base, head, cls, paths)
	if err != nil {
		return 2, err
	}
	slugs := map[string]bool{}
	for _, p := range draft.Projects {
		slugs[p.Slug] = true
	}
	entries, problems := st.contentEntries(slugs, "")
	if len(problems) > 0 {
		return 2, fmt.Errorf("the change is not a content-bound onboarding change: %d problems%s", len(problems), listDetail(problems))
	}
	digest, err := ContentChangeDigest(entries)
	if err != nil {
		return 2, err
	}
	item := ContentChange{ChangeDigest: digest, EntryCount: len(entries), Entries: entries, Projects: draft.Projects}
	if item.Sample, err = contentSample(digest, nonce, item.Projects); err != nil {
		return 2, err
	}
	name := contentFileName(digest)
	batchPath := layout.Onboarding.Dir + "/" + name
	output := a.output
	if output == "" {
		output = filepath.Join(a.headDir, filepath.FromSlash(layout.Onboarding.Dir), name)
	} else if filepath.Base(output) != name || filepath.Base(filepath.Dir(output)) != filepath.Base(layout.Onboarding.Dir) {
		return 2, fmt.Errorf("--output must end in %s/%s, the path the gate reads", filepath.Base(layout.Onboarding.Dir), name)
	}
	for _, p := range []string{output, a.summaryOut} {
		if p == "" {
			continue
		}
		if _, err := os.Lstat(p); err == nil {
			return 2, fmt.Errorf("%s already exists; it is never replaced", p)
		}
	}
	rec := OnboardingRecord{BatchID: strings.TrimSuffix(name, ".json"), CandidateID: ContentSchemaFlag, Nonce: nonce, Projects: item.Projects, Sample: item.Sample}
	var checks []string
	checks = append(checks, st.check(st.contentRecordOf(rec), batchPath)...)
	if why := st.contentTableProblem(entries); why != "" {
		checks = append(checks, why)
	}
	if why := st.contentPackProblem(); why != "" {
		checks = append(checks, why)
	}
	if why := st.contentCountsProblem(); why != "" {
		checks = append(checks, why)
	}
	if len(checks) > 0 {
		return 2, fmt.Errorf("the change is not an onboarding change this approval can admit: %d problems%s", len(checks), listDetail(checks))
	}
	summary := st.contentSummary(item, nonce)
	item.SummaryDigest = CandidateDigest([]byte(summary))
	notAfter := now.Add(a.validFor)
	record := ContentRecord{
		Bundle: []ContentChange{item}, DecidedAt: now.Format("2006-01-02T15:04:05Z"), Decision: ApprovalDecisionApprove,
		Identity: a.identity, Kind: ContentKindOnboarding, Nonce: nonce, NotAfter: notAfter.Format("2006-01-02T15:04:05Z"),
	}
	msg, err := SignedContentBytes(record)
	if err != nil {
		return 2, err
	}
	_, baseFiles, err := onboardingFiles(Options{Base: base, Head: head, Layout: layout})
	if err != nil {
		return 2, err
	}
	fmt.Fprintln(stdout, summary)
	if a.summaryOut != "" {
		if err := writeApprovalFile(a.summaryOut, []byte(summary)); err != nil {
			return 2, err
		}
		fmt.Fprintf(stdout, "review summary written: %s\n", logSafe(a.summaryOut))
	}
	fmt.Fprintf(stdout, "\nThis approval is valid on any main until %s, unless a path or entry listed above moves on main. It names no commit.\nTo stop it: set the repository variable KNOWLEDGE_CONTENT_APPROVALS_PAUSED (every content-bound approval), or add %s on main (this change only).\n\n",
		record.NotAfter, contentRevokedPath(layout.Onboarding, digest))
	token := contentConfirmToken(digest)
	prompt := fmt.Sprintf("Signer %s. Valid %s to %s (%s). %d projects enter the catalogue, %d signed entries; sample %s. The gate re-runs every project's dry run before it admits the change.\nType %s to sign, anything else aborts: ",
		logSafe(a.identity), record.DecidedAt, record.NotAfter, a.validFor, len(item.Projects), len(item.Entries), indexList(item.Sample), token)
	answer, err := env.confirm(prompt)
	if err != nil {
		return 2, err
	}
	if answer != token {
		return 2, errors.New("not confirmed; nothing was signed or written")
	}
	key, err := a.k.load(env)
	if err != nil {
		return 2, err
	}
	defer wipe(key)
	keyID, err := checkOnboardingSigner(keys, key, a.identity, env.now().UTC())
	if err != nil {
		return 2, err
	}
	ce := ContentEnvelope{Schema: ContentSchema, Record: record, KeyID: keyID, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))}
	raw, err := marshalContentEnvelope(ce)
	if err != nil {
		return 2, err
	}
	view, err := decodeOnboardingFile(name, raw)
	if err != nil {
		return 2, fmt.Errorf("the signed approval does not decode: %w", err)
	}
	if err := verifyOnboardingSignature(view, keys, now); err != nil {
		return 2, fmt.Errorf("the signed approval does not verify: %w", err)
	}
	if why := refuseOnboarding(view, baseFiles); why != "" {
		return 2, errors.New(why)
	}
	if err := writeApprovalFile(output, raw); err != nil {
		return 2, err
	}
	fmt.Fprintf(stdout, "content-bound onboarding approval written: %s\n  change     %s\n  projects   %d, entries %d, sample %v\n  identity   %s\n  key        %s\n  decided    %s, valid until %s\n",
		logSafe(output), digest, len(item.Projects), len(item.Entries), item.Sample, a.identity, keyID, record.DecidedAt, record.NotAfter)
	return 0, nil
}
