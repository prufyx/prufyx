// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Withdrawal of a content-bound approval (design condition 26): the pause
// variable stops every content-bound admission, and a revocation file stops
// one change digest. Both are read by the gate, never from the signed file.

func revokedPath(digest string) string {
	return DefaultLayout().Onboarding.Dir + "/" + ContentRevokedDir + "/" + strings.TrimPrefix(digest, "sha256:") + ".revoked"
}

// Condition 26 (a): the pause variable stops every content-bound admission. Any
// value but empty or "false" pauses, a typo pauses and never resumes, and a run
// that did not read the variable at all admits nothing.
func TestContentPauseVariableRefuses(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	requirePass(t, f.gateContent(t, f.base, f.head))
	for _, ok := range []string{"", "false"} {
		requirePass(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.ContentPause = ok }))
	}
	for _, paused := range []string{"true", "1", "yes", "False", "FALSE", " ", "0", "tru", "paused", "false ", "\n"} {
		requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.ContentPause = paused }), "paused")
	}
	// A run that never read the variable (no statement at all) is refused.
	requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.ContentPauseRead = false }), "pause variable")
	// The v1 batch is not affected by the content pause.
	g := newOnboardingFixture(t)
	g.sign(t, g.record(t))
	requirePass(t, g.gateWith(t, func(o *Options) { o.ContentPause = "true" }))
}

// The command line carries the value: --content-pause takes the raw value of
// the variable, the empty value included, and a run without the flag has not
// read the variable. The runs go through mainWith on a content-bound change,
// so the wiring of the flag into the gate options is what is pinned: a run
// without the flag refuses by the missing statement, a paused value refuses by
// the pause, and an empty value (the variable set to nothing) passes.
func TestContentPauseFlagOnTheCommandLine(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	seedBaseline(t, Options{Layout: DefaultLayout(), Base: f.base, Head: f.head})
	keys := mustRead(t, filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath)))
	onboardingCheck := func(t *testing.T, extra ...string) Check {
		t.Helper()
		report := filepath.Join(t.TempDir(), "report.json")
		args := append([]string{"verify", "--base", f.base.Root, "--head", f.head.Root, "--now", gateNow.Format("2006-01-02T15:04:05Z"),
			"--approval-keys-digest", pinnedDigest(keys), "--report", report, "--source", "fixture:" + f.upstream,
			"--author", obOwner, "--sender", obOwner, "--base-is-tip", "--base-sha", contentBaseSHA}, extra...)
		var stdout, stderr strings.Builder
		code := mainWith(args, func(string) string { return "" }, &stdout, &stderr, DefaultLayout())
		raw, err := os.ReadFile(report)
		if err != nil {
			t.Fatalf("%q: exit %d, no report: %s", extra, code, stderr.String())
		}
		var r Report
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		c, ok := check(&r, CheckOnboarding)
		if !ok {
			t.Fatalf("%q: no onboarding check in the report", extra)
		}
		return c
	}
	if c := onboardingCheck(t); c.OK || !strings.Contains(c.Detail, "pause variable") {
		t.Fatalf("no flag: %+v", c)
	}
	for _, args := range [][]string{{"--content-pause", "true"}, {"--content-pause=garbage"}} {
		if c := onboardingCheck(t, args...); c.OK || !strings.Contains(c.Detail, "paused") || strings.Contains(c.Detail, "pause variable") {
			t.Fatalf("%q: %+v", args, c)
		}
	}
	for _, args := range [][]string{{"--content-pause", ""}, {"--content-pause=false"}} {
		// The command line has no counting upstream source, so the dry run still
		// refuses the change; what must hold is that the pause is not the reason.
		c := onboardingCheck(t, args...)
		if strings.Contains(c.Detail, "pause variable") || strings.Contains(c.Detail, "paused") {
			t.Fatalf("%q: refused by the pause: %+v", args, c)
		}
		if !c.OK && !strings.Contains(c.Detail, "no upstream source that counts its requests") {
			t.Fatalf("%q: refused, but not by the dry run: %+v", args, c)
		}
	}
}

// The workflow reads the variable and passes it on every run, unconditionally
// and as the raw value: the gate, not the shell, decides what pauses.
func TestContentPauseWorkflowShape(t *testing.T) {
	t.Parallel()
	text := workflowText(t)
	if n := strings.Count(text, "vars.KNOWLEDGE_CONTENT_APPROVALS_PAUSED"); n != 1 {
		t.Fatalf("the variable is read %d times, want once", n)
	}
	line := `args+=(--content-pause "${CONTENT_APPROVALS_PAUSED}")`
	if n := strings.Count(text, line); n != 1 {
		t.Fatalf("the pass-through line appears %d times, want once", n)
	}
	at := strings.Index(text, line)
	// The line sits at the top level of the run script (one indent, never inside
	// an if block, whose body is indented further).
	if !strings.Contains(text, "\n          "+line+"\n") {
		t.Fatal("the pause pass-through is not a top-level statement of the script")
	}
	if run := strings.Index(text, `"${RUNNER_TEMP}/prufyx-maintainer" "${args[@]}"`); run < at {
		t.Fatal("the pause pass-through comes after the gate invocation")
	}
	if strings.Count(text, "--base-is-tip") != 1 {
		t.Fatal("the workflow changed the number of --base-is-tip statements")
	}
}

// Condition 26 (b): a revoked change digest in the BASE refuses; the same
// approval of another change does not. The head cannot revoke or un-revoke its
// own approval: a revocation in the base refuses whatever the head holds.
func TestContentRevokedDigestRefuses(t *testing.T) {
	t.Parallel()
	f, item, _ := newContentFixture(t)
	for _, tr := range []Tree{f.base, f.head} {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(revokedPath("sha256:"+strings.Repeat("7", 64)))), []byte("revoked\n"))
	}
	requirePass(t, f.gateContent(t, f.base, f.head))
	writeFile(t, filepath.Join(f.base.Root, filepath.FromSlash(revokedPath(item.ChangeDigest))), []byte("revoked\n"))
	writeFile(t, filepath.Join(f.head.Root, filepath.FromSlash(revokedPath(item.ChangeDigest))), []byte("revoked\n"))
	requireContentFail(t, f.gateContent(t, f.base, f.head), "is revoked")
	// The head drops the revocation: the base still holds it and still refuses.
	if err := os.Remove(filepath.Join(f.head.Root, filepath.FromSlash(revokedPath(item.ChangeDigest)))); err != nil {
		t.Fatal(err)
	}
	requireContentFail(t, f.gateContent(t, f.base, f.head), "is revoked")
	// A change that carries the revocation of its own change digest is refused
	// too: the two cannot both be meant.
	f2, item2, _ := newContentFixture(t)
	writeFile(t, filepath.Join(f2.head.Root, filepath.FromSlash(revokedPath(item2.ChangeDigest))), []byte("revoked\n"))
	requireContentFail(t, f2.gateContent(t, f2.base, f2.head), "is revoked")
}

// Revocation files are append-only and need no signature (condition 26).
func TestContentRevocationFilesAppendOnly(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	good := revokedPath("sha256:" + strings.Repeat("3", 64))
	onlyRecords := func(base, head Tree) Check {
		r := runGate(t, Options{Base: base, Head: head, Author: obOwner, Sender: obOwner})
		c, ok := check(r, "onboarding-records")
		if !ok {
			t.Fatal("no onboarding-records check")
		}
		return c
	}
	head := copyTree(t, f.base)
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(good)), []byte("revoked\n"))
	if c := onlyRecords(f.base, head); !c.OK {
		t.Fatalf("a revocation file is refused: %+v", c)
	}
	// The route is usable: the whole gate passes on a revocation-only change.
	requirePass(t, runGate(t, Options{Base: f.base, Head: head, Author: obOwner, Sender: obOwner}))
	for label, p := range map[string]string{
		"short name": DefaultLayout().Onboarding.Dir + "/" + ContentRevokedDir + "/abc.revoked",
		"no suffix":  DefaultLayout().Onboarding.Dir + "/" + ContentRevokedDir + "/" + strings.Repeat("3", 64),
		"upper case": DefaultLayout().Onboarding.Dir + "/" + ContentRevokedDir + "/" + strings.Repeat("A", 64) + ".revoked",
	} {
		bad := copyTree(t, f.base)
		writeFile(t, filepath.Join(bad.Root, filepath.FromSlash(p)), []byte("revoked\n"))
		if c := onlyRecords(f.base, bad); c.OK || !strings.Contains(c.Detail, "revocation") {
			t.Fatalf("%s: %+v", label, c)
		}
	}
	big := copyTree(t, f.base)
	writeFile(t, filepath.Join(big.Root, filepath.FromSlash(good)), []byte(strings.Repeat("x", 4096)))
	if c := onlyRecords(f.base, big); c.OK {
		t.Fatalf("an oversized revocation file: %+v", c)
	}
	// With the file in the base: changing it or removing it is refused, even
	// after its retention.
	base := copyTree(t, f.base)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(good)), []byte("revoked\n"))
	changed := copyTree(t, base)
	writeFile(t, filepath.Join(changed.Root, filepath.FromSlash(good)), []byte("revoked again\n"))
	if c := onlyRecords(base, changed); c.OK || !strings.Contains(c.Detail, "never changed") {
		t.Fatalf("changed: %+v", c)
	}
	removed := copyTree(t, base)
	if err := os.Remove(filepath.Join(removed.Root, filepath.FromSlash(good))); err != nil {
		t.Fatal(err)
	}
	if c := onlyRecords(base, removed); c.OK || !strings.Contains(c.Detail, "never removed") {
		t.Fatalf("removed: %+v", c)
	}
}

// The revocation directory is the one subdirectory the onboarding directory may
// hold. It does not break the readers that list the directory (Tree.Dir refuses
// any subdirectory, so the readers list it by their own function), and it is not
// a batch file; a plain file of its name is.
func TestContentRevokedDirectoryIsNotABatchFile(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	for _, tr := range []Tree{f.base, f.head} {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(revokedPath("sha256:"+strings.Repeat("5", 64)))), []byte("revoked\n"))
	}
	requirePass(t, f.gateContent(t, f.base, f.head))
	added, base, err := onboardingFiles(Options{Layout: DefaultLayout(), Base: f.base, Head: f.head})
	if err != nil || len(added) != 1 || len(base) != 0 {
		t.Fatalf("onboarding files: added %d base %d err %v", len(added), len(base), err)
	}
}

// The bot-v2 history count (onboarding_binding.go): the revocation directory
// is not a batch; any other entry the file reader did not read as a file is,
// so the counts differ and the history is incomplete (fail closed).
func TestHistoryBatchCountSkipsOnlyRevokedDir(t *testing.T) {
	t.Parallel()
	for label, c := range map[string]struct {
		listing string
		want    int
	}{
		"batches only":         {"ob-20261001-1.json\nob-20261002-1.json\n", 2},
		"batches and revoked":  {"ob-20261001-1.json\nrevoked\n", 1},
		"content file":         {"cb-" + strings.Repeat("a", 64) + ".json\nrevoked\n", 1},
		"revoked lookalike":    {"revoked.json\nrevoked\n", 1},
		"revoked as a name":    {"revoked\nrevoked2\n", 1},
		"empty":                {"", 0},
		"only the revoked dir": {"revoked\n", 0},
	} {
		if got := historyBatchCount([]byte(c.listing)); got != c.want {
			t.Errorf("%s: counted %d, want %d", label, got, c.want)
		}
	}
	// A revocation directory beside the batch files adds no batch file to the
	// listing.
	f, item, _ := newContentFixture(t)
	dir := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().Onboarding.Dir))
	files, err := onboardingDirFiles(f.base, DefaultLayout().Onboarding.Dir)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, ContentRevokedDir, strings.TrimPrefix(item.ChangeDigest, "sha256:")+".revoked"), []byte("revoked\n"))
	with, err := onboardingDirFiles(f.base, DefaultLayout().Onboarding.Dir)
	if err != nil || len(with) != len(files) {
		t.Fatalf("the revocation directory was read as batch files: %d vs %d (%v)", len(with), len(files), err)
	}
}

// The sign block prints the two withdrawal routes with the digest of this
// change.
func TestContentSignBlockPrintsWithdrawalRoute(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	dir := t.TempDir()
	draftPath := filepath.Join(dir, "draft.json")
	writeFile(t, draftPath, mustJSON(t, f.draft))
	keysPath := filepath.Join(f.base.Root, filepath.FromSlash(DefaultLayout().ApprovalKeysPath))
	keysRaw := mustRead(t, keysPath)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	env := signerEnv(t, f, func(string) (string, error) { return contentConfirmToken(item.ChangeDigest), nil })
	var out, errOut strings.Builder
	if code := approvalMain(contentSignCLI(f, draftPath, keysPath, keysRaw, obOwner, "--schema", ContentSchemaFlag), env, DefaultLayout(), &out, &errOut); code != 0 {
		t.Fatalf("sign: %d %s %s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"valid on any main until", "KNOWLEDGE_CONTENT_APPROVALS_PAUSED", revokedPath(item.ChangeDigest)} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("the sign block lacks %q:\n%s", want, out.String())
		}
	}
}

// M2: a file signed with the summary digest of another change refuses at the
// gate, by that reason.
func TestContentWrongSummaryDigestRefuses(t *testing.T) {
	t.Parallel()
	f := newOnboardingFixture(t)
	item := f.contentItem(t, f.base, f.head, f.draft.Projects)
	item.SummaryDigest = CandidateDigest([]byte("the summary of another change"))
	f.signedContent(t, f.head, item)
	requireContentFail(t, f.gateContent(t, f.base, f.head), "summary digest")
}

// M2: the gate runs O6 for a content-bound change on the current main, with no
// cache: a scan finding the proposal did not see, and a newer release than the
// pair, refuse through the gate.
func TestContentDryRunRefusesThroughTheGate(t *testing.T) {
	t.Parallel()
	t.Run("a scan finding the proposal did not see", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		requirePass(t, f.gateContent(t, f.base, f.head))
		writeUpstream(t, f.upstream, obTo, "hack/stray-crd.yaml", obCRDDoc("stray.synthetic.example.io", "v1"))
		requireContentFail(t, f.gateContent(t, f.base, f.head), "the scan finds")
	})
	t.Run("a newer release than the proposal's pair", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		newer := "00000000000000000000000000000000000a1200"
		writeFile(t, filepath.Join(f.upstream, filepath.FromSlash(obRepo), "tags.json"), []byte(`{"v1.0.0": "`+obFrom+`", "v1.1.0": "`+obTo+`", "v1.2.0": "`+newer+`"}`))
		writeUpstream(t, f.upstream, newer, obCRD, obCRDDoc(obGroup, "v1"))
		requireContentFail(t, f.gateContent(t, f.base, f.head), "not the pair the proposal was made on")
	})
	t.Run("the REST budget", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		f.src.perList = OnboardingRESTBudget
		requireContentFail(t, f.gateContent(t, f.base, f.head), "budget")
	})
}

// M2: replay and the forward-only rule through the gate, not by calling
// refuseOnboarding: a v1 batch of the base decided at the same time or later
// refuses the content-bound change.
func TestContentForwardOnlyThroughTheGate(t *testing.T) {
	t.Parallel()
	f, _, _ := newContentFixture(t)
	later, _ := f.tryRecord(t)
	later.BatchID = "ob-20261003-2"
	later.DecidedAt = f.signedAt.Add(time.Hour).UTC().Format("2006-01-02T15:04:05Z")
	later.NotAfter = f.signedAt.Add(time.Hour + ContentSignerValidity).UTC().Format("2006-01-02T15:04:05Z")
	raw := f.key.signOnboarding(t, later)
	for _, tr := range []Tree{f.base, f.head} {
		f.writeBatch(t, tr, "ob-20261003-2.json", raw)
	}
	requireContentFail(t, f.gateContent(t, f.base, f.head, func(o *Options) { o.Now = f.signedAt.Add(2 * time.Hour) }), "same time or later")
}

// M2: an owned path that is a symbolic link, is deleted or is renamed never
// matches what was signed.
func TestContentOwnedPathMustBeThePlainSignedFile(t *testing.T) {
	t.Parallel()
	ol := DefaultLayout().Onboarding
	target := targetPath(ol, obSlug)
	t.Run("a symbolic link", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		p := filepath.Join(f.head.Root, filepath.FromSlash(target))
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("somewhere-else.json", p); err != nil {
			t.Fatal(err)
		}
		if r := f.gateContent(t, f.base, f.head); r.Passed() {
			t.Fatal("an owned path that is a symbolic link passed")
		}
	})
	t.Run("deleted", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		if err := os.Remove(filepath.Join(f.head.Root, filepath.FromSlash(target))); err != nil {
			t.Fatal(err)
		}
		if r := f.gateContent(t, f.base, f.head); r.Passed() {
			t.Fatal("an owned path that was deleted passed")
		}
	})
	t.Run("renamed", func(t *testing.T) {
		f, _, _ := newContentFixture(t)
		from := filepath.Join(f.head.Root, filepath.FromSlash(target))
		to := filepath.Join(f.head.Root, filepath.FromSlash(targetPath(ol, obSlug+"-renamed")))
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
		r := f.gateContent(t, f.base, f.head)
		if r.Passed() {
			t.Fatal("an owned path that was renamed passed")
		}
		if c, _ := check(r, CheckOnboarding); c.OK {
			t.Fatalf("the onboarding check passed: %+v", c)
		}
	})
}

// requireOnboardingReason wants the onboarding check itself to fail with a
// detail that names want (not only a failed gate).
func requireOnboardingReason(t *testing.T, r *Report, want string) {
	t.Helper()
	c, ok := check(r, CheckOnboarding)
	if !ok || c.OK || !strings.Contains(c.Detail, want) {
		t.Fatalf("the onboarding check must fail with %q: %+v (found %v)", want, c, ok)
	}
}

// M2: an approval-bot key and a key of an unknown tier refuse for a
// content-bound file, as the onboarding-bot key does.
func TestContentOtherTiersRefuse(t *testing.T) {
	t.Parallel()
	t.Run("approval-bot", func(t *testing.T) {
		f := newOnboardingFixture(t)
		other := newApprovalKey(t)
		keys := tieredKeys(f.key, other, rfc(gateNow.Add(30*24*time.Hour)))
		keys.Keys[1].Tier = ApprovalTierApprovalBot
		keys.Keys[1].Identity = botLogin
		keys.Keys[1].Kinds = []string{BotKindRule}
		// Control: the edited key file parses, so the refusal below is the tier
		// rule and not a broken file.
		raw, err := json.Marshal(keys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseApprovalKeysAt(raw, gateNow); err != nil {
			t.Fatalf("the edited key file does not parse: %v", err)
		}
		pinKeys(t, keys, f.base, f.head)
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		rec := f.contentRecord(item)
		for _, identity := range []string{obOwner, botLogin} {
			rec.Identity = identity
			f.writeContent(t, f.head, item.ChangeDigest, other.signContent(t, rec))
			requireOnboardingReason(t, f.gateContent(t, f.base, f.head), "not an owner key")
		}
		// The owner key under a bot identity refuses by the identity rule.
		rec.Identity = botLogin
		f.writeContent(t, f.head, item.ChangeDigest, f.key.signContent(t, rec))
		requireOnboardingReason(t, f.gateContent(t, f.base, f.head), "is a bot identity")
	})
	t.Run("unknown tier", func(t *testing.T) {
		// The key file loader refuses an unknown tier, so the tier rule is
		// called with an in-memory key set that holds one.
		f := newOnboardingFixture(t)
		other := newApprovalKey(t)
		keys := tieredKeys(f.key, other, rfc(gateNow.Add(30*24*time.Hour)))
		item := f.contentItem(t, f.base, f.head, f.draft.Projects)
		rec := f.contentRecord(item)
		env, err := decodeContent(other.signContent(t, rec))
		if err != nil {
			t.Fatal(err)
		}
		view := contentOnboardingView(env, 0)
		// Control: the same key with no tier is an owner key and verifies.
		keys.Keys[1].Tier = ""
		if err := verifyContentSignature(view, keys, gateNow); err != nil {
			t.Fatalf("control: an owner-tier key does not verify: %v", err)
		}
		keys.Keys[1].Tier = "mystery-tier"
		err = verifyContentSignature(view, keys, gateNow)
		if err == nil || !strings.Contains(err.Error(), "not an owner key") {
			t.Fatalf("an unknown tier: %v", err)
		}
	})
}
