// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Tests of the approval-bot tier (T1-T7 of the delegated signing design).
// Every key here is generated for the test only.

const (
	botA = "bot-a" // identity of the rule/record approval-bot key
	botG = "bot-g" // identity of the gatePaths-only approval-bot key
)

var day = 24 * time.Hour

// botLab is a pair of trees with the keys of one key file: an owner key, an
// approval-bot key for the stage 1 kinds and an approval-bot key for gatePaths.
type botLab struct {
	t                 *testing.T
	base, head        Tree
	owner, bot, gate  testApprovalKey
	keys              ApprovalKeys
	layout            Layout
	approvalDirOfLab  string
	ledgerDirOfLab    string
	candidateDigest   string
	seedCounter       int
	allBotKindsForKey []string
}

func botKeyEntry(k testApprovalKey, notAfter, tier, identity string, kinds ...string) ApprovalKey {
	return ApprovalKey{KeyID: ApprovalKeyID(k.public), PublicKey: hex.EncodeToString(k.public), NotAfter: notAfter, Tier: tier, Kinds: kinds, Identity: identity}
}

func newBotLab(t *testing.T) *botLab {
	t.Helper()
	l := &botLab{t: t, owner: newApprovalKey(t), bot: newApprovalKey(t), gate: newApprovalKey(t), layout: DefaultLayout()}
	l.base, l.head = Tree{Root: t.TempDir()}, Tree{Root: t.TempDir()}
	l.allBotKindsForKey = []string{BotKindRule, BotKindLineAttestation, BotKindMember, BotKindRepinBaseline, BotKindPathPolicy}
	until := rfc(gateNow.Add(60 * day))
	l.keys = ApprovalKeys{
		Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{obOwner}, Bots: []string{botA, botG},
		Keys: []ApprovalKey{
			botKeyEntry(l.owner, "2027-10-01T00:00:00Z", "", ""),
			botKeyEntry(l.bot, until, ApprovalTierApprovalBot, botA, l.allBotKindsForKey...),
			botKeyEntry(l.gate, until, ApprovalTierApprovalBot, botG, BotKindGatePaths),
		},
	}
	l.approvalDirOfLab = l.layout.ApprovalDir
	l.ledgerDirOfLab = l.layout.ApprovalDir + "/" + BotLedgerDir
	l.candidateDigest = "sha256:" + strings.Repeat("ab", 32)
	return l
}

// pin writes the key file into both trees. The lab's rule/record key names
// pathPolicy so the counting and subject tests can exercise that kind in
// isolation (they hand the key to the bot check unparsed); the gate refuses
// to parse such a key, so the pinned copy drops it. Only the kinds list of the
// copy differs: the lab's own keys (used by l.check and l.ctxKeys) are
// untouched, and a test that needs the real refusal pins l.keys with pinKeys.
func (l *botLab) pin() {
	k := l.keys
	k.Keys = append([]ApprovalKey(nil), l.keys.Keys...)
	for i := range k.Keys {
		var kept []string
		for _, kind := range k.Keys[i].Kinds {
			if botKindKeyAdmissible(kind) {
				kept = append(kept, kind)
			}
		}
		k.Keys[i].Kinds = kept
	}
	pinKeys(l.t, k, l.base, l.head)
}

// ctxKeys is the key set as the gate's loader hands it out.
func (l *botLab) ctxKeys(opts Options) ApprovalKeys {
	k := l.keys
	k.bot = &botGateContext{pause: opts.botPause(), onTip: opts.BotBaseIsTip}
	return k
}

func (l *botLab) rec(pack, id string, at time.Time, identity string) ApprovalRecord {
	return ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: l.candidateDigest, CandidateID: "pr-42-" + testParentSHA, DecidedAt: rfc(at), Decision: "approve", Identity: identity, Pack: pack, RuleID: id}
}

// headBound tells the run what git would say of an approval commit of pull
// request 42: one parent, and the approval and ledger files that differ.
func (l *botLab) headBound(opts *Options) {
	l.t.Helper()
	changed, err := ChangedPaths(l.base, l.head)
	if err != nil {
		l.t.Fatal(err)
	}
	c := &HeadCommit{SHA: testHeadSHA, Parents: []string{testParentSHA}}
	for _, p := range changed {
		if !strings.HasPrefix(p, l.layout.ApprovalDir+"/") {
			continue
		}
		status := "A"
		if _, err := os.Lstat(filepath.Join(l.base.Root, filepath.FromSlash(p))); err == nil {
			status = "M"
		}
		c.Changes = append(c.Changes, HeadCommitChange{Status: status, Mode: "100644", Path: p})
	}
	opts.CandidateID, opts.HeadSHA, opts.HeadCommit = "pr-42", testHeadSHA, c
}

// approve writes a signed approval at the path its record names.
func (l *botLab) approve(tr Tree, signer testApprovalKey, rec ApprovalRecord) ApprovalEnvelope {
	l.t.Helper()
	raw := signer.sign(l.t, rec)
	l.put(tr, l.approvalDirOfLab+"/"+rec.Pack+"/"+rec.RuleID+".json", raw)
	var env ApprovalEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		l.t.Fatal(err)
	}
	return env
}

// entry writes the ledger entry of an approval and returns its file name.
func (l *botLab) entry(tr Tree, env ApprovalEnvelope) string {
	l.t.Helper()
	e, err := BotLedgerEntryOf(env)
	if err != nil {
		l.t.Fatal(err)
	}
	return l.writeEntry(tr, e)
}

func (l *botLab) writeEntry(tr Tree, e BotLedgerEntry) string {
	l.t.Helper()
	name, raw, err := e.File()
	if err != nil {
		l.t.Fatal(err)
	}
	l.put(tr, l.ledgerDirOfLab+"/"+name, raw)
	return name
}

// put writes a file into a tree; a file written to the base is in the head too,
// as in any change made on top of the base (a test that removes or replaces it
// does so in the head afterwards).
func (l *botLab) put(tr Tree, rel string, raw []byte) {
	l.t.Helper()
	writeFile(l.t, filepath.Join(tr.Root, filepath.FromSlash(rel)), raw)
	if tr.Root == l.base.Root {
		writeFile(l.t, filepath.Join(l.head.Root, filepath.FromSlash(rel)), raw)
	}
}

// both writes an approval and its ledger entry.
func (l *botLab) both(tr Tree, signer testApprovalKey, rec ApprovalRecord) ApprovalEnvelope {
	l.t.Helper()
	env := l.approve(tr, signer, rec)
	l.entry(tr, env)
	return env
}

var subjectOfKind = map[string]string{
	BotKindRule: "", BotKindLineAttestation: ApprovalSubjectLineAttestation, BotKindMember: ApprovalSubjectServed,
	BotKindRepinBaseline: ApprovalSubjectRepinBaseline, BotKindPathPolicy: ApprovalSubjectPathPolicy, BotKindGatePaths: ApprovalSubjectGatePaths,
	BotKindBatch: "",
}

// seed writes n ledger entries of a kind, decided at, into a tree.
func (l *botLab) seed(tr Tree, n int, kind string, at time.Time) {
	l.t.Helper()
	pack := "cncf"
	if kind == BotKindGatePaths {
		pack = GatePathsPack
	}
	for i := 0; i < n; i++ {
		l.seedCounter++
		e := BotLedgerEntry{Schema: BotLedgerSchema, KeyID: ApprovalKeyID(l.bot.public), Kind: kind, Subject: subjectOfKind[kind], Pack: pack,
			RuleID: fmt.Sprintf("seed-%d", l.seedCounter), DecidedAt: rfc(at), CandidateDigest: l.candidateDigest}
		l.writeEntry(tr, e)
	}
}

// check runs only the bot check over the lab's trees.
func (l *botLab) check(mut func(*Options)) Check {
	l.t.Helper()
	opts := Options{Layout: l.layout, Base: l.base, Head: l.head, Now: gateNow, BotBaseIsTip: true}
	l.headBound(&opts)
	if mut != nil {
		mut(&opts)
	}
	changed, err := ChangedPaths(l.base, l.head)
	if err != nil {
		l.t.Fatal(err)
	}
	r := &Report{ChangedPaths: changed}
	keys := l.ctxKeys(opts)
	r.botApprovalCheck(opts, func() (*ApprovalKeys, error) { return &keys, nil })
	c, ok := check(r, CheckBotApprovals)
	if !ok {
		l.t.Fatal("no bot-approvals check")
	}
	return c
}

func (l *botLab) mustPass(c Check) {
	l.t.Helper()
	if !c.OK {
		l.t.Fatalf("bot check failed: %s", c.Detail)
	}
}

func (l *botLab) mustFail(c Check, want string) {
	l.t.Helper()
	if c.OK || !strings.Contains(c.Detail, want) {
		l.t.Fatalf("bot check ok=%v detail %q, want a failure mentioning %q", c.OK, c.Detail, want)
	}
}

// --- gate-level fixture: one new reviewed rule signed by the approval-bot key.

type botRuleRun struct {
	*botLab
	id, digest string
}

func newBotRuleRun(t *testing.T) botRuleRun {
	t.Helper()
	base, head, id, digest := approvalTrees(t)
	l := newBotLab(t)
	l.base, l.head = base, head
	l.pin()
	l.candidateDigest = digest
	return botRuleRun{botLab: l, id: id, digest: digest}
}

func (f botRuleRun) record(identity string) ApprovalRecord {
	r := f.rec("cncf", f.id, gateNow.Add(-time.Hour), identity)
	r.CandidateDigest = f.digest
	return r
}

// options is the run of the approval commit as the workflow gives it.
func (f botRuleRun) options() Options {
	opts := Options{Base: f.base, Head: f.head, BotBaseIsTip: true}
	f.headBound(&opts)
	return opts
}

func (f botRuleRun) run(t *testing.T, mut func(*Options)) *Report {
	t.Helper()
	opts := f.options()
	if mut != nil {
		mut(&opts)
	}
	return runGate(t, opts)
}

// requireBotChecksPass wants the signature, the pause, the caps and the ledger
// of the bot approval in order. The reviewed rule it names is refused all the
// same (TestBotApprovalRefusesReviewedRule), so its record file is a change
// of no admitted rule; nothing else fails.
func requireBotChecksPass(t *testing.T, r *Report) {
	t.Helper()
	if c, ok := check(r, CheckBotApprovals); !ok || !c.OK {
		t.Fatalf("bot approvals check %+v", c)
	}
	const records, refusal = "(no admitted change of this rule)", "a bot-tier approval may not admit a new change: only an owner approval decides it"
	failed := failedChecks(r)
	if len(failed) != 2 || !strings.HasPrefix(failed[0], "knowledge-records: 1 record files changed: ") ||
		!strings.HasSuffix(failed[0], records) || !strings.Contains(failed[1], refusal) {
		t.Fatalf("want the reviewed rule refusal and that of its record file alone:\n%s", strings.Join(failed, "\n"))
	}
}

// A bot key approves no reviewed rule: nothing checks that the cited lines say
// what the rule claims. The same change with an owner approval is admitted, and
// the bot approval still alarms.
func TestBotApprovalRefusesReviewedRule(t *testing.T) {
	t.Parallel()
	owner := newBotRuleRun(t)
	owner.approve(owner.head, owner.owner, owner.record(obOwner))
	if c := change(t, owner.run(t, nil), owner.id); !c.OK || c.Proof != ProofApproval {
		t.Fatalf("owner approval: %+v", c)
	}
	f := newBotRuleRun(t)
	f.both(f.head, f.bot, f.record(botA))
	r := f.run(t, nil)
	requireFail(t, r, "a bot-tier approval may not admit a new change: only an owner approval decides it")
	if c := change(t, r, f.id); c.OK {
		t.Fatalf("admitted: %+v", c)
	}
	found := false
	for _, k := range r.alarmKinds {
		found = found || k == AlarmBotApproval
	}
	if !found {
		t.Fatalf("no %s alarm: %v", AlarmBotApproval, r.alarmKinds)
	}
}

// Without the tip statement, with no ledger entry, or with an entry that does
// not match, the same approval is refused.
func TestBotApprovalNeedsTipAndLedger(t *testing.T) {
	t.Parallel()
	t.Run("not stated to be on the tip", func(t *testing.T) {
		f := newBotRuleRun(t)
		f.both(f.head, f.bot, f.record(botA))
		requireFail(t, f.run(t, func(o *Options) { o.BotBaseIsTip = false }), "tip of the base branch")
	})
	t.Run("no ledger entry", func(t *testing.T) {
		f := newBotRuleRun(t)
		f.approve(f.head, f.bot, f.record(botA))
		requireFail(t, f.run(t, nil), CheckBotApprovals)
	})
	t.Run("no key context outside the gate", func(t *testing.T) {
		f := newBotRuleRun(t)
		raw := f.bot.sign(t, f.record(botA))
		keys := f.keys // no gate context
		err := VerifyApproval(raw, keys, "cncf", f.id, nil, []byte("x"), gateNow)
		if err == nil || !strings.Contains(err.Error(), "only inside a gate run") {
			t.Fatalf("%v", err)
		}
	})
}

// --- T1

func TestBotKindOutsideKinds(t *testing.T) {
	t.Parallel()
	l := newBotLab(t)
	subjects := []struct{ name, subject string }{
		{"rule (empty subject)", ""},
		{"lineAttestation", ApprovalSubjectLineAttestation},
		{"pathPolicy", ApprovalSubjectPathPolicy},
		{"repinBaseline", ApprovalSubjectRepinBaseline},
		{"registryDigest", ApprovalSubjectRegistry},
		{"servedAPIs", ApprovalSubjectServed},
		{"distributions", ApprovalSubjectDistributions},
		{"gatePaths", ApprovalSubjectGatePaths},
	}
	for _, s := range subjects {
		t.Run(s.name, func(t *testing.T) {
			kind, ok := botKindForSubject(s.subject)
			if !ok {
				t.Fatalf("no kind for %q", s.subject)
			}
			var others []string
			for _, k := range botKinds {
				if k != kind && k != BotKindGatePaths && k != BotKindBatch {
					others = append(others, k)
				}
			}
			if kind != BotKindGatePaths {
				others = append(others, BotKindBatch)
			}
			key := ApprovalKey{Tier: ApprovalTierApprovalBot, Kinds: others, Identity: botA}
			if kind == BotKindGatePaths {
				key.Kinds = []string{BotKindRule}
			}
			keys := l.ctxKeys(Options{BotBaseIsTip: true})
			rec := ApprovalRecord{Subject: s.subject, Identity: botA}
			if err := keys.checkBotSigner(key, rec); err == nil || !strings.Contains(err.Error(), "does not sign kind") {
				t.Fatalf("kind outside kinds: %v", err)
			}
			// Control: the same key with the kind added signs it, unless the
			// kind is one no bot key signs though a key file may list it.
			key.Kinds = []string{kind}
			err := keys.checkBotSigner(key, rec)
			if kind == BotKindRepinBaseline {
				if err == nil || !strings.Contains(err.Error(), "no approval-bot key signs kind repinBaseline") {
					t.Fatalf("listed repinBaseline: %v", err)
				}
			} else if err != nil {
				t.Fatalf("control: %v", err)
			}
			// An unknown subject has no kind and is refused.
			if err := keys.checkBotSigner(key, ApprovalRecord{Subject: "unknownSubject", Identity: botA}); err == nil {
				t.Fatal("unknown subject accepted")
			}
		})
	}
	t.Run("through the whole gate", func(t *testing.T) {
		f := newBotRuleRun(t)
		f.keys.Keys[1].Kinds = []string{BotKindMember}
		f.pin()
		f.both(f.head, f.bot, f.record(botA))
		requireFail(t, f.run(t, nil), "does not sign kind rule")
	})
	// A pinned key that names pathPolicy or batch does not parse, so the whole
	// key file is refused and no bot approval is admitted with it.
	for _, kind := range []string{BotKindPathPolicy, BotKindBatch} {
		t.Run("a pinned key naming "+kind+" is refused by the gate", func(t *testing.T) {
			f := newBotRuleRun(t)
			f.keys.Keys[1].Kinds = []string{BotKindRule, kind}
			pinKeys(t, f.keys, f.base, f.head) // not f.pin(): that drops the kind
			f.both(f.head, f.bot, f.record(botA))
			requireFail(t, f.run(t, nil), "which no approval-bot key may sign until a review-bot tier exists")
		})
	}
}

// --- T2

func TestBotGatePathsAllowList(t *testing.T) {
	t.Parallel()
	const dataFile = "cli/internal/cncfcheck/data/cncf-subprojects.json"
	gateRun := func(t *testing.T, file string, mut func(f gatePathFixture, l *botLab)) *Report {
		f := newGatePathFixture(t, file)
		l := newBotLab(t)
		l.base, l.head = f.base, f.head
		l.pin()
		subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
		if err != nil {
			t.Fatal(err)
		}
		rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
			Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
		l.both(l.head, l.gate, rec)
		if mut != nil {
			mut(f, l)
		}
		return runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true})
	}
	const coreRefusal = "a bot-tier approval may cover allow-listed data files only"
	t.Run("allow-listed data file only is admitted", func(t *testing.T) {
		requirePass(t, gateRun(t, dataFile, nil))
	})
	// The gate, the signer, the workflows and everything built into them are
	// the owner's: the approval is signed with the right key and kind, over the
	// right bytes, and is refused for the file it covers.
	t.Run("one core file touched", func(t *testing.T) {
		for _, file := range []string{
			".github/workflows/ci.yml", ".github/CODEOWNERS", "scripts/merge-policy-queue.sh", "cli/go.mod",
			"cli/internal/maintainer/knowledgegate/gate.go", "cli/internal/maintainer/knowledgegate/bot_approval.go",
			"cli/internal/maintainer/knowledgegate/onboarding_bot.go", "cli/internal/maintainer/knowledgegate/onboarding_narrow.go",
			"cli/internal/strictjson/strictjson.go", "cli/internal/maintainer/botsigner/signer.go", "cli/cmd/prufyx-bot-signer/main.go",
			"tools/bot-signer/release-check.sh", "cli/internal/maintainer/mergepolicy/policy.go", "cli/internal/cncfcheck/subprojects.go",
			"cli/internal/maintainer/coveragereport/render.go", "cli/internal/maintainer/knowledgepacket/classify.go",
		} {
			requireFail(t, gateRun(t, file, nil), coreRefusal+", not "+file)
		}
	})
	t.Run("all allow-listed at signing, a core file added after", func(t *testing.T) {
		r := gateRun(t, dataFile, func(f gatePathFixture, l *botLab) {
			other := f
			other.file = ".github/workflows/ci.yml"
			other.write(t, l.head, "name: added after signing\n")
		})
		requireFail(t, r, coreRefusal+", not .github/workflows/ci.yml")
	})
	t.Run("gatePaths key signing another kind", func(t *testing.T) {
		f := newBotRuleRun(t)
		f.keys.Keys[1].Kinds = []string{BotKindGatePaths}
		f.keys.Keys[1].Identity = botG
		f.pin()
		f.both(f.head, f.bot, f.record(botG))
		requireFail(t, f.run(t, nil), "does not sign kind rule")
	})
	t.Run("another bot key signing gatePaths", func(t *testing.T) {
		f := newGatePathFixture(t, dataFile)
		l := newBotLab(t)
		l.base, l.head = f.base, f.head
		l.pin()
		subject, _, err := GatePathsApprovalSubject(l.layout, l.base, l.head, "pr-42")
		if err != nil {
			t.Fatal(err)
		}
		rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest(subject.Candidate), CandidateID: "pr-42", DecidedAt: rfc(gateNow.Add(-time.Hour)),
			Decision: "approve", Identity: botA, Pack: GatePathsPack, RuleID: "pr-42", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
		l.both(l.head, l.bot, rec)
		requireFail(t, runGate(t, Options{Base: l.base, Head: l.head, CandidateID: "pr-42", BotBaseIsTip: true}), "does not sign kind gatePaths")
	})
	t.Run("an owner approval still covers every gate file", func(t *testing.T) {
		f := newGatePathFixture(t, ".github/workflows/ci.yml")
		f.sign(t, "pr-42")
		requirePass(t, f.run(t, "pr-42"))
	})
}

// The allow-list is a core constant: data files only, exact paths, no
// directory prefix, none of the core files, pinned here.
func TestBotGatePathsAllowListIsDataOnly(t *testing.T) {
	t.Parallel()
	l := DefaultLayout()
	core := []string{
		".github/workflows/knowledge-gate.yml", ".github/workflows/new.yml", ".github/CODEOWNERS", ".github/actions/setup/action.yml",
		"scripts/merge-policy-queue.sh", "scripts/brand-new.sh", "go.mod", "go.sum", "go.work", "cli/go.mod", "cli/go.sum", "cli/vendor/modules.txt",
		"cli/internal/maintainer/knowledgegate/gate.go", "cli/internal/maintainer/knowledgegate/bot_approval.go",
		"cli/internal/maintainer/mergepolicy/x.go", "cli/internal/maintainer/verifyprworkflow/workflow_test.go",
		"cli/cmd/prufyx-maintainer/gate.go", "cli/internal/maintainer/releasedocs/check.go",
		"cli/internal/maintainer/releasenotes/report.go", "cli/internal/maintainer/coveragereport/render.go",
		"cli/internal/cncfcheck/subprojects.go", "cli/internal/maintainer/knowledgepacket/classify.go",
		"cli/internal/cncfcheck/components.go", "cli/internal/cncfcheck/data/landscape-components.json",
		"cli/internal/scanrun/data/kubernetes-removed.json", "cli/internal/localcollector/assets/component-configuration-adapters.json",
		"cli/internal/knowledgepin/root.json", "cli/internal/knowledgepin/pin.go",
		"cli/internal/cncfcheck/data/landscape-projects.json", "cli/internal/localcollector/assets/component-configuration-adapters-v3.json",
		"cli/internal/cncfcheck/data/", "cli/internal/cncfcheck/data/another.json", "cli/internal/cncfcheck/data/../subprojects.go",
		"cli/internal/cncfcheck/data/cncf-subprojects.json/", "cli/internal/cncfcheck/data/./cncf-subprojects.json", "",
	}
	for _, p := range core {
		if botGatePathAllowed(p) {
			t.Errorf("%q is bot-signable", p)
		}
	}
	// Every default gate path that is not on the list is core.
	allowed := map[string]bool{}
	for _, a := range botGatePathsAllowList {
		allowed[a] = true
	}
	for _, p := range defaultGatePaths() {
		if !allowed[p] && botGatePathAllowed(p) {
			t.Errorf("default gate path %q is bot-signable", p)
		}
	}
	if len(botGatePathsAllowList) == 0 {
		t.Fatal("the allow-list is empty: stage 2 pins a non-empty data list")
	}
	prefixes := []string{"cli/internal/maintainer/knowledgegate/", "cli/internal/maintainer/mergepolicy/", "cli/internal/maintainer/verifyprworkflow/", ".github/", "scripts/", "cli/vendor/"}
	for _, a := range botGatePathsAllowList {
		switch {
		case strings.HasSuffix(a, "/"):
			t.Errorf("%q is a directory prefix", a)
		case !strings.HasSuffix(a, ".json"):
			t.Errorf("%q is not a data file", a)
		case strings.HasSuffix(a, ".go"):
			t.Errorf("%q is a Go source file", a)
		case path.Clean(a) != a:
			t.Errorf("%q is not a clean path", a)
		case !l.gatePath(a):
			t.Errorf("%q is not even a gate path", a)
		case path.Base(a) == "go.mod" || path.Base(a) == "go.sum":
			t.Errorf("%q is a module file", a)
		}
		for _, pre := range prefixes {
			if strings.HasPrefix(a, pre) {
				t.Errorf("%q is under core prefix %s", a, pre)
			}
		}
		if !botGatePathAllowed(a) {
			t.Errorf("%q is listed but not allowed", a)
		}
	}
}

// --- T3

// existingApprovalKeyFile is the committed key file at the time the approval-bot
// tier landed (an owner key and the onboarding-bot key, no kinds, no identity),
// a fixed copy: registering approval-bot keys changes the live file.
const existingApprovalKeyFile = `{
  "schema": "prufyx.io/web-approval-keys/v1",
  "role": "web-approval",
  "owners": [
    "airstand"
  ],
  "keys": [
    {
      "keyId": "sha256:a800a216a7a5ca9564d833eff2f59c71965e0d0772745e6e841f639600ba345e",
      "publicKey": "017df93925df41dfa873b55664ed44b8d563d4e656b9288b7fdfb150425c274c",
      "notAfter": "2027-10-16T00:00:00Z"
    },
    {
      "keyId": "sha256:f25122006c39056826999433c0c100392d1de23462d5b56ee3ba5ad45e874e99",
      "publicKey": "1cdb12becfce116d0db39ab1970fc5c6fcc73448b8633a4b0d53642884ceabd9",
      "notAfter": "2027-01-23T18:48:29Z",
      "tier": "onboarding-bot"
    }
  ],
  "bots": [
    "prufyx-bot"
  ]
}
`

func TestKeyFileKindsRules(t *testing.T) {
	t.Parallel()
	owner, bot, gate := newApprovalKey(t), newApprovalKey(t), newApprovalKey(t)
	until := rfc(gateNow.Add(60 * day))
	keyObj := func(k testApprovalKey, notAfter string, extra map[string]any) map[string]any {
		m := map[string]any{"keyId": ApprovalKeyID(k.public), "publicKey": hex.EncodeToString(k.public), "notAfter": notAfter}
		for n, v := range extra {
			m[n] = v
		}
		return m
	}
	file := func(keys ...map[string]any) []byte {
		raw, err := json.Marshal(map[string]any{"schema": ApprovalKeysSchema, "role": ApprovalKeyRole, "owners": []string{obOwner}, "bots": []string{botA, botG, "legacy-bot"}, "keys": keys})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	good := func() []map[string]any {
		return []map[string]any{
			keyObj(owner, "2027-10-01T00:00:00Z", nil),
			keyObj(bot, until, map[string]any{"tier": "approval-bot", "kinds": []string{"rule", "member"}, "identity": botA}),
			keyObj(gate, until, map[string]any{"tier": "approval-bot", "kinds": []string{"gatePaths"}, "identity": botG}),
		}
	}
	parse := func(keys []map[string]any) error {
		_, err := ParseApprovalKeysAt(file(keys...), gateNow)
		return err
	}
	if err := parse(good()); err != nil {
		t.Fatalf("good file: %v", err)
	}
	cases := map[string]func(k []map[string]any){
		"kinds on an owner key":                 func(k []map[string]any) { k[0]["kinds"] = []string{"rule"} },
		"empty kinds on an owner key":           func(k []map[string]any) { k[0]["kinds"] = []string{} },
		"identity on an owner key":              func(k []map[string]any) { k[0]["identity"] = botA },
		"kinds on an onboarding-bot key":        func(k []map[string]any) { k[1]["tier"] = "onboarding-bot" },
		"approval-bot without kinds":            func(k []map[string]any) { delete(k[1], "kinds") },
		"approval-bot with empty kinds":         func(k []map[string]any) { k[1]["kinds"] = []string{} },
		"approval-bot with an unknown kind":     func(k []map[string]any) { k[1]["kinds"] = []string{"rule", "everything"} },
		"approval-bot with a repeated kind":     func(k []map[string]any) { k[1]["kinds"] = []string{"rule", "rule"} },
		"gatePaths sharing a key":               func(k []map[string]any) { k[2]["kinds"] = []string{"gatePaths", "rule"} },
		"gatePaths sharing a key (other order)": func(k []map[string]any) { k[1]["kinds"] = []string{"rule", "gatePaths"} },
		"approval-bot without an identity":      func(k []map[string]any) { delete(k[1], "identity") },
		"identity not in bots":                  func(k []map[string]any) { k[1]["identity"] = "ghost-bot" },
		"identity is an owner":                  func(k []map[string]any) { k[1]["identity"] = obOwner },
		"onboarding-bot identity not in bots": func(k []map[string]any) {
			k[1]["tier"] = "onboarding-bot"
			delete(k[1], "kinds")
			k[1]["identity"] = "ghost-bot"
		},
		"notAfter 91 days out (approval-bot)": func(k []map[string]any) { k[1]["notAfter"] = rfc(gateNow.Add(91 * day)) },
		"notAfter 91 days out (onboarding-bot)": func(k []map[string]any) {
			k[1]["tier"] = "onboarding-bot"
			delete(k[1], "kinds")
			delete(k[1], "identity")
			k[1]["notAfter"] = rfc(gateNow.Add(91 * day))
		},
		"unknown tier": func(k []map[string]any) { k[1]["tier"] = "approval-botx" },
		// A key that names a kind no code can admit yet must not parse at all.
		"approval-bot naming pathPolicy": func(k []map[string]any) { k[1]["kinds"] = []string{"pathPolicy"} },
		"approval-bot naming batch":      func(k []map[string]any) { k[1]["kinds"] = []string{"batch"} },
		"approval-bot naming both and others": func(k []map[string]any) {
			k[1]["kinds"] = []string{"rule", "lineAttestation", "member", "repinBaseline", "pathPolicy", "batch"}
		},
		"gatePaths key naming pathPolicy": func(k []map[string]any) { k[2]["kinds"] = []string{"gatePaths", "pathPolicy"} },
	}
	// The refusal reason of every case: a refusal for another reason would hide
	// a rule that no longer fires.
	const (
		ownerNoKinds   = "may not name kinds or an identity"
		botNoKinds     = "may not name kinds"
		noKinds        = "names no kinds"
		badKind        = "unknown or repeated kind"
		sharesGate     = "shares kind gatePaths with another kind"
		noIdentity     = "has no identity in bots"
		ghostIdentity  = "names an identity that is not in bots"
		tooLong        = "is valid for more than 90 days"
		unknownTier    = "has an unknown tier"
		needsReviewBot = "until a review-bot tier exists"
	)
	reasons := map[string]string{
		"kinds on an owner key":                 ownerNoKinds,
		"empty kinds on an owner key":           ownerNoKinds,
		"identity on an owner key":              ownerNoKinds,
		"kinds on an onboarding-bot key":        botNoKinds,
		"approval-bot without kinds":            noKinds,
		"approval-bot with empty kinds":         noKinds,
		"approval-bot with an unknown kind":     badKind,
		"approval-bot with a repeated kind":     badKind,
		"gatePaths sharing a key":               sharesGate,
		"gatePaths sharing a key (other order)": sharesGate,
		"approval-bot without an identity":      noIdentity,
		"identity not in bots":                  noIdentity,
		"identity is an owner":                  noIdentity,
		"onboarding-bot identity not in bots":   ghostIdentity,
		"notAfter 91 days out (approval-bot)":   tooLong,
		"notAfter 91 days out (onboarding-bot)": tooLong,
		"unknown tier":                          unknownTier,
		"approval-bot naming pathPolicy":        needsReviewBot,
		"approval-bot naming batch":             needsReviewBot,
		"approval-bot naming both and others":   needsReviewBot,
		"gatePaths key naming pathPolicy":       needsReviewBot,
	}
	if len(reasons) != len(cases) {
		t.Fatalf("%d cases, %d reasons", len(cases), len(reasons))
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			k := good()
			mut(k)
			err := parse(k)
			if err == nil {
				t.Fatal("accepted")
			}
			if want := reasons[name]; want == "" || !strings.Contains(err.Error(), want) {
				t.Fatalf("refused with %q, want a refusal mentioning %q", err, want)
			}
		})
	}
	t.Run("an owner key still signs a pathPolicy approval and passes the batch signer check", func(t *testing.T) {
		// No loosening and no tightening of the owner tier: an owner key has no
		// kinds, parses as before and verifies a pathPolicy approval.
		l := newBotLab(t)
		if _, err := ParseApprovalKeysAt(file(good()...), gateNow); err != nil {
			t.Fatal(err)
		}
		keys := l.ctxKeys(Options{BotBaseIsTip: true})
		rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: CandidateDigest([]byte("x")), CandidateID: "cand-1", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve",
			Identity: obOwner, Pack: "cncf", RuleID: "pp.one", Scope: "pkg:golang/example.test/x", Subject: ApprovalSubjectPathPolicy}
		if err := verifyApproval(l.owner.sign(t, rec), keys, "cncf", ApprovalSubjectPathPolicy, "pp.one", rec.Scope, nil, []byte("x"), gateNow); err != nil {
			t.Fatalf("owner pathPolicy approval: %v", err)
		}
		if _, err := checkBatchSigner(l.keys, l.owner.private, obOwner, gateNow); err != nil {
			t.Fatalf("owner batch signer: %v", err)
		}
	})
	t.Run("notAfter exactly 90 days out is accepted", func(t *testing.T) {
		k := good()
		k[1]["notAfter"] = rfc(gateNow.Add(90 * day))
		if err := parse(k); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the lifetime limit needs a clock", func(t *testing.T) {
		if _, err := ParseApprovalKeysAt(file(good()...), time.Time{}); err == nil {
			t.Fatal("parsed without a clock")
		}
	})
	t.Run("an owner key carries no lifetime limit", func(t *testing.T) {
		k := good()
		k[0]["notAfter"] = "2099-01-01T00:00:00Z"
		if err := parse(k); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("bot identity is not the key's identity at verification", func(t *testing.T) {
		l := newBotLab(t)
		keys := l.ctxKeys(Options{BotBaseIsTip: true})
		key := keys.Keys[1]
		for _, who := range []string{botG, obOwner, "somebody", ""} {
			if err := keys.checkBotSigner(key, ApprovalRecord{Identity: who}); err == nil || !strings.Contains(err.Error(), "not the identity") {
				t.Fatalf("identity %q: %v", who, err)
			}
		}
		if err := keys.checkBotSigner(key, ApprovalRecord{Identity: botA}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("the live key file parses", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join(repoRoot, "cli", "knowledge", "trust", "web-approval-keys.json"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseApprovalKeysAt(raw, time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)); err != nil {
			t.Fatalf("live key file: %v", err)
		}
	})
	t.Run("the existing key file parses unchanged", func(t *testing.T) {
		raw := []byte(existingApprovalKeyFile)
		// A fixed clock 40 days before the onboarding-bot key's notAfter.
		clock := time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC)
		keys, err := ParseApprovalKeysAt(raw, clock)
		if err != nil {
			t.Fatalf("existing key file: %v", err)
		}
		if len(keys.Keys) != 2 || !keys.Keys[1].botTier() || !keys.isBot("prufyx-bot") {
			t.Fatalf("existing key file read wrongly: %+v", keys)
		}
		plain, err := ParseApprovalKeys(raw)
		if err != nil {
			t.Fatal(err)
		}
		// Parsed alike with and without the clock, and no new member appears on re-encoding.
		a, _ := json.Marshal(keys)
		b, _ := json.Marshal(plain)
		if string(a) != string(b) || strings.Contains(string(a), "kinds") || strings.Contains(string(a), "identity") {
			t.Fatalf("the existing file changed on parsing: %s", a)
		}
		for _, k := range keys.Keys {
			if k.Kinds != nil || k.Identity != "" {
				t.Fatalf("key %s gained members", k.KeyID)
			}
		}
	})
	t.Run("the existing onboarding-bot key still signs a kind-new batch", func(t *testing.T) {
		f := newOnboardingFixture(t)
		onbot := newApprovalKey(t)
		raw, err := json.Marshal(tieredKeys(f.key, onbot, "2027-01-01T00:00:00Z"))
		if err != nil {
			t.Fatal(err)
		}
		keys, err := ParseApprovalKeysAt(raw, gateNow)
		if err != nil {
			t.Fatal(err)
		}
		botRec := f.record(t)
		botRec.Identity = botLogin
		if err := verifyOnboardingSignature(envelopeOf(t, onbot, botRec), keys, gateNow); err != nil {
			t.Fatalf("onboarding-bot key without kinds or identity: %v", err)
		}
		// With its identity named it signs as that bot, and only as that bot.
		keys.Keys[1].Identity = botLogin
		if err := verifyOnboardingSignature(envelopeOf(t, onbot, botRec), keys, gateNow); err != nil {
			t.Fatalf("named identity: %v", err)
		}
		keys.Bots = append(keys.Bots, "other-bot")
		other := botRec
		other.Identity = "other-bot"
		if err := verifyOnboardingSignature(envelopeOf(t, onbot, other), keys, gateNow); err == nil || !strings.Contains(err.Error(), "not the identity") {
			t.Fatalf("another bot identity: %v", err)
		}
	})
}

// --- T4

func TestBotCapLedger(t *testing.T) {
	t.Parallel()
	newApproval := func(l *botLab, id string, at time.Time) ApprovalEnvelope {
		return l.both(l.head, l.bot, l.rec("cncf", id, at, botA))
	}
	t.Run("one approval with its entry passes", func(t *testing.T) {
		l := newBotLab(t)
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustPass(l.check(nil))
	})
	t.Run("weekly cap + 1", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 39, BotKindRule, gateNow.Add(-5*day))
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustPass(l.check(nil)) // 40th
		l2 := newBotLab(t)
		l2.seed(l2.base, 40, BotKindRule, gateNow.Add(-5*day))
		newApproval(l2, "r-1", gateNow.Add(-time.Hour))
		l2.mustFail(l2.check(nil), "weekly window")
	})
	t.Run("rule and lineAttestation count together", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 20, BotKindRule, gateNow.Add(-5*day))
		l.seed(l.base, 20, BotKindLineAttestation, gateNow.Add(-5*day))
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustFail(l.check(nil), "weekly window")
	})
	t.Run("member and repinBaseline count together", func(t *testing.T) {
		served := func(l *botLab) {
			l.both(l.head, l.bot, ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: l.candidateDigest, CandidateID: "pr-42-" + testParentSHA, DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Identity: botA, Pack: "cncf", RuleID: ServedApprovalID, Scope: ServedApprovalScope, Subject: ApprovalSubjectServed})
		}
		l := newBotLab(t)
		l.seed(l.base, 5, BotKindMember, gateNow.Add(-5*day))
		l.seed(l.base, 5, BotKindRepinBaseline, gateNow.Add(-5*day))
		served(l)
		l.mustFail(l.check(nil), "weekly window")
		// Control: nine in the base and this one make the tenth.
		l2 := newBotLab(t)
		l2.seed(l2.base, 4, BotKindMember, gateNow.Add(-5*day))
		l2.seed(l2.base, 5, BotKindRepinBaseline, gateNow.Add(-5*day))
		served(l2)
		l2.mustPass(l2.check(nil))
		// A full rule group does not fill the member group.
		l3 := newBotLab(t)
		l3.seed(l3.base, 40, BotKindRule, gateNow.Add(-5*day))
		served(l3)
		l3.mustPass(l3.check(nil))
	})
	t.Run("daily cap + 1", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 11, BotKindRule, gateNow.Add(-time.Hour))
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustPass(l.check(nil)) // 12th
		l2 := newBotLab(t)
		l2.seed(l2.base, 12, BotKindRule, gateNow.Add(-time.Hour))
		newApproval(l2, "r-1", gateNow.Add(-time.Hour))
		l2.mustFail(l2.check(nil), "daily window")
	})
	t.Run("the daily cap holds when decidedAt is spread over three days", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 4, BotKindRule, gateNow.Add(-time.Hour))
		l.seed(l.base, 4, BotKindRule, gateNow.Add(-25*time.Hour))
		l.seed(l.base, 4, BotKindRule, gateNow.Add(-49*time.Hour))
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustFail(l.check(nil), "daily window")
	})
	t.Run("per-change cap + 1", func(t *testing.T) {
		l := newBotLab(t)
		for i := 0; i < 16; i++ {
			newApproval(l, fmt.Sprintf("r-%d", i), gateNow.Add(-time.Hour))
		}
		l.mustFail(l.check(nil), "in one change")
		// Above the daily cap, within the per-change cap.
		l1 := newBotLab(t)
		for i := 0; i < 13; i++ {
			newApproval(l1, fmt.Sprintf("r-%d", i), gateNow.Add(-time.Hour))
		}
		l1.mustFail(l1.check(nil), "daily window")
		l2 := newBotLab(t)
		for i := 0; i < 12; i++ {
			newApproval(l2, fmt.Sprintf("r-%d", i), gateNow.Add(-time.Hour))
		}
		l2.mustPass(l2.check(nil))
		// pathPolicy: one per change
		l3 := newBotLab(t)
		for i := 0; i < 2; i++ {
			l3.both(l3.head, l3.bot, ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: l3.candidateDigest, CandidateID: "cand-1", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Identity: botA, Pack: "cncf", RuleID: fmt.Sprintf("pp-%d", i), Scope: "pkg:golang/example.test/x", Subject: ApprovalSubjectPathPolicy})
		}
		l3.mustFail(l3.check(nil), "in one change")
	})
	t.Run("an approval decided 8 or 13 days back is neither admitted nor out of the window", func(t *testing.T) {
		for _, back := range []time.Duration{8 * day, 13 * day} {
			l := newBotLab(t)
			newApproval(l, "r-1", gateNow.Add(-back))
			l.mustFail(l.check(nil), "outside the bot age bound")
			// An entry decided that long ago in the base is counted: 8 days is inside
			// the 10-day count window, 13 days is not.
			l2 := newBotLab(t)
			l2.seed(l2.base, 40, BotKindRule, gateNow.Add(-back))
			newApproval(l2, "r-1", gateNow.Add(-time.Hour))
			if back == 8*day {
				l2.mustFail(l2.check(nil), "weekly window")
			} else {
				l2.mustPass(l2.check(nil))
			}
		}
	})
	t.Run("an approval older than three days is refused at verification", func(t *testing.T) {
		l := newBotLab(t)
		keys := l.ctxKeys(Options{BotBaseIsTip: true})
		entry := []byte("entry")
		ok := l.rec("cncf", "r-1", gateNow.Add(-72*time.Hour+time.Minute), botA)
		ok.CandidateDigest = CandidateDigest(entry)
		if err := VerifyApproval(l.bot.sign(t, ok), keys, "cncf", "r-1", nil, entry, gateNow); err != nil {
			t.Fatalf("2d23h: %v", err)
		}
		old := l.rec("cncf", "r-1", gateNow.Add(-72*time.Hour-time.Minute), botA)
		old.CandidateDigest = CandidateDigest(entry)
		if err := VerifyApproval(l.bot.sign(t, old), keys, "cncf", "r-1", nil, entry, gateNow); err == nil || !strings.Contains(err.Error(), "older than 3 days") {
			t.Fatalf("3d1m: %v", err)
		}
		// An owner approval keeps its 14 days.
		oldOwner := l.rec("cncf", "r-1", gateNow.Add(-10*day), obOwner)
		oldOwner.CandidateDigest = CandidateDigest(entry)
		if err := VerifyApproval(l.owner.sign(t, oldOwner), keys, "cncf", "r-1", nil, entry, gateNow); err != nil {
			t.Fatalf("owner 10 days: %v", err)
		}
	})
	t.Run("removal of a bot approval inside the window is refused", func(t *testing.T) {
		l := newBotLab(t)
		env := l.both(l.base, l.bot, l.rec("cncf", "r-1", gateNow.Add(-2*day), botA))
		_ = env
		l.copyTree(l.base, l.head)
		mustRemove(t, filepath.Join(l.head.Root, filepath.FromSlash(l.approvalDirOfLab), "cncf", "r-1.json"))
		l.mustFail(l.check(nil), "may not be removed inside the count window")
		// Outside the window the removal is free.
		l2 := newBotLab(t)
		l2.approve(l2.base, l2.bot, l2.rec("cncf", "r-1", gateNow.Add(-11*day), botA))
		l2.copyTree(l2.base, l2.head)
		mustRemove(t, filepath.Join(l2.head.Root, filepath.FromSlash(l2.approvalDirOfLab), "cncf", "r-1.json"))
		l2.mustPass(l2.check(nil))
	})
	t.Run("removal of an owner approval is not touched", func(t *testing.T) {
		l := newBotLab(t)
		l.approve(l.base, l.owner, l.rec("cncf", "r-1", gateNow.Add(-2*day), obOwner))
		l.copyTree(l.base, l.head)
		mustRemove(t, filepath.Join(l.head.Root, filepath.FromSlash(l.approvalDirOfLab), "cncf", "r-1.json"))
		l.mustPass(l.check(nil))
	})
	t.Run("an approval of a key no longer pinned is protected and counted", func(t *testing.T) {
		l := newBotLab(t)
		stranger := newApprovalKey(t)
		l.approve(l.base, stranger, l.rec("cncf", "r-1", gateNow.Add(-2*day), botA))
		l.copyTree(l.base, l.head)
		mustRemove(t, filepath.Join(l.head.Root, filepath.FromSlash(l.approvalDirOfLab), "cncf", "r-1.json"))
		l.mustFail(l.check(nil), "may not be removed inside the count window")
		// A new approval of an unpinned key needs its ledger entry too.
		l2 := newBotLab(t)
		l2.approve(l2.head, stranger, l2.rec("cncf", "r-2", gateNow.Add(-time.Hour), botA))
		l2.mustFail(l2.check(nil), "matching new ledger entry")
	})
	t.Run("an approval file that does not decode is protected", func(t *testing.T) {
		l := newBotLab(t)
		writeFile(t, filepath.Join(l.base.Root, filepath.FromSlash(l.approvalDirOfLab), "cncf", "r-1.json"), []byte("{not json"))
		l.copyTree(l.base, l.head)
		mustRemove(t, filepath.Join(l.head.Root, filepath.FromSlash(l.approvalDirOfLab), "cncf", "r-1.json"))
		l.mustFail(l.check(nil), "may not be removed inside the count window")
	})
	t.Run("an in-place replacement counts as a new approval", func(t *testing.T) {
		l := newBotLab(t)
		first := l.both(l.base, l.bot, l.rec("cncf", "r-1", gateNow.Add(-2*day), botA))
		_ = first
		l.seed(l.base, 39, BotKindRule, gateNow.Add(-5*day))
		l.copyTree(l.base, l.head)
		// replaced, later decided, with its entry: the 41st
		l.both(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.mustFail(l.check(nil), "weekly window")
		// replaced without an entry: refused
		l2 := newBotLab(t)
		l2.both(l2.base, l2.bot, l2.rec("cncf", "r-1", gateNow.Add(-2*day), botA))
		l2.copyTree(l2.base, l2.head)
		l2.approve(l2.head, l2.bot, l2.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l2.mustFail(l2.check(nil), "matching new ledger entry")
	})
	t.Run("a replacement decided earlier is refused", func(t *testing.T) {
		l := newBotLab(t)
		l.both(l.base, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.copyTree(l.base, l.head)
		l.both(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-2*time.Hour), botA))
		l.mustFail(l.check(nil), "decided strictly later")
		// the same instant is not strictly later either
		l2 := newBotLab(t)
		l2.both(l2.base, l2.bot, l2.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l2.copyTree(l2.base, l2.head)
		r := l2.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA)
		r.CandidateDigest = "sha256:" + strings.Repeat("cd", 32)
		l2.both(l2.head, l2.bot, r)
		l2.mustFail(l2.check(nil), "decided strictly later")
	})
	t.Run("an unreadable entry or time is counted", func(t *testing.T) {
		l := newBotLab(t)
		for i := 0; i < 40; i++ {
			l.put(l.base, l.ledgerDirOfLab+"/"+fmt.Sprintf("%064x.json", i), []byte("garbage"))
		}
		newApproval(l, "r-1", gateNow.Add(-time.Hour))
		l.mustFail(l.check(nil), "weekly window")
		// an entry whose time reads wrong counts as well
		l2 := newBotLab(t)
		for i := 0; i < 40; i++ {
			e := BotLedgerEntry{Schema: BotLedgerSchema, KeyID: ApprovalKeyID(l2.bot.public), Kind: BotKindRule, Subject: "", Pack: "cncf", RuleID: fmt.Sprintf("t-%d", i), DecidedAt: "not-a-time", CandidateDigest: l2.candidateDigest}
			raw, _ := json.Marshal(e)
			l2.put(l2.base, l2.ledgerDirOfLab+"/"+fmt.Sprintf("%064x.json", i), append(raw, '\n'))
		}
		newApproval(l2, "r-1", gateNow.Add(-time.Hour))
		l2.mustFail(l2.check(nil), "weekly window")
	})
	t.Run("the gate-paths directory is counted", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 10, BotKindGatePaths, gateNow.Add(-5*day))
		rec := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: l.candidateDigest, CandidateID: "pr-7", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Identity: botG, Pack: GatePathsPack, RuleID: "pr-7", Scope: GatePathsScope, Subject: ApprovalSubjectGatePaths}
		l.both(l.head, l.gate, rec)
		l.mustFail(l.check(nil), "weekly window")
		// A bot gate-paths approval of the base is protected like any other.
		l2 := newBotLab(t)
		l2.both(l2.base, l2.gate, rec)
		l2.copyTree(l2.base, l2.head)
		mustRemove(t, filepath.Join(l2.head.Root, filepath.FromSlash(l2.approvalDirOfLab), GatePathsPack, "pr-7.json"))
		l2.mustFail(l2.check(nil), "may not be removed inside the count window")
	})

	// D2: the entry is mandatory and append-only.
	t.Run("an approval without an entry is refused", func(t *testing.T) {
		l := newBotLab(t)
		l.approve(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.mustFail(l.check(nil), "matching new ledger entry")
	})
	t.Run("an entry without an approval is refused", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.head, 1, BotKindRule, gateNow.Add(-time.Hour))
		l.mustFail(l.check(nil), "without its matching approval")
	})
	t.Run("two approvals with one entry", func(t *testing.T) {
		l := newBotLab(t)
		l.both(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.approve(l.head, l.bot, l.rec("cncf", "r-2", gateNow.Add(-time.Hour), botA))
		l.mustFail(l.check(nil), "r-2.json")
	})
	t.Run("an entry that does not match its approval", func(t *testing.T) {
		l := newBotLab(t)
		env := l.approve(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		e, _ := BotLedgerEntryOf(env)
		e.DecidedAt = rfc(gateNow.Add(-2 * time.Hour))
		l.writeEntry(l.head, e)
		l.mustFail(l.check(nil), "matching new ledger entry")
	})
	t.Run("an entry that is not named by its digest", func(t *testing.T) {
		l := newBotLab(t)
		env := l.approve(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		e, _ := BotLedgerEntryOf(env)
		_, raw, _ := e.File()
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(l.ledgerDirOfLab), strings.Repeat("0", 64)+".json"), raw)
		l.mustFail(l.check(nil), "named by its digest")
	})
	t.Run("an entry may not be removed or changed", func(t *testing.T) {
		l := newBotLab(t)
		l.seed(l.base, 1, BotKindRule, gateNow.Add(-5*day))
		l.copyTree(l.base, l.head)
		entries, _ := os.ReadDir(filepath.Join(l.head.Root, filepath.FromSlash(l.ledgerDirOfLab)))
		mustRemove(t, filepath.Join(l.head.Root, filepath.FromSlash(l.ledgerDirOfLab), entries[0].Name()))
		l.mustFail(l.check(nil), "append-only")
		l2 := newBotLab(t)
		l2.seed(l2.base, 1, BotKindRule, gateNow.Add(-5*day))
		l2.copyTree(l2.base, l2.head)
		entries, _ = os.ReadDir(filepath.Join(l2.head.Root, filepath.FromSlash(l2.ledgerDirOfLab)))
		writeFile(t, filepath.Join(l2.head.Root, filepath.FromSlash(l2.ledgerDirOfLab), entries[0].Name()), []byte("{}\n"))
		l2.mustFail(l2.check(nil), "append-only")
		// an entry that does not decode is protected too
		l3 := newBotLab(t)
		writeFile(t, filepath.Join(l3.base.Root, filepath.FromSlash(l3.ledgerDirOfLab), strings.Repeat("1", 64)+".json"), []byte("garbage"))
		l3.copyTree(l3.base, l3.head)
		mustRemove(t, filepath.Join(l3.head.Root, filepath.FromSlash(l3.ledgerDirOfLab), strings.Repeat("1", 64)+".json"))
		l3.mustFail(l3.check(nil), "append-only")
	})
	t.Run("an entry file name outside the pattern", func(t *testing.T) {
		l := newBotLab(t)
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(l.ledgerDirOfLab), "note.json"), []byte("{}\n"))
		l.mustFail(l.check(nil), "<sha256>.json")
	})
	t.Run("no bot approval and no entry passes", func(t *testing.T) {
		l := newBotLab(t)
		l.mustPass(l.check(nil))
	})
}

// --- T5

func TestBotPauseLevels(t *testing.T) {
	t.Parallel()
	t.Run("parsing", func(t *testing.T) {
		cases := []struct {
			name   string
			all    bool
			list   string
			paused map[string]bool // by kind; every other kind is the opposite of notOthers
			others bool
		}{
			{"nothing set", false, "", map[string]bool{}, false},
			{"pause all", true, "", map[string]bool{"rule": true, "member": true, "onboarding": true}, true},
			{"one kind", false, "rule", map[string]bool{"rule": true, "member": false, "onboarding": false}, false},
			{"two kinds", false, "rule,member", map[string]bool{"rule": true, "member": true, "gatePaths": false}, false},
			{"onboarding token", false, "onboarding", map[string]bool{"onboarding": true, "rule": false}, false},
			{"automation token", false, "automation", map[string]bool{"automation": true, "rule": false}, false},
			{"unknown token pauses all", false, "bogus", map[string]bool{"rule": true, "onboarding": true}, true},
			{"a known token with an unknown one pauses all", false, "rule,bogus", map[string]bool{"member": true}, true},
			{"trailing comma pauses all", false, "rule,", map[string]bool{"member": true}, true},
			{"empty token pauses all", false, "rule,,member", map[string]bool{"gatePaths": true}, true},
			{"leading space pauses all", false, " rule", map[string]bool{"member": true}, true},
			{"case differs pauses all", false, "Rule", map[string]bool{"member": true}, true},
			{"false pauses all", false, "false", map[string]bool{"rule": true}, true},
			{"whitespace only pauses all", false, " ", map[string]bool{"rule": true}, true},
		}
		for _, c := range cases {
			p := parseBotPause(c.all, c.list)
			for kind, want := range c.paused {
				if got := p.paused(kind); got != want {
					t.Errorf("%s: paused(%s) = %v, want %v", c.name, kind, got, want)
				}
			}
			if c.others {
				for _, k := range append(botKinds, "onboarding", "automation") {
					if !p.paused(k) {
						t.Errorf("%s: %s is not paused", c.name, k)
					}
				}
			}
		}
	})
	t.Run("through the gate", func(t *testing.T) {
		cases := []struct {
			name string
			mut  func(o *Options)
			pass bool
		}{
			{"not paused", func(o *Options) {}, true},
			{"pause all", func(o *Options) { o.BotSignerPaused = true }, false},
			{"pause the kind", func(o *Options) { o.BotSignerPausedKinds = "rule" }, false},
			{"pause another kind", func(o *Options) { o.BotSignerPausedKinds = "member,gatePaths" }, true},
			{"pause onboarding only", func(o *Options) { o.BotSignerPausedKinds = "onboarding" }, true},
			{"malformed list", func(o *Options) { o.BotSignerPausedKinds = "member," }, false},
			{"unknown token", func(o *Options) { o.BotSignerPausedKinds = "nonsense" }, false},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				f := newBotRuleRun(t)
				f.both(f.head, f.bot, f.record(botA))
				r := f.run(t, c.mut)
				if c.pass {
					requireBotChecksPass(t, r)
				} else {
					requireFail(t, r, "paused")
				}
			})
		}
	})
	t.Run("owner approvals are unaffected", func(t *testing.T) {
		base, head, id, digest := approvalTrees(t)
		key := newApprovalKey(t)
		key.pinBoth(t, base, head, obOwner)
		r := ApprovalRecord{BaseDigest: ApprovalBaseAbsent, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Identity: obOwner, Pack: "cncf", RuleID: id}
		writeFile(t, approvalPath(head, id), key.sign(t, r))
		for _, mut := range []func(o *Options){
			func(o *Options) { o.BotSignerPaused = true },
			func(o *Options) { o.BotSignerPausedKinds = "nonsense" },
			func(o *Options) { o.BotSignerPausedKinds = "rule,member,lineAttestation" },
		} {
			o := Options{Base: base, Head: head, BotBaseIsTip: true}
			mut(&o)
			requirePass(t, runGate(t, o))
		}
	})
	t.Run("the onboarding token pauses onboarding batches", func(t *testing.T) {
		f := newOnboardingFixture(t)
		onbot := newApprovalKey(t)
		keys := tieredKeys(f.key, onbot, "2027-01-01T00:00:00Z")
		env := envelopeOf(t, onbot, spread(t, f.botRecord(t), 3, OnboardingKindNew))
		if why := botOnboardingLimits(env, keys, nil, gateNow, parseBotPause(false, "onboarding").paused("onboarding")); !strings.Contains(why, "paused") {
			t.Fatalf("onboarding token: %q", why)
		}
		if why := botOnboardingLimits(env, keys, nil, gateNow, parseBotPause(false, "rule").paused("onboarding")); why != "" {
			t.Fatalf("another kind paused onboarding: %q", why)
		}
		if why := botOnboardingLimits(env, keys, nil, gateNow, parseBotPause(false, "garbage").paused("onboarding")); !strings.Contains(why, "paused") {
			t.Fatalf("malformed list: %q", why)
		}
	})
}

// A line attestation signed by an approval-bot key is refused before the
// extractor floor (the approval alone decides there, and a bot signature is
// not that decision) and admitted at and after it. The shipped fixture's
// floor is line 1.20.
func TestBotLineAttestationFloor(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, line string, bot bool) *Report {
		t.Helper()
		base, head := attestedTrees(t, []string{"1.22"}, []string{"1.22", line}, nil)
		l := newBotLab(t)
		l.base, l.head = base, head
		l.pin()
		id := attestationID(line)
		rec := recordApproval(id, line, ApprovalBaseAbsent, recordDigest(t, head, id))
		if bot {
			rec.Identity, rec.CandidateID = botA, "pr-42-"+testParentSHA
			l.both(head, l.bot, rec)
		} else {
			rec.Identity = obOwner
			l.approve(head, l.owner, rec)
		}
		opts := Options{Base: base, Head: head, Source: fixtureSource, Author: DefaultBotLogin, BotBaseIsTip: true}
		l.headBound(&opts)
		return runGate(t, opts)
	}
	t.Run("bot signature before the floor is refused with the reason", func(t *testing.T) {
		t.Parallel()
		r := run(t, "1.19", true)
		requireFail(t, r, "cross-check with the extractor: line 1.19 is before the extractor floor 1.20: only an owner approval decides it")
		if c := change(t, r, attestationID("1.19")); c.OK {
			t.Fatalf("admitted: %+v", c)
		}
	})
	t.Run("owner signature before the floor is admitted (control)", func(t *testing.T) {
		t.Parallel()
		r := run(t, "1.19", false)
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, attestationID("1.19")); c.Proof != ProofApproval {
			t.Fatalf("proof %q", c.Proof)
		}
	})
	t.Run("bot signature after the floor is admitted (control)", func(t *testing.T) {
		t.Parallel()
		r := run(t, "1.25", true)
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, attestationID("1.25")); c.Proof != ProofApproval {
			t.Fatalf("proof %q", c.Proof)
		}
	})
	t.Run("bot signature at the floor is not refused for the floor", func(t *testing.T) {
		t.Parallel()
		// Line 1.20 is the floor itself: the extractor derives nothing into it,
		// which is a different refusal, not the pre-floor one.
		r := run(t, "1.20", true)
		requireFail(t, r, "derives no pair into line 1.20")
		for _, f := range failedChecks(r) {
			if strings.Contains(f, "before the extractor floor") {
				t.Fatalf("the floor line was treated as before the floor: %s", f)
			}
		}
	})
}

// A bot key may renew an existing reviewed line attestation and change nothing
// else of it: whatever else differs from the base is the owner's decision.
func TestBotLineAttestationRewrite(t *testing.T) {
	t.Parallel()
	const line = "1.25"
	const refusal = "a bot-tier approval may only renew an existing line attestation: only an owner approval changes it"
	// run changes the base's attestation of the line into the usual one.
	run := func(t *testing.T, bot bool, base func(evidence map[string]any)) *Report {
		t.Helper()
		b, head := attestedTrees(t, []string{"1.22", line}, []string{"1.22", line}, nil)
		editPack(t, b, cncfRulesPath, func(p *packDoc) {
			older := reviewedAttestation(t, p, line)
			base(older["evidence"].(map[string]any))
			setAttestations(t, p, []map[string]any{reviewedAttestation(t, p, "1.22"), older})
		})
		l := newBotLab(t)
		l.base, l.head = b, head
		l.pin()
		id := attestationID(line)
		rec := recordApproval(id, line, recordDigest(t, b, id), recordDigest(t, head, id))
		if bot {
			rec.Identity, rec.CandidateID = botA, "pr-42-"+testParentSHA
			l.both(head, l.bot, rec)
		} else {
			rec.Identity = obOwner
			l.approve(head, l.owner, rec)
		}
		opts := Options{Base: b, Head: head, Source: fixtureSource, Author: DefaultBotLogin, BotBaseIsTip: true}
		l.headBound(&opts)
		return runGate(t, opts)
	}
	older := func(evidence map[string]any) {
		evidence["reviewedAt"] = rfc(gateNow.Add(-30 * day))
		evidence["validUntil"] = rfc(gateNow.Add(20 * day))
	}
	otherSource := func(evidence map[string]any) {
		older(evidence)
		evidence["sources"].([]any)[0].(map[string]any)["contentDigest"] = "sha256:" + strings.Repeat("c", 64)
	}
	expired := func(evidence map[string]any) {
		otherSource(evidence)
		evidence["reviewedAt"] = rfc(gateNow.Add(-80 * day))
		evidence["validUntil"] = rfc(gateNow.Add(-day))
	}
	for name, base := range map[string]func(map[string]any){"bot rewrites a live attestation": otherSource, "bot rewrites an expired attestation": expired} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := run(t, true, base)
			requireFail(t, r, refusal)
			if c := change(t, r, attestationID(line)); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
		t.Run(name+", owner signature (control)", func(t *testing.T) {
			t.Parallel()
			if c := change(t, run(t, false, base), attestationID(line)); !c.OK || c.Proof != ProofApproval {
				t.Fatalf("owner approval: %+v", c)
			}
		})
	}
	t.Run("bot renews and changes nothing else (control)", func(t *testing.T) {
		t.Parallel()
		r := run(t, true, older)
		requireAdmittedButUnsplit(t, r)
		if c := change(t, r, attestationID(line)); c.Proof != ProofApproval {
			t.Fatalf("proof %q", c.Proof)
		}
	})
}

// The owner's choice of a baseline tag is the owner's alone: no approval-bot
// key signs a repinBaseline, its kinds listing it or not, so a bot adds no
// entry.
func TestBotAddsNoBaselineEntry(t *testing.T) {
	t.Parallel()
	l := newBotLab(t)
	l.base, l.head = trees(t)
	l.pin()
	entry := baselineEntryAt("2026-10-03T10:00:00Z")
	writeBaselines(t, l.head, entry)
	rec := baselineRecord(entry, nil, gateNow.Add(-time.Hour))
	rec.Identity = botA
	l.both(l.head, l.bot, rec)
	// The author is not the automation account, which may not change the file
	// at all: the signature alone is in question.
	r := runGate(t, Options{Base: l.base, Head: l.head, Author: "airstand", BotBaseIsTip: true})
	requireFail(t, r, "no approval-bot key signs kind repinBaseline")
	if c, ok := check(r, "repin-baselines"); !ok || c.OK {
		t.Fatalf("the entry was admitted: %+v", c)
	}
}

// A bot-tier approval is an empty-subject rule approval; the gate admits no
// change of a reviewed rule with it, whatever the kind.
func TestBotRuleKindRefusal(t *testing.T) {
	t.Parallel()
	l := newBotLab(t)
	keys := l.ctxKeys(Options{BotBaseIsTip: true})
	botRaw := l.bot.sign(t, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
	ownerRaw := l.owner.sign(t, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), obOwner))
	for _, k := range []string{KindNew, KindRenew, KindRepin, KindWithdraw, KindExpire, KindUnpin, KindWiden, KindRangeChange, KindBasis, KindReactivate, KindModify, KindNarrow, KindPin, KindRemediationText, "kind-added-later"} {
		t.Run(k, func(t *testing.T) {
			want := "a bot-tier approval may not admit a " + k + " change: only an owner approval decides it"
			for name, raw := range map[string][]byte{"bot key": botRaw, "undecodable": []byte("{")} {
				if got := botRuleKindRefusal(raw, &keys, []string{k}); got != want {
					t.Fatalf("%s: got %q, want %q", name, got, want)
				}
			}
			if got := botRuleKindRefusal(botRaw, nil, []string{k}); got != want {
				t.Fatalf("no key set: got %q", got)
			}
			if got := botRuleKindRefusal(ownerRaw, &keys, []string{k}); got != "" {
				t.Fatalf("owner key refused: %q", got)
			}
		})
	}
	t.Run("no kind", func(t *testing.T) {
		if got := botRuleKindRefusal(botRaw, &keys, nil); got == "" {
			t.Fatal("a bot approval of a change without a kind was not refused")
		}
	})
	t.Run("through the gate: a reactivation", func(t *testing.T) {
		build := func(t *testing.T) (botRuleRun, string, ApprovalRecord) {
			base, head := trees(t)
			id := readPack(t, base, cncfRulesPath).activeReviewed()[0]
			editPack(t, base, cncfRulesPath, func(p *packDoc) { evidenceOf(p.find(t, id))["state"] = "withdrawn" })
			return finishKindEdit(t, base, head, id)
		}
		t.Run("bot key", func(t *testing.T) {
			f, id, rec := build(t)
			rec.Identity = botA
			f.both(f.head, f.bot, rec)
			r := f.run(t, nil)
			requireFail(t, r, "a bot-tier approval may not admit a reactivate change: only an owner approval decides it")
			if c := change(t, r, id); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
		t.Run("owner key (control)", func(t *testing.T) {
			f, id, rec := build(t)
			rec.Identity = obOwner
			f.approve(f.head, f.owner, rec)
			if c := change(t, f.run(t, nil), id); !c.OK || c.Proof != ProofApproval {
				t.Fatalf("owner approval of a reactivation: %+v", c)
			}
		})
	})
	t.Run("through the gate: an edit of rule.condition", func(t *testing.T) {
		build := func(t *testing.T) (botRuleRun, string, ApprovalRecord) {
			base, head := trees(t)
			id := readPack(t, base, cncfRulesPath).activeReviewed()[0]
			// The head is written without regenerating the derived files, so it
			// differs from the base in rule.condition alone (any difference outside
			// the named fields is a modify).
			p := readPack(t, head, cncfRulesPath)
			cond := ruleOf(p.find(t, id))["condition"].(map[string]any)
			cond["boolValue"] = cond["boolValue"] != true
			p.write(t, head, cncfRulesPath)
			return finishKindEdit(t, base, head, id)
		}
		t.Run("bot key", func(t *testing.T) {
			f, id, rec := build(t)
			rec.Identity = botA
			f.both(f.head, f.bot, rec)
			r := f.run(t, nil)
			requireFail(t, r, "a bot-tier approval may not admit a modify change: only an owner approval decides it")
			if c := change(t, r, id); c.OK {
				t.Fatalf("admitted: %+v", c)
			}
		})
		t.Run("owner key (control)", func(t *testing.T) {
			f, id, rec := build(t)
			rec.Identity = obOwner
			f.approve(f.head, f.owner, rec)
			if c := change(t, f.run(t, nil), id); !c.OK || c.Proof != ProofApproval {
				t.Fatalf("owner approval of a condition edit: %+v", c)
			}
		})
	})
}

// finishKindEdit classifies base against head and prepares the approval record
// of one rule's change.
func finishKindEdit(t *testing.T, base, head Tree, id string) (botRuleRun, string, ApprovalRecord) {
	t.Helper()
	cls, err := Classify(DefaultLayout(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	lab := newBotLab(t)
	lab.base, lab.head = base, head
	lab.pin()
	rec := ApprovalRecord{BaseDigest: CandidateDigest(cls.base["cncf"].Entries[id].Canonical), CandidateDigest: CandidateDigest(cls.head["cncf"].Entries[id].Canonical),
		CandidateID: "cand-1", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Pack: "cncf", RuleID: id}
	return botRuleRun{botLab: lab, id: id}, id, rec
}

// --- T6

func TestBotTierCrossing(t *testing.T) {
	t.Parallel()
	l := newBotLab(t)
	onbot := newApprovalKey(t)
	l.keys.Keys = append(l.keys.Keys, ApprovalKey{KeyID: ApprovalKeyID(onbot.public), PublicKey: hex.EncodeToString(onbot.public), NotAfter: rfc(gateNow.Add(30 * day)), Tier: ApprovalTierOnboardingBot})
	l.keys.Bots = append(l.keys.Bots, "onboard-bot")
	keys := l.ctxKeys(Options{BotBaseIsTip: true})
	digest := "sha256:" + strings.Repeat("ab", 32)
	absent := ApprovalBaseAbsent
	subjects := []struct {
		name, pack, subject, rule, scope, base string
	}{
		{"rule", "cncf", "", "r.one", "", absent},
		{"lineAttestation", "cncf", ApprovalSubjectLineAttestation, "la.one", "pkg:golang/example.test/x family 1.2", absent},
		{"pathPolicy", "cncf", ApprovalSubjectPathPolicy, "pp.one", "pkg:golang/example.test/x", absent},
		{"repinBaseline", "baselines", ApprovalSubjectRepinBaseline, "rb.one", "example/repo", absent},
		{"registryDigest", "cncf", ApprovalSubjectRegistry, RegistryApprovalID, RegistryApprovalScope, digest},
		{"servedAPIs", "cncf", ApprovalSubjectServed, ServedApprovalID, ServedApprovalScope, absent},
		{"distributions", "cncf", ApprovalSubjectDistributions, DistributionsApprovalID, DistributionsApprovalScope, absent},
	}
	for _, s := range subjects {
		t.Run(s.name, func(t *testing.T) {
			rec := ApprovalRecord{BaseDigest: s.base, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: rfc(gateNow.Add(-time.Hour)), Decision: "approve", Pack: s.pack, RuleID: s.rule, Scope: s.scope, Subject: s.subject}
			verify := func(signer testApprovalKey, identity string) error {
				rec.Identity = identity
				return verifyApproval(signer.sign(t, rec), keys, s.pack, s.subject, s.rule, s.scope, nil, []byte("x"), gateNow)
			}
			if err := verify(l.owner, botA); err == nil || !strings.Contains(err.Error(), "is not an owner") {
				t.Fatalf("bot identity with an owner key: %v", err)
			}
			if err := verify(l.bot, obOwner); err == nil || !strings.Contains(err.Error(), "not the identity") {
				t.Fatalf("owner identity with an approval-bot key: %v", err)
			}
			if err := verify(l.bot, botG); err == nil || !strings.Contains(err.Error(), "not the identity") {
				t.Fatalf("another bot identity with an approval-bot key: %v", err)
			}
			for _, who := range []string{"onboard-bot", botA, obOwner} {
				if err := verify(onbot, who); err == nil || !strings.Contains(err.Error(), "bot-tier key") {
					t.Fatalf("onboarding-bot key, identity %s: %v", who, err)
				}
			}
		})
	}
	t.Run("an approval-bot key on an onboarding batch", func(t *testing.T) {
		f := newOnboardingFixture(t)
		apbot := newApprovalKey(t)
		k := ApprovalKeys{Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{obOwner}, Bots: []string{botLogin},
			Keys: []ApprovalKey{
				botKeyEntry(f.key, "2027-10-01T00:00:00Z", "", ""),
				botKeyEntry(apbot, rfc(gateNow.Add(60*day)), ApprovalTierApprovalBot, botLogin, BotKindRule),
			}}
		rec := f.record(t)
		for _, who := range []string{botLogin, obOwner} {
			rec.Identity = who
			if err := verifyOnboardingSignature(envelopeOf(t, apbot, rec), k, gateNow); err == nil || !strings.Contains(err.Error(), "unknown tier") {
				t.Fatalf("identity %s: %v", who, err)
			}
		}
	})
	t.Run("the other signing paths refuse an approval-bot key", func(t *testing.T) {
		if _, err := checkBatchSigner(l.keys, l.bot.private, botA, gateNow); err == nil || !strings.Contains(err.Error(), "approval-bot key") {
			t.Fatalf("checkBatchSigner: %v", err)
		}
		_, _, err := SignApproval(SignApprovalOptions{Subject: ApprovalSubject{Kind: ApprovalSubjectRule, Pack: "cncf", RuleID: "r.one", Candidate: []byte("x")}, CandidateID: "cand-1", Identity: botA, Keys: l.keys, Key: l.bot.private, Now: gateNow})
		if err == nil || !strings.Contains(err.Error(), "approval-bot key") {
			t.Fatalf("SignApproval: %v", err)
		}
	})
}

// --- T7

func TestBotTrustMaterialRefused(t *testing.T) {
	t.Parallel()
	keyFile := func(l *botLab, tr Tree, note string) {
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(l.layout.ApprovalKeysPath)), []byte(note))
	}
	t.Run("a key file change alone", func(t *testing.T) {
		l := newBotLab(t)
		keyFile(l, l.base, "{}\n")
		keyFile(l, l.head, "{ }\n")
		l.mustPass(l.check(nil))
	})
	t.Run("a key file change with a bot approval", func(t *testing.T) {
		l := newBotLab(t)
		keyFile(l, l.base, "{}\n")
		keyFile(l, l.head, "{ }\n")
		l.both(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.mustFail(l.check(nil), "trust material may not carry a bot signature")
	})
	t.Run("a trust root change with a bot approval", func(t *testing.T) {
		l := newBotLab(t)
		writeFile(t, filepath.Join(l.base.Root, filepath.FromSlash(l.layout.TrustRootPath)), []byte("{}\n"))
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(l.layout.TrustRootPath)), []byte("{ }\n"))
		l.both(l.head, l.bot, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), botA))
		l.mustFail(l.check(nil), "trust material may not carry a bot signature")
	})
	t.Run("a key file change with an approval signed by a key only the head pins", func(t *testing.T) {
		l := newBotLab(t)
		keyFile(l, l.base, "{}\n")
		keyFile(l, l.head, "{ }\n")
		newKey := newApprovalKey(t)
		l.both(l.head, newKey, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), obOwner))
		l.mustFail(l.check(nil), "trust material may not carry a bot signature")
	})
	t.Run("a key file change with an owner approval is not a bot signature", func(t *testing.T) {
		l := newBotLab(t)
		keyFile(l, l.base, "{}\n")
		keyFile(l, l.head, "{ }\n")
		l.approve(l.head, l.owner, l.rec("cncf", "r-1", gateNow.Add(-time.Hour), obOwner))
		l.mustPass(l.check(nil))
	})
	t.Run("a key file change with an onboarding batch signed by a bot key", func(t *testing.T) {
		f := newOnboardingFixture(t)
		onbot := newApprovalKey(t)
		l := newBotLab(t)
		l.keys = tieredKeys(f.key, onbot, "2027-01-01T00:00:00Z")
		keyFile(l, l.base, "{}\n")
		keyFile(l, l.head, "{ }\n")
		batch := onbot.signOnboarding(t, f.botRecord(t))
		writeFile(t, filepath.Join(l.head.Root, filepath.FromSlash(l.layout.Onboarding.Dir), "batch-1.json"), batch)
		l.mustFail(l.check(nil), "trust material may not carry a bot signature")
		// the same batch without a trust change is not this check's concern
		l2 := newBotLab(t)
		l2.keys = l.keys
		writeFile(t, filepath.Join(l2.head.Root, filepath.FromSlash(l2.layout.Onboarding.Dir), "batch-1.json"), batch)
		l2.mustPass(l2.check(nil))
	})
	t.Run("a record change together with trust material is still refused", func(t *testing.T) {
		layout := DefaultLayout()
		r := &Report{ChangedPaths: []string{layout.ApprovalKeysPath}}
		r.recordsTrustCheck(&Classification{Changes: []*Change{{Section: sectionAttestations}}}, Options{Layout: layout})
		c, ok := check(r, "records-trust")
		if !ok || c.OK {
			t.Fatalf("records-trust: %+v", c)
		}
	})
	t.Run("the trust check parses with the gate's clock", func(t *testing.T) {
		owner, bot := newApprovalKey(t), newApprovalKey(t)
		_, head := trees(t)
		keys := tieredKeys(owner, bot, rfc(gateNow.Add(91*day)))
		pinKeys(t, keys, head)
		layout := DefaultLayout()
		raw, _ := os.ReadFile(filepath.Join(head.Root, filepath.FromSlash(layout.ApprovalKeysPath)))
		r := &Report{ChangedPaths: []string{layout.ApprovalKeysPath}}
		r.trustCheck(Options{Layout: layout, Head: head, Now: gateNow, Author: obOwner, Sender: obOwner, BotLogin: "some-bot", ApprovalKeysDigest: pinnedDigest(raw)})
		if c, ok := check(r, "trust-material"); !ok || c.OK {
			t.Fatalf("a bot key valid for 91 days passed the trust check: %+v", c)
		}
	})
}

// copyTree copies every file of src into dst.
func (l *botLab) copyTree(src, dst Tree) {
	l.t.Helper()
	err := filepath.WalkDir(src.Root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src.Root, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		writeFile(l.t, filepath.Join(dst.Root, rel), raw)
		return nil
	})
	if err != nil {
		l.t.Fatal(err)
	}
}

func mustRemove(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}
