// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
)

const approvalUsage = `usage: prufyx-maintainer approval <sign|verify|public-key|keys-digest> [options]
  sign        --pack cncf|community --rule ID --base-pack FILE --head-pack FILE
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE [--subject rule]
  sign        --rules-file FILE --pack cncf|community --base-pack FILE --head-pack FILE
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID --key-id sha256:...
              (--key FILE | --key-stdin) --output-dir DIR (many NEW or loosened rules, one record each;
              confirm once: type the line printed by --dry-run, or --expect-count N --expect-list-digest sha256:...)
  sign        --dry-run --rules-file FILE --pack ... --base-pack FILE --head-pack FILE
              --identity LOGIN --candidate-id ID --key-id sha256:...
              (prints the list and its digest; reads no key, writes nothing)
  sign        --subject lineAttestation --record ID (in place of --rule ID; the other options as above)
  sign        --subject pathPolicy --record ID (a NEW reviewed path policy, or the owner renewal of an existing path policy:
              only evidence.reviewedAt and evidence.validUntil later; the other options as for lineAttestation)
  sign        --subject repinBaseline --repository OWNER/REPO --head-baselines FILE [--base-baselines FILE]
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE
  verify      --approval FILE --pack cncf|community --rule ID --base-pack FILE --head-pack FILE
              --keys FILE --keys-digest sha256:... [--now RFC3339] [--subject rule]
  verify      --subject lineAttestation --record ID --base-root DIR (in place of --rule ID; the other
              options as above; --base-root is the base checkout, whose approvals are checked for
              single use and forward-only decisions)
  verify      --subject pathPolicy --record ID --base-root DIR (as for lineAttestation)
  sign        --subject registryDigest --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE (run a build of the base: its compiled
              fact registry is the base list)
  verify      --approval FILE --subject registryDigest --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... [--now RFC3339]
  sign        --subject servedAPIs --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE (introducing the servedAPIs member; run a
              build of the base, whose deriver identity the statement binds)
  verify      --approval FILE --subject servedAPIs --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... [--now RFC3339]
  sign        --subject distributions --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE (introducing the distributions member,
              every record of the head is bound)
  verify      --approval FILE --subject distributions --pack cncf --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... [--now RFC3339]
  verify      --approval FILE --subject repinBaseline --repository OWNER/REPO --head-baselines FILE
              [--base-baselines FILE] --base-root DIR --keys FILE --keys-digest sha256:... [--now RFC3339]
  sign        --subject onboardingUndo --record BATCH-ID --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... --identity LOGIN --candidate-id ID
              (--key FILE | --key-stdin) --output FILE (the owner's undo of one onboarding batch;
              --output ends in onboarding-undo/BATCH-ID.json)
  verify      --approval FILE --subject onboardingUndo --record BATCH-ID --base-root DIR --head-root DIR
              --keys FILE --keys-digest sha256:... [--now RFC3339]
  sign        --batch --base DIR --head DIR --batch-id b-YYYYMMDD-N --candidate-id ID
              --keys FILE --keys-digest sha256:... --identity LOGIN (--key FILE | --key-stdin)
              [--output FILE] [--summary-out FILE] [--valid-for DURATION (at most 72h)]
  verify      --batch FILE --base DIR --head DIR --keys FILE --keys-digest sha256:... [--now RFC3339]
  sign        --onboarding DRAFT --base DIR --head DIR --keys FILE --keys-digest sha256:...
              --identity LOGIN (--key FILE | --key-stdin) [--output FILE] [--summary-out FILE]
              [--valid-for DURATION (at most 72h)]
              bot only: --expected-key-id ID --admission-export FILE --admission-source github
              --admission-ready-fd FD (dedicated supervisor pipe; key bytes remain on stdin)
              --admission-git-dir DIR --admission-base SHA --admission-head SHA
              --admission-daily-commits FILE --admission-paused false --admission-observed-at UTC
  sign-supervised --base DIR --head DIR --keys-digest sha256:... --identity LOGIN --key-stdin
              --expected-key-id ID --admission-source github (Linux bot-only fixed descriptors 3..8)
              --admission-executable-sha256 HEX --admission-draft-sha256 HEX
              --admission-keys-sha256 HEX --admission-export-sha256 HEX --admission-daily-sha256 HEX
              (other admission Git, pause and observation flags as above; no input pathname overrides)
  verify      --onboarding FILE --base DIR --head DIR --keys FILE --keys-digest sha256:... [--now RFC3339]
              v2 also requires the admission Git/history/pause observation flags above
  verify      --onboarding-signature FILE --keys FILE --keys-digest sha256:... [--now RFC3339]
              signature, pinned key, identity tier and validity window only; prints one JSON line
              with the batch id and the signed artifact paths and digests (no tree is read)
  public-key  (--key FILE | --key-stdin)
  keys-digest --keys FILE`

// approvalEnv is what the approval commands take from the process; tests
// replace it.
type approvalEnv struct {
	stdin io.Reader
	now   func() time.Time
	// checkStdin accepts standard input as a key source or says why not.
	checkStdin func(io.Reader) error
	// confirm asks the owner on the terminal and returns the line typed
	// (batch signing); random is the source of the batch review nonce.
	confirm func(prompt string) (string, error)
	random  io.Reader
	// Tests can inject upstream bytes; production bot signing uses GitHub.
	onboardingSource Source
	supervised       *supervisedInputs
}

// checkKeyStdin accepts only a pipe. A terminal would echo a typed or
// pasted key, and a regular file redirected to standard input would skip
// the permission checks --key applies.
func checkKeyStdin(r io.Reader) error {
	f, ok := r.(*os.File)
	if !ok {
		return errors.New("--key-stdin reads a pipe; standard input is not one")
	}
	info, err := f.Stat()
	if err != nil {
		return errors.New("--key-stdin: standard input cannot be checked")
	}
	switch m := info.Mode(); {
	case m&os.ModeNamedPipe != 0:
		return nil
	case m&os.ModeCharDevice != 0 || term.IsTerminal(int(f.Fd())):
		return errors.New("--key-stdin reads a pipe, not a terminal or device (a typed or pasted key would be echoed); pipe the key in")
	case m.IsRegular():
		return errors.New("--key-stdin reads a pipe, not a file; give the file with --key FILE so its permissions are checked")
	default:
		return errors.New("--key-stdin reads a pipe; standard input is not one")
	}
}

// usageError is a refused command line: its message is printed, then the
// usage text as it is.
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// ApprovalMain runs "prufyx-maintainer approval". Exit codes: 0 done (for
// verify: the approval is accepted), 1 verify refused the approval, 2
// rejected input or a refused signing.
func ApprovalMain(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return approvalMain(args, approvalEnv{stdin: stdin, now: time.Now, checkStdin: checkKeyStdin, confirm: confirmOnTTY, random: rand.Reader}, DefaultLayout(), stdout, stderr)
}

func approvalMain(args []string, env approvalEnv, layout Layout, stdout, stderr io.Writer) int {
	if env.supervised == nil && len(args) > 0 && args[0] == "sign-supervised" {
		return supervisedApprovalMain(args, env, layout, stdout, stderr)
	}
	if len(args) == 0 {
		fmt.Fprintln(stderr, approvalUsage)
		return 2
	}
	var code int
	var err error
	switch args[0] {
	case "sign", "sign-supervised":
		if env.supervised != nil {
			code, err = cmdOnboardingSign(args[1:], env, layout, stdout)
		} else if hasBatchFlag(args[1:]) {
			code, err = cmdBatchSign(args[1:], env, layout, stdout)
		} else if hasFlag(args[1:], "onboarding") {
			code, err = cmdOnboardingSign(args[1:], env, layout, stdout)
		} else if hasFlag(args[1:], "rules-file") || hasFlag(args[1:], "dry-run") {
			code, err = cmdApprovalSignRules(args[1:], env, layout, stdout)
		} else {
			code, err = cmdApprovalSign(args[1:], env, layout, stdout)
		}
	case "verify":
		if hasBatchFlag(args[1:]) {
			code, err = cmdBatchVerify(args[1:], env, layout, stdout)
		} else if hasFlag(args[1:], "onboarding-signature") {
			code, err = cmdOnboardingSignatureVerify(args[1:], env, stdout)
		} else if hasFlag(args[1:], "onboarding") {
			code, err = cmdOnboardingVerify(args[1:], env, layout, stdout)
		} else {
			code, err = cmdApprovalVerify(args[1:], env, layout, stdout)
		}
	case "public-key":
		code, err = cmdApprovalPublicKey(args[1:], env, stdout)
	case "keys-digest":
		code, err = cmdApprovalKeysDigest(args[1:], stdout)
	case "help", "-h", "--help":
		fmt.Fprintln(stdout, approvalUsage)
		return 0
	default:
		fmt.Fprintln(stderr, approvalUsage)
		return 2
	}
	var usage usageError
	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
		fmt.Fprintln(stdout, approvalUsage)
		return 0
	case errors.As(err, &usage):
		fmt.Fprintf(stderr, "approval: %s\n%s\n", logSafe(usage.msg), approvalUsage)
	default:
		fmt.Fprintf(stderr, "approval: %s\n", logSafe(err.Error()))
	}
	if err != nil && code == 0 {
		code = 2
	}
	return code
}

func parseApprovalFlags(f *flag.FlagSet, args []string) error {
	seen := map[string]bool{}
	for _, a := range args {
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, "-") {
			name := strings.SplitN(strings.TrimLeft(a, "-"), "=", 2)[0]
			if seen[name] {
				return usageError{"option -" + name + " given twice"}
			}
			seen[name] = true
		}
	}
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return usageError{err.Error()}
	}
	if f.NArg() != 0 {
		return usageError{"unexpected argument " + f.Arg(0)}
	}
	return nil
}

// subjectFlags are the flags naming what an approval is for.
type subjectFlags struct {
	subject, pack, rule, record, basePack, headPack string
	keys, keysDigest                                string
	repository, baseBaselines, headBaselines        string
	// baseRoot and headRoot are the base and head checkouts of a
	// registryDigest subject (baseRoot is also verify's --base-root).
	baseRoot, headRoot string
	// candidateID is the pull request reference of a gatePaths subject.
	candidateID string
}

func (s *subjectFlags) register(f *flag.FlagSet) {
	f.StringVar(&s.subject, "subject", ApprovalSubjectRule, "what the approval is for: rule, lineAttestation, pathPolicy, repinBaseline, registryDigest, servedAPIs, distributions or onboardingUndo")
	f.StringVar(&s.headRoot, "head-root", "", "registryDigest, servedAPIs, distributions: the head checkout (the change as proposed)")
	f.StringVar(&s.record, "record", "", "lineAttestation, pathPolicy: the record ID (in place of --rule)")
	f.StringVar(&s.repository, "repository", "", "repinBaseline: the repository (owner/repo), spelled as its entry spells it")
	f.StringVar(&s.baseBaselines, "base-baselines", "", "repinBaseline: the baseline file as it is on the base branch (omit when the base has none)")
	f.StringVar(&s.headBaselines, "head-baselines", "", "repinBaseline: the baseline file as the change proposes it")
	f.StringVar(&s.pack, "pack", "", "pack name: cncf or community")
	f.StringVar(&s.rule, "rule", "", "rule id")
	f.StringVar(&s.basePack, "base-pack", "", "the pack file as it is on the base branch")
	f.StringVar(&s.headPack, "head-pack", "", "the pack file as the change proposes it")
	f.StringVar(&s.keys, "keys", "", "the web-approval key file as it is on the base branch")
	f.StringVar(&s.keysDigest, "keys-digest", "", "the pinned digest of the key file")
}

func (s *subjectFlags) loadBaseline() (ApprovalSubject, ApprovalKeys, error) {
	if s.repository == "" || s.headBaselines == "" || s.keys == "" || s.keysDigest == "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--repository, --head-baselines, --keys and --keys-digest are required"}
	}
	if s.pack != "" || s.rule != "" || s.record != "" || s.basePack != "" || s.headPack != "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--pack, --rule, --record, --base-pack and --head-pack belong to --subject rule, lineAttestation or pathPolicy"}
	}
	keysRaw, err := readBoundedFile(s.keys, maxApprovalBytes*4)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	keys, err := LoadApprovalKeys(keysRaw, s.keysDigest)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	var base []byte
	if s.baseBaselines != "" {
		if base, err = readBoundedFile(s.baseBaselines, maxBaselineFileBytes); err != nil {
			return ApprovalSubject{}, ApprovalKeys{}, err
		}
	}
	head, err := readBoundedFile(s.headBaselines, maxBaselineFileBytes)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	subject, err := BaselineApprovalSubject(base, head, s.repository)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	return subject, keys, nil
}

func (s *subjectFlags) load(layout Layout) (ApprovalSubject, ApprovalKeys, error) {
	if s.subject == ApprovalSubjectRepinBaseline {
		return s.loadBaseline()
	}
	if s.subject == ApprovalSubjectGatePaths {
		return s.loadGatePaths(layout)
	}
	if s.subject == ApprovalSubjectOnboardingUndo {
		return s.loadUndo(layout)
	}
	if memberSubject(s.subject) {
		return s.loadRegistry(layout)
	}
	if s.headRoot != "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--head-root belongs to --subject registryDigest, servedAPIs or distributions"}
	}
	switch {
	case s.subject == ApprovalSubjectRule && s.record != "":
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject rule takes --rule ID, not --record"}
	case s.subject == ApprovalSubjectLineAttestation && (s.record == "" || s.rule != ""):
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject lineAttestation takes --record ID, not --rule"}
	case s.subject == ApprovalSubjectPathPolicy && (s.record == "" || s.rule != ""):
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject pathPolicy takes --record ID, not --rule"}
	case s.subject != ApprovalSubjectRule && s.subject != ApprovalSubjectLineAttestation && s.subject != ApprovalSubjectPathPolicy:
		return ApprovalSubject{}, ApprovalKeys{}, fmt.Errorf("--subject %q is not supported (supported: rule, lineAttestation, pathPolicy, repinBaseline); --subject registryDigest takes --pack, --base-root and --head-root", s.subject)
	case s.repository != "" || s.baseBaselines != "" || s.headBaselines != "":
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--repository, --base-baselines and --head-baselines belong to --subject repinBaseline"}
	}
	if s.pack == "" || (s.rule == "" && s.record == "") || s.basePack == "" || s.headPack == "" || s.keys == "" || s.keysDigest == "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--pack, --rule (or --record), --base-pack, --head-pack, --keys and --keys-digest are required"}
	}
	var spec *PackSpec
	for i := range layout.Packs {
		if layout.Packs[i].Name == s.pack {
			spec = &layout.Packs[i]
		}
	}
	if spec == nil {
		return ApprovalSubject{}, ApprovalKeys{}, fmt.Errorf("unknown pack %q", s.pack)
	}
	keysRaw, err := readBoundedFile(s.keys, maxApprovalBytes*4)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	keys, err := LoadApprovalKeys(keysRaw, s.keysDigest)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	base, err := readBoundedFile(s.basePack, MaxFileBytes)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	head, err := readBoundedFile(s.headPack, MaxFileBytes)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	var subject ApprovalSubject
	if s.subject == ApprovalSubjectLineAttestation {
		subject, err = AttestationApprovalSubject(*spec, base, head, s.record)
	} else if s.subject == ApprovalSubjectPathPolicy {
		subject, err = PathPolicyApprovalSubject(*spec, base, head, s.record)
	} else {
		subject, err = RuleApprovalSubject(*spec, base, head, s.rule)
	}
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	return subject, keys, nil
}

// loadUndo reads the subject of the undo of an onboarding batch from the base
// and head checkouts exactly as the gate reads it.
func (s *subjectFlags) loadUndo(layout Layout) (ApprovalSubject, ApprovalKeys, error) {
	if s.record == "" || s.baseRoot == "" || s.headRoot == "" || s.keys == "" || s.keysDigest == "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--record (the batch id), --base-root, --head-root, --keys and --keys-digest are required"}
	}
	if s.pack != "" || s.rule != "" || s.basePack != "" || s.headPack != "" || s.repository != "" || s.baseBaselines != "" || s.headBaselines != "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject onboardingUndo takes --record, --base-root and --head-root only"}
	}
	keysRaw, err := readBoundedFile(s.keys, maxApprovalBytes*4)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	keys, err := LoadApprovalKeys(keysRaw, s.keysDigest)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	subject, err := OnboardingUndoApprovalSubject(layout, Tree{Root: s.baseRoot}, Tree{Root: s.headRoot}, s.record)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	return subject, keys, nil
}

// loadRegistry reads a registryDigest subject from the base and head
// checkouts exactly as the gate reads it. The base fact registry is the one
// compiled into this program, so it must be built from the base.
func (s *subjectFlags) loadRegistry(layout Layout) (ApprovalSubject, ApprovalKeys, error) {
	if s.pack == "" || s.baseRoot == "" || s.headRoot == "" || s.keys == "" || s.keysDigest == "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--pack, --base-root, --head-root, --keys and --keys-digest are required"}
	}
	if s.rule != "" || s.record != "" || s.basePack != "" || s.headPack != "" || s.repository != "" || s.baseBaselines != "" || s.headBaselines != "" {
		return ApprovalSubject{}, ApprovalKeys{}, usageError{"--subject registryDigest, servedAPIs and distributions take --pack, --base-root and --head-root only"}
	}
	var spec *PackSpec
	for i := range layout.Packs {
		if layout.Packs[i].Name == s.pack {
			spec = &layout.Packs[i]
		}
	}
	if spec == nil {
		return ApprovalSubject{}, ApprovalKeys{}, fmt.Errorf("unknown pack %q", s.pack)
	}
	if s.subject == ApprovalSubjectRegistry && !registrySpec(layout, s.pack) {
		return ApprovalSubject{}, ApprovalKeys{}, fmt.Errorf("the %s pack has no fact registry this gate reads", s.pack)
	}
	keysRaw, err := readBoundedFile(s.keys, maxApprovalBytes*4)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	keys, err := LoadApprovalKeys(keysRaw, s.keysDigest)
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	var subject ApprovalSubject
	switch s.subject {
	case ApprovalSubjectServed:
		subject, _, err = ServedApprovalSubject(*spec, Tree{Root: s.baseRoot}, Tree{Root: s.headRoot})
	case ApprovalSubjectDistributions:
		subject, _, err = DistributionsApprovalSubject(*spec, Tree{Root: s.baseRoot}, Tree{Root: s.headRoot})
	default:
		subject, _, err = RegistryApprovalSubject(*spec, Tree{Root: s.baseRoot}, Tree{Root: s.headRoot})
	}
	if err != nil {
		return ApprovalSubject{}, ApprovalKeys{}, err
	}
	return subject, keys, nil
}

// checkBaseRoot requires --base-root to be a base checkout the gate would
// read: it must hold the layout's pack file (the named pack for a line
// attestation, every pack for a baseline approval), and what it holds must
// equal the --base-pack / --base-baselines file given. A directory that is
// not such a checkout would otherwise make the base-approval check pass
// against nothing.
func (s *subjectFlags) checkBaseRoot(layout Layout, baseRoot string) error {
	base := Tree{Root: baseRoot}
	same := func(flagName, file, rel string, required bool) error {
		inRoot, err := base.ReadOptional(rel, MaxFileBytes)
		if err != nil {
			return fmt.Errorf("--base-root: %w", err)
		}
		if inRoot == nil && required {
			return fmt.Errorf("--base-root %s does not hold %s: it is not a base checkout", baseRoot, rel)
		}
		if file == "" {
			if inRoot != nil && !required {
				return fmt.Errorf("--base-root holds %s but no %s was given", rel, flagName)
			}
			return nil
		}
		given, err := readBoundedFile(file, MaxFileBytes)
		if err != nil {
			return err
		}
		if !bytes.Equal(given, inRoot) {
			return fmt.Errorf("%s differs from %s in --base-root", flagName, rel)
		}
		return nil
	}
	if s.subject == ApprovalSubjectLineAttestation || s.subject == ApprovalSubjectPathPolicy {
		for _, spec := range layout.Packs {
			if spec.Name == s.pack {
				return same("--base-pack", s.basePack, spec.Path, true)
			}
		}
		return fmt.Errorf("unknown pack %q", s.pack)
	}
	for _, spec := range layout.Packs {
		if !base.Exists(spec.Path) {
			return fmt.Errorf("--base-root %s does not hold %s: it is not a base checkout", baseRoot, spec.Path)
		}
	}
	return same("--base-baselines", s.baseBaselines, layout.BaselinesPath, false)
}

// keyFlags select where the private key comes from.
type keyFlags struct {
	file  string
	stdin bool
}

func (k *keyFlags) register(f *flag.FlagSet) {
	f.StringVar(&k.file, "key", "", "private key file (mode 0600 or stricter, owned by you)")
	f.BoolVar(&k.stdin, "key-stdin", false, "read the private key from standard input (a pipe only)")
}

// load reads and parses the private key. The caller wipes it; wiping is
// best effort (the PEM and PKCS #8 decoders and the signer keep their own
// copies until they are collected).
func (k keyFlags) load(env approvalEnv) (ed25519.PrivateKey, error) {
	if (k.file == "") == !k.stdin {
		return nil, usageError{"give exactly one of --key FILE and --key-stdin"}
	}
	var raw []byte
	var err error
	if k.stdin {
		if err := env.checkStdin(env.stdin); err != nil {
			return nil, err
		}
		raw, err = io.ReadAll(io.LimitReader(env.stdin, MaxApprovalKeyBytes+1))
		if err != nil {
			wipe(raw)
			return nil, errors.New("the key cannot be read from standard input")
		}
	} else {
		if raw, err = readApprovalKeyFile(k.file); err != nil {
			return nil, err
		}
	}
	defer wipe(raw)
	return ParseApprovalPrivateKey(raw)
}

func cmdApprovalSign(args []string, env approvalEnv, layout Layout, stdout io.Writer) (int, error) {
	var s subjectFlags
	var k keyFlags
	var identity, candidateID, output string
	f := flag.NewFlagSet("approval sign", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	s.register(f)
	k.register(f)
	f.StringVar(&identity, "identity", "", "the owner's login, as pinned in the key file")
	f.StringVar(&candidateID, "candidate-id", "", "a reference for the change, for example its pull request")
	f.StringVar(&output, "output", "", "new approval file to write")
	f.StringVar(&s.baseRoot, "base-root", "", "registryDigest, servedAPIs, distributions: the base checkout")
	if err := parseApprovalFlags(f, args); err != nil {
		return 2, err
	}
	if identity == "" || candidateID == "" || output == "" {
		return 2, usageError{"--identity, --candidate-id and --output are required"}
	}
	s.candidateID = candidateID
	if s.baseRoot != "" && !memberSubject(s.subject) {
		return 2, usageError{"--base-root belongs to --subject registryDigest, servedAPIs or distributions when signing"}
	}
	subject, keys, err := s.load(layout)
	if err != nil {
		return 2, err
	}
	if want := filepath.Join(subject.Pack, subject.RuleID+".json"); filepath.Join(filepath.Base(filepath.Dir(output)), filepath.Base(output)) != want {
		return 2, fmt.Errorf("--output must end in %s, the path under the approvals directory the gate reads", want)
	}
	if _, err := os.Lstat(output); err == nil {
		return 2, fmt.Errorf("%s already exists; remove the old approval first", output)
	}
	key, err := k.load(env)
	if err != nil {
		return 2, err
	}
	keyID := ApprovalKeyID(key.Public().(ed25519.PublicKey))
	raw, rec, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: candidateID, Identity: identity, Keys: keys, Key: key, Now: env.now()})
	wipe(key)
	if err != nil {
		return 2, err
	}
	if err := writeApprovalFile(output, raw); err != nil {
		return 2, err
	}
	var pinned ApprovalKey
	for _, pk := range keys.Keys {
		if pk.KeyID == keyID {
			pinned = pk
		}
	}
	fmt.Fprintf(stdout, "approval written: %s\n", logSafe(output))
	printApproval(stdout, rec, pinned)
	return 0, nil
}

func printApproval(w io.Writer, rec ApprovalRecord, key ApprovalKey) {
	switch rec.Subject {
	case ApprovalSubjectRepinBaseline:
		fmt.Fprintf(w, "  subject    repinBaseline %s\n", rec.Scope)
	case ApprovalSubjectLineAttestation:
		fmt.Fprintf(w, "  subject    line attestation %s/%s (%s)\n", rec.Pack, rec.RuleID, rec.Scope)
	case ApprovalSubjectPathPolicy:
		what := "new path policy"
		if rec.BaseDigest != ApprovalBaseAbsent {
			what = "path policy renewal"
		}
		fmt.Fprintf(w, "  subject    %s %s/%s (%s)\n", what, rec.Pack, rec.RuleID, rec.Scope)
	case ApprovalSubjectRegistry:
		fmt.Fprintf(w, "  subject    fact registry addition %s/%s\n", rec.Pack, rec.RuleID)
	case ApprovalSubjectServed:
		fmt.Fprintf(w, "  subject    served-API lists introduction %s/%s\n", rec.Pack, rec.RuleID)
	case ApprovalSubjectDistributions:
		fmt.Fprintf(w, "  subject    distribution records introduction %s/%s\n", rec.Pack, rec.RuleID)
	case ApprovalSubjectOnboardingUndo:
		fmt.Fprintf(w, "  subject    undo of onboarding batch %s\n", rec.RuleID)
	default:
		fmt.Fprintf(w, "  subject    rule %s/%s\n", rec.Pack, rec.RuleID)
	}
	fmt.Fprintf(w, "  base       %s\n", rec.BaseDigest)
	fmt.Fprintf(w, "  candidate  %s\n", rec.CandidateDigest)
	fmt.Fprintf(w, "  identity   %s (candidate %s)\n", rec.Identity, rec.CandidateID)
	fmt.Fprintf(w, "  key        %s\n", key.KeyID)
	fmt.Fprintf(w, "  decided    %s, accepted until %s\n", rec.DecidedAt, ApprovalUsableUntil(rec, key))
}

func cmdApprovalVerify(args []string, env approvalEnv, layout Layout, stdout io.Writer) (int, error) {
	var s subjectFlags
	var approval, now string
	f := flag.NewFlagSet("approval verify", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	s.register(f)
	f.StringVar(&s.baseRoot, "base-root", "", "lineAttestation, pathPolicy, repinBaseline, registryDigest, servedAPIs, distributions: the base checkout, whose approvals the gate checks for single use and forward-only decisions")
	f.StringVar(&s.candidateID, "candidate-id", "", "gatePaths: the pull request reference, pr-<number>")
	f.StringVar(&approval, "approval", "", "the approval file")
	f.StringVar(&now, "now", "", "the clock, RFC 3339 UTC (default: now)")
	if err := parseApprovalFlags(f, args); err != nil {
		return 2, err
	}
	if approval == "" {
		return 2, usageError{"--approval is required"}
	}
	at := env.now()
	if now != "" {
		var err error
		if at, err = time.Parse(time.RFC3339, now); err != nil || !strings.HasSuffix(now, "Z") {
			return 2, errors.New("--now must be RFC 3339 UTC")
		}
	}
	baseRoot := s.baseRoot
	checksBase := s.subject == ApprovalSubjectLineAttestation || s.subject == ApprovalSubjectPathPolicy || s.subject == ApprovalSubjectRepinBaseline || memberSubject(s.subject)
	switch {
	case checksBase && baseRoot == "":
		return 2, usageError{"--base-root is required: the gate refuses an approval the base already holds or has superseded, and verify must say so before it says OK"}
	case !checksBase && baseRoot != "":
		return 2, usageError{"--base-root belongs to --subject lineAttestation, pathPolicy, repinBaseline, registryDigest, servedAPIs or distributions"}
	}
	subject, keys, err := s.load(layout)
	if err != nil {
		return 2, err
	}
	raw, err := readBoundedFile(approval, maxApprovalBytes+1)
	if err != nil {
		return 2, err
	}
	if err := VerifyApprovalSubject(raw, keys, subject, at); err != nil {
		fmt.Fprintf(stdout, "approval REFUSED: %s\n", logSafe(err.Error()))
		return 1, nil
	}
	if checksBase {
		// A registryDigest, servedAPIs or distributions subject was read from --base-root itself.
		if !memberSubject(s.subject) {
			if err := s.checkBaseRoot(layout, baseRoot); err != nil {
				return 2, err
			}
		}
		used, err := (&baseApprovals{opts: Options{Base: Tree{Root: baseRoot}, Layout: layout}}).refuse(raw)
		if err != nil {
			fmt.Fprintf(stdout, "approval REFUSED: %s\n", logSafe(err.Error()))
			return 1, nil
		}
		if used != "" {
			fmt.Fprintf(stdout, "approval REFUSED: %s\n", logSafe(used))
			return 1, nil
		}
	}
	var accepted ApprovalEnvelope
	if err := strictDecode([]byte(strings.TrimSuffix(string(raw), "\n")), &accepted); err != nil {
		return 2, err
	}
	var key ApprovalKey
	for _, pk := range keys.Keys {
		if pk.KeyID == accepted.KeyID {
			key = pk
		}
	}
	fmt.Fprintf(stdout, "approval OK: %s\n", logSafe(approval))
	printApproval(stdout, accepted.Record, key)
	return 0, nil
}

func cmdApprovalPublicKey(args []string, env approvalEnv, stdout io.Writer) (int, error) {
	var k keyFlags
	f := flag.NewFlagSet("approval public-key", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	k.register(f)
	if err := parseApprovalFlags(f, args); err != nil {
		return 2, err
	}
	key, err := k.load(env)
	if err != nil {
		return 2, err
	}
	pub := key.Public().(ed25519.PublicKey)
	wipe(key)
	out, err := json.Marshal(struct {
		KeyID     string `json:"keyId"`
		PublicKey string `json:"publicKey"`
	}{ApprovalKeyID(pub), hex.EncodeToString(pub)})
	if err != nil {
		return 2, err
	}
	fmt.Fprintln(stdout, string(out))
	return 0, nil
}

func cmdApprovalKeysDigest(args []string, stdout io.Writer) (int, error) {
	var keys string
	f := flag.NewFlagSet("approval keys-digest", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&keys, "keys", "", "the web-approval key file")
	if err := parseApprovalFlags(f, args); err != nil {
		return 2, err
	}
	if keys == "" {
		return 2, usageError{"--keys is required"}
	}
	raw, err := readBoundedFile(keys, maxApprovalBytes*4)
	if err != nil {
		return 2, err
	}
	if _, err := ParseApprovalKeys(raw); err != nil {
		return 2, err
	}
	fmt.Fprintln(stdout, ApprovalKeysDigest(raw))
	return 0, nil
}

// memberSubject reports whether an approval subject is one of the pack
// members the gate introduces or changes as a whole: it is read from a base
// and a head checkout, never from one record.
func memberSubject(subject string) bool {
	return subject == ApprovalSubjectRegistry || subject == ApprovalSubjectServed || subject == ApprovalSubjectDistributions || subject == ApprovalSubjectGatePaths || subject == ApprovalSubjectOnboardingUndo
}
