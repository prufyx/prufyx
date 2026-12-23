// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The command line of the kind "onboarding": flags, the request cap, exactly
// one stderr line, the stdout write, the call limit, and the small readers of
// root-owned values the production wiring uses.

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// WholeCallLimit bounds one call of the kind, from the start of the command.
const WholeCallLimit = 600 * time.Second

// stopWait is the longest the command waits, after the call limit, for the work
// to end; stopRound is how often it stops it again. The limit and the wait
// stay below the caller's own 660 s.
const (
	stopWait  = 30 * time.Second
	stopRound = 200 * time.Millisecond
)

// endWork stops what the work runs until the work has returned or the wait is
// over. A process started just before a stop is caught by a later round.
func endWork(stop func(), done <-chan OnboardingResult, wait time.Duration) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	round := time.NewTicker(stopRound)
	defer round.Stop()
	for {
		if stop != nil {
			stop()
		}
		select {
		case <-done:
			return
		case <-deadline.C:
			return
		case <-round.C:
		}
	}
}

// OnboardingFlags is the whole command line of the kind. Nothing else is read
// from the caller but the request on standard input.
type OnboardingFlags struct {
	OnboardingKeyDir, ApprovalKeyDir, GatePathsKeyDir string
	PauseKindsFile, AuditLog, LockFile, SpoolRoot     string
	KeysPinFile, TokenFile, Identity                  string
	Uid, Gid                                          uint32
}

// OnboardingRuntime is what the command needs of the host. Make builds the
// configuration, the seams and a cleanup that stops the dropped uid's
// processes, removes the stores and releases the lock; the cleanup runs once,
// after the output is written.
type OnboardingRuntime struct {
	Env   Env
	Make  func(OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error)
	Limit time.Duration // zero: WholeCallLimit
}

var errFlags = errors.New("command line")

// parseOnboardingFlags takes exactly the thirteen flags once each; every path
// is absolute and clean and no two are the same.
func parseOnboardingFlags(args []string) (OnboardingFlags, error) {
	var f OnboardingFlags
	fs := flag.NewFlagSet("onboarding", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	seen := map[string]bool{}
	var request, uid, gid string
	for name, dst := range map[string]*string{
		"onboarding-key-dir": &f.OnboardingKeyDir, "approval-key-dir": &f.ApprovalKeyDir, "gatepaths-key-dir": &f.GatePathsKeyDir,
		"pause-kinds-file": &f.PauseKindsFile, "audit-log": &f.AuditLog, "lock-file": &f.LockFile, "spool-root": &f.SpoolRoot,
		"keys-pin-file": &f.KeysPinFile, "token-file": &f.TokenFile, "identity": &f.Identity, "uid": &uid, "gid": &gid, "request": &request,
	} {
		fs.Func(name, "", func(v string) error {
			if seen[name] {
				return errFlags
			}
			seen[name], *dst = true, v
			return nil
		})
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 || len(seen) != 13 || request != "-" {
		return f, errFlags
	}
	paths := []string{f.OnboardingKeyDir, f.ApprovalKeyDir, f.GatePathsKeyDir, f.PauseKindsFile, f.AuditLog, f.LockFile, f.SpoolRoot, f.KeysPinFile, f.TokenFile}
	for i, p := range paths {
		if !filepath.IsAbs(p) || filepath.Clean(p) != p || contains(paths[:i], p) {
			return f, errFlags
		}
	}
	u, uerr := strconv.ParseUint(uid, 10, 32)
	g, gerr := strconv.ParseUint(gid, 10, 32)
	if uerr != nil || gerr != nil || u == 0 || g == 0 || !loginRE.MatchString(f.Identity) {
		return f, errFlags
	}
	f.Uid, f.Gid = uint32(u), uint32(g)
	return f, nil
}

// OnboardingMain is the command of the kind. Standard output holds the batch
// file and nothing else; every other outcome is exactly one closed line on
// standard error and its exit code. A panic is exit 13 without a trace.
func OnboardingMain(args []string, stdin io.Reader, stdout, stderr io.Writer, rt OnboardingRuntime) (code int) {
	// A closed standard output must be a failed write, with its line, its code
	// and the cleanup, not the end of the process by SIGPIPE. Notify, unlike
	// Ignore, is not passed on to the programs started from here.
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	// An end asked for by signal is handled like the call limit: stop, wait,
	// clean up, one line, 13. These are released after the cleanup.
	ended := make(chan os.Signal, 1)
	signal.Notify(ended, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP, syscall.SIGQUIT)
	defer signal.Stop(ended)

	printed := false
	emit := func(r OnboardingResult) int {
		if !printed {
			printed = true
			fmt.Fprintln(stderr, r.Line)
		}
		return r.Code
	}
	var mu sync.Mutex
	var cleanup, stop func()
	cleaned, expired := false, false
	runCleanup := func() {
		mu.Lock()
		defer mu.Unlock()
		if !cleaned && cleanup != nil {
			cleaned = true
			cleanup()
		}
	}
	defer func() {
		if recover() != nil {
			code = emit(fail(ExitInternal, LineInternal))
		}
	}()
	defer runCleanup()

	work := func() (res OnboardingResult) {
		defer func() {
			if recover() != nil {
				res = fail(ExitInternal, LineInternal)
			}
		}()
		flags, err := parseOnboardingFlags(args)
		if err != nil || rt.Make == nil {
			return fail(ExitInternal, LineInternal)
		}
		cfg, deps, clean, err := rt.Make(flags)
		mu.Lock()
		cleanup, stop = clean, deps.Stop
		late := expired
		mu.Unlock()
		if err != nil {
			return fail(ExitInternal, LineInternal)
		}
		// The limit passed during the setup: nothing could be stopped then.
		if late {
			return fail(ExitInternal, LineTimeout)
		}
		raw, err := io.ReadAll(io.LimitReader(stdin, MaxOnboardingRequestBytes+1))
		if err != nil || len(raw) > MaxOnboardingRequestBytes {
			return policy(LineRequest)
		}
		return rt.Env.SignOnboarding(cfg, deps, raw)
	}
	limit := rt.Limit
	if limit <= 0 {
		limit = WholeCallLimit
	}
	done := make(chan OnboardingResult, 1)
	go func() { done <- work() }()
	halted := func() {
		mu.Lock()
		expired = true
		halt := stop
		mu.Unlock()
		// The cleanup comes after the work has ended, so that the lock is not
		// given up while the work still starts or runs processes.
		endWork(halt, done, min(limit, stopWait))
		runCleanup()
	}
	var res OnboardingResult
	select {
	case res = <-done:
	case <-time.After(limit):
		halted()
		res = fail(ExitInternal, LineTimeout)
	case <-ended:
		halted()
		res = fail(ExitInternal, LineInternal)
	}
	if res.Code == ExitSigned {
		// A write that nobody reads must not keep a signal from ending the call.
		wrote := make(chan bool, 1)
		go func(out []byte) {
			ok := false
			defer func() {
				_ = recover()
				wrote <- ok
			}()
			n, err := stdout.Write(out)
			ok = err == nil && n == len(out) && len(out) != 0
		}(res.Out)
		select {
		case ok := <-wrote:
			if !ok {
				res = fail(ExitInternal, LineInternal)
			}
		case <-ended:
			res = fail(ExitInternal, LineInternal)
		}
	}
	if res.Code != ExitSigned {
		return emit(res)
	}
	return ExitSigned
}

// geteuid is a seam of the export command.
var geteuid = os.Geteuid

// ExportTreeMain writes the tree of one commit with the gate's own export. It
// runs as the dropped uid, never as root, because the object store belongs to
// that uid and was made by git under it. The one error line holds no input.
func ExportTreeMain(args []string, stderr io.Writer) int {
	refuse := func() int {
		fmt.Fprintln(stderr, "export-tree: refused")
		return 1
	}
	if len(args) != 3 || geteuid() == 0 || !filepath.IsAbs(args[0]) || filepath.Clean(args[0]) != args[0] ||
		!filepath.IsAbs(args[2]) || filepath.Clean(args[2]) != args[2] {
		return refuse()
	}
	if knowledgegate.Export(context.Background(), knowledgegate.ExportOptions{GitDir: args[0], Commit: args[1], Out: args[2]}) != nil {
		return refuse()
	}
	return 0
}

// entryChecker reads the public entry of the configured key directory and
// nothing private: the entry must be the configured identity's, unexpired,
// registered for this kind only, and carry the given key id.
func (e Env) entryChecker(cfg OnboardingConfig) func(dir, keyID string) error {
	return func(dir, keyID string) error {
		if dir == "" || dir != cfg.OnboardingKeyDir {
			return errBadReq
		}
		_, pe, err := e.readEntry(dir)
		raw, herr := hex.DecodeString(pe.PublicKey)
		if err != nil || herr != nil || len(raw) != ed25519.PublicKeySize || pe.KeyID != keyID || pe.Identity != cfg.Identity ||
			e.entryProblem(pe, ed25519.PublicKey(raw), []string{kindOnboarding}, kindOnboarding, knowledgegate.ApprovalTierOnboardingBot) != "" {
			return errBadReq
		}
		return nil
	}
}

// publicEntry is the entry of the configured key directory, checked like
// entryChecker does, beside a key file that is a root-owned plain 0600 file.
// The key file is not opened.
func (e Env) publicEntry(cfg OnboardingConfig) (pubEntry, error) {
	name, pe, err := e.readEntry(cfg.OnboardingKeyDir)
	if err != nil {
		return pubEntry{}, errBadReq
	}
	fi, err := os.Lstat(filepath.Join(cfg.OnboardingKeyDir, name))
	if err != nil || !fi.Mode().IsRegular() || fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		return pubEntry{}, errBadReq
	}
	if uid, ok := e.OwnerOf(fi); !ok || uid != rootUID {
		return pubEntry{}, errBadReq
	}
	if e.entryChecker(cfg)(cfg.OnboardingKeyDir, pe.KeyID) != nil {
		return pubEntry{}, errBadReq
	}
	return pe, nil
}

// keyLoader opens the onboarding key of the configured directory. The caller
// wipes the key.
func (e Env) keyLoader(cfg OnboardingConfig) func(dir string) (ed25519.PrivateKey, string, error) {
	return func(dir string) (ed25519.PrivateKey, string, error) {
		if dir == "" || dir != cfg.OnboardingKeyDir {
			return nil, "", errBadReq
		}
		key, pe, err := e.loadKey(dir, []string{kindOnboarding}, kindOnboarding, knowledgegate.ApprovalTierOnboardingBot)
		if err != nil || pe.Identity != cfg.Identity {
			wipe(key)
			return nil, "", errBadReq
		}
		return key, pe.KeyID, nil
	}
}

// pauseReader reads the pause list afresh on every call.
func (e Env) pauseReader(cfg OnboardingConfig) func() (bool, error) {
	return func() (bool, error) { return e.paused(cfg.PauseKindsFile, kindOnboarding) }
}

// readKeysPin reads the root-owned pin of the approval key file: one digest.
func (e Env) readKeysPin(path string) (string, error) {
	if err := e.checkAncestors(path, "keys pin"); err != nil {
		return "", err
	}
	raw, err := e.rootFile(path, "keys pin", 128, false)
	if err != nil {
		return "", err
	}
	pin := strings.TrimSuffix(string(raw), "\n")
	if !sha256RE.MatchString(pin) {
		return "", refuse("keys pin: not one digest")
	}
	return pin, nil
}

// readToken reads the read-only token of the child from a root 0600 file.
func (e Env) readToken(path string) (string, error) {
	if err := e.checkAncestors(path, "token"); err != nil {
		return "", err
	}
	raw, err := e.rootFile(path, "token", 1<<10, true)
	if err != nil {
		return "", err
	}
	defer wipe(raw)
	tok := strings.TrimSuffix(string(raw), "\n")
	if tok == "" {
		return "", refuse("token: empty")
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] < 0x21 || tok[i] > 0x7e {
			return "", refuse("token: not plain text")
		}
	}
	return tok, nil
}

// ProductionRuntime is the command on a real host.
func ProductionRuntime(env Env) OnboardingRuntime {
	return OnboardingRuntime{Env: env, Make: makeProduction(env)}
}
