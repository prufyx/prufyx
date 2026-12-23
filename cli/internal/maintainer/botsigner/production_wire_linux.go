// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

import (
	"crypto/ed25519"
	"os"
	"runtime/debug"
	"sync"
	"time"
)

// callState is what one call holds on the host, shared by the work, by the stop
// at the call limit and by the cleanup.
type callState struct {
	mu       sync.Mutex
	stopped  bool
	unlock   func() // set while this call holds the lock
	returned bool   // the work under the lock has ended
	spool    func() // removes the spool
}

// tryLock takes the lock for the work. The function it returns marks the end of
// the work; the lock itself is held until the cleanup.
func (c *callState) tryLock(e Env, path string) (func(), bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return nil, true
	}
	release, busy, err := acquireLock(e, path)
	switch {
	case busy:
		return nil, false
	case err != nil:
		return nil, true
	}
	c.unlock = release
	return func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.returned = true
	}, true
}

// start runs f unless the call was stopped. A stop waits for a running start,
// so the sweep that follows it sees what f started.
func (c *callState) start(f func() error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.stopped {
		return errProd
	}
	return f()
}

func (c *callState) spawner(spawn func(ChildSpec) (ChildProc, error)) func(ChildSpec) (ChildProc, error) {
	return func(spec ChildSpec) (child ChildProc, err error) {
		err = c.start(func() (serr error) {
			child, serr = spawn(spec)
			return serr
		})
		return child, err
	}
}

func (c *callState) spoolMaker(mk func() (string, func(), error)) func() (string, func(), error) {
	return func() (dir string, remove func(), err error) {
		err = c.start(func() (serr error) {
			if dir, remove, serr = mk(); serr == nil {
				c.spool = remove
			}
			return serr
		})
		return dir, remove, err
	}
}

func (c *callState) keyLoader(load func(string) (ed25519.PrivateKey, string, error)) func(string) (ed25519.PrivateKey, string, error) {
	return func(dir string) (key ed25519.PrivateKey, keyID string, err error) {
		err = c.start(func() (serr error) {
			key, keyID, serr = load(dir)
			return serr
		})
		return key, keyID, err
	}
}

// stop ends the starting of anything new and, for the holder of the lock, kills
// the processes of the dropped uid.
func (c *callState) stop(sweep func() error) {
	c.mu.Lock()
	c.stopped = true
	held := c.unlock != nil
	c.mu.Unlock()
	if held {
		_ = sweep() // the cleanup sweeps once more
	}
}

// cleanup sweeps and removes what the call made. Only the holder of the lock
// sweeps: without it, the processes of the dropped uid belong to the call that
// holds it. Work that has not ended keeps the lock until the process exits.
func (c *callState) cleanup(sweep, closeStore func() error) {
	c.mu.Lock()
	unlock, returned, spool := c.unlock, c.returned, c.spool
	c.mu.Unlock()
	if unlock != nil {
		_ = sweep()
	}
	_ = closeStore()
	if spool != nil {
		spool()
	}
	if unlock != nil && returned {
		unlock()
	}
}

// The process list, the kill step and the kill of the sweep, and the change of
// the owner of a spool; tests replace them.
var (
	sweepProc    = "/proc"
	sweepKill    = killPID
	sweepKillAll = (*uidKiller).run
	spoolChown   = os.Chown
)

// makeProduction wires one call on a real host: the files the command line
// names, this executable as the image, git under the dropped uid, and the
// cleanup that stops its processes and releases the lock.
func makeProduction(env Env) func(OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
	return func(f OnboardingFlags) (OnboardingConfig, OnboardingDeps, func(), error) {
		cfg := OnboardingConfig{
			OnboardingKeyDir: f.OnboardingKeyDir, ApprovalKeyDir: f.ApprovalKeyDir, GatePathsKeyDir: f.GatePathsKeyDir,
			PauseKindsFile: f.PauseKindsFile, AuditLog: f.AuditLog, Identity: f.Identity,
		}
		none := func() (OnboardingConfig, OnboardingDeps, func(), error) {
			return OnboardingConfig{}, OnboardingDeps{}, nil, errProd
		}
		var err error
		if cfg.KeysPin, err = env.readKeysPin(f.KeysPinFile); err != nil {
			return none()
		}
		token, err := env.readToken(f.TokenFile)
		if err != nil || env.checkSpoolRoot(f.SpoolRoot) != nil || int(f.Uid) == os.Getuid() {
			return none()
		}
		image, err := readImageFrom("/proc/self/exe", maxImageBytes)
		if err != nil {
			return none()
		}
		bi, ok := debug.ReadBuildInfo()
		git := NewGitRefSource(GitRefConfig{
			URL: RepositoryURL, Git: gitProgram, SpoolRoot: f.SpoolRoot, KeysPath: approvalKeysPath, OnboardingDir: onboardingBatchDir,
			DropUID: true, Uid: f.Uid, Gid: f.Gid,
		})
		killer := &uidKiller{Image: image, Uid: f.Uid, Gid: f.Gid, Timeout: killLimit}
		sweep := procSweeper{Proc: sweepProc, Uid: f.Uid, Kill: sweepKill, Rounds: 20, Wait: 100 * time.Millisecond,
			KillAll: func() error { return sweepKillAll(killer) }}
		exporter := treeExporter{Image: image, DropUID: true, Uid: f.Uid, Gid: f.Gid, Timeout: exportLimit}
		call := &callState{}
		deps := OnboardingDeps{
			Git: git,
			Sup: &SupervisorImpl{
				Spawn: call.spawner(SpawnPTY), Now: time.Now, Pause: env.pauseReader(cfg), Sweep: sweep.Sweep,
				NewSpool: call.spoolMaker(newSpoolMaker(env, f.SpoolRoot, f.Uid, f.Gid, spoolChown)), ExportTrees: exporter.Export,
				CheckEntry: env.entryChecker(cfg), LoadKey: call.keyLoader(env.keyLoader(cfg)), Harden: Harden,
				Executable: "/proc/self/exe", Image: image, Token: token,
				DropUID: true, Uid: f.Uid, Gid: f.Gid, CallDeadline: time.Now().Add(WholeCallLimit),
			},
			Sweep: sweep.Sweep,
			Build: buildInfoFrom(bi, ok, image),
			// The lock is held until the cleanup, after the output is written.
			TryLock: func() (func(), bool) { return call.tryLock(env, f.LockFile) },
			Stop:    func() { call.stop(sweep.Sweep) },
		}
		return cfg, deps, func() { call.cleanup(sweep.Sweep, git.Close) }, nil
	}
}
