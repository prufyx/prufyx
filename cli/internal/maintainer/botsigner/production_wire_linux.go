// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package botsigner

import (
	"os"
	"runtime/debug"
	"time"
)

// The process list and the kill of the sweep; tests replace them.
var (
	sweepProc = "/proc"
	sweepKill = killPID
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
		sweep := procSweeper{Proc: sweepProc, Uid: f.Uid, Kill: sweepKill,Rounds: 20, Wait: 100 * time.Millisecond}
		exporter := treeExporter{Image: image, DropUID: true, Uid: f.Uid, Gid: f.Gid, Timeout: exportLimit}
		var unlock func()
		deps := OnboardingDeps{
			Git: git,
			Sup: &SupervisorImpl{
				Spawn: SpawnPTY, Now: time.Now, Pause: env.pauseReader(cfg), Sweep: sweep.Sweep,
				NewSpool: newSpoolMaker(env, f.SpoolRoot, f.Uid, f.Gid, os.Chown), ExportTrees: exporter.Export,
				CheckEntry: env.entryChecker(cfg), LoadKey: env.keyLoader(cfg),
				Executable: "/proc/self/exe", Image: image, Token: token,
				DropUID: true, Uid: f.Uid, Gid: f.Gid, CallDeadline: time.Now().Add(WholeCallLimit),
			},
			Build: buildInfoFrom(bi, ok, image),
			// The lock is held until the cleanup, after the output is written.
			TryLock: func() (func(), bool) {
				release, busy, err := acquireLock(env, f.LockFile)
				switch {
				case busy:
					return nil, false
				case err != nil:
					return nil, true
				}
				unlock = release
				return func() {}, true
			},
		}
		cleanup := func() {
			// Only the holder of the lock sweeps: without it, the processes of
			// the dropped uid belong to the call that holds it.
			if unlock != nil {
				_ = sweep.Sweep()
			}
			_ = git.Close()
			if unlock != nil {
				unlock()
			}
		}
		return cfg, deps, cleanup, nil
	}
}
