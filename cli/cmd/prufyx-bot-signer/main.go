// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-bot-signer signs an admitted batch of new projects with the
// onboarding bot key, which it reads from a pipe on standard input after every
// check has passed (package botsigner).
//
//	prufyx-bot-signer sign --batch ID --checkout DIR --frame-dir DIR --frame-digest sha256:HEX --out FILE
//
// Environment: GITHUB_REF, GITHUB_SHA, GITHUB_TOKEN, and the repository
// variables KNOWLEDGE_BOT_SIGNER_PAUSED, KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS and
// WEB_APPROVAL_KEYS_DIGEST. Exit 0: signed; 1: refused; 2: not started.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
)

const usage = "usage: prufyx-bot-signer sign --batch ID --checkout DIR --frame-dir DIR --frame-digest DIGEST --out FILE"

type options struct {
	mode                    string
	in                      botsigner.Inputs
	token                   string
	checkout, frameDir, out string
	objects, daily          string
	observed                time.Time
}

func parse(args []string, getenv func(string) string) (options, error) {
	var o options
	if len(args) == 0 || args[0] != "sign" {
		return o, errors.New(usage)
	}
	f := flag.NewFlagSet("sign", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.in.Batch, "batch", "", "")
	f.StringVar(&o.checkout, "checkout", "", "")
	f.StringVar(&o.frameDir, "frame-dir", "", "")
	f.StringVar(&o.in.FrameDigest, "frame-digest", "", "")
	f.StringVar(&o.out, "out", "", "")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || o.in.Batch == "" || o.checkout == "" || o.frameDir == "" ||
		o.in.FrameDigest == "" || o.out == "" {
		return options{}, errors.New(usage)
	}
	if o.token = getenv("GITHUB_TOKEN"); o.token == "" {
		return options{}, errors.New("GITHUB_TOKEN is not set")
	}
	o.in.Ref, o.in.SHA = getenv("GITHUB_REF"), getenv("GITHUB_SHA")
	o.in.Paused = getenv("KNOWLEDGE_BOT_SIGNER_PAUSED")
	o.in.PausedKinds = getenv("KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS")
	o.in.KeysDigest = getenv("WEB_APPROVAL_KEYS_DIGEST")
	o.in.BuildRevision, o.in.BuildModified = buildStamp()
	return o, nil
}

// buildStamp is the commit the binary was built from. Without a stamp the
// revision is empty and nothing is signed.
func buildStamp() (revision string, modified bool) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "", true
	}
	modified = true
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			revision = s.Value
		case "vcs.modified":
			modified = s.Value != "false"
		}
	}
	return revision, modified
}

func run(args []string, getenv func(string) string, stdin *os.File, stdout, stderr io.Writer) int {
	o, err := parse(args, getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	// The key comes through a pipe only: never a file or a terminal.
	if info, err := stdin.Stat(); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		fmt.Fprintln(stderr, "standard input must be a pipe")
		return 2
	}
	job := &botsigner.Job{
		In:       o.in,
		API:      botsigner.NewGitHub(o.token),
		Checkout: botsigner.DirCheckout(o.checkout),
		Frame:    func() ([]byte, error) { return botsigner.ReadFrameDir(o.frameDir) },
		Now:      time.Now,
		Key:      stdin,
	}
	batch, err := job.Sign()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := write(o.out, batch); err != nil {
		fmt.Fprintln(stderr, "failed: the batch file cannot be created")
		return 1
	}
	fmt.Fprintf(stdout, "signed %s\n", o.in.Batch)
	return 0
}

// write creates the batch file; an existing one is never replaced.
func write(path string, batch []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := file.Write(batch)
	return errors.Join(werr, file.Close())
}

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)) }
