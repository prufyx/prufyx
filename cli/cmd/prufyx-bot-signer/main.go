// SPDX-License-Identifier: AGPL-3.0-only

// Command prufyx-bot-signer admits a batch of new projects without a key, and
// signs an admitted one with the onboarding bot key, which it reads from a
// pipe on standard input after every check has passed (package botsigner).
//
//	prufyx-bot-signer admit --batch ID --checkout DIR --objects GITDIR --daily-commits FILE --observed-at TIME --out FILE
//	prufyx-bot-signer sign --batch ID --checkout DIR --frame-dir DIR --frame-digest sha256:HEX --out FILE
//
// admit prints the digest of the frame it wrote, alone on standard output.
// Environment: GITHUB_REF, GITHUB_SHA, GITHUB_TOKEN, and the repository
// variables KNOWLEDGE_BOT_SIGNER_PAUSED, KNOWLEDGE_BOT_SIGNER_PAUSED_KINDS and
// WEB_APPROVAL_KEYS_DIGEST. Exit 0: done; 1: refused; 2: not started.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/botsigner"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

const usage = "usage: prufyx-bot-signer admit --batch ID --checkout DIR --objects GITDIR --daily-commits FILE --observed-at TIME --out FILE\n" +
	"       prufyx-bot-signer sign --batch ID --checkout DIR --frame-dir DIR --frame-digest DIGEST --out FILE"

const timeLayout = "2006-01-02T15:04:05Z"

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
	if len(args) == 0 || (args[0] != "admit" && args[0] != "sign") {
		return o, errors.New(usage)
	}
	o.mode = args[0]
	f := flag.NewFlagSet(o.mode, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	var observed string
	own := map[string]*string{"batch": &o.in.Batch, "checkout": &o.checkout, "out": &o.out}
	if o.mode == "admit" {
		own["objects"], own["daily-commits"], own["observed-at"] = &o.objects, &o.daily, &observed
	} else {
		own["frame-dir"], own["frame-digest"] = &o.frameDir, &o.in.FrameDigest
	}
	for name, value := range own {
		f.StringVar(value, name, "", "")
	}
	if f.Parse(args[1:]) != nil || f.NArg() != 0 {
		return options{}, errors.New(usage)
	}
	for _, value := range own {
		if *value == "" {
			return options{}, errors.New(usage)
		}
	}
	if o.mode == "admit" {
		at, err := time.Parse(timeLayout, observed)
		if err != nil || at.Format(timeLayout) != observed {
			return options{}, errors.New("--observed-at must be RFC 3339 UTC, to the second")
		}
		o.observed = at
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
	job := &botsigner.Job{
		In:       o.in,
		API:      botsigner.NewGitHub(o.token),
		Checkout: botsigner.DirCheckout(o.checkout),
		Now:      time.Now,
	}
	if o.mode == "admit" {
		return admit(o, job, stdout, stderr)
	}
	// The key comes through a pipe only: never a file or a terminal.
	if info, err := stdin.Stat(); err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		fmt.Fprintln(stderr, "standard input must be a pipe")
		return 2
	}
	job.Frame = func() ([]byte, error) { return botsigner.ReadFrameDir(o.frameDir) }
	job.Key = stdin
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

// admit runs the job without a key: standard input is never touched.
func admit(o options, job *botsigner.Job, stdout, stderr io.Writer) int {
	job.Admission = func(r knowledgegate.OnboardingAdmitRequest) ([]byte, error) {
		daily, err := os.ReadFile(o.daily)
		if err != nil {
			return nil, errors.New("the daily commit list cannot be read")
		}
		r.GitDir, r.DailyCommits, r.ObservedAt = o.objects, daily, o.observed
		return knowledgegate.AdmitOnboarding(context.Background(), r)
	}
	frame, digest, err := job.Admit()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := write(o.out, frame); err != nil {
		fmt.Fprintln(stderr, "failed: the frame file cannot be created")
		return 1
	}
	fmt.Fprintln(stdout, digest)
	return 0
}

// write creates the output file; an existing one is never replaced.
func write(path string, batch []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, werr := file.Write(batch)
	return errors.Join(werr, file.Close())
}

func main() { os.Exit(run(os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)) }
