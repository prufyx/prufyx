// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/attestlist"
	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
)

// runAttestBatch is the print-only attest-batch generator. It writes no file,
// signs nothing and opens nothing; exit code 0 is a finished report, 1 an
// error. The write mode is not admitted.
func runAttestBatch(args []string, stdout, stderr io.Writer) error {
	fail := func(message string) error {
		return &commandError{code: 1, message: "attest-batch: " + message}
	}
	if len(args) == 0 {
		return fail("unknown or missing mode (list)")
	}
	switch args[0] {
	case "help", "-h", "--help":
		_, err := fmt.Fprintln(stdout, attestlist.Help())
		return err
	case "write":
		return fail("the write mode is not admitted")
	case "list":
	default:
		return fail("unknown mode (list)")
	}
	for _, a := range args[1:] {
		if a == "--" {
			break
		}
		if name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); strings.HasPrefix(a, "-") && (name == "out" || name == "output") {
			return fail("list writes nothing: " + a + " is refused")
		}
	}
	flags := flag.NewFlagSet("attest-batch list", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	baseDir := flags.String("base", "", "base checkout (only read)")
	baseCommit := flags.String("base-commit", "", "commit the base checkout holds")
	source := flags.String("source", "", "github")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 {
		return fail("list: options rejected (--base, --base-commit, --source)")
	}
	switch {
	case *source == "":
		return &commandError{code: 1, message: (&attestlist.RefusedError{Code: attestlist.CodeNoSource}).Error()}
	case strings.HasPrefix(*source, "fixture"):
		return &commandError{code: 1, message: (&attestlist.RefusedError{Code: attestlist.CodeSourceWithoutStats}).Error()}
	case *source != "github":
		return &commandError{code: 1, message: (&attestlist.RefusedError{Code: attestlist.CodeNoSource}).Error()}
	}
	if *baseDir == "" {
		return fail("list: --base is required")
	}
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}
	// No CacheDir: the run writes no cache.
	src := &knowledgegate.GitHubSource{Token: token}
	defer src.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	now := time.Now().UTC().Truncate(time.Second)
	err := attestlist.Run(ctx, attestlist.Options{
		BaseDir: *baseDir, BaseCommit: *baseCommit, SourceKind: "github", Build: buildID(),
		Layout: knowledgegate.DefaultLayout(), Source: src,
		DryRun: knowledgegate.DryRunDraft, Probe: attestlist.ExtractorProbe(1, now),
		Concurrency: 1, Now: now,
	}, stdout)
	var refused *attestlist.RefusedError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &refused):
		return &commandError{code: 1, message: refused.Error()}
	default:
		return fail("list: the report could not be written")
	}
}

// buildID names this binary: its module version and, when the build records
// one, the source revision.
func buildID() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	id := info.Main.Version
	for _, s := range info.Settings {
		if s.Key == "vcs.revision" && len(s.Value) >= 12 {
			id += "+" + s.Value[:12]
		}
	}
	if id == "" {
		return "unknown"
	}
	return id
}
