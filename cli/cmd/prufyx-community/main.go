// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/prufyx/prufyx/cli/internal/buildidentity"
	"github.com/prufyx/prufyx/cli/internal/communityapp"
)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "update-pr" {
		return runUpdatePR(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "update-render-plan" {
		return runUpdateRenderPlan(args[1:], stdout, stderr)
	}
	if len(args) > 0 && args[0] == "compare" {
		folders, mixed := communityapp.CompareForm(args[1:])
		if mixed != "" {
			fmt.Fprintf(stderr, "prufyx: %s\nRun: prufyx help compare\n", mixed)
			return communityapp.ExitUsage
		}
		if folders {
			return runCompareFolders(ctx, args[1:], stdout, stderr)
		}
	}
	return communityapp.RunCLI(ctx, args, stdout, stderr, buildidentity.Version)
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
