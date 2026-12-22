// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"
)

const usageText = `usage: prufyx-bot-signer --approval-key-dir DIR --gatepaths-key-dir DIR
                        --pause-kinds-file FILE --audit-log FILE --request -

Runs as root. Reads one request (JSON) from standard input, signs one approval
record and prints the approval file to stdout. All five flags are required;
paths are absolute and the request flag is the single character "-".
`

// Main is the command. It returns the exit code: 0 signed, 1 refused, 2 usage.
// Stdout carries the approval file and nothing else; stderr carries fixed
// refusal texts only. The request is read from stdin only: a root process never
// opens a path the caller names.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer, env Env) int {
	// The kind "onboarding" is chosen by the first argument, never by the request.
	if len(args) > 0 && args[0] == kindOnboarding {
		return OnboardingMain(args[1:], stdin, stdout, stderr, ProductionRuntime(env))
	}
	fs := flag.NewFlagSet("prufyx-bot-signer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg Config
	var request string
	fs.StringVar(&cfg.ApprovalKeyDir, "approval-key-dir", "", "")
	fs.StringVar(&cfg.GatePathsKeyDir, "gatepaths-key-dir", "", "")
	fs.StringVar(&cfg.PauseKindsFile, "pause-kinds-file", "", "")
	fs.StringVar(&cfg.AuditLog, "audit-log", "", "")
	fs.StringVar(&request, "request", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 || request != "-" {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	paths := []string{cfg.ApprovalKeyDir, cfg.GatePathsKeyDir, cfg.PauseKindsFile, cfg.AuditLog}
	for _, p := range paths {
		if p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			fmt.Fprint(stderr, usageText)
			return 2
		}
	}
	if cfg.ApprovalKeyDir == cfg.GatePathsKeyDir {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: the two key directories are the same")
		return 1
	}
	if env.Now == nil || env.OwnerOf == nil {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: no clock or owner check")
		return 1
	}
	raw, err := io.ReadAll(io.LimitReader(stdin, MaxRequestBytes+1))
	if err != nil {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: request: unreadable")
		return 1
	}
	if len(raw) > MaxRequestBytes {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: request is larger than the size cap")
		return 1
	}
	out, err := env.Sign(cfg, raw)
	if err != nil {
		fmt.Fprintf(stderr, "prufyx-bot-signer: refused: %s\n", err)
		return 1
	}
	if _, err := stdout.Write(out); err != nil {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: cannot write the result")
		return 1
	}
	return 0
}
