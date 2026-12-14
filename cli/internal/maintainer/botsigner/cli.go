// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const usageText = `usage: prufyx-bot-signer --approval-key-dir DIR --gatepaths-key-dir DIR
                        --pause-kinds-file FILE --audit-log FILE --request FILE|-

Runs as root. Reads one request (JSON), signs one approval record and prints
the approval file to stdout. All five flags are required, paths absolute.
`

// Main is the command. It returns the exit code: 0 signed, 1 refused, 2 usage.
// Stdout carries the approval file and nothing else; stderr carries fixed
// refusal texts only.
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer, env Env) int {
	fs := flag.NewFlagSet("prufyx-bot-signer", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfg Config
	var request string
	fs.StringVar(&cfg.ApprovalKeyDir, "approval-key-dir", "", "")
	fs.StringVar(&cfg.GatePathsKeyDir, "gatepaths-key-dir", "", "")
	fs.StringVar(&cfg.PauseKindsFile, "pause-kinds-file", "", "")
	fs.StringVar(&cfg.AuditLog, "audit-log", "", "")
	fs.StringVar(&request, "request", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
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
	if request == "" || (request != "-" && !filepath.IsAbs(request)) {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	if cfg.ApprovalKeyDir == cfg.GatePathsKeyDir {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: the two key directories are the same")
		return 1
	}
	if env.Now == nil || env.OwnerOf == nil {
		fmt.Fprintln(stderr, "prufyx-bot-signer: refused: no clock or owner check")
		return 1
	}
	raw, err := readRequest(request, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "prufyx-bot-signer: refused: %s\n", err)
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

// readRequest reads the request file, or stdin for "-", up to the size cap. A
// file is opened without following a link and must be a plain file; nothing of
// its content ever reaches an error.
func readRequest(path string, stdin io.Reader) ([]byte, error) {
	var r io.Reader = stdin
	if path != "-" {
		f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
		if err != nil {
			return nil, refuse("request: cannot be opened")
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return nil, refuse("request: not a plain file")
		}
		r = f
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		return nil, refuse("request: unreadable")
	}
	if len(raw) > MaxRequestBytes {
		return nil, refuse("request is larger than the size cap")
	}
	return raw, nil
}
