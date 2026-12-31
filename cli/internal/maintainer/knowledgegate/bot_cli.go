// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"flag"
	"io"
)

// The command line of the bot checks: what a gate run is told about the commit,
// and the public command that prints the ledger entry of a bot approval. The
// command reads no key.

type botRunFlags struct {
	gitDir string
}

func (b *botRunFlags) register(f *flag.FlagSet) {
	f.StringVar(&b.gitDir, "head-git-dir", "", "object store holding --head-sha; without it no bot approval of a rule, line attestation or member is admitted")
}

// apply never fails the run: what cannot be read is left empty, and the checks
// that need it refuse.
func (b botRunFlags) apply(opts *Options) {
	if b.gitDir == "" {
		return
	}
	ctx, stop := context.WithTimeout(context.Background(), headCommitReadTimeout)
	defer stop()
	if c, err := ReadHeadCommit(ctx, b.gitDir, opts.HeadSHA); err == nil {
		opts.HeadCommit = c
	}
}

func cmdBotLedger(args []string, layout Layout, stdout io.Writer) (int, error) {
	var approval string
	var t treeFlags
	f := newFlags("gate bot-ledger", &t)
	f.StringVar(&approval, "approval", "", "the approval file the signer printed")
	if err := parse(f, args); err != nil {
		return 2, err
	}
	if approval == "" {
		return 2, errors.New("--approval is required\n" + usage)
	}
	raw, err := readBoundedFile(approval, maxApprovalBytes)
	if err != nil {
		return 2, err
	}
	env, err := decodeApproval(raw)
	if err != nil {
		return 2, err
	}
	entry, err := BotLedgerEntryOf(env)
	if err != nil {
		return 2, err
	}
	name, content, err := entry.File()
	if err != nil {
		return 2, err
	}
	// The file is written byte for byte, newline included.
	return 0, writeJSON(stdout, struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}{layout.ApprovalDir + "/" + BotLedgerDir + "/" + name, string(content)})
}
