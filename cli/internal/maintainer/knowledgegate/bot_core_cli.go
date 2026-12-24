// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"flag"
	"io"
	"time"
)

// The command line of the bot checks: what a gate run is told about the commit,
// the event and the evidence, and the two public commands that print what a
// request to the signer and its commit need. Neither command reads a key.

const headCommitReadTimeout = time.Minute

type botRunFlags struct {
	gitDir, event, evidence, repository, announcerApp string
}

func (b *botRunFlags) register(f *flag.FlagSet) {
	f.StringVar(&b.gitDir, "head-git-dir", "", "object store holding --head-sha; without it no bot approval of a rule, line attestation, member or core gate file is admitted")
	f.StringVar(&b.event, "event-name", "", "the workflow event of the run; a bot approval of a core gate file is admitted only in a pull_request_target run")
	f.StringVar(&b.evidence, "core-evidence", "", "what the hosted job collected from GitHub; without it no bot approval of a core gate file is admitted")
	f.StringVar(&b.repository, "repository", "", "owner/name of the repository; without it and --head-git-dir and --base-sha no core change is announced or bot-approved")
	f.StringVar(&b.announcerApp, "announcer-app-id", "", "id of the own GitHub App that posts the announcement of a core change; without it GitHub's Actions app is expected")
}

// apply never fails the run: what cannot be read is left empty, and the checks
// that need it refuse.
func (b botRunFlags) apply(opts *Options) {
	opts.EventName, opts.Repository = b.event, b.repository
	opts.AnnouncerAppID = b.announcerApp
	if b.gitDir != "" {
		ctx, stop := context.WithTimeout(context.Background(), headCommitReadTimeout)
		defer stop()
		if c, err := ReadHeadCommit(ctx, b.gitDir, opts.HeadSHA); err == nil {
			opts.HeadCommit = c
		}
		if c, err := ReadTreeChanges(ctx, b.gitDir, opts.BaseSHA, opts.HeadSHA); err == nil {
			opts.TreeChanges = c
		}
	}
	if b.evidence != "" {
		if raw, err := readBoundedFile(b.evidence, maxBotEvidenceBytes); err == nil {
			opts.CoreEvidence = raw
		}
	}
}

// PathsStatement is what "gate paths-statement" prints. StatementDigest is the
// candidateDigest of the signing request and what a reading names.
type PathsStatement struct {
	StatementDigest string            `json:"statementDigest"`
	ContentDigest   string            `json:"contentDigest"`
	Statement       GatePathsChangeV2 `json:"statement"`
}

func cmdPathsStatement(args []string, layout Layout, stdout io.Writer) (int, error) {
	var t treeFlags
	var candidateID, headCommit, baseCommit, gitDir string
	f := newFlags("gate paths-statement", &t)
	f.StringVar(&candidateID, "candidate-id", "", "pr-<number>")
	f.StringVar(&headCommit, "head-commit", "", "the unsigned head commit, the one --head was exported from")
	f.StringVar(&baseCommit, "base-commit", "", "the base commit, the one --base was exported from")
	f.StringVar(&gitDir, "git-dir", "", "object store holding both commits")
	if err := parse(f, args); err != nil {
		return 2, err
	}
	base, head, err := t.trees()
	if err != nil {
		return 2, err
	}
	changed, err := ChangedPaths(base, head)
	if err != nil {
		return 2, err
	}
	st, canonical, err := gatePathsStatementV2(layout, base, head, candidateID, headCommit, changed)
	if err != nil {
		return 2, err
	}
	ctx, stop := context.WithTimeout(context.Background(), headCommitReadTimeout)
	defer stop()
	changes, err := ReadTreeChanges(ctx, gitDir, baseCommit, headCommit)
	if err != nil {
		return 2, err
	}
	content, _, err := coreContent(changes, changed, nil)
	if err != nil {
		return 2, err
	}
	return 0, writeJSON(stdout, PathsStatement{StatementDigest: CandidateDigest(canonical), ContentDigest: content, Statement: st})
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
