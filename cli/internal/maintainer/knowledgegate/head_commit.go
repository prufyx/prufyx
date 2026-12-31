// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// HeadCommit is what git says about the commit the gate checks: its parents and,
// when it has exactly one, what it changes against that parent. A bot approval
// is admitted only when the run could read it.
type HeadCommit struct {
	SHA     string
	Parents []string
	// Changes is filled only for a commit with exactly one parent.
	Changes []HeadCommitChange
}

// HeadCommitChange is one path the commit changes: git's status letter and the
// file mode after the change.
type HeadCommitChange struct {
	Status, Mode, Path string
}

const (
	maxHeadCommitChanges  = 4096
	headCommitReadTimeout = time.Minute
	gitModeRegular        = "100644"
)

// ReadHeadCommit reads sha from the object store gitDir. Replace refs are not
// honoured (gitCommand).
func ReadHeadCommit(ctx context.Context, gitDir, sha string) (*HeadCommit, error) {
	if gitDir == "" || !shaRE.MatchString(sha) {
		return nil, errors.New("no object store or no full commit id")
	}
	o := ExportOptions{Git: "git", GitDir: gitDir}
	raw, err := gitOutput(ctx, o, "cat-file", "commit", sha)
	if err != nil {
		return nil, fmt.Errorf("read the head commit: %w", err)
	}
	c := &HeadCommit{SHA: sha}
	header, _, _ := strings.Cut(string(raw), "\n\n")
	for _, line := range strings.Split(header, "\n") {
		if p, ok := strings.CutPrefix(line, "parent "); ok {
			if !shaRE.MatchString(p) {
				return nil, errors.New("the head commit has an unreadable parent line")
			}
			c.Parents = append(c.Parents, p)
		}
	}
	if len(c.Parents) != 1 {
		return c, nil
	}
	out, err := gitOutput(ctx, o, "diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", c.Parents[0], sha)
	if err != nil {
		return nil, fmt.Errorf("read the head commit's changes: %w", err)
	}
	if c.Changes, err = parseDiffTree(out); err != nil {
		return nil, err
	}
	return c, nil
}

// parseDiffTree reads "git diff-tree -r -z --no-renames" output: pairs of
// ":oldmode newmode oldid newid status" and the path, each NUL-terminated.
func parseDiffTree(out []byte) ([]HeadCommitChange, error) {
	bad := errors.New("unreadable diff")
	if len(out) == 0 {
		return nil, nil
	}
	if out[len(out)-1] != 0 {
		return nil, bad
	}
	fields := strings.Split(string(out[:len(out)-1]), "\x00")
	if len(fields)%2 != 0 || len(fields)/2 > maxHeadCommitChanges {
		return nil, bad
	}
	changes := make([]HeadCommitChange, 0, len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		meta, ok := strings.CutPrefix(fields[i], ":")
		parts := strings.Fields(meta)
		if !ok || len(parts) != 5 || fields[i+1] == "" {
			return nil, bad
		}
		changes = append(changes, HeadCommitChange{Status: parts[4], Mode: parts[1], Path: fields[i+1]})
	}
	return changes, nil
}

// botApprovalCommit requires the commit the gate checks to have exactly one
// parent and to change only the paths allowed says it may: the value is the
// statuses git may report for that path. It returns the parent, which is the
// unsigned head the approval was made for.
func botApprovalCommit(commit *HeadCommit, headSHA string, allowed func(path string) string) (string, error) {
	switch {
	case commit == nil:
		return "", errors.New("the run could not read the head commit")
	case !shaRE.MatchString(headSHA) || commit.SHA != headSHA:
		return "", errors.New("the head commit read is not the commit the gate checks")
	case len(commit.Parents) != 1 || !shaRE.MatchString(commit.Parents[0]):
		return "", fmt.Errorf("the approval commit must have exactly one parent, it has %d", len(commit.Parents))
	case len(commit.Changes) == 0:
		return "", errors.New("the approval commit changes nothing")
	}
	var bad []string
	for _, c := range commit.Changes {
		if len(c.Status) != 1 || !strings.Contains(allowed(c.Path), c.Status) || c.Mode != gitModeRegular {
			bad = append(bad, logSafe(c.Path))
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return "", errors.New("the approval commit may add only the approval and its ledger entry, not" + listDetail(bad))
	}
	return commit.Parents[0], nil
}

// botHeadBinding is the head check of the bot kinds whose candidate id names a
// head (rule, lineAttestation, member): the id must be this pull request and
// the one parent of the commit the gate checks, and that commit may carry only
// approvals and ledger entries.
func botHeadBinding(opts Options, candidateID, approvalPath string) error {
	if !gateCandidateRE.MatchString(opts.CandidateID) {
		return errors.New("the change has no reference (pr-<number>)")
	}
	ledgerDir := opts.Layout.ApprovalDir + "/" + BotLedgerDir + "/"
	seen := false
	parent, err := botApprovalCommit(opts.HeadCommit, opts.HeadSHA, func(p string) string {
		switch {
		case opts.Layout.trustPath(p):
			return ""
		case strings.HasPrefix(p, ledgerDir):
			return "A"
		case strings.HasPrefix(p, opts.Layout.ApprovalDir+"/"):
			return "AM"
		}
		return ""
	})
	if err != nil {
		return err
	}
	for _, c := range opts.HeadCommit.Changes {
		seen = seen || c.Path == approvalPath
	}
	if !seen {
		return errors.New("the approval does not arrive in the approval commit")
	}
	if candidateID != opts.CandidateID+"-"+parent {
		return errors.New("the approval is not for this pull request at the unsigned head")
	}
	return nil
}

// botHeadBoundKind lists the kinds botHeadBinding applies to. repinBaseline's
// candidate id is its rule id, so its signature names no head.
func botHeadBoundKind(kind string) bool {
	return kind == BotKindRule || kind == BotKindLineAttestation || kind == BotKindMember
}
