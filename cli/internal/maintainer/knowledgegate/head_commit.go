// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"errors"
	"fmt"
	"strings"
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

const maxHeadCommitChanges = 4096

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

// TreeChange is one path that differs between two commits, with its git mode
// and object on both sides.
type TreeChange struct {
	Path     string `json:"path"`
	BaseMode string `json:"baseMode"`
	BaseID   string `json:"baseId"`
	HeadMode string `json:"headMode"`
	HeadID   string `json:"headId"`
}

// ReadTreeChanges reads from the object store gitDir every path that differs
// between the commits base and head.
func ReadTreeChanges(ctx context.Context, gitDir, base, head string) ([]TreeChange, error) {
	if gitDir == "" || !shaRE.MatchString(base) || !shaRE.MatchString(head) {
		return nil, errors.New("no object store or no full commit ids")
	}
	out, err := gitOutput(ctx, ExportOptions{Git: "git", GitDir: gitDir}, "diff-tree", "-r", "-z", "--no-renames", "--no-commit-id", base, head)
	if err != nil {
		return nil, fmt.Errorf("read the change: %w", err)
	}
	raw, err := parseRawDiff(out)
	if err != nil {
		return nil, err
	}
	changes := make([]TreeChange, 0, len(raw))
	for _, c := range raw {
		changes = append(changes, c.TreeChange)
	}
	return changes, nil
}

func parseDiffTree(out []byte) ([]HeadCommitChange, error) {
	raw, err := parseRawDiff(out)
	if err != nil || len(raw) == 0 {
		return nil, err
	}
	changes := make([]HeadCommitChange, 0, len(raw))
	for _, c := range raw {
		changes = append(changes, HeadCommitChange{Status: c.status, Mode: c.HeadMode, Path: c.Path})
	}
	return changes, nil
}

type rawChange struct {
	TreeChange
	status string
}

// parseRawDiff reads "git diff-tree -r -z --no-renames" output: pairs of
// ":oldmode newmode oldid newid status" and the path, each NUL-terminated.
func parseRawDiff(out []byte) ([]rawChange, error) {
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
	changes := make([]rawChange, 0, len(fields)/2)
	for i := 0; i < len(fields); i += 2 {
		meta, ok := strings.CutPrefix(fields[i], ":")
		parts := strings.Fields(meta)
		if !ok || len(parts) != 5 || fields[i+1] == "" {
			return nil, bad
		}
		changes = append(changes, rawChange{TreeChange{Path: fields[i+1], BaseMode: parts[0], HeadMode: parts[1], BaseID: parts[2], HeadID: parts[3]}, parts[4]})
	}
	return changes, nil
}
