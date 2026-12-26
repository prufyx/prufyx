// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// What the waiting time of a core change is bound to, and the one text that
// tells the owner about it. The hosted job posts what botAnnouncementBody
// returns and the gate accepts an announcement only when its whole body is that
// text, so nothing can be added around it that hides the mention or the files.

const (
	// coreContentSchema is the schema of the content digest: every file the
	// change touches, gate file or not, without the approval and its ledger
	// entry, the commit or the pull request.
	coreContentSchema = "prufyx.io/gate-paths-content/v1"
	// maxAnnouncementBytes keeps the text below GitHub's comment limit. A change
	// with more files than it can name gets no announcement.
	maxAnnouncementBytes = 60000

	announcementCommitPrefix = "commit: "
)

var (
	repositoryRE = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	// A named path is shown inside a code block: nothing that could end the
	// block, start a line or mention somebody.
	announcedPathRE = regexp.MustCompile(`^[A-Za-z0-9._/+=,~-]+$`)
)

// coreContent returns the content digest of the change and the files it covers.
// The files are git's own list from base to head, so bytes and modes of every
// one of them count. excluded holds the approval and its ledger entry.
func coreContent(changes []TreeChange, changedPaths []string, excluded map[string]bool) (string, []string, error) {
	if changes == nil {
		return "", nil, errors.New("the run could not read the change from the object store")
	}
	listed := map[string]bool{}
	for _, c := range changes {
		listed[c.Path] = true
	}
	for _, p := range changedPaths {
		if !listed[p] {
			return "", nil, fmt.Errorf("the object store does not list the changed file %s", logSafe(p))
		}
	}
	files := []TreeChange{}
	for _, c := range changes {
		if !excluded[c.Path] {
			files = append(files, c)
		}
	}
	if len(files) == 0 {
		return "", nil, errors.New("the change touches no file")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	canonical, err := extract.Canonical(struct {
		Schema string       `json:"schema"`
		Files  []TreeChange `json:"files"`
	}{coreContentSchema, files})
	if err != nil {
		return "", nil, err
	}
	paths := make([]string, len(files))
	for i, f := range files {
		paths[i] = f.Path
	}
	return CandidateDigest(canonical), paths, nil
}

// coreExclusions are the two files of an approval of this pull request that the
// head holds: the approval and its ledger entry. Without a readable approval
// nothing is left out.
func coreExclusions(opts Options) map[string]bool {
	out := map[string]bool{}
	if !gateCandidateRE.MatchString(opts.CandidateID) {
		return out
	}
	p := gatePathsApprovalPath(opts.Layout, opts.CandidateID)
	raw, err := opts.Head.ReadOptional(p, maxApprovalBytes+1)
	if err != nil || raw == nil {
		return out
	}
	env, err := decodeApproval(raw)
	if err != nil {
		return out
	}
	entry, err := BotLedgerEntryOf(env)
	if err != nil {
		return out
	}
	name, _, err := entry.File()
	if err != nil {
		return out
	}
	out[p] = true
	out[opts.Layout.ApprovalDir+"/"+BotLedgerDir+"/"+name] = true
	return out
}

// botAnnouncementBody is the one text of an announcement: the hosted job posts
// it and the gate compares the whole comment with it.
func botAnnouncementBody(owners []string, repository, content, commit string, paths []string) (string, error) {
	switch {
	case len(owners) == 0:
		return "", errors.New("the key file names no owner")
	case !repositoryRE.MatchString(repository):
		return "", errors.New("the run was not told the repository")
	case !approvalDigestRE.MatchString(content):
		return "", errors.New("no content digest")
	case !shaRE.MatchString(commit):
		return "", errors.New("no full commit id")
	case len(paths) == 0:
		return "", errors.New("no file to name")
	}
	mentions := make([]string, len(owners))
	for i, o := range owners {
		if !approvalLoginRE.MatchString(o) {
			return "", errors.New("an owner login cannot be mentioned")
		}
		mentions[i] = "@" + o
	}
	for _, p := range paths {
		if !announcedPathRE.MatchString(p) {
			return "", fmt.Errorf("the changed file %s cannot be named safely", logSafe(p))
		}
	}
	url := "https://github.com/" + repository
	body := announcementHeader + "\n" +
		"content: " + content + "\n" +
		announcementCommitPrefix + commit + "\n\n" +
		strings.Join(mentions, " ") + ": this pull request changes core gate files. A bot approval of it is admitted " +
		fmt.Sprintf("%d", int(BotCoreWaitingTime.Hours())) + " hours after this comment at the earliest.\n" +
		"The announced commit: " + url + "/commit/" + commit + "\n" +
		"The whole change at that commit: " + url + "/compare/main..." + commit + "\n" +
		"To stop it, set the repository variable KNOWLEDGE_BOT_SIGNER_PAUSED to true: " + url + "/settings/variables/actions\n\n" +
		fmt.Sprintf("Changed files (%d):\n", len(paths)) +
		"```\n" + strings.Join(paths, "\n") + "\n```"
	if len(body) > maxAnnouncementBytes {
		return "", errors.New("the change has too many files to name in one comment")
	}
	return body, nil
}

// coreAnnouncement fills the report's content digest and announcement of a
// change of core gate files. Why it cannot is returned, never passed over.
func (r *Report) coreAnnouncement(opts Options, loadKeys func() (*ApprovalKeys, error)) error {
	if _, err := gatePathFiles(opts.Layout, opts.Base, opts.Head, r.ChangedPaths); err != nil {
		return err
	}
	content, paths, err := coreContent(opts.TreeChanges, r.ChangedPaths, coreExclusions(opts))
	if err != nil {
		return err
	}
	keys, err := loadKeys()
	if err != nil {
		return err
	}
	body, err := botAnnouncementBody(keys.Owners, opts.Repository, content, opts.HeadSHA, paths)
	if err != nil {
		return err
	}
	r.CoreContentDigest, r.CoreAnnouncement = content, body
	return nil
}
