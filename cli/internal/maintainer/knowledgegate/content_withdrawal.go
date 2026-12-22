// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// Withdrawal of a content-bound approval (design condition 26). An approval
// outlives every move of main for up to 72 hours, so it needs two ways to be
// stopped that need no key and no merge of the approval itself:
//
//   - the pause variable: the workflow passes the raw value of the repository
//     variable KNOWLEDGE_CONTENT_APPROVALS_PAUSED (--content-pause). Empty and
//     "false" pause nothing; any other value, a typo included, pauses every
//     content-bound admission. A run that did not read it admits nothing.
//   - a revocation file per change digest, read from the BASE (main as the run
//     sees it), never from the head: a change can neither revoke nor un-revoke
//     itself. Revocation files live in <Onboarding.Dir>/revoked/. That
//     directory is the one subdirectory the onboarding directory may hold;
//     Tree.Dir refuses any subdirectory, so the readers of the onboarding
//     directory list it with onboardingDirFiles instead.

// maxRevokedBytes bounds a revocation file.
const maxRevokedBytes = 256

// contentPauseReason says why the pause variable stops the admission, or "".
func contentPauseReason(opts Options) string {
	if !opts.ContentPauseRead {
		return "O8: the run did not read the pause variable (KNOWLEDGE_CONTENT_APPROVALS_PAUSED, --content-pause): no content-bound change is admitted"
	}
	if opts.ContentPause != "" && opts.ContentPause != "false" {
		return "O8: content-bound approvals are paused (KNOWLEDGE_CONTENT_APPROVALS_PAUSED): no content-bound change is admitted"
	}
	return ""
}

// contentRevokedPath is the revocation file of a change digest.
func contentRevokedPath(ol OnboardingLayout, digest string) string {
	return ol.Dir + "/" + ContentRevokedDir + "/" + strings.TrimPrefix(digest, "sha256:") + ".revoked"
}

// onboardingDirFiles lists the regular files directly inside the onboarding
// directory, by name, mapped to their bytes. The revocation directory is the
// one subdirectory it may hold and is not a batch file; anything else that is
// not a regular file is refused, as Tree.Dir does.
func onboardingDirFiles(t Tree, dir string) (map[string][]byte, error) {
	d, err := t.openDir(dir)
	if errors.Is(err, ErrMissing) {
		return map[string][]byte{}, nil
	}
	if err != nil {
		return nil, err
	}
	names, err := d.Readdirnames(maxOnboardingFiles + 1)
	d.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(names) > maxOnboardingFiles {
		return nil, fmt.Errorf("%s holds more than %d entries", dir, maxOnboardingFiles)
	}
	out := map[string][]byte{}
	for _, name := range names {
		if name == ContentRevokedDir {
			if sub, err := t.openDir(dir + "/" + name); err == nil {
				sub.Close()
				continue
			}
		}
		raw, err := t.Read(dir+"/"+name, maxOnboardingBytes+1)
		if err != nil {
			return nil, err
		}
		out[name] = raw
	}
	return out, nil
}

// historyBatchCount counts the entries of a git listing of the onboarding
// directory that are batch files. The revocation directory is the one
// subdirectory the directory may hold and is no batch; every other name
// counts, so a listing the file reader did not read as a file makes the counts
// differ and the history incomplete.
func historyBatchCount(listing []byte) int {
	n := 0
	for _, entry := range strings.Fields(string(listing)) {
		if entry != ContentRevokedDir {
			n++
		}
	}
	return n
}

// revokedPathReason is the records rule of the revocation directory: a file
// may be added, with no signature (it can only refuse), under the name of a
// change digest and holding at most a short plain text; it is never changed
// and never removed.
func revokedPathReason(opts Options, p, name string) string {
	inBase, inHead := opts.Base.Exists(p), opts.Head.Exists(p)
	switch {
	case inBase && inHead:
		return "a revocation file is never changed"
	case inBase:
		return "a revocation file is never removed"
	}
	if !contentRevokedRE.MatchString(name) {
		return "a revocation file is named after a change digest: 64 lower-case hex digits and .revoked"
	}
	raw, err := opts.Head.Read(p, maxRevokedBytes+1)
	if err != nil {
		return "a revocation file must be a plain file of at most 256 bytes: " + logSafe(err.Error())
	}
	for _, c := range raw {
		if c != '\n' && (c < 0x20 || c > 0x7e) {
			return "a revocation file holds printable ASCII only"
		}
	}
	return ""
}
