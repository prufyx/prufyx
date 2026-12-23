// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"errors"
	"fmt"
	"sort"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Statement v2 of a gate-file change: the statement an approval-bot signature
// over a core gate file binds. Beside each gate file's head digest it names the
// base digest and the unsigned head commit, so the signature covers one exact
// commit on one exact base. The approval record is unchanged: its
// candidateDigest is the digest of this statement's canonical bytes. An owner
// approval keeps binding the v1 statement (gate_paths.go).
const (
	// GatePathsSchemaV2 is the schema of the statement a bot approval of a
	// core gate file binds.
	GatePathsSchemaV2 = "prufyx.io/gate-paths-change/v2"
	// gatePathsContentSchema is the schema of the content digest: the same
	// files and digests without the commit and the pull request.
	gatePathsContentSchema = "prufyx.io/gate-paths-content/v1"
	gatePathAbsent         = "absent"
)

// GatePathsChangeV2 is the v2 statement.
type GatePathsChangeV2 struct {
	Schema      string            `json:"schema"`
	CandidateID string            `json:"candidateId"`
	HeadCommit  string            `json:"headCommit"`
	Files       []GatePathsFileV2 `json:"files"`
}

// GatePathsFileV2 is one gate file with the digests of its bytes in the base
// and in the head ("absent" when the tree has no such file).
type GatePathsFileV2 struct {
	Path string `json:"path"`
	Base string `json:"base"`
	Head string `json:"head"`
}

func gatePathDigest(tr Tree, p string) (string, error) {
	raw, err := tr.ReadOptional(p, MaxFileBytes)
	if err != nil {
		return "", err
	}
	if raw == nil {
		return gatePathAbsent, nil
	}
	return CandidateDigest(raw), nil
}

// gatePathFiles reads every gate file among changed in both trees.
func gatePathFiles(layout Layout, base, head Tree, changed []string) ([]GatePathsFileV2, error) {
	files := []GatePathsFileV2{}
	for _, p := range changed {
		if !layout.gatePath(p) {
			continue
		}
		b, err := gatePathDigest(base, p)
		if err != nil {
			return nil, fmt.Errorf("%s: base: %v", logSafe(p), err)
		}
		h, err := gatePathDigest(head, p)
		if err != nil {
			return nil, fmt.Errorf("%s: head: %v", logSafe(p), err)
		}
		files = append(files, GatePathsFileV2{Path: p, Base: b, Head: h})
	}
	if len(files) == 0 {
		return nil, errors.New("the change touches no gate file")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// gatePathsStatementV2 returns the statement and its canonical bytes. headCommit
// is the unsigned head: the commit the approval commit is made on.
func gatePathsStatementV2(layout Layout, base, head Tree, candidateID, headCommit string, changed []string) (GatePathsChangeV2, []byte, error) {
	var none GatePathsChangeV2
	if !gateCandidateRE.MatchString(candidateID) {
		return none, nil, errors.New("the candidate id is not pr-<number>")
	}
	if !shaRE.MatchString(headCommit) {
		return none, nil, errors.New("the head commit is not a full commit id")
	}
	files, err := gatePathFiles(layout, base, head, changed)
	if err != nil {
		return none, nil, err
	}
	st := GatePathsChangeV2{Schema: GatePathsSchemaV2, CandidateID: candidateID, HeadCommit: headCommit, Files: files}
	canonical, err := extract.Canonical(st)
	if err != nil {
		return none, nil, err
	}
	return st, canonical, nil
}

// gatePathsContentDigest names what a change does to the gate files and nothing
// else: a rebase that leaves those files alone keeps it, so a waiting time bound
// to it does not restart for another pull request's merge.
func gatePathsContentDigest(files []GatePathsFileV2) (string, error) {
	canonical, err := extract.Canonical(struct {
		Schema string            `json:"schema"`
		Files  []GatePathsFileV2 `json:"files"`
	}{gatePathsContentSchema, files})
	if err != nil {
		return "", err
	}
	return CandidateDigest(canonical), nil
}
