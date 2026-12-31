// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The real sides of the seams. Not written yet.

import (
	"errors"
	"net/http"
)

const maxAPIBytes = 8 << 20

var errNotWritten = errors.New("not written")

// GitHub is the API over HTTPS.
type GitHub struct {
	base, token string
	client      *http.Client
}

// NewGitHub returns the client of api.github.com.
func NewGitHub(token string) *GitHub { return &GitHub{client: &http.Client{}, token: token} }

func (g *GitHub) BranchCommit(string) (string, error)          { return "", errNotWritten }
func (g *GitHub) CommitTree(string) (string, error)            { return "", errNotWritten }
func (g *GitHub) Tree(string) ([]TreeEntry, error)             { return nil, errNotWritten }
func (g *GitHub) Blob(string, int64) ([]byte, error)           { return nil, errNotWritten }
func (g *GitHub) OpenPullRequests(string) ([]PullRequest, error) { return nil, errNotWritten }

// DirCheckout reads a checkout directory.
type DirCheckout string

func (d DirCheckout) ReadFile(string, int64) ([]byte, error) { return nil, errNotWritten }

// ReadFrameDir reads the one file of the artifact directory.
func ReadFrameDir(string) ([]byte, error) { return nil, errNotWritten }
