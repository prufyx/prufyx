// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"testing"
	"time"
)

// AdmitContract lends the admission fixture to the test of the contract
// between the two signing jobs, which lives outside this package because the
// signer imports it.
type AdmitContract struct {
	GitDir, BaseCommit, HeadCommit, BaseTree, HeadTree, BaseDir string
	Batch, CandidateID, KeysDigest                              string
	Draft, Export, BotKey                                       []byte
	Now                                                         time.Time
	Source                                                      Source

	a admissionFixture
}

// NewAdmitContract is the fixture's request as the two jobs see it.
func NewAdmitContract(t *testing.T) *AdmitContract {
	t.Helper()
	a := newAdmissionFixture(t, nil)
	draft, err := json.Marshal(a.f.draft)
	if err != nil {
		t.Fatal(err)
	}
	export := a.env.binding.Export
	export.DraftDigest = CandidateDigest(draft)
	exportRaw, err := json.Marshal(export)
	if err != nil {
		t.Fatal(err)
	}
	g := a.opts.OnboardingGit
	return &AdmitContract{GitDir: g.GitDir, BaseCommit: g.BaseCommit, HeadCommit: g.HeadCommit,
		BaseTree: gitIn(t, g.GitDir, "rev-parse", g.BaseCommit+"^{tree}"),
		HeadTree: gitIn(t, g.GitDir, "rev-parse", g.HeadCommit+"^{tree}"),
		BaseDir:  a.opts.Base.Root, Batch: a.f.draft.BatchID, CandidateID: a.f.draft.CandidateID,
		KeysDigest: a.opts.ApprovalKeysDigest, Draft: draft, Export: exportRaw, BotKey: a.bot.pemKey(t),
		Now: gateNow, Source: a.f.src, a: a}
}

// RequireGate commits the signed batch file on the head and requires the gate
// to admit it.
func (c *AdmitContract) RequireGate(t *testing.T, batch []byte) {
	t.Helper()
	a := c.a
	a.f.writeBatch(t, a.opts.Head, c.Batch+".json", batch)
	g := a.opts.OnboardingGit
	g.HeadCommit = admissionCommit(t, g.GitDir, a.opts.Head, g.HeadCommit)
	a.opts.HeadSHA = g.HeadCommit
	gitIn(t, g.GitDir, "update-ref", admissionHeadRef, g.HeadCommit)
	requirePass(t, runGate(t, a.opts))
}
