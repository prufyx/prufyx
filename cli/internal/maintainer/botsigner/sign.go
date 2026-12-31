// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The order of the checks. Every answer about the repository is the job's own;
// nothing of the frame is used to ask a question. The key is read last, after
// the second look at the tip and the pull request.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

// request is what the job itself read of the batch it was asked to sign.
type request struct {
	pull   PullRequest
	draft  draft
	export knowledgegate.OnboardingExportBinding
}

type draft struct {
	BatchID     string                            `json:"batchId"`
	CandidateID string                            `json:"candidateId"`
	Projects    []knowledgegate.OnboardingProject `json:"projects"`
}

// pinned is what the key file of the base gives.
type pinned struct {
	profile knowledgegate.PublishedGateProfile
	public  ed25519.PublicKey
	keys    []byte // the file as read, for the admission
}

// Sign checks the admitted frame and returns the signed batch file.
func (j *Job) Sign() ([]byte, error) {
	if j.API == nil || j.Checkout == nil || j.Frame == nil || j.Now == nil || j.Key == nil {
		return nil, Refusal("incomplete job")
	}
	if err := j.shape(); err != nil {
		return nil, err
	}
	if err := j.pause(); err != nil {
		return nil, err
	}
	req, err := j.request()
	if err != nil {
		return nil, err
	}
	pin, err := j.keyEntry()
	if err != nil {
		return nil, err
	}
	frame, err := j.frame(req, pin.profile)
	if err != nil {
		return nil, err
	}
	if err := j.stillCurrent(req, frame.Request); err != nil {
		return nil, err
	}
	return j.sign(frame.Request, pin)
}

// shape: the job runs on main at its tip, from a binary built from it.
func (j *Job) shape() error {
	switch in := j.In; {
	case !batchIDRE.MatchString(in.Batch):
		return Refusal("batch id")
	case in.Ref != mainRef:
		return Refusal("ref")
	case !hash40RE.MatchString(in.SHA):
		return Refusal("commit")
	case in.BuildRevision != in.SHA || in.BuildModified:
		return Refusal("build revision")
	}
	if tip, err := j.API.BranchCommit(mainBranch); err != nil || tip != j.In.SHA {
		return Refusal("tip")
	}
	return nil
}

// pause is the gate's rule, and stricter for the switch: only the word false
// runs.
func (j *Job) pause() error {
	if j.In.Paused != "false" || knowledgegate.BotSignerKindPaused(false, j.In.PausedKinds, pauseKind) {
		return Refusal("paused")
	}
	return nil
}

// request reads the request branch at one commit, and the pull request.
func (j *Job) request() (request, error) {
	var r request
	commit, err := j.API.BranchCommit(requestBranchPrefix + j.In.Batch)
	if err != nil || !hash40RE.MatchString(commit) {
		return r, Refusal("request branch")
	}
	rawDraft, rawExport, err := j.requestFiles(commit)
	if err != nil {
		return r, err
	}
	if r.pull, err = j.pull(); err != nil {
		return r, err
	}
	if decode(rawDraft, &r.draft) != nil || r.draft.BatchID != j.In.Batch ||
		r.draft.CandidateID != "pr-"+strconv.Itoa(r.pull.Number) || len(r.draft.Projects) == 0 {
		return r, Refusal("draft")
	}
	if decode(rawExport, &r.export) != nil {
		return r, Refusal("export")
	}
	if r.export.DraftDigest != knowledgegate.CandidateDigest(rawDraft) {
		return r, Refusal("draft digest")
	}
	return r, nil
}

// requestFiles reads the two files of the commit: exactly these two, regular,
// neither empty nor over its bound.
func (j *Job) requestFiles(commit string) (rawDraft, rawExport []byte, err error) {
	refuse := Refusal("request files")
	tree, err := j.API.CommitTree(commit)
	if err != nil {
		return nil, nil, refuse
	}
	entries, err := j.API.Tree(tree)
	if err != nil || len(entries) != 2 {
		return nil, nil, refuse
	}
	bounds := map[string]int64{DraftFile: MaxDraftBytes, ExportFile: MaxExportBytes}
	blobs := map[string]TreeEntry{}
	for _, e := range entries {
		bound, known := bounds[e.Path]
		if _, seen := blobs[e.Path]; seen || !known || e.Type != "blob" || e.Mode != "100644" || e.Size < 1 || e.Size > bound {
			return nil, nil, refuse
		}
		blobs[e.Path] = e
	}
	read := func(name string) ([]byte, error) {
		raw, err := j.API.Blob(blobs[name].SHA, bounds[name])
		if err != nil || len(raw) == 0 || int64(len(raw)) > bounds[name] {
			return nil, refuse
		}
		return raw, nil
	}
	if rawDraft, err = read(DraftFile); err != nil {
		return nil, nil, err
	}
	if rawExport, err = read(ExportFile); err != nil {
		return nil, nil, err
	}
	return rawDraft, rawExport, nil
}

// pull is the one open pull request of the batch: on main, from this
// repository.
func (j *Job) pull() (PullRequest, error) {
	branch := pullBranchPrefix + j.In.Batch
	pulls, err := j.API.OpenPullRequests(branch)
	if err != nil || len(pulls) != 1 {
		return PullRequest{}, Refusal("pull request")
	}
	p := pulls[0]
	if p.Number < 1 || p.State != "open" || p.BaseRef != mainBranch || p.BaseRepo != Repository ||
		p.HeadRepo != Repository || p.HeadRef != branch || !hash40RE.MatchString(p.HeadSHA) {
		return PullRequest{}, Refusal("pull request")
	}
	return p, nil
}

// keyEntry reads the key file of the job's own checkout, which is the base,
// and computes the profile the frame must hold.
func (j *Job) keyEntry() (pinned, error) {
	var none pinned
	raw, err := j.Checkout.ReadFile(knowledgegate.DefaultLayout().ApprovalKeysPath, knowledgegate.MaxFileBytes)
	if err != nil {
		return none, Refusal("keys file")
	}
	digest := knowledgegate.ApprovalKeysDigest(raw)
	if digest != j.In.KeysDigest {
		return none, Refusal("keys digest")
	}
	now := j.Now().UTC()
	keys, err := knowledgegate.ParseApprovalKeysAt(raw, now)
	if err != nil {
		return none, Refusal("keys")
	}
	var active []knowledgegate.ApprovalKey
	for _, k := range keys.Keys {
		until, err := time.Parse(time.RFC3339, k.NotAfter)
		if k.Tier == knowledgegate.ApprovalTierOnboardingBot && err == nil && until.After(now) {
			active = append(active, k)
		}
	}
	if len(active) != 1 {
		return none, Refusal("key entry")
	}
	// The entry names its bot, or the file lists exactly one.
	identity := active[0].Identity
	if identity == "" && len(keys.Bots) == 1 {
		identity = keys.Bots[0]
	}
	public, err := hex.DecodeString(active[0].PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return none, Refusal("key entry")
	}
	tree, err := j.API.CommitTree(j.In.SHA)
	if err != nil {
		return none, Refusal("base tree")
	}
	profile, err := knowledgegate.ExpectedProfile(keys, digest, identity, active[0].KeyID, j.In.SHA, tree, now)
	if err != nil {
		return none, Refusal("key entry")
	}
	return pinned{profile: profile, public: public, keys: raw}, nil
}

// frame reads the admit job's frame and compares it, field by field, with what
// this job read and computed itself. What it does not compare (the change list,
// the state digests, the change-set, history and summary digests, the daily
// commits and their count) the gate computes again.
func (j *Job) frame(req request, profile knowledgegate.PublishedGateProfile) (knowledgegate.OnboardingReadiness, error) {
	var f knowledgegate.OnboardingReadiness
	refuse := func(what string) (knowledgegate.OnboardingReadiness, error) {
		return knowledgegate.OnboardingReadiness{}, Refusal("frame: " + what)
	}
	raw, err := j.Frame()
	if err != nil {
		return refuse("unreadable")
	}
	if len(raw) > MaxFrameBytes {
		return refuse("encoding")
	}
	if knowledgegate.CandidateDigest(raw) != j.In.FrameDigest {
		return refuse("digest")
	}
	// Exactly one canonical line.
	n := len(raw)
	if n < 2 || raw[n-1] != '\n' || decode(raw[:n-1], &f) != nil {
		return refuse("encoding")
	}
	if again, err := json.Marshal(f); err != nil || !bytes.Equal(again, raw[:n-1]) {
		return refuse("encoding")
	}
	if f.Schema != knowledgegate.OnboardingReadySchema {
		return refuse("schema")
	}
	r := f.Request
	b := r.AdmissionBinding
	msg, err := knowledgegate.SignedOnboardingV2Bytes(r)
	if err != nil {
		return refuse("record")
	}
	switch {
	case f.RequestDigest != knowledgegate.CandidateDigest(msg):
		return refuse("request digest")
	case f.KeyID != profile.KeyID:
		return refuse("key id")
	case !same(b.Profile, profile):
		return refuse("profile")
	case b.Export != req.export:
		return refuse("export")
	case b.UnsignedCommit != req.pull.HeadSHA:
		return refuse("unsigned commit")
	}
	if tree, err := j.API.CommitTree(req.pull.HeadSHA); err != nil || b.UnsignedTree != tree {
		return refuse("unsigned tree")
	}
	decided, derr := time.Parse(timeLayout, r.DecidedAt)
	notAfter, nerr := time.Parse(timeLayout, r.NotAfter)
	switch {
	case r.BatchID != req.draft.BatchID:
		return refuse("batch id")
	case r.CandidateID != req.draft.CandidateID:
		return refuse("candidate id")
	case r.Identity != profile.Identity:
		return refuse("identity")
	case r.Decision != knowledgegate.ApprovalDecisionApprove:
		return refuse("decision")
	case derr != nil || nerr != nil || notAfter.Sub(decided) != knowledgegate.MaxOnboardingValidity:
		return refuse("validity")
	// The limit of one batch is the limit of one day.
	case len(r.Projects) > knowledgegate.MaxBotProjectsDay:
		return refuse("project limit")
	case len(r.Projects) != len(req.draft.Projects):
		return refuse("projects")
	}
	for i, p := range r.Projects {
		if p.Kind != knowledgegate.OnboardingKindNew || !same(p, req.draft.Projects[i]) {
			return refuse("projects")
		}
	}
	if sample, err := knowledgegate.AdmissionSample(r); err != nil || !slices.Equal(sample, r.Sample) {
		return refuse("sample")
	}
	return f, nil
}

// stillCurrent is asked directly before the key.
func (j *Job) stillCurrent(req request, r knowledgegate.OnboardingRecordV2) error {
	if tip, err := j.API.BranchCommit(mainBranch); err != nil || tip != j.In.SHA {
		return Refusal("tip moved")
	}
	p, err := j.pull()
	if err != nil {
		return err
	}
	if p.Number != req.pull.Number || p.HeadSHA != req.pull.HeadSHA {
		return Refusal("request head moved")
	}
	decided, err := time.Parse(timeLayout, r.DecidedAt)
	if now := j.Now(); err != nil || decided.After(now) || now.Sub(decided) > MaxFrameAge {
		return Refusal("frame age")
	}
	return nil
}

// sign reads the key, signs the compared record, checks the signature with the
// pinned public key and wipes what it read.
func (j *Job) sign(r knowledgegate.OnboardingRecordV2, pin pinned) ([]byte, error) {
	refuse := Refusal("key")
	msg, err := knowledgegate.SignedOnboardingV2Bytes(r)
	if err != nil {
		return nil, Refusal("frame: record")
	}
	input := make([]byte, knowledgegate.MaxApprovalKeyBytes+1)
	defer wipe(input)
	n, err := io.ReadFull(j.Key, input)
	if (err != nil && err != io.ErrUnexpectedEOF) || n > knowledgegate.MaxApprovalKeyBytes {
		return nil, refuse
	}
	parse := j.parseKey
	if parse == nil {
		parse = knowledgegate.ParseApprovalPrivateKey
	}
	key, err := parse(input[:n])
	defer wipe(key)
	if err != nil || len(key) != ed25519.PrivateKeySize ||
		knowledgegate.ApprovalKeyID(key.Public().(ed25519.PublicKey)) != pin.profile.KeyID {
		return nil, refuse
	}
	signature := ed25519.Sign(key, msg)
	if !ed25519.Verify(pin.public, msg, signature) {
		return nil, refuse
	}
	out, err := json.MarshalIndent(knowledgegate.OnboardingEnvelopeV2{
		Schema: knowledgegate.OnboardingSchemaV2, Record: r, KeyID: pin.profile.KeyID,
		Signature: base64.StdEncoding.EncodeToString(signature),
	}, "", "  ")
	if err != nil {
		return nil, Refusal("encoding")
	}
	return append(out, '\n'), nil
}

// decode reads one JSON value with no unknown or repeated member.
func decode(raw []byte, v any) error {
	if err := strictjson.Check(raw); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return Refusal("trailing data")
	}
	return nil
}

// same compares two values by their canonical JSON.
func same(a, b any) bool {
	x, e := json.Marshal(a)
	y, f := json.Marshal(b)
	return e == nil && f == nil && bytes.Equal(x, y)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
