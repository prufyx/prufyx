// SPDX-License-Identifier: AGPL-3.0-only

package botsigner

// The checks of kind "onboarding" that run before the supervisor. Every
// unknown state refuses or fails; no text of the input or of a file is echoed.

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

const (
	maxOnboardingDraft = 1 << 20
	maxAuditBytes      = 16 << 20
	maxDaily           = 300
	maxProjects        = 15
	maxBatchesWeek     = 14
	maxProjectsWeek    = 210
	keyMargin          = 4 * 24 * time.Hour
	auditWindow        = 7 * 24 * time.Hour
	timeLayout         = "2006-01-02T15:04:05Z"
)

var (
	branchRE   = regexp.MustCompile(`^factory/onboarding/(ob-[0-9]{8}-[1-9][0-9]{0,2})$`)
	batchIDRE  = regexp.MustCompile(`^ob-[0-9]{8}-[1-9][0-9]{0,2}$`)
	sha256RE   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hash40RE   = regexp.MustCompile(`^[0-9a-f]{40}$`)
	authorRE   = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:\[bot\])?$`)
	topMembers = []string{"kind", "pr", "branch", "base", "head", "draft", "export", "daily"}
	expMembers = []string{"planDigest", "manifestDigest", "draftDigest", "factsDigest", "bundleDigest", "exportLineHash", "publicLineHash"}
	dayMembers = []string{"sha", "parent", "author"}
	errBadReq  = errors.New("request")
)

func exactMembers(m map[string]json.RawMessage, names []string) bool {
	if len(m) != len(names) {
		return false
	}
	for _, n := range names {
		if _, ok := m[n]; !ok {
			return false
		}
	}
	return true
}

func strictInto(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil || dec.More() {
		return errBadReq
	}
	return nil
}

// ParseOnboardingRequest reads the request strictly: exact members, exact
// shapes, the cap of this kind.
func ParseOnboardingRequest(raw []byte) (OnboardingRequest, error) {
	var r OnboardingRequest
	if len(raw) > MaxOnboardingRequestBytes || strictjson.Check(raw) != nil {
		return r, errBadReq
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || !exactMembers(top, topMembers) {
		return r, errBadReq
	}
	var exp map[string]json.RawMessage
	var days []map[string]json.RawMessage
	if json.Unmarshal(top["export"], &exp) != nil || !exactMembers(exp, expMembers) ||
		json.Unmarshal(top["daily"], &days) != nil || days == nil || len(days) > maxDaily {
		return r, errBadReq
	}
	for _, d := range days {
		if !exactMembers(d, dayMembers) {
			return r, errBadReq
		}
	}
	if strictInto(raw, &r) != nil || r.Daily == nil {
		return OnboardingRequest{}, errBadReq
	}
	e := r.Export
	ok := r.Kind == kindOnboarding && r.PR >= 1 && r.PR <= maxPR && hash40RE.MatchString(r.Base) && hash40RE.MatchString(r.Head) &&
		r.Draft != "" && hash40RE.MatchString(e.ExportLineHash) && hash40RE.MatchString(e.PublicLineHash)
	for _, d := range []string{e.PlanDigest, e.ManifestDigest, e.DraftDigest, e.FactsDigest, e.BundleDigest} {
		ok = ok && sha256RE.MatchString(d)
	}
	for _, d := range r.Daily {
		ok = ok && hash40RE.MatchString(d.SHA) && (d.Parent == nil || hash40RE.MatchString(*d.Parent)) && (d.Author == nil || authorRE.MatchString(*d.Author))
	}
	if !ok {
		return OnboardingRequest{}, errBadReq
	}
	if _, ok := decodeDraft(r.Draft); !ok {
		return OnboardingRequest{}, errBadReq
	}
	return r, nil
}

// decodeDraft decodes the one canonical encoding of the draft: the decoder
// skips line breaks, so the text must equal the encoding of what it decodes to.
func decodeDraft(s string) ([]byte, bool) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return b, err == nil && base64.StdEncoding.EncodeToString(b) == s
}

func fail(code int, line string) OnboardingResult { return OnboardingResult{Code: code, Line: line} }

func policy(line string) OnboardingResult { return fail(ExitPolicy, line) }

// draftFile is the part of the draft this layer reads.
type draftFile struct {
	BatchID     string `json:"batchId"`
	CandidateID string `json:"candidateId"`
	Projects    []struct {
		Kind string `json:"kind"`
	} `json:"projects"`
}

// auditEntry is what the counter needs of one log line.
type auditEntry struct {
	at       time.Time
	kind     string
	result   string
	batch    string
	projects int
}

// member decodes one member that must be present and not null: a null or a
// missing member would otherwise read as the zero value and undercount.
func member[T any](m map[string]json.RawMessage, name string) (T, bool) {
	var p *T
	if json.Unmarshal(m[name], &p) != nil || p == nil {
		var zero T
		return zero, false
	}
	return *p, true
}

// readAudit reads the whole log under the checks of a root 0600 regular file;
// any line that does not decode, or lies in the future, fails it. It returns
// the identity of the file it read: the path must still be that file when the
// log is appended to.
func (e Env) readAudit(path string, now time.Time) ([]auditEntry, os.FileInfo, error) {
	if err := e.checkAncestors(path, "audit log"); err != nil {
		return nil, nil, err
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, nil, errBadReq
	}
	raw, err := e.rootFile(path, "audit log", maxAuditBytes, true)
	if err != nil {
		return nil, nil, err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(before, after) {
		return nil, nil, errBadReq
	}
	if len(raw) == 0 {
		return nil, after, nil
	}
	if raw[len(raw)-1] != '\n' {
		return nil, nil, errBadReq
	}
	var out []auditEntry
	for _, line := range strings.Split(string(raw[:len(raw)-1]), "\n") {
		var m map[string]json.RawMessage
		if strictjson.Check([]byte(line)) != nil || json.Unmarshal([]byte(line), &m) != nil || m == nil {
			return nil, nil, errBadReq
		}
		ts, ok1 := member[string](m, "time")
		kind, ok2 := member[string](m, "kind")
		t, terr := time.Parse(timeLayout, ts)
		if !ok1 || !ok2 || terr != nil || t.After(now) || !contains(pauseTokens, kind) {
			return nil, nil, errBadReq
		}
		ent := auditEntry{at: t, kind: kind}
		if kind == kindOnboarding {
			var ok3, ok4, ok5 bool
			ent.result, ok3 = member[string](m, "result")
			ent.batch, ok4 = member[string](m, "batchId")
			ent.projects, ok5 = member[int](m, "projects")
			signed := ent.result == "signed"
			if !ok3 || !ok4 || !ok5 || !batchIDRE.MatchString(ent.batch) || (!signed && ent.result != "refused") ||
				ent.projects < 0 || (signed && ent.projects < 1) {
				return nil, nil, errBadReq
			}
		}
		out = append(out, ent)
	}
	return out, after, nil
}

// buildInfoFrom reads the build stamp: a build without exactly one revision is
// not stamped, and a missing or odd modified flag counts as modified.
func buildInfoFrom(bi *debug.BuildInfo, ok bool, image []byte) BuildInfo {
	b := BuildInfo{Modified: true}
	if len(image) > 0 {
		sum := sha256.Sum256(image)
		b.ExecSHA256 = "sha256:" + hex.EncodeToString(sum[:])
	}
	if !ok || bi == nil {
		return b
	}
	rev, modified, revs, mods := "", "", 0, 0
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			rev, revs = s.Value, revs+1
		case "vcs.modified":
			modified, mods = s.Value, mods+1
		}
	}
	if revs != 1 || rev == "" {
		return b
	}
	b.Stamped, b.Revision, b.Modified = true, rev, mods != 1 || modified != "false"
	return b
}

// sameFile reports whether path still names the open file.
func sameFile(f *os.File, path string) bool {
	have, err := f.Stat()
	now, err2 := os.Lstat(path)
	return err == nil && err2 == nil && os.SameFile(have, now)
}

// dirsOK holds the three key directories: absolute, clean and all different.
func (c OnboardingConfig) dirsOK() bool {
	dirs := []string{c.OnboardingKeyDir, c.ApprovalKeyDir, c.GatePathsKeyDir}
	for i, d := range dirs {
		if d == "" || !filepath.IsAbs(d) || filepath.Clean(d) != d || contains(dirs[:i], d) {
			return false
		}
	}
	return loginRE.MatchString(c.Identity)
}

// checkPinnedKey applies the key rules to the key file fetched at base.
func checkPinnedKey(file []byte, cfg OnboardingConfig, keyID string, now time.Time) bool {
	keys, err := knowledgegate.ParseApprovalKeysAt(file, now)
	if err != nil {
		return false
	}
	listed := false
	for _, b := range keys.Bots {
		listed = listed || b == cfg.Identity
	}
	if !listed {
		return false
	}
	active := 0
	for _, k := range keys.Keys {
		if k.Tier != knowledgegate.ApprovalTierOnboardingBot {
			continue
		}
		until, err := time.Parse(time.RFC3339, k.NotAfter)
		if err != nil {
			return false
		}
		if !now.Before(until) {
			continue
		}
		active++
		if active > 1 || len(k.Kinds) != 0 || k.KeyID != keyID || until.Sub(now) <= keyMargin || (k.Identity != "" && k.Identity != cfg.Identity) {
			return false
		}
	}
	return active == 1
}

type onboardingAudit struct {
	Time             string `json:"time"`
	Kind             string `json:"kind"`
	Result           string `json:"result"`
	BatchID          string `json:"batchId"`
	PR               int    `json:"pr"`
	Base             string `json:"base"`
	Head             string `json:"head"`
	DraftDigest      string `json:"draftDigest"`
	RequestDigest    string `json:"requestDigest"`
	OutputDigest     string `json:"outputDigest"`
	Projects         int    `json:"projects"`
	KeyID            string `json:"keyId"`
	BuildRevision    string `json:"buildRevision"`
	ExecutableSHA256 string `json:"executableSha256"`
}

// SignOnboarding handles one request of the kind.
func (e Env) SignOnboarding(cfg OnboardingConfig, d OnboardingDeps, raw []byte) (res OnboardingResult) {
	// A panic anywhere below releases nothing and names nothing.
	defer func() {
		if recover() != nil {
			res = fail(ExitInternal, LineInternal)
		}
	}()
	if e.Now == nil || e.OwnerOf == nil || d.Git == nil || d.Sup == nil || d.TryLock == nil || d.Sweep == nil {
		return fail(ExitInternal, LineInternal)
	}
	release, ok := d.TryLock()
	if !ok || release == nil {
		if ok {
			return fail(ExitInternal, LineInternal)
		}
		return fail(ExitBusy, LineBusy)
	}
	defer release()
	now := e.Now().UTC().Truncate(time.Second)

	req, err := ParseOnboardingRequest(raw)
	if err != nil {
		return policy(LineRequest)
	}
	m := branchRE.FindStringSubmatch(req.Branch)
	if m == nil {
		return policy(LineBranch)
	}
	draft, ok := decodeDraft(req.Draft)
	if !ok || len(draft) > maxOnboardingDraft {
		return policy(LineRequest)
	}
	if sum := sha256.Sum256(draft); req.Export.DraftDigest != "sha256:"+hex.EncodeToString(sum[:]) {
		return policy(LineDraftDigest)
	}
	var top map[string]json.RawMessage
	var df draftFile
	if strictjson.Check(draft) != nil || json.Unmarshal(draft, &top) != nil || !exactMembers(top, []string{"batchId", "candidateId", "projects"}) || json.Unmarshal(draft, &df) != nil {
		return policy(LineRequest)
	}
	if df.BatchID != m[1] || !batchIDRE.MatchString(df.BatchID) {
		return policy(LineBatchID)
	}
	if df.CandidateID != "pr-"+strconv.Itoa(req.PR) {
		return policy(LineCandidate)
	}
	if n := len(df.Projects); n < 1 || n > maxProjects {
		return policy(LineProjects)
	}
	for _, p := range df.Projects {
		if p.Kind != knowledgegate.OnboardingKindNew {
			return policy(LineProjects)
		}
	}

	// Local counter and reused id, before any fetch.
	entries, counted, err := e.readAudit(cfg.AuditLog, now)
	if err != nil {
		return fail(ExitInternal, LineAudit)
	}
	batches, projects := 0, 0
	for _, a := range entries {
		if a.kind != kindOnboarding {
			continue
		}
		if a.batch == df.BatchID {
			return policy(LineBatchReused)
		}
		if a.result == "signed" && a.at.After(now.Add(-auditWindow)) {
			batches++
			// Saturate: two huge values in the log must not wrap the sum.
			if a.projects > maxProjectsWeek+1-projects {
				projects = maxProjectsWeek + 1
			} else {
				projects += a.projects
			}
		}
	}
	if batches+1 > maxBatchesWeek || projects+len(df.Projects) > maxProjectsWeek {
		return policy(LineLocalCap)
	}

	// The onboarding key, in its own directory, apart from both approval keys.
	if !cfg.dirsOK() {
		return policy(LineKey)
	}

	// The pause list is read before the key is opened and before the network
	// is touched, and again just before the supervisor.
	if p, err := e.paused(cfg.PauseKindsFile, kindOnboarding); p || err != nil {
		return policy(LinePaused)
	}
	// Only the public entry is read here, for the key id; the private key is
	// opened once, to sign.
	pe, err := e.publicEntry(cfg)
	if err != nil {
		return policy(LineKey)
	}

	// A process of the dropped uid left from an earlier call owns the store and
	// could change what the checks below read: none may be alive.
	if d.Sweep() != nil {
		return fail(ExitInternal, LineInternal)
	}
	f, err := d.Git.Fetch(req.Branch)
	if err != nil {
		return fail(ExitInternal, LineFetch)
	}
	if f.Base != req.Base || f.Head != req.Head {
		return policy(LineRefMoved)
	}
	for _, n := range append(append([]string(nil), f.BaseBatchFiles...), f.HeadBatchFiles...) {
		if n == df.BatchID+".json" {
			return policy(LineBatchReused)
		}
	}
	if cfg.KeysPin == "" || knowledgegate.ApprovalKeysDigest(f.KeysFile) != cfg.KeysPin {
		return policy(LineKeysPin)
	}
	if !checkPinnedKey(f.KeysFile, cfg, pe.KeyID, now) {
		return policy(LineKey)
	}

	b := d.Build
	if !b.Stamped || b.Modified || !hash40RE.MatchString(b.Revision) || !sha256RE.MatchString(b.ExecSHA256) {
		return policy(LineBuild)
	}
	if anc, err := d.Git.IsAncestor(b.Revision, f.Base); err != nil || !anc {
		return policy(LineBuild)
	}
	if eq, err := d.Git.BlobsEqual(b.Revision, f.Base, PinnedGateBlobs); err != nil || !eq {
		return policy(LineBuild)
	}

	// The audit log is opened and checked before the supervisor runs, so an
	// open failure cannot happen after a signature exists. It is never created
	// here, and it must be the file that was counted.
	audit, err := e.openAudit(cfg.AuditLog, false)
	if err != nil {
		return fail(ExitInternal, LineAudit)
	}
	defer audit.Close()
	if have, serr := audit.Stat(); serr != nil || !os.SameFile(have, counted) {
		return fail(ExitInternal, LineAudit)
	}
	if p, err := e.paused(cfg.PauseKindsFile, kindOnboarding); p || err != nil {
		return policy(LinePaused)
	}

	// The supervisor and its child use the one store the fetch made; a source
	// without a store hands over an empty one and the supervisor refuses.
	gitDir := ""
	if s, ok := d.Git.(interface{ GitDir() string }); ok {
		gitDir = s.GitDir()
	}
	out, err := d.Sup.Run(SupervisorInput{
		Request: req, Draft: draft, Fetched: f, KeyDir: cfg.OnboardingKeyDir, KeyID: pe.KeyID, Pin: cfg.KeysPin,
		Identity: cfg.Identity, BuildRevision: b.Revision, ExecSHA256: b.ExecSHA256, GitDir: gitDir,
	})
	switch {
	case errors.Is(err, ErrSupStale):
		return fail(ExitStale, LineStale)
	case errors.Is(err, ErrSupAdmission):
		return fail(ExitAdmission, LineAdmission)
	case errors.Is(err, ErrSupChild):
		return fail(ExitInternal, LineChild)
	case errors.Is(err, ErrSupFrame):
		return fail(ExitInternal, LineFrame)
	case errors.Is(err, ErrSupTimeout):
		return fail(ExitInternal, LineTimeout)
	case errors.Is(err, ErrSupPaused):
		return policy(LinePaused)
	case errors.Is(err, ErrSupKey):
		return policy(LineKey)
	case err != nil || len(out) == 0:
		return fail(ExitInternal, LineInternal)
	}

	sum, outSum := sha256.Sum256(raw), sha256.Sum256(out)
	line, err := json.Marshal(onboardingAudit{
		Time: e.Now().UTC().Truncate(time.Second).Format(timeLayout), Kind: kindOnboarding, Result: "signed", BatchID: df.BatchID,
		PR: req.PR, Base: f.Base, Head: f.Head, DraftDigest: req.Export.DraftDigest, RequestDigest: "sha256:" + hex.EncodeToString(sum[:]),
		OutputDigest: "sha256:" + hex.EncodeToString(outSum[:]),
		Projects:     len(df.Projects), KeyID: pe.KeyID, BuildRevision: b.Revision, ExecutableSHA256: b.ExecSHA256,
	})
	if err != nil {
		return fail(ExitInternal, LineAudit)
	}
	line = append(line, '\n')
	// A short write leaves a line without its final newline; every later run
	// then fails closed with the audit line until the owner repairs the log.
	write := e.WriteAudit
	if write == nil {
		write = func(w io.Writer, b []byte) (int, error) { return w.Write(b) }
	}
	if n, err := write(audit, line); err != nil || n != len(line) || audit.Sync() != nil {
		return fail(ExitInternal, LineAudit)
	}
	// The line went to the open file: it counts only if the path still names it.
	if !sameFile(audit, cfg.AuditLog) {
		return fail(ExitInternal, LineAudit)
	}
	return OnboardingResult{Out: out}
}
