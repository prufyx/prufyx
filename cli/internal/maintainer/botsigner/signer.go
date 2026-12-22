// SPDX-License-Identifier: AGPL-3.0-only

// Package botsigner is the root-owned signing helper of the approval bots. It
// reads one request, checks it against fixed rules, signs one approval record
// with a key that lives in a root-only directory and prints the approval file
// the gate expects to be committed. It never prints, logs or returns key
// material: every error is a fixed message that carries no input and no file
// content. It uses no network and no GitHub access.
//
// What a signature covers is what the gate's own SignedApprovalBytes returns:
// the approval domain string followed by the record's compact JSON (base and
// candidate digests, candidate id, decision time, identity, pack, rule id,
// scope and subject). The gate record has no field for a commit id. The
// signature binds the candidate digest (the bytes at the head the caller read)
// and the candidate id. For rule, lineAttestation and member the helper puts
// the pull request and the head into the candidate id, but the gate does not
// compare that id with the head of its run, so there the head is an audit
// fact, not a gate check. A gate-side comparison is a separate change.
package botsigner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/maintainer/knowledgegate"
	"github.com/prufyx/prufyx/cli/internal/strictjson"
)

const (
	// MaxRequestBytes is the per-run request size cap.
	MaxRequestBytes = 4 << 10

	maxPauseBytes = 1 << 10
	maxPubBytes   = 4 << 10
	rootUID       = 0
	maxPR         = 999999999
	tierBot       = "approval-bot"

	kindRule            = "rule"
	kindLineAttestation = "lineAttestation"
	kindMember          = "member"
	kindRepinBaseline   = "repinBaseline"
	kindGatePaths       = "gatePaths"
)

// The kinds each key may sign. The approval key signs the first list only, the
// gatePaths key the second only; every other kind (pathPolicy, batch,
// onboarding, automation) is refused whatever the key file says.
var (
	approvalKeyKinds  = []string{kindRule, kindLineAttestation, kindMember, kindRepinBaseline}
	gatePathsKeyKinds = []string{kindGatePaths}
)

// pauseTokens are the tokens the gate's pause list knows. A list with any
// other token pauses every kind.
var pauseTokens = []string{kindRule, kindLineAttestation, kindMember, kindRepinBaseline, "pathPolicy", "batch", kindGatePaths, "onboarding", "automation"}

// subjectsOf maps a kind to the record subjects it may name.
var subjectsOf = map[string][]string{
	kindRule:            {""},
	kindLineAttestation: {knowledgegate.ApprovalSubjectLineAttestation},
	kindMember:          {knowledgegate.ApprovalSubjectRegistry, knowledgegate.ApprovalSubjectServed, knowledgegate.ApprovalSubjectDistributions},
	kindRepinBaseline:   {knowledgegate.ApprovalSubjectRepinBaseline},
	kindGatePaths:       {knowledgegate.ApprovalSubjectGatePaths},
}

var (
	headRE  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	loginRE = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	nameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// Env holds the seams: the clock and the owner check. Tests replace both; the
// production values are ProductionEnv.
type Env struct {
	Now     func() time.Time
	OwnerOf func(fs.FileInfo) (uint32, bool)
	// AncestorTop is the topmost directory whose ownership and mode are
	// checked above a key directory, the pause file and the audit log ("/" when
	// empty; tests set a temporary root).
	AncestorTop string
	// WriteAudit writes the audit line (nil: a plain write). Tests inject a
	// failing writer.
	WriteAudit func(w io.Writer, line []byte) (int, error)
}

// ProductionEnv is the real clock and the kernel's owner of a file.
func ProductionEnv() Env { return Env{Now: time.Now, OwnerOf: fileOwner} }

// checkAncestors requires every directory above path, up to AncestorTop, to
// be a real directory (no link) owned by root and not writable by group or
// others. A path outside AncestorTop is refused.
func (e Env) checkAncestors(path, label string) error {
	top := e.AncestorTop
	if top == "" {
		top = "/"
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || (top != "/" && !strings.HasPrefix(path, top+"/")) {
		return refuse(label + ": path is not under the checked root")
	}
	for d := filepath.Dir(path); ; d = filepath.Dir(d) {
		fi, err := os.Lstat(d)
		if err != nil || !fi.IsDir() {
			return refuse(label + ": a parent is not a plain directory")
		}
		if uid, ok := e.OwnerOf(fi); !ok || uid != rootUID {
			return refuse(label + ": a parent is not owned by root")
		}
		if fi.Mode().Perm()&0o022 != 0 {
			return refuse(label + ": a parent is writable by group or others")
		}
		if d == top || d == filepath.Dir(d) {
			return nil
		}
	}
}

// Config is what the flags carry. Every field is required and absolute.
type Config struct {
	ApprovalKeyDir  string
	GatePathsKeyDir string
	PauseKindsFile  string
	AuditLog        string
}

// Request is the input file: exactly the fields below, nothing else.
type Request struct {
	Kind string `json:"kind"`
	// Subject names the record subject; it may be left out when the kind has
	// one subject (member needs it).
	Subject string `json:"subject,omitempty"`
	// Head is the exact commit the approval is for (40 lowercase hex).
	Head            string `json:"head"`
	PR              int    `json:"pr"`
	Pack            string `json:"pack"`
	RuleID          string `json:"ruleId"`
	Scope           string `json:"scope,omitempty"`
	BaseDigest      string `json:"baseDigest"`
	CandidateDigest string `json:"candidateDigest"`
}

// refusal is an error with a fixed text. Nothing from the input or from a
// file is ever added to one.
type refusal string

func (r refusal) Error() string { return string(r) }

func refuse(s string) error { return refusal(s) }

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// parseRequest reads the request strictly. Errors never carry the input.
func parseRequest(raw []byte) (Request, error) {
	var r Request
	if len(raw) > MaxRequestBytes {
		return r, refuse("request is larger than the size cap")
	}
	bad := refuse("request is not a valid request")
	if err := strictjson.Check(raw); err != nil {
		return r, bad
	}
	// Member names must be spelled exactly: the struct decoder would also
	// accept "KIND" for "kind".
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil || members == nil {
		return Request{}, bad
	}
	for name := range members {
		if !contains(requestMembers, name) {
			return Request{}, bad
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || dec.More() {
		return Request{}, bad
	}
	return r, nil
}

var requestMembers = []string{"kind", "subject", "head", "pr", "pack", "ruleId", "scope", "baseDigest", "candidateDigest"}

// rootFile opens path without following a link, checks the open file (a plain
// file owned by root, mode exactly 0600 when exact is set, else not writable
// by group or others, no special bits) and reads at most max bytes. The
// returned bytes are the caller's to wipe.
func (e Env) rootFile(path, label string, max int64, exact bool) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|noFollow, 0)
	if err != nil {
		return nil, refuse(label + ": cannot be opened")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, refuse(label + ": not a plain file")
	}
	if uid, ok := e.OwnerOf(fi); !ok || uid != rootUID {
		return nil, refuse(label + ": not owned by root")
	}
	special := fi.Mode() & (os.ModeSetuid | os.ModeSetgid | os.ModeSticky)
	perm := fi.Mode().Perm()
	if special != 0 || (exact && perm != 0o600) || (!exact && perm&0o022 != 0) {
		return nil, refuse(label + ": wrong mode")
	}
	// The buffer is sized from the file, so no read grows and copies it and the
	// caller's wipe covers every copy; one more byte must not exist.
	if fi.Size() < 0 || fi.Size() > max {
		return nil, refuse(label + ": unreadable or too large")
	}
	raw := make([]byte, fi.Size())
	if _, err := io.ReadFull(f, raw); err != nil {
		wipe(raw)
		return nil, refuse(label + ": unreadable or too large")
	}
	var extra [1]byte
	if n, _ := f.Read(extra[:]); n != 0 {
		wipe(raw)
		extra[0] = 0
		return nil, refuse(label + ": unreadable or too large")
	}
	return raw, nil
}

// checkDir requires a real directory (not a link) owned by root with mode 0700.
func (e Env) checkDir(dir, label string) error {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return refuse(label + ": not a plain directory")
	}
	if uid, ok := e.OwnerOf(fi); !ok || uid != rootUID {
		return refuse(label + ": not owned by root")
	}
	if fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o700 {
		return refuse(label + ": wrong mode")
	}
	return nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// paused reads the pause list file and reports whether kind is paused. The file
// must exist and be readable (else everything is paused: the caller refuses). A
// list that is not exactly comma-separated known tokens pauses every kind; an
// empty list pauses nothing.
func (e Env) paused(path, kind string) (bool, error) {
	if err := e.checkAncestors(path, "pause list"); err != nil {
		return true, err
	}
	raw, err := e.rootFile(path, "pause list", maxPauseBytes, false)
	if err != nil {
		return true, err
	}
	list := strings.TrimRight(string(raw), "\r\n")
	if list == "" {
		return false, nil
	}
	for _, tok := range strings.Split(list, ",") {
		if !contains(pauseTokens, tok) {
			return true, nil
		}
		if tok == kind {
			return true, nil
		}
	}
	return false, nil
}

// pubEntry is the public entry next to a key: <name>.pub.json.
type pubEntry struct {
	KeyID     string   `json:"keyId"`
	PublicKey string   `json:"publicKey"`
	NotAfter  string   `json:"notAfter"`
	Tier      string   `json:"tier"`
	Kinds     []string `json:"kinds"`
	Identity  string   `json:"identity"`
}

// readEntry checks the key directory and reads the one public entry in it: the
// single <name>.pub.json names the key file <name>.
func (e Env) readEntry(dir string) (string, pubEntry, error) {
	var none pubEntry
	if err := e.checkAncestors(dir, "key directory"); err != nil {
		return "", none, err
	}
	if err := e.checkDir(dir, "key directory"); err != nil {
		return "", none, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", none, refuse("key directory: unreadable")
	}
	name := ""
	for _, ent := range ents {
		if n, ok := strings.CutSuffix(ent.Name(), ".pub.json"); ok {
			if name != "" {
				return "", none, refuse("key directory: more than one public entry")
			}
			name = n
		}
	}
	if !nameRE.MatchString(name) {
		return "", none, refuse("key directory: no valid public entry")
	}
	pubRaw, err := e.rootFile(dir+"/"+name+".pub.json", "public entry", maxPubBytes, false)
	if err != nil {
		return "", none, err
	}
	var pe pubEntry
	dec := json.NewDecoder(bytes.NewReader(pubRaw))
	dec.DisallowUnknownFields()
	if strictjson.Check(pubRaw) != nil || dec.Decode(&pe) != nil || dec.More() {
		return "", none, refuse("public entry: not valid")
	}
	return name, pe, nil
}

// entryProblem returns the reason a public entry is not the entry of pub for
// kind and tier, or "" when it is: the entry must be the key's own, unexpired,
// of the given tier, and its kinds must be within allowed and include kind.
func (e Env) entryProblem(pe pubEntry, pub ed25519.PublicKey, allowed []string, kind, tier string) string {
	notAfter, terr := time.Parse(time.RFC3339, pe.NotAfter)
	switch {
	case pe.Tier != tier:
		return "public entry: wrong tier"
	case pe.KeyID != knowledgegate.ApprovalKeyID(pub) || pe.PublicKey != hex.EncodeToString(pub):
		return "public entry: does not belong to the key"
	case !loginRE.MatchString(pe.Identity):
		return "public entry: bad identity"
	case terr != nil || !e.Now().UTC().Before(notAfter):
		return "public entry: key expired"
	case len(pe.Kinds) == 0 || !contains(pe.Kinds, kind):
		return "public entry: kind not registered for this key"
	}
	for _, k := range pe.Kinds {
		if !contains(allowed, k) {
			return "public entry: names a kind this helper does not sign with this key"
		}
	}
	return ""
}

// loadKey reads the one key of a key directory, after readEntry and entryProblem
// are satisfied for the key's own public half. It returns the private key and
// its public entry.
func (e Env) loadKey(dir string, allowed []string, kind, tier string) (ed25519.PrivateKey, pubEntry, error) {
	var none pubEntry
	name, pe, err := e.readEntry(dir)
	if err != nil {
		return nil, none, err
	}
	keyRaw, err := e.rootFile(dir+"/"+name, "key file", knowledgegate.MaxApprovalKeyBytes, true)
	if err != nil {
		return nil, none, err
	}
	key, err := knowledgegate.ParseApprovalPrivateKey(keyRaw)
	wipe(keyRaw)
	if err != nil {
		return nil, none, refuse("key file: not one Ed25519 private key")
	}
	if msg := e.entryProblem(pe, key.Public().(ed25519.PublicKey), allowed, kind, tier); msg != "" {
		wipe(key)
		return nil, none, refuse(msg)
	}
	return key, pe, nil
}

// auditLine is the one line appended per signature. It holds no key bytes.
type auditLine struct {
	Time            string `json:"time"`
	Kind            string `json:"kind"`
	Head            string `json:"head"`
	PR              int    `json:"pr"`
	Pack            string `json:"pack"`
	RuleID          string `json:"ruleId"`
	Subject         string `json:"subject"`
	BaseDigest      string `json:"baseDigest"`
	CandidateDigest string `json:"candidateDigest"`
	RequestDigest   string `json:"requestDigest"`
	KeyID           string `json:"keyId"`
}

// openAudit opens the log append-only, never through a link, and checks the
// open file: plain, root, mode exactly 0600. A missing log is created only
// when create is set; the onboarding kind never creates its log.
func (e Env) openAudit(path string, create bool) (*os.File, error) {
	if err := e.checkAncestors(path, "audit log"); err != nil {
		return nil, err
	}
	flags := os.O_WRONLY | os.O_APPEND | noFollow
	if create {
		flags |= os.O_CREATE
	}
	f, err := os.OpenFile(path, flags, 0o600)
	if err != nil {
		return nil, refuse("audit log: cannot be opened")
	}
	fi, err := f.Stat()
	uid, ok := uint32(0), false
	if err == nil {
		uid, ok = e.OwnerOf(fi)
	}
	if err != nil || !fi.Mode().IsRegular() || !ok || uid != rootUID || fi.Mode()&(os.ModePerm|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0o600 {
		f.Close()
		return nil, refuse("audit log: not a plain root-owned 0600 file")
	}
	return f, nil
}

// Sign checks the request against the rules and returns the approval file.
// raw is the exact request. The audit line is written before anything is
// returned; when it cannot be written nothing is returned.
func (e Env) Sign(cfg Config, raw []byte) ([]byte, error) {
	req, err := parseRequest(raw)
	if err != nil {
		return nil, err
	}
	var dir string
	var allowed []string
	switch {
	case contains(approvalKeyKinds, req.Kind):
		dir, allowed = cfg.ApprovalKeyDir, approvalKeyKinds
	case contains(gatePathsKeyKinds, req.Kind):
		dir, allowed = cfg.GatePathsKeyDir, gatePathsKeyKinds
	default:
		return nil, refuse("kind is not allowed for any key")
	}
	if !headRE.MatchString(req.Head) {
		return nil, refuse("head is not 40 lowercase hex digits")
	}
	if req.PR < 1 || req.PR > maxPR {
		return nil, refuse("pull request number out of range")
	}
	subjects := subjectsOf[req.Kind]
	subject := req.Subject
	if subject == "" && len(subjects) == 1 {
		subject = subjects[0]
	}
	if !contains(subjects, subject) || (req.Kind == kindMember && req.Subject == "") {
		return nil, refuse("subject does not belong to the kind")
	}
	if req.Kind != kindGatePaths && req.Pack == knowledgegate.GatePathsPack {
		return nil, refuse("pack is reserved for the gatePaths kind")
	}
	pr := "pr-" + strconv.Itoa(req.PR)
	candidateID := pr + "-" + req.Head
	switch req.Kind {
	case kindRepinBaseline:
		candidateID = req.RuleID
	case kindGatePaths:
		if req.RuleID != pr {
			return nil, refuse("gatePaths rule id must be pr-<number>")
		}
		candidateID = pr
	}

	if p, err := e.paused(cfg.PauseKindsFile, req.Kind); p || err != nil {
		if err != nil {
			return nil, err
		}
		return nil, refuse("signing is paused for this kind")
	}
	audit, err := e.openAudit(cfg.AuditLog, true)
	if err != nil {
		return nil, err
	}
	defer audit.Close()

	key, pe, err := e.loadKey(dir, allowed, req.Kind, tierBot)
	if err != nil {
		return nil, err
	}
	defer wipe(key)

	now := e.Now().UTC().Truncate(time.Second)
	rec := knowledgegate.ApprovalRecord{
		BaseDigest:      req.BaseDigest,
		CandidateDigest: req.CandidateDigest,
		CandidateID:     candidateID,
		DecidedAt:       now.Format("2006-01-02T15:04:05Z"),
		Decision:        knowledgegate.ApprovalDecisionApprove,
		Identity:        pe.Identity,
		Pack:            req.Pack,
		RuleID:          req.RuleID,
		Scope:           req.Scope,
		Subject:         subject,
	}
	msg, err := knowledgegate.SignedApprovalBytes(rec)
	if err != nil {
		return nil, refuse("request fields are out of range for the approval record")
	}
	env := knowledgegate.ApprovalEnvelope{
		Schema:    knowledgegate.ApprovalSchema,
		Record:    rec,
		KeyID:     pe.KeyID,
		Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)),
	}
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, refuse("cannot encode the approval")
	}
	out = append(out, '\n')
	if !selfVerify(out, key.Public().(ed25519.PublicKey)) {
		return nil, refuse("the signed approval does not verify")
	}

	sum := sha256.Sum256(raw)
	line, err := json.Marshal(auditLine{
		Time:            now.Format("2006-01-02T15:04:05Z"),
		Kind:            req.Kind,
		Head:            req.Head,
		PR:              req.PR,
		Pack:            req.Pack,
		RuleID:          req.RuleID,
		Subject:         subject,
		BaseDigest:      req.BaseDigest,
		CandidateDigest: req.CandidateDigest,
		RequestDigest:   "sha256:" + hex.EncodeToString(sum[:]),
		KeyID:           pe.KeyID,
	})
	if err != nil {
		return nil, refuse("cannot encode the audit line")
	}
	line = append(line, '\n')
	write := e.WriteAudit
	if write == nil {
		write = func(w io.Writer, b []byte) (int, error) { return w.Write(b) }
	}
	if n, err := write(audit, line); err != nil || n != len(line) || audit.Sync() != nil {
		return nil, refuse("audit log: cannot be written")
	}
	return out, nil
}

// selfVerify decodes the approval and checks its signature under pub.
func selfVerify(raw []byte, pub ed25519.PublicKey) bool {
	var env knowledgegate.ApprovalEnvelope
	if json.Unmarshal(raw, &env) != nil {
		return false
	}
	msg, err := knowledgegate.SignedApprovalBytes(env.Record)
	if err != nil {
		return false
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(env.Signature)
	return err == nil && ed25519.Verify(pub, msg, sig)
}
