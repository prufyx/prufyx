// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// ApprovalSubjectReleaseNotes is the subject of an owner approval for one
// release notes record (relnotes). It is a subject of its own: an approval of
// another subject with the same id or digest is not accepted for a notes
// record, and this one is accepted for nothing else.
//
// What the signed record binds, besides the signer, the decision and its time
// (as for every record approval):
//
//   - the subject itself (releaseNotes);
//   - the pack;
//   - the id, the component's approval id (NotesApprovalID);
//   - the scope, the component (pkg:github/owner/repository);
//   - the candidate digest, relnotes.RecordDigest of the exact record, which
//     covers the repository, every release with its tag, commit, text state
//     and text digest, and both dates;
//   - the base digest, relnotes.RecordDigest of the record the base holds for
//     the component, or the absent marker for a new record.
//
// Only a person signs it: an approval-bot or onboarding-bot key is refused in
// every mode (verifyApproval, SignApproval, botKindForSubject, the batch
// format and the command line).
const ApprovalSubjectReleaseNotes = "releaseNotes"

// notesApprovalIDRE is the form of an approval id of this subject: lower-case
// letters and digits, and "-" followed by two lower-case hex digits for every
// other byte of the component. It holds no slash, no dot and no upper case.
var notesApprovalIDRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[0-9a-f]{2})*$`)

// notesComponentRE is the component of a release notes record, as relnotes
// reads it: pkg:github/<owner>/<repository> in lower case.
var notesComponentRE = regexp.MustCompile(`^pkg:github/[a-z0-9][a-z0-9._-]{0,99}/[a-z0-9][a-z0-9._-]{0,99}$`)

// errNotesApprovalID is the refusal of a component that has no approval id.
var errNotesApprovalID = errors.New("the component has no release notes approval id")

// maxNotesApprovalID is the longest id an approval record may name (the length
// the approval format allows for any id). A component whose id would be longer
// has no approval and is refused with errNotesApprovalID.
const maxNotesApprovalID = 128

// NotesApprovalID is the id of the approval of the release notes record of a
// component, and the name of its file (<approvals>/<pack>/<id>.json). It is
// the part of the component after "pkg:github/" with every byte that is not a
// lower-case letter or a digit written as "-" and two lower-case hex digits
// ("-" itself too), so two components never share an id and no id is a path.
// A component that is not pkg:github/<owner>/<repository> in lower case, or
// whose id would be longer than an approval id may be, has none.
func NotesApprovalID(component string) (string, error) {
	if !notesComponentRE.MatchString(component) {
		return "", errNotesApprovalID
	}
	rest := strings.TrimPrefix(component, "pkg:github/")
	var b strings.Builder
	for i := 0; i < len(rest); i++ {
		switch c := rest[i]; {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9':
			b.WriteByte(c)
		default:
			// "-", ".", "_" and the one "/" (the expression above admits no
			// other byte).
			fmt.Fprintf(&b, "-%02x", c)
		}
	}
	id := b.String()
	if len(id) > maxNotesApprovalID {
		return "", fmt.Errorf("the component has no release notes approval id: its id would be %d bytes long, and the longest is %d (each of - . _ / counts three)", len(id), maxNotesApprovalID)
	}
	if !validNotesApprovalID(id) {
		return "", errNotesApprovalID
	}
	return id, nil
}

// validNotesApprovalID reports whether id has the form of a notes approval id.
func validNotesApprovalID(id string) bool {
	return id != "" && len(id) <= maxNotesApprovalID && notesApprovalIDRE.MatchString(id)
}

// notesRenewalLeftOut lists the fields of a release notes record a renewal may
// change: the read date and the end date. Every other field, one added to the
// record later too, is compared, so a change of it is a change that needs an
// approval by default.
var notesRenewalLeftOut = []string{"ReadAt", "ValidUntil"}

// notesRenewal reports whether head is a renewal of base: equal in every field
// but those of notesRenewalLeftOut, and both dates moving forward (or staying).
// Anything else is new, or a change, and needs the approval.
func notesRenewal(base, head relnotes.Record) bool {
	if base.Component == "" || base.Component != head.Component {
		return false
	}
	if !dateNotBefore(base.ReadAt, head.ReadAt) || !dateNotBefore(base.ValidUntil, head.ValidUntil) {
		return false
	}
	compared := head
	out, from := reflect.ValueOf(&compared).Elem(), reflect.ValueOf(base)
	for _, name := range notesRenewalLeftOut {
		field := out.FieldByName(name)
		if !field.IsValid() || !field.CanSet() {
			return false
		}
		field.Set(from.FieldByName(name))
	}
	a, errA := json.Marshal(compared)
	b, errB := json.Marshal(base)
	// Both comparisons must hold: the digest covers what the JSON shows, and
	// DeepEqual covers every field of the Go value, so a field the JSON would
	// leave out cannot move in a renewal.
	return errA == nil && errB == nil && bytes.Equal(a, b) && reflect.DeepEqual(compared, base)
}

// dateNotBefore reports whether to is a date that is not before from.
func dateNotBefore(from, to string) bool {
	f, errF := time.Parse("2006-01-02", from)
	t, errT := time.Parse("2006-01-02", to)
	return errF == nil && errT == nil && !t.Before(f)
}

// notesCandidate is the exact bytes an approval of the record binds: the
// record in its pack form, compact, so that their sha256 is
// relnotes.RecordDigest. The invalid record has none.
func notesCandidate(r relnotes.Record) ([]byte, error) {
	want, err := relnotes.RecordDigest(r)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	if CandidateDigest(raw) != want {
		return nil, errors.New("the record's bytes do not hash to its record digest")
	}
	return raw, nil
}

// VerifyNotesApproval checks one approval file for one release notes record at
// now: the record is head, base the record the base holds for the component
// (nil: none). It is VerifyRecordApproval with the subject, the id, the scope
// and the digests this subject binds; nothing else is checked here.
func VerifyNotesApproval(raw []byte, keys ApprovalKeys, pack string, base *relnotes.Record, head relnotes.Record, now time.Time) error {
	id, err := NotesApprovalID(head.Component)
	if err != nil {
		return fmt.Errorf("approval: %w", err)
	}
	candidate, err := notesCandidate(head)
	if err != nil {
		return fmt.Errorf("approval: the record cannot be bound: %w", err)
	}
	var baseBytes []byte
	if base != nil {
		if baseBytes, err = notesCandidate(*base); err != nil {
			return fmt.Errorf("approval: the base record cannot be bound: %w", err)
		}
	}
	return VerifyRecordApproval(raw, keys, pack, ApprovalSubjectReleaseNotes, id, head.Component, baseBytes, candidate, now)
}

// NotesApprovalSubject reads the release notes record of the approval id, from
// the pack files of the base and the head as the gate reads the pack's
// records. It refuses a pack without records, an id the head holds no record
// for, a record the change leaves as it is, and a renewal (only the dates
// moved forward): none of them needs an approval, and the gate refuses an
// approval file for them.
func NotesApprovalSubject(spec PackSpec, basePack, headPack []byte, id string) (ApprovalSubject, error) {
	if !validNotesApprovalID(id) {
		return ApprovalSubject{}, errors.New("the id is not a release notes approval id")
	}
	if !spec.Records {
		return ApprovalSubject{}, fmt.Errorf("pack %s carries no release notes records", spec.Name)
	}
	base, err := parsePack(spec, basePack)
	if err != nil {
		return ApprovalSubject{}, fmt.Errorf("base pack: %w", err)
	}
	head, err := parsePack(spec, headPack)
	if err != nil {
		return ApprovalSubject{}, fmt.Errorf("proposed pack: %w", err)
	}
	var h *record
	for _, r := range head.Records {
		if r.Section != sectionNotes || r.notes == nil {
			continue
		}
		if got, err := NotesApprovalID(r.notes.Component); err == nil && got == id {
			h = r
		}
	}
	if h == nil {
		return ApprovalSubject{}, fmt.Errorf("the proposed pack has no release notes record with the id %s", logSafe(id))
	}
	candidate, err := notesCandidate(*h.notes)
	if err != nil {
		return ApprovalSubject{}, err
	}
	s := ApprovalSubject{Kind: ApprovalSubjectReleaseNotes, Pack: spec.Name, RuleID: id, Scope: h.notes.Component, Candidate: candidate, Notes: h.notes}
	if b := base.Records[NotesRecordID(h.notes.Component)]; b != nil && b.notes != nil {
		switch {
		case bytes.Equal(b.Canonical, h.Canonical):
			return ApprovalSubject{}, fmt.Errorf("the record of %s is the same in the base and the proposed pack; there is nothing to approve", logSafe(h.notes.Component))
		case notesRenewal(*b.notes, *h.notes):
			return ApprovalSubject{}, fmt.Errorf("the change to the record of %s is a renewal (only the read date and the end date moved forward): it needs no approval, and the gate refuses an approval file for it", logSafe(h.notes.Component))
		}
		if s.Base, err = notesCandidate(*b.notes); err != nil {
			return ApprovalSubject{}, err
		}
		s.BaseNotes = b.notes
	}
	return s, nil
}

// NotesSummary is what a person is shown before the signature: the component,
// the repository, every release with its tag, address and text state, the
// dates and the digest the approval binds. Every value is escaped
// (logSafe); the addresses are computed, never taken from the file.
func NotesSummary(s ApprovalSubject) []string {
	if s.Notes == nil {
		return nil
	}
	r := s.Notes
	digest, err := relnotes.RecordDigest(*r)
	if err != nil {
		digest = "unreadable"
	}
	lines := []string{
		"release notes record to approve:",
		"  component   " + logSafe(r.Component),
		"  repository  " + logSafe(r.Repository),
		fmt.Sprintf("  read        %s, valid until %s", logSafe(r.ReadAt), logSafe(r.ValidUntil)),
		fmt.Sprintf("  releases    %d", len(r.Releases)),
	}
	for _, rel := range r.Releases {
		text := logSafe(rel.Text)
		if rel.TextDigest != "" {
			text += " " + logSafe(rel.TextDigest)
		}
		lines = append(lines, fmt.Sprintf("    %s  tag %s  commit %s  text %s", logSafe(rel.Version), logSafe(rel.Tag), logSafe(rel.Commit), text),
			"      address "+logSafe(relnotes.Address(r.Repository, rel.Tag)))
	}
	if s.BaseNotes != nil {
		lines = append(lines, "  the base holds a record of this component; this is a change of it, not a renewal")
	} else {
		lines = append(lines, "  the base holds no record of this component; this is a new record")
	}
	return append(lines, "  digest      "+digest)
}

// approveNotes decides the release notes changes git has admitted. It runs
// after rederiveNotes and only for a change that is OK: a record git refuses is
// refused with or without an approval, and an approval never stands in for the
// git check. A renewal (notesRenewal) needs no approval; a new record, a
// removed and added again record and every other change needs an owner
// approval for exactly the record, read from <approvals>/<pack>/<id>.json and
// checked like every other record approval: the pinned owner keys, the
// freshness (MaxApprovalAge), the single use and forward-only rule of the base
// approvals. No bot key and no batch counts.
func approveNotes(opts Options, changes []*Change, loadKeys func() (*ApprovalKeys, error), base *baseApprovals) {
	for _, c := range changes {
		if !c.OK || c.rhead == nil || c.rhead.notes == nil {
			continue
		}
		head := *c.rhead.notes
		var baseRecord *relnotes.Record
		if c.rbase != nil && c.rbase.notes != nil {
			baseRecord = c.rbase.notes
			if notesRenewal(*baseRecord, head) {
				c.Detail += "; a renewal (only the read date and the end date moved forward) needs no approval"
				continue
			}
		}
		refuse := func(reasons ...string) {
			c.Proof = ""
			c.fail(notesNeedApproval + strings.Join(reasons, "; "))
		}
		id, err := NotesApprovalID(head.Component)
		if err != nil {
			refuse("approval: " + err.Error())
			continue
		}
		path := opts.Layout.ApprovalDir + "/" + c.Pack + "/" + id + ".json"
		raw, err := opts.Head.ReadOptional(path, maxApprovalBytes+1)
		if err != nil {
			refuse("approval: " + err.Error())
			continue
		}
		if raw == nil {
			refuse("no owner approval")
			continue
		}
		used, err := base.refuse(raw)
		if err != nil {
			refuse("approval: " + err.Error())
			continue
		}
		if used != "" {
			refuse(used)
			continue
		}
		keys, err := loadKeys()
		if err != nil {
			refuse(err.Error())
			continue
		}
		if err := VerifyNotesApproval(raw, *keys, c.Pack, baseRecord, head, opts.Now); err != nil {
			refuse(err.Error())
			continue
		}
		c.OK, c.Proof = true, ProofApproval
	}
}

// notesNeedApproval opens the refusal of a release notes record that git
// matches but that has no good approval.
const notesNeedApproval = "a new or changed release notes record is admitted only with an owner approval for exactly this record, besides the git check (a renewal of only its dates needs none): "
