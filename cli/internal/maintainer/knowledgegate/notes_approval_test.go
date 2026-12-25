// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/relnotes"
)

// A new release notes record, or a change of one other than a renewal of its
// dates, needs an owner approval of subject releaseNotes on top of the git
// check. These tests run the whole gate for it, and the helpers it is built
// from. Every key is generated here, for the test only.

func notesCopy(r relnotes.Record) relnotes.Record {
	r.Releases = append([]relnotes.Release(nil), r.Releases...)
	return r
}

// notesEarlier is the record of notesVerifyRecord as the base held it one
// month before: the same record with the earlier read date and end date.
func notesEarlier() relnotes.Record {
	r := notesCopy(notesVerifyRecord())
	r.ReadAt, r.ValidUntil = "2026-09-02", "2026-10-02"
	return r
}

func notesTextChanged(r relnotes.Record) relnotes.Record {
	r = notesCopy(r)
	r.Releases[1].Text, r.Releases[1].TextDigest = relnotes.TextPresent, "sha256:"+strings.Repeat("c", 64)
	return r
}

// notesApprovalFile is an owner approval of the record, with the base digest
// of base (nil: absent); mut changes the signed record before it is signed.
func notesApprovalFile(t *testing.T, key testApprovalKey, rec relnotes.Record, base *relnotes.Record, mut func(*ApprovalRecord)) []byte {
	t.Helper()
	id, err := NotesApprovalID(rec.Component)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := relnotes.RecordDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	baseDigest := ApprovalBaseAbsent
	if base != nil {
		if baseDigest, err = relnotes.RecordDigest(*base); err != nil {
			t.Fatal(err)
		}
	}
	r := ApprovalRecord{
		BaseDigest: baseDigest, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339),
		Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: id, Subject: ApprovalSubjectReleaseNotes, Scope: rec.Component,
	}
	if mut != nil {
		mut(&r)
	}
	return key.sign(t, r)
}

type notesGate struct {
	base, head Tree
	key        testApprovalKey
}

// newNotesGate proposes headRec in the head; the base holds baseRec (nil: no
// release notes section at all).
func newNotesGate(t *testing.T, baseRec *relnotes.Record, headRec relnotes.Record) notesGate {
	t.Helper()
	base, head := trees(t)
	if baseRec != nil {
		withNotes(t, base, *baseRec)
	}
	withNotes(t, head, headRec)
	key := newApprovalKey(t)
	key.pinBoth(t, base, head, "airstand")
	return notesGate{base: base, head: head, key: key}
}

func (g notesGate) run(t *testing.T, src Source) *Report {
	t.Helper()
	return runGate(t, Options{Base: g.base, Head: g.head, Source: src, Author: DefaultBotLogin})
}

func (g notesGate) approve(t *testing.T, rec relnotes.Record, base *relnotes.Record, mut func(*ApprovalRecord)) string {
	t.Helper()
	id, err := NotesApprovalID(rec.Component)
	if err != nil {
		t.Fatal(err)
	}
	path := approvalPath(g.head, id)
	writeFile(t, path, notesApprovalFile(t, g.key, rec, base, mut))
	return path
}

func TestGateNewNotesRecordNeedsAnApproval(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()

	t.Run("git matches and there is no approval: refused", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if c.OK || c.Proof != "" || !strings.Contains(c.Detail, "no owner approval") || !strings.Contains(c.Detail, "owner approval") {
			t.Fatalf("a new record without an approval: %+v", c)
		}
	})

	t.Run("git matches and the approval is good: admitted by both", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		g.approve(t, rec, nil, nil)
		r := g.run(t, gitTags(""))
		c := notesChangeOf(t, r)
		if !c.OK || c.Proof != ProofApproval {
			t.Fatalf("change %+v", c)
		}
		if text := c.proofText(); !strings.Contains(text, "owner approval and "+ProofGitTags) || !strings.Contains(text, "tag and commit match git") {
			t.Fatalf("proof text %q", text)
		}
		if k, _ := check(r, "knowledge-records"); !k.OK {
			t.Fatalf("the approval file was not accepted as part of the change: %+v", k)
		}
	})

	t.Run("git does not match: a good approval admits nothing", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		g.approve(t, rec, nil, nil)
		c := notesChangeOf(t, g.run(t, gitTags(notesSha('f'))))
		if c.OK || c.Proof != "" || !strings.Contains(c.Detail, "points at") {
			t.Fatalf("an approval admitted a record git does not match: %+v", c)
		}
	})

	t.Run("git cannot be asked: a good approval admits nothing", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		g.approve(t, rec, nil, nil)
		if c := notesChangeOf(t, g.run(t, nil)); c.OK || c.Proof != "" {
			t.Fatalf("an approval admitted a record without the git check: %+v", c)
		}
	})

	refused := []struct {
		name string
		mut  func(*ApprovalRecord)
		want string
	}{
		{"another digest", func(r *ApprovalRecord) {
			r.CandidateDigest = "sha256:" + strings.Repeat("ab", 32)
		}, "candidate digest does not match"},
		{"a base digest for a record the base does not hold", func(r *ApprovalRecord) {
			r.BaseDigest = "sha256:" + strings.Repeat("cd", 32)
		}, "base digest does not match"},
		{"expired", func(r *ApprovalRecord) {
			r.DecidedAt = gateNow.Add(-15 * 24 * time.Hour).Format(time.RFC3339)
		}, "older than 14 days"},
		{"from the future", func(r *ApprovalRecord) {
			r.DecidedAt = gateNow.Add(2 * time.Hour).Format(time.RFC3339)
		}, "decided in the future"},
		{"a person who may not", func(r *ApprovalRecord) {
			r.Identity = "mallory"
		}, "is not an owner"},
		{"a decision that is not approve", func(r *ApprovalRecord) {
			r.Decision = "reject"
		}, "decision is"},
		{"another pack", func(r *ApprovalRecord) {
			r.Pack = "community"
		}, "different rule"},
		{"another subject, same id and digest", func(r *ApprovalRecord) {
			r.Subject = ApprovalSubjectPathPolicy
		}, "different kind of subject"},
		{"the line attestation subject, same id", func(r *ApprovalRecord) {
			r.Subject, r.Scope = ApprovalSubjectLineAttestation, "pkg:github/aeraki-mesh/aeraki sample 1.2"
		}, "different kind of subject"},
		{"no subject (a rule approval), same id", func(r *ApprovalRecord) {
			r.Subject, r.Scope = "", ""
		}, "different kind of subject"},
	}
	for _, c := range refused {
		t.Run("git matches: "+c.name+": refused", func(t *testing.T) {
			g := newNotesGate(t, nil, rec)
			g.approve(t, rec, nil, c.mut)
			got := notesChangeOf(t, g.run(t, gitTags("")))
			if got.OK || got.Proof != "" || !strings.Contains(got.Detail, c.want) {
				t.Fatalf("%s: %+v (want %q)", c.name, got, c.want)
			}
		})
	}

	t.Run("an approval of another record: refused", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		other := notesCopy(rec)
		other.Component, other.Repository = "pkg:github/goharbor/harbor", "https://github.com/goharbor/harbor"
		id, err := NotesApprovalID(rec.Component)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, approvalPath(g.head, id), notesApprovalFile(t, g.key, other, nil, nil))
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if c.OK || !strings.Contains(c.Detail, "different rule") {
			t.Fatalf("the approval of another record admitted this one: %+v", c)
		}
	})

	t.Run("an approval of the same record with one release changed: refused", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		g.approve(t, notesTextChanged(rec), nil, func(r *ApprovalRecord) {})
		if c := notesChangeOf(t, g.run(t, gitTags(""))); c.OK || !strings.Contains(c.Detail, "candidate digest does not match") {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("the approval is already in the base: refused", func(t *testing.T) {
		// A record that was removed and is added again is new, and the old
		// approval, still in the base, is not decided again.
		g := newNotesGate(t, nil, rec)
		raw := notesApprovalFile(t, g.key, rec, nil, nil)
		id, _ := NotesApprovalID(rec.Component)
		writeFile(t, approvalPath(g.base, id), raw)
		writeFile(t, approvalPath(g.head, id), raw)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if c.OK || !strings.Contains(c.Detail, "already in the base") {
			t.Fatalf("a replayed approval: %+v", c)
		}
	})

	t.Run("a record removed in one change and added again in the next: the second change is refused without an approval", func(t *testing.T) {
		// First change: the base holds the record, the head holds none. A
		// removal shows fewer addresses and needs no approval.
		base1, head1 := trees(t)
		withNotes(t, base1, rec)
		withNotes(t, head1, rec)
		editPack(t, head1, cncfRulesPath, func(p *packDoc) {
			delete(p.fields, relnotes.PackMember)
		})
		removal := notesChangeOf(t, runGate(t, Options{Base: base1, Head: head1, Source: gitTags(""), Author: DefaultBotLogin}))
		if !removal.OK || removal.Proof != ProofNoneRequired || removal.Class != ClassTightening || len(removal.Kinds) != 1 || removal.Kinds[0] != KindRemove {
			t.Fatalf("the removal: %+v", removal)
		}
		// Second change: the head of the first is the base, the record
		// comes back. It is a new record and is refused without an approval.
		head2 := copyKnowledge(t)
		withNotes(t, head2, rec)
		key := newApprovalKey(t)
		key.pinBoth(t, head1, head2, "airstand")
		again := notesChangeOf(t, runGate(t, Options{Base: head1, Head: head2, Source: gitTags(""), Author: DefaultBotLogin}))
		if again.OK || again.Proof != "" || again.Class != ClassLoosening || len(again.Kinds) != 1 || again.Kinds[0] != KindNew || !strings.Contains(again.Detail, "no owner approval") {
			t.Fatalf("the record added again: %+v", again)
		}
	})

	t.Run("an approval file at a wrong path: not accepted, and the record is refused", func(t *testing.T) {
		id, err := NotesApprovalID(rec.Component)
		if err != nil {
			t.Fatal(err)
		}
		approvalDir := filepath.FromSlash(DefaultLayout().ApprovalDir)
		for _, c := range []struct{ name, rel string }{
			{"no pack folder", id + ".json"},
			{"a folder that is no pack", filepath.Join("nowhere", id+".json")},
			{"not a .json file", filepath.Join("cncf", id+".txt")},
		} {
			g := newNotesGate(t, nil, rec)
			writeFile(t, filepath.Join(g.head.Root, approvalDir, c.rel), notesApprovalFile(t, g.key, rec, nil, nil))
			r := g.run(t, gitTags(""))
			if n := notesChangeOf(t, r); n.OK || n.Proof != "" || !strings.Contains(n.Detail, "no owner approval") {
				t.Errorf("%s: the approval was found at a wrong path: %+v", c.name, n)
			}
			if k, _ := check(r, "knowledge-records"); k.OK || !strings.Contains(k.Detail, "not <pack>/<rule id>.json") {
				t.Errorf("%s: the file at the wrong path was accepted: %+v", c.name, k)
			}
		}
	})

	t.Run("a stray approval file without a record to approve: the change is refused", func(t *testing.T) {
		g := newNotesGate(t, nil, rec)
		// An approval for a record the change does not carry.
		other := notesCopy(rec)
		other.Component, other.Repository = "pkg:github/goharbor/harbor", "https://github.com/goharbor/harbor"
		g.approve(t, other, nil, nil)
		g.approve(t, rec, nil, nil)
		r := g.run(t, gitTags(""))
		if k, _ := check(r, "knowledge-records"); k.OK || !strings.Contains(k.Detail, "no admitted change of this rule") {
			t.Fatalf("a stray notes approval was accepted: %+v", k)
		}
	})
}

func TestGateNotesRenewalAndChange(t *testing.T) {
	t.Parallel()
	earlier := notesEarlier()
	now := notesVerifyRecord()

	t.Run("only the dates moved forward: admitted without an approval", func(t *testing.T) {
		g := newNotesGate(t, &earlier, now)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if !c.OK || c.Proof != ProofGitTags || !strings.Contains(c.Detail, "needs no approval") {
			t.Fatalf("a renewal: %+v", c)
		}
	})

	t.Run("a renewal beside a git mismatch: refused", func(t *testing.T) {
		g := newNotesGate(t, &earlier, now)
		if c := notesChangeOf(t, g.run(t, gitTags(notesSha('f')))); c.OK {
			t.Fatalf("git decides a renewal too: %+v", c)
		}
	})

	t.Run("a renewal with an approval file: the file is refused", func(t *testing.T) {
		g := newNotesGate(t, &earlier, now)
		g.approve(t, now, &earlier, nil)
		r := g.run(t, gitTags(""))
		if c := notesChangeOf(t, r); !c.OK || c.Proof != ProofGitTags {
			t.Fatalf("the renewal itself: %+v", c)
		}
		if k, _ := check(r, "knowledge-records"); k.OK {
			t.Fatalf("an approval file for a renewal was accepted: %+v", k)
		}
	})

	t.Run("the renewal also changes one release: refused without an approval", func(t *testing.T) {
		head := notesTextChanged(now)
		g := newNotesGate(t, &earlier, head)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if c.OK || !strings.Contains(c.Detail, "owner approval") {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("the renewal also changes one release: admitted with an approval bound to the base record", func(t *testing.T) {
		head := notesTextChanged(now)
		g := newNotesGate(t, &earlier, head)
		g.approve(t, head, &earlier, nil)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if !c.OK || c.Proof != ProofApproval {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("an approval that names no base record does not admit a change of one", func(t *testing.T) {
		head := notesTextChanged(now)
		g := newNotesGate(t, &earlier, head)
		g.approve(t, head, nil, nil)
		if c := notesChangeOf(t, g.run(t, gitTags(""))); c.OK || !strings.Contains(c.Detail, "base digest does not match") {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("the dates move backwards: refused", func(t *testing.T) {
		later := notesCopy(now)
		back := notesCopy(now)
		back.ReadAt, back.ValidUntil = "2026-10-02", "2026-11-01"
		g := newNotesGate(t, &later, back)
		c := notesChangeOf(t, g.run(t, gitTags("")))
		if c.OK || !strings.Contains(c.Detail, "owner approval") {
			t.Fatalf("a record read earlier than the base's: %+v", c)
		}
	})

	t.Run("another repository spelling: refused without an approval", func(t *testing.T) {
		head := notesCopy(now)
		head.Repository = "https://github.com/Aeraki-Mesh/aeraki"
		g := newNotesGate(t, &now, head)
		if c := notesChangeOf(t, g.run(t, gitTags(""))); c.OK {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("an added release: refused without an approval", func(t *testing.T) {
		head := notesCopy(now)
		head.ReadAt, head.ValidUntil = "2026-10-03", "2026-11-02"
		base := notesEarlier()
		base.Releases = base.Releases[:1]
		g := newNotesGate(t, &base, head)
		if c := notesChangeOf(t, g.run(t, gitTags(""))); c.OK {
			t.Fatalf("%+v", c)
		}
	})

	t.Run("an empty base: a new record", func(t *testing.T) {
		g := newNotesGate(t, nil, now)
		if c := notesChangeOf(t, g.run(t, gitTags(""))); c.OK {
			t.Fatalf("%+v", c)
		}
	})
}

func TestNotesApprovalID(t *testing.T) {
	t.Parallel()
	for _, c := range [][2]string{
		{"pkg:github/aeraki-mesh/aeraki", "aeraki-2dmesh-2faeraki"},
		{"pkg:github/a/b", "a-2fb"},
		{"pkg:github/a.b/c_d", "a-2eb-2fc-5fd"},
	} {
		got, err := NotesApprovalID(c[0])
		if err != nil || got != c[1] {
			t.Errorf("%s: %q %v, want %q", c[0], got, err, c[1])
		}
		if !validNotesApprovalID(got) || strings.ContainsAny(got, "/.:") || got != strings.ToLower(got) {
			t.Errorf("%s: %q is not a plain id", c[0], got)
		}
	}
	// Two components never share an id, whatever their separators are.
	seen := map[string]string{}
	for _, c := range []string{"pkg:github/a-b/c", "pkg:github/a/b-c", "pkg:github/a/b.c", "pkg:github/a/b_c", "pkg:github/a-b-c/d", "pkg:github/a/b-c-d", "pkg:github/ab/c", "pkg:github/a/bc"} {
		id, err := NotesApprovalID(c)
		if err != nil {
			t.Fatalf("%s: %v", c, err)
		}
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share the id %s", c, other, id)
		}
		seen[id] = c
	}
	for _, bad := range []string{
		"", "pkg:github/", "pkg:github/a", "pkg:github/a/b/c", "pkg:github//b", "pkg:github/A/b", "pkg:github/a/B", "pkg:gitlab/a/b",
		"github.com/a/b", "pkg:github/a/b c", "pkg:github/../x", "pkg:github/./x", "pkg:github/a/..", "pkg:github/-a/b", "pkg:github/a/b\n",
		"pkg:github/" + strings.Repeat("a", 100) + "/" + strings.Repeat("b-", 50),
	} {
		if id, err := NotesApprovalID(bad); err == nil {
			t.Errorf("%q has the id %q", bad, id)
		}
	}
	for _, bad := range []string{"", "releaseNotes/pkg:github/a/b", "a/b", "a.b", "A", "-2fa", "a-2F", "a-2", "a--2f", "../a", strings.Repeat("a", 129)} {
		if validNotesApprovalID(bad) {
			t.Errorf("%q is taken for an id", bad)
		}
	}
}

// The signed record refuses, before any signature, an id that is not the one of
// its component, a slash, dots, upper case and an empty id.
func TestNotesApprovalRecordForm(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()
	id, _ := NotesApprovalID(rec.Component)
	digest, _ := relnotes.RecordDigest(rec)
	form := func(mut func(*ApprovalRecord)) error {
		r := ApprovalRecord{
			BaseDigest: ApprovalBaseAbsent, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: gateNow.Format(time.RFC3339),
			Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: id, Subject: ApprovalSubjectReleaseNotes, Scope: rec.Component,
		}
		mut(&r)
		_, err := SignedApprovalBytes(r)
		return err
	}
	if err := form(func(*ApprovalRecord) {}); err != nil {
		t.Fatalf("the good form: %v", err)
	}
	harborID, _ := NotesApprovalID("pkg:github/goharbor/harbor")
	bad := []struct {
		name string
		mut  func(*ApprovalRecord)
	}{
		{"the record id of the record", func(r *ApprovalRecord) { r.RuleID = NotesRecordID(rec.Component) }},
		{"a slash", func(r *ApprovalRecord) { r.RuleID = "aeraki-mesh/aeraki" }},
		{"dots", func(r *ApprovalRecord) { r.RuleID = "aeraki.mesh" }},
		{"upper case", func(r *ApprovalRecord) { r.RuleID = strings.ToUpper(id) }},
		{"empty", func(r *ApprovalRecord) { r.RuleID = "" }},
		{"the id of another component", func(r *ApprovalRecord) { r.RuleID = harborID }},
		{"no scope", func(r *ApprovalRecord) { r.Scope = "" }},
		{"a scope that is not a purl", func(r *ApprovalRecord) { r.Scope = "aeraki-mesh/aeraki" }},
		{"a base equal to the candidate", func(r *ApprovalRecord) { r.BaseDigest = r.CandidateDigest }},
		{"a scope with a third part", func(r *ApprovalRecord) { r.Scope = "pkg:github/aeraki-mesh/aeraki/extra" }},
		{"upper case in the scope", func(r *ApprovalRecord) { r.Scope = "pkg:github/Aeraki-Mesh/aeraki" }},
		{"the scope as the id", func(r *ApprovalRecord) { r.RuleID = "pkg:github/aeraki-mesh/aeraki" }},
	}
	for _, c := range bad {
		if err := form(c.mut); err == nil {
			t.Errorf("%s: a record of this form can be signed", c.name)
		}
	}
}

// Every field of a record outside notesRenewalLeftOut is compared: changing it
// is a change that needs the approval. A field added to the record later is
// compared by default, because the comparison is of the whole record.
func TestNotesRenewalComparesEveryOtherField(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()
	typ := reflect.TypeOf(rec)
	left := map[string]bool{}
	for _, name := range notesRenewalLeftOut {
		if _, ok := typ.FieldByName(name); !ok {
			t.Fatalf("the left-out field %s is not a field of the record", name)
		}
		left[name] = true
	}
	if len(left) != 2 || !left["ReadAt"] || !left["ValidUntil"] {
		t.Fatalf("the renewal leaves out %v: only the read date and the end date may change", notesRenewalLeftOut)
	}
	mutate := func(v reflect.Value, name string) {
		switch v.Kind() {
		case reflect.String:
			v.SetString(v.String() + "x")
		case reflect.Slice:
			v.Set(reflect.Append(v, reflect.Zero(v.Type().Elem())))
		default:
			t.Fatalf("field %s has the kind %s: teach the test to change it", name, v.Kind())
		}
	}
	for i := 0; i < typ.NumField(); i++ {
		name := typ.Field(i).Name
		if left[name] {
			continue
		}
		changed := notesCopy(rec)
		mutate(reflect.ValueOf(&changed).Elem().Field(i), name)
		if notesRenewal(rec, changed) {
			t.Errorf("a change of %s is taken for a renewal", name)
		}
	}
	relType := reflect.TypeOf(relnotes.Release{})
	for i := 0; i < relType.NumField(); i++ {
		changed := notesCopy(rec)
		mutate(reflect.ValueOf(&changed.Releases[0]).Elem().Field(i), relType.Field(i).Name)
		if notesRenewal(rec, changed) {
			t.Errorf("a change of the release field %s is taken for a renewal", relType.Field(i).Name)
		}
	}
	// A removed release, and a release in another place.
	removed := notesCopy(rec)
	removed.Releases = removed.Releases[:1]
	if notesRenewal(rec, removed) {
		t.Error("a removed release is taken for a renewal")
	}
	// The dates: forward is a renewal, backwards or unreadable is not.
	forward := notesCopy(rec)
	forward.ReadAt, forward.ValidUntil = "2026-10-04", "2026-11-03"
	if !notesRenewal(rec, forward) {
		t.Error("dates that moved forward are not a renewal")
	}
	for _, c := range []struct{ name, read, until string }{
		{"read date backwards", "2026-10-02", "2026-11-03"},
		{"end date backwards", "2026-10-04", "2026-11-01"},
		{"both backwards", "2026-10-02", "2026-11-01"},
		{"unreadable read date", "x", "2026-11-03"},
		{"unreadable end date", "2026-10-04", ""},
		{"a read date with a space", "2026-10-04 ", "2026-11-03"},
	} {
		back := notesCopy(rec)
		back.ReadAt, back.ValidUntil = c.read, c.until
		if notesRenewal(rec, back) {
			t.Errorf("%s: taken for a renewal", c.name)
		}
	}
	other := notesCopy(rec)
	other.Component = "pkg:github/goharbor/harbor"
	if notesRenewal(rec, other) || notesRenewal(relnotes.Record{}, rec) {
		t.Error("another component, or no base, is taken for a renewal")
	}
}

// What the approval binds is the record digest of the exact record: the bytes
// of the candidate hash to relnotes.RecordDigest.
func TestNotesApprovalBindsTheRecordDigest(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()
	want, err := relnotes.RecordDigest(rec)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := notesCandidate(rec)
	if err != nil || CandidateDigest(raw) != want {
		t.Fatalf("candidate %v digest %s, record digest %s", err, CandidateDigest(raw), want)
	}
	bad := notesCopy(rec)
	bad.Derivation = "x"
	if _, err := notesCandidate(bad); err == nil {
		t.Fatal("an invalid record has a candidate")
	}
	// Each of the other subjects refuses the file, and the file is accepted
	// for nothing but its own subject.
	key := newApprovalKey(t)
	keys := ApprovalKeys{Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{"airstand"}, Keys: []ApprovalKey{botKeyEntry(key, "2027-10-01T00:00:00Z", "", "")}}
	file := notesApprovalFile(t, key, rec, nil, nil)
	id, _ := NotesApprovalID(rec.Component)
	if err := VerifyNotesApproval(file, keys, "cncf", nil, rec, gateNow); err != nil {
		t.Fatalf("the approval for its own record: %v", err)
	}
	pathPolicy := VerifyRecordApproval(file, keys, "cncf", ApprovalSubjectPathPolicy, id, rec.Component, nil, raw, gateNow)
	attestation := VerifyRecordApproval(file, keys, "cncf", ApprovalSubjectLineAttestation, id, rec.Component, nil, raw, gateNow)
	gatePaths := VerifyRecordApproval(file, keys, "cncf", ApprovalSubjectGatePaths, id, rec.Component, nil, raw, gateNow)
	rule := VerifyApproval(file, keys, "cncf", id, nil, raw, gateNow)
	for _, c := range []struct {
		name string
		err  error
	}{{"pathPolicy", pathPolicy}, {"lineAttestation", attestation}, {"gatePaths", gatePaths}, {"rule", rule}} {
		if c.err == nil || !strings.Contains(c.err.Error(), "different kind of subject") {
			t.Errorf("a release notes approval for the subject %s: %v", c.name, c.err)
		}
	}
	// An approval of another subject, signed over the same id and digest, is
	// not accepted for the record.
	other := key.sign(t, ApprovalRecord{
		BaseDigest: ApprovalBaseAbsent, CandidateDigest: want, CandidateID: "pr-1", DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339),
		Decision: "approve", Identity: "airstand", Pack: "cncf", RuleID: id, Subject: ApprovalSubjectPathPolicy, Scope: rec.Component,
	})
	if err := VerifyNotesApproval(other, keys, "cncf", nil, rec, gateNow); err == nil || !strings.Contains(err.Error(), "different kind of subject") {
		t.Errorf("an approval of the subject pathPolicy over the same id and digest: %v", err)
	}
}

// A person signs it: no bot key, at any entry point.
func TestNotesApprovalRefusesBotsEverywhere(t *testing.T) {
	t.Parallel()
	l := newBotLab(t)
	rec := notesVerifyRecord()
	id, _ := NotesApprovalID(rec.Component)
	digest, _ := relnotes.RecordDigest(rec)
	cand, err := notesCandidate(rec)
	if err != nil {
		t.Fatal(err)
	}
	subject := ApprovalSubject{Kind: ApprovalSubjectReleaseNotes, Pack: "cncf", RuleID: id, Scope: rec.Component, Candidate: cand, Notes: &rec}

	t.Run("sign: a bot key does not sign it, an owner key does", func(t *testing.T) {
		for _, key := range []testApprovalKey{l.bot, l.gate} {
			if _, _, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: "pr-1", Identity: botA, Keys: l.keys, Key: key.private, Now: gateNow}); err == nil || !strings.Contains(err.Error(), "bot") {
				t.Errorf("a bot key signed: %v", err)
			}
			if _, _, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: "pr-1", Identity: obOwner, Keys: l.keys, Key: key.private, Now: gateNow}); err == nil {
				t.Error("a bot key signed with an owner login")
			}
		}
		raw, _, err := SignApproval(SignApprovalOptions{Subject: subject, CandidateID: "pr-1", Identity: obOwner, Keys: l.keys, Key: l.owner.private, Now: gateNow})
		if err != nil {
			t.Fatalf("the owner key: %v", err)
		}
		if err := VerifyApprovalSubject(raw, l.keys, subject, gateNow); err != nil {
			t.Fatalf("the owner's approval: %v", err)
		}
	})

	t.Run("verify: an approval signed by a bot key is refused by an explicit rule", func(t *testing.T) {
		forged := l.bot.sign(t, ApprovalRecord{
			BaseDigest: ApprovalBaseAbsent, CandidateDigest: digest, CandidateID: "cand-1", DecidedAt: gateNow.Add(-time.Hour).Format(time.RFC3339),
			Decision: "approve", Identity: botA, Pack: "cncf", RuleID: id, Subject: ApprovalSubjectReleaseNotes, Scope: rec.Component,
		})
		keys := l.ctxKeys(Options{BotBaseIsTip: true})
		for _, c := range []struct {
			name string
			err  error
		}{
			{"VerifyNotesApproval", VerifyNotesApproval(forged, keys, "cncf", nil, rec, gateNow)},
			{"VerifyApprovalSubject", VerifyApprovalSubject(forged, keys, subject, gateNow)},
			{"VerifyRecordApproval", VerifyRecordApproval(forged, keys, "cncf", ApprovalSubjectReleaseNotes, id, rec.Component, nil, cand, gateNow)},
			{"another expected kind", VerifyRecordApproval(forged, keys, "cncf", ApprovalSubjectPathPolicy, id, rec.Component, nil, cand, gateNow)},
			{"no bot context at all", VerifyNotesApproval(forged, l.keys, "cncf", nil, rec, gateNow)},
		} {
			if c.err == nil || !strings.Contains(c.err.Error(), "owner key only") {
				t.Errorf("%s: %v", c.name, c.err)
			}
		}
	})

	t.Run("kinds: no bot kind, and no key file may name one", func(t *testing.T) {
		if kind, ok := botKindForSubject(ApprovalSubjectReleaseNotes); ok || kind != "" {
			t.Fatalf("the subject has the bot kind %q", kind)
		}
		if knownBotKind(ApprovalSubjectReleaseNotes) {
			t.Fatal("releaseNotes is a bot kind")
		}
		keys := l.keys
		keys.Keys = append([]ApprovalKey(nil), l.keys.Keys...)
		keys.Keys[1].Kinds = []string{BotKindRule, ApprovalSubjectReleaseNotes}
		raw, err := json.Marshal(keys)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParseApprovalKeysAt(raw, gateNow); err == nil {
			t.Fatal("a key file that names the kind releaseNotes parses")
		}
		if _, err := BotLedgerEntryOf(ApprovalEnvelope{Record: ApprovalRecord{Subject: ApprovalSubjectReleaseNotes, Pack: "cncf", RuleID: id, DecidedAt: gateNow.Format(time.RFC3339), CandidateDigest: digest}}); err == nil {
			t.Fatal("a bot ledger entry exists for the subject")
		}
	})

	t.Run("batch: no entry of this subject", func(t *testing.T) {
		f := newBatchFixture(t, 1)
		b := f.record(t)
		b.Entries[0].Subject, b.Entries[0].Scope = ApprovalSubjectReleaseNotes, rec.Component
		if err := b.validate(); err == nil || !strings.Contains(err.Error(), "no release notes record") {
			t.Fatalf("a batch entry of the subject: %v", err)
		}
	})
}

// "approval sign" shows what the person signs before it reads the key, signs
// only a record the gate would accept an approval for, and the approval it
// writes is the one the gate admits.
func notesSignFixture(t *testing.T, baseRec *relnotes.Record, headRec relnotes.Record) signFixture {
	t.Helper()
	base, head := trees(t)
	if baseRec != nil {
		withNotes(t, base, *baseRec)
	}
	withNotes(t, head, headRec)
	id, err := NotesApprovalID(headRec.Component)
	if err != nil {
		t.Fatal(err)
	}
	return pinFixture(t, base, head, id)
}

func (f signFixture) notesSubjectArgs(record string) []string {
	return []string{
		"--subject", "releaseNotes", "--pack", "cncf", "--record", record,
		"--base-pack", filepath.Join(f.base.Root, filepath.FromSlash(cncfRulesPath)),
		"--head-pack", filepath.Join(f.head.Root, filepath.FromSlash(cncfRulesPath)),
		"--keys", f.keysPath(), "--keys-digest", f.keysDigest,
	}
}

func (f signFixture) notesSignArgs(keyArgs ...string) []string {
	args := append([]string{"sign"}, f.notesSubjectArgs(f.id)...)
	args = append(args, "--identity", "airstand", "--candidate-id", "pr-42", "--output", f.out())
	return append(args, keyArgs...)
}

func (f signFixture) notesVerifyArgs() []string {
	return append([]string{"verify", "--approval", f.out(), "--base-root", f.base.Root}, f.notesSubjectArgs(f.id)...)
}

func TestApprovalSignReleaseNotesRoundTrip(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()
	f := notesSignFixture(t, nil, rec)
	run := runApproval(t, f.key.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...)
	requireCode(t, run, 0, "approval written")
	shown := run.stdout
	for _, want := range []string{
		"release notes record to approve", rec.Component, rec.Repository, rec.ReadAt, rec.ValidUntil,
		"https://github.com/aeraki-mesh/aeraki/releases/tag/v1.2.0", "https://github.com/aeraki-mesh/aeraki/releases/tag/v1.3.0",
		"tag v1.2.0", notesSha('a'), "text none", "new record", "new release notes record",
	} {
		if !strings.Contains(shown, want) {
			t.Errorf("the signer did not show %q:\n%s", want, shown)
		}
	}
	digest, _ := relnotes.RecordDigest(rec)
	if !strings.Contains(shown, "digest      "+digest) || !strings.Contains(shown, "candidate  "+digest) {
		t.Errorf("the digest %s is not shown:\n%s", digest, shown)
	}
	if strings.Index(shown, "release notes record to approve") > strings.Index(shown, "approval written") {
		t.Errorf("the record is shown after the signature:\n%s", shown)
	}
	c := notesChangeOf(t, runGate(t, Options{Base: f.base, Head: f.head, Source: gitTags(""), Author: DefaultBotLogin}))
	if !c.OK || c.Proof != ProofApproval {
		t.Fatalf("the gate does not admit the approval the signer wrote: %+v", c)
	}
	requireCode(t, runApproval(t, nil, gateNow, f.notesVerifyArgs()...), 0, "approval OK")
	// The same approval is refused once the base holds it.
	writeFile(t, approvalPath(f.base, f.id), mustRead(t, f.out()))
	requireCode(t, runApproval(t, nil, gateNow, f.notesVerifyArgs()...), 1, "already in the base")
}

func TestApprovalSignReleaseNotesRefusals(t *testing.T) {
	t.Parallel()
	rec := notesVerifyRecord()
	t.Run("a renewal needs no approval and gets none", func(t *testing.T) {
		earlier := notesEarlier()
		f := notesSignFixture(t, &earlier, rec)
		requireCode(t, runApproval(t, f.key.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...), 2, "renewal")
		if _, err := os.Lstat(f.out()); err == nil {
			t.Fatal("an approval file was written for a renewal")
		}
	})
	t.Run("a change is approved against the base record", func(t *testing.T) {
		earlier := notesEarlier()
		head := notesTextChanged(rec)
		f := notesSignFixture(t, &earlier, head)
		run := runApproval(t, f.key.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...)
		requireCode(t, run, 0, "release notes record change")
		if !strings.Contains(run.stdout, "a change of it, not a renewal") {
			t.Errorf("the change is not named:\n%s", run.stdout)
		}
		c := notesChangeOf(t, runGate(t, Options{Base: f.base, Head: f.head, Source: gitTags(""), Author: DefaultBotLogin}))
		if !c.OK || c.Proof != ProofApproval {
			t.Fatalf("%+v", c)
		}
	})
	t.Run("the record is not in the proposed pack", func(t *testing.T) {
		f := notesSignFixture(t, nil, rec)
		other, _ := NotesApprovalID("pkg:github/goharbor/harbor")
		f.id = other
		requireCode(t, runApproval(t, f.key.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...), 2, "no release notes record")
	})
	t.Run("a rule flag, and an id that is a path", func(t *testing.T) {
		f := notesSignFixture(t, nil, rec)
		requireCode(t, runApproval(t, f.key.pemKey(t), signNow, append(f.notesSignArgs("--key-stdin"), "--rule", "x")...), 2, "takes --record ID")
		f.id = "aeraki-mesh/aeraki"
		requireCode(t, runApproval(t, f.key.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...), 2, "not a release notes approval id")
	})
	t.Run("a bot key on the command line", func(t *testing.T) {
		f := notesSignFixture(t, nil, rec)
		bot := newApprovalKey(t)
		until := rfc(gateNow.Add(60 * day))
		keys := ApprovalKeys{
			Schema: ApprovalKeysSchema, Role: ApprovalKeyRole, Owners: []string{"airstand"}, Bots: []string{botA},
			Keys: []ApprovalKey{botKeyEntry(f.key, "2027-10-01T00:00:00Z", "", ""), botKeyEntry(bot, until, ApprovalTierApprovalBot, botA, BotKindRule)},
		}
		raw, err := json.MarshalIndent(keys, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, f.keysPath(), raw)
		f.keysDigest = pinnedDigest(raw)
		requireCode(t, runApproval(t, bot.pemKey(t), signNow, f.notesSignArgs("--key-stdin")...), 2, "approval-bot")
		if _, err := os.Lstat(f.out()); err == nil {
			t.Fatal("a bot key wrote an approval")
		}
	})
	t.Run("another subject on the command line takes no release notes id", func(t *testing.T) {
		f := notesSignFixture(t, nil, rec)
		args := append([]string{"sign"}, f.recordSubjectArgs(f.id)...)
		args = append(args, "--identity", "airstand", "--candidate-id", "pr-42", "--output", f.out(), "--key-stdin")
		if r := runApproval(t, f.key.pemKey(t), signNow, args...); r.code == 0 {
			t.Fatalf("a line attestation approval was written for a notes id:\n%s", r.stdout)
		}
	})
}

// What is shown to the person is escaped: no control byte, no line break inside
// a value, no escape sequence.
func TestNotesSummaryIsEscaped(t *testing.T) {
	t.Parallel()
	evil := &relnotes.Record{
		Component: "pkg:github/a/b\nforged line", Repository: "https://github.com/a/b\x1b[31m", ReadAt: "2026-10-03\r", ValidUntil: "2026-11-02",
		Releases: []relnotes.Release{{Version: "1.0.0\x00", Tag: "v1.0.0\n  approved: yes", Commit: "x", Text: "none\x7f"}},
	}
	lines := NotesSummary(ApprovalSubject{Kind: ApprovalSubjectReleaseNotes, Notes: evil})
	if len(lines) == 0 {
		t.Fatal("nothing shown")
	}
	for _, line := range lines {
		if strings.ContainsAny(line, "\n\r\x1b\x00\x7f") {
			t.Errorf("the line %q holds a control byte", line)
		}
	}
	if got := NotesSummary(ApprovalSubject{}); got != nil {
		t.Errorf("a subject without a record shows %v", got)
	}
}

// An id is at most 128 bytes and each separator costs three: a long, real-looking
// name that fits has an id, and one that does not is refused with the lengths.
func TestNotesApprovalIDLength(t *testing.T) {
	t.Parallel()
	fits := "pkg:github/kubernetes-sigs/" + strings.Repeat("a-", 20) + "a"
	id, err := NotesApprovalID(fits)
	if err != nil || len(id) > maxNotesApprovalID || !validNotesApprovalID(id) {
		t.Fatalf("a long name that fits: %q %v", id, err)
	}
	// Exactly at the limit: "o" (1) + "-2f" (3) + 30 pairs "a-" (120) + "aaaa" (4) = 128.
	if got, err := NotesApprovalID("pkg:github/o/" + strings.Repeat("a-", 30) + "aaaa"); err != nil || len(got) != maxNotesApprovalID {
		t.Fatalf("a name at the edge: %q %v", got, err)
	}
	long := "pkg:github/kubernetes-sigs/" + strings.Repeat("a-", 40) + "a"
	_, err = NotesApprovalID(long)
	if err == nil || !strings.Contains(err.Error(), "bytes long") || !strings.Contains(err.Error(), "128") {
		t.Fatalf("a name too long for an id: %v", err)
	}
}

// Every field of a record, and of the types inside it, has a JSON name and is
// exported, so RecordDigest (and so the approval) covers each.
func TestNotesRecordFieldsAreAllInTheDigest(t *testing.T) {
	t.Parallel()
	var walk func(typ reflect.Type, path string)
	walk = func(typ reflect.Type, path string) {
		switch typ.Kind() {
		case reflect.Slice, reflect.Array, reflect.Ptr:
			walk(typ.Elem(), path)
		case reflect.Struct:
			for i := 0; i < typ.NumField(); i++ {
				f := typ.Field(i)
				name := strings.Split(f.Tag.Get("json"), ",")[0]
				switch {
				case !f.IsExported():
					t.Errorf("%s.%s is unexported: the digest does not cover it", path, f.Name)
				case name == "-":
					t.Errorf("%s.%s is left out of the JSON (-)", path, f.Name)
				case name == "" && !f.Anonymous:
					t.Errorf("%s.%s has no json name", path, f.Name)
				}
				walk(f.Type, path+"."+f.Name)
			}
		case reflect.Map, reflect.Interface, reflect.Func, reflect.Chan:
			t.Errorf("%s is a %s: teach the guard how the digest covers it", path, typ.Kind())
		}
	}
	walk(reflect.TypeOf(relnotes.Record{}), "Record")
}
