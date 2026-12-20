// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"strings"
	"testing"
	"time"
)

// goodRecord builds a complete record with a correct digest.
func goodRecord(t *testing.T) Record {
	t.Helper()
	r := Record{
		RepoID: testRepo.ID, Repo: testRepo.Name,
		ScannerID: ScannerID, ScannerVersion: ScannerVersion,
		ScannerDigest: hex40("scanner"), TokenListDigest: hex40("tokens"),
		ProducedAt: scanTime, ValidUntil: scanTime.Add(60 * 24 * time.Hour),
	}
	for _, tg := range []string{"v1.0.0", "v1.1.0", "v1.2.0"} {
		c := hex40("commit:" + tg)
		r.Tags = append(r.Tags, TagEntry{Tag: tg, Commit: c, RootTree: hex40("tree:" + c),
			EntriesListed: 3, BlobsRead: 3, BytesRead: 120})
	}
	r.Digest = Digest(r)
	if r.Digest == "" {
		t.Fatal("Digest must not be empty")
	}
	return r
}

func marshal(t *testing.T, r Record) []byte {
	t.Helper()
	b, err := Marshal(r)
	if err != nil || len(b) == 0 {
		t.Fatalf("Marshal: %d bytes, %v", len(b), err)
	}
	return b
}

func TestGoodRecordRoundTrips(t *testing.T) {
	r := goodRecord(t)
	got, err := ParseRecord(marshal(t, r), scanTime)
	if err != nil {
		t.Fatalf("a good record was refused: %v", err)
	}
	if got.Digest != r.Digest || got.Repo != r.Repo || len(got.Tags) != 3 {
		t.Fatalf("round trip changed the record: %+v", got)
	}
}

func TestDigestMismatchRefused(t *testing.T) {
	r := goodRecord(t)
	r.Tags[1].BytesRead++ // content changed, digest kept
	if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
		t.Fatal("a record whose digest does not match was accepted")
	}
}

func TestValidUntilBeyondNinetyDaysRefused(t *testing.T) {
	r := goodRecord(t)
	r.ValidUntil = r.ProducedAt.Add(MaxValidity + time.Hour)
	r.Digest = Digest(r)
	if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
		t.Fatal("validUntil beyond 90 days was accepted")
	}
}

func TestValidUntilPassedRefused(t *testing.T) {
	r := goodRecord(t)
	if _, err := ParseRecord(marshal(t, r), r.ValidUntil.Add(time.Hour)); err == nil {
		t.Fatal("an expired record was accepted")
	}
}

func TestUnreadBlobsRefused(t *testing.T) {
	r := goodRecord(t)
	r.Tags[0].Unread = 1
	r.Digest = Digest(r)
	if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
		t.Fatal("a record with unread blobs was accepted")
	}
}

func TestBadCommitIDRefused(t *testing.T) {
	r := goodRecord(t)
	r.Tags[0].Commit = "v1.0.0"
	r.Digest = Digest(r)
	if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
		t.Fatal("a tag entry without a 40 hex commit was accepted")
	}
}

func TestEmptyTagListRefused(t *testing.T) {
	r := goodRecord(t)
	r.Tags = nil
	r.Digest = Digest(r)
	if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
		t.Fatal("a record with no tags was accepted")
	}
}

func TestUnknownFieldRefused(t *testing.T) {
	b := marshal(t, goodRecord(t))
	bad := strings.Replace(string(b), "{", `{"exempt":true,`, 1)
	if _, err := ParseRecord([]byte(bad), scanTime); err == nil {
		t.Fatal("a record with an unknown field was accepted")
	}
}

// A renewal that changes nothing but validUntil is refused: renewal is a full
// re-scan, so something measured must differ.
func TestRenewalWithOnlyValidUntilChangedRefused(t *testing.T) {
	old := goodRecord(t)
	renewed := old
	renewed.ValidUntil = old.ValidUntil.Add(30 * 24 * time.Hour)
	renewed.Digest = Digest(renewed)
	if err := ParseRenewal(marshal(t, old), marshal(t, renewed), scanTime); err == nil {
		t.Fatal("a renewal that only moves validUntil was accepted")
	}
}

func TestRenewalWithNewScanAccepted(t *testing.T) {
	old := goodRecord(t)
	renewed := old
	renewed.ProducedAt = old.ProducedAt.Add(45 * 24 * time.Hour)
	renewed.ValidUntil = renewed.ProducedAt.Add(60 * 24 * time.Hour)
	renewed.Tags = append([]TagEntry(nil), old.Tags...)
	renewed.Tags[2].BytesRead = 130
	renewed.Digest = Digest(renewed)
	if err := ParseRenewal(marshal(t, old), marshal(t, renewed), renewed.ProducedAt); err != nil {
		t.Fatalf("a real re-scan was refused: %v", err)
	}
}

func sourceMatching(r Record) *fakeSource {
	s := newFake()
	for _, te := range r.Tags {
		s.tags[te.Tag] = te.Commit
	}
	return s
}

func hasVoid(got []VoidReason, want VoidReason) bool {
	for _, g := range got {
		if g == want {
			return true
		}
	}
	return false
}

func TestVoidClauses(t *testing.T) {
	r := goodRecord(t)
	base := VoidContext{Now: scanTime, NewestFinalTag: "v1.2.0", Source: sourceMatching(r),
		ScannerVersion: r.ScannerVersion, TokenListDigest: r.TokenListDigest}
	if got := Voided(r, base); len(got) != 0 {
		t.Fatalf("an unchanged record is void: %v", got)
	}
	t.Run("expired", func(t *testing.T) {
		c := base
		c.Now = r.ValidUntil.Add(time.Second)
		if got := Voided(r, c); !hasVoid(got, VoidExpired) {
			t.Fatalf("expiry not detected: %v", got)
		}
	})
	t.Run("newer final tag", func(t *testing.T) {
		c := base
		c.NewestFinalTag = "v1.3.0"
		if got := Voided(r, c); !hasVoid(got, VoidNewerTag) {
			t.Fatalf("newer tag not detected: %v", got)
		}
	})
	t.Run("moved tag", func(t *testing.T) {
		s := sourceMatching(r)
		s.tags["v1.1.0"] = hex40("moved")
		c := base
		c.Source = s
		if got := Voided(r, c); !hasVoid(got, VoidTagMoved) {
			t.Fatalf("moved tag not detected: %v", got)
		}
	})
	t.Run("tag no longer resolves", func(t *testing.T) {
		s := sourceMatching(r)
		delete(s.tags, "v1.0.0")
		c := base
		c.Source = s
		if got := Voided(r, c); !hasVoid(got, VoidTagMoved) {
			t.Fatalf("missing tag not detected: %v", got)
		}
	})
	t.Run("scanner version", func(t *testing.T) {
		c := base
		c.ScannerVersion = r.ScannerVersion + "1"
		if got := Voided(r, c); !hasVoid(got, VoidScannerChanged) {
			t.Fatalf("scanner change not detected: %v", got)
		}
	})
	t.Run("token list", func(t *testing.T) {
		c := base
		c.TokenListDigest = hex40("other tokens")
		if got := Voided(r, c); !hasVoid(got, VoidTokensChanged) {
			t.Fatalf("token list change not detected: %v", got)
		}
	})
}

const wantSentence = "repository acme/widget: no CRD definition text found at 3 releases " +
	"(v1.0.0..v1.2.0), scanned 2026-12-20; not checked: other repositories, " +
	"dependencies not in the tree, definitions fetched or registered at run time"

func TestRenderIsExactlyTheOneSentence(t *testing.T) {
	got, err := Render(goodRecord(t))
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if got != wantSentence {
		t.Fatalf("sentence differs:\n got: %q\nwant: %q", got, wantSentence)
	}
}

func TestRenderRefusesAnInvalidRecord(t *testing.T) {
	r := goodRecord(t)
	r.Tags[0].BytesRead++ // digest no longer matches
	if s, err := Render(r); err == nil {
		t.Fatalf("an invalid record rendered: %q", s)
	}
}

func TestRenderCannotProduceForbiddenWording(t *testing.T) {
	forbidden := []string{"SAFE", "has no CRDs", "not applicable", "exempt"}
	names := []string{"acme/widget", "owner/safe-repo", "o/exempt-things", "o/not-applicable"}
	for _, n := range names {
		r := goodRecord(t)
		r.Repo = n
		r.Digest = Digest(r)
		got, err := Render(r)
		if err != nil || got == "" {
			t.Fatalf("Render(%s): %q, %v", n, got, err)
		}
		// The repository name is data; the fixed words around it are not.
		fixed := strings.Replace(got, n, "", 1)
		for _, w := range forbidden {
			if strings.Contains(strings.ToLower(fixed), strings.ToLower(w)) {
				t.Fatalf("rendered text contains %q: %q", w, got)
			}
		}
	}
}
