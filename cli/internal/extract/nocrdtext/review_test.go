// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"fmt"
	"strings"
	"testing"
)

// Red tests of the 5a code review (M1, M3-M6, L2, L3). In-memory fixtures only.

func TestScanStopsOnTreeEntryWithoutChildren(t *testing.T) {
	t.Run("tree entry with no listed child", func(t *testing.T) {
		r := scanAll(withClean(file{path: "deploy/sub", mode: ModeTree}))
		wantNoRecord(t, r, StopUnreadEntry)
		stopNames(t, r, StopUnreadEntry, "deploy/sub")
	})
	t.Run("tree entry with a listed child is walked", func(t *testing.T) {
		r := scanAll(withClean(file{path: "pkg", mode: ModeTree}, f("pkg/a.txt", "plain\n")))
		if !r.Positive || r.Record.Tags[0].TreesWalked != 1 {
			t.Fatalf("a tree entry with a child must count as walked: %+v", r)
		}
	})
}

func TestScanStopsOnEmptyListing(t *testing.T) {
	t.Run("zero entries", func(t *testing.T) {
		h := hooked{fakeSource: withClean(), list: func(l Listing) Listing {
			l.Entries = nil
			return l
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopEmptyTree)
	})
	t.Run("no blob read", func(t *testing.T) {
		s := newFake().tag("v1.0.0", file{path: "only", mode: ModeTree}, f("only/x", "a"))
		h := hooked{fakeSource: s, list: func(l Listing) Listing {
			l.Entries = l.Entries[:1]
			return l
		}}
		wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopEmptyTree)
	})
}

func TestScanStopsOnInvalidTags(t *testing.T) {
	for _, tags := range [][]string{
		{""}, {"v1.0.0", "../heads/x"}, {"v1.0.0\nSAFE"}, {"v1\x00"},
		{"v1.0.0", "v1.0.0"}, {"/v1.0.0"}, {"v 1"},
	} {
		t.Run(fmt.Sprintf("%q", tags), func(t *testing.T) {
			wantNoRecord(t, Scan(withClean(), testRepo, tags, scanTime), StopTagInvalid)
		})
	}
	t.Run("too many tags", func(t *testing.T) {
		s := newFake()
		var tags []string
		for i := 0; i <= MaxTags; i++ {
			tg := fmt.Sprintf("v1.0.%d", i)
			s.tag(tg, cleanTree()...)
			tags = append(tags, tg)
		}
		wantNoRecord(t, Scan(s, testRepo, tags, scanTime), StopTagInvalid)
		if s.reads != 0 {
			t.Fatal("a scan over the tag bound read blobs")
		}
	})
}

func TestScanStopsOnNegativeSize(t *testing.T) {
	h := hooked{fakeSource: withClean(), list: func(l Listing) Listing {
		l.Entries[0].Size = -5
		return l
	}}
	wantNoRecord(t, Scan(h, testRepo, []string{"v1.0.0"}, scanTime), StopUnreadEntry)
}

func TestMoreArchiveExtsStop(t *testing.T) {
	for _, e := range []string{".bz2", ".tbz2", ".7z", ".rar", ".lz4"} {
		t.Run(e, func(t *testing.T) {
			wantNoRecord(t, scanAll(withClean(f("dist/a"+e, "plain"))), StopArchive)
		})
	}
}

func TestRecordCheckRefusesBadFields(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Record)
	}{
		{"repo with newline", func(r *Record) { r.Repo = "acme/widget\nSAFE" }},
		{"repo without owner", func(r *Record) { r.Repo = "widget" }},
		{"repo three parts", func(r *Record) { r.Repo = "a/b/c" }},
		{"repo with space", func(r *Record) { r.Repo = "acme/wid get" }},
		{"repo too long", func(r *Record) { r.Repo = "a/" + strings.Repeat("b", 200) }},
		{"tag with newline", func(r *Record) { r.Tags[0].Tag = "v1\nSAFE" }},
		{"tag empty", func(r *Record) { r.Tags[0].Tag = "" }},
		{"tag dot dot", func(r *Record) { r.Tags[0].Tag = "a/../b" }},
		{"tag too long", func(r *Record) { r.Tags[0].Tag = strings.Repeat("v", 300) }},
		{"blobs over listed", func(r *Record) { r.Tags[0].BlobsRead = 10 }},
		{"negative trees", func(r *Record) { r.Tags[0].TreesWalked, r.Tags[0].EntriesListed = -5, -2 }},
		{"negative bytes", func(r *Record) { r.Tags[0].BytesRead = -1 }},
		{"no blob read", func(r *Record) { r.Tags[0].BlobsRead, r.Tags[0].EntriesListed = 0, 0 }},
		{"root tree not hex", func(r *Record) { r.Tags[0].RootTree = "tree" }},
		{"entries not blobs plus trees", func(r *Record) { r.Tags[0].EntriesListed = 5 }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := goodRecord(t)
			c.mut(&r)
			r.Digest = Digest(r)
			if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
				t.Fatal("a bad record was accepted")
			}
		})
	}
}

func TestVoidOnScannerDigestMismatch(t *testing.T) {
	r := goodRecord(t)
	c := VoidContext{Now: scanTime, NewestFinalTag: "v1.2.0", Source: sourceMatching(r),
		ScannerVersion: r.ScannerVersion, ScannerDigest: r.ScannerDigest, TokenListDigest: r.TokenListDigest}
	if got := Voided(r, c); len(got) != 0 {
		t.Fatalf("an unchanged record is void: %v", got)
	}
	c.ScannerDigest = hex40("other scanner")
	if got := Voided(r, c); !hasVoid(got, VoidScannerChanged) {
		t.Fatalf("scanner digest change not detected: %v", got)
	}
}

// Trust FINAL: a tag name never holds a slash or an at sign, and never ends in .lock.
func TestScanStopsOnSlashAtLockTags(t *testing.T) {
	for _, tg := range []string{"v1/./x", "a/b", "@", "v1@x", "v1.lock"} {
		t.Run(tg, func(t *testing.T) {
			wantNoRecord(t, Scan(withClean(), testRepo, []string{tg}, scanTime), StopTagInvalid)
		})
	}
}

// Trust FINAL: the record check bounds the tag count and the bytes of a tag.
func TestRecordCheckRefusesOverBound(t *testing.T) {
	t.Run("too many tags", func(t *testing.T) {
		r := goodRecord(t)
		for i := 0; len(r.Tags) <= MaxTags; i++ {
			te := r.Tags[0]
			te.Tag = fmt.Sprintf("w%d", i)
			r.Tags = append(r.Tags, te)
		}
		r.Digest = Digest(r)
		if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
			t.Fatal("a record over the tag bound was accepted")
		}
	})
	t.Run("too many bytes", func(t *testing.T) {
		r := goodRecord(t)
		r.Tags[0].BytesRead = MaxTotalBytes + 1
		r.Digest = Digest(r)
		if _, err := ParseRecord(marshal(t, r), scanTime); err == nil {
			t.Fatal("a record over the byte bound was accepted")
		}
	})
}
