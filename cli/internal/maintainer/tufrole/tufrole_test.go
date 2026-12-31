// SPDX-License-Identifier: AGPL-3.0-only

package tufrole

import (
	"errors"
	"strings"
	"testing"
)

func TestProjectPathIsReadByShapeOnly(t *testing.T) {
	long := strings.Repeat("a", maxProjectSlug)
	for path, community := range map[string]bool{
		"knowledge/cncf/projects/argo-cd.v1.json":            false,
		"knowledge/community/projects/x2.v1.json":            true,
		"knowledge/community/projects/" + long + ".v1.json":  true,
		"knowledge/cncf/projects/not-in-any-table.v1.json":   false,
		"knowledge/community/projects/in-no-table-2.v1.json": true,
	} {
		slug, got, ok := ProjectPath(path)
		if !ok || got != community || !strings.HasSuffix(path, "/"+slug+".v1.json") {
			t.Errorf("%s: %q %v %v", path, slug, got, ok)
		}
	}
	for _, path := range []string{
		"", IndexPath, "knowledge/other/projects/a.v1.json", "knowledge/cncf/projects/A.v1.json",
		"knowledge/cncf/projects/a_b.v1.json", "knowledge/cncf/projects/-a.v1.json", "knowledge/cncf/projects/a-.v1.json",
		"knowledge/cncf/projects/a/b.v1.json", "knowledge/cncf/projects/../a.v1.json", "knowledge/cncf/projects/a.v2.json",
		"knowledge/cncf/projects/a.v1.json\n", "/knowledge/cncf/projects/a.v1.json",
		"knowledge/cncf/projects/" + long + "a.v1.json",
	} {
		if _, _, ok := ProjectPath(path); ok {
			t.Errorf("%q accepted", path)
		}
	}
}

func TestAdmitRootNamesItsReason(t *testing.T) {
	for _, c := range []struct {
		raw    string
		digest string
		want   error
	}{
		{"", Digest(nil), ErrRootIdentity},
		{"{}", Digest([]byte("x")), ErrRootIdentity},
		{"{}", "sha256:x", ErrRootIdentity},
		{strings.Repeat(" ", MaxRootBytes+1), Digest([]byte(strings.Repeat(" ", MaxRootBytes+1))), ErrRootIdentity},
		{"{}", Digest([]byte("{}")), ErrRootPolicy},
	} {
		root, err := AdmitRoot([]byte(c.raw), c.digest)
		if root != nil || !errors.Is(err, c.want) {
			t.Errorf("%d bytes: %v, want %v", len(c.raw), err, c.want)
		}
	}
}

func TestEmptyInputsAreRefused(t *testing.T) {
	if _, err := DecryptPrivateKey([]byte("key"), []byte("passphrase of length")); err == nil {
		t.Error("a key that is not a PEM block was opened")
	}
	if _, err := KeyID(nil); err == nil {
		t.Error("an empty key has an identity")
	}
	if _, err := Payload("root", []byte("{}")); err == nil {
		t.Error("a root has a payload here")
	}
	if TargetsShape(nil, TargetsRules{}) == nil || SnapshotShape(nil) == nil || TimestampShape(nil) == nil || MetaMatches(nil, nil, 1) == nil {
		t.Error("nothing passed a shape check")
	}
	for _, value := range []string{"", "2030-01-01T00:00:00+00:00", "2030-01-01T00:00:00.5Z", "2030-01-01"} {
		if _, err := ParseUTC(value); err == nil {
			t.Errorf("%q accepted", value)
		}
	}
}
