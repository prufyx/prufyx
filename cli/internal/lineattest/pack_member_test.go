// SPDX-License-Identifier: AGPL-3.0-only

package lineattest

import (
	"errors"
	"strings"
	"testing"
)

// A checked token stands for the strict check only, of exactly the bytes it
// was made from.
func TestCheckedPackProvesOnlyTheStrictCheck(t *testing.T) {
	for name, pack := range map[string]string{
		"repeated member":  `{"schema":"s","entries":[{"a":1,"a":2}]}`,
		"case variant":     `{"schema":"s","Schema":"t"}`,
		"nested too deep":  `{"entries":` + strings.Repeat("[", 65) + strings.Repeat("]", 65) + `}`,
		"invalid encoding": "{\"schema\":\"\xff\"}",
	} {
		token, err := CheckPack([]byte(pack))
		if err == nil {
			t.Fatalf("%s: passed the strict check", name)
		}
		if _, _, err := token.Member("entries"); !errors.Is(err, ErrInvalid) || token.Bytes() != nil {
			t.Fatalf("%s: the refused token was usable: %v", name, err)
		}
	}
	// Bytes that pass the strict check and fail the top-level check are
	// refused by Member exactly as PackMemberSection refuses them.
	for _, pack := range []string{`{"Entries":[]}`, `{"other":1}`, `[1]`, `{}`} {
		token, err := CheckPack([]byte(pack))
		if err != nil {
			t.Fatalf("%s: %v", pack, err)
		}
		for _, member := range []string{"entries", "Entries"} {
			_, gotPresent, got := token.Member(member)
			_, wantPresent, want := PackMemberSection([]byte(pack), member)
			if gotPresent != wantPresent || (got == nil) != (want == nil) || (got != nil && got.Error() != want.Error()) {
				t.Fatalf("%s %s: token %v, full check %v", pack, member, got, want)
			}
		}
	}
	// A change of the caller's bytes after the check does not reach the token.
	raw := []byte(`{"schema":"s","entries":[1]}`)
	token, err := CheckPack(raw)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-3] = '2'
	token.Bytes()[0] = 'x'
	if got, _, err := token.Member("entries"); err != nil || string(got) != "[1]" {
		t.Fatalf("the token moved with the caller's bytes: %s %v", got, err)
	}
	if _, _, err := (CheckedPack{}).Member("entries"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("the zero token was read: %v", err)
	}
}

func TestPackMemberSection(t *testing.T) {
	pack := []byte(`{"schema":"s","entries":[],"pathPolicies":[1],"lineAttestations":[2]}`)
	for member, want := range map[string]string{"pathPolicies": "[1]", PackMember: "[2]", "entries": "[]"} {
		got, present, err := PackMemberSection(pack, member)
		if err != nil || !present || string(got) != want {
			t.Fatalf("%s: %s %v %v", member, got, present, err)
		}
	}
	if _, present, err := PackMemberSection([]byte(`{"schema":"s"}`), "pathPolicies"); err != nil || present {
		t.Fatalf("absent member: %v %v", present, err)
	}
	if _, _, err := PackMemberSection(pack, "PathPolicies"); !errors.Is(err, ErrInvalid) {
		t.Fatal("a member name outside the pack's members was looked up")
	}
	if _, _, err := PackMemberSection([]byte(`{"PathPolicies":[]}`), "pathPolicies"); !errors.Is(err, ErrInvalid) {
		t.Fatal("a variant spelling was read as no section")
	}
}
