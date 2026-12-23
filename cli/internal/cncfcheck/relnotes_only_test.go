// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Every field of the pack and of the record sections is decided here. A field
// that is added without a decision fails this test, so "holds nothing but
// release notes" can never ignore a new kind of content.
var packFieldClass = map[string]string{
	// Identity of the document: not content of a target.
	"Schema": "meta", "Revision": "meta", "PolicyID": "meta", "PolicyDigest": "meta",
	"LandscapeFileDigest": "meta", "RegistryDigest": "meta",
	// Content: any of these makes a target more than release notes.
	"Entries": "content", "LineAttestations": "content", "PathPolicies": "content",
	"Distributions": "content", "ServedAPIs": "content",
	// The release notes themselves.
	"ReleaseNotes": "notes",
}

func nonEmptyValue(t *testing.T, field reflect.StructField) reflect.Value {
	t.Helper()
	switch field.Type {
	case reflect.TypeOf(json.RawMessage(nil)):
		return reflect.ValueOf(json.RawMessage(`[1]`))
	case reflect.TypeOf([]Entry(nil)):
		return reflect.ValueOf([]Entry{{Project: "x"}})
	case reflect.TypeOf(""):
		return reflect.ValueOf("x")
	}
	t.Fatalf("field %s has the type %s, which the test does not know how to fill", field.Name, field.Type)
	return reflect.Value{}
}

func TestReleaseNotesOnlyIsDecidedForEveryPackField(t *testing.T) {
	packType := reflect.TypeOf(rulePack{})
	for i := 0; i < packType.NumField(); i++ {
		field := packType.Field(i)
		class, ok := packFieldClass[field.Name]
		if !ok {
			t.Fatalf("rulePack.%s has no decision: does it make a target more than release notes?", field.Name)
		}
		pack := rulePack{ReleaseNotes: json.RawMessage(`[1]`)}
		v := reflect.ValueOf(&pack).Elem().FieldByName(field.Name)
		switch class {
		case "meta":
			v.Set(nonEmptyValue(t, field))
			if !holdsOnlyReleaseNotes(pack) {
				t.Errorf("a value in the metadata field %s made the target more than release notes", field.Name)
			}
		case "content":
			v.Set(nonEmptyValue(t, field))
			if holdsOnlyReleaseNotes(pack) {
				t.Errorf("a value in %s did not stop the target from being notes only", field.Name)
			}
		case "notes":
			if !holdsOnlyReleaseNotes(pack) {
				t.Error("a pack with release notes and nothing else is not notes only")
			}
			if holdsOnlyReleaseNotes(rulePack{}) {
				t.Error("a pack without release notes is notes only")
			}
		}
	}
	for name := range packFieldClass {
		if _, ok := packType.FieldByName(name); !ok {
			t.Errorf("the decision table names %s, which the pack no longer has", name)
		}
	}
	// Every record section decides on its own: filled alone, it is not empty.
	sectionsType := reflect.TypeOf(recordSections{})
	for i := 0; i < sectionsType.NumField(); i++ {
		field := sectionsType.Field(i)
		var sections recordSections
		reflect.ValueOf(&sections).Elem().Field(i).Set(nonEmptyValue(t, field))
		if sections.empty() {
			t.Errorf("recordSections.%s is not seen by empty()", field.Name)
		}
		pack := rulePack{ReleaseNotes: json.RawMessage(`[1]`)}
		reflect.ValueOf(&pack).Elem().FieldByName(field.Name).Set(nonEmptyValue(t, field))
		if field.Name != "ReleaseNotes" && holdsOnlyReleaseNotes(pack) {
			t.Errorf("a %s section beside release notes left the target notes only", field.Name)
		}
		if sectionsOf(pack).empty() {
			t.Errorf("sectionsOf drops %s", field.Name)
		}
	}
}
