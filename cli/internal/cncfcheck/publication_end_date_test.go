// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"testing"
)

// A knowledge record without an end date is never published, whatever the
// oldest supported client is: every record of a publication (a rule, a line
// attestation, a path policy, a served-API list) must carry a validUntil that
// is a UTC RFC 3339 time, and the publisher admits the bytes it writes with the
// same checks a client applies. So an old client never meets "no end" and needs
// no version gate for it. These tests hold that BEHAVIOUR: no end date means no
// publication, for every client version, and the same bundle with its end dates
// is published. They do not prove any single check: several layers refuse a
// missing or malformed end date (the rule parse, the line attestations and
// served lists, the path policies, the end-date check of the external build),
// and taking out one of them leaves these tests green because another refuses
// first. They have no red proof per layer, on purpose, and no layer is changed
// by the change that added them.

// setEnd replaces (or removes) evidence.validUntil of one record document.
// how "absent" removes the key; any other value is written as the JSON text.
func setEnd(t *testing.T, document json.RawMessage, how string) json.RawMessage {
	t.Helper()
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(document, &fields); err != nil {
		t.Fatal(err)
	}
	var evidence map[string]json.RawMessage
	if err := json.Unmarshal(fields["evidence"], &evidence); err != nil {
		t.Fatal(err)
	}
	if how == "absent" {
		delete(evidence, "validUntil")
	} else {
		evidence["validUntil"] = json.RawMessage(how)
	}
	var err error
	if fields["evidence"], err = json.Marshal(evidence); err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// setSectionEnd changes the end date of the first record of a section.
func setSectionEnd(t *testing.T, section json.RawMessage, how string) json.RawMessage {
	t.Helper()
	var items []json.RawMessage
	if err := json.Unmarshal(section, &items); err != nil || len(items) == 0 {
		t.Fatalf("control section unusable: %v", err)
	}
	items[0] = setEnd(t, items[0], how)
	out, err := json.Marshal(items)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPublicationRefusesARecordWithoutAnEndDate(t *testing.T) {
	t.Parallel()
	// The ways an end date can be missing or not mean what a client reads.
	hows := map[string]string{
		"absent":         "absent",
		"empty":          `""`,
		"null":           `null`,
		"date only":      `"2026-12-20"`,
		"zone offset":    `"2026-12-20T00:00:00+02:00"`,
		"not a time":     `"never"`,
		"number":         `0`,
		"lower case end": `"2026-12-20t00:00:00z"`,
	}
	mutate := map[string]func(*testing.T, *bundle, string){
		"rule": func(t *testing.T, b *bundle, how string) {
			entries := append([]Entry(nil), b.pack.Entries...)
			if len(entries) == 0 {
				t.Fatal("control pack has no rule")
			}
			entries[0].Rule = setEnd(t, entries[0].Rule, how)
			b.pack.Entries = entries
		},
		"line attestation": func(t *testing.T, b *bundle, how string) {
			b.pack.LineAttestations = setSectionEnd(t, b.pack.LineAttestations, how)
		},
		"path policy": func(t *testing.T, b *bundle, how string) {
			b.pack.PathPolicies = setSectionEnd(t, b.pack.PathPolicies, how)
		},
		"served-API list": func(t *testing.T, b *bundle, how string) {
			b.pack.ServedAPIs = setSectionEnd(t, b.pack.ServedAPIs, how)
		},
	}
	// Every client version, including one far above the floor: the refusal does
	// not depend on what the oldest client can read.
	clients := []string{"v0.1.0-beta.3", "v0.1.0-beta.4", "v0.6.1"}

	// Control: the same bundle with its end dates is published for each client,
	// so a refusal below is the end date and nothing else.
	// The control bundle is assembled once; every build below gets its own
	// deep copy (the mutations replace sections and entries of the copy).
	control := recordsBase(t, allRecords(t))
	for _, oldest := range clients {
		b := control.clone()
		index, targets, err := buildWith(t, b, publicationPolicy(oldest))
		if err != nil || len(index.Bytes) == 0 || len(targets) == 0 {
			t.Fatalf("control, oldest %s: %v", oldest, err)
		}
		if _, err := ParseExternalIndex(index.Bytes); err != nil {
			t.Fatalf("control, oldest %s: the index does not parse: %v", oldest, err)
		}
	}

	for kind, change := range mutate {
		for name, how := range hows {
			for _, oldest := range clients {
				b := control.clone()
				change(t, &b, how)
				index, targets, err := buildWith(t, b, publicationPolicy(oldest))
				// A refusal is an integrity or an invalid-request error; which one
				// depends on the layer that sees the record first.
				if err == nil || !(errors.Is(err, ErrIntegrity) || errors.Is(err, ErrInvalid)) || index.Bytes != nil || targets != nil {
					t.Fatalf("%s, end %s, oldest %s: published (err=%v, index=%d bytes, targets=%d)", kind, name, oldest, err, len(index.Bytes), len(targets))
				}
			}
		}
	}
}

// The embedded-pack publisher entry (what the maintainer tool calls) refuses a
// pack whose records have no end date as well, before any byte is returned.
func TestPublishFromPackRefusesARecordWithoutAnEndDate(t *testing.T) {
	t.Parallel()
	sections := allRecords(t)
	for kind, bad := range map[string]recordSections{
		"line attestation": {LineAttestations: setSectionEnd(t, sections.LineAttestations, "absent"), PathPolicies: sections.PathPolicies, ServedAPIs: sections.ServedAPIs},
		"path policy":      {LineAttestations: sections.LineAttestations, PathPolicies: setSectionEnd(t, sections.PathPolicies, "absent"), ServedAPIs: sections.ServedAPIs},
		"served-API list":  {LineAttestations: sections.LineAttestations, PathPolicies: sections.PathPolicies, ServedAPIs: setSectionEnd(t, sections.ServedAPIs, `""`)},
	} {
		index, targets, _, err := BuildExternalTargetsFromPackPinned(recordsPack(t, bad), "5", "v0.6.1")
		if err == nil || index.Bytes != nil || targets != nil {
			t.Fatalf("%s: published (err=%v)", kind, err)
		}
	}
	if _, targets, _, err := BuildExternalTargetsFromPackPinned(recordsPack(t, sections), "5", "v0.6.1"); err != nil || len(targets) == 0 {
		t.Fatalf("control: %v", err)
	}
}
