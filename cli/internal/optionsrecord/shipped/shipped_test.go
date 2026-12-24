// SPDX-License-Identifier: AGPL-3.0-only

package shipped

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

// The records of these tests are made up: no real program is meant.

func digestOf(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func record(release string) string {
	return `{"accepted":[{"allowed":null,"default":null,"name":"kept","proof":"help","takesValue":true}],"deprecated":[],"forms":null,` +
		`"image":{"digest":"sha256:` + strings.Repeat("1", 64) + `","platform":"linux/amd64","repository":"registry.example/demo"},` +
		`"moving":null,"program":"demo","project":"demo","refused":[],"release":"` + release + `",` +
		`"schema":"prufyx.io/program-options/v1","start":null,"subcommand":null,"tool":{"reader":"own-flags","version":"1"}}`
}

func sighting(platform, digit, date string) string {
	return `{"date":"` + date + `","digest":"sha256:` + strings.Repeat(digit, 64) + `","platform":"` + platform + `"}`
}

var (
	firstSeen  = sighting("linux/amd64", "1", "2026-01-02")
	secondSeen = sighting("linux/arm64", "2", "2026-01-03")
)

func entryOf(record, seen string) string {
	return `{"basis":"seen by starting the released program","record":` + record + `,"seen":` + seen + `}`
}

func entry(release string) string {
	return entryOf(record(release), "["+firstSeen+","+secondSeen+"]")
}

func file(entries ...string) string {
	return `{"records":[` + strings.Join(entries, ",") + `],"schema":"prufyx.io/shipped-program-options/v1"}` + "\n"
}

// The file in the program is the one the code names, and it loads. It holds no
// record yet: who adds the first ones also rewrites the pinned digest, this
// count, cli/docs/options-record.md and the changelog.
func TestTheFileInTheProgramIsThePinnedOne(t *testing.T) {
	if got := digestOf(data); got != Digest {
		t.Fatalf("records.json is %s, the code pins %s", got, Digest)
	}
	set, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Records()) != 0 {
		t.Fatalf("%d records", len(set.Records()))
	}
}

func TestAChangedFileIsRefused(t *testing.T) {
	good := []byte(file(entry("1.0.0")))
	if _, err := load(good, digestOf(good)); err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"another file":    []byte(file()),
		"one byte more":   append([]byte(file(entry("1.0.0"))), '\n'),
		"nothing":         nil,
		"the pin of this": good,
	} {
		pinned := digestOf(good)
		if name == "the pin of this" {
			pinned = Digest
		}
		set, err := load(raw, pinned)
		if set != nil || !errors.Is(err, ErrShipped) {
			t.Errorf("%s: %v %v", name, set, err)
		}
	}
}

func TestParseKeepsTheBasisAndTheDates(t *testing.T) {
	set, err := Parse([]byte(file(entry("1.0.0"), entry("2.0.0"))))
	if err != nil {
		t.Fatal(err)
	}
	records := set.Records()
	if len(records) != 2 || records[0].Release != "1.0.0" || records[1].Release != "2.0.0" {
		t.Fatalf("%+v", records)
	}
	seen, found := set.Seen(records[1])
	if !found || seen.Basis != BasisReleased ||
		seen.First != (Sighting{Platform: "linux/amd64", Digest: "sha256:" + strings.Repeat("1", 64), Date: "2026-01-02"}) ||
		seen.Second != (Sighting{Platform: "linux/arm64", Digest: "sha256:" + strings.Repeat("2", 64), Date: "2026-01-03"}) {
		t.Fatalf("%+v %v", seen, found)
	}
	if records[1].SHA256 != digestOf([]byte(record("2.0.0")+"\n")) {
		t.Fatal(records[1].SHA256)
	}
}

// Both platforms may have been seen on one day.
func TestParseTakesOneDayForBothPlatforms(t *testing.T) {
	seen := "[" + firstSeen + "," + sighting("linux/arm64", "2", "2026-01-02") + "]"
	if _, err := Parse([]byte(file(entryOf(record("1.0.0"), seen)))); err != nil {
		t.Fatal(err)
	}
}

// Anything not understood in full refuses the whole file.
func TestParseRefusesTheWholeFile(t *testing.T) {
	good := file(entry("1.0.0"))
	with := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("%q is not in the file", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	seen := func(list ...string) string { return file(entryOf(record("1.0.0"), "["+strings.Join(list, ",")+"]")) }
	arm := strings.Replace(record("1.0.0"), `"platform":"linux/amd64"`, `"platform":"linux/arm64"`, 1)
	for name, raw := range map[string]string{
		"empty":                        "",
		"not JSON":                     "{\n",
		"no newline":                   strings.TrimSuffix(good, "\n"),
		"text after":                   good + "{}\n",
		"a tab":                        with(`"records":`, "\"records\":\t"),
		"not UTF-8":                    with("demo", "de\xffmo"),
		"another schema":               with("shipped-program-options/v1", "shipped-program-options/v2"),
		"no schema":                    `{"records":[]}` + "\n",
		"no records":                   `{"schema":"prufyx.io/shipped-program-options/v1"}` + "\n",
		"records null":                 `{"records":null,"schema":"prufyx.io/shipped-program-options/v1"}` + "\n",
		"unknown field of the file":    with(`,"schema"`, `,"other":true,"schema"`),
		"field after the schema":       with("v1\"}\n", "v1\",\"z\":1}\n"),
		"records twice":                with(`,"schema"`, `,"records":[],"schema"`),
		"unknown field of an entry":    with(`,"seen":`, `,"note":"x","seen":`),
		"field after the sightings":    with(secondSeen+`]}`, secondSeen+`],"z":1}`),
		"no basis":                     with(`"basis":"seen by starting the released program",`, ""),
		"another basis":                with("seen by starting the released program", "read in the help"),
		"basis not a text":             with(`"seen by starting the released program"`, "true"),
		"one sighting":                 seen(firstSeen),
		"the second one only":          seen(secondSeen),
		"three sightings":              seen(firstSeen, secondSeen, sighting("linux/arm64", "3", "2026-01-04")),
		"no sighting":                  seen(),
		"no seen":                      with(`,"seen":[`+firstSeen+`,`+secondSeen+`]`, ""),
		"sighting null":                seen(firstSeen, "null"),
		"dates alone":                  seen(`"2026-01-02"`, `"2026-01-03"`),
		"amd64 twice":                  seen(firstSeen, sighting("linux/amd64", "2", "2026-01-03")),
		"arm64 twice":                  seen(sighting("linux/arm64", "1", "2026-01-02"), secondSeen),
		"platforms the wrong way":      seen(sighting("linux/arm64", "2", "2026-01-02"), sighting("linux/amd64", "1", "2026-01-03")),
		"another platform":             seen(firstSeen, sighting("linux/s390x", "2", "2026-01-03")),
		"first digest of another":      seen(sighting("linux/amd64", "3", "2026-01-02"), secondSeen),
		"one image for both":           seen(firstSeen, sighting("linux/arm64", "1", "2026-01-03")),
		"second digest not a digest":   seen(firstSeen, strings.Replace(secondSeen, "sha256:", "sha1:", 1)),
		"unknown field of a sighting":  with(`"platform":"linux/arm64"}`, `"platform":"linux/arm64","z":1}`),
		"no date":                      with(`"date":"2026-01-02",`, ""),
		"no digest":                    with(`"digest":"sha256:`+strings.Repeat("2", 64)+`",`, ""),
		"no platform":                  with(`,"platform":"linux/arm64"`, ""),
		"a date twice":                 with(`"date":"2026-01-02",`, `"date":"2026-01-02","date":"2026-01-02",`),
		"the record is of arm64":       file(entryOf(arm, "["+firstSeen+","+secondSeen+"]")),
		"dates the wrong way":          with("2026-01-03", "2026-01-01"),
		"not a date":                   with("2026-01-03", "2026-02-30"),
		"a short date":                 with("2026-01-03", "2026-1-3"),
		"unknown field of a record":    with(`"deprecated":[]`, `"deprecated":[],"extra":true`),
		"a key of a record twice":      with(`"moving":null`, `"moving":null,"moving":null`),
		"another schema of a record":   with("prufyx.io/program-options/v1", "prufyx.io/program-options/v2"),
		"a record that is no object":   file(entryOf("null", "["+firstSeen+","+secondSeen+"]")),
		"a good and a bad record":      file(entry("1.0.0"), strings.Replace(entry("2.0.0"), `"refused":[]`, `"refused":[1]`, 1)),
		"one record twice":             file(entry("1.0.0"), entry("1.0.0")),
		"one release with and without": file(entry("1.0.0"), entry("v1.0.0")),
		"records out of order":         file(entry("2.0.0"), entry("1.0.0")),
	} {
		set, err := Parse([]byte(raw))
		if set != nil || !errors.Is(err, ErrShipped) {
			t.Errorf("%s: %v %v", name, set, err)
		}
	}
}
