// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanconfig"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// where gives a document the place the notes name.
func where(document intake.Document, namespace, name, file string) intake.Document {
	document.Namespace, document.Name = namespace, name
	document.Source = intake.Source{Display: file, Item: -1}
	return document
}

func detectedNotes(t *testing.T, redact bool, docs ...intake.Document) []string {
	t.Helper()
	effective := scanconfig.Effective{Target: map[string]scanconfig.Value[string]{"crossplane": {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}}}
	report := &scanreport.Report{}
	lookup := func() (chartLookup, error) { return fakeCharts{}, nil }
	if err := detectCurrent(&effective, nil, docs, namesNow, report, lookup, redact); err != nil {
		t.Fatal(err)
	}
	return report.Notes
}

const notCompared = "note: this answer speaks of the crossplane installation that version was read from; another installation of crossplane that scan does not recognise in the input is not compared"

func TestDetectedVersionSaysWhereItWasRead(t *testing.T) {
	t.Parallel()
	t.Run("one workload with a namespace", func(t *testing.T) {
		notes := detectedNotes(t, false, where(confirmedCrossplane(), "crossplane-system", "crossplane", "deploy/a.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from Deployment crossplane-system/crossplane in deploy/a.yaml" || notes[2] != notCompared {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("no namespace", func(t *testing.T) {
		notes := detectedNotes(t, false, where(confirmedCrossplane(), "", "crossplane", "a.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from Deployment crossplane in a.yaml" {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("two confirmed workloads in two files, the count stands before the workload", func(t *testing.T) {
		notes := detectedNotes(t, false,
			where(confirmedCrossplane(), "ns", "first", "a.yaml"),
			where(confirmedCrossplane(), "ns", "second", "b.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from 2 workloads, the first is Deployment ns/first in a.yaml" {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("three confirmed workloads", func(t *testing.T) {
		notes := detectedNotes(t, false,
			where(confirmedCrossplane(), "ns", "first", "a.yaml"),
			where(confirmedCrossplane(), "ns", "second", "b.yaml"),
			where(confirmedCrossplane(), "ns", "third", "c.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from 3 workloads, the first is Deployment ns/first in a.yaml" {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("a workload counts once however many label sets confirm", func(t *testing.T) {
		both := podWorkload(appLabels("crossplane", "1.20.0"), appLabels("crossplane", "1.20.0"), []string{crossplaneRepo + ":v1.20.0"}, nil)
		notes := detectedNotes(t, false, where(both, "ns", "both", "a.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from Deployment ns/both in a.yaml" {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("the first workload in document order, other workloads without a confirmed signal are not counted", func(t *testing.T) {
		unlabelled := where(plainWorkload("Deployment", []string{crossplaneRepo + ":v1.20.0"}, nil), "ns", "plain", "p.yaml")
		notes := detectedNotes(t, false, unlabelled, where(confirmedCrossplane(), "ns", "labelled", "a.yaml"))
		if len(notes) != 3 || notes[1] != "note: the crossplane version was read from Deployment ns/labelled in a.yaml" {
			t.Fatalf("notes %q", notes)
		}
	})
	t.Run("a long file name is the only part a cut can reach", func(t *testing.T) {
		file := strings.Repeat("d/", 150) + "a.yaml"
		notes := detectedNotes(t, false,
			where(confirmedCrossplane(), "ns", "first", file),
			where(confirmedCrossplane(), "ns", "second", file))
		if len(notes[1]) > scanreport.MaxText || !strings.Contains(notes[1], "read from 2 workloads, the first is Deployment ns/first in d/d/") {
			t.Fatalf("note %q", notes[1])
		}
	})
	t.Run("redacted: digests, no clear text", func(t *testing.T) {
		notes := detectedNotes(t, true, where(confirmedCrossplane(), "secret-ns", "secret-name", "secret/file.yaml"))
		text := strings.Join(notes, "\n")
		for _, hidden := range []string{"secret-ns", "secret-name", "secret/file.yaml"} {
			if strings.Contains(text, hidden) {
				t.Fatalf("notes %q show %q", notes, hidden)
			}
		}
		if !strings.Contains(notes[1], "Deployment sha256:") || strings.Count(notes[1], "sha256:") != 3 {
			t.Fatalf("note %q", notes[1])
		}
	})
	t.Run("input text is cleaned like every printed input value", func(t *testing.T) {
		notes := detectedNotes(t, false, where(confirmedCrossplane(), "ns\x1b[31m", "na\nme", "f\r.yaml"))
		for _, bad := range []string{"\x1b", "\n" + "me", "\r"} {
			if strings.Contains(notes[1], bad) {
				t.Fatalf("note %q holds a raw control character", notes[1])
			}
		}
		if !strings.Contains(notes[1], `\x1b`) || !strings.Contains(notes[1], `na\x0ame`) {
			t.Fatalf("note %q", notes[1])
		}
	})
	t.Run("a conflict has neither note", func(t *testing.T) {
		notes := detectedNotes(t, false,
			where(confirmedCrossplane(), "ns", "first", "a.yaml"),
			where(plainWorkload("Deployment", []string{crossplaneRepo + ":v2.0.0"}, nil), "ns", "other", "b.yaml"))
		for _, note := range notes {
			if strings.Contains(note, "was read from") || note == notCompared {
				t.Fatalf("notes %q", notes)
			}
		}
	})
	t.Run("a declared version has neither note", func(t *testing.T) {
		effective := scanconfig.Effective{
			Target:  map[string]scanconfig.Value[string]{"crossplane": {Value: "9.9.9", Set: true, Source: scanconfig.FromFlag}},
			Current: map[string]scanconfig.Value[string]{"crossplane": {Value: "1.20.0", Set: true, Source: scanconfig.FromFlag}},
		}
		report := &scanreport.Report{}
		docs := []intake.Document{where(confirmedCrossplane(), "ns", "first", "a.yaml")}
		if err := detectCurrent(&effective, nil, docs, namesNow, report, func() (chartLookup, error) { return fakeCharts{}, nil }, false); err != nil {
			t.Fatal(err)
		}
		if len(report.Notes) != 0 {
			t.Fatalf("notes %q", report.Notes)
		}
	})
}

// crossplaneManifest is the label-older-than-image manifest with the image tag
// set, the namespace, name and a distinct file name, and without its custom
// resource when blocked is false.
func crossplaneManifest(t *testing.T, tag, namespace, name string, blocked bool) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "label-older-than-image-crossplane.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	manifest := strings.Replace(string(raw), "crossplane:v2.0.0", "crossplane:"+tag, 1)
	manifest = strings.Replace(manifest, "  name: crossplane\n  namespace: crossplane-system\n", "  name: "+name+"\n  namespace: "+namespace+"\n", 1)
	if !blocked {
		manifest = manifest[:strings.Index(manifest, "---\n")]
	}
	return manifest
}

func scanCrossplane(t *testing.T, file, manifest string, extra ...string) (Result, string) {
	t.Helper()
	_, paths := files(t, map[string]string{file: manifest})
	args := append(append([]string{}, paths...), "--now", testNow, "--to", "crossplane=2.0.1")
	return mustScan(t, newKnowledge(t, knowledgeOptions{}), append(args, extra...)...), paths[0]
}

func renderAll(t *testing.T, report scanreport.Report) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, format := range []string{"human", "json", "markdown", "sarif", "csv"} {
		data, err := scanreport.Render(report, format, scanreport.RenderOptions{})
		if err != nil {
			t.Fatal(err)
		}
		out[format] = string(data)
	}
	return out
}

// The notes stand in a BLOCKED answer and in an answer without findings, in
// the human, JSON and Markdown output. SARIF and CSV carry no notes at all.
func TestScanDetectedVersionNotesInEveryAnswer(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name    string
		blocked bool
	}{{"BLOCKED", true}, {"no finding", false}} {
		t.Run(test.name, func(t *testing.T) {
			result, path := scanCrossplane(t, "crossplane.yaml", crossplaneManifest(t, "v1.20.0", "crossplane-system", "crossplane", test.blocked))
			report := result.Report
			if test.blocked != (report.Verdict == scanreport.VerdictBlocked) {
				t.Fatalf("verdict %s gaps %v", report.Verdict, gapReasons(report))
			}
			want := "note: the crossplane version was read from Deployment crossplane-system/crossplane in " + path
			if !containsNote(report.Notes, want) || !containsNote(report.Notes, notCompared) {
				t.Fatalf("notes %q", report.Notes)
			}
			out := renderAll(t, report)
			for _, format := range []string{"human", "json", "markdown"} {
				if !strings.Contains(out[format], "Deployment crossplane-system/crossplane in ") || !strings.Contains(out[format], "is not compared") {
					t.Fatalf("%s output lacks the notes:\n%s", format, out[format])
				}
			}
			for _, format := range []string{"sarif", "csv"} {
				if strings.Contains(out[format], "was read from") || strings.Contains(out[format], "is not compared") {
					t.Fatalf("%s carries a note", format)
				}
			}
		})
	}
}

func containsNote(notes []string, want string) bool {
	for _, note := range notes {
		if note == want {
			return true
		}
	}
	return false
}

func TestScanDetectedVersionNotesAbsentWhenNotDetected(t *testing.T) {
	t.Parallel()
	t.Run("declared with --from", func(t *testing.T) {
		result, _ := scanCrossplane(t, "crossplane.yaml", crossplaneManifest(t, "v1.20.0", "crossplane-system", "crossplane", true), "--from", "crossplane=1.20.0")
		for _, note := range result.Report.Notes {
			if strings.Contains(note, "was read from") || note == notCompared || strings.Contains(note, "was detected") {
				t.Fatalf("notes %q", result.Report.Notes)
			}
		}
	})
	t.Run("conflict", func(t *testing.T) {
		result, _ := scanCrossplane(t, "crossplane.yaml", crossplaneManifest(t, "v2.0.0", "crossplane-system", "crossplane", true))
		for _, note := range result.Report.Notes {
			if strings.Contains(note, "was read from") || note == notCompared {
				t.Fatalf("notes %q", result.Report.Notes)
			}
		}
	})
}

// With --redact neither the file, the namespace nor the workload name shows
// anywhere; without it they do.
func TestScanRedactHidesWhereTheVersionWasRead(t *testing.T) {
	t.Parallel()
	const file, namespace, name = "hidden-file-xyz.yaml", "hidden-ns-abc", "hidden-name-def"
	manifest := crossplaneManifest(t, "v1.20.0", namespace, name, true)
	plain, path := scanCrossplane(t, file, manifest)
	if !containsNote(plain.Report.Notes, "note: the crossplane version was read from Deployment "+namespace+"/"+name+" in "+path) {
		t.Fatalf("notes %q", plain.Report.Notes)
	}
	redacted, path := scanCrossplane(t, file, manifest, "--redact")
	for format, text := range renderAll(t, redacted.Report) {
		for _, hidden := range []string{file, namespace, name, filepath.Dir(path)} {
			if strings.Contains(text, hidden) {
				t.Fatalf("%s output shows %q:\n%s", format, hidden, text)
			}
		}
	}
	found := false
	for _, note := range redacted.Report.Notes {
		found = found || (strings.Contains(note, "was read from Deployment sha256:") && strings.Count(note, "sha256:") == 3)
	}
	if !found {
		t.Fatalf("notes %q", redacted.Report.Notes)
	}
}
