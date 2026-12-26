// SPDX-License-Identifier: AGPL-3.0-only

package rendercompare

import (
	"bytes"
	"errors"
	"fmt"
	"os"

	"github.com/prufyx/prufyx/cli/internal/chartstep/fixedfields"
	"github.com/prufyx/prufyx/cli/internal/intake"
)

// File is one file of a side, and where it lies in the joined stream.
type File struct {
	Name, SHA256 string
	// firstLine is the line of the stream the file starts at; 0 when nothing of
	// the file is in the stream. documentsBefore and documents count the
	// non-empty documents before the file and in it.
	firstLine, documentsBefore, documents int
}

// Side is what one side of a comparison was read from: one file, or the
// manifest files of a folder joined into one stream.
type Side struct {
	Raw    []byte
	Files  []File
	Folder bool
	// Skipped counts the entries of a folder that were not read.
	Skipped int
	// Repeats are the label and annotation keys written twice; Raw holds the
	// last entry of each.
	Repeats []Repeat
}

// Repeat is a repeated label or annotation key of one file.
type Repeat struct {
	File string
	intake.Repeat
}

// lastLabelWins is intake.LastLabelWins, naming the file in a refusal.
func lastLabelWins(name string, raw []byte) ([]byte, []intake.Repeat, error) {
	out, repeats, err := intake.LastLabelWins(raw)
	var twice *intake.RepeatedKey
	if errors.As(err, &twice) {
		twice.File = name
	}
	return out, repeats, err
}

func (s *Side) repeated(name string, repeats []intake.Repeat) {
	for _, repeat := range repeats {
		s.Repeats = append(s.Repeats, Repeat{File: name, Repeat: repeat})
	}
}

// ReadSide reads one side under the input rules of scan: no symlink is
// followed and a file writable by group or other is refused.
func ReadSide(path string) (Side, error) {
	options := intake.Options{Permissions: intake.RefuseWritable, Limits: intake.Limits{
		FileBytes: fixedfields.MaxRenderBytes, TotalBytes: fixedfields.MaxRenderBytes,
	}, Rendered: true}
	options.Rewrite = func(display string, raw []byte) ([]byte, error) {
		out, _, err := lastLabelWins(display, raw)
		return out, err
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		record, raw, err := intake.ReadFile(path, options)
		if err != nil {
			return Side{}, err
		}
		raw, repeats, err := lastLabelWins(path, raw)
		if err != nil {
			return Side{}, err
		}
		side := Side{Raw: raw, Files: []File{{Name: path, SHA256: record.Digest}}}
		side.repeated(path, repeats)
		return side, nil
	}
	workspace, err := intake.Open([]string{path}, options)
	if err != nil {
		if worded := decodeRefusal(intake.RenderedRefusal(err)); worded != ErrInput {
			return Side{}, worded
		}
		return Side{}, err
	}
	side := Side{Folder: true}
	for _, omission := range workspace.Omissions {
		switch omission.Reason {
		case intake.ReasonNotManifestName, intake.ReasonSymlinkNotFollowed,
			intake.ReasonHiddenDirectorySkipped, intake.ReasonNotRegularFile:
			side.Skipped++
		}
	}
	var stream bytes.Buffer
	lines, documents := 0, 0
	for _, listed := range workspace.Files {
		record, raw, err := intake.ReadFile(listed.Display, options)
		if err != nil {
			return Side{}, err
		}
		if record.Digest != listed.Digest {
			return Side{}, fmt.Errorf("%w: %s changed while it was read", intake.ErrInput, listed.Display)
		}
		file := File{Name: listed.Display, SHA256: record.Digest}
		raw, repeats, err := lastLabelWins(listed.Display, raw)
		if err != nil {
			return Side{}, err
		}
		side.repeated(listed.Display, repeats)
		if len(raw) > 0 {
			// Each file must be readable by itself, so that no file can change
			// how the next one is read.
			count, err := documentsOf(raw)
			if err != nil {
				return Side{}, fmt.Errorf("%w (%s)", err, listed.Display)
			}
			if stream.Len() > 0 {
				stream.WriteString("---\n")
				lines++
			}
			file.firstLine, file.documentsBefore, file.documents = lines+1, documents, count
			stream.Write(raw)
			if raw[len(raw)-1] != '\n' {
				stream.WriteByte('\n')
			}
			lines += bytes.Count(raw, []byte("\n"))
			if raw[len(raw)-1] != '\n' {
				lines++
			}
			documents += count
			if stream.Len() > fixedfields.MaxRenderBytes {
				return Side{}, ErrInput
			}
		}
		side.Files = append(side.Files, file)
	}
	side.Raw = stream.Bytes()
	return side, nil
}

// documentsOf counts the non-empty documents of one file.
func documentsOf(raw []byte) (int, error) {
	workspace, err := intake.DecodeRendered("render", raw)
	if err != nil {
		return 0, decodeRefusal(err)
	}
	count := 0
	for _, document := range workspace.Documents {
		count = max(count, document.Source.Document+1)
	}
	for _, omission := range workspace.Omissions {
		if omission.Reason == intake.ReasonUnparseable {
			return 0, ErrInput
		}
		count = max(count, omission.Source.Document+1)
	}
	return count, nil
}

// starts are the lines of the stream at which a file of a folder begins.
func (s Side) starts() map[int]bool {
	out := map[int]bool{}
	for _, file := range s.Files {
		if file.firstLine > 0 {
			out[file.firstLine] = true
		}
	}
	return out
}

// place turns a place of the joined stream into a place of the user's file.
func (s Side) place(p *Place, show func(string) string) *Place {
	if p == nil || !s.Folder {
		return p
	}
	for _, file := range s.Files {
		if p.Document > file.documentsBefore && p.Document <= file.documentsBefore+file.documents {
			out := Place{File: show(file.Name), Document: p.Document - file.documentsBefore, Line: p.Line}
			if p.Line >= file.firstLine {
				out.Line = p.Line - file.firstLine + 1
			}
			return &out
		}
	}
	return p
}
