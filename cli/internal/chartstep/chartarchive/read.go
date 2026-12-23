// SPDX-License-Identifier: AGPL-3.0-only

// Package chartarchive unpacks one chart package (a gzip compressed tar
// archive with one top directory) into memory. It writes no file, follows no
// link and runs nothing. An archive beyond a bound, or with anything but plain
// files and directories, is refused and never read in part.
package chartarchive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"strings"
)

// Bounds of one package.
const (
	MaxArchiveBytes  = 32 << 20 // the compressed package
	MaxUnpackedBytes = 32 << 20 // all files of the package
	MaxStreamBytes   = 64 << 20 // the uncompressed tar stream, headers included
	MaxEntries       = 4096
)

// ErrRefused reports a package that is not read. It names nothing of the file.
var ErrRefused = errors.New("not an accepted chart package: it must be a .tgz of at most 32 MiB and 4096 entries, with plain files under one top directory that holds Chart.yaml")

// Read returns the files of the package, keyed by their slash separated path
// relative to the top directory.
func Read(raw []byte) (map[string][]byte, error) {
	if len(raw) == 0 || len(raw) > MaxArchiveBytes {
		return nil, ErrRefused
	}
	unzipped, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil, ErrRefused
	}
	stream := &io.LimitedReader{R: unzipped, N: MaxStreamBytes + 1}
	archive := tar.NewReader(stream)
	files := map[string][]byte{}
	root, entries, total := "", 0, int64(0)
	for {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, ErrRefused
		}
		if entries++; entries > MaxEntries {
			return nil, ErrRefused
		}
		switch header.Typeflag {
		case tar.TypeDir, tar.TypeXGlobalHeader:
			continue
		case tar.TypeReg:
		default:
			return nil, ErrRefused
		}
		name := header.Name
		if strings.ContainsAny(name, "\x00\\") || strings.HasPrefix(name, "/") {
			return nil, ErrRefused
		}
		// Only the spelling a path is compared by is accepted.
		if path.Clean(name) != name || name == ".." || strings.HasPrefix(name, "../") {
			return nil, ErrRefused
		}
		first, rest, nested := strings.Cut(name, "/")
		if !nested || first == "." || root != "" && first != root {
			return nil, ErrRefused
		}
		root = first
		if _, twice := files[rest]; twice {
			return nil, ErrRefused
		}
		if header.Size < 0 || header.Size > MaxUnpackedBytes-total {
			return nil, ErrRefused
		}
		data, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil || int64(len(data)) != header.Size {
			return nil, ErrRefused
		}
		total += header.Size
		files[rest] = data
	}
	// The end of the compressed stream carries its check sum.
	if _, err := io.Copy(io.Discard, stream); err != nil || stream.N == 0 {
		return nil, ErrRefused
	}
	if _, found := files["Chart.yaml"]; !found {
		return nil, ErrRefused
	}
	for name, data := range files {
		if parsed(name) && TooDeep(data) {
			return nil, ErrTooDeep
		}
	}
	return files, nil
}
