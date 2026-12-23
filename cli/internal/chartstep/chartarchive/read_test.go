// SPDX-License-Identifier: AGPL-3.0-only

package chartarchive

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"testing"
)

func pack(t *testing.T, names []string, body string) []byte {
	t.Helper()
	var out bytes.Buffer
	zipped := gzip.NewWriter(&out)
	archive := tar.NewWriter(zipped)
	for _, name := range names {
		if err := archive.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestReadStripsTheChartDirectory(t *testing.T) {
	files, err := Read(pack(t, []string{"demo/Chart.yaml", "demo/templates/a.yaml"}, "x"))
	if err != nil || len(files) != 2 || string(files["Chart.yaml"]) != "x" || string(files["templates/a.yaml"]) != "x" {
		t.Fatalf("%v %v", files, err)
	}
}

func TestReadRefuses(t *testing.T) {
	many := []string{"demo/Chart.yaml"}
	for i := 0; i <= MaxEntries; i++ {
		many = append(many, "demo/f"+strconv.Itoa(i))
	}
	var zeros bytes.Buffer
	zipped := gzip.NewWriter(&zeros)
	chunk := make([]byte, 1<<20)
	for range MaxStreamBytes>>20 + 2 {
		if _, err := zipped.Write(chunk); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipped.Close(); err != nil {
		t.Fatal(err)
	}
	big := pack(t, []string{"demo/Chart.yaml", "demo/a", "demo/b"}, string(make([]byte, MaxUnpackedBytes/2)))
	whole := pack(t, []string{"demo/Chart.yaml"}, "name: demo")
	for name, raw := range map[string][]byte{
		"empty":            nil,
		"text":             []byte("not an archive"),
		"cut short":        whole[:len(whole)/2],
		"no Chart.yaml":    pack(t, []string{"demo/values.yaml"}, "x"),
		"outside a folder": pack(t, []string{"Chart.yaml"}, "x"),
		"absolute":         pack(t, []string{"demo/Chart.yaml", "/demo/x"}, "x"),
		"climbing":         pack(t, []string{"demo/Chart.yaml", "demo/../../x"}, "x"),
		"backslash":        pack(t, []string{"demo/Chart.yaml", `demo\..\x`}, "x"),
		"two folders":      pack(t, []string{"demo/Chart.yaml", "other/x"}, "x"),
		"twice":            pack(t, []string{"demo/Chart.yaml", "demo/Chart.yaml"}, "x"),
		"twice, spelled":   pack(t, []string{"demo/Chart.yaml", "demo/./Chart.yaml"}, "x"),
		"too many entries": pack(t, many, ""),
		"too much unpack":  big,
		"endless stream":   zeros.Bytes(),
	} {
		if files, err := Read(raw); !errors.Is(err, ErrRefused) || files != nil {
			t.Errorf("%s: %d files, %v", name, len(files), err)
		}
	}
}
