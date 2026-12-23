// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/communityidentity"
	"github.com/prufyx/prufyx/cli/internal/identitysources"
)

const identitiesUsage = "usage: prufyx-maintainer identities <check|drop> --root DIR"

const (
	identitiesFile = "cli/internal/communityidentity/identities.json"
	overlayFile    = cncfcheck.SubprojectsFile
)

// runIdentities checks the community identity list of a tree against every
// other identity source, or drops the rows a source holds. It reads two files
// of the tree and makes no network request.
//
// The sources other than the overlay (landscape, custom-resource table, project
// registry, image table) are those of the program, so run the program built
// from the tree whose list is checked.
//
//	check  refuses (exit 1) when a row clashes or the file does not load
//	drop   writes the file without the clashing rows and prints their slugs
func runIdentities(args []string, stdout io.Writer) error {
	if len(args) == 0 || (args[0] != "check" && args[0] != "drop") {
		return &commandError{code: 2, message: identitiesUsage}
	}
	flags := flag.NewFlagSet("identities "+args[0], flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	root := flags.String("root", "", "repository root")
	if err := flags.Parse(args[1:]); err != nil || flags.NArg() != 0 || *root == "" {
		return &commandError{code: 2, message: identitiesUsage, err: err}
	}
	listPath := filepath.Join(*root, filepath.FromSlash(identitiesFile))
	raw, err := readTreeFile(listPath, communityidentity.MaxBytes)
	if err != nil {
		return &commandError{code: 2, message: "identities: the list cannot be read", err: err}
	}
	overlay, err := readTreeFile(filepath.Join(*root, filepath.FromSlash(overlayFile)), 16<<20)
	if err != nil {
		return &commandError{code: 2, message: "identities: the sub-project overlay cannot be read", err: err}
	}
	if args[0] == "check" {
		if err := identitysources.CheckFile(raw, overlay); err != nil {
			fmt.Fprintln(stdout, err)
			return &commandError{code: 1, message: "identities check: REFUSED", printed: true, err: err}
		}
		fmt.Fprintln(stdout, "identities check: ok")
		return nil
	}
	out, dropped, err := identitysources.DropClashing(raw, overlay)
	if err != nil {
		var refusal *communityidentity.Refusal
		if errors.As(err, &refusal) {
			fmt.Fprintln(stdout, err)
		}
		return &commandError{code: 1, message: "identities drop: REFUSED", printed: errors.As(err, &refusal), err: err}
	}
	if len(dropped) == 0 {
		fmt.Fprintln(stdout, "identities drop: nothing to remove")
		return nil
	}
	if err := writeReplacing(listPath, out); err != nil {
		return &commandError{code: 2, message: "identities: the list cannot be written", err: err}
	}
	for _, slug := range dropped {
		fmt.Fprintln(stdout, "removed "+slug)
	}
	return nil
}

// readTreeFile reads a regular file of at most limit bytes.
func readTreeFile(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, fmt.Errorf("%s is not a regular file within %d bytes", filepath.Base(path), limit)
	}
	return os.ReadFile(path)
}

// writeReplacing writes data next to path and renames it over path, so a
// failure leaves the old file whole.
func writeReplacing(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), ".identities-*")
	if err != nil {
		return err
	}
	name := temp.Name()
	if _, err := temp.Write(data); err != nil {
		temp.Close()
		os.Remove(name)
		return err
	}
	if err := temp.Chmod(0o644); err != nil {
		temp.Close()
		os.Remove(name)
		return err
	}
	if err := temp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	return nil
}
