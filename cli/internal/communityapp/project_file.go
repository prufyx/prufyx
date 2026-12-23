// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"errors"
	"fmt"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/projectfile"
)

const projectFileUsage = "Usage: prufyx project-file check [DIR] [--tags FILE]"

const projectFileHelp = projectFileUsage + `
For maintainers: checks the form of ` + projectfile.FileName + ` in DIR (default: the
current folder) and looks up the places it names. Offline and read only: no
program is started and nothing is sent. It says nothing about an upgrade.
  --tags FILE   the output of git tag; every tag must then have a place
Exit status: 0 the file is accepted (form), 2 it is not accepted.
Docs: cli/docs/project-file.md`

func (r runtime) projectFileCommand(args []string) int {
	if len(args) == 0 {
		return r.usage(projectFileUsage)
	}
	if hasHelp(args) {
		return r.commandHelp("project-file")
	}
	if args[0] != "check" {
		return r.usage(projectFileUsage)
	}
	dir, tags := "", ""
	for i := 1; i < len(args); i++ {
		arg := args[i]
		value, joined := strings.CutPrefix(arg, "--tags=")
		switch {
		case (joined || arg == "--tags") && tags == "":
			if !joined && i+1 < len(args) {
				i++
				value = args[i]
			}
			if value == "" || value == "-" {
				return r.usage(projectFileUsage)
			}
			tags = value
		case arg != "" && !strings.HasPrefix(arg, "-") && dir == "":
			dir = arg
		default:
			return r.usage(projectFileUsage)
		}
	}
	if dir == "" {
		dir = "."
	}
	result, err := projectfile.Check(dir, tags)
	if err != nil {
		return r.projectFileRefused(err)
	}
	r.projectFileAccepted(result)
	return ExitOK
}

func (r runtime) projectFileRefused(err error) int {
	var refused *projectfile.Error
	if !errors.As(err, &refused) {
		return r.fail(projectfile.FileName+": not accepted", ExitUsage)
	}
	code := r.fail(projectfile.FileName+": not accepted: "+refused.Error(), ExitUsage)
	for _, tag := range refused.Tags {
		fmt.Fprintf(r.stderr, "  not placed %q\n", tag)
	}
	return code
}

func (r runtime) projectFileAccepted(result projectfile.Result) {
	w := r.stdout
	fmt.Fprintf(w, "%s: accepted (form)\n", projectfile.FileName)
	fmt.Fprintf(w, "  repository %s\n", result.File.Repository)
	for _, places := range result.Products {
		product := places.Product
		fmt.Fprintf(w, "  %-10s tags %s*\n", product.Name, product.TagPrefix)
		for _, d := range places.Definitions {
			fmt.Fprintf(w, "             definitions %s: %d files\n", d.Path, d.Files)
		}
		if chart := product.Chart; chart != nil {
			if chart.Repository == "" {
				fmt.Fprintf(w, "             chart       %s: Chart.yaml found\n", chart.Path)
			} else {
				fmt.Fprintf(w, "             chart       %s, %s: not checked here, needs its own word\n", chart.Repository, chart.Path)
			}
		}
		if product.Changelog != "" {
			fmt.Fprintf(w, "             changelog   %s: found\n", product.Changelog)
		}
	}
	if tags := result.Tags; tags == nil {
		fmt.Fprintln(w, "  tags       not checked (give --tags FILE with the output of git tag)")
	} else {
		fmt.Fprintf(w, "  tags       %d placed, %d not placed\n", tags.Placed, len(tags.NotPlaced))
		for _, p := range tags.Products {
			fmt.Fprintf(w, "             %s: %d releases, %d with a suffix, %d of its chart\n", p.Name, p.Releases, p.Suffixed, p.Chart)
		}
		fmt.Fprintf(w, "             not releases: %d\n", tags.Other)
	}
	fmt.Fprintln(w, "  read from this folder as it is now, not from a commit")
	fmt.Fprintln(w, "  not checked here: that this is the named repository; whether GitHub shows a release for a tag")
	fmt.Fprintln(w, "Takes effect from the first release that contains this file.")
}
