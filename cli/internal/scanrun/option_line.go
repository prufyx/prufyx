// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"slices"
	"strings"
)

// The command line of one container as the check against a program's option
// record needs it. It is the container reader's structure without any value:
// no value of an argument or of a variable leaves this file.

// LineOption is one option as written.
type LineOption struct {
	// Name is without dashes; Spelled keeps them. Either may be a value of the
	// user's: neither is printed unless a record of the program holds the name.
	Name, Spelled string
	Dashes        int
	// At is the number of the word among command and args, the first being 1, or
	// 0 when the two are not lists of words. It stands for a name not printed.
	At int
	// Equals is a value written in the same word, after "=".
	Equals bool
	// Word means that the next word does not start with a dash.
	Word bool
	// AfterBare is the index of the option written without "=" in the word
	// right before this one, or -1: this word may be that option's value.
	AfterBare int
	// AfterStray means that an earlier word is one a program may stop reading
	// options at, so this one may never be read.
	AfterStray bool
}

// OptionLine is what a container runs.
type OptionLine struct {
	// Image is the reference as written; Repository is it normalised, without
	// tag and digest, or "".
	Image, Repository, Tag, Digest string
	// Command is the first word of command, "" when none is written.
	Command    string
	Subcommand []string
	Options    []LineOption
	// Loose means that a word of the line is neither the subcommand, an option
	// nor the word right after an option written without "=", or that the line
	// may pass options the manifest does not write.
	Loose []string
	// Env are the names of the variables the container sets; EnvFrom are the
	// objects it imports whole.
	Env, EnvFrom []string
	// MountPaths are where volumes are mounted over the image.
	MountPaths []string
}

// ImageRepository is the repository of an image reference, spelled as the image
// readers compare it.
func ImageRepository(reference string) (string, bool) { return repositoryOf(reference) }

// ContainerOptions reads the command line of one container.
func ContainerOptions(container map[string]any) OptionLine {
	program := readProgram(container)
	out := OptionLine{Image: program.Image, Tag: program.Tag, Digest: program.Digest, Subcommand: slices.Clone(program.Subcommand)}
	out.Repository, _ = repositoryOf(program.Image)
	loose := func(why string) {
		if !slices.Contains(out.Loose, why) {
			out.Loose = append(out.Loose, why)
		}
	}
	command, args, followed := commandWords(container)
	switch {
	case !followed:
		loose(argsNotWords)
	case program.Unreadable == argsShell:
		loose(argsShell)
	case unfollowed(container):
		loose("the command line may take options the manifest does not write (a script, a variable as a whole word, a file of arguments)")
	}
	if len(command) > 0 {
		out.Command = command[0]
	}
	var line []string
	if len(command) > 1 {
		line = append(line, command[1:]...)
	}
	line = append(line, args...)

	flags := program.Flags
	bare := -1
	// stray is set by the first word a program may stop reading options at.
	stray := false
	strays := func(why string) {
		stray = true
		loose(why)
	}
	// A word the subcommand was read past is skipped by the loop below.
	if n := len(program.Subcommand); n > len(line) || !slices.Equal(line[:n], program.Subcommand) {
		strays(argsPosition)
	}
	// An empty word is no subcommand, and a program stops reading options at it.
	if slices.Contains(program.Subcommand, "") {
		strays(argsPosition)
	}
	for index := len(program.Subcommand); index < len(line); index++ {
		word := line[index]
		previous := bare
		bare = -1
		name, value, equals := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(word, "-"), "-"), "=")
		switch {
		case word == "--" || strings.HasPrefix(word, "@"):
			strays("the line holds -- or a file of arguments")
		case !strings.HasPrefix(word, "-") || word == "-":
			if previous < 0 {
				strays(argsPosition)
			}
		case len(flags) == 0 || flags[0].Name != name:
			strays("a word of the line cannot be read as an option")
		default:
			flags = flags[1:]
			option := LineOption{Name: name, Spelled: "-" + name, Dashes: 1, Equals: equals, AfterBare: previous, AfterStray: stray}
			if strings.HasPrefix(word, "--") {
				option.Dashes, option.Spelled = 2, "--"+name
			}
			// line starts after the first word of command, when there is one.
			if followed {
				option.At = index + 1 + min(len(command), 1)
			}
			// One word that holds several options would hide all but the first.
			if strings.Contains(value, " -") {
				loose("one word of the line holds more than one option")
			}
			if !equals {
				// "-" alone is a word too.
				option.Word = index+1 < len(line) && (!strings.HasPrefix(line[index+1], "-") || line[index+1] == "-")
				bare = len(out.Options)
			}
			out.Options = append(out.Options, option)
		}
	}
	env, ok := container["env"].([]any)
	if !ok && container["env"] != nil {
		loose("env is not a list")
	}
	for _, item := range env {
		entry, _ := item.(map[string]any)
		name, _ := entry["name"].(string)
		out.Env = append(out.Env, name)
	}
	imports, ok := container["envFrom"].([]any)
	if !ok && container["envFrom"] != nil {
		loose("envFrom is not a list")
	}
	for _, item := range imports {
		entry, _ := item.(map[string]any)
		name := ""
		for _, key := range []string{"configMapRef", "secretRef"} {
			if source, ok := entry[key].(map[string]any); ok {
				name, _ = source["name"].(string)
			}
		}
		out.EnvFrom = append(out.EnvFrom, name)
	}
	mounts, _ := container["volumeMounts"].([]any)
	for _, item := range mounts {
		mount, _ := item.(map[string]any)
		if at, _ := mount["mountPath"].(string); at != "" {
			out.MountPaths = append(out.MountPaths, path.Clean(at))
		}
	}
	return out
}
