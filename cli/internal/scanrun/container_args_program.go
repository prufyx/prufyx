// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"path"
	"regexp"
	"slices"
	"strings"
)

// containerProgram is what one container of the manifests runs, as written:
// the reader produces it before any rule looks at the container, and the rules
// take what they need from it. It holds every flag, whether or not a rule asks
// about it. It stays in memory: a literal value may be sensitive, and nothing
// here is printed or stored.
type containerProgram struct {
	// Image is the reference as written; Tag and Digest are its parts, empty
	// when not written.
	Image, Tag, Digest string
	// written holds the command and args members the container has, unchanged.
	written map[string]any
	// Subcommand are the words between the program and its first flag.
	Subcommand []string
	Flags      []programFlag
	// Unreadable is why the line as a whole, or a word of it, cannot be read;
	// empty when every word is accounted for.
	Unreadable string
}

// programFlag is one flag. Name is without its leading dashes. Value is the
// literal value, and Unreadable why there is none.
type programFlag struct {
	Name, Value, Unreadable string
}

// Why a word of the line, or a value, cannot be read.
const (
	argsShell    = "the command is a shell line"
	argsSecret   = "the args take a value from a Secret"
	argsVariable = "the args take a value from a variable"
	argsFile     = "the args name a file of arguments"
	argsNotWords = "the command or args are not a list of words"
	argsNoValue  = "no value is written with the flag"
	argsNextWord = "the value may be in the next word"
	argsPosition = "a word that is not a flag follows the flags"
)

var variableReference = regexp.MustCompile(`\$\(([^)]*)\)`)

// readProgram reads the image, command and args of one container.
func readProgram(container map[string]any) containerProgram {
	program := containerProgram{written: map[string]any{}}
	program.Image, _ = container["image"].(string)
	name, digest, _ := strings.Cut(program.Image, "@")
	program.Digest = digest
	if colon := strings.LastIndexByte(name, ':'); colon > strings.LastIndexByte(name, '/') {
		program.Tag = name[colon+1:]
	}
	fail := func(why string) {
		if program.Unreadable == "" {
			program.Unreadable = why
		}
	}
	var line []string
	for _, key := range []string{"command", "args"} {
		value, ok := container[key]
		if !ok {
			continue
		}
		program.written[key] = value
		list, ok := value.([]any)
		if !ok {
			fail(argsNotWords)
			continue
		}
		for index, item := range list {
			word, ok := item.(string)
			switch {
			case !ok:
				fail(argsNotWords)
			case key == "command" && index == 0:
				// The program itself.
				if slices.Contains([]string{"sh", "bash", "dash", "ash", "zsh"}, path.Base(word)) {
					fail(argsShell)
				}
				if strings.Contains(word, "$") {
					fail(unknownValue(container, word))
				}
			default:
				line = append(line, word)
			}
		}
	}
	if program.Unreadable == argsShell {
		return program
	}
	flags, ended := false, false
	for index, word := range line {
		if strings.HasPrefix(word, "@") {
			fail(argsFile)
			continue
		}
		if !ended && word == "--" {
			ended = true
			continue
		}
		if ended || !strings.HasPrefix(word, "-") || word == "-" {
			switch {
			case strings.Contains(word, "$"):
				fail(unknownValue(container, word))
			case !flags && !ended:
				program.Subcommand = append(program.Subcommand, word)
			default:
				fail(argsPosition)
			}
			continue
		}
		flags = true
		name, value, written := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(word, "-"), "-"), "=")
		flag := programFlag{Name: name, Value: value}
		switch {
		case strings.Contains(name, "$"):
			fail(unknownValue(container, name))
			continue
		case strings.Contains(value, "$"):
			flag.Value, flag.Unreadable = "", unknownValue(container, value)
			fail(flag.Unreadable)
		case written:
		case index+1 < len(line) && !strings.HasPrefix(line[index+1], "-"):
			flag.Unreadable = argsNextWord
		default:
			flag.Unreadable = argsNoValue
		}
		program.Flags = append(program.Flags, flag)
	}
	return program
}

// unknownValue says where the unexpanded value of a word comes from.
func unknownValue(container map[string]any, word string) string {
	for _, match := range variableReference.FindAllStringSubmatch(word, -1) {
		if fromSecret(container, match[1]) {
			return argsSecret
		}
	}
	return argsVariable
}

// fromSecret reports a variable whose value may come from a Secret: its own
// env entry names one, or it has none and the container imports a Secret.
func fromSecret(container map[string]any, name string) bool {
	env, _ := container["env"].([]any)
	for _, item := range env {
		entry, _ := item.(map[string]any)
		if entry["name"] == name {
			source, _ := entry["valueFrom"].(map[string]any)
			return source["secretKeyRef"] != nil
		}
	}
	imports, _ := container["envFrom"].([]any)
	for _, item := range imports {
		entry, _ := item.(map[string]any)
		if entry["secretRef"] != nil {
			return true
		}
	}
	return false
}
