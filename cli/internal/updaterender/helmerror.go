// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"bytes"
	"errors"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"gopkg.in/yaml.v3"
)

// Helm's messages can quote values. HelmError therefore shows only messages of a
// known form. The one form with free text, the message a chart writes itself
// with "fail" or "required", is shown with the caller's values and everything
// that looks like a secret hidden.

const (
	maxHelmError  = 32 << 10
	maxErrorLines = 4
	maxErrorLine  = 300
	hidden        = "[hidden]"
)

var (
	failRE    = regexp.MustCompile(`^(Error: execution error at \([A-Za-z0-9_./-]+:[0-9]+:[0-9]+\):)(.*)$`)
	nilRE     = regexp.MustCompile(`^Error: template: [A-Za-z0-9_./-]+:[0-9]+:[0-9]+: executing "[A-Za-z0-9_./-]+" at <[A-Za-z0-9_.$]+>: nil pointer evaluating interface \{\}\.[A-Za-z0-9_-]+$`)
	missingRE = regexp.MustCompile(`^Error: .*(found in Chart\.yaml, but missing in charts/ directory: [a-z0-9._, -]+)$`)
	absentRE  = regexp.MustCompile(`^Error: (chart "[a-z0-9._-]+" (?:version "[0-9A-Za-z.+-]+" |matching [0-9A-Za-z.+-]+ )?not found in )(\S+)( (?:repository|index))\b`)
	schemaRE  = regexp.MustCompile(`^- at '[A-Za-z0-9_./-]*': (?:got [a-z]+, want [a-z]+|missing propert(?:y|ies) '[A-Za-z0-9_.-]+'(?:, '[A-Za-z0-9_.-]+')*)$`)
	secretRE  = regexp.MustCompile(`(?i)(pass|pwd|secret|token|key|cred|auth|sig)`)
	labelRE   = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|key|credential)s?["']?(:|=)?$`)
	keyPathRE = regexp.MustCompile(`^\.?[A-Za-z_][A-Za-z0-9_-]{0,30}(\.[A-Za-z_][A-Za-z0-9_-]{0,30})+$`)
)

// HelmError is the part of a failed "helm template" standard error that can be
// shown, at most a few short lines, or nil. args are the arguments helm ran with;
// the values files they name say what must not be repeated. Nothing is shown
// under redact, when those files cannot be read, or for a message of no known
// form.
func HelmError(stderr []byte, args []string, redact bool) []string {
	if redact {
		return nil
	}
	values, ok := givenValues(args)
	if !ok {
		return nil
	}
	if len(stderr) > maxHelmError {
		stderr = stderr[:maxHelmError]
	}
	var lines []string
	for _, line := range strings.Split(string(stderr), "\n") {
		if len(lines) == 0 && !strings.HasPrefix(line, "Error: ") {
			continue
		}
		if strings.HasPrefix(line, "Use --debug") {
			break
		}
		line = strings.TrimSpace(strings.Map(func(r rune) rune {
			switch {
			case r == '\t':
				return ' '
			case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
				return -1
			}
			return r
		}, line))
		if line != "" {
			lines = append(lines, line)
		}
	}
	if len(lines) == 0 {
		return nil
	}
	first := lines[0]
	var out []string
	switch {
	case failRE.MatchString(first):
		found := failRE.FindStringSubmatch(first)
		message := strings.Join(append([]string{found[2]}, lines[1:]...), "\n")
		for i, line := range strings.Split(withoutSecrets(message, values), "\n") {
			switch {
			case i == 0:
				out = append(out, strings.TrimSpace(found[1]+" "+line))
			case line != "":
				out = append(out, line)
			}
		}
	case nilRE.MatchString(first):
		out = []string{first}
	case missingRE.MatchString(first):
		out = []string{"Error: " + missingRE.FindStringSubmatch(first)[1]}
	case absentRE.MatchString(first):
		found := absentRE.FindStringSubmatch(first)
		out = []string{"Error: " + found[1] + withoutCredentials(found[2]) + found[3]}
	case strings.HasPrefix(first, "Error: values don't meet the specifications of the schema(s)"):
		out = []string{"Error: values don't meet the specifications of the schema(s)"}
		for _, line := range lines[1:] {
			if schemaRE.MatchString(line) {
				out = append(out, line)
			}
		}
	}
	if len(out) > maxErrorLines {
		out = out[:maxErrorLines]
	}
	for i, line := range out {
		if len(line) > maxErrorLine {
			out[i] = strings.ToValidUTF8(line[:maxErrorLine], "") + "..."
		}
	}
	return out
}

// givenValues are the texts of the values files of args, and of the values.yaml
// of a chart folder among them: every scalar, and the long words of each.
func givenValues(args []string) ([]string, bool) {
	var files []string
	for i, arg := range args {
		switch {
		case arg == "-f" && i+1 < len(args):
			files = append(files, args[i+1])
		case filepath.IsAbs(arg) && (i == 0 || args[i-1] != "-f"):
			if info, err := os.Stat(arg); err == nil && info.IsDir() {
				beside := filepath.Join(arg, "values.yaml")
				if _, err := os.Lstat(beside); err == nil {
					files = append(files, beside)
				}
			}
		}
	}
	var out []string
	var walk func(node *yaml.Node)
	walk = func(node *yaml.Node) {
		for i, child := range node.Content {
			// A key names a setting and is what a message asks for.
			if node.Kind == yaml.MappingNode && i%2 == 0 {
				continue
			}
			walk(child)
		}
		if node.Kind != yaml.ScalarNode || node.Tag == "!!bool" || node.Tag == "!!null" {
			return
		}
		out = append(out, strings.TrimSpace(node.Value))
		for _, word := range strings.FieldsFunc(node.Value, func(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune(`="':,`, r) }) {
			if len(word) >= 8 {
				out = append(out, word)
			}
		}
	}
	for _, name := range files {
		info, err := os.Lstat(name)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 4*maxFileBytes {
			return nil, false
		}
		raw, err := os.ReadFile(name)
		if err != nil {
			return nil, false
		}
		decoder := yaml.NewDecoder(bytes.NewReader(raw))
		for {
			var document yaml.Node
			if err := decoder.Decode(&document); errors.Is(err, io.EOF) {
				break
			} else if err != nil {
				return nil, false
			}
			walk(&document)
		}
	}
	// The longest first, so that no part of a longer value is left over.
	slices.SortFunc(out, func(a, b string) int { return len(b) - len(a) })
	return out, true
}

// withoutSecrets hides the values and what looks like a secret, line by line.
func withoutSecrets(message string, values []string) string {
	if at := strings.Index(message, "-----BEGIN"); at >= 0 {
		message = message[:at] + hidden
	}
	for _, value := range values {
		if len(value) >= 8 {
			message = strings.ReplaceAll(message, value, hidden)
		}
	}
	lines := strings.Split(message, "\n")
	labelled := false
	for i, line := range lines {
		words := strings.Fields(line)
		for n, word := range words {
			words[n] = safeWord(word, values, labelled)
			labelled = labelRE.MatchString(word) && strings.ContainsAny(word, ":=")
		}
		lines[i] = strings.Join(words, " ")
	}
	return strings.Join(lines, "\n")
}

// safeWord is one word of a chart's message as it can be shown. labelled says
// that the word before it names a secret.
func safeWord(word string, values []string, labelled bool) string {
	if strings.Contains(word, "://") {
		word = withoutCredentials(word)
	}
	bare := strings.Trim(word, "\"'`()[]{}<>,.;:!?")
	if bare == "" {
		return word
	}
	// A printed map or list glues a value to its key and brackets.
	given := func(part string) bool { return len(part) >= 3 && slices.Contains(values, part) }
	if labelled || given(bare) || slices.ContainsFunc(strings.FieldsFunc(bare, func(r rune) bool { return strings.ContainsRune("\"'`()[]{}<>,;:=|", r) }), given) {
		return hidden
	}
	if strings.HasPrefix(bare, "/") && strings.Count(bare, "/") > 1 {
		return "[path]"
	}
	if name, value, pair := strings.Cut(word, "="); pair && (secretRE.MatchString(name) || strings.Contains(name, hidden)) && strings.Trim(value, "=\"'.,") != "" {
		return name + "=" + hidden
	}
	// A user and a password without a scheme before them.
	if at := strings.LastIndexByte(word, '@'); at > 0 && strings.Contains(word[:at], ":") {
		return hidden
	}
	letters, digits := strings.ContainsFunc(bare, unicode.IsLetter), strings.ContainsFunc(bare, unicode.IsDigit)
	if !keyPathRE.MatchString(bare) && !strings.Contains(bare, "://") && (len(bare) >= 16 && letters && digits || len(bare) >= 32) ||
		len(bare) >= 100 {
		return hidden
	}
	return strings.ReplaceAll(word, "@", "(at)")
}

// withoutCredentials drops the user, the query and the fragment of an address.
func withoutCredentials(word string) string {
	start := strings.Index(word, "://")
	if start < 0 {
		return word
	}
	for start > 0 && (unicode.IsLetter(rune(word[start-1])) || strings.ContainsRune("+-.0123456789", rune(word[start-1]))) {
		start--
	}
	end := len(strings.TrimRight(word, "\"'`)]}>,.;:!"))
	if end <= start {
		return hidden
	}
	address, err := url.Parse(word[start:end])
	if err != nil || address.Opaque != "" {
		return word[:start] + hidden
	}
	address.User, address.RawQuery, address.Fragment, address.RawFragment, address.ForceQuery = nil, "", "", "", false
	for _, part := range strings.Split(address.Path, "/") {
		if len(part) >= 24 && !strings.Contains(part, "-") {
			address.Path, address.RawPath = "/...", ""
		}
	}
	return word[:start] + address.String() + word[end:]
}
