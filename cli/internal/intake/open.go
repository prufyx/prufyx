// SPDX-License-Identifier: AGPL-3.0-only

package intake

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/validation"
)

// PermissionPolicy says which file modes Open accepts.
type PermissionPolicy int

const (
	// Strict refuses a file that is readable or writable by group or other
	// (the mode must satisfy perm&0o077 == 0, so 0600 and 0400 are accepted),
	// a file owned by another user than the effective user, and a file with
	// more than one hard link.
	Strict PermissionPolicy = iota
	// RefuseWritable refuses a file that is writable by group or other. A file
	// readable by group or other is accepted and counted in a notice.
	RefuseWritable
)

// Default bounds. A zero Limits field selects the default.
const (
	DefaultFileBytes  int64 = 8 << 20
	DefaultTotalBytes int64 = 256 << 20
	DefaultFiles            = 16384
	DefaultDocuments        = 65536
	DefaultNodes            = 6000000
)

// Limits bounds one Open call. The nesting depth limit is MaxManifestDepth.
type Limits struct {
	FileBytes  int64 // bytes per file or stdin
	TotalBytes int64 // bytes over all files
	Files      int
	Documents  int // YAML documents and List items over all files
	Nodes      int // YAML nodes over all files
}

// SmallLimits is the lower profile for a machine with little memory: it bounds
// the worst case of one Open call to a few hundred MiB instead of about 2 GiB.
// Every field is below the default, and no input or option raises a bound
// above the defaults: a profile can only lower them.
func SmallLimits() Limits {
	return Limits{FileBytes: DefaultFileBytes, TotalBytes: 32 << 20, Files: 2048, Documents: 8192, Nodes: 500000}
}

func (l Limits) withDefaults() Limits {
	if l.FileBytes <= 0 {
		l.FileBytes = DefaultFileBytes
	}
	if l.TotalBytes <= 0 {
		l.TotalBytes = DefaultTotalBytes
	}
	if l.Files <= 0 {
		l.Files = DefaultFiles
	}
	if l.Documents <= 0 {
		l.Documents = DefaultDocuments
	}
	if l.Nodes <= 0 {
		l.Nodes = DefaultNodes
	}
	return l
}

// Options configures Open.
type Options struct {
	Permissions PermissionPolicy
	Limits      Limits
	// Stdin is read for the path "-"; nil means os.Stdin.
	Stdin io.Reader
	// Rendered reads every input as the output of a renderer; see
	// DecodeRendered.
	Rendered bool
	// Rewrite, when not nil, gives the bytes that are decoded instead of the
	// bytes read. The record keeps the digest and size of the bytes read.
	Rewrite func(display string, raw []byte) ([]byte, error)
}

// Errors returned by Open. Use errors.Is.
var (
	// ErrLimit wraps every exceeded bound; the message names the bound.
	ErrLimit = errors.New("input limit exceeded")
	// ErrPermissions reports a file whose mode the policy refuses.
	ErrPermissions = errors.New("input file permissions are refused")
	// ErrInput reports a path that cannot be read as input.
	ErrInput = errors.New("input cannot be read")
)

// ModeResult records how the permission policy treated one file.
type ModeResult string

const (
	// ModePrivate: no group or other access.
	ModePrivate ModeResult = "private"
	// ModeReadableByOthers: group or other can read; accepted by RefuseWritable.
	ModeReadableByOthers ModeResult = "readable-by-others"
	// ModeNotApplicable: stdin has no file mode.
	ModeNotApplicable ModeResult = "not-applicable"
)

// FileRecord describes one input file.
type FileRecord struct {
	Display string
	Digest  string // sha256 of the raw bytes
	Size    int64
	Mode    os.FileMode // permission bits; zero for stdin
	Policy  ModeResult
}

type opener struct {
	opts   Options
	limits Limits
	nodes  int
	docs   int
	total  int64
	seen   map[string]string // file identity -> display kept for it
	out    Workspace
	// searched are the digests of the unread files that were searched, and
	// searchedBytes what was read of them (see carried.go).
	searched      []string
	searchedBytes int64
}

// stdinKey cannot collide with a file identity or a path: NUL is refused in paths.
const stdinKey = "\x00stdin"

// effectiveUID is the user a Strict input file must belong to.
var effectiveUID = func() uint64 { return uint64(os.Geteuid()) }

// Open reads files, directories and stdin ("-") into one Workspace.
//
// A directory is walked recursively in lexical order. Only regular files named
// *.yaml, *.yml or *.json are read; hidden directories are skipped and
// symlinks are never followed. A symlink, or a pipe, socket or device with a
// manifest extension, is recorded as an omission (except the allowlist of files that
// cannot carry an object, and .git, which are only counted) so the result never looks
// more complete than it is; a regular file or directory that cannot be opened
// is an error. Every component is opened through directory
// descriptors, so replacing a path with a symlink while the walk runs cannot
// lead outside the directory. A file named directly is read whatever its
// extension, but it must still be a regular file and not a symlink. The same
// file reached by two paths is read once, under the lexically smallest path.
//
// Documents are ordered by file display path, then document and item index.
func Open(paths []string, opts Options) (Workspace, error) {
	if len(paths) == 0 {
		return Workspace{}, fmt.Errorf("%w: no input paths", ErrInput)
	}
	o := &opener{opts: opts, limits: opts.Limits.withDefaults(), seen: map[string]string{}}
	o.nodes = o.limits.Nodes
	for _, path := range paths {
		if err := o.openPath(path); err != nil {
			return Workspace{}, err
		}
	}
	return o.finish(), nil
}

func (o *opener) openPath(path string) error {
	if path == "-" {
		if _, done := o.seen[stdinKey]; done {
			return nil
		}
		reader := o.opts.Stdin
		if reader == nil {
			reader = os.Stdin
		}
		return o.consume(stdinKey, "-", reader, -1, 0, ModeNotApplicable)
	}
	if path == "" || strings.IndexByte(path, 0) >= 0 {
		return fmt.Errorf("%w: empty or invalid path", ErrInput)
	}
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInput, path)
	}
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%w: %s is a symlink, which is not followed", ErrInput, path)
	case info.IsDir():
		dir, err := validation.OpenInputDirectory(path)
		if err != nil {
			return openFailure(path, err)
		}
		defer dir.Close()
		return o.walk(dir, filepath.Clean(path))
	case !info.Mode().IsRegular():
		// Not opened at all: opening a device can have side effects.
		return fmt.Errorf("%w: %s is not a regular file or directory", ErrInput, path)
	default:
		file, err := validation.OpenInputRegularFile(path)
		if err != nil {
			return openFailure(path, err)
		}
		defer file.Close()
		display := filepath.Clean(path)
		if display == "-" {
			display = "./-" // "-" alone means stdin
		}
		return o.readFile(file, display)
	}
}

// openFailure is the refusal for a path that could not be opened. Where file
// and directory input is not supported at all (Windows), it keeps the cause (which
// says so and what to do instead); every other failure keeps the plain message.
func openFailure(path string, err error) error {
	if errors.Is(err, validation.ErrUnsupportedPlatform) {
		return fmt.Errorf("%w: %s: %w", ErrInput, path, err)
	}
	return fmt.Errorf("%w: %s", ErrInput, path)
}

func (o *opener) walk(dir *os.File, display string) error {
	names, err := dir.Readdirnames(-1)
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInput, display)
	}
	sort.Strings(names)
	for _, name := range names {
		child := filepath.Join(display, name)
		kind, err := validation.StatEntry(dir, name)
		if err != nil {
			return fmt.Errorf("%w: %s", ErrInput, child)
		}
		hidden := strings.HasPrefix(name, ".")
		switch kind {
		case validation.EntryDirectory:
			// Hidden directories (.git, .terraform) are not entered: the
			// directory is recorded once, so the result never looks more
			// complete than it is.
			if hidden {
				if name == ".git" {
					o.out.AllowlistSkipped++
				} else {
					o.omit(child, ReasonHiddenDirectorySkipped)
				}
				continue
			}
			sub, err := validation.OpenEntryDirectory(dir, name)
			if err != nil {
				return fmt.Errorf("%w: %s cannot be opened", ErrInput, child)
			}
			err = o.walk(sub, child)
			_ = sub.Close()
			if err != nil {
				return err
			}
		case validation.EntryRegular:
			if !isManifestName(name) {
				if allowlistedName(name) {
					o.out.AllowlistSkipped++
				} else {
					reason := ReasonNotManifestName
					if carriesText(name) {
						reason = o.search(dir, name, child)
					}
					o.omit(child, reason)
					if reason == ReasonTemplated {
						o.out.Omissions[len(o.out.Omissions)-1].Where = searchedMark
					}
				}
				continue
			}
			file, err := validation.OpenEntryFile(dir, name)
			if err != nil {
				return fmt.Errorf("%w: %s cannot be opened", ErrInput, child)
			}
			err = o.readFile(file, child)
			_ = file.Close()
			if err != nil {
				return err
			}
		case validation.EntrySymlink:
			o.omit(child, ReasonSymlinkNotFollowed)
		default:
			if isManifestName(name) {
				o.omit(child, ReasonNotRegularFile)
			} else {
				o.omit(child, ReasonNotManifestName)
			}
		}
	}
	return nil
}

// searchedMark says where the syntax of a searched file that holds a mark of a
// template was found: it is the place the gap for unrendered documents names.
const searchedMark = "a file searched as text that holds a mark of a template"

// omit records an entry that was seen and deliberately not read.
func (o *opener) omit(display string, reason Reason) {
	source := Source{Display: display, Item: -1}
	o.out.Omissions = append(o.out.Omissions, Omission{Source: source, Reason: reason})
	if mayBeNodeConfig(display, reason) {
		o.out.UnreadNodes = append(o.out.UnreadNodes, source)
	}
}

// mayBeNodeConfig reports an entry left unread that may be a k3s or RKE2
// configuration file: a link (what it names is not looked at), a special file,
// a file with .yaml or .yml inside its name (config.yaml.j2), a template by its
// extension, or a hidden directory that is not a tool's own. A file that
// certainly is no input by its name holds nothing (noInputName).
func mayBeNodeConfig(display string, reason Reason) bool {
	name := strings.ToLower(filepath.Base(display))
	switch reason {
	case ReasonSymlinkNotFollowed, ReasonNotRegularFile:
		return true
	case ReasonHiddenDirectorySkipped:
		return !toolDirectory(name)
	case ReasonNotManifestName:
		if noInputName(name) {
			return false
		}
		switch filepath.Ext(name) {
		case ".j2", ".jinja", ".jinja2", ".tmpl", ".tpl", ".gotmpl", ".tftpl", ".erb", ".ctmpl",
			".envsubst", ".mustache", ".template", ".hbs", ".liquid", ".njk":
			return true
		}
		return strings.Contains(name, ".yaml") || strings.Contains(name, ".yml")
	}
	return false
}

// noInputName reports a file that certainly is no input of a node by its name:
// a lint or format configuration of YAML, a backup, or the swap file of an
// editor. Whatever it holds, it does not hold a block.
func noInputName(name string) bool {
	switch name {
	case ".yamllint", ".yamlfmt":
		return true
	}
	if strings.HasSuffix(name, "~") {
		return true
	}
	switch filepath.Ext(name) {
	case ".bak", ".orig", ".swp", ".swo":
		return true
	}
	return false
}

// toolDirectory reports a hidden directory whose files are read by one tool
// (a forge, a CI service or an editor), not by a node. Without this, a scan of
// a repository root could never block. .git is not listed: it is never omitted.
func toolDirectory(name string) bool {
	switch name {
	case ".github", ".gitlab", ".circleci", ".vscode", ".idea":
		return true
	}
	return false
}

// allowlistedName says whether a regular file without a manifest name is a
// kind of file that cannot carry a Kubernetes object: documentation, images,
// licence-style files and ignore files. Such a file is counted, not omitted.
func allowlistedName(name string) bool {
	switch name {
	case ".gitignore", ".gitattributes", ".helmignore", ".dockerignore":
		return true
	}
	ext := filepath.Ext(name)
	switch strings.ToLower(ext) {
	case ".md", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico":
		return true
	}
	switch strings.TrimSuffix(name, ext) {
	case "README", "LICENSE", "LICENCE", "NOTICE", "CHANGELOG", "CODEOWNERS":
		return true
	}
	return false
}

func isManifestName(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".yaml", ".yml", ".json":
		return true
	}
	return false
}

func (o *opener) readFile(file *os.File, display string) error {
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrInput, display)
	}
	perm := info.Mode().Perm()
	identity, haveIdentity := validation.IdentityOf(info)
	result, err := permit(o.opts.Permissions, info, display)
	if err != nil {
		return err
	}
	key := display
	if haveIdentity {
		key = fmt.Sprintf("%d:%d", identity.Dev, identity.Ino)
	}
	if kept, done := o.seen[key]; done {
		// The same file reached by another spelling: keep one record, under
		// the lexically smallest display, whatever the argument order.
		if display < kept {
			o.rename(kept, display)
			o.seen[key] = display
		}
		return nil
	}
	return o.consume(key, display, file, info.Size(), perm, result)
}

// permit applies the permission policy to one opened regular file and says
// how it treated the file's mode.
func permit(policy PermissionPolicy, info os.FileInfo, display string) (ModeResult, error) {
	perm := info.Mode().Perm()
	identity, haveIdentity := validation.IdentityOf(info)
	switch policy {
	case RefuseWritable:
		if perm&0o022 != 0 {
			return "", fmt.Errorf("%w: %s is writable by group or other (mode %04o)", ErrPermissions, display, perm)
		}
	default:
		if perm&0o077 != 0 {
			return "", fmt.Errorf("%w: %s is accessible by group or other (mode %04o)", ErrPermissions, display, perm)
		}
		if !haveIdentity {
			return "", fmt.Errorf("%w: %s: owner and link count cannot be checked", ErrPermissions, display)
		}
		if identity.Uid != effectiveUID() {
			return "", fmt.Errorf("%w: %s is owned by another user", ErrPermissions, display)
		}
		if identity.Nlink != 1 {
			return "", fmt.Errorf("%w: %s has more than one hard link", ErrPermissions, display)
		}
	}
	if perm&0o044 != 0 {
		return ModeReadableByOthers, nil
	}
	return ModePrivate, nil
}

func (o *opener) rename(oldDisplay, newDisplay string) {
	for i := range o.out.Files {
		if o.out.Files[i].Display == oldDisplay {
			o.out.Files[i].Display = newDisplay
		}
	}
	for i := range o.out.Documents {
		if o.out.Documents[i].Source.Display == oldDisplay {
			o.out.Documents[i].Source.Display = newDisplay
		}
	}
	for i := range o.out.Omissions {
		if o.out.Omissions[i].Source.Display == oldDisplay {
			o.out.Omissions[i].Source.Display = newDisplay
		}
	}
	for i := range o.out.Auxiliary {
		if o.out.Auxiliary[i].Source.Display == oldDisplay {
			o.out.Auxiliary[i].Source.Display = newDisplay
		}
	}
	for i := range o.out.NodeConfigs {
		if o.out.NodeConfigs[i].Source.Display == oldDisplay {
			o.out.NodeConfigs[i].Source.Display = newDisplay
		}
	}
	for i := range o.out.UnreadNodes {
		if o.out.UnreadNodes[i].Display == oldDisplay {
			o.out.UnreadNodes[i].Display = newDisplay
		}
	}
	for i := range o.out.Encrypted {
		if o.out.Encrypted[i].Display == oldDisplay {
			o.out.Encrypted[i].Display = newDisplay
		}
	}
	for i := range o.out.CarriedConfigs {
		if o.out.CarriedConfigs[i].Display == oldDisplay {
			o.out.CarriedConfigs[i].Display = newDisplay
		}
	}
	for i := range o.out.UnreadClusters {
		if o.out.UnreadClusters[i].Display == oldDisplay {
			o.out.UnreadClusters[i].Display = newDisplay
		}
	}
}

// consume reads at most FileBytes from reader and decodes it. size is the
// size reported by the filesystem, or -1 when unknown.
func (o *opener) consume(key, display string, reader io.Reader, size int64, perm os.FileMode, result ModeResult) error {
	if len(o.out.Files) >= o.limits.Files {
		return limitError("files", int64(o.limits.Files))
	}
	if size > o.limits.FileBytes {
		return limitError("bytes per file", o.limits.FileBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(reader, o.limits.FileBytes+1))
	if err != nil {
		return fmt.Errorf("%w: %s", ErrInput, display)
	}
	if int64(len(raw)) > o.limits.FileBytes {
		return limitError("bytes per file", o.limits.FileBytes)
	}
	o.total += int64(len(raw))
	if o.total > o.limits.TotalBytes {
		return limitError("bytes total", o.limits.TotalBytes)
	}
	o.seen[key] = display
	sum := sha256.Sum256(raw)
	record := FileRecord{Display: display, Digest: "sha256:" + hex.EncodeToString(sum[:]), Size: int64(len(raw)), Mode: perm, Policy: result}
	o.out.Files = append(o.out.Files, record)
	if len(raw) == 0 {
		return nil
	}
	remaining := o.limits.Documents - o.docs
	if remaining <= 0 {
		remaining = -1 // no document may be added
	}
	if o.opts.Rewrite != nil {
		if raw, err = o.opts.Rewrite(display, raw); err != nil {
			return err
		}
	}
	nodes := o.nodes
	decoded, err := decodeFile(display, raw, decodeOptions{maxDocuments: remaining, nodes: &nodes, rendered: o.opts.Rendered})
	if err != nil {
		var reached limitReached
		if errors.As(err, &reached) {
			switch reached.limit {
			case "documents":
				return limitError("documents", int64(o.limits.Documents))
			default:
				return limitError("YAML nodes", int64(o.limits.Nodes))
			}
		}
		var named *DecodeError
		if errors.As(err, &named) {
			return named
		}
		return fmt.Errorf("%w: %q", ErrDecode, display)
	}
	o.nodes = nodes
	// Every document, every List item and every omission counts.
	fileDocs := len(decoded.Documents) + len(decoded.Omissions)
	if o.docs+fileDocs > o.limits.Documents {
		return limitError("documents", int64(o.limits.Documents))
	}
	o.docs += fileDocs
	o.out.Documents = append(o.out.Documents, decoded.Documents...)
	o.out.Omissions = append(o.out.Omissions, decoded.Omissions...)
	o.out.Auxiliary = append(o.out.Auxiliary, decoded.Auxiliary...)
	o.out.Encrypted = append(o.out.Encrypted, decoded.Encrypted...)
	o.out.NodeConfigs = append(o.out.NodeConfigs, decoded.NodeConfigs...)
	o.out.UnreadNodes = append(o.out.UnreadNodes, decoded.UnreadNodes...)
	o.out.CarriedConfigs = append(o.out.CarriedConfigs, decoded.CarriedConfigs...)
	o.out.UnreadClusters = append(o.out.UnreadClusters, decoded.UnreadClusters...)
	return nil
}

func limitError(name string, bound int64) error {
	switch name {
	case "bytes per file":
		return fmt.Errorf("%w: more than %d %s (%d MiB); split the input into several files in a directory and pass the directory",
			ErrLimit, bound, name, bound>>20)
	case "bytes total":
		return fmt.Errorf("%w: more than %d %s (%d MiB); split the input into several runs, for example one per namespace or per chart group",
			ErrLimit, bound, name, bound>>20)
	}
	return fmt.Errorf("%w: more than %d %s; split the input into several runs, for example one per namespace or per chart group",
		ErrLimit, bound, name)
}

func (o *opener) finish() Workspace {
	w := o.out
	sort.SliceStable(w.Files, func(i, j int) bool { return w.Files[i].Display < w.Files[j].Display })
	sort.SliceStable(w.Documents, func(i, j int) bool { return sourceLess(w.Documents[i].Source, w.Documents[j].Source) })
	sort.SliceStable(w.Omissions, func(i, j int) bool { return sourceLess(w.Omissions[i].Source, w.Omissions[j].Source) })
	sort.SliceStable(w.Auxiliary, func(i, j int) bool { return sourceLess(w.Auxiliary[i].Source, w.Auxiliary[j].Source) })
	sort.SliceStable(w.Encrypted, func(i, j int) bool { return sourceLess(w.Encrypted[i], w.Encrypted[j]) })
	sort.SliceStable(w.NodeConfigs, func(i, j int) bool { return sourceLess(w.NodeConfigs[i].Source, w.NodeConfigs[j].Source) })
	sort.SliceStable(w.UnreadNodes, func(i, j int) bool { return sourceLess(w.UnreadNodes[i], w.UnreadNodes[j]) })
	sort.SliceStable(w.CarriedConfigs, func(i, j int) bool { return sourceLess(w.CarriedConfigs[i], w.CarriedConfigs[j]) })
	sort.SliceStable(w.UnreadClusters, func(i, j int) bool { return sourceLess(w.UnreadClusters[i], w.UnreadClusters[j]) })
	digest := sha256.New()
	readable := 0
	// A searched file that is also a template by its name is noted twice.
	w.UnreadNodes = slices.Compact(w.UnreadNodes)
	digests := make([]string, 0, len(w.Files)+len(o.searched))
	// The searched files count too: what they carry can change the answer. The
	// mark keeps them apart from the same bytes read as a manifest.
	for _, d := range o.searched {
		digests = append(digests, "searched "+d)
	}
	for _, file := range w.Files {
		digests = append(digests, file.Digest)
		if file.Policy == ModeReadableByOthers {
			readable++
		}
	}
	sort.Strings(digests)
	for _, d := range digests {
		digest.Write([]byte(d + "\n"))
	}
	w.Digest = "sha256:" + hex.EncodeToString(digest.Sum(nil))
	if readable > 0 {
		noun := "files are"
		if readable == 1 {
			noun = "file is"
		}
		w.Notices = append(w.Notices, fmt.Sprintf("note: %d input %s readable by other users; use --input-permissions strict to refuse them", readable, noun))
	}
	return w
}

func sourceLess(a, b Source) bool {
	if a.Display != b.Display {
		return a.Display < b.Display
	}
	if a.Document != b.Document {
		return a.Document < b.Document
	}
	return a.Item < b.Item
}
