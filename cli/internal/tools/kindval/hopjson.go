// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// HopChart is one side of a hop as a claim names it: the chart and its pins.
type HopChart struct {
	// Repository is an https:// chart repository URL or an oci:// reference
	// on a public host, without credentials; the controls name the embedded
	// chart.
	Repository string `json:"repository"`
	// Name is the chart name.
	Name string `json:"name"`
	// Version is the chart version; empty means the runner resolves it from
	// appVersion.
	Version string `json:"version,omitempty"`
	// SHA256 is the digest of the chart package, a pin for a rerun.
	SHA256 string `json:"sha256,omitempty"`
}

// HopEnd is the from or to member of an addon-hop claim: the chart and the
// application version it installs.
type HopEnd struct {
	// Chart is the chart of this side of the hop.
	Chart HopChart `json:"chart"`
	// AppVersion is the application version the chart installs.
	AppVersion string `json:"appVersion"`
}

// HopCommits names the source commits the author declares; the runner does
// not verify them.
type HopCommits struct {
	// From is the commit of the from release.
	From string `json:"from"`
	// To is the commit of the to release.
	To string `json:"to"`
}

// HopPredicate is one configuration predicate a claim is scoped to: the
// member or element of values at pointer, JSON-equal to value.
type HopPredicate struct {
	// Pointer is a JSON pointer into values.
	Pointer string `json:"pointer"`
	// Value is the JSON value at the pointer, never null.
	Value json.RawMessage `json:"value"`
}

// HopCondition is what a condition probe waits for.
type HopCondition struct {
	// Type is the condition type, Ready for example.
	Type string `json:"type"`
	// Status is True or False.
	Status string `json:"status"`
	// TimeoutSeconds is how long the probe waits, 1 to 600.
	TimeoutSeconds int `json:"timeoutSeconds"`
}

// HopProbe is one probe of an addon-hop claim: readable, writable or
// condition, run at when (from, or after by default) against the object.
type HopProbe struct {
	// Probe is readable, writable or condition.
	Probe string `json:"probe"`
	// When is from or after; after unless it says from.
	When string `json:"when,omitempty"`
	// APIVersion, Kind, Name and Namespace (the claim's unless set) name the
	// object probed.
	APIVersion string `json:"apiVersion"`
	// Kind of the object probed.
	Kind string `json:"kind"`
	// Name of the object probed.
	Name string `json:"name"`
	// Namespace of the object probed; the claim's unless set.
	Namespace string `json:"namespace,omitempty"`
	// Condition is what a condition probe waits for.
	Condition *HopCondition `json:"condition,omitempty"`
}

// when is when the probe runs.
func (p HopProbe) when() string {
	if p.When == WhenFrom {
		return WhenFrom
	}
	return WhenAfter
}

// target is how a run names the object of the probe: "<apiVersion> <kind>
// <name>", the namespace put before the name as <namespace>/<name> when the
// probe names one other than the claim's.
func (p HopProbe) target(namespace string) string {
	if p.Namespace != "" && p.Namespace != namespace {
		return p.APIVersion + " " + p.Kind + " " + p.Namespace + "/" + p.Name
	}
	return probeTarget(p.APIVersion, p.Kind, p.Name)
}

// probeTarget is the target of an object in the claim's namespace.
func probeTarget(apiVersion, kind, name string) string {
	return apiVersion + " " + kind + " " + name
}

var hostNameRef = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

// addressRef is an IPv4 or IPv6 address, with or without brackets.
var addressRef = regexp.MustCompile(`^[0-9.]+$|^\[?[0-9a-f:]+\]?$`)

// privateSuffixes end a name that is not on the public DNS.
var privateSuffixes = []string{"local", "internal", "lan", "home", "localhost", "corp", "intranet", "home.arpa", "private"}

// wildcardDNSServices answer for any name under them with the address its
// labels encode, 10.0.0.1.nip.io and 10-0-0-1.sslip.io among them.
var wildcardDNSServices = []string{"nip.io", "sslip.io", "traefik.me", "localtest.me", "lvh.me", "vcap.me", "local.gd", "ip.oh.dev", "ip6.name"}

// numericLabels reports whether every label of host parses as an integer in
// decimal, hexadecimal or octal form: 0x7f.0.0.1 and 0177.0.0.1 name an
// address to a resolver and are no DNS name. A label counts by its digits,
// whatever its size: one too long for an integer is all digits still.
func numericLabels(host string) bool {
	for _, label := range strings.Split(host, ".") {
		if !numericLabel(label) {
			return false
		}
	}
	return true
}

// numericLabel reports whether one label of a host is a number rather than a
// name: an integer literal, 0x7f, 0177, 0b101 and 0o17 alike; or, past the
// range of an integer, decimal digits alone or 0x and hex digits.
func numericLabel(label string) bool {
	if _, err := strconv.ParseInt(label, 0, 64); err == nil {
		return true
	}
	if strings.HasPrefix(label, "0x") || strings.HasPrefix(label, "0X") {
		return len(label) > 2 && strings.Trim(label[2:], "0123456789abcdefABCDEF") == ""
	}
	return label != "" && strings.Trim(label, "0123456789") == ""
}

// encodesAddress reports whether a prefix of one or more labels of host, each
// read with dashes as dots, forms an IP address: the leading labels of
// 10.0.0.1.nip.io say an address, and so does the one label of
// 10-0-0-1.sslip.io.
func encodesAddress(host string) bool {
	labels := strings.Split(host, ".")
	for i, label := range labels {
		labels[i] = strings.ReplaceAll(label, "-", ".")
	}
	for n := 1; n <= len(labels); n++ {
		if net.ParseIP(strings.Join(labels[:n], ".")) != nil {
			return true
		}
	}
	return false
}

// publicHost reports whether host is a public DNS name: lower-case letters,
// digits, dots and dashes, with at least one dot; not an address in any of
// its forms, dotted (10.0.0.1), numeric (0x7f.0.0.1, 0177.0.0.1) or
// wildcard-DNS (10.0.0.1.nip.io, 10-0-0-1.sslip.io, and any name under a
// wildcard-DNS service, the service itself included); not localhost; and not
// ending in a private-use suffix.
func publicHost(host string) bool {
	if !hostNameRef.MatchString(host) || !strings.Contains(host, ".") || addressRef.MatchString(host) || host == "localhost" || numericLabels(host) || encodesAddress(host) {
		return false
	}
	for _, suffix := range privateSuffixes {
		if strings.HasSuffix(host, "."+suffix) {
			return false
		}
	}
	for _, service := range wildcardDNSServices {
		if host == service || strings.HasSuffix(host, "."+service) {
			return false
		}
	}
	return true
}

// hostOf is the host a repository reference names, with its port removed.
func hostOf(repository, scheme string) string {
	rest := strings.TrimPrefix(repository, scheme)
	if i := strings.IndexAny(rest, "/"); i >= 0 {
		rest = rest[:i]
	}
	if host, _, err := net.SplitHostPort(rest); err == nil {
		return host
	}
	return strings.Trim(rest, "[]")
}

// MaxImageRef is the longest image reference, and the longest image ID.
const MaxImageRef = 500

// imageCharsRef is the closed character set of an image reference.
var imageCharsRef = regexp.MustCompile(`^[A-Za-z0-9._/:@-]+$`)

// imageTagRef is the tag of an image reference.
var imageTagRef = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$`)

// imageSchemeRef is the scheme of an image ID.
var imageSchemeRef = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)

// imageHost is the host of head, the part of an image reference before its
// first slash, with the port removed; "" when the port is not a number or
// the colon stands for anything else.
func imageHost(head string) string {
	host, port, err := net.SplitHostPort(head)
	if err != nil {
		// No port: a colon left over names no host.
		if strings.Contains(head, ":") {
			return ""
		}
		return head
	}
	if host == "" || port == "" || strings.Trim(port, "0123456789") != "" {
		return ""
	}
	return host
}

// validImageRef reports whether s is an image reference: at most 500
// characters of a closed set; a host, when the part before the first slash
// holds a dot or a colon or is localhost, that passes publicHost without its
// port, and a path after it; a path with no empty segment; a tag and a digest
// of their forms, the digest at the end. It is a validator of its own, never
// the text redaction: that would change a numeric tag, since pause:3.10
// reads as a host and a port.
func validImageRef(s string) bool {
	if len(s) == 0 || len(s) > MaxImageRef || !imageCharsRef.MatchString(s) {
		return false
	}
	// The digest ends the reference; nothing before it holds an @.
	name := s
	if i := strings.LastIndex(s, "@"); i >= 0 {
		if !isDigest(s[i+1:]) || strings.Contains(s[:i], "@") {
			return false
		}
		name = s[:i]
	}
	// The tag follows the last colon, when that colon is after the last slash.
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		if !imageTagRef.MatchString(name[i+1:]) {
			return false
		}
		name = name[:i]
	}
	slash, path, head := strings.Index(name, "/"), name, name
	if slash >= 0 {
		head = name[:slash]
	}
	if strings.ContainsAny(head, ".:") || head == "localhost" {
		// A host names the registry: a path follows it, or the reference is
		// a host alone. Without a host the whole name is the path, a leading
		// slash included.
		if slash < 0 || !publicHost(imageHost(head)) {
			return false
		}
		path = name[slash+1:]
	}
	for _, segment := range strings.Split(path, "/") {
		if segment == "" || strings.Contains(segment, ":") {
			return false
		}
	}
	return true
}

// validImageID reports whether s is what a runtime resolved an image to: a
// sha256 digest, or a scheme and an image reference that ends with a digest.
func validImageID(s string) bool {
	if len(s) > MaxImageRef {
		return false
	}
	if isDigest(s) {
		return true
	}
	scheme, rest, ok := strings.Cut(s, "://")
	return ok && imageSchemeRef.MatchString(scheme) && strings.Contains(rest, "@sha256:") && validImageRef(rest)
}

// imagesProblem reports the first image of the from or the to side that is
// not an image reference with an image ID, or "".
func imagesProblem(images HopImages) string {
	for _, side := range []struct {
		// name of the side.
		name string
		// list is its images.
		list []HopImage
	}{{"from", images.From}, {"to", images.To}} {
		for i, img := range side.list {
			if !validImageRef(img.Image) || !validImageID(img.ImageID) {
				return fmt.Sprintf("image %s %d is not an image reference with an image ID: a public host, no empty path segment, a tag, and a sha256 digest in the ID", side.name, i)
			}
		}
	}
	return ""
}

// embeddedChartRepository is where the hop controls say their chart comes
// from: the tool carries it. Only a control may name it.
const embeddedChartRepository = "embedded://kindval/control"

// validChartRepository admits an https:// chart repository URL or an oci://
// reference on a public host, without a user name, a query or a fragment;
// control admits the embedded repository.
func validChartRepository(repo string, control bool) bool {
	if repo == "" || strings.ContainsAny(repo, "@?# \t") {
		return false
	}
	switch {
	case strings.HasPrefix(repo, "https://"):
		u, err := url.Parse(repo)
		return err == nil && u.User == nil && publicHost(u.Hostname())
	case strings.HasPrefix(repo, "oci://"):
		host := hostOf(repo, "oci://")
		return host != "" && host == strings.ToLower(host) && publicHost(host)
	case control && repo == embeddedChartRepository:
		return true
	}
	return false
}

// hopEnd reads the from or to member of an addon-hop claim strictly.
func hopEnd(raw json.RawMessage) (HopEnd, error) {
	var e HopEnd
	if len(raw) == 0 {
		return e, errors.New("is missing")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&e); err != nil {
		return e, err
	}
	return e, nil
}

// check checks one side of a hop; control admits the embedded repository.
func (e HopEnd) check(side string, control bool) error {
	ch := e.Chart
	if !validChartRepository(ch.Repository, control) {
		return fmt.Errorf("%s.chart.repository %q is not an https:// chart repository URL or an oci:// reference on a public host, without credentials", side, ch.Repository)
	}
	if ch.Name == "" || strings.ContainsAny(ch.Name, " \t") {
		return fmt.Errorf("%s.chart.name %q is not a chart name", side, ch.Name)
	}
	if strings.ContainsAny(ch.Version, " \t") {
		return fmt.Errorf("%s.chart.version %q is not a chart version", side, ch.Version)
	}
	if ch.SHA256 != "" && !isDigest(ch.SHA256) {
		return fmt.Errorf("%s.chart.sha256 %q is not sha256:<64 hex>", side, ch.SHA256)
	}
	if normalizeAppVersion(e.AppVersion) == "" {
		return fmt.Errorf("%s needs an appVersion", side)
	}
	return nil
}

// seedHead is the part of a seed object the contract names; the rest of the
// manifest is free.
type seedHead struct {
	// APIVersion of the object.
	APIVersion string `json:"apiVersion"`
	// Kind of the object.
	Kind string `json:"kind"`
	// After marks an object created only after the upgrade succeeded.
	After bool `json:"after"`
	// Metadata holds at least the name.
	Metadata *seedMeta `json:"metadata"`
}

// seedMeta is the metadata of a seed object the contract names.
type seedMeta struct {
	// Name of the object.
	Name string `json:"name"`
	// Namespace of the object; the claim's unless set.
	Namespace string `json:"namespace"`
}

// check is what the contract asks of a seed object.
func (h seedHead) check() error {
	if h.APIVersion == "" || h.Kind == "" || h.Kind == "List" {
		return errors.New("needs apiVersion and a kind that is not List")
	}
	if h.Kind == "Secret" {
		return errors.New("a Secret carries credentials: seed no Secret")
	}
	if h.Metadata == nil || h.Metadata.Name == "" {
		return errors.New("needs metadata.name")
	}
	if h.Metadata.Namespace != "" && !isLabel(h.Metadata.Namespace) {
		return fmt.Errorf("metadata.namespace %q is not a DNS-1123 label", h.Metadata.Namespace)
	}
	return nil
}

// seedHeadMembers are the members of a seed object the contract reads, and
// seedMetaMembers those of its metadata.
var (
	seedHeadMembers = []string{"apiVersion", "kind", "metadata", "after"}
	seedMetaMembers = []string{"name", "namespace"}
)

// caseVariantMember is the first member of a JSON object whose name is one
// of names in another case, or "". The decoder matches member names without
// regard to case and keeps the last match, so {"kind":"Secret","Kind":"x"}
// would read as kind x; the contract reads each of these names exactly once.
func caseVariantMember(raw []byte, names ...string) (string, error) {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return "", err
	}
	for k := range members {
		for _, name := range names {
			if k != name && strings.EqualFold(k, name) {
				return k, nil
			}
		}
	}
	return "", nil
}

// seedHeads reads the declared members of the seed objects. A seed object
// that names a member twice, or names a member the contract reads in another
// case, is refused: the decoder would keep another value than the checks
// see.
func seedHeads(seed []json.RawMessage) ([]seedHead, error) {
	out := make([]seedHead, 0, len(seed))
	for i, raw := range seed {
		if repeatedMember(raw) {
			return nil, fmt.Errorf("seed %d: an object names a member twice", i)
		}
		variant, err := caseVariantMember(raw, seedHeadMembers...)
		if err != nil {
			return nil, fmt.Errorf("seed %d: %v", i, err)
		}
		if variant == "" {
			var top map[string]json.RawMessage
			if err := json.Unmarshal(raw, &top); err != nil {
				return nil, fmt.Errorf("seed %d: %v", i, err)
			}
			if meta, ok := top["metadata"]; ok && !bytes.Equal(bytes.TrimSpace(meta), []byte("null")) {
				if variant, err = caseVariantMember(meta, seedMetaMembers...); err != nil {
					return nil, fmt.Errorf("seed %d: metadata: %v", i, err)
				}
			}
		}
		if variant != "" {
			return nil, fmt.Errorf("seed %d: member %q is one the contract reads, in another case", i, variant)
		}
		var h seedHead
		if err := json.Unmarshal(raw, &h); err != nil {
			return nil, fmt.Errorf("seed %d: %v", i, err)
		}
		out = append(out, h)
	}
	return out, nil
}

// holdsMember reports whether a JSON value has an object member of the name
// anywhere in it.
func holdsMember(raw []byte, names ...string) bool {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return true
	}
	var walk func(any) bool
	walk = func(node any) bool {
		switch x := node.(type) {
		case map[string]any:
			for k, e := range x {
				for _, name := range names {
					if k == name {
						return true
					}
				}
				if walk(e) {
					return true
				}
			}
		case []any:
			for _, e := range x {
				if walk(e) {
					return true
				}
			}
		}
		return false
	}
	return walk(v)
}

// valueAt resolves a JSON pointer (RFC 6901; no "-" token) in a decoded JSON
// value.
func valueAt(root any, pointer string) (any, bool) {
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	cur := root
	for _, token := range strings.Split(pointer[1:], "/") {
		if token == "-" {
			return nil, false
		}
		token = strings.ReplaceAll(strings.ReplaceAll(token, "~1", "/"), "~0", "~")
		switch node := cur.(type) {
		case map[string]any:
			v, ok := node[token]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, ok := arrayIndex(token, len(node))
			if !ok {
				return nil, false
			}
			cur = node[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// hasDashToken reports whether a JSON pointer has a "-" token, which names
// no member or element.
func hasDashToken(pointer string) bool {
	for _, token := range strings.Split(pointer, "/") {
		if token == "-" {
			return true
		}
	}
	return false
}

// arrayIndex is the index a pointer token names in an array of n elements.
func arrayIndex(token string, n int) (int, bool) {
	if token == "" || (len(token) > 1 && token[0] == '0') {
		return 0, false
	}
	for _, c := range token {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	i, err := strconv.Atoi(token)
	return i, err == nil && i < n
}

// jsonEqual reports whether two decoded JSON values have one canonical form.
func jsonEqual(a, b any) bool {
	x, err1 := json.Marshal(a)
	y, err2 := json.Marshal(b)
	return err1 == nil && err2 == nil && bytes.Equal(x, y)
}
