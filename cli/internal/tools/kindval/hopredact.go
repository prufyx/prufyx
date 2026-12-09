// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"regexp"
	"strings"
)

// redactBoxes are the names of the build and gate boxes, redacted wherever
// they stand in free text. The subcommand that runs hops fills the list from
// its flags; nothing here knows a name.
var redactBoxes = []string{}

// absolutePathRef is an absolute path: one of several segments anywhere, or
// a single segment whose slash begins the text or follows a space or an
// opening bracket. The first group keeps that character; and/or is no path.
var absolutePathRef = regexp.MustCompile(`(^|[ (\[{<"'])/(?:[A-Za-z0-9._~-]+/)*[A-Za-z0-9._~-]+|/(?:[A-Za-z0-9._~-]+/)+[A-Za-z0-9._~-]+`)

var ipv4Ref = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)

// ipv6CandidateRef matches what may be an IPv6 address; isIPv6 decides.
var ipv6CandidateRef = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}`)

// userAtHostRef is a user at a host, the host a name (an underscore allowed,
// as the other host rules allow) or a bracketed address.
var userAtHostRef = regexp.MustCompile(`[A-Za-z0-9._%+-]+@(?:[A-Za-z0-9._-]+|\[[0-9A-Fa-f:.-]+\])`)

// schemeHostRef is the host a scheme names. An underscore is allowed in a
// host, as the port rule allows too.
var schemeHostRef = regexp.MustCompile(`([A-Za-z][A-Za-z0-9+.-]*://)[A-Za-z0-9._-]+`)

var hostPortRef = regexp.MustCompile(`(\b[A-Za-z][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+)*)(:\d{1,5}\b)`)

// isIPv6 reports whether a candidate holds an IPv6 address: a compressed
// form or at least eight groups.
func isIPv6(candidate string) bool {
	return strings.Contains(candidate, "::") || strings.Count(candidate, ":") >= 7
}

// Redaction replaces with <redacted>: an absolute path, an IPv4 or IPv6
// address, a user at a host, a host name where a host is named as such
// (after a scheme, or before a colon and a port) and the name of a build or
// gate box. A dotted object name such as certificates.cert-manager.io is
// kept: it names no host here.
//
// redacted is what a redacted value becomes. It never matches a pattern, so
// redaction is idempotent and the reader can refuse what it would change.
const redacted = "<redacted>"

// redactParts applies one replacement to the text between the redacted
// values, never to what an earlier replacement made. A marker that already
// stands in the input is text like any other: it splits the text as a marker
// does, and nothing more happens to it.
func redactParts(s string, replace func(string) string) string {
	parts := strings.Split(s, redacted)
	for i := range parts {
		parts[i] = replace(parts[i])
	}
	return strings.Join(parts, redacted)
}

// redactFreeText is the one function that redacts free text before a run
// file or a record is written. A user at a host goes before the host a
// scheme names, so that https://alice@internal.example.com/x loses both. A
// path is read on the whole text, so that a single segment after a marker is
// kept: its slash must begin the text or follow a space or an opening
// bracket, and a marker ends with neither.
func redactFreeText(s string) string {
	s = redactParts(s, func(p string) string { return userAtHostRef.ReplaceAllString(p, redacted) })
	s = redactParts(s, func(p string) string { return schemeHostRef.ReplaceAllString(p, "${1}"+redacted) })
	s = redactParts(s, func(p string) string { return hostPortRef.ReplaceAllString(p, redacted+"${2}") })
	s = redactParts(s, func(p string) string {
		return ipv6CandidateRef.ReplaceAllStringFunc(p, func(c string) string {
			if isIPv6(c) {
				return redacted
			}
			return c
		})
	})
	s = redactParts(s, func(p string) string { return ipv4Ref.ReplaceAllString(p, redacted) })
	s = absolutePathRef.ReplaceAllString(s, "${1}"+redacted)
	for _, box := range redactBoxes {
		if box != "" {
			s = redactParts(s, func(p string) string { return boxRef(box).ReplaceAllString(p, redacted) })
		}
	}
	return s
}

// boxRef matches a box name wherever it stands, in any case.
func boxRef(box string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)\b` + regexp.QuoteMeta(box) + `\b`)
}

// holdsRedactable reports whether redaction would still change the value;
// the strict reader refuses such a value.
func holdsRedactable(s string) bool {
	return redactFreeText(s) != s
}

// redactRun redacts the free text of a hop run before it is written: every
// text the reader refuses when redaction would still change it. An
// observation digest that matched the result before is recomputed, since
// the names and reasons it covers may change.
func redactRun(run *HopRun) {
	for i := range run.Hops {
		h := &run.Hops[i]
		matched := h.ObservationDigest != "" && h.ObservationDigest == observationDigest(*h)
		h.Detail = redactFreeText(h.Detail)
		h.Error = redactFreeText(h.Error)
		h.CleanupError = redactFreeText(h.CleanupError)
		for j := range h.SeedObjects {
			o := &h.SeedObjects[j]
			o.API, o.Name, o.Message = redactFreeText(o.API), redactFreeText(o.Name), redactFreeText(o.Message)
		}
		for j := range h.Probes {
			h.Probes[j].Detail = redactFreeText(h.Probes[j].Detail)
		}
		for j := range h.Rejections {
			r := &h.Rejections[j]
			r.Reason, r.Object = redactFreeText(r.Reason), redactFreeText(r.Object)
		}
		for j := range h.Unready {
			u := &h.Unready[j]
			u.Workload, u.Container, u.Reason, u.Message = redactFreeText(u.Workload), redactFreeText(u.Container), redactFreeText(u.Reason), redactFreeText(u.Message)
		}
		if matched {
			h.ObservationDigest = observationDigest(*h)
		}
	}
}
