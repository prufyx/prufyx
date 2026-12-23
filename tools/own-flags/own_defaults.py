#!/usr/bin/env python3
"""Compare the defaults that two releases of a program print in their help.

Reads help texts saved by own_flags.py. Runs nothing and fetches nothing.
Only flags that both releases list are compared. A default the help does not
print is "not printed": it is never taken to be the same as before.
"""

import argparse
import hashlib
import os
import re
import sys

import own_flags

NOT_PRINTED = "not printed"
EMPTY = ("", "false", "0", "0s", "[]")

# Prose forms of a default, tried only when no formal one is printed.
PROSE = [
    r"\bThe default(?: value)? is:? (?P<v>\"[^\"]*\"|\(not set\)|\S+)",
    r"\b[Dd]efaults to:? (?P<v>\"[^\"]*\"|'[^']*'|\S+)",
]


def printed_formal(desc, at_end=False):
    """The value of the last "(default X)" or "[default: X]" in a description.

    Go's own help writes the default last. With at_end, one in the middle of
    the text is taken to speak of something else.
    """
    found = None
    for m in re.finditer(r"([(\[])[Dd]efaults?(?: value)?(?: is)?(?::\s*| *= *| +)", desc):
        opening = m.group(1)
        closing = ")" if opening == "(" else "]"
        depth, i = 1, m.end()
        while i < len(desc):
            if desc[i] == opening:
                depth += 1
            elif desc[i] == closing:
                depth -= 1
                if not depth:
                    break
            i += 1
        if not depth and not (at_end and desc[i + 1:].strip(" .")):
            found = desc[m.end():i].strip()
    return found


def printed_prose(desc):
    for pattern in PROSE:
        m = re.search(pattern, desc)
        if m:
            return m.group("v").rstrip(".,;)") or None
    return None


def default_of(info):
    """(value or None, how it is printed) of one parsed flag."""
    value = info["default"]
    # Beside the flag name itself ("--a=5", "--a '5'") the value is the
    # default; "(default ...)" further down may speak of one listed choice.
    if value is not None and info.get("style") in ("kingpin", "unknown", "options"):
        return value, "formal"
    formal =printed_formal(info["desc"], info.get("style") == "goflag")
    # The parser's own reading of "(default X)" is cruder than printed_formal.
    if formal is not None:
        return formal, "formal"
    if value is not None and not re.search(r"\(default", info["desc"]):
        return value, "formal"
    prose = printed_prose(info["desc"])
    if prose is not None:
        return prose, "prose"
    return None, ""


GATE = re.compile(r"(?<![\w])(?P<name>[A-Z][A-Za-z0-9]*)=true\|false \((?:[A-Z]+ - )?default=(?P<v>true|false)\)")


def feature_gates(flag, desc):
    """{"--flag:Gate": value} for gates whose default the help prints."""
    return {"%s:%s" % (flag, m.group("name")): m.group("v") for m in GATE.finditer(desc)}


SIGNED_GATE = re.compile(r"^-?[A-Za-z][\w\-]*(\.[\w\-]+)+$")


def listed_gates(flag, value):
    """{"--flag:gate": "on" or "off"} for a default such as "-a.b,c.d"."""
    parts = value.split(",") if value else []
    if not flag.endswith("feature-gates") or not parts or not all(SIGNED_GATE.match(p) for p in parts):
        return {}
    return {"%s:%s" % (flag, p.lstrip("-")): "off" if p.startswith("-") else "on" for p in parts}


SECONDS = {"ns": 1e-9, "us": 1e-6, "ms": 1e-3, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}


def duration(value):
    if not re.match(r"^(\d+(\.\d+)?(ns|us|ms|s|m|h|d|w|y))+$", value):
        return None
    return sum(float(n) * SECONDS[u] for n, _, u in re.findall(r"(\d+(\.\d+)?)(ns|us|ms|s|m|h|d|w|y)", value))


def plain(value):
    return value.strip().strip("\"'").strip()


def apart_reason(old, new, version_old, version_new):
    """Why a difference in the printed text is not a change of default, or ""."""
    a, b = plain(old), plain(new)
    if a == b:
        return "quoting"
    if re.sub(r"\s+", "", a) == re.sub(r"\s+", "", b):
        return "line wrapping"
    if duration(a) is not None and duration(a) == duration(b):
        return "same duration written differently"
    if "," in a and sorted(p.strip() for p in a.split(",")) == sorted(p.strip() for p in b.split(",")):
        return "same list in another order"

    def unstamped(text, version):
        bare = re.sub(r"^[^\d]*", "", version)
        return re.sub(r"v?" + re.escape(bare), "VERSION", text) if bare else text

    if unstamped(a, version_old) == unstamped(b, version_new):
        return "build stamp"
    if "own-flags" in a or "own-flags" in b:
        return "host name"
    return ""


def defaults_of(flags):
    """{key: (value or None, how, description)} for flags and printed gates."""
    result = {}
    for flag, info in flags.items():
        value, how = default_of(info)
        listed = listed_gates(flag, value)
        # A list of gates is compared gate by gate, not as one long value.
        result[flag] = ("a list of gates" if listed else value, how, info["desc"])
        for gate, state in list(feature_gates(flag, info["desc"]).items()) + list(listed.items()):
            result[gate] = (state, "gate", "")
    return result


def default_sentences(desc):
    """Sentences of a description that speak of a default."""
    text = " ".join(desc.split())
    return sorted(s.strip(" .") for s in re.split(r"(?<=\.)\s+", text) if re.search(r"default", s, re.I))


def compare(before, after, version_old, version_new):
    """Rows for keys present in both releases of one subcommand."""
    changed, apart, prose = [], [], []
    for key in sorted(set(before) & set(after)):
        old, _, old_desc = before[key]
        new, _, new_desc = after[key]
        if old != new:
            row = {"flag": key, "old": NOT_PRINTED if old is None else old,
                   "new": NOT_PRINTED if new is None else new}
            if old is None or new is None:
                empty = plain(old if new is None else new) in EMPTY
                why = "one side not printed, the other prints an empty value: not decided" if empty else ""
            else:
                why = apart_reason(old, new, version_old, version_new)
            if why:
                apart.append(dict(row, why=why))
            else:
                changed.append(row)
        elif default_sentences(old_desc) != default_sentences(new_desc):
            a, b = default_sentences(old_desc), default_sentences(new_desc)
            prose.append({"flag": key, "old": " | ".join(s for s in a if s not in b),
                          "new": " | ".join(s for s in b if s not in a)})
    return changed, apart, prose


def saved_flags(helpdirs, program, version):
    """{subcommand: flags} from saved help; later directories win."""
    found = {}
    prefix = "%s-%s-" % (program, version)
    for directory in helpdirs:
        for name in sorted(os.listdir(directory)):
            if not (name.startswith(prefix) and name.endswith(".txt")):
                continue
            with open(os.path.join(directory, name), encoding="utf-8") as handle:
                text = handle.read()
            style = own_flags.detect_style(text)
            flags = own_flags.parse_flags(text, style)
            for info in flags.values():
                info["style"] = style
            if flags:
                found[name[len(prefix):-4]] = flags
    return found


def project_of(program):
    for name in ("argocd", "cert-manager"):
        if program.startswith(name + "-"):
            return name
    return "argo-workflows" if program in ("argo-server", "workflow-controller") else program


def merge(rows, fields):
    """One row per distinct values of fields; programs and subcommands listed."""
    merged = {}
    for row in rows:
        key = tuple(row[f] for f in fields)
        entry = merged.setdefault(key, dict(row, where=[]))
        place = row["program"] if row["subcommand"] == "root" else "%s %s" % (
            row["program"], row["subcommand"].replace("_", " "))
        if place not in entry["where"]:
            entry["where"].append(place)
    for entry in merged.values():
        entry["where"] = "; ".join(entry["where"])
    return [merged[k] for k in sorted(merged)]


FIELDS = ["project", "step", "flag", "old", "new"]


def search_words(flag):
    """(the name as written, the last part as a configuration file writes it)."""
    name = flag.split(":", 1)[1] if ":" in flag else flag.lstrip("-")
    return name, name.split(".")[-1].replace("-", "_")


def note_lines(rows, directories):
    """Lines of the saved notes of a step that name a changed flag."""
    found = []
    for row in rows:
        name, key = search_words(row["flag"])
        version = row["step"].split("->")[1]
        for directory in directories:
            path = os.path.join(directory, "%s-%s.md" % (row["program"], version))
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as handle:
                lines = handle.read().splitlines()
            for how, word in (("name", name), ("key", key)):
                wanted = re.compile(r"(?<![\w])" + re.escape(word) + r"(?![\w])")
                hits = [line.strip() for line in lines if wanted.search(line)]
                for line in hits[:3]:
                    found.append(dict(row, how=how, line=line))
                if hits:
                    break
    return found


def write_table(path, fields, rows):
    own_flags.write_tsv(path, fields, rows)
    with open(path, "rb") as handle:
        data = handle.read()
    print("%s\t%d rows\tsha256 %s" % (os.path.basename(path), len(rows), hashlib.sha256(data).hexdigest()))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out")
    parser.add_argument("--set", action="append", nargs="+", required=True, metavar="PATH",
                        help="releases.tsv followed by the help directories of its programs")
    parser.add_argument("--notes", nargs="*", default=[], help="directories with <program>-<version>.md")
    args = parser.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    releases = {}
    for group in args.set:
        for release in own_flags.read_tsv(group[0]):
            releases.setdefault(release["program"], []).append((release["version"], group[1:]))
    changed, apart, prose, coverage = [], [], [], []
    for program, versions in releases.items():
        previous = None
        for version, helpdirs in versions:
            current = {s: defaults_of(f) for s, f in saved_flags(helpdirs, program, version).items()}
            flags = [v for found in current.values() for k, v in found.items() if v[1] != "gate"]
            coverage.append({
                "program": program, "version": version, "flags": len(flags),
                "formal": sum(1 for v in flags if v[1] == "formal"),
                "prose": sum(1 for v in flags if v[1] == "prose"),
                "gates": sum(1 for found in current.values() for v in found.values() if v[1] == "gate")})
            if previous and previous[1] and current:
                for sub in sorted(set(previous[1]) & set(current)):
                    found = compare(previous[1][sub], current[sub], previous[0], version)
                    for rows, target in zip(found, (changed, apart, prose)):
                        for row in rows:
                            target.append(dict(row, project=project_of(program), program=program,
                                               subcommand=sub, step="%s->%s" % (previous[0], version)))
            previous = (version, current)
    write_table(os.path.join(args.out, "changed.tsv"), FIELDS + ["where"], merge(changed, FIELDS))
    write_table(os.path.join(args.out, "apart.tsv"), FIELDS + ["why", "where"], merge(apart, FIELDS))
    write_table(os.path.join(args.out, "prose.tsv"), FIELDS + ["where"], merge(prose, FIELDS))
    write_table(os.path.join(args.out, "coverage.tsv"),
                ["program", "version", "flags", "formal", "prose", "gates"], coverage)
    if args.notes:
        write_table(os.path.join(args.out, "notes.tsv"), ["flag", "step", "program", "how", "line"],
                    note_lines(merge(changed, FIELDS), args.notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
