#!/usr/bin/env python3
"""Count, per step between releases, the options that left the help.

    count.py --runner own_flags.py --observations DIR [--refusals N]

Reads what measure.py wrote and prints short text. Nothing is started. An
option is "refused" only when the newer release answers it, alone and with a
value nothing takes, as it answers an invented option (same exit code, same
message) and answers a known option otherwise, when the older release was
started with it both ways and said neither time that it does not know it, and
when both images declare the same entrypoint; "accepted" when the newer release
does not refuse it; "unknown" when that cannot be told.
"""

import argparse
import collections
import json
import os
import re
import sys

import measure as m

SAYS_UNKNOWN = re.compile(r"unknown (long |short |shorthand )?flag|flag provided but not defined|unexpected argument")


def messages(runner, spelled, text):
    """The unknown-option lines naming this option, as printed and with the name taken out."""
    fields = {"dashed": re.escape(spelled), "bare": re.escape(spelled.lstrip("-"))}
    patterns = [pattern.format(**fields) for pattern in runner.UNKNOWN_FLAG]
    lines = [line.strip() for line in text.splitlines() if any(re.search(p, line) for p in patterns)]
    shapes = {line.replace(spelled, "\0").replace(spelled.lstrip("-"), "\0") for line in lines}
    return lines, shapes


MEANS = ("A refusal is of a command-line argument, alone, with no configuration file and no environment; "
         "it says nothing about keys of a configuration file.")


def read(runner, found, typed):
    """(names, verdict, control, taken) of one subcommand, or None when the help was not stable."""
    seen = [{spelled.lstrip("-"): spelled for spelled in runner.parse_flags(runner.untimed(text["output"]))}
            for text in found["help"]]
    if not seen or not seen[0] or any(other.keys() != seen[0].keys() for other in seen):
        return None
    names = seen[0]
    starts = {start["args"][-1]: (start["code"], "\n".join(start["lines"])) for start in found["starts"]
              if start["args"] and start["args"][-1].startswith("-")}
    forms = ("", "=" + m.BAD)
    answer = starts.get

    def prefix(spelled):
        return spelled[:len(spelled) - len(spelled.lstrip("-"))]

    def invented(spelled):
        """An invented name spelled alike, alone and with a value: (answers, shapes, usable)."""
        name = prefix(spelled) + m.INVENTED
        got = [answer(name + form) for form in forms]
        shapes = [messages(runner, name, a[1])[1] if a else set() for a in got]
        return got, shapes, [bool(shape) and a[0] not in (0, None, 125, 126, 127) for a, shape in zip(got, shapes)]

    known = names[typed if typed in names else sorted(names)[0]]
    knows = answer(known) is not None and not SAYS_UNKNOWN.search(answer(known)[1])

    def controlled(spelled):
        return knows and invented(spelled)[2][0]

    def silent(got):
        """Ended by the time limit or a kill (137) with nothing said: it shows nothing."""
        return got[0] in (None, 137) and not got[1].strip()

    def refused(spelled, at):
        got = answer(spelled + forms[at])
        controls, shapes, says = invented(spelled)
        if not says[at] or got is None or got[0] != controls[at][0]:
            return None
        lines, shape = messages(runner, spelled, got[1])
        return lines[0] if shape == shapes[at] else None

    def verdict(spelled):
        got = answer(spelled)
        if not controlled(spelled) or got is None or got[0] in (125, 126, 127) or silent(got):
            return "unknown", ""
        line = refused(spelled, 0)
        if line is not None:
            return ("refused", line) if refused(spelled, 1) is not None else ("unknown", "")
        if SAYS_UNKNOWN.search(got[1]) or runner.classify_start(spelled, got[0], got[1])[0] != "NOT-REFUSED":
            return "unknown", ""
        return "accepted", ""

    def taken(spelled):
        """Whether this release was started with the name and did not call it unknown or removed."""
        if not controlled(spelled) or not invented(spelled)[2][1]:
            return False
        for form in forms:
            got = answer(spelled + form)
            if got is None or got[0] in (125, 126, 127) or silent(got) or SAYS_UNKNOWN.search(got[1]) \
                    or runner.classify_start(spelled, got[0], got[1])[0] == "REFUSED":
                return False
        return True

    return names, verdict, controlled(known), taken


def entry(document):
    """The program the image declares, or None when that is not known."""
    start = document.get("start")
    if not start:
        return None
    return start["entrypoint"] or start["args"][:1]


def respelled(before, after, name):
    """Both help texts list the name, with different dashes."""
    return name in after[0] and after[0][name] != before[0][name]


def judge(old, new, before, after, name):
    """(state, message) of one name of the older help, spelled as that help shows it."""
    if entry(old) is None or entry(old) != entry(new) or respelled(before, after, name):
        return "unknown", ""
    state, line = after[1](before[0][name])
    if state == "refused" and not before[3](before[0][name]):
        return "unknown", ""
    return state, line


version_key = m.version_key
RANK = {"refused": 2, "accepted": 1, "unknown": 0}


def why(old, new, before, after, name):
    """The rule that keeps a name undecided."""
    if entry(old) is None or entry(old) != entry(new):
        return "entrypoint"
    if respelled(before, after, name):
        return "another-dash"
    if after[1](before[0][name])[0] == "refused" and not before[3](before[0][name]):
        return "older-release-not-shown-to-take-it"
    if not after[2]:
        return "newer-release-without-control"
    return "newer-release-answer"


def by_release(documents):
    """{program: {release: document}}"""
    out = {}
    for document in documents:
        out.setdefault(document["program"], {})[document["release"]] = document
    return out


def pairs(releases, listed):
    """Neighbouring releases. With the listed ones, never across one that is missing."""
    order = sorted(releases if listed is None else listed, key=version_key)
    return [(releases[old], releases[new]) for old, new in zip(order, order[1:])
            if old in releases and new in releases]


def listed_of(expected, program):
    """The listed releases of one program, or None without a releases file.

    A program the file does not name has no known gaps, so it gets no pairs.
    """
    if expected is None:
        return None
    if program not in expected:
        raise m.Refuse("a program the releases file does not list: %s" % program)
    return expected[program]


def missing(documents, expected):
    """[(program, release)] listed and not observed."""
    found = by_release(documents)
    return [(program, release) for program, listed in sorted(expected.items())
            for release in sorted(listed, key=version_key) if release not in found.get(program, {})]


def hints(runner, groups, expected=None):
    """{(program, sub, old, new): {name: (state, message)}} of names both helps list.

    A group holds the documents of one set of names; only names the newer
    release was started with are counted. Across groups refused wins over
    accepted, and accepted over unknown.
    """
    out = {}
    for documents in groups:
        for program, releases in sorted(by_release(documents).items()):
            typed = m.PROGRAMS[program]["typed"]
            for old, new in pairs(releases, listed_of(expected, program)):
                for sub in sorted(set(old["subcommands"]) & set(new["subcommands"])):
                    before = read(runner, old["subcommands"][sub], typed)
                    after = read(runner, new["subcommands"][sub], typed)
                    if not before or not after:
                        continue
                    started = {start["args"][-1].lstrip("-") for start in new["subcommands"][sub]["starts"]
                               if start["args"]}
                    found = out.setdefault((program, sub, old["release"], new["release"]), {})
                    for name in set(before[0]) & set(after[0]) & started:
                        got = judge(old, new, before, after, name)
                        if name not in found or RANK[got[0]] > RANK[found[name][0]]:
                            found[name] = got
    return out


def steps(runner, documents, expected=None):
    """One row per program, subcommand and pair of neighbouring releases."""
    out = []
    for program, releases in sorted(by_release(documents).items()):
        typed = m.PROGRAMS[program]["typed"]
        for old, new in pairs(releases, listed_of(expected, program)):
            for sub in sorted(set(old["subcommands"]) & set(new["subcommands"])):
                before = read(runner, old["subcommands"][sub], typed)
                after = read(runner, new["subcommands"][sub], typed)
                if not before or not after:
                    continue
                gone = sorted(set(before[0]) - set(after[0]))
                judged = [(name,) + judge(old, new, before, after, name) for name in gone]
                undecided = collections.Counter(why(old, new, before, after, name)
                                                for name, state, _ in judged if state == "unknown")
                out.append({"program": program, "sub": sub, "old": old["release"], "new": new["release"],
                            "old_digest": old["image"]["digest"], "new_digest": new["image"]["digest"],
                            "names_old": len(before[0]), "names_new": len(after[0]),
                            "added": len(set(after[0]) - set(before[0])), "control": after[2],
                            "gone": judged, "why": dict(undecided)})
    return out


def load(directories):
    """The observations of all directories, one per program and release."""
    documents = {}
    for directory in directories:
        for entry in sorted(os.listdir(directory)):
            with open(os.path.join(directory, entry), "rb") as handle:
                document = json.loads(handle.read(64 * 1024 * 1024).decode("ascii"))
            one_platform([document] + list(documents.values())[:1])
            documents.setdefault((document["program"], document["release"]), document)
    return list(documents.values())


def one_platform(documents):
    """An image of another platform is another program: never one count of two."""
    if len({(document.get("image") or {}).get("platform") for document in documents}) > 1:
        raise m.Refuse("observations of more than one platform")


def listed_releases(path):
    """{program: [release]} of a releases file."""
    out = {}
    for name, release, _ in m.read_releases(path, None):
        out.setdefault(name, []).append(release)
    return out


def unstable(runner, documents):
    """[(program, release, subcommand)] whose two help texts differ."""
    return [(d["program"], d["release"], sub) for d in documents for sub, found in sorted(d["subcommands"].items())
            if read(runner, found, m.PROGRAMS[d["program"]]["typed"]) is None]


def shown(text):
    """Foreign text on one line, without control characters."""
    return re.sub(r"[^\x20-\x7e]", " ", text)[:300]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runner", required=True)
    parser.add_argument("--observations", required=True, action="append")
    parser.add_argument("--refusals", type=int, default=30)
    parser.add_argument("--still-listed", action="store_true",
                        help="count names both helps list; each --observations is DIR[,DIR] of one set of names")
    parser.add_argument("--releases", required=True, help="the releases that should have been observed")
    args = parser.parse_args(argv)
    runner = m.load_runner(args.runner)
    expected = listed_releases(args.releases)
    print("note\t%s" % MEANS)
    groups = [load(group.split(",")) for group in args.observations] if args.still_listed else \
        [load(args.observations)]
    one_platform([document for documents in groups for document in documents])
    for number, documents in enumerate(groups, 1):
        for program, release in missing(documents, expected):
            print("missing\t%s\t%s\tgroup=%d" % (program, release, number))
        for program, release, sub in unstable(runner, documents):
            print("unstable\t%s\t%s\t%s\tgroup=%d" % (program, release, sub or "-", number))
    if args.still_listed:
        found = hints(runner, groups, expected)
        for key, names in sorted(found.items()):
            states = [state for state, _ in names.values()]
            print("hint-step\t%s\t%s\t%s\t%s\tlisted_tried=%d refused=%d accepted=%d unknown=%d" % (
                key[0], key[1] or "-", key[2], key[3], len(states), states.count("refused"),
                states.count("accepted"), states.count("unknown")))
        for key, names in sorted(found.items()):
            for name, (state, line) in sorted(names.items()):
                if state == "refused":
                    print("hint\t%s\t%s\t%s\t%s\t%s\t%s" % (key[0], key[1] or "-", key[2], key[3],
                                                            shown(name), shown(line)))
        return 0
    documents = groups[0]
    for document in sorted(documents, key=lambda d: (d["program"], version_key(d["release"]))):
        sizes = []
        for sub, found in sorted(document["subcommands"].items()):
            got = read(runner, found, m.PROGRAMS[document["program"]]["typed"])
            sizes.append("%s=%s" % (sub or "-", "%d,%s" % (len(got[0]), "control" if got[2] else "nocontrol")
                                    if got else "unstable"))
        print("release\t%s\t%s\t%s" % (document["program"], document["release"], " ".join(sizes)))
    rows = steps(runner, documents, expected)
    for row in rows:
        states = [state for _, state, _ in row["gone"]]
        print("step\t%s\t%s\t%s\t%s\tgone=%d refused=%d accepted=%d unknown=%d added=%d" % (
            row["program"], row["sub"] or "-", row["old"], row["new"], len(states), states.count("refused"),
            states.count("accepted"), states.count("unknown"), row["added"]))
    for row in rows:
        for reason, number in sorted(row["why"].items()):
            print("why\t%s\t%s\t%s\t%s\t%s=%d" % (row["program"], row["sub"] or "-", row["old"], row["new"],
                                                  reason, number))
    for row in rows:
        for name, state, _ in row["gone"]:
            print("gone\t%s\t%s\t%s\t%s\t%s\t%s" % (row["program"], row["sub"] or "-", row["old"], row["new"],
                                                    shown(name), state))
    left = args.refusals
    for row in rows:
        for name, state, line in row["gone"]:
            if state == "refused" and left > 0:
                left -= 1
                print("refusal\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s" % (
                    row["program"], row["sub"] or "-", row["old"], row["old_digest"], row["new"], row["new_digest"],
                    shown(name), shown(line)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
