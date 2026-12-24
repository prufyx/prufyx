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
    dash = "-" if all(not spelled.startswith("--") for spelled in names.values()) else "--"
    starts = {tuple(start["args"][-1:]): (start["code"], "\n".join(start["lines"])) for start in found["starts"]
              if start["args"] and start["args"][-1].startswith("-")}

    forms = ("", "=" + m.BAD)

    def answer(name):
        return starts.get((dash + name,))

    # An invented name, alone and with a value: each form has its own control.
    invented = [answer(m.INVENTED + form) for form in forms]
    known = answer(typed if typed in names else sorted(names)[0])
    shapes = [messages(runner, dash + m.INVENTED, got[1])[1] if got else set() for got in invented]
    says = [bool(shape) and got[0] not in (0, None, 125, 126, 127) for got, shape in zip(invented, shapes)]
    control = says[0] and known is not None and not SAYS_UNKNOWN.search(known[1])

    def refused(name, at):
        got = answer(name + forms[at])
        if not says[at] or got is None or got[0] != invented[at][0]:
            return None
        lines, shape = messages(runner, dash + name, got[1])
        return lines[0] if shape == shapes[at] else None

    def verdict(name):
        got = answer(name)
        if not control or got is None or got[0] in (125, 126, 127):
            return "unknown", ""
        line = refused(name, 0)
        if line is not None:
            return ("refused", line) if refused(name, 1) is not None else ("unknown", "")
        if SAYS_UNKNOWN.search(got[1]) or runner.classify_start(dash + name, got[0], got[1])[0] != "NOT-REFUSED":
            return "unknown", ""
        return "accepted", ""

    def taken(name):
        """Whether this release was started with the name and did not call it unknown."""
        if not control or not says[1]:
            return False
        for form in forms:
            got = answer(name + form)
            if got is None or got[0] in (125, 126, 127) or SAYS_UNKNOWN.search(got[1]) \
                    or messages(runner, dash + name, got[1])[0]:
                return False
        return True

    return names, verdict, control, taken


def entry(document):
    """The program the image declares, or None when that is not known."""
    start = document.get("start")
    if not start:
        return None
    return start["entrypoint"] or start["args"][:1]


def judge(old, new, before, after, name):
    """(state, message) of one name that is in the older help and not in the newer."""
    if entry(old) is None or entry(old) != entry(new):
        return "unknown", ""
    state, line = after[1](name)
    if state == "refused" and not before[3](name):
        return "unknown", ""
    return state, line


version_key = m.version_key


def why(old, new, before, after, name):
    """The rule that keeps a name undecided."""
    if entry(old) is None or entry(old) != entry(new):
        return "entrypoint"
    if after[1](name)[0] == "refused" and not before[3](name):
        return "older-release-not-shown-to-take-it"
    if not after[2]:
        return "newer-release-without-control"
    return "newer-release-answer"


def hints(runner, groups):
    """{(program, sub, old, new): {name: (state, message)}} of names both helps list.

    A group holds the documents of one set of names; only names the newer
    release was started with are counted. A refusal wins over another group.
    """
    out = {}
    for documents in groups:
        releases = {}
        for document in documents:
            releases.setdefault(document["program"], []).append(document)
        for program, listed in sorted(releases.items()):
            listed.sort(key=lambda item: version_key(item["release"]))
            typed = m.PROGRAMS[program]["typed"]
            for old, new in zip(listed, listed[1:]):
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
                        if name not in found or got[0] == "refused":
                            found[name] = got
    return out


def steps(runner, documents):
    """One row per program, subcommand and pair of neighbouring observed releases."""
    releases = {}
    for document in documents:
        releases.setdefault(document["program"], []).append(document)
    out = []
    for program, listed in sorted(releases.items()):
        listed.sort(key=lambda item: version_key(item["release"]))
        typed = m.PROGRAMS[program]["typed"]
        for old, new in zip(listed, listed[1:]):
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
            documents.setdefault((document["program"], document["release"]), document)
    return list(documents.values())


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
    args = parser.parse_args(argv)
    runner = m.load_runner(args.runner)
    print("note\t%s" % MEANS)
    if args.still_listed:
        found = hints(runner, [load(group.split(",")) for group in args.observations])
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
    documents = load(args.observations)
    for document in sorted(documents, key=lambda d: (d["program"], version_key(d["release"]))):
        sizes = []
        for sub, found in sorted(document["subcommands"].items()):
            got = read(runner, found, m.PROGRAMS[document["program"]]["typed"])
            sizes.append("%s=%s" % (sub or "-", "%d,%s" % (len(got[0]), "control" if got[2] else "nocontrol")
                                    if got else "unstable"))
        print("release\t%s\t%s\t%s" % (document["program"], document["release"], " ".join(sizes)))
    rows = steps(runner, documents)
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
