#!/usr/bin/env python3
"""Start an old and a new image with each option of a list and record the answer.

The list is tab separated with the columns program, image, entrypoint, option,
type (bool or value), value, old, new, new_image. Every start runs in a
locked-down throwaway container. A second run of the same command keeps the
starts already recorded.

An option is "refused on the new release only" when the old release is shown to
read past it (started with the option and then an invented one, it blames the
invented one) and the new release refuses every written form of it.
"""

import collections
import concurrent.futures
import csv
import json
import os
import re
import shlex
import subprocess
import sys
import threading
import time
import uuid

import own_flags

# The machine is shared: few containers, and none while it is busy.
WORKERS = 2
MOST_LOAD = 24.0
TIMEOUT = 20
INVENTED = "prufyx-no-such-option"
HUB = "docker.io/"
MIRROR = "mirror.gcr.io/"
# What the standard Go flag parser says; it reads one dash and two alike.
GO_FLAG = "flag provided but not defined"
OTHER_VALUES = ["1", "1s", "0", "2020-01-01T00:00:00Z", "2020-01-01", "a"]

START_FIELDS = ["image", "entrypoint", "argument", "result", "after", "exit", "line"]
LABEL_FIELDS = ["program", "option", "type", "old", "new", "label", "reason", "value", "proof", "old_line",
                "new_line", "old_results", "new_results", "own", "image", "new_image"]


def forms(row):
    """The values one option is first started with, and whether they are only stand-ins."""
    if row["type"] == "value" and row["value"]:
        return [row["value"]], False
    if row["type"] == "bool":
        return ["true", "false"], False
    if row["type"] == "value":
        return ["true", "false"], True
    raise ValueError("unknown option type: %r" % row["type"])


def more_values(default):
    """Values to try on an old release that rejected the first ones."""
    found = [default] + OTHER_VALUES
    return list(dict.fromkeys(v for v in found if v not in (None, "", "true", "false")))


def spellings(option, go_flag):
    """The option as it may be written for this parser."""
    if not go_flag:
        return [option]
    bare = option.lstrip("-")
    return [option, ("-" if option.startswith("--") else "--") + bare]


def shapes(option, kind, value):
    """The argument lists that give one option one value."""
    found = [("%s=%s" % (option, value),), (option, value)]
    if value in ("true", "false") and (kind == "bool" or value == "true"):
        found.append((option,))
    return found


def bad_value(option, text):
    """The line that rejects the value of a known option, or an empty string."""
    bare = re.escape(option.lstrip("-"))
    pattern = re.compile(
        r"(invalid (boolean )?(value|argument) .* for (flag )?[\"']?(-\w, )?-{1,2}" + bare + r"(?![\w.\-])"
        r"|invalid boolean flag " + bare + r"(?![\w.\-])"
        # A missing required option is reported after the given ones were read.
        r"|flag parsing error(?!: (required flag|unknown)))")
    for line in text.splitlines():
        if pattern.search(line):
            return line.strip()
    return ""


def classify(option, code, text):
    """(refused, bad-value, accepted or not-decided, line) for one start."""
    result, line = own_flags.classify_start(option, code, text)
    if result == "REFUSED":
        return "refused", line
    if result == "RUN-FAILED":
        return "not-decided", line
    rejected = bad_value(option, text)
    if rejected:
        return "bad-value", rejected
    if not line:
        lines = [part.strip() for part in text.splitlines() if part.strip()]
        line = lines[-1] if lines else ("still up" if code is None else "")
    return "accepted", line


def invented(option):
    return ("--" if option.startswith("--") else "-") + INVENTED


def read_start(argv, asked, code, text):
    """What one start says about the option asked, and about an invented one after it."""
    result, line = classify(asked, code, text)
    after = ""
    fake = invented(asked)
    if argv[-1] == fake and asked != fake and result != "refused":
        refused, other = own_flags.classify_start(fake, code, text)
        if refused == "REFUSED":
            after, line = "refused", other
    return result, after, line


def own_command(old, new):
    """(program, first arguments) of the new image when it declares another one.

    old and new are (entrypoint, command) as the images declare them.
    """
    old_entry, old_command = old
    new_entry, new_command = new
    if new_entry:
        return None if new_entry == old_entry else (new_entry[0], tuple(new_entry[1:]))
    if not new_command or (not old_entry and old_command[:1] == new_command[:1]):
        return None
    return new_command[0], tuple(new_command[1:])


def sides(row, own):
    """Where each side is started: (side, image, entrypoint, first arguments)."""
    found = [("old", row["image"], row["entrypoint"], ()), ("new", row["new_image"], row["entrypoint"], ())]
    extra = own.get((row["image"], row["new_image"]))
    if extra and extra != (row["entrypoint"], ()):
        found.append(("new", row["new_image"], extra[0], extra[1]))
    return found


def written(row, values, image, go_flag):
    """(spelling, value, arguments) of every form of one option for one image."""
    for spelling in spellings(row["option"], image in go_flag):
        seen = set()
        for value in values:
            for shape in shapes(spelling, row["type"], value):
                if shape not in seen:
                    seen.add(shape)
                    yield spelling, value, shape


def plan(rows, values, go_flag, own):
    """Every distinct start: (image, entrypoint, arguments) -> option asked about."""
    starts = collections.OrderedDict()
    for index, row in enumerate(rows):
        for _, image, entrypoint, first in sides(row, own):
            fake = invented(row["option"])
            starts[(image, entrypoint, first + (fake + "=true",))] = fake
            for spelling, _, shape in written(row, values[index], image, go_flag):
                starts[(image, entrypoint, first + shape)] = spelling
                starts[(image, entrypoint, first + shape + (invented(spelling),))] = spelling
    return starts


def read_rows(row, values, done, go_flag, own):
    """The recorded answers of one row."""
    seen = {"control": True, "old": [], "new": []}
    for side, image, entrypoint, first in sides(row, own):
        fake = done.get((image, entrypoint, first + (invented(row["option"]) + "=true",)))
        # A program that lets an invented option pass proves nothing by silence.
        seen["control"] = seen["control"] and fake is not None and fake["result"] == "refused"
        for spelling, value, shape in written(row, values, image, go_flag):
            alone = done.get((image, entrypoint, first + shape))
            follow = done.get((image, entrypoint, first + shape + (invented(spelling),)))
            seen[side].append({"value": value, "argv": shlex.join(first + shape),
                               "alone": alone or {"result": "not-run", "after": "", "line": ""},
                               "follow": follow or {"result": "not-run", "after": "", "line": ""}})
    return seen


def passed(form):
    """Whether this start shows that the program read the option and went on."""
    return (form["alone"]["result"] == "accepted" and form["follow"]["after"] == "refused"
            and form["follow"]["result"] == "accepted")


def label(seen):
    """(label, reason, the old form that passed or None). Unknown answers are not decided."""
    proof = next((form for form in seen["old"] if passed(form)), None)
    if not seen["control"]:
        return "not-decided", "an invented option is not refused by every start", proof
    new = [form["alone"]["result"] for form in seen["new"]]
    follows = [form["follow"] for form in seen["new"]]
    if "accepted" in new:
        return "new-accepts", "the new release accepts " + seen["new"][new.index("accepted")]["argv"], proof
    if "bad-value" in new:
        return "new-knows-the-name", "the new release rejects only " + seen["new"][new.index("bad-value")]["argv"], proof
    if any(result != "refused" for result in new) or any(f["result"] != "refused" for f in follows):
        return "not-decided", "a form is not clearly refused by the new release", proof
    if proof:
        return "refused-on-new-only", "", proof
    if all(form["alone"]["result"] == "refused" for form in seen["old"]):
        return "refused-on-both", "the old release refuses the name too", proof
    return "not-decided", "the old release is not shown to read past the name", proof


def judge(rows, values, done, go_flag, own, missing):
    """The label of every row from the recorded starts."""
    out = []
    for index, row in enumerate(rows):
        entry = {k: row.get(k, "") for k in LABEL_FIELDS}
        seen = read_rows(row, values[index], done, go_flag, own)
        entry["label"], entry["reason"], proof = label(seen)
        if row["image"] in missing or row["new_image"] in missing:
            entry["label"], entry["reason"] = "not-decided", "an image was not pulled"
        entry["value"] = proof["value"] if proof else ""
        entry["proof"] = proof["argv"] if proof else ""
        entry["old_line"] = proof["follow"]["line"] if proof else (seen["old"][0]["alone"]["line"])
        entry["new_line"] = seen["new"][0]["alone"]["line"]
        for side in ("old", "new"):
            count = collections.Counter(form["alone"]["result"] for form in seen[side])
            entry[side + "_results"] = " ".join("%s:%d" % item for item in sorted(count.items()))
        extra = own.get((row["image"], row["new_image"]))
        entry["own"] = shlex.join((extra[0],) + extra[1]) if extra else ""
        out.append(entry)
    return out


def wait_for_room(say=None, read=os.getloadavg, sleep=time.sleep):
    """Hold back a start while the machine's load is above the limit."""
    while read()[0] > MOST_LOAD:
        sleep(30)


def start(image, entrypoint, arguments):
    """Run once. Return (exit code or None on timeout, text)."""
    wait_for_room()
    name = "start-runs-" + uuid.uuid4().hex[:12]
    command = ["docker", "run", "--name", name] + own_flags.SANDBOX
    command += ([] if entrypoint == "-" else ["--entrypoint", entrypoint]) + [image] + list(arguments)
    proc = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    out, err = [], []
    readers = [threading.Thread(target=own_flags._drain, args=(proc.stdout, out)),
               threading.Thread(target=own_flags._drain, args=(proc.stderr, err))]
    for reader in readers:
        reader.start()
    try:
        code = proc.wait(timeout=TIMEOUT)
    except subprocess.TimeoutExpired:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        proc.kill()
        proc.wait()
        code = None
    for reader in readers:
        reader.join(timeout=30)
    return code, (b"".join(out) + b"".join(err)).decode("utf-8", "replace")


def reference(image):
    """The reference to pull: Docker Hub images come from a mirror, same digest."""
    return MIRROR + image[len(HUB):] if image.startswith(HUB) else image


def declared(ref):
    """(entrypoint, command) a pulled image declares."""
    done = subprocess.run(["docker", "image", "inspect", "--format",
                           "[{{json .Config.Entrypoint}},{{json .Config.Cmd}}]", ref],
                          capture_output=True, text=True, timeout=60, check=True)
    entry, command = json.loads(done.stdout)
    return entry or [], command or []


def main(argv):
    if len(argv) not in (2, 3):
        raise SystemExit("usage: start_runs.py LIST.tsv[,LIST.tsv] OUTDIR [NAME]")
    listing, outdir = argv[:2]
    # A name keeps the files of a second list apart from those of the first.
    tag = "-" + argv[2] if len(argv) == 3 else ""
    if not re.fullmatch(r"(-[A-Za-z0-9]+)?", tag):
        raise SystemExit("a name is letters and digits only")
    starts_file, labels_file = "starts%s.tsv" % tag, "labels%s.tsv" % tag
    rows = []
    for path in listing.split(","):
        with open(path, newline="") as handle:
            rows += list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [{k: v or "" for k, v in row.items()} for row in rows]
    values = {index: forms(row)[0] for index, row in enumerate(rows)}
    os.makedirs(outdir, exist_ok=True)
    os.chdir(outdir)
    log = open("run%s.log" % tag, "a")
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    os.dup2(log.fileno(), 1)
    os.dup2(log.fileno(), 2)

    def say(text):
        print(time.strftime("%m-%d %H:%MZ ", time.gmtime()) + text, flush=True)

    done, go_flag, own, missing, pulled, local, config = {}, set(), {}, set(), [], {}, {}
    if os.path.exists(starts_file):
        for record in own_flags.read_tsv(starts_file):
            if record["result"] != "not-decided":
                key = (record["image"], record["entrypoint"], tuple(shlex.split(record["argument"])))
                done[key] = record

    def save():
        own_flags.write_tsv(starts_file, START_FIELDS, list(done.values()))

    def run(starts):
        todo = [key for key in starts if key not in done and key[0] not in missing]
        say("starting %d, at most %d at once" % (len(todo), WORKERS))
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            waiting = {pool.submit(start, local[key[0]], key[1], key[2]): key for key in todo}
            for count, future in enumerate(concurrent.futures.as_completed(waiting), 1):
                key = waiting[future]
                code, text = future.result()
                result, after, line = read_start(key[2], starts[key], code, text)
                done[key] = {"image": key[0], "entrypoint": key[1], "argument": shlex.join(key[2]),
                             "result": result, "after": after, "exit": "timeout" if code is None else code,
                             "line": line[:500]}
                if count % 100 == 0 or count == len(todo):
                    save()
                    say("starts done %d of %d" % (count, len(todo)))

    say("rows %d, recorded %d" % (len(rows), len(done)))
    try:
        for image in dict.fromkeys(row[side] for row in rows for side in ("image", "new_image")):
            local[image] = reference(image)
            try:
                wait_for_room()
                if own_flags.pull(local[image]):
                    pulled.append(local[image])
                config[image] = declared(local[image])
                say("image ready %s declares %s" % (local[image], json.dumps(config[image])))
            except (RuntimeError, subprocess.SubprocessError) as error:
                missing.add(image)
                say("not pulled %s: %s" % (local[image], error))
        for row in rows:
            pair = (row["image"], row["new_image"])
            if pair[0] in config and pair[1] in config:
                extra = own_command(config[pair[0]], config[pair[1]])
                if extra:
                    own[pair] = extra
        say("image pairs with another own command: %d" % len(own))
        # The invented option first: its answer tells which parser an image has.
        first = plan(rows, {index: [] for index in values}, set(), own)
        run(first)
        go_flag = {key[0] for key in first if GO_FLAG in done.get(key, {}).get("line", "")}
        say("images with the Go flag parser: %d" % len(go_flag))
        run(plan(rows, values, go_flag, own))
        helps = {}
        for index, row in enumerate(rows):
            seen = read_rows(row, values[index], done, go_flag, own)
            if row["image"] in missing or any(passed(f) for f in seen["old"]) \
                    or all(f["alone"]["result"] == "refused" for f in seen["old"]):
                continue
            key = (row["image"], row["entrypoint"])
            if key not in helps:
                text = start(local[key[0]], key[1], ["-help" if key[0] in go_flag else "--help"])[1]
                helps[key] = own_flags.parse_flags(text)
                say("help of %s lists %d options" % (key[0], len(helps[key])))
            name = own_flags.lookup(helps[key], row["option"])
            default = helps[key][name]["default"] if name else None
            say("other values for %s, help default %r" % (row["option"], default))
            values[index] = list(dict.fromkeys(values[index] + more_values(default)))
        run(plan(rows, values, go_flag, own))
        save()
    finally:
        for ref in pulled:
            subprocess.run(["docker", "rmi", ref], capture_output=True)
    entries = judge(rows, values, done, go_flag, own, missing)
    own_flags.write_tsv(labels_file, LABEL_FIELDS, entries)
    for name, count in sorted(collections.Counter(e["label"] for e in entries).items()):
        say("%s %d" % (name, count))
    say("finished, images not pulled %d" % len(missing))


if __name__ == "__main__":
    main(sys.argv[1:])
