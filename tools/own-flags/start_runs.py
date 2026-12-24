#!/usr/bin/env python3
"""Start an old and a new image with each option of a list and record the answer.

The list is tab separated with the columns program, image, entrypoint, option,
type (bool or value), value, old, new, new_image. Every start runs in a
locked-down throwaway container. A second run of the same command keeps the
starts already recorded.
"""

import collections
import concurrent.futures
import csv
import os
import re
import subprocess
import sys
import threading
import time
import uuid

import own_flags

WORKERS = 8
TIMEOUT = 20
INVENTED = "prufyx-no-such-option"
HUB = "docker.io/"
MIRROR = "mirror.gcr.io/"

START_FIELDS = ["image", "entrypoint", "argument", "result", "exit", "line"]
LABEL_FIELDS = ["program", "option", "type", "value", "old", "new", "label", "forms",
                "old_results", "new_results", "old_lines", "new_lines", "image", "new_image"]


def forms(row):
    """The values one option is started with, and whether they are only stand-ins."""
    if row["type"] == "value" and row["value"]:
        return [row["value"]], False
    if row["type"] == "bool":
        return ["true", "false"], False
    if row["type"] == "value":
        return ["true", "false"], True
    raise ValueError("unknown option type: %r" % row["type"])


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


def label(old, new, stand_in):
    """One label for a row from its (old, new) results per form.

    A label of a refusal needs the old image as control. Anything that is not
    one of the known pairs is not decided.
    """
    def one(pair):
        before, after = pair
        if stand_in and after == "bad-value":
            return "not-decided"
        refused = ("refused", "bad-value")
        if before == "accepted" and after in refused:
            return "refused-on-new-only"
        if before == "bad-value" and after == "refused":
            return "refused-on-new-only-old-rejects-value"
        if before == "refused" and after == "refused":
            return "refused-on-both"
        if before == "accepted" and after == "accepted":
            return "accepted-on-both"
        return "not-decided"

    found = {one(pair) for pair in zip(old, new)}
    if len(found) == 1:
        return found.pop()
    # One stand-in can suit the type of an option and the other not.
    if stand_in and len(found - {"not-decided"}) == 1:
        return (found - {"not-decided"}).pop()
    return "not-decided"


def start(image, entrypoint, argument):
    """Run once. Return (exit code or None on timeout, text)."""
    name = "start-runs-" + uuid.uuid4().hex[:12]
    command = ["docker", "run", "--name", name] + own_flags.SANDBOX
    command += ([] if entrypoint == "-" else ["--entrypoint", entrypoint]) + [image, argument]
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


def invented(option):
    return ("--" if option.startswith("--") else "-") + INVENTED


def plan(rows):
    """Every distinct start: (image, entrypoint, argument) -> option asked about."""
    starts = collections.OrderedDict()
    for row in rows:
        values, _ = forms(row)
        for image in (row["image"], row["new_image"]):
            fake = invented(row["option"])
            starts[(image, row["entrypoint"], fake + "=true")] = fake
            for value in values:
                starts[(image, row["entrypoint"], "%s=%s" % (row["option"], value))] = row["option"]
    return starts


def judge(rows, done, missing):
    """The label of every row from the recorded starts."""
    out = []
    for row in rows:
        values, stand_in = forms(row)
        entry = {k: row.get(k, "") for k in LABEL_FIELDS}
        entry["forms"] = " ".join(values)
        sides = {}
        for side, image in (("old", row["image"]), ("new", row["new_image"])):
            fake = done.get((image, row["entrypoint"], invented(row["option"]) + "=true"))
            control = fake is not None and fake["result"] == "refused"
            found = []
            for value in values:
                record = done.get((image, row["entrypoint"], "%s=%s" % (row["option"], value)))
                result = record["result"] if record else "not-run"
                # A program that lets an invented option pass proves nothing by silence.
                if result == "accepted" and not control:
                    result = "no-control"
                found.append((result, record["line"] if record else ""))
            sides[side] = [result for result, _ in found]
            entry[side + "_results"] = " ".join(sides[side])
            entry[side + "_lines"] = " || ".join(line for _, line in found)
        if row["image"] in missing or row["new_image"] in missing:
            entry["label"] = "not-pulled"
        else:
            entry["label"] = label(sides["old"], sides["new"], stand_in)
        out.append(entry)
    return out


def main(argv):
    if len(argv) not in (2, 3):
        raise SystemExit("usage: start_runs.py LIST.tsv OUTDIR [NAME]")
    listing, outdir = argv[:2]
    # A name keeps the files of a second list apart from those of the first.
    tag = "-" + argv[2] if len(argv) == 3 else ""
    if not re.fullmatch(r"(-[A-Za-z0-9]+)?", tag):
        raise SystemExit("a name is letters and digits only")
    starts_file, labels_file = "starts%s.tsv" % tag, "labels%s.tsv" % tag
    os.makedirs(outdir, exist_ok=True)
    os.chdir(outdir)
    log = open("run%s.log" % tag, "a")
    os.dup2(os.open(os.devnull, os.O_RDONLY), 0)
    os.dup2(log.fileno(), 1)
    os.dup2(log.fileno(), 2)

    def say(text):
        print(time.strftime("%m-%d %H:%MZ ", time.gmtime()) + text, flush=True)

    with open(listing, newline="") as handle:
        rows = list(csv.DictReader(handle, delimiter="\t", quoting=csv.QUOTE_NONE))
    rows = [{k: v or "" for k, v in row.items()} for row in rows]
    starts = plan(rows)
    done = {}
    if os.path.exists(starts_file):
        for record in own_flags.read_tsv(starts_file):
            if record["result"] != "not-decided":
                done[(record["image"], record["entrypoint"], record["argument"])] = record

    def save():
        records = list(done.values())
        own_flags.write_tsv(starts_file, START_FIELDS, records)
        own_flags.write_tsv(labels_file, LABEL_FIELDS, judge(rows, done, missing))

    missing, pulled, local = set(), [], {}
    say("rows %d, starts %d, recorded %d" % (len(rows), len(starts), len(done)))
    try:
        for image in dict.fromkeys(key[0] for key in starts):
            local[image] = reference(image)
            try:
                if own_flags.pull(local[image]):
                    pulled.append(local[image])
                say("image ready " + local[image])
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                missing.add(image)
                say("not pulled %s: %s" % (local[image], error))
        todo = [key for key in starts if key not in done and key[0] not in missing]
        say("starting %d, at most %d at once" % (len(todo), WORKERS))
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            waiting = {pool.submit(start, local[image], entry, argument): (image, entry, argument)
                       for image, entry, argument in todo}
            for count, future in enumerate(concurrent.futures.as_completed(waiting), 1):
                key = waiting[future]
                code, text = future.result()
                result, line = classify(starts[key], code, text)
                done[key] = {"image": key[0], "entrypoint": key[1], "argument": key[2], "result": result,
                             "exit": "timeout" if code is None else code, "line": line[:500]}
                if count % 25 == 0 or count == len(todo):
                    save()
                    say("starts done %d of %d" % (count, len(todo)))
        save()
    finally:
        for ref in pulled:
            subprocess.run(["docker", "rmi", ref], capture_output=True)
    for name, count in sorted(collections.Counter(e["label"] for e in judge(rows, done, missing)).items()):
        say("%s %d" % (name, count))
    say("finished, images not pulled %d" % len(missing))


if __name__ == "__main__":
    main(sys.argv[1:])
