#!/usr/bin/env python3
"""Which metrics and label names does a released program serve, release to release?

Each release is started twice from its pinned image, without network, host
mounts or privileges. /metrics is read by a second container that shares only
the network namespace of the first. What a program serves is data: it is only
parsed. A name that differs between two starts of one release is noise.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import tarfile
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "own-flags"))
import own_flags  # noqa: E402

CONTAINER = "own-metrics-run"
PAGE_CAP = 32 * 1024 * 1024
HEADER = "not yet read by the judge"
RUNTIME = re.compile(r"^(go|process|promhttp)_")


# ---------------------------------------------------------------- exposition

SAMPLE = re.compile(r"^(?P<name>[A-Za-z_:][A-Za-z0-9_:.]*)(?P<labels>\{.*\})?[ \t]+\S+(?:[ \t]+-?\d+)?$")
PAIR = re.compile(r'\s*(?P<key>[A-Za-z_][A-Za-z0-9_.]*)="(?:[^"\\]|\\.)*"\s*(?:,|$)')
SUFFIXES = {"histogram": ("_bucket", "_sum", "_count", "_created"), "summary": ("_sum", "_count", "_created"),
            "counter": ("_created",)}


class Unreadable(Exception):
    """A page that cannot be read in full."""


def label_names(block):
    inner, position, names = block[1:-1], 0, []
    while position < len(inner):
        match = PAIR.match(inner, position)
        if not match:
            raise Unreadable("label block not understood: " + block[:200])
        names.append(match.group("key"))
        position = match.end()
    return names


def parse_metrics(text):
    """{family: {"type", "help", "labels": sorted names, or None without samples}}."""
    families, samples = {}, []

    def family(name):
        return families.setdefault(name, {"type": "", "help": "", "labels": None})

    for line in text.split("\n"):
        line = line.rstrip("\r")
        if not line:
            continue
        if line.startswith("#"):
            parts = line.split(" ", 3)
            if len(parts) >= 3 and parts[1] in ("HELP", "TYPE"):
                family(parts[2])["help" if parts[1] == "HELP" else "type"] = parts[3] if len(parts) > 3 else ""
            continue
        match = SAMPLE.match(line)
        if not match:
            raise Unreadable("line not understood: " + line[:200])
        samples.append((match.group("name"), match.group("labels")))
    if not samples:
        raise Unreadable("no samples")
    for name, block in samples:
        base = name
        if name not in families:
            for kind, suffixes in SUFFIXES.items():
                for suffix in suffixes:
                    stem = name[:-len(suffix)]
                    if name.endswith(suffix) and families.get(stem, {}).get("type") == kind:
                        base = stem
        entry = family(base)
        names = set(label_names(block)) if block else set()
        if entry["type"] == "histogram":
            names.discard("le")
        if entry["type"] == "summary":
            names.discard("quantile")
        entry["labels"] = sorted(names | set(entry["labels"] or []))
    return families


# ---------------------------------------------------------------- comparison

def stable(first, second):
    """(families present in both starts, names that differ, names whose labels differ)."""
    both = set(first) & set(second)
    noisy = set(first) ^ set(second)
    noisy_labels = {n for n in both if first[n]["labels"] != second[n]["labels"]}
    return {n: first[n] for n in both}, noisy, noisy_labels


def compare(old_starts, new_starts):
    """Differences of one step from two starts of each side."""
    old, noisy_old, labels_old = stable(*old_starts)
    new, noisy_new, labels_new = stable(*new_starts)
    noisy = noisy_old | noisy_new
    gone = sorted(set(old) - set(new) - noisy)
    added = sorted(set(new) - set(old) - noisy)
    labels, unread = [], []
    for name in sorted((set(old) & set(new)) - noisy):
        before, after = old[name]["labels"], new[name]["labels"]
        if name in labels_old or name in labels_new:
            unread.append(name)
        elif before is not None and after is not None and before != after:
            labels.append((name, sorted(set(before) - set(after)), sorted(set(after) - set(before))))
    return {"old": old, "new": new, "gone": gone, "added": added, "labels": labels,
            "noisy": sorted(noisy), "noisy_labels": unread}


def whole_name(name):
    return re.compile(r"(?<![A-Za-z0-9_:])" + re.escape(name) + r"(?![A-Za-z0-9_:])")


def note_lines(name, notes):
    pattern = whole_name(name)
    return [line.strip() for line in (notes or "").split("\n") if pattern.search(line)]


RENAME_WORDS = re.compile(r"renam|replac|deprecat|instead|in favou?r|->|=>|→|superseded|now called", re.I)


def renames(diff, notes):
    """{gone: (new, where, quote)} only where help text or notes say so."""
    found = {}
    for gone in diff["gone"]:
        said = []
        for new in diff["added"]:
            if whole_name(gone).search(diff["new"][new]["help"]):
                said.append((new, "new help", diff["new"][new]["help"]))
            elif whole_name(new).search(diff["old"][gone]["help"]):
                said.append((new, "old help", diff["old"][gone]["help"]))
            else:
                for line in note_lines(gone, notes):
                    if whole_name(new).search(line) and RENAME_WORDS.search(line):
                        said.append((new, "notes", line))
                        break
        if len(said) == 1:
            found[gone] = said[0]
    return found


def name_parts(name):
    """The name without one or two leading words, as code often composes it."""
    words = name.split("_")
    return [part for part in ("_".join(words[skip:]) for skip in (1, 2)) if len(part) >= 10]


def search_stream(stream, needles):
    """The needles that occur anywhere in a byte stream."""
    wanted = {n: n.encode() for n in needles}
    keep = max([len(v) for v in wanted.values()] + [1])
    found, tail = set(), b""
    while wanted:
        chunk = stream.read(1 << 20)
        if not chunk:
            break
        data = tail + chunk
        for needle in [n for n, v in wanted.items() if v in data]:
            found.add(needle)
            del wanted[needle]
        tail = data[-keep:]
    return found


def presence(name, found):
    if name in found:
        return "full name present"
    if any(part in found for part in name_parts(name)):
        return "only a part present"
    return "absent"


# ---------------------------------------------------------------- pulls

def registry_of(image):
    host = image.split("/")[0]
    return "docker.io" if "." not in host or host.endswith("docker.io") else host


# Said by the local image store when another user of the machine disturbs it.
# Only these are tried again; every other failure closes the registry.
LOCAL_STORE = re.compile(r"lease does not exist|failed commit on ref")


def local_store_error(message):
    return bool(LOCAL_STORE.search(message)) and not own_flags.rate_limited(message)


class Puller:
    """One pull at a time; the first refusal closes a registry for the whole run."""

    def __init__(self, state_path, hub_not_before, hub_max):
        self.path, self.hub_not_before, self.hub_max = state_path, hub_not_before, hub_max
        try:
            with open(state_path, encoding="utf-8") as handle:
                self.state = json.load(handle)
        except FileNotFoundError:
            self.state = {"hub_pulls": 0, "pulled": [], "closed": {}}
        # A registry never refused anything when only the local store failed.
        self.state["closed"] = {k: v for k, v in self.state["closed"].items() if not local_store_error(v)}

    def save(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump(self.state, handle, indent=1)

    def have(self, ref):
        return subprocess.run(["docker", "image", "inspect", ref], capture_output=True).returncode == 0

    def why_not(self, registry, now):
        if registry in self.state["closed"]:
            return "registry closed: " + self.state["closed"][registry]
        if registry == "docker.io":
            if self.hub_not_before is None or now < self.hub_not_before:
                return "deferred: no Docker Hub pull yet"
            if self.state["hub_pulls"] >= self.hub_max:
                return "Docker Hub pull budget used"
        return ""

    def get(self, image, digest):
        """"" when the image is here, else why it is not."""
        if not re.match(r"^sha256:[0-9a-f]{64}$", digest):
            return "no digest"
        ref = image + "@" + digest
        if self.have(ref):
            return ""
        registry = registry_of(image)
        reason = self.why_not(registry, time.time())
        if reason:
            return reason
        for attempt in (1, 2):
            if registry == "docker.io":
                reason = self.why_not(registry, time.time())
                if reason:
                    return reason
                self.state["hub_pulls"] += 1
            done = subprocess.run(["docker", "pull", "-q", ref], capture_output=True, text=True, timeout=900)
            if done.returncode == 0 or attempt == 2 or not local_store_error(done.stderr):
                break
            print("local image store: " + done.stderr.strip(), flush=True)
            time.sleep(20)
        if done.returncode != 0:
            self.state["closed"][registry] = done.stderr.strip()[:300]
            self.save()
            print("PULL FAILED, closing %s: %s" % (registry, done.stderr.strip()), flush=True)
            return "registry closed: " + self.state["closed"][registry]
        self.state["pulled"].append(ref)
        self.save()
        return ""


# ---------------------------------------------------------------- containers

def locked(network):
    """The settings of the flags harness, for a detached container or its reader."""
    args = list(own_flags.SANDBOX)
    for flag in ("--network", "--log-driver", "--hostname"):
        at = args.index(flag)
        del args[at:at + 2]
    args.remove("--rm")
    return args + ["--network", network]


def command(program, ref, volume):
    """The docker command that starts one program."""
    cmd = ["docker", "run", "-d", "--name", CONTAINER] + locked("none")
    cmd += ["--log-driver", "json-file", "--log-opt", "max-size=1m"]
    for path in program.get("tmpfs", []):
        cmd += ["--tmpfs", path + ":rw,nosuid,nodev,size=128m,mode=1777"]
    for key, value in sorted(program.get("env", {}).items()):
        cmd += ["--env", key + "=" + value]
    if program.get("files"):
        cmd += ["--volume", volume + ":/cfg:ro"]
    if program.get("entrypoint", "-") != "-":
        cmd += ["--entrypoint", program["entrypoint"]]
    return cmd + [ref] + program.get("args", [])


def write_config(program, reader):
    """Put the config files of one program into a named volume of their own."""
    volume = "own-metrics-cfg-" + program["program"]
    subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True)
    for name, content in program.get("files", {}).items():
        if not re.match(r"^[A-Za-z0-9_.\-]+$", name):
            raise ValueError("bad config file name " + name)
        subprocess.run(["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
                        "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--volume", volume + ":/cfg",
                        reader, "sh", "-c", "cat > /cfg/" + name],
                       input=content.encode(), check=True, capture_output=True, timeout=60)
    return volume


def read_page(reader, url):
    """(page or None, error) through the second container."""
    cmd = ["docker", "run", "--rm"] + locked("container:" + CONTAINER)
    cmd += ["--log-driver", "none", reader, "wget", "-q", "-T", "10", "--no-check-certificate", "-O", "-", url]
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    timer = threading.Timer(60, proc.kill)
    timer.start()
    try:
        page = proc.stdout.read(PAGE_CAP + 1)
        if len(page) > PAGE_CAP:
            proc.kill()
            proc.communicate()
            return None, "page larger than the cap"
        _, error = proc.communicate()
    finally:
        timer.cancel()
    if proc.returncode != 0:
        return None, error.decode("utf-8", "replace").strip()[:200]
    return page.decode("utf-8", "replace"), ""


def running():
    done = subprocess.run(["docker", "inspect", "--format", "{{.State.Running}}", CONTAINER],
                          capture_output=True, text=True)
    return done.stdout.strip() == "true"


def logs():
    """The first complaint and the last lines of what the program said."""
    done = subprocess.run(["docker", "logs", CONTAINER], capture_output=True)
    lines = (done.stdout + done.stderr).decode("utf-8", "replace").splitlines()
    complaint = [line[:600] for line in lines if re.search(r"level=(error|fatal)|\"level\":\"(error|fatal)\"", line)]
    return "\n".join(complaint[:1] + [line[:400] for line in lines[-4:]])


def serve_once(program, ref, volume, reader, wait, settle):
    """(page, "") or (None, why) for one start."""
    subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
    done = subprocess.run(command(program, ref, volume), capture_output=True, text=True, timeout=120)
    try:
        if done.returncode != 0:
            return None, "not started: " + done.stderr.strip()
        begun, url, error = time.time(), "", ""
        while time.time() - begun < wait and not url:
            if not running():
                return None, "exited: " + logs()
            time.sleep(2)
            for scheme in ("http", "https"):
                candidate = "%s://127.0.0.1:%d%s" % (scheme, program["port"], program.get("path", "/metrics"))
                page, error = read_page(reader, candidate)
                if page is not None:
                    url = candidate
                    break
        if not url:
            return None, "no answer: %s | %s" % (error, logs())
        # The same age at reading for both starts, so late registrations settle.
        time.sleep(max(0, settle - (time.time() - begun)))
        if not running():
            return None, "exited: " + logs()
        page, error = read_page(reader, url)
        return page, error
    finally:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)


# ---------------------------------------------------------------- commands

def load(args):
    with open(args.programs, encoding="utf-8") as handle:
        programs = json.load(handle)
    releases = {}
    for path in args.releases:
        for row in own_flags.read_tsv(path):
            releases.setdefault(row["program"], []).append(row)
    for program in programs:
        program["releases"] = releases.get(program.get("release", program["program"]), [])
        if not program["releases"]:
            raise own_flags.Stop("no releases for " + program["program"])
    if args.only:
        only = set(args.only.split(","))
        programs = [p for p in programs if p["program"] in only]
    return programs


def raw_path(out, program, version, number):
    return os.path.join(out, "raw", "%s-%s-%d.prom" % (program, version.replace("/", "_"), number))


def puller(args):
    stamp = None
    if getattr(args, "hub_not_before", None):
        stamp = own_flags_time(args.hub_not_before)
    return Puller(os.path.join(args.out, "pulls.json"), stamp, getattr(args, "hub_max", 0))


def own_flags_time(text):
    """Seconds since the epoch of "2026-01-02T03:04:05Z"; anything else is refused."""
    import calendar
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def cmd_run(args):
    """Start every release twice and keep the pages."""
    os.makedirs(os.path.join(args.out, "raw"), exist_ok=True)
    pulls, failures = puller(args), []
    if args.hub_wait and pulls.hub_not_before:
        while time.time() < pulls.hub_not_before:
            time.sleep(min(60, pulls.hub_not_before - time.time() + 1))
    for program in load(args):
        volume = write_config(program, args.reader)
        for release in program["releases"]:
            name, version = program["program"], release["version"]
            missing = [n for n in (1, 2) if not os.path.exists(raw_path(args.out, name, version, n))]
            if not missing:
                continue
            why = pulls.get(release["image"], release["digest"])
            for number in missing:
                page = None
                if not why:
                    page, why = serve_once(program, release["image"] + "@" + release["digest"], volume,
                                           args.reader, args.wait, args.settle)
                if page is not None:
                    try:
                        parse_metrics(page)
                    except Unreadable as error:
                        page, why = None, str(error)
                if page is None:
                    failures.append({"program": name, "version": version, "start": number, "why": why})
                    print("%s %s start %d: %s" % (name, version, number, why.strip()[-600:]), flush=True)
                    break
                with open(raw_path(args.out, name, version, number), "w", encoding="utf-8") as handle:
                    handle.write(page)
                print("%s %s start %d: %d names" % (name, version, number, len(parse_metrics(page))), flush=True)
        subprocess.run(["docker", "volume", "rm", "-f", volume], capture_output=True)
        own_flags.write_tsv(os.path.join(args.out, "failures.tsv"), ["program", "version", "start", "why"], failures)
    pulls.save()


def in_binary(ref, path, needles):
    """The needles found in one file of an image, read without running it."""
    subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)
    subprocess.run(["docker", "create", "--name", CONTAINER, "--pull", "never", "--network", "none", ref],
                   check=True, capture_output=True, timeout=120)
    try:
        proc = subprocess.Popen(["docker", "cp", "-L", CONTAINER + ":" + path, "-"], stdout=subprocess.PIPE)
        with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
            member = archive.next()
            if member is None or not member.isfile():
                proc.kill()
                return None
            found = search_stream(archive.extractfile(member), needles)
        proc.stdout.read()
        proc.wait()
        return found
    except tarfile.TarError:
        return None
    finally:
        subprocess.run(["docker", "rm", "-f", CONTAINER], capture_output=True)


def read_starts(out, program, version):
    starts = []
    for number in (1, 2):
        try:
            with open(raw_path(out, program, version, number), encoding="utf-8") as handle:
                starts.append(parse_metrics(handle.read()))
        except FileNotFoundError:
            return None
    return starts


def notes_text(dirs, release):
    for directory in dirs:
        text = own_flags.notes_for(release, directory)
        if text is not None:
            return text
    return None


ROW_FIELDS = ["project", "program", "from", "to", "kind", "name", "type", "labels_gone", "labels_new",
              "renamed_to", "said_where", "new_binary", "notes"]
STEP_FIELDS = ["project", "program", "from", "to", "status", "names_old", "names_new", "gone", "renamed", "added",
               "label_changes", "noisy_names", "noisy_label_names"]


def write_table(path, fields, rows):
    own_flags.write_tsv(path, fields, rows)
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("# " + HEADER + "\n" + text)


def cmd_report(args):
    """Pages -> METRICS.tsv (every difference) and steps.tsv."""
    rows, steps, pulls = [], [], puller(args)
    for program in load(args):
        for before, after in zip(program["releases"], program["releases"][1:]):
            base = {"project": program["project"], "program": program["program"],
                    "from": before["version"], "to": after["version"]}
            old = read_starts(args.out, program["program"], before["version"])
            new = read_starts(args.out, program["program"], after["version"])
            if not old or not new:
                steps.append(dict(base, status="not measured"))
                continue
            diff = compare(old, new)
            notes = notes_text(args.notes, after)
            said = renames(diff, notes)
            needles = set(diff["gone"])
            for name in diff["gone"]:
                needles.update(name_parts(name))
            found = None
            if needles:
                ref = after["image"] + "@" + after["digest"]
                pulls.get(after["image"], after["digest"])
                path = program.get("binary") or own_flags.image_command(own_flags.declared_by(ref))[0]
                # Another user of the machine may have removed the image since the run.
                if path and path.startswith("/") and not pulls.get(after["image"], after["digest"]):
                    found = in_binary(ref, path, needles)
            for name in diff["gone"]:
                lines = note_lines(name, notes)
                new_name, where, quote = said.get(name, ("", "", ""))
                rows.append(dict(base, kind="renamed" if new_name else "gone", name=name,
                                 type=diff["old"][name]["type"], renamed_to=new_name, said_where=where,
                                 new_binary="not checked" if found is None else presence(name, found),
                                 notes=quote or " / ".join(lines[:2])))
            for name in diff["added"]:
                if name not in [s[0] for s in said.values()]:
                    rows.append(dict(base, kind="new", name=name, type=diff["new"][name]["type"]))
            for name, lost, got in diff["labels"]:
                rows.append(dict(base, kind="labels", name=name, type=diff["new"][name]["type"],
                                 labels_gone=" ".join(lost), labels_new=" ".join(got),
                                 notes=" / ".join(note_lines(name, notes)[:2])))
            steps.append(dict(base, status="measured", names_old=len(diff["old"]), names_new=len(diff["new"]),
                              gone=len(diff["gone"]) - len(said), renamed=len(said),
                              added=len(diff["added"]) - len(said), label_changes=len(diff["labels"]),
                              noisy_names=len(diff["noisy"]), noisy_label_names=len(diff["noisy_labels"])))
    write_table(os.path.join(args.out, "METRICS.tsv"), ROW_FIELDS, rows)
    write_table(os.path.join(args.out, "steps.tsv"), STEP_FIELDS, steps)
    summary(rows, steps)


def summary(rows, steps):
    """Counts by step: a step is one version step of one project."""
    measured = {(s["project"], s["from"], s["to"]) for s in steps if s["status"] == "measured"}
    for title, keep in (("all names", lambda n: True), ("without go_ process_ promhttp_",
                                                        lambda n: not RUNTIME.match(n))):
        hit = [r for r in rows if keep(r["name"])]
        lost = {(r["project"], r["from"], r["to"]) for r in hit if r["kind"] in ("gone", "renamed")}
        labels = {(r["project"], r["from"], r["to"]) for r in hit if r["kind"] == "labels" and r["labels_gone"]}
        print("%s: %d steps measured, %d with a name gone or renamed, %d with a label gone; "
              "names gone %d renamed %d" % (title, len(measured), len(lost), len(labels),
                                            sum(r["kind"] == "gone" for r in hit),
                                            sum(r["kind"] == "renamed" for r in hit)))


def cmd_clean(args):
    """Remove what this tool brought to the machine."""
    pulls = puller(args)
    for ref in pulls.state["pulled"]:
        subprocess.run(["docker", "rmi", ref], capture_output=True)
    pulls.state["pulled"] = []
    pulls.save()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, func in (("run", cmd_run), ("report", cmd_report)):
        sub = commands.add_parser(name)
        sub.add_argument("programs")
        sub.add_argument("out")
        sub.add_argument("releases", nargs="+")
        sub.add_argument("--only", help="program names, comma separated")
        sub.set_defaults(func=func)
        if name == "run":
            sub.add_argument("--reader", required=True, help="small image already here, by digest")
            sub.add_argument("--wait", type=int, default=90)
            sub.add_argument("--settle", type=int, default=20)
            sub.add_argument("--hub-not-before", help="UTC time; without it nothing is pulled from Docker Hub")
            sub.add_argument("--hub-max", type=int, default=0)
            sub.add_argument("--hub-wait", action="store_true", help="sleep until --hub-not-before first")
        else:
            sub.add_argument("--notes", action="append", default=[])
    clean = commands.add_parser("clean")
    clean.add_argument("out")
    clean.set_defaults(func=cmd_clean)
    args = parser.parse_args(argv)
    try:
        args.func(args)
    except own_flags.Stop as error:
        print("STOP: %s" % error, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
