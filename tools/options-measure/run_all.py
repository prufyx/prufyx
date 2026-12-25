#!/usr/bin/env python3
"""Measure a list of programs one after another, one job at a time.

    run_all.py --programs a,b --releases releases.tsv --runner own_flags.py --out DIR
               [--slot pf-slot] [--hub-ledger FILE ...]

Each job is measure.py under a time limit; releases that did not fit are
observed by a further job. After a program its counts are written to
DIR/PROGRAM.counts.txt and the images this run pulled are removed. Pulls from
docker.io are counted against 30 in 6 hours, together with other ledgers, and
the first rate-limit answer ends all docker.io work.
"""

import argparse
import os
import subprocess
import sys
import time

import measure as m

HERE = os.path.dirname(os.path.abspath(__file__))
WINDOW = 6 * 3600
ALLOWED = 30
# One manifest read and one pull per image.
PER_IMAGE = 2
JOB_SECONDS = 900
# Programs that stay up when an option is accepted; a refused one ends at once.
START_SECONDS = {"cilium": 4, "etcd": 4, "loki": 4}
# With --every-name: the parts all names are cut into, so that a job can finish.
PARTS = {"cilium": 8, "thanos": 4}
DEFAULT_PARTS = 2
ARGOCD = ("argocd-server", "argocd-repo-server", "argocd-application-controller",
          "argocd-applicationset-controller", "argocd-notifications")


def used(ledgers, now, owed=()):
    """Entries of all ledgers within the window, and reads no ledger holds.

    `owed` is a list of (count, time). Every manifest read counts as a pull.
    """
    count = sum(number for number, when in owed if now - when < WINDOW)
    for path in ledgers:
        if not os.path.exists(path):
            continue
        with open(path, encoding="ascii") as handle:
            for line in handle:
                cells = line.split("\t")
                if len(cells) >= 2 and cells[1] == "pull" and cells[0].isdigit() and now - int(cells[0]) < WINDOW:
                    count += 1
    return count


def allowed_now(ledgers, images, now, owed=()):
    return used(ledgers, now, owed) + PER_IMAGE * images <= ALLOWED


def observed(directories):
    """{(program, release)} with an observation."""
    found = set()
    for directory in directories:
        if os.path.isdir(directory):
            found.update(tuple(entry[:-5].split("@", 1)) for entry in os.listdir(directory) if entry.endswith(".json"))
    return found


class RateLimit(Exception):
    pass


class Run:
    def __init__(self, args):
        self.args = args
        self.own_ledger = os.path.join(args.out, "hub.ledger")
        self.booked = set()
        self.every = getattr(args, "every_name", False)
        self.part = None
        self.expected = None
        self.held = {}
        self.owed = [tuple(int(part) for part in item.split("@")) for item in getattr(args, "owed", [])]

    def say(self, text):
        line = "%s %s" % (time.strftime("%m-%d %H:%MZ", time.gmtime()), text)
        with open(os.path.join(self.args.out, "run.log"), "a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def book(self, rows):
        """Wait until the images of these rows fit the window, then note them."""
        ledgers = [self.own_ledger] + self.args.hub_ledger
        # An image booked before is kept and its manifest is cached: no further read.
        refs = sorted({row[2] for row in rows} - self.booked)
        while refs and not allowed_now(ledgers, len(refs), time.time(), self.owed):
            time.sleep(300)
        self.booked.update(refs)
        with open(self.own_ledger, "a", encoding="ascii") as handle:
            for ref in refs:
                handle.write("%d\tpull\t%s\n" % (time.time(), ref) * PER_IMAGE)

    def job(self, name, rows, only, observe, out):
        releases = out + ".releases.tsv"
        with open(releases, "w", encoding="ascii") as handle:
            handle.write("".join("\t".join(row) + "\n" for row in rows))
        command = [self.args.slot] if self.args.slot else []
        command += ["timeout", "-k", "30", str(JOB_SECONDS), sys.executable, os.path.join(HERE, "measure.py"),
                    "--runner", self.args.runner, "--releases", releases, "--only", ",".join(only),
                    "--out", out, "--report", out + ".report.json",
                    # Its own container, so it can run beside a run without --every-name.
                    "--container", "options-measure-ls-every" if self.every else "options-measure-ls",
                    "--observe", ",".join(observe), "--keep",
                    "--pulled", os.path.join(self.args.out, name + ".pulled"),
                    "--resolved", os.path.join(self.args.out, "resolved"),
                    "--used", os.path.join(self.args.out, name + ".used")]
        if name in START_SECONDS:
            command += ["--start-seconds", str(START_SECONDS[name])]
        if self.part:
            command += ["--every-name", self.part]
        done = subprocess.run(command, capture_output=True, text=True)
        # Kept from removal by another run until this program is done.
        for ref in self.listed_in(name + ".used"):
            if ref not in self.held:
                self.held[ref] = m.hold(ref)
        self.say("%s job %s: exit %d" % (name, os.path.basename(out), done.returncode))
        refused = [line for line in done.stderr.splitlines() if line.startswith("refused:")]
        if refused:
            self.say("%s %s" % (name, refused[0][:300]))
            if "rate limit" in refused[0]:
                raise RateLimit()

    def jobs(self, name, rows, only, releases, directories, skip=0):
        """Jobs until every listed release is observed or a job adds nothing.

        The first `skip` directories are a probe: it saw one release alone, so
        it tried no names from the others, and it does not count here.
        """
        wanted = {(row[0], row[1]) for row in rows if row[1] in releases}
        while True:
            before = observed(directories[skip:])
            missing = wanted - before
            if not missing:
                return
            label = name + ("." + self.part.replace("/", "of") if getattr(self, "part", None) else "")
            out = os.path.join(self.args.out, "%s.%d" % (label, len(directories) + 1))
            directories.append(out)
            self.job(name, rows, [program for program in only if any(program == found for found, _ in missing)],
                     [release for release in releases if any(release == found for _, found in missing)], out)
            if observed(directories[skip:]) == before:
                return

    def program(self, name, table, wanted=None):
        only = list(ARGOCD) if name == "argo-cd" else [name]
        rows = [row for row in table if row[0] in only and (wanted is None or row[1] in wanted)]
        releases = list(dict.fromkeys(row[1] for row in rows))
        hub = m.PROGRAMS[only[0]]["repository"].startswith("docker.io/")
        directories, skip = [], 0
        if not (self.every and hub):
            self.expected = os.path.join(self.args.out, name + ".expected.tsv")
            with open(self.expected, "w", encoding="ascii") as handle:
                handle.write("".join("\t".join(row) + "\n" for row in rows))
        if self.every:
            # No docker.io pull for this: it is a second look, not worth the allowance.
            if hub:
                self.say("%s not started: every-name runs do not pull from docker.io" % name)
                return
            self.every_name(name, rows, only, releases)
            return
        try:
            if hub:
                # One release first: a program that gives nothing costs one image.
                newest = [row for row in rows if row[1] == releases[-1]]
                self.book(newest)
                self.jobs(name, newest, only, releases[-1:], directories)
                if not self.usable(directories):
                    self.say("%s probe: no control, the other releases are not pulled" % name)
                    return
                # The probed release is observed again, with the others' names.
                self.book(rows)
                skip = len(directories)
            self.jobs(name, rows, only, releases, directories, skip)
        finally:
            # The full observations go first: the count keeps the first of a release.
            self.finish(name, directories[skip:] + directories[:skip])

    def every_name(self, name, rows, only, releases):
        """One part of the names after another; counts after each, so none is lost."""
        parts = PARTS.get(name, DEFAULT_PARTS)
        groups, reports = [], ""
        try:
            for number in range(1, parts + 1):
                self.part = "%d/%d" % (number, parts)
                directories = []
                self.jobs(name, rows, only, releases, directories)
                reports += self.reports(directories)
                present = [directory for directory in directories if os.path.isdir(directory)]
                # A part with nothing observed is still counted: its releases show as missing.
                groups.append(",".join(present or [os.path.join(self.args.out, "none")]))
                os.makedirs(os.path.join(self.args.out, "none"), exist_ok=True)
                with open(os.path.join(self.args.out, name + ".counts.txt"), "w", encoding="utf-8") as handle:
                    handle.write("parts %d of %d\n" % (number, parts) + self.counted(groups, "--still-listed")
                                 + reports)
        finally:
            self.part = None
            self.remove_pulled(name)
            self.say("%s done" % name)

    def usable(self, directories):
        for directory in directories:
            if os.path.isdir(directory) and os.listdir(directory):
                text = self.counted([directory])
                return ",control" in text
        return False

    def counted(self, directories, *more):
        command = [sys.executable, os.path.join(HERE, "count.py"), "--runner", self.args.runner,
                   "--releases", self.expected, *more]
        for directory in directories:
            command += ["--observations", directory]
        done = subprocess.run(command, capture_output=True, text=True, timeout=600)
        return done.stdout if done.returncode == 0 else "count failed: " + done.stderr[-500:]

    def finish(self, name, directories):
        present = [directory for directory in directories if os.path.isdir(directory)]
        text = self.counted(present) if present else ""
        text += self.reports(directories)
        with open(os.path.join(self.args.out, name + ".counts.txt"), "w", encoding="utf-8") as handle:
            handle.write(text)
        self.remove_pulled(name)
        self.say("%s done" % name)

    def reports(self, directories):
        text = ""
        for directory in directories:
            report = directory + ".report.json"
            if os.path.exists(report):
                with open(report, encoding="utf-8") as handle:
                    text += "report %s %s\n" % (os.path.basename(directory), " ".join(handle.read().split())[:1500])
        return text

    def listed_in(self, filename):
        path = os.path.join(self.args.out, filename)
        if not os.path.exists(path):
            return []
        with open(path, encoding="ascii") as handle:
            return list(dict.fromkeys(handle.read().split()))

    def remove_pulled(self, name):
        for handle in self.held.values():
            handle.close()
        self.held = {}
        for ref in self.listed_in(name + ".pulled"):
            # Left in place when another run holds it.
            m.remove_unused(ref)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--programs", required=True)
    parser.add_argument("--releases", required=True)
    parser.add_argument("--runner", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--slot", help="queue command put in front of each job")
    parser.add_argument("--hub-ledger", action="append", default=[], help="another lane's pull ledger, read only")
    parser.add_argument("--owed", action="append", default=[], metavar="COUNT@TIME",
                        help="docker.io reads made at TIME (seconds) that no ledger holds")
    parser.add_argument("--every-name", action="store_true",
                        help="also start the names that stay listed; no docker.io program")
    args = parser.parse_args(argv)
    os.makedirs(args.out, exist_ok=True)
    table = m.read_releases(args.releases, None)
    run = Run(args)
    # "program:release+release" limits a program to these releases.
    wanted = {}
    names = []
    for item in args.programs.split(","):
        name, _, releases = item.partition(":")
        names.append(name)
        wanted[name] = set(releases.split("+")) if releases else None
    hub = [n for n in names if m.PROGRAMS["argocd-server" if n == "argo-cd" else n]["repository"]
           .startswith("docker.io/")]
    limited = False
    # Everything that costs no docker.io pull goes first.
    for name in [n for n in names if n not in hub] + hub:
        if limited and name in hub:
            run.say("%s not started: docker.io rate limit" % name)
            continue
        try:
            run.program(name, table, wanted[name])
        except RateLimit:
            limited = True
            run.say("STOP docker.io: rate limit at %s" % name)
        except Exception as error:  # one program must not end the others
            run.say("%s failed: %s" % (name, str(error)[:300]))
    run.say("all done")


if __name__ == "__main__":
    main()
