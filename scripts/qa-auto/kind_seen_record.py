#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""The record "seen on a test cluster": its form, its strict reader, its bytes and how two sets of records become one.

A record is an observation on a throwaway test cluster. It is never a PASS and says nothing about any pair of versions
but its own. It is about a step with default values and no object of the user's kind; nothing else can be said by its
condition. Anything unknown in a record refuses it: an unknown member, an unknown word, an over-long text, a path or a
cluster name of the machine that ran it.

A record is seen only when two machines saw the same: two bound machine ids, two labels, two run logs and the same
digests of the images that ran. A pair whose runs disagree stays as a "disputed" entry, and one taken back as
"withdrawn": such an entry claims nothing and wins every later merge.

A message holds no free text of a run: it is one of the forms below, filled with checked fields. The filter for secret
values is here, so that the reader refuses what the filter would still change.
"""
import datetime
import hashlib
import json
from pathlib import Path
import re

SCHEMA = "prufyx.io/kind-seen/v1"
RESULTS = ("apply-refused", "not-ready", "version-not-served", "install-ok")
CLOSED = ("withdrawn", "disputed")  # the first wins over the second
STATUSES = ("seen", "one-run") + CLOSED
MACHINES = ("lane-1", "lane-2")  # labels, never host names
MESSAGE_MAX = 300
FILE_MAX = 64 << 10
FILES_MAX = 20000
PROOF_MAX = 32
OBJECTS_MAX = 64

MEMBERS = {"schema", "component", "from", "to", "seen", "kubernetes", "stepScript", "key", "values",
           "definitionsApplied", "definitionsBy", "beforeUpgrade", "variant", "objectsCreated", "pods", "result",
           "message", "object", "objectListComplete", "appliesWhen", "action", "proof", "status"}
# what names one record: the exact pair and the variant it was run with
IDENTITY = ("component", "from", "to", "kubernetes", "values", "definitionsApplied", "definitionsBy", "beforeUpgrade",
            "variant", "objectsCreated")
# what two runs have to agree on
SAID = ("result", "message", "object", "objectListComplete", "appliesWhen")
# what a disputed or withdrawn entry holds in place of a claim
NOTHING = {"result": None, "message": None, "object": [], "objectListComplete": False, "appliesWhen": None,
           "stepScript": None, "key": None, "pods": "unknown"}

VERSION = re.compile(r"v?\d{1,9}(\.\d{1,9}){1,3}([-+][0-9A-Za-z.+-]{1,64})?\Z")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
HEX64 = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
PROJECT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}\Z")
REPO = re.compile(r"github\.com/[\w.-]{1,100}/[\w.-]{1,100}\Z")
ADDRESS = re.compile(r"(https|oci)://[A-Za-z0-9._~/%+:-]{1,500}\Z")
CHART = re.compile(r"[a-z0-9][a-z0-9._-]{0,100}\Z")
KUBERNETES = re.compile(r"\d{1,3}\.\d{1,3}\.\d{1,3}\Z")
TIME = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\Z")
KIND = re.compile(r"[A-Za-z][A-Za-z0-9]{0,62}\Z")
NAME = re.compile(r"[a-z0-9]([a-z0-9._:-]{0,251}[a-z0-9])?\Z")
API_VERSION = re.compile(r"[a-z0-9.-]{1,253}/v[0-9a-z]{1,20}\Z")
SERVED = re.compile(r"v[0-9a-z]{1,20}\Z")
# what only the machine that ran a step knows: none of it belongs in a record
LOCAL = re.compile(r"(?<![\w.])/(home|tmp|var|root|opt|run|etc|Users|private)/|kind-upgrade|127\.0\.0\.1|"
                   r"-----BEGIN |eyJ[A-Za-z0-9_-]{8,}\.")


IMAGES_MAX = 200

# ---- what no text may carry ----

# a name that speaks of a password, a key, a token or a certificate, wherever the word stands in it
SENSITIVE = (r"passw|passphrase|pass(?![a-z])|pwd|token|secret|credential|key|cert|crt(?![a-z])|pem(?![a-z])|auth|"
             r"cookie")
SENSITIVE_WORD = re.compile(SENSITIVE, re.I)
_PART = r"[\w.\[\]/-]"
QUOTED = r'\\"(?:(?!\\").)*\\"|"(?:[^"\\]|\\.)*"|\'[^\']*\'|[^\s,;}\]]+'
A_NAME = r'\bname\\?"?\s*[:=]\s*\\?"?[\w.\[\]-]*(?:%s)[\w.\[\]-]*\\?"?' % SENSITIVE
# a `value` beside a `name` that says it is a secret, after it or before it
VALUE_AFTER = re.compile(r'(%s[^{}]{0,120}?\bvalue\\?"?\s*[:=]\s*)(%s)' % (A_NAME, QUOTED), re.I)
VALUE_BEFORE = re.compile(r'(\bvalue\\?"?\s*[:=]\s*)(%s)(?=[^{}]{0,120}?%s)' % (QUOTED, A_NAME), re.I)
USERINFO = re.compile(r'\b([A-Za-z][A-Za-z0-9+.-]*://)[^\s"\']*@')
BARE_USERINFO = re.compile(r'(?<![\w.%+/:-])[\w.%+-]*:(?!sha256)[^\s"\'@/]+@(?!sha256:)')
HEADER = re.compile(r'\b((?:proxy-)?authorization\b\\?["\']?\s*[:=]\s*|bearer\s+|basic\s+(?=[A-Za-z0-9+/=]{8}))'
                    r'(?=\S)(?!\(value\)).*', re.I)
FLAG = re.compile(r"(?<![\w-])(--?[\w-]*(?:%s)[\w-]*\s+)(?=[^\s-])(?!\(value\))\S+" % SENSITIVE, re.I)
# name = value, name: value, "name":"value"; a value without quotes takes the rest of the line with it
ASSIGNED = re.compile(r'(?<!%s)(%s*(?:%s)%s*(?:\\?["\'])?\s*(?::=|=>|[:=])\s*)(?=\S)'
                      r'(?!\(value\)|(?:Invalid|Unsupported|Duplicate) value: |Required value)'
                      r'(?:\\"(?:(?!\\").)*\\"|"(?:[^"\\]|\\.)*"|\'[^\']*\'|.+)' % (_PART, _PART, SENSITIVE, _PART),
                      re.I)


def token_like(word):
    return len(word) >= 32 and bool(re.search(r"[A-Z]", word) and re.search(r"[a-z]", word) and
                                    re.search(r"[0-9]", word)) and not re.search(r"[.\s]", word)


def said_value(message):
    """The values the server quotes back: kept when short and of a field that holds no secret. Anything longer or of
    another shape (a whole object, a list) goes, with all that follows it."""
    about_secret, done = bool(re.search(r"\bSecret\b", message)), 0
    for found in re.compile(r"(Invalid|Unsupported|Duplicate) value: ").finditer(message):
        if found.start() < done:
            continue
        rest = message[found.end():]
        field = message[max(0, found.start() - 300):found.start()].rstrip(": ").rpartition(" ")[2]
        quoted = re.match(r'"(?:[^"\\]|\\.){0,64}"(?=[:;,\s\]]|\Z)|-?\d+\b|true\b|false\b', rest)
        if quoted and not about_secret and not SENSITIVE_WORD.search(field) and not token_like(quoted[0].strip('"')):
            done = found.end() + quoted.end()
            continue
        tail = re.search(r": (field is immutable|field is forbidden)\Z", rest)
        return message[:found.end()] + "(value)" + (tail[0] if tail else "")
    return message


def mask(message):
    """One line without what may be a secret's value."""
    message = USERINFO.sub(r"\1(value)@", message)
    message = BARE_USERINFO.sub("(value)@", message)
    message = re.sub(r"-----BEGIN .*", "(value)", message)
    message = re.sub(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_.-]+", "(value)", message)
    message = HEADER.sub(r"\1(value)", message)
    message = VALUE_AFTER.sub(r"\1(value)", message)
    message = VALUE_BEFORE.sub(r"\1(value)", message)
    message = said_value(message)
    message = FLAG.sub(r"\1(value)", message)
    message = ASSIGNED.sub(r"\1(value)", message)
    return re.sub(r"[A-Za-z0-9+/_=-]{32,}", lambda m: "(value)" if token_like(m.group(0)) else m.group(0), message)


def one_line(text):
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


# ---- the only messages ----

KIND_FORM = r"[A-Z][A-Za-z0-9]{0,62}"
NAME_FORM = r"[a-z0-9](?:[a-z0-9._:-]{0,251}[a-z0-9])?"
FIELD_FORM = (r"(?:spec|data|stringData|metadata|roleRef|provisioner|parameters|selector|type|value)"
              r"(?:\.[A-Za-z]{1,40}|\[\d{1,3}\])*")
_STS = (r"'(?:replicas|ordinals|template|updateStrategy|revisionHistoryLimit|persistentVolumeClaimRetentionPolicy|"
        r"minReadySeconds)'")
STORED_FORM = (r'status\.storedVersions\[\d{1,3}\]: Invalid value: "v[0-9a-z]{1,19}": '
               r"(?:missing from|must appear in) spec\.versions")
STS_FORM = (r"updates to statefulset spec for fields other than %s(?:(?:, (?:and )?| and )%s){0,10} are forbidden"
            % (_STS, _STS))
SENTENCE = "the server's words are of no known Kubernetes form"
REFUSAL_MESSAGE = re.compile(
    r'(?:CustomResourceDefinition "%(name)s" is invalid: %(stored)s|%(kind)s "%(name)s" is invalid: %(field)s: field is '
    r'immutable|StatefulSet "%(name)s" is invalid: spec: Forbidden: %(sts)s|the upgrade(?: of %(kind)s "%(name)s")? was '
    r"refused; %(sentence)s)\Z" % {"name": NAME_FORM, "stored": STORED_FORM, "kind": KIND_FORM, "field": FIELD_FORM,
                                   "sts": STS_FORM, "sentence": re.escape(SENTENCE)})
WAITED = re.compile(r"Error: UPGRADE FAILED: (context deadline exceeded|timed out waiting for the condition)\Z")


class Refused(Exception):
    pass


def need(holds, why):
    if not holds:
        raise Refused(why)


def members(value, names, where):
    need(isinstance(value, dict) and set(value) == set(names), "%s has other members than %s" % (where, sorted(names)))


def text(value, form, where, longest=600):
    need(isinstance(value, str) and len(value) <= longest and form.match(value), "%s has an unknown form" % where)


def line(value, where, longest):
    need(isinstance(value, str) and 0 < len(value) <= longest and value.isprintable(), "%s is not one bounded line" % where)


def listed(value, where, longest, shortest=0):
    need(isinstance(value, list) and shortest <= len(value) <= longest, "%s is not a bounded list" % where)


def check_end(end, where):
    members(end, ("version", "source", "digest"), where)
    text(end["version"], VERSION, where + ".version", 100)
    text(end["digest"], DIGEST, where + ".digest")
    source = end["source"]
    if isinstance(source, dict) and set(source) == {"chartRepository", "chartName", "chartVersion"}:
        text(source["chartRepository"], ADDRESS, where + ".source.chartRepository")
        text(source["chartName"], CHART, where + ".source.chartName")
        text(source["chartVersion"], VERSION, where + ".source.chartVersion", 100)
    else:
        need(isinstance(source, dict) and len(source) == 1 and set(source) <= {"manifestUrl", "chartArchive"},
             "%s.source has an unknown form" % where)
        text(next(iter(source.values())), ADDRESS, where + ".source")
    need(".invalid" not in json.dumps(source), "%s.source is no real address" % where)


def check_condition(record):
    when, result = record["appliesWhen"], record["result"]
    if when == {"when": "always"}:
        need(result != "version-not-served", "a version that is not served is shown only for a file that holds it")
        return
    if isinstance(when, dict) and when.get("when") == "file-holds":
        members(when, ("when", "holds"), "appliesWhen")
        need(result == "version-not-served", "file-holds belongs to version-not-served")
        listed(when["holds"], "appliesWhen.holds", OBJECTS_MAX, 1)
        for one in when["holds"]:
            members(one, ("apiVersion", "kind"), "appliesWhen.holds")
            text(one["apiVersion"], API_VERSION, "appliesWhen.holds.apiVersion")
            text(one["kind"], KIND, "appliesWhen.holds.kind")
        return
    members(when, ("when", "unless", "definitions"), "appliesWhen")
    need(when["when"] == "unless" and when["unless"] == "stored-versions-lack" and result == "apply-refused",
         "appliesWhen has an unknown form")
    listed(when["definitions"], "appliesWhen.definitions", OBJECTS_MAX, 1)
    for one in when["definitions"]:
        members(one, ("name", "version"), "appliesWhen.definitions")
        text(one["name"], NAME, "appliesWhen.definitions.name")
        text(one["version"], SERVED, "appliesWhen.definitions.version")


def check_claim(record):
    """What a record that is neither disputed nor withdrawn says."""
    text(record["stepScript"], HEX64, "stepScript")
    text(record["key"], HEX64, "key")
    need(record["pods"] in ("ran", "none", "unknown"), "pods is unknown")
    result, message = record["result"], record["message"]
    need(result in RESULTS, "unknown result")
    need(result != "install-ok" or record["pods"] == "ran", "accepted without pods seen to run")
    if message is None:
        need(result != "apply-refused", "a refusal without the server's words")
    else:
        need(result in ("apply-refused", "not-ready"), "%s carries no message" % result)
        line(message, "message", MESSAGE_MAX)
        need(mask(message) == message, "the message holds what the filter takes out")
        need((REFUSAL_MESSAGE if result == "apply-refused" else WAITED).match(message), "the message has no known form")
    listed(record["object"], "object", OBJECTS_MAX, 1 if result == "version-not-served" else 0)
    for one in record["object"]:
        members(one, ("kind", "name", "version"), "object")
        text(one["kind"], KIND, "object.kind")
        text(one["name"], NAME, "object.name")
        if one["version"] is not None:
            text(one["version"], SERVED, "object.version")
        need(result in ("apply-refused", "version-not-served") or result == "not-ready" and message is not None,
             "%s names no object" % result)
    need(type(record["objectListComplete"]) is bool, "objectListComplete is no boolean")
    check_condition(record)
    need(record["status"] == status_of(record["proof"]), "status does not follow from the runs")


def check(record):
    """The record, or Refused."""
    members(record, MEMBERS, "a record")
    need(record["schema"] == SCHEMA, "unknown schema")
    members(record["component"], ("project", "repo"), "component")
    text(record["component"]["project"], PROJECT, "component.project")
    text(record["component"]["repo"], REPO, "component.repo")
    check_end(record["from"], "from")
    check_end(record["to"], "to")
    text(record["kubernetes"], KUBERNETES, "kubernetes", 20)
    need(record["values"] == "default", "only a step with default values gives a record")
    need(record["objectsCreated"] == "no", "only a step without objects gives a record")
    applied = record["definitionsApplied"]
    if applied is not None:
        members(applied, ("when", "source", "files"), "definitionsApplied")
        need(applied["when"] in ("before", "after"), "definitionsApplied.when is unknown")
        text(applied["source"], ADDRESS, "definitionsApplied.source")
        listed(applied["files"], "definitionsApplied.files", 100)
        for one in applied["files"]:
            members(one, ("url", "sha256"), "definitionsApplied.files")
            text(one["url"], ADDRESS, "definitionsApplied.files.url")
            text(one["sha256"], DIGEST, "definitionsApplied.files.sha256")
    for name, longest in (("definitionsBy", 400), ("variant", 200)):
        if record[name] is not None:
            line(record[name], name, longest)
    if record["beforeUpgrade"] is not None:
        members(record["beforeUpgrade"], ("source",), "beforeUpgrade")
        text(record["beforeUpgrade"]["source"], ADDRESS, "beforeUpgrade.source")
    need(record["variant"] is None or record["beforeUpgrade"] is not None, "a variant without its documented step")
    need(record["action"] is None, "an action is not written by this program")
    listed(record["proof"], "proof", PROOF_MAX, 1)
    runs = set()
    for one in record["proof"]:
        members(one, ("machine", "machineId", "pinnedCommit", "cluster", "started", "finished", "runLog", "verdictLog",
                      "images"), "proof")
        need(one["machine"] in MACHINES, "proof.machine is not a known label")
        text(one["machineId"], HEX64, "proof.machineId")
        images = one["images"]
        if images is not None:
            listed(images, "proof.images", IMAGES_MAX, 1)
            for image in images:
                text(image, DIGEST, "proof.images")
            need(images == sorted(set(images)), "proof.images are out of order")
        text(one["pinnedCommit"], COMMIT, "proof.pinnedCommit")
        need(one["cluster"] in ("shared", "alone", "unknown"), "proof.cluster is unknown")
        for name in ("started", "finished"):
            text(one[name], TIME, "proof." + name)
            try:
                datetime.datetime.strptime(one[name], "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                raise Refused("proof.%s is no time" % name)
        for name in ("runLog", "verdictLog"):  # no digest of a log that held what may be a secret
            if one[name] is not None:
                text(one[name], DIGEST, "proof." + name)
        need((one["runLog"] is None) == (one["verdictLog"] is None), "one digest of a run without the other")
        runs.add(run_of(one))
    need(len(runs) == len(record["proof"]), "a run is named twice")
    need(record["proof"] == sorted(record["proof"], key=proof_order), "the runs are out of order")
    need(record["seen"] == max(one["finished"] for one in record["proof"])[:10], "seen is not the latest run's date")
    if record["status"] in CLOSED:
        need(all(record[k] == v for k, v in NOTHING.items()), "a %s entry claims nothing" % record["status"])
    else:
        check_claim(record)
    for found in strings(record):
        need(not LOCAL.search(found), "a text names something of the machine that ran it")
    return record


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from strings(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings(v)


def run_of(proof):
    """What makes a run one run, whoever hands it over. Without a digest, only the machine and the times are left."""
    if proof["runLog"] is None:
        return proof["started"], proof["finished"], proof["machineId"]
    return proof["started"], proof["runLog"], proof["verdictLog"]


def proof_order(proof):
    return proof["finished"], proof["started"], proof["machine"], proof["machineId"], proof["runLog"] or ""


def status_of(proof):
    """Seen: two runs that differ in the machine's id, its label and the run log, and ran the same images. A run without
    a log digest or without image digests proves no second machine."""
    whole = [one for one in proof if one["runLog"] is not None and one["images"] is not None]
    for one in whole:
        for other in whole:
            if all(one[k] != other[k] for k in ("machine", "machineId", "runLog")) and one["images"] == other["images"]:
                return "seen"
    return "one-run"


def identity(record):
    return hashlib.sha256(json.dumps({k: record[k] for k in IDENTITY}, sort_keys=True).encode()).hexdigest()


def file_name(record):
    return "%s--%s--%s--%s.json" % (record["component"]["project"], record["from"]["version"],
                                    record["to"]["version"], identity(record)[:16])


def encode(record):
    data = (json.dumps(check(record), sort_keys=True, indent=1, ensure_ascii=True, allow_nan=False) + "\n").encode()
    need(len(data) <= FILE_MAX, "a record is too large")
    return data


def no_twice(pairs):
    found = dict(pairs)
    need(len(found) == len(pairs), "a member is there twice")
    return found


def decode(data):
    need(len(data) <= FILE_MAX, "a record is too large")
    try:
        record = json.loads(data.decode("utf-8"), object_pairs_hook=no_twice)
    except (ValueError, RecursionError):
        raise Refused("a record is not JSON")
    try:
        return check(record)
    except (TypeError, KeyError, AttributeError):
        raise Refused("a record has an unknown form")


def proofs_of(records):
    """Each run once; the latest of every machine stays when there are too many."""
    runs = {}
    for one in sorted((p for r in records for p in r["proof"]), key=proof_order):
        runs.setdefault(run_of(one), one)
    ordered = sorted(runs.values(), key=proof_order)
    kept = list({(one["machine"], one["machineId"]): one for one in ordered}.values())[-PROOF_MAX:]
    rest = [one for one in ordered if one not in kept]
    return sorted(kept + rest[len(rest) - min(len(rest), PROOF_MAX - len(kept)):], key=proof_order)


def closed(records, status):
    """The disputed or withdrawn entry of a pair and variant: it says which, and claims nothing."""
    proof = proofs_of(records)
    return dict(records[0], **NOTHING, proof=proof, seen=max(p["finished"] for p in proof)[:10], status=status)


def together(records):
    """One entry of several of one identity, or None when they say the same of two different tests."""
    need(len({identity(r) for r in records}) == 1, "records of different pairs are not put together")
    for status in CLOSED:
        if any(r["status"] == status for r in records):
            return closed(records, status)
    first = records[0]
    if any(r[k] != first[k] for r in records for k in SAID):
        return closed(records, "disputed")
    # other images really ran: not the same test, and nothing is shown of it
    if len({tuple(p["images"]) for r in records for p in r["proof"] if p["images"] is not None}) > 1:
        return closed(records, "disputed")
    if any(r[k] != first[k] for r in records for k in ("stepScript", "key")):
        return None
    proof = proofs_of(records)
    pods = {r["pods"] for r in records}
    return dict(first, proof=proof, seen=max(p["finished"] for p in proof)[:10], status=status_of(proof),
                pods=pods.pop() if len(pods) == 1 else "unknown")


def merge(records):
    """(the entries by identity, the identities left out). Claims of two versions of the step script are never put
    together: one of the sets is out of date. Disputed and withdrawn entries hold whatever the script."""
    need(len({r["stepScript"] for r in records if r["status"] not in CLOSED}) <= 1,
         "the records come from two versions of the step script")
    same = {}
    for record in records:
        same.setdefault(identity(record), []).append(record)
    made, left = [], []
    for ident in sorted(same):
        one = together(same[ident])
        if one is None:
            left.append(ident)
        else:
            made.append(one)
    return made, left


def read_set(directory):
    """Every record of a directory that holds nothing else."""
    try:
        found = sorted(Path(directory).iterdir())
        need(len(found) <= FILES_MAX, "too many files in %s" % directory)
        records = []
        for path in found:
            need(path.is_file() and not path.is_symlink() and path.suffix == ".json",
                 "%s holds something that is no record" % directory)
            need(path.stat().st_size <= FILE_MAX, "a record is too large")
            record = decode(path.read_bytes())
            need(path.name == file_name(record), "%s is not named after its record" % path.name)
            records.append(record)
    except OSError as e:
        raise Refused("%s cannot be read (%s)" % (directory, type(e).__name__))
    return records


def write_set(directory, records):
    """Into a directory that is new or empty, so that nothing stale stands beside what is written."""
    out = Path(directory)
    files = {file_name(r): encode(r) for r in records}
    need(len(files) == len(records), "two records have one name")
    out.mkdir(parents=True, exist_ok=True)
    need(not any(out.iterdir()), "%s is not empty" % directory)
    for name in sorted(files):
        (out / name).write_bytes(files[name])
