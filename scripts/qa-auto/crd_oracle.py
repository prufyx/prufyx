#!/usr/bin/env python3
"""CRD oracle: served CRD GVKs at real upstream tags vs `prufyx scan`.

usage: crd_oracle.py --out cases.json [--projects a,b | --all] [--jobs N]
Targets come from $QA_SRC/cli/internal/extract/crdversions/target-*.json,
pairs from $QA_COV (coverage report, every pair forced to A) or, when a project
is not in it, from consecutive minor lines found in the tags.
WRONGPASS: a served GVK is gone at TO and the scan exits 0 / says PASS.
MISMATCH: any other disagreement (missed finding, false finding, CRD family not PASS).
"""
import argparse, glob, hashlib, json, os, re, shutil, subprocess, sys, time
from concurrent.futures import ThreadPoolExecutor
from qalib import *
import qa_scope
import qa_batch_scope
import target_json

TD = os.path.join(SRC, "cli/internal/extract/crdversions")
COV = ENV("QA_COV", "")
# PR/gate mode (QA_BASE set): clones of head-named repos go to the per-run scratch, never into the persistent cache,
# so an attacker repo named by a head cannot become the CRD truth of later runs.
GATE = bool(ENV("QA_BASE", ""))
GITROOT = os.path.join(TMP, "git") if GATE else os.path.join(CACHE, "git")
NAME = re.compile(r"[A-Za-z0-9_][\w.-]*", re.A)


def _safe_path(x):
    return (isinstance(x, str) and 0 < len(x) <= 300 and re.fullmatch(r"[A-Za-z0-9_][\w./-]*", x, re.A) is not None
            and ".." not in x.split("/") and not x.startswith("/"))


def validate_target(tj):
    """Fail closed on any target value that could steer git or a regex engine; returns (repo, error)."""
    try:
        repo = str(tj["repo"])
        repo = repo[len("github.com/"):] if repo.startswith("github.com/") else repo
        o, _, n = repo.partition("/")
        if not (NAME.fullmatch(o) and NAME.fullmatch(n)):
            return "", f"repo {repo[:80]!r} is not owner/name"
        if "releaseScheme" in tj:
            # extractor: releaseScheme and tagPrefixes are mutually exclusive; the only scheme is calver-edge
            if tj.get("tagPrefixes") is not None:
                return "", "releaseScheme and tagPrefixes are mutually exclusive"
            if tj["releaseScheme"] not in RELEASE_SCHEMES:
                return "", "releaseScheme invalid"
        else:
            prefs = tj["tagPrefixes"]
            if not isinstance(prefs, list) or not 0 < len(prefs) <= 2 or len(set(prefs)) != len(prefs) \
                    or not all(isinstance(x, str) and re.fullmatch(r"[\w./-]*", x, re.A) and not x.startswith("-") for x in prefs):
                return "", "tagPrefixes invalid"
        for p in tj["paths"]:
            if not _safe_path(p.get("path")):
                return "", f"path {str(p.get('path'))[:80]!r} invalid"
            if type(p.get("optional", False)) is not bool:
                return "", "optional must be a boolean"
            if p.get("directory"):
                m = p["match"]
                if not isinstance(m, str) or len(m) > 200 or "(" in m or "\\" in m and re.search(r"\\[1-9]", m) or re.search(r"[+*}]\?*[+*{]", m) or len(re.findall(r"[*+]|\{\d*,\d*\}", m)) > 2:
                    return "", "match invalid (length, any group, backreference or stacked quantifier or more than 2 unbounded quantifiers)"
                re.compile(m)
        if tj.get("remote") is not None:
            bad = validate_remote(tj["remote"], repo)
            if bad:
                return "", bad
        return repo, ""
    except Exception as e:
        return "", f"target invalid: {type(e).__name__}"


REF_RE = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z][0-9A-Za-z.-]*)?", re.A)
RESOURCE_FILE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml", re.A)
KUSTOMIZATION_API = "kustomize.config.k8s.io/v1beta1"
MAX_KUSTOMIZATION_RESOURCES = 512  # extractor MaxCRDsPerTag
MAX_KUSTOMIZATION_BYTES = 1 << 20
MAX_DEFINITION_BYTES = 8 << 20  # the extractor's crdversions.MaxFileBytes


def validate_remote(rm, own=None):
    """Fail closed on a remote block that could steer git; returns an error text or ''. Mirrors the extractor's
    remote(): fromLine is major.minor, the repo is github.com/<owner>/<name> and is another repository than the target's
    own (own, owner/name, when known)."""
    try:
        if not isinstance(rm["repo"], str) or not rm["repo"].startswith("github.com/") or rm["repo"] != rm["repo"].lower():
            return "remote repo is not github.com/owner/name"
        o, _, n = rm["repo"].removeprefix("github.com/").partition("/")
        if not (NAME.fullmatch(o) and NAME.fullmatch(n)):
            return "remote repo is not owner/name"
        if own is not None and f"{o}/{n}".lower() == str(own).removeprefix("github.com/").lower():
            return "remote repo is the target's own repository"
        if not isinstance(rm["fromLine"], str) or re.fullmatch(r"(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,3})", rm["fromLine"], re.A) is None:
            return "remote fromLine is not major.minor"
        if not _safe_path(rm["directory"]) or not _safe_path(rm["kustomization"]):
            return "remote directory or kustomization path invalid"
        pins = rm["pins"]
        if not isinstance(pins, list) or not pins:
            return "remote pins missing"
        tags = set()
        for pin in pins:
            if set(pin) != {"tag", "commit"} or not isinstance(pin["tag"], str) or REF_RE.fullmatch(pin["tag"]) is None \
                    or not isinstance(pin["commit"], str) or re.fullmatch(r"[0-9a-f]{40}", pin["commit"], re.A) is None:
                return "remote pin invalid"
            if pin["tag"] in tags:
                return "remote pin tag repeated"
            tags.add(pin["tag"])
        return ""
    except Exception as e:
        return f"remote invalid: {type(e).__name__}"


# A target's `maxBefore` (the first release its listed paths no longer describe) is honoured only for the exact project,
# repository and value reviewed here. This record is the oracle's own, never read from the checkout under test.
CEILINGS = {"kbind": ("kbind-dev/kbind", "2.0.0")}
CEILING_RE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.0", re.A)
MINOR_RE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})", re.A)
RELEASE_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})", re.A)


def reviewed_ceiling(proj, repo, tj):
    """(major, minor) of the reviewed ceiling, or None for a target without maxBefore (checked in full). Any other spelling,
    project, repository, value or type raises: a ceiling is never silently ignored or obeyed."""
    refused = "ceiling not reviewed by the oracle"
    if any(k != "maxBefore" and k.casefold() == "maxbefore" for k in tj):
        raise ValueError(refused + ": maxBefore is spelled differently")
    if "maxBefore" not in tj:
        return None
    value = tj["maxBefore"]
    if not isinstance(value, str) or CEILINGS.get(proj) != (repo, value):
        raise ValueError(f"{refused}: {proj} {repo} maxBefore={repr(value)[:40]}")
    m = CEILING_RE.fullmatch(value)
    floor = tj.get("minFrom")
    floor = MINOR_RE.fullmatch(floor) if isinstance(floor, str) else None
    if not m or not floor or (int(m[1]), int(m[2])) <= (int(floor[1]), int(floor[2])):
        raise ValueError(refused + ": maxBefore must be X.Y.0 above minFrom")
    return int(m[1]), int(m[2])


def below_ceiling(version, ceiling):
    """True only for an exact X.Y.Z version of a line below the ceiling; anything unparsable is False."""
    m = RELEASE_RE.fullmatch(version) if isinstance(version, str) else None
    return bool(m) and (int(m[1]), int(m[2])) < ceiling


def ceiling_probes(lines, ceiling):
    """(source tag, [(fromTag, toTag)]): the newest release below the ceiling, and the pairs asked with its documents.
    lines maps (major, minor) to its release tags in version order. No release below the ceiling raises."""
    older = [line for line in lines if line < ceiling]
    if not older:
        raise ValueError("ceiling probes: no release below the ceiling")
    source = lines[max(older)][-1]
    above = sorted(line for line in lines if line >= ceiling)
    pairs = [(source, tag) for line in above for tag in (lines[line][0], lines[line][-1])]
    pairs += [(lines[line][0], lines[line][-1]) for line in above]
    pairs += [(lines[a][-1], lines[b][0]) for a, b in zip(above, above[1:])]
    return source, list(dict.fromkeys(p for p in pairs if p[0] != p[1]))


# Knowledge files of the checkout under test that can hold a rule, with their known top-level members. Only the first can
# hold line reviews; the second (the community check pack) refuses that member.
KNOWLEDGE_PACKS = (
    ("cli/internal/cncfcheck/data/rules.json", frozenset(
        {"schema", "revision", "policyId", "policyDigest", "landscapeFileDigest", "registryDigest", "entries",
         "lineAttestations", "pathPolicies", "distributions", "servedAPIs"})),
    ("cli/internal/projectcheck/data/rules.json", frozenset({"schema", "revision", "policyId", "policyDigest", "entries"})),
)
# The members of a rule that names one exact pair. range, crossing, intermediate or any new member can reach further.
EXACT_RULE_MEMBERS = frozenset({"id", "operator", "subject", "condition", "setCondition", "appliesWhen", "reasonCode",
                                "nextAction", "evidence"})


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (dict, list)):
        for item in value.values() if isinstance(value, dict) else value:
            yield from _strings(item)


def _typed(value, kind):
    if not isinstance(value, kind):
        raise TypeError("unexpected shape")
    return value


def pack_reaching(pack, members, project, component, ceiling):
    """Rules and line reviews of the project's custom-resource version family that are not wholly below the ceiling.
    Any unexpected shape raises."""
    if not set(_typed(pack, dict)) <= members:
        raise ValueError("unknown pack member")
    found = []
    entries = _typed(pack["entries"], list)
    if not entries:
        raise ValueError("no entries")
    for entry in entries:
        rule = _typed(_typed(entry, dict)["rule"], dict)
        subject = _typed(rule["subject"], dict)
        owner, named = _typed(entry["project"], str), _typed(subject["component"], str)
        if owner != project and named != component:
            continue
        if not any(x.endswith(".custom_resource_versions_set") for x in _strings(rule)):
            continue
        if not (set(rule) <= EXACT_RULE_MEMBERS and set(subject) == {"component", "from", "to"}
                and below_ceiling(subject["from"], ceiling) and below_ceiling(subject["to"], ceiling)):
            found.append(f"rule {str(rule.get('id'))[:120]} does not name an exact pair below the ceiling")
    if "lineAttestations" in pack:
        for review in _typed(pack["lineAttestations"], list):
            named = _typed(_typed(review, dict)["component"], str)
            line, family = _typed(review["line"], str), _typed(review["factFamily"], str)
            if named != component or family != FAMILY:
                continue
            m = MINOR_RE.fullmatch(line)
            if not m or (int(m[1]), int(m[2])) >= ceiling:
                found.append(f"line review of {line[:20]} reaches the ceiling")
    return found


def unique_folded_object(pairs):
    """The product's JSON decoder matches member names without case: two keys equal under casefold() are refused."""
    if len({key.casefold() for key, _ in pairs}) != len(pairs):
        raise ValueError("duplicate or case-variant JSON member")
    return dict(pairs)


def ceiling_static(project, repo, ceiling):
    """The complete part of the ceiling check: reasons why the knowledge of the checkout under test claims something about
    a release at or above the ceiling, or cannot be shown not to. Empty only when every pack was read and is clean."""
    reasons = []
    for path, members in KNOWLEDGE_PACKS:
        try:
            with open(os.path.join(SRC, path), encoding="utf-8") as handle:
                pack = json.load(handle, object_pairs_hook=unique_folded_object)
            reasons += [f"{path}: {x}" for x in pack_reaching(pack, members, project, "pkg:github/" + repo, ceiling)]
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as error:
            reasons.append(f"{path}: unreadable or unexpected shape ({type(error).__name__})")
    return reasons


def _objects(value):
    return [x for x in value if isinstance(x, dict)] if isinstance(value, list) else []


def probe_claims(code, report):
    """(pass claimed, block claimed), read from whatever parts of the answer are readable."""
    report = report if isinstance(report, dict) else {}
    summary = report.get("summary") if isinstance(report.get("summary"), dict) else {}
    paths = _objects(report.get("paths"))
    hops = [h for p in paths for h in _objects(p.get("hops"))]
    families = [str(f.get("status")) for h in hops for f in _objects(h.get("families"))]
    jumps = [p["jump"] for p in paths if isinstance(p.get("jump"), dict)]
    jumps = [str(j.get("status")) for j in jumps] + [str(h.get("status")) for j in jumps for h in _objects(j.get("hops"))]
    # a rule or line review applied to a resource, or a jump asking for attention, is a claim about an unread release
    applied = any(r.get("status") == "EVALUATED" or "verdict" in r for r in _objects(report.get("customResources")))

    def nonzero(key):
        return isinstance(summary.get(key), (int, float)) and summary[key] != 0

    passed = bool(is_pass(code, report) or nonzero("passes") or report.get("passes")
                  or any("PASS" in x for x in families + jumps))
    blocked = bool(code == 10 or "BLOCK" in str(report.get("verdict")) or report.get("findings") or nonzero("blockers")
                   or any(str(h.get("status")) in ("COVERED", "BLOCKED") for h in hops)
                   or any("BLOCK" in x for x in families + jumps) or applied or any("ATTENTION" in x for x in jumps))
    return passed, blocked


def probe_complete(report, requested):
    return (isinstance(report, dict) and isinstance(report.get("summary"), dict)
            and complete_scan_scope(report, requested))


def probe_refusal(code, report, component, requested):
    """None only for the one accepted answer to a probe (UNKNOWN, nothing claimed, the component not covered); else a short
    code naming the first failing clause. A missing or wrongly typed member is never accepted."""
    if code != 11:
        return "EXIT"
    if not isinstance(report, dict):
        return "UNREADABLE"
    if report.get("verdict") != "UNKNOWN":
        return "VERDICT"
    if not probe_complete(report, requested):
        return "INCOMPLETE"
    if not isinstance(report.get("findings"), list) or report["findings"]:
        return "FINDINGS"
    if any(type(report["summary"].get(k)) is not int or report["summary"][k] != 0 for k in ("passes", "blockers")):
        return "COUNTS"
    if not isinstance(report.get("passes"), list) or report["passes"]:
        return "PASSES"
    paths = report.get("paths")
    if not isinstance(paths, list) or not all(isinstance(p, dict) and isinstance(p.get("component"), str) for p in paths):
        return "PATHS"
    mine = [p for p in paths if p["component"] == component]
    if not mine:
        return "NO_PATH"
    for path in mine:
        if not isinstance(path.get("hops"), list):
            return "HOPS"
        for hop in path["hops"]:
            # NO_DATA is the one hop status that is not covered, blocked or partial
            if not isinstance(hop, dict) or hop.get("status") != "NO_DATA" or hop.get("families", []) != [] or "attestation" in hop:
                return "HOP"
        if "jump" in path:
            jump = path["jump"]
            if (not isinstance(jump, dict) or jump.get("status") != "UNKNOWN" or jump.get("decidedBy") != []
                    or not isinstance(jump.get("hops"), list)
                    or not all(isinstance(h, dict) and h.get("status") == "UNDECIDED" for h in jump["hops"])):
                return "JUMP"
    resources = report.get("customResources")
    if not isinstance(resources, list) or not all(
            isinstance(r, dict) and r.get("status") == "NOT_EVALUATED" and "verdict" not in r for r in resources):
        return "RESOURCES"
    gaps = report.get("gaps")
    if not isinstance(gaps, list) or not all(isinstance(g, dict) for g in gaps):
        return "GAPS"
    if not any(g.get("component") == component and g.get("reason") == "COMPONENT_NOT_COVERED" for g in gaps):
        return "NO_GAP"
    return None


def probe_verdict(code, report, component, requested):
    """(wrongpass, mismatch, error, clause) of one probe. Any pass claim is a wrong PASS even when the rest is unreadable;
    a block claim is a mismatch; every other answer that is not the accepted one is an error."""
    passed, blocked = probe_claims(code, report)
    incomplete = not probe_complete(report, requested)
    if passed:
        return True, False, incomplete, "PASS_CLAIM"
    if blocked:
        return False, True, incomplete, "BLOCK_CLAIM"
    clause = probe_refusal(code, report, component, requested)
    return False, False, clause is not None, clause or "OK"


def load_target(proj):
    """Strictly load the checked-out target before repository access."""
    return read_target(proj)[1]


def read_target(proj):
    """(bytes, target) of the checked-out target from one read, so a binding is compared with what was parsed."""
    try:
        with open(f"{TD}/target-{proj}.json", "rb") as target_file:
            raw = target_file.read(target_json.MAX_BYTES + 1)
    except OSError:
        raise ValueError("target rejected: target file unreadable") from None
    try:
        return raw, target_json.load(raw)["target"]
    except ValueError as error:
        raise ValueError(f"target rejected: {error}") from None


def require_project_origin(gd, repo):
    """Require the exact target origin without discovering an enclosing repository."""
    r = sh("git", "--git-dir", gd, "remote", "get-url", "origin")
    if r.returncode or r.stdout.strip() != f"https://github.com/{repo}.git":
        raise ValueError("project clone belongs to a different repository")


def projects_all():
    return sorted(re.sub(r"^target-|\.json$", "", os.path.basename(p)) for p in glob.glob(TD + "/target-*.json"))


class MatchTimeout(Exception):
    pass


_MATCH_CODE = ("import json,re,sys\nd=json.load(sys.stdin)\nr=re.compile(d['m'])\n"
               "print(json.dumps([f for f in d['f'] if len(f.split('/')[-1])<=255 and r.search(f.split('/')[-1])]))")
MATCH_TIMEOUT = float(ENV("QA_MATCH_TIMEOUT", "5"))


def match_names(pattern, files):
    """The target's `match` regex is head-supplied: apply it in a child process under a hard wall-clock bound."""
    try:
        r = subprocess.run([sys.executable, "-I", "-c", _MATCH_CODE], input=json.dumps({"m": pattern, "f": files}),
                           capture_output=True, text=True, timeout=MATCH_TIMEOUT)
        if r.returncode:
            raise ValueError("matcher child failed")
        return json.loads(r.stdout)
    except subprocess.TimeoutExpired:
        raise MatchTimeout(pattern[:80])
    except Exception as e:
        raise MatchTimeout(f"match failed: {type(e).__name__}")


def checked(*args):
    r = sh(*args)
    if r.returncode:
        raise ValueError("command failed: " + " ".join(args[:4]))
    return r.stdout


def path_absent(gd, tag, path):
    """True only when git answers successfully and the path is not in the tree (a git failure raises)."""
    return not checked("git", "-C", gd, "ls-tree", "--name-only", "--end-of-options", tag, path).strip()


def remote_applies(tj, tagname):
    """Mirror of the extractor's Remote.appliesTo: releases from `fromLine` on read their CRDs from another repository."""
    rm = tj.get("remote")
    if not rm:
        return False
    try:
        floor = tuple(int(x) for x in str(rm["fromLine"]).split("."))
        if len(floor) != 2:
            raise ValueError
    except Exception:
        raise ValueError("remote fromLine invalid")
    m = re.search(r"(\d+)\.(\d+)", tagname or "")
    if not m:  # cannot place the release on a line: never assume it is served locally
        raise ValueError("remote-served target: release line of %r unknown" % (tagname,))
    return (int(m.group(1)), int(m.group(2))) >= floor


def kustomization_resources(name, body):
    """Strict reading of a kustomization, mirroring the extractor's kustomizationResources: one document of exactly the
    keys apiVersion, kind and resources (kustomize v1beta1 Kustomization), resources a non-empty list of plain strings.
    The reader is deliberately narrower than YAML (block style, whole-line comments, plain or simply quoted scalars);
    anything else is refused, never guessed."""
    if len(body) > MAX_KUSTOMIZATION_BYTES or "{{" in body or "\t" in body or "\r" in body:
        raise ValueError(f"{name} is not a plain strictly readable kustomization")

    def scalar(v):
        v = v.strip()
        q = re.fullmatch(r"(['\"])([^'\"\\#]*)\1(?:\s+#.*)?", v)
        if q:
            v = q.group(2)
        else:
            v = re.split(r"\s+#", v, maxsplit=1)[0].strip()  # a trailing comment needs leading whitespace
            if not v or v[0] in "&*!|>{[%@`'\"#-?:," or "#" in v or ": " in v or v.endswith(":"):
                raise ValueError(f"{name} has a scalar this reader does not model")
        if not v:
            raise ValueError(f"{name} has an empty scalar")
        return v

    doc, res, in_res, started, item_indent = {}, None, False, False, None
    for raw in body.split("\n"):
        line = raw.rstrip(" ")
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line == "---" and not started and not doc:
            started = True
            continue
        m = re.fullmatch(r"( *)- (.+)", line)
        if m and in_res:
            if item_indent is None:  # every item of a list sits at the first item's indent (the key is at column 0)
                item_indent = len(m.group(1))
            elif len(m.group(1)) != item_indent:
                raise ValueError(f"{name} resources items are not at one indent")
            res.append(scalar(m.group(2)))
            continue
        m = re.fullmatch(r"([A-Za-z]+):(?: (.*))?", line)
        if not m or m.group(1) in doc:
            raise ValueError(f"{name} is not one plain document of apiVersion, kind and resources")
        key, val = m.group(1), m.group(2)
        if key not in ("apiVersion", "kind", "resources"):
            raise ValueError(f"{name} has the key {key!r}: only apiVersion, kind and resources are modelled")
        in_res = key == "resources"
        if in_res:
            if val is not None and val.strip():
                raise ValueError(f"{name} resources is not a block list")
            res, item_indent = [], None
            doc[key] = res
        else:
            if val is None:
                raise ValueError(f"{name} has an empty {key}")
            doc[key] = scalar(val)
    if doc.get("apiVersion") != KUSTOMIZATION_API or doc.get("kind") != "Kustomization":
        raise ValueError(f"{name} is not a {KUSTOMIZATION_API} Kustomization")
    items = doc.get("resources")
    if not items or len(items) > MAX_KUSTOMIZATION_RESOURCES:
        raise ValueError(f"{name} has no resources list of a supported size")
    return items


def remote_ref(rm, name, body):
    """The tag named by the release's one remote resource https://github.com/<repo>/<directory>?ref=<tag>."""
    items = kustomization_resources(name, body)
    if len(items) != 1:
        raise ValueError(f"{name} lists {len(items)} resources: exactly one remote resource is modelled")
    want = str(rm["repo"]).removeprefix("github.com/") + "/" + rm["directory"]
    m = re.fullmatch(r"https://github\.com/([^?#%\s]+)\?ref=([^?#%\s&=]+)", items[0], re.A)
    if not m or m.group(1) != want or REF_RE.fullmatch(m.group(2)) is None:
        raise ValueError(f"{name} names a resource other than https://github.com/{want}?ref=<release tag>")
    return m.group(2)


def remote_text(tj, gd, tag, rgd):
    """Mirror of the extractor's readRemoteInventory: the release's kustomization at `tag` of the release clone gd names
    one tag of the remote repository; the target's pin for that tag, confirmed against the remote clone rgd, gives the
    commit whose directory kustomization lists the plain files that hold the definitions. Any doubt is an error."""
    rm = tj["remote"]
    bad = validate_remote(rm)
    if bad:
        raise ValueError(bad)
    if not rgd or not os.path.isdir(rgd):
        raise ValueError("remote clone unavailable")
    ref = remote_ref(rm, rm["kustomization"], checked("git", "-C", gd, "show", "--end-of-options", f"{tag}:{rm['kustomization']}"))
    pins = [p["commit"] for p in rm["pins"] if p["tag"] == ref]
    if not pins:
        raise ValueError(f"{rm['kustomization']} names the tag {ref} of {rm['repo']}, which the target does not pin to a commit")
    pinned = pins[0]
    actual = checked("git", "-C", rgd, "rev-parse", "--verify", "refs/tags/" + ref + "^{commit}").strip()
    if actual != pinned:
        raise ValueError(f"remote tag {ref} moved or differs from its pin")
    d = rm["directory"]
    names = kustomization_resources(d + "/kustomization.yaml", checked(
        "git", "-C", rgd, "show", "--end-of-options", f"{pinned}:{d}/kustomization.yaml"))
    if len(set(names)) != len(names) or any(RESOURCE_FILE_RE.fullmatch(n) is None or n == "kustomization.yaml" for n in names):
        raise ValueError(f"{d}/kustomization.yaml lists a resource other than distinct plain file names")
    tree = {}
    for ent in checked("git", "-C", rgd, "ls-tree", "-r", "-z", "--end-of-options", pinned, d + "/").split("\0"):
        if ent:
            meta, _, p = ent.partition("\t")
            tree[p] = meta.split()[0]
    txt = ""
    for n in sorted(names):
        mode = tree.get(d + "/" + n)
        if mode is None:
            raise ValueError(f"listed file {n} does not exist in {d} at the pinned commit")
        if mode not in ("100644", "100755"):
            raise ValueError(f"{n} is a symbolic link or not a regular file")
        body = checked("git", "-C", rgd, "show", "--end-of-options", f"{pinned}:{d}/{n}")
        txt += "\n---\n" + definition_blob(body)
    return txt


def definition_blob(body):
    if not body.strip():
        raise ValueError("requested blob was empty")
    if len(body.encode("utf-8", "surrogateescape")) > MAX_DEFINITION_BYTES:
        raise ValueError("requested blob is over the extractor's size bound")
    return body


def crd_text(tj, gd, tag, tagname=None, rgd=None):
    """Concatenated CRD YAML of one project at one tag (from the bare clone gd).
    Semantics mirror the extractor: an Optional path that is absent at the tag contributes nothing, a missing
    non-optional path is an error, a present directory without matching files is an error. A release that the
    target serves from a Remote repository is read through its pinned remote clone rgd (remote_text); no pin, a moved
    tag, a missing clone or any unmodelled shape is an explicit error, never empty."""
    if remote_applies(tj, tagname if tagname is not None else tag):
        return remote_text(tj, gd, tag, rgd)
    txt = ""
    for p in tj["paths"]:
        if p.get("optional") and path_absent(gd, tag, p["path"]):
            continue
        if p.get("directory"):
            fl = checked("git", "-C", gd, "ls-tree", "-r", "--name-only", "--end-of-options", tag, p["path"] + "/").splitlines()
            fl = match_names(p["match"], fl)
            if not fl:
                raise ValueError("no files matched requested directory")
        else:
            fl = [p["path"]]
        for f in fl:
            body = checked("git", "-C", gd, "show", "--end-of-options", f"{tag}:{f}")
            txt += "\n---\n" + definition_blob(body)
    return txt


RELEASE_SCHEMES = ("calver-edge",)  # extractor ReleaseSchemes
UNSUPPORTED_SCHEME_STATUS = "UNSUPPORTED_RELEASE_SCHEME"
# Oracle-owned: lives beside this file in the installed runtime, never in the head under test, so a data batch cannot extend it.
ALLOW_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_scheme_allow.json")


def release_scheme_allowed(proj, scheme):
    """True only when the allow-list names this project with exactly this scheme; an unreadable list allows nothing."""
    try:
        with open(ALLOW_FILE) as f:
            entry = json.load(f).get(proj)
    except (OSError, ValueError, AttributeError):
        return False
    return isinstance(entry, dict) and entry.get("releaseScheme") == scheme


def release_tag(prefs, tag, final=True):
    """(prefix, version) of a final release tag under any listed prefix, else None. The version is the tag without THAT
    tag's own prefix. (The extractor prefers the earlier-listed spelling when a version exists under both; the oracle
    does not choose: prepare() refuses such a version.) final=False also accepts a version with a suffix (proof tags)."""
    shape = r"\d+\.\d+\.\d+" if final else r"\d.*"
    hits = [(p, tag[len(p):]) for p in prefs if tag.startswith(p) and re.fullmatch(shape, tag[len(p):], re.S)]
    if len(hits) > 1:
        raise ValueError(f"tag {tag} matches more than one tag prefix")
    return hits[0] if hits else None


def tag_version(prefs, tag):
    hit = release_tag(prefs, tag, final=False)
    if hit is None:
        raise ValueError("tag does not match a target prefix")
    return hit[1]


PADDED_TAG = re.compile(r"([2-9]\d)\.(0[1-9])\.(0|[1-9]\d*)", re.A)


def tag_commit(gd, tag):
    out = checked("git", "-C", gd, "rev-parse", "--verify", "refs/tags/" + tag + "^{commit}").strip()
    if not re.fullmatch(r"[0-9a-f]{40}", out):
        raise ValueError("tag did not resolve to a commit")
    return out


def scan_version(gd, pref, version):
    """Version string for `prufyx scan`. The extractor accepts one leading zero in the minor only for majors 20..99
    (v25.08.0 is v25.8.0); the scan argument parser rejects it. Substitute the canonical form only when git proves the
    canonical tag exists on the same commit as the padded tag. Anything else is passed through unchanged and fails closed."""
    m = PADDED_TAG.fullmatch(version)
    if not m or not gd:
        return version
    canon = f"{m[1]}.{int(m[2])}.{m[3]}"
    try:
        if tag_commit(gd, pref + version) == tag_commit(gd, pref + canon):
            return canon
    except ValueError:
        pass
    return version


def lines_from(lines, min_from):
    """Release lines at or above the target's minFrom ("0.36"); the target declares nothing older is served from its path."""
    if not min_from:
        return lines
    floor = tuple(int(x) for x in str(min_from).split("."))
    return [l for l in lines if l >= floor]


def adjacent_pairs(lines, min_from, project):
    retained = lines_from(lines, min_from)
    dropped = max(0, len(lines) - 1) - max(0, len(retained) - 1)
    if min_from:
        print(f"crd {project}: minFrom={min_from} dropped_pairs={dropped}", flush=True)
    return [{"from": ".".join(map(str, a)), "to": ".".join(map(str, b))}
            for a, b in zip(retained, retained[1:])]


def check_served_floor(min_from, line, served):
    """Reject a floor above a line whose target CRDs were actually read as served."""
    if min_from and served and tuple(map(int, min_from.split("."))) > line:
        raise ValueError(f"minFrom {min_from} exceeds observed served line {line[0]}.{line[1]}")


def crd_rows(tj, gd, tag, tagname=None, rgd=None):
    text = crd_text(tj, gd, tag, tagname, rgd)
    result = sh(CRDGVK, inp=text)
    if result.returncode:
        raise ValueError("CRD YAML helper failed")
    rows = json.loads(result.stdout)
    if not isinstance(rows, list):
        raise ValueError("helper output must be a list")
    for row in rows:
        if (not isinstance(row, dict) or
                any(not isinstance(row.get(key), str) or not row[key].strip() for key in ("G", "V", "K")) or
                any(type(row.get(key)) is not bool for key in ("Served", "Store"))):
            raise ValueError("helper output contains an invalid GVK row")
    if len({(row["G"], row["V"], row["K"]) for row in rows}) != len(rows):
        raise ValueError("helper output repeats a group/version/kind row")
    if not rows and "CustomResourceDefinition" in text:
        raise ValueError("helper omitted every CRD version")
    return rows


def served_set(tj, gd, tag, tagname=None, rgd=None):
    return {(row["G"], row["V"], row["K"]) for row in crd_rows(tj, gd, tag, tagname, rgd) if row["Served"]}


def defined_kinds(tj, gd, tag, tagname=None, rgd=None):
    """(group, kind) of every CRD defined at the tag, served or not."""
    return {(row["G"], row["K"]) for row in crd_rows(tj, gd, tag, tagname, rgd)}


def classify_whole(tj, gd, tag, removed, cache, tagname=None, rgd=None):
    """Whole-CRD part of `removed`, or [] on any failed, empty or otherwise doubtful read of the later tag (fail closed)."""
    if not removed:
        return []
    try:
        if tag not in cache:
            cache[tag] = defined_kinds(tj, gd, tag, tagname, rgd)
        if not cache[tag]:
            return []  # nothing defined at the later tag: a silent partial read cannot prove an absence
        return whole_removed(removed, cache[tag])
    except Exception:
        return []


def whole_removed(removed, later_defined):
    """Removed GVKs whose (group, kind) CRD is absent from the later line (whole-CRD removal).
    A version served:false/removed inside a still-defined CRD is not in this set. Fail closed: no definition set means none."""
    if later_defined is None:
        return []
    return [x for x in removed if (x[0], x[2]) not in later_defined]


def run(proj, cov):
    try:
        return _run(proj, cov)
    except Exception as e:  # fail closed: an error case, never a skip
        return [case("crd", proj, error=True, why="oracle failed: %s" % e)]


FETCH_BACKOFF = (2, 5)  # pause before attempt 2 and 3 of the tag fetch
FETCH_RETRIES = {}  # project -> retries spent on its tag fetches (summed into the case detail and the summary)
TRANSIENT = re.compile(r"could not resolve host|timed out|operation timed out|connection (reset|refused|timed)|early eof|rpc failed|"
                       r"remote end hung up|the requested url returned error: 5|temporary failure|network is unreachable|"
                       r"unexpected disconnect|http/2 stream|gnutls|failed to connect", re.I)


def fetch_tags(proj, gd):
    """git fetch --tags with up to 3 attempts, only when the failure looks like a transient network error.
    Returns after success; after the last failure (or any other failure) returns the failed result: callers fail closed."""
    r = None
    for attempt in range(len(FETCH_BACKOFF) + 1):
        r = sh("git", "-C", gd, "fetch", "-q", "--tags", "--force")
        if not r.returncode:
            return r
        if attempt == len(FETCH_BACKOFF) or not TRANSIENT.search(str(r.stderr or "")):
            return r
        FETCH_RETRIES[proj] = FETCH_RETRIES.get(proj, 0) + 1
        time.sleep(FETCH_BACKOFF[attempt])
    return r


def prepare(proj, cov, plan):
    """Resolve the whole source inventory before any candidate scan is started."""
    plan["requested"].add("crd-project|" + proj)
    comp = next((x for x in cov if x["project"] == proj), None)
    if comp is not None:
        plan["requested"].update(f"crd-line|{proj}|{pair['from']}|{pair['to']}" for pair in comp["pairs"])
    if not re.fullmatch(r"[A-Za-z0-9_][\w.-]*", proj, re.A):
        raise ValueError("project name rejected")
    raw, tj = read_target(proj)
    if plan.get("binding") is not None:
        if json.dumps(plan["binding"]["target"]["spec"], sort_keys=True) != json.dumps(tj, sort_keys=True):
            raise ValueError("target rejected: binding differs from target file")
        # the frozen digest covers the bytes; a missing digest matches nothing
        if plan["binding"]["target"].get("digest") != "sha256:" + hashlib.sha256(raw).hexdigest():
            raise ValueError("target rejected: binding digest differs from target file bytes")
    repo, bad = validate_target(tj)
    if bad:
        raise ValueError("target rejected: " + bad)
    if "releaseScheme" in tj:
        # validated above: calver-edge, no tagPrefixes. Named, never a pass, never a finding, never a pair job.
        # Not on the oracle's allow-list is an ERR: a batch must not turn a checked pair into an unchecked one.
        if not release_scheme_allowed(proj, tj["releaseScheme"]):
            raise ValueError(f"releaseScheme {tj['releaseScheme']} of {proj} is not on the oracle allow-list; its pairs would go unchecked")
        plan["proj"] = proj
        plan["unsupported_scheme"] = dict(
            scheme=tj["releaseScheme"], reason="the oracle does not read calendar-line releases",
            evidence=f"target declares releaseScheme {tj['releaseScheme']}", next_test="add calver-edge support to the oracle")
        # project and line requests are accounted for by the named case; a requested proof is NOT (it stays unexecuted, fail closed)
        plan["metadata"].update(x for x in plan["requested"] if not x.startswith("crd-proof|"))
        return
    ceiling = reviewed_ceiling(proj, repo, tj)
    if ceiling:
        plan["ceiling_static"] = ceiling_static(proj, repo, ceiling)
    gd = f"{GITROOT}/{proj}.git"
    os.makedirs(os.path.dirname(gd), exist_ok=True)
    if not os.path.isdir(gd):
        r = sh("git", "clone", "-q", "--bare", "--filter=blob:none", "--", f"https://github.com/{repo}.git", gd)
        if r.returncode:
            shutil.rmtree(gd, ignore_errors=True)
            raise ValueError("clone failed")
    require_project_origin(gd, repo)  # a fresh clone too: a host URL rewrite changes where it came from
    r = fetch_tags(proj, gd)
    if r.returncode:
        raise ValueError("fetch tags failed" + (f" (after {FETCH_RETRIES[proj]} retries)" if FETCH_RETRIES.get(proj) else ""))
    rgd = None
    if tj.get("remote"):  # the remote-served releases read their definitions from this second clone
        rrepo = str(tj["remote"]["repo"]).removeprefix("github.com/")
        rurl = f"https://github.com/{rrepo}.git"
        rgd = f"{GITROOT}/remote--{rrepo.replace('/', '--')}.git"  # keyed by the declared remote repository, never the project
        if not os.path.isdir(rgd):
            r = sh("git", "clone", "-q", "--bare", "--filter=blob:none", "--", rurl, rgd)
            if r.returncode:
                shutil.rmtree(rgd, ignore_errors=True)
                raise ValueError("remote clone failed")
        if checked("git", "--git-dir", rgd, "remote", "get-url", "origin").strip() != rurl:
            raise ValueError("remote clone belongs to another repository")
        r = fetch_tags(proj, rgd)
        if r.returncode:
            raise ValueError("remote fetch tags failed" + (f" (after {FETCH_RETRIES[proj]} retries)" if FETCH_RETRIES.get(proj) else ""))
    pinned = {}
    for pair in plan.get("proof_pairs", {}).values():
        for side in ("from", "to"):
            tag, expected = pair[side + "Tag"], pair[side + "Commit"]
            if tag not in pinned:
                actual = checked("git", "-C", gd, "rev-parse", "--verify", "refs/tags/" + tag + "^{commit}").strip()
                if not re.fullmatch(r"[0-9a-f]{40}", actual):
                    raise ValueError("proof tag did not resolve to a commit")
                pinned[tag] = actual
            if pinned[tag] != expected:
                raise ValueError("proof tag moved or commit differs")
    prefs = tj["tagPrefixes"]
    tags = checked("git", "-C", gd, "tag", "-l").splitlines()
    lines = {}
    by_version = {}
    for t in tags:
        hit = release_tag(prefs, t)
        if hit:
            lines.setdefault(vkey(t)[:2], []).append(t)
            by_version.setdefault(hit[1], []).append(t)
    for version, spellings in sorted(by_version.items()):
        if len(spellings) > 1:  # fail closed: never choose one spelling
            raise ValueError(f"release {version} exists under more than one tag prefix: {', '.join(sorted(spellings))}")
    for l in lines:
        lines[l].sort(key=vkey)
    cache = {}

    def served(tag):
        if tag not in cache:
            ref = pinned.get(tag, tag)
            cache[tag] = served_set(tj, gd, ref, tag, rgd) if tj.get("remote") else served_set(tj, gd, ref)
            check_served_floor(tj.get("minFrom"), vkey(tag_version(prefs, tag))[:2], cache[tag])
        return cache[tag]

    if ceiling:
        source, probes = ceiling_probes(lines, ceiling)
        probes = [(f"crd-ceiling-probe|{proj}|{f}|{t}", f, t) for f, t in probes]
        plan["requested"].update(target for target, _, _ in probes)
        source_set = served(source)
        if not source_set:
            raise ValueError("ceiling probes: served set of the newest release below the ceiling is empty")
        plan["probes"] = [(target, f, t, source_set) for target, f, t in probes]
        unread = sorted(line for line in lines if line >= ceiling)
        plan["ceiling_unknown"] = dict(
            ceiling=tj["maxBefore"], lines=[f"{a}.{b}" for a, b in unread],
            releases=[tag for line in unread for tag in lines[line]],
            evidence="releases at or above the reviewed ceiling are not read: the listed paths no longer describe them",
            reason="no PASS claim at or above the ceiling",
            next_test="review the layout of the releases at and above the ceiling, then move or remove maxBefore")

    if comp is None:
        # only derived pairs are cut at the ceiling; coverage pairs and proof pairs are not
        pairs = adjacent_pairs(sorted(line for line in lines if not ceiling or line < ceiling), tj.get("minFrom"), proj)
        if tj.get("minFrom") and lines_from(sorted(lines), "") != lines_from(sorted(lines), tj.get("minFrom")):
            # target data has no independent earliest-served field: releases below minFrom were not observed
            plan["floor_unknown"] = dict(floor=tj["minFrom"], evidence="minFrom is declared, not independently observed below the floor",
                reason="earliest served line unverified for uninspected releases; no PASS claim below minFrom",
                next_test="add an independent earliest-served field to the target data or inspect the older releases")
    else:
        pairs = comp["pairs"]
    if not pairs:
        raise ValueError("no usable pairs")
    defined_cache = {}

    def whole(tag, removed):
        ref = pinned.get(tag, tag)
        result = classify_whole(tj, gd, ref, removed, defined_cache, tag, rgd) if tj.get("remote") else classify_whole(tj, gd, ref, removed, defined_cache)
        if defined_cache.get(ref):  # groups that still have a CRD at the later tag (only a non-empty, successful read)
            plan.setdefault("later_groups", {})[tag] = {g for g, _ in defined_cache[ref]}
        return result

    plan.update(proj=proj, prefs=prefs, gd=gd, catalog=tj.get("catalog", ""))
    known_pairs = []
    missing_line = False
    for pr in pairs:
        line_target = f"crd-line|{proj}|{pr['from']}|{pr['to']}"
        plan["requested"].add(line_target)
        l1 = tuple(int(x) for x in pr["from"].split("."))
        l2 = tuple(int(x) for x in pr["to"].split("."))
        if l1 not in lines or l2 not in lines:
            missing_line = True
            continue
        exact = [(f, t) for f in sorted({lines[l1][0], lines[l1][-1]}, key=vkey)
                 for t in sorted({lines[l2][0], lines[l2][-1]}, key=vkey)]
        plan["requested"].update(f"crd|{proj}|{f}|{t}" for f, t in exact)
        known_pairs.extend((line_target, f, t) for f, t in exact)
    if missing_line:
        raise ValueError("requested release line missing")
    # The envelope's exact pair may be neither the first nor last patch of a
    # release line. Keep it as its own immutable, mandatory execution.
    for target, pair in plan.get("proof_pairs", {}).items():
        f, t = pair["fromTag"], pair["toTag"]
        if release_tag(prefs, f, final=False) is None or release_tag(prefs, t, final=False) is None:
            raise ValueError("proof tags do not match target prefix")
        if ceiling and not (below_ceiling(tag_version(prefs, f), ceiling) and below_ceiling(tag_version(prefs, t), ceiling)):
            raise ValueError("proof pair reaches the ceiling")
        sf, st = served(f), served(t)
        if not sf:
            raise ValueError("required proof pair source served set empty")
        plan["jobs"].append((target, f, t, sf, sorted(sf - st), whole(t, sorted(sf - st))))
    for line_target, f, t in known_pairs:
        sf, st = served(f), served(t)
        target = f"crd|{proj}|{f}|{t}"
        if not sf:
            plan["excluded"].append(dict(target=target, evidence="complete served-set read: empty",
                reason="verified empty served source scope; no PASS claim",
                next_test="select a source release with served objects or review this empty-source boundary"))
        else:
            plan["jobs"].append((target, f, t, sf, sorted(sf - st), whole(t, sorted(sf - st))))
        plan["metadata"].add(line_target)
    plan["metadata"].add("crd-project|" + proj)


DESIGN_STATUS = "DESIGN_UNKNOWN_WHOLE_CRD_REMOVAL"


# Gap reason the scanner gives (observed, cilium 1.17.0 -> 1.18.0 with only a removed CRD) a pair whose only difference is a CRD the later anchor no longer defines: no rule exists, so the hop has no data.
DESIGN_GAP_REASONS = frozenset({"COMPONENT_NOT_COVERED"})

# Structural gaps the scanner adds to every hop that changes the major line (scanrun/jump.go): no rule scoped to that transition, and
# the release lines between the old and the next major are not listed. They are accepted only for a pair that changes the major line.
MAJOR_GAP_REASONS = frozenset({"MAJOR_HOP_NOT_COVERED", "LINES_NOT_LISTED"})
# Accepted additionally only in the whole-only UNKNOWN shape (no findings) of a major-line change: the later line has no attestation.
WHOLE_ONLY_GAP_REASONS = frozenset({"LINE_NOT_ATTESTED"})
MAJOR_LINE = re.compile(r"v?(0|[1-9][0-9]{0,5})\.", re.A)


def major_line_changes(frm, to):
    """True only when both versions parse and their major numbers differ; anything unparseable is False (the extra gaps stay refused)."""
    a, b = MAJOR_LINE.match(frm or ""), MAJOR_LINE.match(to or "")
    return bool(a and b and a[1] != b[1])


# The scanner also says how many manifests belong to a group no reviewed project owns (a CRD the later release no longer defines).
UNOWNED_GAP_REASON = "DOCUMENTS_NOT_EVALUATED"
UNOWNED_COUNT = re.compile(r"(\d{1,6}) manifest\(s\) use custom-resource groups that no reviewed project owns, so no custom-resource set is complete", re.A)

FAMILY = "crd.custom_resource_versions"


def listed_groups():
    """The reviewed custom-resource table as {group: None | set of kinds}: None when some project lists the group without
    kinds (it owns every kind), else the union of the kinds listed for it (an empty list owns nothing), as the scanner's
    Index.OwnerOf attributes. None (not a mapping) when the table cannot be read; then no unowned-document expectation is
    derived and the unowned-group gap stays refused."""
    try:
        with open(os.path.join(SRC, "cli/internal/customresources/table.json")) as handle:
            table = json.load(handle)
        listed = {}
        for p in table["projects"]:
            for g in p["groups"]:
                name, kinds = g["name"], g.get("kinds")
                if not isinstance(name, str) or not name or not (kinds is None or isinstance(kinds, list)
                                                                   and all(isinstance(k, str) and k for k in kinds)):
                    return None
                if name in listed and listed[name] is None or kinds is None:
                    listed[name] = None
                else:
                    listed[name] = listed.get(name, set()) | set(kinds)
        return listed or None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def owned(listed, doc):
    """The scanner's OwnerOf: a group listed without kinds owns every kind, one listed with kinds only those."""
    kinds = listed.get(doc[0], False)
    return kinds is None or (kinds is not False and doc[-1] in kinds)


def kubernetes_group(listed, group):
    """The scanner's KubernetesGroup: a dotless group or a *.k8s.io group without a reviewed (listed) ownership record is
    checked against the served API, never reported as an unattributed document."""
    return "." not in group or (group.endswith(".k8s.io") and group not in listed)


def unowned_served(served, removed, listed):
    """Served documents no reviewed project owns by (group, kind) and that are not Kubernetes groups: the scanner cannot
    attribute them, so it reports them as one unowned-group gap whatever the release pair is. Empty (nothing derived) when
    the inputs are unread, or when any expected removal is not owned, because a removal the scanner cannot see must never
    be excused by this count."""
    if served is None or listed is None:
        return set()
    if any(not owned(listed, x) for x in removed):
        return set()
    return {x for x in served if not owned(listed, x) and not kubernetes_group(listed, x[0])}


def unowned_served_count(served, listed):
    """Number of served documents no reviewed project owns and that are not Kubernetes groups (None when unread)."""
    if served is None or listed is None:
        return None
    return len([x for x in served if not owned(listed, x) and not kubernetes_group(listed, x[0])])


def vanished_unowned(served, removed, whole_set, later_groups, listed):
    """Served documents no reviewed project owns when each one is a whole-CRD removal of a group gone at the later release,
    for a pair whose other whole removals keep their group. Empty (nothing allowed) when any input is unread, when any
    unowned served document is something else, or when any expected removal that is not owned is outside that set."""
    if served is None or listed is None or later_groups is None:
        return set()
    docs = {x for x in served if not owned(listed, x) and not kubernetes_group(listed, x[0])}
    if any(x not in whole_set or x[0] in later_groups for x in docs):
        return set()
    if any(not owned(listed, x) and x not in docs for x in removed):
        return set()
    return docs


def unowned_gap_ok(gap, whole_docs):
    """The unowned-group gap is part of the design shape only when its count is exactly whole_docs, the number of documents
    the caller could explain (whole-CRD removals of vanished groups, and served documents of unlisted groups); any other
    count means an unexplained document. whole_docs 0 allows nothing."""
    m = UNOWNED_COUNT.fullmatch(gap.get("detail")) if isinstance(gap.get("detail"), str) else None
    return bool(m) and whole_docs > 0 and int(m.group(1)) == whole_docs


SEMVER = re.compile(r"v?(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})", re.A)
ANCHOR_STATUS = "ANCHOR_ONLY_UNKNOWN"


def anchor_only_rule_covers(project, frm, to, removed):
    """True only when the reviewed rule table holds, for this project, an exact-anchor removal rule (no range, subject exactly
    anchor_from -> to) whose members include every expected removal, the declared target equals the anchor target and the declared
    from-version is a different patch of the anchor's own line. Anything unreadable, ranged or different is False."""
    try:
        a, b = SEMVER.fullmatch(frm or ""), SEMVER.fullmatch(to or "")
        if not a or not b or not removed:
            return False
        with open(os.path.join(SRC, "cli/internal/cncfcheck/data/rules.json")) as handle:
            entries = json.load(handle)["entries"]
        want = {"/".join(x) for x in removed}
        covered = set()
        for e in entries:
            rule = e["rule"]
            if e.get("project") != project or rule.get("operator") != "forbid_set_member":
                continue
            members = (rule.get("setCondition") or {}).get("members")
            overlap = want & {m for m in members if isinstance(m, str)} if isinstance(members, list) else set()
            if not overlap:
                continue
            # any other rule that removes one of the same members must be a plain exact anchor of another from-version
            subject = rule.get("subject")
            if "range" in rule or not isinstance(subject, dict) or "range" in subject:
                return False
            anchor, target = SEMVER.fullmatch(subject.get("from") or ""), SEMVER.fullmatch(subject.get("to") or "")
            if not anchor or not target or anchor.groups() == a.groups():
                return False
            if target.groups() != b.groups() or anchor.groups()[:2] != a.groups()[:2]:
                continue
            covered |= overlap
        return covered == want
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


# Exact-anchor removal rules withdrawn because upstream does not allow the upgrade from the anchor's source release (the
# source floor). This record is the oracle's own and is never read from the checkout under test: being withdrawn there is
# not enough, and a rule that is not listed here keeps its expected finding. Each record is one exact rule; the citation is
# the pinned upstream text of the floor.
WITHDRAWN_STATUS = "WITHDRAWN_ANCHOR_UNKNOWN"
FLOOR_WITHDRAWN = (
    {"rule": "cilium.crd-version-removal.ciliumnodeconfigs-cilium-io.1-19-0-to-1-20-0", "project": "cilium",
     "component": "pkg:github/cilium/cilium", "from": "1.19.0", "to": "1.20.0",
     "factId": "component.cilium.custom_resource_versions_set", "members": ("cilium.io/v2alpha1/CiliumNodeConfig",),
     "reason": "SOURCE_FLOOR",
     "citation": "https://github.com/cilium/cilium/blob/7c6667e1e707d7f39a4af3409c2a9ebea2917d32/"
                 "Documentation/operations/upgrade.rst#L268"},
)


def floor_withdrawn_anchor(code, report, removed, component, versions):
    """True only for the exact answer to a recorded floor withdrawal: the scanned pair, the project and the whole expected
    removal set are one record's; the checked-out rule table holds exactly that rule, unchanged in scope, with evidence
    state "withdrawn"; and the scan is UNKNOWN (exit 11) with no finding, nothing omitted or unsupported, the design gap, the
    one gap naming that rule as withdrawn on this hop, and one PARTIAL hop with only those two reasons. Anything else,
    including anything unreadable, is False."""
    try:
        records = [r for r in FLOOR_WITHDRAWN if r["project"] == component and (r["from"], r["to"]) == tuple(versions)
                   and sorted(r["members"]) == sorted("/".join(x) for x in removed)]
        if len(records) != 1 or records[0]["reason"] != "SOURCE_FLOOR":
            return False
        record = records[0]
        with open(os.path.join(SRC, "cli/internal/cncfcheck/data/rules.json")) as handle:
            entries = json.load(handle)["entries"]
        found = [e for e in entries if e["rule"]["id"] == record["rule"]]
        if len(found) != 1 or found[0]["project"] != component:
            return False
        rule = found[0]["rule"]
        if ("range" in rule or rule["operator"] != "forbid_set_member" or rule["evidence"]["state"] != "withdrawn"
                or rule["subject"] != {"component": record["component"], "from": record["from"], "to": record["to"]}
                or rule["setCondition"] != {"component": record["component"], "factId": record["factId"],
                                            "members": list(record["members"]), "side": "proposed"}):
            return False
        if code != 11 or report["verdict"] != "UNKNOWN" or is_pass(code, report):
            return False
        if report["findings"] != [] or report["unsupported"] != [] or report["omitted"] != []:
            return False
        if any(type(report["summary"][k]) is not int or report["summary"][k] for k in ("blockers", "passes")):
            return False
        reasons = ("COMPONENT_NOT_COVERED", "EVIDENCE_EXPIRED")
        gaps = report["gaps"]
        if sorted(g["reason"] for g in gaps) != list(reasons) or any(g["component"] != component for g in gaps):
            return False
        gap = next(g for g in gaps if g["reason"] == "EVIDENCE_EXPIRED")
        if (gap["detail"] != "the review of rule %s is not current (withdrawn)" % record["rule"]
                or (gap["hop"]["from"], gap["hop"]["to"]) != (record["from"], record["to"])):
            return False
        path, = report["paths"]
        hop, = path["hops"]
        return (path["component"] == component and hop["status"] == "PARTIAL" and sorted(hop["reasons"]) == list(reasons)
                and not hop.get("families")
                and (hop["from"]["version"], hop["to"]["version"]) == (record["from"], record["to"]))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return False


def whole_signal_clause(report, component, whole_docs=0, allow_findings=False, must_have_unowned=False, major_change=False):
    """None when the scan output has the documented whole-CRD shape, else a short code naming the first failing clause.
    Whole-only shape: no findings, no unsupported combination, nothing omitted, at least one gap for the component, every gap
    reason in the removed-definition set, every hop of the component NO_DATA with only those reasons and no family evaluated.
    One unowned-group gap (DOCUMENTS_NOT_EVALUATED) is allowed besides the design gap when its count equals whole_docs.
    Mixed shape (allow_findings): the same gap rules (at least one design gap, none foreign), no hop check; findings are judged elsewhere."""
    if report.get("unsupported"):
        return "UNSUPPORTED"
    if report.get("omitted"):
        return "OMITTED"
    if report.get("findings") and not allow_findings:
        return "FINDINGS"
    gaps = [g for g in report.get("gaps") or [] if isinstance(g, dict)]
    if len(gaps) != len(report.get("gaps") or []):
        return "GAP_MALFORMED"
    mine = [g for g in gaps if g.get("component") == component]
    if len(mine) != len(gaps):
        return "GAP_COMPONENT"
    unowned = [g for g in mine if g.get("reason") == UNOWNED_GAP_REASON]
    mine = [g for g in mine if g.get("reason") != UNOWNED_GAP_REASON]
    if len(unowned) > 1 or any(not unowned_gap_ok(g, whole_docs) for g in unowned):
        return "GAP_UNOWNED"
    if must_have_unowned and not unowned:
        return "GAP_UNOWNED_MISSING"
    accepted = DESIGN_GAP_REASONS | (MAJOR_GAP_REASONS if major_change else frozenset()) | \
        (WHOLE_ONLY_GAP_REASONS if major_change and not allow_findings else frozenset())
    if any(g.get("reason") not in accepted for g in mine):
        return "GAP_REASON"
    if not any(g.get("reason") in DESIGN_GAP_REASONS for g in mine):
        return "NO_GAP"
    if allow_findings:
        return None
    hops = [h for p in report.get("paths") or [] if isinstance(p, dict) and p.get("component") == component
            for h in p.get("hops") or []]
    if not hops:
        return "NO_HOP"
    # observed for a whole-CRD pair: every hop NO_DATA with only the same reason, no family evaluated
    if not all(isinstance(h, dict) and h.get("status") == "NO_DATA" for h in hops):
        return "HOP_STATUS"
    if not all(set(h.get("reasons") or []) <= accepted for h in hops):
        return "HOP_REASON"
    if any(h.get("families") for h in hops):
        return "HOP_FAMILIES"
    return None


def whole_removal_signal(report, component, whole_docs=0):
    return whole_signal_clause(report, component, whole_docs) is None


def version_findings_clause(report, version, component):
    """None only when the findings are exactly the version-level expected removals: each expected one reported by this component's
    removal rule, and no finding that is not one of them."""
    findings = report.get("findings") or []
    if not all(isinstance(f, dict) for f in findings):
        return "EXTRA_FINDING"
    def matches(f, item):
        g, v, k = item
        return (f.get("component") == component and removal_claim(f.get("ruleId"), component, FAMILY, "/".join(item)) and
                any(loc.get("kind") == k and loc.get("name") == object_name(g, v, k) for loc in f.get("locations", []) if isinstance(loc, dict)))
    if any(not any(matches(f, x) for f in findings) for x in version):
        return "VERSION_MISSING"
    if any(not any(matches(f, x) for x in version) for f in findings):
        return "EXTRA_FINDING"
    return None


def whole_diagnostics(code, report, component, whole, clause=None):
    """Compact record of why a whole-removal candidate was or was not classified, so no re-run is needed to analyse it."""
    report = report or {}
    gaps = [g for g in report.get("gaps") or [] if isinstance(g, dict)]
    hops = [h for p in report.get("paths") or [] if isinstance(p, dict) and p.get("component") == component
            for h in p.get("hops") or [] if isinstance(h, dict)]
    return {"scanExit": code, "verdict": report.get("verdict"), "nFindings": len(report.get("findings") or []),
            "gapReasons": sorted({str(g.get("reason")) for g in gaps}),
            "hopStatuses": sorted({str(h.get("status")) for h in hops}),
            "clause": clause or whole_signal_clause(report, component) or "OK"}


UNOWNED_STATUS = "UNOWNED_REMOVAL_UNKNOWN"


def split_unowned(removed, listed, whole_crd=()):
    """(owned, unowned) expected removals by the reviewed ownership table. Without a readable table nothing is split
    (all owned: today's behaviour). Whole-CRD removals keep their own documented class and are never split."""
    if listed is None:
        return list(removed), []
    return ([x for x in removed if x in whole_crd or owned(listed, x)],
            [x for x in removed if x not in whole_crd and not owned(listed, x)])


def classify_pair(code, report, removed, whole_crd, component, later_groups=None, served=None, listed=None, major_change=False, versions=None):
    """(wrongpass, mismatch, missing, statuses, design, clause); clause is a short code for diagnostics.
    later_groups: groups that still have a CRD at the later release, None when unread (the unowned-group gap is then not accepted).
    A removal whose (group, kind) the reviewed table does not own cannot be attributed by the product: the owned part is
    judged exactly as before, the unowned part must stay unattributed (no finding naming it, never a PASS); that outcome has
    clause UNOWNED_UNKNOWN and no mismatch. A removal the scanner cannot see is never excused into a pass."""
    # a pair with whole-CRD removals keeps its documented design shape (including the unowned-group gap count) unchanged
    own, unowned = (split_unowned(removed, listed, set(whole_crd)) if not set(whole_crd) & set(removed) else (list(removed), []))
    if not unowned:
        return classify_owned(code, report, removed, whole_crd, component, later_groups, served, listed, major_change, versions)
    wp, mm, missing, statuses, design, clause = classify_owned(
        code, report, own, whole_crd, component, later_groups, served, listed, major_change, versions)
    if wp or is_pass(code, report) or "PASS" in statuses:
        return True, False, missing, statuses, False, "PASS"
    named = [x for x in unowned if any(
        isinstance(f, dict) and f.get("component") == component and any(
            isinstance(loc, dict) and loc.get("kind") == x[2] and loc.get("name") == object_name(*x)
            for loc in f.get("locations") or []) or "/".join(x) in str(f.get("ruleId")) for f in report.get("findings") or [])]
    if named:
        return False, True, missing + ["/".join(x) for x in named], statuses, False, "UNOWNED_ATTRIBUTED"
    if mm:
        return False, True, missing, statuses, False, clause
    if not own:
        if code != 11 or report.get("verdict") != "UNKNOWN":
            return False, True, ["/".join(x) for x in unowned], statuses, False, "UNOWNED_NOT_UNKNOWN"
        # the scanner's own reason must be present: the unowned-group gap whose count is exactly the served documents
        # no reviewed project owns; an UNKNOWN for any other reason is never excused
        count = unowned_served_count(served, listed)
        gaps = [g for g in report.get("gaps") or [] if isinstance(g, dict) and g.get("component") == component and g.get("reason") == UNOWNED_GAP_REASON]
        if count is None or len(gaps) != 1 or not unowned_gap_ok(gaps[0], count):
            return False, True, ["/".join(x) for x in unowned], statuses, False, "UNOWNED_GAP"
    return False, False, [], statuses, design, "UNOWNED_UNKNOWN"


# A rule withdrawn on purpose answers UNKNOWN, not a finding. The oracle excuses that answer only on an authority OUTSIDE the
# checkout under test: one commit named by QA_WITHDRAWN_AUTH (run.sh sets it, never inherited), whose rule table is read as a git
# blob, holds exactly one rule covering the pair, withdrawn; the checkout carries the very same rule; and the hand-kept accepted
# file (QA_WITHDRAWN_ACCEPTED, never written by a run) lists that rule id with the sha256 of its canonical form. Every other case
# keeps its expected finding. A pair or rule named by a FLOOR_WITHDRAWN record never takes this route.
RULE_WITHDRAWN_STATUS = "RULE_WITHDRAWN_UNKNOWN"
RULES_PATH = "cli/internal/cncfcheck/data/rules.json"
MAX_RULES_BYTES = 16 << 20
SHA40 = re.compile(r"[0-9a-f]{40}")
SHA64 = re.compile(r"[0-9a-f]{64}")


def _canon(value):
    """Canonical text of a JSON value: 1, 1.0 and true are three different texts."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def rule_digest(entry):
    return hashlib.sha256(_canon(entry).encode("ascii")).hexdigest()


def _strict_load(text):
    """json.loads that refuses a repeated key anywhere."""
    def pairs(items):
        keys = [k for k, _ in items]
        if len(keys) != len(set(keys)):
            raise ValueError("repeated key")
        return dict(items)
    return json.loads(text, object_pairs_hook=pairs)


def floor_record_names(rule_id):
    return any(r["rule"] == rule_id for r in FLOOR_WITHDRAWN)


def _entries(doc):
    entries = doc["entries"]
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError("entries")
    return entries


def _authority_entries():
    """Rule entries of the authority commit, read as a blob (never the work tree); ValueError/OSError when there is none."""
    sha = os.environ.get("QA_WITHDRAWN_AUTH", "")
    if not SHA40.fullmatch(sha):
        raise ValueError("no authority commit")
    r = subprocess.run(["git", "-C", SRC, "show", "%s:%s" % (sha, RULES_PATH)], capture_output=True, timeout=60)
    if r.returncode != 0 or len(r.stdout) > MAX_RULES_BYTES:
        raise ValueError("authority rule table unreadable")
    return _entries(_strict_load(r.stdout.decode("utf-8")))


def _head_entries():
    path = os.path.join(SRC, RULES_PATH)
    if os.path.getsize(path) > MAX_RULES_BYTES:
        raise ValueError("rule table too large")
    with open(path, encoding="utf-8") as handle:
        return _entries(_strict_load(handle.read()))


def _bound_ok(version, window):
    """version (strict x.y.z, no prefix) lies in the window {gte, lt}; both bounds must be strict x.y.z."""
    v, lo, hi = (re.fullmatch(r"(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})", s, re.A)
                 for s in (version, window["gte"], window["lt"]))
    if not (v and lo and hi):
        raise ValueError("not a strict version")
    key = lambda m: tuple(int(x) for x in m.groups())
    return key(lo) <= key(v) < key(hi)


def _covering(entries, project, want, versions):
    """Entries of this project, forbid_set_member, whose members overlap the expected removal set and whose range or exact
    subject contains the pair. A range key on both rule and subject, or a malformed window, raises (fail closed)."""
    found = []
    for e in entries:
        rule = e["rule"]
        if e.get("project") != project or rule.get("operator") != "forbid_set_member":
            continue
        members = rule["setCondition"]["members"]
        if not isinstance(members, list) or not set(want) & {m for m in members if isinstance(m, str)}:
            continue
        subject = rule["subject"]
        if "range" in rule and "range" in subject:
            raise ValueError("range on both sides")
        if "range" in rule or "range" in subject:
            window = rule["range"] if "range" in rule else subject["range"]
            inside = _bound_ok(versions[0], window["from"]) and _bound_ok(versions[1], window["to"])
        else:
            inside = (subject["from"], subject["to"]) == tuple(versions)
        if inside:
            found.append(e)
    return found


def _accepted(rule_id, digest):
    """True when the hand-kept accepted file lists exactly one row for this id and its digest equals `digest`."""
    path = os.environ.get("QA_WITHDRAWN_ACCEPTED", "")
    if not path or os.path.getsize(path) > (1 << 20):
        return False
    with open(path, encoding="utf-8") as handle:
        rows = _strict_load(handle.read())["accepted"]
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        return False
    mine = [r for r in rows if r.get("id") == rule_id]
    return len(mine) == 1 and isinstance(mine[0].get("digest"), str) and SHA64.fullmatch(mine[0]["digest"]) is not None and mine[0]["digest"] == digest


def withdrawn_unknown_shape(code, report, component, rule_id, versions):
    """True only for the exact scan answer to a withdrawn rule on one hop: UNKNOWN (exit 11), no finding, nothing omitted or
    unsupported, no blocker or pass, the design gap, the one gap naming the rule as withdrawn on this hop, and one PARTIAL hop
    of this component with only those two reasons and no family. Anything else, including anything unreadable, is False."""
    try:
        if code != 11 or report["verdict"] != "UNKNOWN" or is_pass(code, report):
            return False
        if report["findings"] != [] or report["unsupported"] != [] or report["omitted"] != []:
            return False
        if any(type(report["summary"][k]) is not int or report["summary"][k] for k in ("blockers", "passes")):
            return False
        reasons = ("COMPONENT_NOT_COVERED", "EVIDENCE_EXPIRED")
        gaps = report["gaps"]
        if sorted(g["reason"] for g in gaps) != list(reasons) or any(g["component"] != component for g in gaps):
            return False
        gap = next(g for g in gaps if g["reason"] == "EVIDENCE_EXPIRED")
        if (gap["detail"] != "the review of rule %s is not current (withdrawn)" % rule_id
                or (gap["hop"]["from"], gap["hop"]["to"]) != tuple(versions)):
            return False
        path, = report["paths"]
        hop, = path["hops"]
        return (path["component"] == component and hop["status"] == "PARTIAL" and sorted(hop["reasons"]) == list(reasons)
                and not hop.get("families")
                and (hop["from"]["version"], hop["to"]["version"]) == tuple(versions))
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration):
        return False


def rule_withdrawn_pair(code, report, removed, component, versions):
    """True only when the authority commit's rule table holds exactly one rule covering this pair (forbid_set_member, proposed
    side, the component's own fact, members exactly the expected removal set, evidence state exactly "withdrawn"), the checkout
    carries the same rule and no other covering rule, the accepted file lists its id with its digest, no FLOOR_WITHDRAWN record
    names it, and the scan is the exact answer to a withdrawn rule. Anything else, anything unreadable, is False."""
    try:
        if not removed or not isinstance(versions, tuple) or len(versions) != 2:
            return False
        want = sorted("/".join(x) for x in removed)
        base = _covering(_authority_entries(), component, want, versions)
        head = _covering(_head_entries(), component, want, versions)
        if len(base) != 1 or len(head) != 1 or _canon(base[0]) != _canon(head[0]):
            return False
        entry = base[0]
        rule = entry["rule"]
        cond = rule["setCondition"]
        if (sorted(cond["members"]) != want or rule["evidence"]["state"] != "withdrawn" or cond["side"] != "proposed"
                or cond["factId"] != "component.%s.custom_resource_versions_set" % component
                or cond["component"] != rule["subject"]["component"] or not isinstance(rule["id"], str) or not rule["id"]):
            return False
        if floor_record_names(rule["id"]) or not _accepted(rule["id"], rule_digest(entry)):
            return False
        return withdrawn_unknown_shape(code, report, component, rule["id"], versions)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, StopIteration, subprocess.SubprocessError):
        return False


def withdrawn_rule_info(component, removed, versions):
    """{"id", "digest"} of the authority rule behind an excused case (the case record carries both so a reader can tell which
    rule was excused and that it is the one in the accepted file)."""
    entry, = _covering(_authority_entries(), component, sorted("/".join(x) for x in removed), versions)
    return {"id": entry["rule"]["id"], "digest": rule_digest(entry)}


def classify_owned(code, report, removed, whole_crd, component, later_groups=None, served=None, listed=None, major_change=False, versions=None):
    """classify_pair for removals the reviewed table owns."""
    whole_set = set(whole_crd) & set(removed)
    gone = len(whole_set) if later_groups is not None and all(x[0] not in later_groups for x in whole_set) else 0
    # served documents of groups no project lists are unowned in every scan of this input; their count joins the expected
    # unowned-group gap, which must then be present, and the removals themselves never lie in such a group
    foreign = len(unowned_served(served, removed, listed)) if whole_set else 0
    gone += foreign
    # whole removals of a vanished unlisted group beside whole removals whose group stays: only those documents are
    # unowned, so the gap must be present with exactly their count
    stray = vanished_unowned(served, removed, whole_set, later_groups, listed) if whole_set and not gone else set()
    gone += len(stray)
    must_unowned = foreign > 0 or bool(stray)
    version = [x for x in removed if x not in whole_set]
    wp, mm, missing, statuses = scoped_result(code, report, version, component, FAMILY)
    if not whole_set:
        if (mm and not wp and versions and code == 11 and report.get("verdict") == "UNKNOWN" and not is_pass(code, report)
                and not any(isinstance(f, dict) and f.get("component") == component for f in report.get("findings") or [])
                and anchor_only_rule_covers(component, versions[0], versions[1], removed)
                and whole_signal_clause(report, component, 0, major_change=major_change) is None):
            # the reviewed rule is an exact anchor of this line: a different patch of the line is outside its subject, so the
            # scanner's UNKNOWN (not covered, nothing evaluated, no finding) is the expected answer, never a pass
            return False, False, [], statuses, False, ANCHOR_STATUS
        if mm and not wp and versions and floor_withdrawn_anchor(code, report, removed, component, versions):
            # the anchor itself, withdrawn for the recorded source floor: UNKNOWN naming the withdrawn rule is the only
            # accepted answer, never a pass
            return False, False, [], statuses, False, WITHDRAWN_STATUS
        if mm and not wp and versions and rule_withdrawn_pair(code, report, removed, component, versions):
            # the pair's own removal rule was withdrawn on purpose, on the authority commit and in the accepted file:
            # UNKNOWN naming it is the expected answer, counted under its own status, never a pass
            return False, False, [], statuses, False, RULE_WITHDRAWN_STATUS
        return wp, mm, missing, statuses, False, "NO_WHOLE"
    if is_pass(code, report) or "PASS" in statuses:
        return True, False, missing, statuses, False, "PASS"
    unknown = report.get("verdict") == "UNKNOWN"
    if not version:
        clause = "EXIT" if code != 11 else ("NOT_UNKNOWN" if not unknown else whole_signal_clause(report, component, gone, must_have_unowned=must_unowned, major_change=major_change))
        if clause is None:
            return False, False, [], statuses, True, "OK"
        return False, True, ["/".join(x) for x in sorted(whole_set)], statuses, False, clause
    # mixed: version-level removals are reported by their rules, the whole-CRD part is silent by documented design
    if code == 10 and report.get("verdict") == "BLOCKED":
        clause = whole_signal_clause(report, component, gone, allow_findings=True, must_have_unowned=must_unowned, major_change=major_change) or version_findings_clause(report, version, component)
        if clause is None and not missing and not mm:
            return False, False, [], statuses, True, "OK"
    else:
        clause = "EXIT" if code != 10 else "NOT_BLOCKED"
    clause = clause or "VERSION_MISSING"
    if not unknown or not missing:
        missing = missing + ["/".join(x) for x in sorted(whole_set)]
    return False, True, missing, statuses, False, clause


def crd_verdict(code, report, removed, whole_crd, component, later_groups=None, served=None, listed=None):
    """(wrongpass, mismatch, missing, statuses, design) for one pair.
    A CRD defined earlier and absent later is a whole-CRD removal; by documented design (definitionsRemoved)
    the scanner reports UNKNOWN (exit 11, no findings) because the effect depends on the install method.
    That exact outcome, and only for a set made entirely of whole-CRD removals, is DESIGN_UNKNOWN_WHOLE_CRD_REMOVAL.
    A mixed set (version-level plus whole-CRD) is design only when the scan is BLOCKED (exit 10), its findings are exactly the
    version-level expected removals and every gap is a design gap. Any PASS stays WRONGPASS; anything else stays MISMATCH."""
    return classify_pair(code, report, removed, whole_crd, component, later_groups, served, listed)[:5]


def community_refusal(catalog, tail):
    """True only for a community-catalog target whose scan refused it with the documented usage message."""
    return catalog == "community" and "is in the community catalog" in tail and "does not check community projects" in tail


def execute(plan):
    out, executed, omitted = [], set(plan["metadata"]), []
    proj, prefs = plan["proj"], plan.get("prefs", [])

    def split(tag):  # (prefix, version) of this very tag
        return release_tag(prefs, tag, final=False)

    def scan_arg(tag):  # proj=version, the version without THIS tag's prefix
        prefix, version = split(tag)
        return f"{proj}={scan_version(plan.get('gd'), prefix, version)}"

    for n, (target, f, t, sf, removed, whole_crd) in enumerate(plan["jobs"]):
        docs = "---\n".join(doc(g, v, k) for (g, v, k) in sorted(sf))
        fn = f"{TMP}/crd/{proj}-{n}.yaml"
        write_private(fn, docs)
        try:
            code, j, tail = prufyx("scan", fn, scan_arg(f), scan_arg(t))
        finally:
            os.remove(fn)
        executed.add(target)
        key = target if target.startswith("crd-proof|") else f"{proj}|{f}|{t}"
        if j is None and community_refusal(plan.get("catalog"), tail):
            # scan declares community-catalog projects unsupported: not a verdict, so nothing to compare.
            # Still executed every night, so the first release whose scan accepts them is checked automatically.
            out.append(case("crd", key, status="UNSUPPORTED_COMMUNITY", exit=code, why=tail))
            continue
        if j is None:
            omitted.append(dict(target=target, reason="candidate response unreadable; replay the full input"))
            out.append(case("crd", key, error=True, why=tail))
            continue
        wp, mm, missing, crd, design, clause = classify_pair(code, j, removed, whole_crd, proj, plan.get("later_groups", {}).get(t),
                                                                  set(sf), listed_groups(), major_line_changes(split(f)[1], split(t)[1]),
                                                                  (split(f)[1], split(t)[1]))
        complete = complete_scan_scope(j, len(sf))
        if not complete:
            omitted.append(dict(target=target, reason="input omitted or incomplete; replay the full input"))
        out.append(case("crd", key, wrongpass=wp, mismatch=mm, error=not complete, exit=code,
                        **({"wholeCrdCandidate": True, "whole": whole_diagnostics(code, j, proj, whole_crd, clause)} if whole_crd else {}),
                        **({"wholeCrdRemoved": ["/".join(x) for x in whole_crd]} if design else {}),
                        **({"status": UNOWNED_STATUS, "unownedRemoved": ["/".join(x) for x in split_unowned(removed, listed_groups(), set(whole_crd))[1]]}
                           if clause == "UNOWNED_UNKNOWN" else ({"status": DESIGN_STATUS} if design else {})),
                        **({"status": RULE_WITHDRAWN_STATUS, "withdrawnRule": withdrawn_rule_info(proj, removed, (split(f)[1], split(t)[1]))}
                           if clause == RULE_WITHDRAWN_STATUS else {}),
                        clause=clause, verdict=j.get("verdict"), crd=crd, missing=missing, requested=len(sf),
                        executed=j.get("summary", {}).get("documentsRead"), expectRemoved=["/".join(x) for x in removed],
                        nExpect=len(removed), nFindings=len(j.get("findings", [])),
                        **({"proof_pair": plan["proof_pairs"][target]} if target in plan.get("proof_pairs", {}) else {})))
    for n, (target, f, t, sf) in enumerate(plan.get("probes", [])):
        fn = f"{TMP}/crd/{proj}-probe-{n}.yaml"
        write_private(fn, "---\n".join(doc(g, v, k) for (g, v, k) in sorted(sf)))
        try:
            code, j, tail = prufyx("scan", fn, scan_arg(f), scan_arg(t))
        finally:
            os.remove(fn)
        executed.add(target)
        wp, mm, error, clause = probe_verdict(code, j, proj, len(sf))
        if not probe_complete(j, len(sf)):
            omitted.append(dict(target=target, reason="candidate response unreadable or incomplete; replay the full input"))
        out.append(case("crd", target, wrongpass=wp, mismatch=mm, error=error, exit=code, clause=clause, requested=len(sf),
                        verdict=(j or {}).get("verdict"), **({"why": tail} if j is None else {})))
    if plan.get("unsupported_scheme"):
        out.append(case("crd", f"crd-release-scheme|{proj}", status=UNSUPPORTED_SCHEME_STATUS, **plan["unsupported_scheme"]))
    if plan.get("ceiling_static"):
        out.append(case("crd", f"crd-ceiling-static|{proj}", error=True, why="; ".join(plan["ceiling_static"])[:2000]))
    if plan.get("ceiling_unknown"):
        out.append(case("crd", f"crd-ceiling|{proj}", status="UNKNOWN_ABOVE_CEILING", **plan["ceiling_unknown"]))
    for exclusion in plan["excluded"]:
        out.append(case("crd", exclusion["target"], status="EXCLUDED", **exclusion))
    if plan.get("floor_unknown"):
        out.append(case("crd", f"crd-floor|{proj}", status="UNKNOWN_EARLIEST_SERVED", **plan["floor_unknown"]))
    return out, executed, omitted


def new_plan():
    return dict(requested=set(), metadata=set(), excluded=[], jobs=[])


def _run(proj, cov):
    plan = new_plan()
    prepare(proj, cov, plan)
    return execute(plan)[0]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--projects", default="")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--no-changed-projects", action="store_true")
    ap.add_argument("--jobs", type=int, default=int(ENV("QA_JOBS", "3")))
    a = ap.parse_args()
    cov = []
    if COV:
        with open(COV) as coverage_file:
            cov = json.load(coverage_file)["projects"]
    ps = [] if a.no_changed_projects else (projects_all() if a.all or not a.projects else a.projects.split(","))
    contract = qa_batch_scope.environment_contract()
    bindings = {}
    if contract is not None:
        if (contract["head"], contract["base"], contract["run_id"]) != (
                ENV("QA_SCOPE_HEAD", ENV("QA_SHA", "")), ENV("QA_BASE", ""), ENV("QA_RUN_ID", "")):
            raise ValueError("scope contract identity differs")
        ps = sorted(set(ps) | set(contract["projects"]))
        bindings = {p["slug"]: p for e in contract["envelopes"] for p in e["projects"]}
    if not ps and not a.no_changed_projects:
        raise ValueError("requested project inventory empty")
    plans = {}
    cases = []
    # All source plans, including failed requests, exist before any scan.
    for project in ps:
        plan = plans[project] = new_plan()
        if project in bindings:
            plan["binding"] = bindings[project]
            pair = bindings[project]["proof"]["pair"]
            target = qa_batch_scope.proof_target(project, pair)
            plan["proof_pairs"] = {target: pair}
            plan["requested"].update({"crd-project|" + project, target})
        try:
            prepare(project, cov, plan)
        except Exception as error:
            plan["error"] = str(error)
    requested = set().union(*(plan["requested"] for plan in plans.values()))
    excluded = [entry for plan in plans.values() if "error" not in plan for entry in plan["excluded"]]
    executed = set()
    if a.no_changed_projects:
        requested.add("crd-project|no-changed-projects")
    required = set(requested) if GATE and ps else set()
    if ENV("QA_REQUIRED_CRD_TARGETS", ""):
        with open(ENV("QA_REQUIRED_CRD_TARGETS")) as required_file:
            extra = json.load(required_file)
        if not isinstance(extra, list) or not all(isinstance(target, str) for target in extra):
            raise ValueError("additional required CRD targets invalid")
        required.update(extra)
    head, base, run_id = ENV("QA_SCOPE_HEAD", ENV("QA_SHA", "")), ENV("QA_BASE", ""), ENV("QA_RUN_ID", "")
    scope = qa_scope.declare(head, base, run_id, requested, required, excluded, qa_scope.CRD_PROFILE)
    scope_path = a.out.removesuffix(".cases.json") + ".scope.json"
    dump(scope, scope_path + ".declared")
    if a.no_changed_projects:
        executed.update(requested)
        cases.append(case("crd", "no-changed-projects", status="VERIFIED_ABSENCE",
                          next_test="reselect projects on the next changed target or rule diff"))
    for project, plan in plans.items():
        first = len(cases)
        if "error" in plan:
            cases.append(case("crd", project, error=True, why=plan["error"]))
        else:
            try:
                result, completed, omitted = execute(plan)
                cases.extend(result)
                executed.update(completed)
                scope["omitted"].extend(omitted)
            except Exception as error:
                cases.append(case("crd", project, error=True, why="execution failed: " + str(error)))
        if FETCH_RETRIES.get(project) and len(cases) > first:
            cases[first]["detail"]["fetch_retries"] = FETCH_RETRIES[project]  # visible flakiness; summarize sums it
    qa_scope.remaining_omitted(scope, executed, "source or execution failed; repair and replay this target")
    scope.update(executed=sorted(executed), state="COMPLETE")
    for reason in qa_scope.errors(scope, head, base, run_id, qa_scope.CRD_PROFILE):
        cases.append(case("crd", "declared-scope", error=True, why=reason))
    dump(scope, scope_path)
    dump(cases, a.out)
    print("crd total", json.dumps(counts(cases)))


if __name__ == "__main__":
    main()
