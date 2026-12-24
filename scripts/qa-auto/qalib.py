"""Shared helpers for the qa-auto oracle suites. Python 3 stdlib only.

Environment (set by run.sh): QA_BIN prufyx binary, QA_CRDGVK helper binary,
QA_SRC source checkout, QA_CACHE persistent cache (bare clones, swagger),
QA_NOW pinned scan time, QA_TMP per-run scratch.
A case is {"suite","key","wrongpass","mismatch","error","detail"}.
"""
import hashlib, json, os, re, shlex, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

ENV = os.environ.get
BIN = ENV("QA_BIN", "prufyx")
CRDGVK = ENV("QA_CRDGVK", "crdgvk")
SRC = ENV("QA_SRC", ".")
CACHE = ENV("QA_CACHE", "/tmp/qa-auto-cache")
TMP = ENV("QA_TMP", "/tmp/qa-auto-tmp")
NOW = ENV("QA_NOW", "")
SCAN_FLAGS = ["--format", "json", "--distribution", "official_upstream",
              "--resource-scope-complete", "--target-api-apply-required"]


RUNBOX = ENV("QA_RUNBOX", "")  # command prefix (word-split) that runs head-built binaries in a throwaway sandbox


def boxed(a):
    """argv with the QA_RUNBOX prefix when it runs a binary built from the PR head (QA_BIN / QA_CRDGVK). A set prefix
    that splits to nothing raises instead of running that binary outside the sandbox."""
    a = list(a)
    if RUNBOX and a and a[0] in (BIN, CRDGVK):
        prefix = shlex.split(RUNBOX)
        if not prefix:
            raise ValueError("QA_RUNBOX is blank")
        return prefix + a
    return a


def sh(*a, inp=None, cwd=None):
    return subprocess.run(boxed(a), input=inp, capture_output=True, text=True, cwd=cwd)


def vkey(t):
    return tuple(int(x) for x in re.findall(r"\d+", t))


def object_name(g, v, k):
    return "qa-" + hashlib.sha256(json.dumps([g, v, k]).encode()).hexdigest()[:24]


def doc(g, v, k, name=None):
    av = f"{g}/{v}" if g else v
    name = name or object_name(g, v, k)
    return f"apiVersion: {av}\nkind: {k}\nmetadata:\n  name: {name}\n  namespace: default\n"


def write_private(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(text)
    os.chmod(path, 0o600)


class Tail(str):
    """The short printable tail of a run, keeping both whole streams for a check that needs them exactly."""
    def __new__(cls, stdout, stderr):
        self = super().__new__(cls, (stdout[:200] + stderr[:200]).replace("\n", " "))
        self.stdout, self.stderr = stdout, stderr
        return self


# exits that are no answer: the call was not understood (2) or prufyx or its knowledge cannot be used (3)
NO_ANSWER = (2, 3)


def prufyx(cmd, path, frm, to, bin_=None):
    """Run `prufyx scan|plan`; returns (exit, parsed-json-or-None, stderr tail)."""
    args = [bin_ or BIN, cmd, path, "--from", frm, "--to", to] + SCAN_FLAGS
    if NOW:
        args += ["--now", NOW]
    try:
        r = subprocess.run(boxed(args), capture_output=True, text=True, timeout=float(ENV("QA_SCAN_TIMEOUT", "120")))
    except (OSError, subprocess.TimeoutExpired) as e:
        return 124, None, type(e).__name__
    try:
        j = json.loads(r.stdout)
        if not isinstance(j, dict) or r.returncode not in (0, 10, 11, 2, 3):
            j = None
    except Exception:
        j = None
    # A NO_ANSWER exit is an error at every caller. What it prints is kept only when it claims a pass or a block, so that
    # the claim is still judged and alarms.
    if r.returncode in NO_ANSWER and not claims_something(r.returncode, j):
        j = None
    return r.returncode, j, Tail(r.stdout, r.stderr)


def is_pass(code, j):
    """exit 0 or any PASS-like verdict (PASS, SCOPE_COMPLETE_PASS, ...)"""
    return code == 0 or "PASS" in str((j or {}).get("verdict"))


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


def claims_something(code, report):
    """True when a scan or plan answer claims a pass or a block anywhere (a plan says it per stage)."""
    stages = _objects(report.get("stages")) if isinstance(report, dict) else []
    return any(probe_claims(code, report)) or any(
        s.get("findings") or "PASS" in str(s.get("verdict")) or "BLOCK" in str(s.get("verdict")) for s in stages)


def pool_run(units, jobs):
    """Call every unit (no arguments) on at most `jobs` threads. One (result, None) or (None, exception) per unit, in unit
    order whatever order they finished in: a unit that raised is reported, never dropped. jobs below 1 raises."""
    def one(unit):
        try:
            return unit(), None
        except BaseException as error:  # also SystemExit: it is that unit's failure, not the end of the others
            return None, error

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return list(pool.map(one, units))


def case(suite, key, wrongpass=False, mismatch=False, error=False, **detail):
    return {"suite": suite, "key": key, "wrongpass": bool(wrongpass),
            "mismatch": bool(mismatch), "error": bool(error), "detail": detail}


def dump(cases, path):
    with open(path, "w") as f:
        json.dump(cases, f)


def unowned_removals(cases):
    """Number of unowned removals (group/kind entries) in the clean UNOWNED_REMOVAL_UNKNOWN cases."""
    return sum(len(c["detail"].get("unownedRemoved") or []) for c in cases
               if c.get("detail", {}).get("status") == "UNOWNED_REMOVAL_UNKNOWN" and not c["error"])


def counts(cases):
    n = {k: sum(1 for c in cases if c[k]) for k in ("wrongpass", "mismatch", "error")}
    unsupported = sum(1 for c in cases if c.get("detail", {}).get("status") == "UNSUPPORTED_COMMUNITY")
    if unsupported:
        n["unsupported_community"] = unsupported
    design = sum(1 for c in cases if c.get("detail", {}).get("status") == "DESIGN_UNKNOWN_WHOLE_CRD_REMOVAL" and not c["error"])
    if design:
        n["design_unknown_whole_crd_removal"] = design
    unowned = unowned_removals(cases)
    if unowned:
        n["unowned_removal_unknown"] = unowned
    return n


@lru_cache(maxsize=1)
def claim_registry():
    with open(os.path.join(SRC, "cli/internal/cncfcheck/data/rules.json")) as rules_file:
        entries = json.load(rules_file)["entries"]
    registry = {entry["rule"]["id"]: entry for entry in entries}
    if len(registry) != len(entries):
        raise ValueError("duplicate rule identifiers")
    return registry


@lru_cache(maxsize=1)
def kubernetes_removal_facts():
    result = sh(CRDGVK, "-removal-facts")
    if result.returncode:
        raise ValueError("Kubernetes removal fact map unreadable")
    facts = json.loads(result.stdout)
    if not isinstance(facts, dict) or not facts:
        raise ValueError("Kubernetes removal fact map empty")
    return facts


def removal_claim(rule_id, component, family, member):
    entry = claim_registry().get(rule_id, {})
    rule = entry.get("rule", {})
    if entry.get("project") != component:
        return False
    if family == "crd.custom_resource_versions":
        condition = rule.get("setCondition", {})
        return (rule.get("operator") == "forbid_set_member" and
                condition.get("factId", "").endswith(".custom_resource_versions_set") and
                member in condition.get("members", []))
    condition = rule.get("condition", {})
    return (rule.get("operator") == "forbid_predicate_value" and
            re.fullmatch(r"component\.kubernetes\.[a-z0-9_]+_removed_gvk_present",
                         condition.get("factId", "")) is not None and
            member in kubernetes_removal_facts().get(condition["factId"], []))


def scoped_result(code, report, removed, component, family):
    """Compare exact synthetic GVK objects and their component's scoped claims."""
    paths = [p for p in report.get("paths", []) if p.get("component") == component]
    statuses = [f.get("status") for p in paths for h in p.get("hops", [])
                for f in h.get("families", []) if f.get("family") == family]
    missing = []
    for g, v, k in removed:
        if not any(f.get("component") == component and
                   removal_claim(f.get("ruleId"), component, family, "/".join((g, v, k))) and
                   any(loc.get("kind") == k and loc.get("name") == object_name(g, v, k)
                       for loc in f.get("locations", [])) for f in report.get("findings", [])):
            missing.append("/".join((g, v, k)))
    wp = bool(removed) and (is_pass(code, report) or "PASS" in statuses)
    mismatch = bool(missing) or (not removed and any(
        f.get("component") == component for f in report.get("findings", [])))
    return wp, mismatch and not wp, missing, statuses


def complete_scan_scope(report, requested):
    """Every supplied synthetic document must be read without an intake omission."""
    summary = report.get("summary", {})
    observed = summary.get("documentsRead")
    omitted_count = summary.get("documentsOmitted")
    omitted = report.get("omitted")
    return (type(observed) is int and observed == requested and
            type(omitted_count) is int and omitted_count == 0 and
            isinstance(omitted, list) and not omitted)


ORACLE_FILES = ("crd_oracle.py", "summarize.py", "qalib.py", "qa_scope.py", "qa_batch_scope.py", "crd_inventory.py",
                "target_json.py", "k8s_oracle.py", "seeds.py")


def rules_control_wrongpass(code):
    """rules oracle: the trigger built from a rule's own condition must BLOCK; exit 0 on it is a wrong-PASS candidate."""
    return code == 0


def rules_variant_wrongpass(code, variant_id, pass_ok, allowed=False):
    """rules oracle: a corpus variant that exits 0 is a wrong PASS unless the variant may legitimately PASS or is allow-listed."""
    return code == 0 and variant_id not in pass_ok and not allowed


def seeds_digest():
    """sha256 of the installed seeds.py (what a seeded result must be bound to)."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "seeds.py"), "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def oracle_digest():
    """sha256 over the oracle's own sources (ORACLE_FILES: crd_oracle.py, summarize.py, qalib.py, qa_scope.py, qa_batch_scope.py,
    crd_inventory.py, target_json.py, k8s_oracle.py and the seeded wrong-PASS cases seeds.py): a change resets the rise baselines."""
    here = os.path.dirname(os.path.abspath(__file__))
    digest = hashlib.sha256()
    for name in ORACLE_FILES:
        with open(os.path.join(here, name), "rb") as src:
            digest.update(hashlib.sha256(src.read()).digest())
    return digest.hexdigest()


def case_sig(c):
    """Fingerprint of the nature of a mismatch: sha256 of the sorted missing list, status, verdict and scan exit code.
    A known-gap entry registered with this sig stops covering the case when any of them changes."""
    d = c.get("detail", {})
    blob = json.dumps([sorted(d.get("missing") or []), d.get("status"), d.get("verdict"), d.get("exit")], sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


if __name__ == "__main__":
    # usage: python3 qalib.py sig RESULTS_DIR "suite|key"   prints the sig to put into known-gaps.json
    import glob
    if len(sys.argv) != 4 or sys.argv[1] != "sig":
        raise SystemExit("usage: qalib.py sig RESULTS_DIR suite|key")
    found = [c for f in sorted(glob.glob(sys.argv[2] + "/*.cases.json")) for c in json.load(open(f))
             if f"{c['suite']}|{c['key']}" == sys.argv[3] and c.get("mismatch")]
    if len(found) != 1:
        raise SystemExit(f"expected exactly one mismatch case for {sys.argv[3]}, found {len(found)}")
    print(case_sig(found[0]))
