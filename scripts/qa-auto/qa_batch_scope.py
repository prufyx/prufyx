"""Trusted Git-derived scope for a single onboarding batch or a data-only run."""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

# -I excludes the script directory; import only these trusted companions.
sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import crd_inventory
import target_json

BASE_REF = "refs/qa-batch/base"
HEAD_REF = "refs/qa-batch/head"
TARGET_DIR = "cli/internal/extract/crdversions/"
BATCH_DIR = "cli/knowledge/onboarding/"
SCHEMA = "prufyx.io/qa-batch-scope/v1"
BATCH_FILE = re.compile(re.escape(BATCH_DIR) + r"ob-[0-9]{8}-[1-9][0-9]{0,2}\.json")
# The content-bound file (knowledgegate contentFileRE): its name is the change digest it carries.
CONTENT_FILE = re.compile(re.escape(BATCH_DIR) + r"cb-([0-9a-f]{64})\.json")
BATCH_SCHEMAS = ("prufyx.io/knowledge-onboarding-batch/v1", "prufyx.io/knowledge-onboarding-batch/v2")
CONTENT_SCHEMA = "prufyx.io/knowledge-approval/content-v1"


def declared_projects(path, envelope):
    """The project records a onboarding file declares; any other schema or name shape stops the scope.

    A batch file (ob-) holds record.projects. A content-bound file (cb-<digest>) holds a bundle of changes, one per
    pull request; only the one change whose digest is the file name belongs to this head."""
    content = CONTENT_FILE.fullmatch(path)
    schema = envelope.get("schema") if isinstance(envelope, dict) else None
    if content:
        if schema != CONTENT_SCHEMA:
            raise ValueError("UNSUPPORTED_SCOPE: a content-bound file requires the content-v1 schema")
        bundle = envelope["record"]["bundle"]
        if not isinstance(bundle, list):
            raise ValueError("SCOPE_INVALID: bundle is not a list")
        named = [c for c in bundle if isinstance(c, dict) and c.get("changeDigest") == "sha256:" + content.group(1)]
        if len(named) != 1:
            raise ValueError("SCOPE_INVALID: exactly one change for the file name required")
        return named[0]["projects"]
    if schema not in BATCH_SCHEMAS:
        raise ValueError("UNSUPPORTED_SCOPE: onboarding schema requires v1 or v2")
    return envelope["record"]["projects"]


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError("SCOPE_INVALID: duplicate JSON member")
        value[key] = item
    return value


def parse(raw):
    if len(raw) > 2 * 1024 * 1024:
        raise ValueError("SCOPE_INVALID: JSON exceeds scope limit")
    try:
        return json.loads(raw, object_pairs_hook=unique_object)
    except RecursionError as error:
        raise ValueError("SCOPE_INVALID: JSON nesting exceeds scope limit") from error


def parse_target(raw):
    """A target file is read only by the strict loader (see target_json)."""
    try:
        return target_json.load(raw)
    except ValueError as error:
        raise ValueError("SCOPE_INVALID: target " + str(error)) from error


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def git(src, *args):
    return subprocess.check_output(["git", "-C", str(src), *args], stderr=subprocess.PIPE).decode().strip()


def blob(src, ref, path):
    entry = git(src, "ls-tree", ref, "--", path).split()
    if len(entry) != 4 or entry[0:2] != ["100644", "blob"] or entry[3] != path:
        raise ValueError("UNSUPPORTED_SCOPE: missing or nonregular artifact " + path)
    raw = subprocess.check_output(["git", "-C", str(src), "cat-file", "blob", entry[2]], stderr=subprocess.PIPE)
    return entry[2], raw


def target_listing(src, ref):
    return subprocess.check_output(["git", "-C", str(src), "ls-tree", "-r", "-z", ref, "--", TARGET_DIR],
                                   stderr=subprocess.PIPE)


def diff_reader(src, base_ref, head_ref):
    """reader(path) -> (base bytes|None, head bytes|None) from the fixed objects; None when absent/nonregular."""
    def one(ref, path):
        try:
            return blob(src, ref, path)[1]
        except (ValueError, subprocess.SubprocessError, OSError):
            return None
    return lambda path: (one(base_ref, path), one(head_ref, path))


def base_components(src, base_ref):
    """purl -> slug from target-*.json at the trusted base; a conflicting purl or bad target raises."""
    out = {}
    for path in git(src, "ls-tree", "-r", "--name-only", base_ref, "--", TARGET_DIR).splitlines():
        m = re.fullmatch(re.escape(TARGET_DIR) + r"target-([a-z0-9-]+)\.json", path)
        if not m:
            continue
        comp = parse_target(blob(src, base_ref, path)[1])["target"].get("component")
        if comp is None:
            continue
        if out.setdefault(comp, m.group(1)) != m.group(1):
            raise ValueError("SCOPE_INVALID: target component binding")
    return out


def proof_target(project, pair):
    return "crd-proof|" + "|".join([project] + [pair[k] for k in ("fromTag", "fromCommit", "toTag", "toCommit")])


TABLE_PATH = "cli/internal/customresources/table.json"
RULES_PATH = "cli/internal/cncfcheck/data/rules.json"
# (a pair of a community project without data: it ran and nothing was checked. The status keeps its name from when
# scan refused such a project; scan now answers UNKNOWN for it.)
REFUSED_STATUS = "UNSUPPORTED_COMMUNITY"
# the words of that answer, as the product prints them (scanreport: GapNoScanKnowledge, the nothing-ran headline and the
# community note)
REPORT_SCHEMA = "prufyx.io/scan-report/v1alpha1"
GAP_REASON = "COMPONENT_NOT_COVERED"
GAP_DETAIL = "scan has no knowledge about %s yet, so nothing about this upgrade from %s to %s was checked"
HEADLINE = "UNKNOWN: nothing could be evaluated; 1 area was not checked (see NOT CHECKED)"
COMMUNITY_NOTE = ("note: %s is in the community catalog (not in the embedded CNCF landscape catalog; "
                  "no CNCF status asserted)")


def _holds_data(slug, components, pack):
    """A rule entry of the project, or a line attestation, path policy or served-API record naming its component."""
    import select_projects as sp
    entries = pack["entries"]
    sp._need(isinstance(entries, list) and all(isinstance(e, dict) and isinstance(e.get("project"), str) for e in entries),
             "rule entries shape")
    found = any(entry["project"] == slug for entry in entries)
    for name in ("lineAttestations", "pathPolicies", "servedAPIs"):
        section = pack.get(name, [])
        sp._need(isinstance(section, list) and all(isinstance(i, dict) and isinstance(i.get("component"), str) for i in section),
                 name + " shape")
        found = found or any(item["component"] in components for item in section)
    return found


def community_without_data(slug, table_raw, rules_raw, base=None):
    """True only for a community project of the table for which the pack holds no data, decided as the product decides it
    (cncfcheck communityHasData). base is (table bytes, pack bytes) of the gate's base: a project the base holds data for
    is never refused, so a diff that drops its records cannot turn its pairs into accepted refusals. Raises on unreadable
    or unexpected data."""
    import select_projects as sp
    table, pack = sp._load(table_raw), sp._load(rules_raw)
    rows = [row for row in table["projects"] if row["slug"] == slug]
    if len(rows) != 1 or rows[0]["catalog"] != "community":
        return False
    base_table, base_pack = (sp._load(raw) for raw in base) if base is not None else (None, None)
    if base_table is not None:
        rows += [row for row in base_table["projects"] if row["slug"] == slug]
    components = [row["component"] for row in rows]
    sp._need(all(isinstance(c, str) and c for c in components), "table component")
    if base_pack is not None and _holds_data(slug, components, base_pack):
        return False
    return not _holds_data(slug, components, pack)


def exact_not_checked(slug, versions, code, stdout, requested):
    """The one accepted answer for a listed community project without data: exit 11 and a report that names this very
    project and pair as not checked, for that reason alone, and claims nothing else. versions is (from, to) as given to
    scan; requested is the number of documents supplied, all of which must have been read. Anything missing, extra or
    wrongly typed is not this answer. A name no list holds never gets here (see community_without_data)."""
    if (type(code) is not int or code != 11 or not isinstance(stdout, str) or type(requested) is not int
            or requested <= 0 or not isinstance(versions, (list, tuple)) or len(versions) != 2
            or not all(isinstance(v, str) and v for v in versions)):
        return False
    try:
        report = parse(stdout)
    except ValueError:
        return False
    if not isinstance(report, dict):
        return False
    if (report.get("schema"), report.get("verdict"), report.get("headline")) != (REPORT_SCHEMA, "UNKNOWN", HEADLINE):
        return False
    if any(report.get(key) != [] for key in ("findings", "passes", "paths", "omitted", "notices", "leads", "unsupported")):
        return False
    summary = report.get("summary")
    expected = dict.fromkeys(("blockers", "passes", "hops", "componentsCovered", "componentsWithRules",
                              "documentsOmitted", "notices", "leads", "unsupported"), 0)
    expected.update(gaps=1, documentsRead=requested)
    if not isinstance(summary, dict) or any(type(summary.get(k)) is not int or summary[k] != v for k, v in expected.items()):
        return False
    gaps = report.get("gaps")
    if (not isinstance(gaps, list) or len(gaps) != 1 or not isinstance(gaps[0], dict) or "hop" in gaps[0]
            or (gaps[0].get("component"), gaps[0].get("reason"), gaps[0].get("detail"))
            != (slug, GAP_REASON, GAP_DETAIL % (slug, versions[0], versions[1]))):
        return False
    inventory = report.get("inventory")
    if (not isinstance(inventory, list) or len(inventory) != 1 or not isinstance(inventory[0], dict)
            or inventory[0].get("covered") is not False
            or tuple(inventory[0].get(k) for k in ("name", "catalog", "current", "target"))
            != (slug, "community", versions[0], versions[1])):
        return False
    notes = report.get("notes")
    if not isinstance(notes, list) or COMMUNITY_NOTE % slug not in notes:
        return False
    resources = report.get("customResources", [])
    return isinstance(resources, list) and all(
        isinstance(r, dict) and r.get("status") == "NOT_EVALUATED" and "verdict" not in r for r in resources)


def versions_of_pair(versions, pair):
    """True when (from, to) are the versions of the pair's two tags: the same trailing numbers (a tag carries a prefix,
    and a zero-padded minor is given to scan without the zero)."""
    if not isinstance(versions, (list, tuple)) or len(versions) != 2 or not all(isinstance(v, str) for v in versions):
        return False
    for version, tag in zip(versions, (pair["fromTag"], pair["toTag"])):
        numbers = [int(x) for x in re.findall(r"\d+", version)]
        if not numbers or [int(x) for x in re.findall(r"\d+", tag)][-len(numbers):] != numbers:
            return False
    return True


def refused_projects(cases):
    """Projects with a pair the oracle ran and the candidate did not check for lack of data."""
    found = set()
    for case in cases:
        if (case.get("suite") == "crd" and case.get("error") is False
                and case.get("detail", {}).get("status") == REFUSED_STATUS):
            parts = case["key"].split("|")
            found.add(parts[1] if parts[0] == "crd-proof" else parts[0])
    return sorted(found)


def envelope_bindings(src, ref, path, raw):
    """The one strict reader of an onboarding file's bytes against the objects at ref: yields one binding per
    project and raises on anything unexpected. A caller that decides on the whole envelope must read it to the end."""
    envelope = parse(raw)
    # v1 is the owner-signed envelope, v2 the bot-signed one, content-v1 the content-bound one; all carry the same
    # project records. The signature is verified by the knowledge gate, this reader only freezes the scope, so any
    # other schema, or a schema that does not match the file name, still stops here.
    declared = declared_projects(path, envelope)
    if not isinstance(declared, list) or not 1 <= len(declared) <= 15:
        raise ValueError("SCOPE_INVALID: project list empty or over limit")
    seen = set()
    for project in declared:
        slug = project["slug"]
        if (not isinstance(slug, str) or not re.fullmatch(r"[a-z0-9]+(-[a-z0-9]+)*", slug)
                or len(slug) > 100 or slug in seen):
            raise ValueError("SCOPE_INVALID: invalid or duplicate project")
        seen.add(slug)
        if project["kind"] != "new" or project["catalog"] not in ("cncf", "community"):
            raise ValueError("UNSUPPORTED_SCOPE: project kind/catalog")
        target_path = TARGET_DIR + "target-" + slug + ".json"
        target_blob, target_raw = blob(src, ref, target_path)
        expected_artifact = {"path": target_path, "digest": "sha256:" + hashlib.sha256(target_raw).hexdigest()}
        if project["artifacts"] != [expected_artifact]:
            raise ValueError("SCOPE_MISMATCH: target artifact differs")
        target = parse_target(target_raw)
        if target.get("schema") != "prufyx.io/crd-version-target/v1" or target["target"].get("project") != slug:
            raise ValueError("UNSUPPORTED_SCOPE: target schema/project")
        pair = project["proof"]["pair"]
        if (set(pair) != {"fromTag", "fromCommit", "toTag", "toCommit"}
                or any(not isinstance(pair[k], str) or not re.fullmatch(r"[0-9a-f]{40}", pair[k]) for k in ("fromCommit", "toCommit"))
                or any(not isinstance(pair[k], str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,127}", pair[k]) for k in ("fromTag", "toTag"))):
            raise ValueError("SCOPE_INVALID: exact proof pair required")
        yield {"slug": slug, "kind": project["kind"], "catalog": project["catalog"],
               "target": {"path": target_path, "blob": target_blob, "mode": "100644", "spec": target["target"], **expected_artifact},
               "proof": {"pair": pair}}


def freeze(src, head, base, run_id, extra_projects=()):
    from select_projects import selection
    if (not re.fullmatch(r"[0-9a-f]{40}", head) or not re.fullmatch(r"[0-9a-f]{40}", base)
            or not run_id or len(run_id) > 128):
        raise ValueError("SCOPE_PROVENANCE: exact head/base/run required")
    if git(src, "rev-parse", HEAD_REF + "^{commit}") != head or git(src, "rev-parse", BASE_REF + "^{commit}") != base:
        raise ValueError("SCOPE_PROVENANCE: fixed refs differ")
    if git(src, "rev-parse", "HEAD") != head:
        raise ValueError("SCOPE_PROVENANCE: checkout differs from fetched head")
    changed = git(src, "diff", "--name-only", "--no-renames", base, head).splitlines()
    paths = git(src, "ls-tree", "-r", "--name-only", head, "--", TARGET_DIR).splitlines()
    slugs = sorted(p[len(TARGET_DIR + "target-"):-5] for p in paths
                   if re.fullmatch(re.escape(TARGET_DIR) + r"target-[a-z0-9-]+\.json", p))
    # Before any selection: a full run, an empty selection or an unreadable base component must not skip this.
    gone = crd_inventory.removed_targets(target_listing(src, base), target_listing(src, head))
    if gone:
        raise ValueError("UNSUPPORTED_SCOPE: missing or nonregular artifact " + gone[0] + " (base target)")
    try:
        trusted = base_components(src, BASE_REF)
    except (ValueError, KeyError, subprocess.SubprocessError, OSError):
        trusted = None  # aggregate data files then stay full
    selected = selection(changed, slugs, diff_reader(src, BASE_REF, HEAD_REF), trusted)
    projects = set(slugs if selected["mode"] == "full" else selected["projects"]) | set(extra_projects)
    batch_paths = [p for p in changed if p.startswith(BATCH_DIR)]
    envelopes = []
    if batch_paths:
        if len(batch_paths) != 1 or not (BATCH_FILE.fullmatch(batch_paths[0]) or CONTENT_FILE.fullmatch(batch_paths[0])):
            raise ValueError("UNSUPPORTED_SCOPE: exactly one added onboarding envelope required")
        path = batch_paths[0]
        if git(src, "ls-tree", base, "--", path):
            raise ValueError("UNSUPPORTED_SCOPE: onboarding envelope is not added")
        oid, raw = blob(src, HEAD_REF, path)
        bindings = list(envelope_bindings(src, HEAD_REF, path, raw))
        projects.update(binding["slug"] for binding in bindings)
        for binding in bindings:
            if binding["catalog"] != "community":
                continue
            try:
                if community_without_data(binding["slug"], blob(src, HEAD_REF, TABLE_PATH)[1], blob(src, HEAD_REF, RULES_PATH)[1],
                                          (blob(src, BASE_REF, TABLE_PATH)[1], blob(src, BASE_REF, RULES_PATH)[1])):
                    binding["refusalExpected"] = True
            except (ValueError, KeyError, TypeError, OSError, subprocess.SubprocessError):
                pass  # undecidable: the pair must then execute like any other project's
        envelopes.append({"path": path, "blob": oid, "mode": "100644", "digest": hashlib.sha256(raw).hexdigest(), "projects": bindings})
    if not projects <= set(slugs):
        raise ValueError("UNSUPPORTED_SCOPE: selected project target missing")
    return dict(schema=SCHEMA, head=head, base=base, run_id=run_id, mode=selected["mode"],
                source_tree=git(src, "rev-parse", head + "^{tree}"), projects=sorted(projects),
                envelopes=envelopes, extra_projects=sorted(set(extra_projects)),
                suites=["crd", "k8s", "bp325", "review", "rules"], kind="not_executed", db="not_executed",
                renewal_check=bool(selected.get("renewal_check")))


def environment_contract():
    path = os.environ.get("QA_BATCH_SCOPE_FILE", "")
    if not path:
        return None
    value = parse(Path(path).read_bytes())
    if digest(value) != os.environ.get("QA_BATCH_SCOPE_DIGEST"):
        raise ValueError("SCOPE_MISMATCH: frozen contract differs from trusted parent")
    return value


def required_pairs(contract):
    return [(p["slug"], p["proof"]["pair"]) for e in contract["envelopes"] for p in e["projects"]]


def validate(contract, scopes, cases, declarations):
    """Never let markers or a rewritten self-digest stand in for execution."""
    import qa_scope
    errors = qa_scope.bundle_errors(scopes, contract["head"], contract["base"], contract["run_id"])
    for suite in contract["suites"]:
        if not any(c.get("suite", "").split("-")[0] == suite for c in cases):
            errors.append("SCOPE_INCOMPLETE: missing suite " + suite)
    if contract.get("renewal_check"):
        # a diff that renews project-check rules is covered by the deterministic renewal check; its result is mandatory
        found = [c for c in cases if c.get("suite") == "rules" and c.get("key") == "renewal|summary"]
        if len(found) != 1 or found[0].get("error") is not False:
            errors.append("SCOPE_INCOMPLETE: renewal check result missing or errored")
    if not contract["envelopes"]:
        return errors
    for suite in ("crd", "k8s"):
        scope, declared = scopes.get(suite, {}), declarations.get(suite, {})
        if any(scope.get(k) != declared.get(k) for k in qa_scope.DECLARED_FIELDS):
            errors.append("SCOPE_MISMATCH: original declaration differs " + suite)
    crd = scopes.get("crd", {})
    required = {"crd-project|" + p for p in contract["projects"]}
    required.update(proof_target(project, pair) for project, pair in required_pairs(contract))
    if not required <= set(crd.get("required", [])) or not required <= set(crd.get("executed", [])):
        errors.append("SCOPE_INCOMPLETE: frozen required project/pair missing")
    # Every requested exact scan needs its original case, including failed cases.
    for target in crd.get("required", []):
        if target.startswith("crd|"):
            key = target[len("crd|"):]
        elif target.startswith(("crd-proof|", "crd-ceiling-probe|")):
            key = target
        else:
            continue
        matching = [c for c in cases if c.get("suite") == "crd" and c.get("key") == key]
        if len(matching) != 1:
            errors.append("SCOPE_INCOMPLETE: exact scan case missing or duplicated " + target)
    for target in scopes.get("k8s", {}).get("executed", []):
        suite, _, key = target.partition("|")
        if suite not in ("k8s-range", "k8s-single", "k8s-plan"):
            continue  # Version discovery and served-set inventories are metadata.
        matching = [c for c in cases if c.get("suite") == suite and c.get("key") == key]
        if len(matching) != 1:
            errors.append("SCOPE_INCOMPLETE: Kubernetes scan case missing or duplicated " + target)
    refusals = {p["slug"] for e in contract["envelopes"] for p in e["projects"] if p.get("refusalExpected") is True}
    for project, pair in required_pairs(contract):
        matching = [c for c in cases if c.get("suite") == "crd" and c.get("key") == proof_target(project, pair)]
        if len(matching) != 1:
            continue
        case = matching[0]
        detail = case.get("detail", {})
        if project in refusals:
            # a project without data: only the run answered "not checked" exactly, for this exact pair
            if (detail.get("proof_pair") != pair or detail.get("status") != REFUSED_STATUS
                    or not versions_of_pair(detail.get("versions"), pair)
                    or not exact_not_checked(project, detail.get("versions"), detail.get("exit"), detail.get("stdout"),
                                             detail.get("requested"))
                    or any(case.get(flag) is not False for flag in ("error", "wrongpass", "mismatch"))):
                errors.append("SCOPE_INCOMPLETE: project without data was not answered exactly as not checked")
            continue
        if (detail.get("proof_pair") != pair or type(detail.get("requested")) is not int or detail["requested"] <= 0
                or detail.get("executed") != detail["requested"] or case.get("error") is not False):
            errors.append("SCOPE_INCOMPLETE: exact proof pair did not execute completely")
    return errors


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", required=True)
    ap.add_argument("--head", required=True)
    ap.add_argument("--base", required=True)
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    try:
        value = freeze(args.src, args.head, args.base, args.run_id,
                       [p for p in os.environ.get("QA_PROJECTS", "").split(",") if p])
        Path(args.out).write_text(json.dumps(value, sort_keys=True) + "\n")
        print(digest(value))
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
        ap.exit(3, "SCOPE_INVALID: " + str(error) + "\n")
