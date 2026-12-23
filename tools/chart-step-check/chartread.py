# SPDX-License-Identifier: AGPL-3.0-only
"""Reading of chart packages: safe unpacking, values, templates and schema.

A chart is untrusted input. Nothing here renders or runs anything. A values key
counts as unread only when no file of the package can be seen to read it; every
doubt counts as "maybe read".
"""

import gzip
import io
import json
import os
import re
import shutil
import tarfile
import tempfile

import yaml

MAX_UNPACKED = 200 * 1024 * 1024
MAX_MEMBERS = 20000
MAX_NEST = 4
MAX_PATHS = 100000
MAX_DEPTH = 40
MAX_FILE = 4 * 1024 * 1024
MAX_UNCLOSED = 50


class LOADER(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    pass


# A plain `=` (an enum value in some definitions) is a string to Kubernetes;
# PyYAML tags it "value" and cannot build it.
LOADER.add_constructor("tag:yaml.org,2002:value", lambda loader, node: node.value)


class Refused(Exception):
    """An input that cannot be read; the text is the reason."""


# ---- unpacking and documents -----------------------------------------------


def unpack(data, dest, budget):
    """Extracts a gzipped tar into dest. Only plain files and directories."""
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as gz:
        raw = gz.read(budget[0] + 1)
    if len(raw) > budget[0]:
        raise Refused("unpacked archive over size limit")
    budget[0] -= len(raw)
    tops = set()
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tar:
        for member in tar:
            budget[1] -= 1
            if budget[1] < 0:
                raise Refused("too many archive members")
            if member.type in (tarfile.XGLTYPE, tarfile.XHDTYPE):
                continue
            name = member.name
            while name.startswith("./"):
                name = name[2:]
            name = name.rstrip("/")
            if name in ("", "."):
                continue
            parts = name.split("/")
            if name.startswith("/") or "\\" in name or "\0" in name or ".." in parts:
                raise Refused("path escape in archive")
            if len(name) > 512:
                raise Refused("path too long in archive")
            target = os.path.join(dest, *parts)
            tops.add(parts[0])
            if member.isdir():
                os.makedirs(target, exist_ok=True)
            elif member.isreg():
                os.makedirs(os.path.dirname(target), exist_ok=True)
                with open(target, "xb") as out:
                    shutil.copyfileobj(tar.extractfile(member), out)
            else:
                raise Refused("link or special file in archive")
    return tops


SPLIT = re.compile(rb"^---(?:[ \t].*)?\r?$", re.M)


def parse_documents(data):
    """The YAML documents of a stream and how many of them did not parse."""
    docs, bad = [], 0
    for chunk in SPLIT.split(data):
        if not chunk.strip():
            continue
        try:
            doc = yaml.load(chunk, Loader=LOADER)
        except (yaml.YAMLError, ValueError, RecursionError, UnicodeError):
            bad += 1
            continue
        if doc is not None:
            docs.append(doc)
    return docs, bad


def load_yaml_file(path):
    try:
        with open(path, "rb") as handle:
            doc = yaml.load(handle.read(), Loader=LOADER)
    except (OSError, yaml.YAMLError, ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) else {}


# ---- values ----------------------------------------------------------------


def load_values(path, required):
    if not os.path.isfile(path):
        if required:
            raise Refused("no values.yaml")
        return {}
    try:
        with open(path, "rb") as handle:
            doc = yaml.load(handle.read(), Loader=LOADER)
    except (yaml.YAMLError, ValueError, RecursionError, UnicodeError):
        raise Refused("values.yaml does not parse")
    if doc is None:
        return {}
    if not isinstance(doc, dict):
        raise Refused("values.yaml is not a mapping")
    return doc


def paths(values):
    """{key path: default} through mappings only; a list is a leaf."""
    out = {}

    def walk(node, prefix):
        for key, val in node.items():
            path = prefix + (str(key),)
            out[path] = val
            if len(out) > MAX_PATHS or len(path) > MAX_DEPTH:
                raise Refused("values.yaml too large or too deep")
            if isinstance(val, dict):
                walk(val, path)

    walk(values, ())
    return out


def strings(node, seen=None):
    seen = set() if seen is None else seen
    if isinstance(node, str):
        yield node
    elif isinstance(node, (dict, list)) and id(node) not in seen:
        seen.add(id(node))
        for item in node.values() if isinstance(node, dict) else node:
            yield from strings(item, seen)


def dotted(path):
    return "".join(
        ('["%s"]' % p) if "." in p else ((("." if i else "") + p)) for i, p in enumerate(path)
    )


# ---- template scanning -----------------------------------------------------

TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|/\*.*?\*/|:=|[()|,=]|[^\s()|,="`:]+|:', re.S)


def actions(text):
    """Yields the body of each {{ }}; None once for an unterminated one."""
    i = unclosed = 0
    while True:
        start = text.find("{{", i)
        if start < 0:
            return
        j, n = start + 2, len(text)
        while j < n:
            c = text[j]
            if c == '"':
                j += 1
                while j < n and text[j] not in '"\n':
                    j += 2 if text[j] == "\\" else 1
                j += 1
            elif c == "`":
                end = text.find("`", j + 1)
                j = n if end < 0 else end + 1
            elif text.startswith("/*", j):
                end = text.find("*/", j + 2)
                j = n if end < 0 else end + 2
            elif text.startswith("}}", j):
                break
            else:
                j += 1
        if j >= n:
            # Each one costs a pass over the rest of the text.
            unclosed += 1
            if unclosed > MAX_UNCLOSED:
                raise Refused("too many unclosed template actions")
            yield None
            i = start + 2
            continue
        body = text[start + 2:j]
        if body.startswith("-"):
            body = body[1:]
        if body.endswith("-"):
            body = body[:-1]
        yield body
        i = j + 2


def tokens_of(body):
    return [t for t in TOKEN.findall(body) if not t.startswith("/*")]


def literal(token):
    return token[1:-1] if len(token) > 1 and token[0] in '"`' else None


class Refs:
    """References of one scope: (path, kind); kind is whole, cond or sub."""

    def __init__(self):
        self.found = set()
        self.includes = set()
        self.dynamic = False


IDENT = re.compile(r"\w+")


def values_ref(token, aliases):
    """(subchart names, path under Values) when the token names Values."""
    if not token or token[0] not in ".$":
        return None
    parts = token.split(".")
    if parts[0] in aliases:
        return (), tuple(p for p in parts[1:] if p)
    if "Values" not in parts:
        return None
    at = parts.index("Values")
    subs = ()
    if "Subcharts" in parts[:at]:
        subs = tuple(parts[parts.index("Subcharts") + 1:at])
    path = []
    for part in parts[at + 1:]:
        # A part that is no field name (a format verb) ends what is known.
        if part and not IDENT.fullmatch(part):
            break
        if part:
            path.append(part)
    return subs, tuple(path)


def call_head(tokens, at):
    """The function of the call that holds tokens[at], and its position."""
    depth = 0
    i = at - 1
    while i >= 0:
        t = tokens[i]
        if t == ")":
            depth += 1
        elif t == "(":
            if depth == 0:
                break
            depth -= 1
        elif depth == 0 and t in ("|", ":=", "="):
            break
        i -= 1
    head = i + 1
    while head < at and tokens[head] in ("if", "else", "with", "range"):
        head += 1
    return (tokens[head] if head < at else ""), head


def extend(tokens, at, base):
    """Narrows a reference used by index, get, hasKey, pluck or dig."""
    before = tokens[at - 1] if at else ""
    if before in ("index", "get", "hasKey"):
        path = base
        for t in tokens[at + 1:]:
            word = literal(t)
            if word is None:
                break
            path += (word,)
            if before != "index":
                break
        return path
    head, pos = call_head(tokens, at)
    middle = [literal(t) for t in tokens[pos + 1:at]]
    if middle and None not in middle:
        if head == "pluck" and len(middle) == 1:
            return base + (middle[0],)
        if head == "dig" and len(middle) > 1:
            return base + tuple(middle[:-1])
    return base


def is_condition(tokens):
    if tokens[:1] == ["if"]:
        rest = tokens[1:]
    elif tokens[:2] == ["else", "if"]:
        rest = tokens[2:]
    else:
        return False
    return all(t in ("and", "or", "not", "(", ")", "true", "false") or t[0] in ".$" for t in rest) and not any(
        t in (":=", "=") for t in rest)


def scan_action(tokens, aliases, refs):
    if len(tokens) == 3 and tokens[0][0] == "$" and tokens[1] in (":=", "="):
        found = values_ref(tokens[2], aliases)
        if found == ((), ()):
            return  # an alias of .Values; its uses are read where they are
    condition = bool(tokens) and is_condition(tokens)
    for i, token in enumerate(tokens):
        if token in ("include", "template", "block"):
            name = literal(tokens[i + 1]) if i + 1 < len(tokens) else None
            if name is None:
                refs.dynamic = True
            else:
                refs.includes.add(name)
            continue
        word = literal(token)
        if word is not None:
            if "{{" in word:
                scan_text(word.replace('\\"', '"'), refs)
            elif word == "Values":
                head, _ = call_head(tokens, i)
                if head not in ("dict", "set", "merge"):
                    refs.found.add(((), (), "whole"))
            continue
        if token[0] not in ".$":
            continue
        if "Subcharts" in token.split(".") and "Values" not in token.split("."):
            refs.found.add((("*",), (), "whole"))
        found = values_ref(token, aliases)
        if found is None:
            continue
        subs, path = found
        if not path and i and literal(tokens[i - 1]) == "Values" and call_head(tokens, i - 1)[0] in ("dict", "set"):
            continue  # a context rebuilt with the same values
        narrowed = extend(tokens, i, path)
        refs.found.add((subs, narrowed, "cond" if condition else "whole"))


def alias_names(text):
    names = set()
    for body in actions(text):
        tokens = tokens_of(body) if body is not None else []
        if len(tokens) == 3 and tokens[0][0] == "$" and tokens[1] in (":=", "="):
            if values_ref(tokens[2], names) == ((), ()):
                names.add(tokens[0])
    return names


def scan_text(text, own, defines=None):
    """Adds references to own, or to the define block that holds them."""
    aliases = alias_names(text)
    stack = []
    for body in actions(text):
        if body is None:
            own.found.add(((), (), "whole"))
            continue
        tokens = tokens_of(body)
        if not tokens:
            continue
        if tokens[0] in ("define", "block") and defines is not None:
            name = literal(tokens[1]) if len(tokens) > 1 else None
            target = defines.setdefault(name, Refs())
            if tokens[0] == "block":
                scan_action(tokens, aliases, stack[-1] if stack else own)
            stack.append(target)
            if tokens[0] == "block":
                scan_action(tokens[2:], aliases, target)
            continue
        current = stack[-1] if stack else own
        if tokens[0] in ("if", "range", "with"):
            stack.append(current)
        elif tokens[0] == "end":
            if stack:
                stack.pop()
            continue
        scan_action(tokens, aliases, current)


# ---- one package -----------------------------------------------------------

NOT_TEMPLATED = re.compile(r"^(values.*\.ya?ml|values\.schema\.json|chart\.(yaml|lock)|requirements\.(yaml|lock))$", re.I)


class Chart:
    def __init__(self, prefix, root):
        self.prefix = prefix
        self.root = root
        self.own = Refs()
        self.defines = {}
        self.values = {}
        self.schema = None


def dependencies(root):
    meta = load_yaml_file(os.path.join(root, "Chart.yaml"))
    deps = meta.get("dependencies")
    if deps is None:
        deps = load_yaml_file(os.path.join(root, "requirements.yaml")).get("dependencies")
    return [d for d in deps or [] if isinstance(d, dict) and d.get("name")]


def read_schema(root):
    path = os.path.join(root, "values.schema.json")
    if not os.path.isfile(path):
        return None
    try:
        with open(path, "rb") as handle:
            doc = json.loads(handle.read())
    except (ValueError, RecursionError):
        raise Refused("values.schema.json does not parse")
    return doc if isinstance(doc, dict) else {}


def load_package(root, scratch, prefix=(), depth=0, charts=None, missing=None, budget=None):
    """All chart instances of a package, and the dependencies it does not carry."""
    charts = [] if charts is None else charts
    missing = set() if missing is None else missing
    budget = [MAX_UNPACKED, MAX_MEMBERS] if budget is None else budget
    if depth > MAX_NEST or len(charts) > 500:
        raise Refused("charts nested too deep or too many")
    chart = Chart(prefix, root)
    charts.append(chart)
    chart.values = load_values(os.path.join(root, "values.yaml"), required=not prefix)
    chart.schema = read_schema(root)
    for base, dirs, files in os.walk(root):
        dirs.sort()
        if base == root:
            dirs[:] = [d for d in dirs if d not in ("charts", "crds")]
        for name in sorted(files):
            if NOT_TEMPLATED.match(name) or name.lower().startswith("readme") or name.endswith(".md"):
                continue
            path = os.path.join(base, name)
            if os.path.getsize(path) > MAX_FILE:
                if os.path.relpath(path, root).startswith("templates" + os.sep):
                    raise Refused("template over size limit")
                chart.own.found.add(((), (), "whole"))  # unread, so it may read anything
                continue
            with open(path, "rb") as handle:
                text = handle.read().decode("utf-8", "replace")
            if "{{" in text:
                scan_text(text, chart.own, chart.defines)
    deps = dependencies(root)
    for dep in deps:
        for cond in str(dep.get("condition") or "").split(","):
            if cond.strip():
                chart.own.found.add(((), tuple(cond.strip().split(".")), "whole"))
        for tag in dep.get("tags") or []:
            chart.own.found.add(((), ("tags", str(tag)), "whole"))
    carried = set()
    subdir = os.path.join(root, "charts")
    for entry in sorted(os.listdir(subdir)) if os.path.isdir(subdir) else []:
        path = os.path.join(subdir, entry)
        roots = []
        if os.path.isdir(path):
            roots = [path]
        elif entry.endswith((".tgz", ".tar.gz")):
            dest = tempfile.mkdtemp(dir=scratch)
            with open(path, "rb") as handle:
                roots = [os.path.join(dest, top) for top in sorted(unpack(handle.read(), dest, budget))]
        for sub in roots:
            meta = load_yaml_file(os.path.join(sub, "Chart.yaml"))
            name = str(meta.get("name") or os.path.basename(sub))
            carried.add(name)
            aliases = [str(d.get("alias") or d["name"]) for d in deps if str(d["name"]) == name]
            for alias in aliases or [name]:
                load_package(sub, scratch, prefix + (alias,), depth + 1, charts, missing, budget)
    for dep in deps:
        if str(dep["name"]) not in carried:
            missing.add(prefix + (str(dep.get("alias") or dep["name"]),))
    return charts, missing


def scope_refs(charts):
    """{(absolute path, kind)} with the scope each reference is read in."""
    named = {}
    for chart in charts:
        for name, refs in chart.defines.items():
            named.setdefault(name, []).append(refs)
    out = set()
    for chart in charts:
        value_strings = Refs()
        for text in strings(chart.values):
            if "{{" in text:
                scan_text(text, value_strings)
        # A named template is read with the values of whoever includes it.
        queue = [chart.own, value_strings] + list(chart.defines.values())
        seen, every = set(), False
        while queue:
            refs = queue.pop()
            if id(refs) in seen:
                continue
            seen.add(id(refs))
            wanted = set(refs.includes)
            if refs.dynamic and not every:
                every = True
                wanted = set(named)
            for name in wanted:
                queue.extend(named.get(name, []))
            for subs, path, kind in refs.found:
                if subs[:1] == ("*",):
                    for other in charts:
                        if len(other.prefix) > len(chart.prefix):
                            out.add((other.prefix, kind))
                    continue
                prefix = chart.prefix + subs
                out.add((prefix + path, kind))
                if path[:1] == ("global",) or not path:
                    out.add((("global",) + path[1:], kind) if path else (("global",), kind))
        if value_strings.found:
            for other in charts:
                if len(other.prefix) > len(chart.prefix):
                    out |= {(other.prefix + p, k) for _, p, k in value_strings.found}
    return out


def read_reason(key, refs, scopes):
    """How a key may be read: "direct", "parent-whole", "values-whole" or None."""
    below = None
    for ref, kind in refs:
        if ref[:len(key)] == key:
            return "direct"
        if kind == "whole" and key[:len(ref)] == ref:
            reason = "values-whole" if ref in scopes else "parent-whole"
            below = reason if below != "parent-whole" else below
    return below


# ---- schema ----------------------------------------------------------------

UNREAD_KEYWORDS = ("allOf", "anyOf", "oneOf", "not", "if", "dependencies", "dependentSchemas")


def resolve(schema, node):
    for _ in range(20):
        if not isinstance(node, dict) or "$ref" not in node:
            return node
        ref = node["$ref"]
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return None
        target = schema
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            target = target.get(part) if isinstance(target, dict) else None
        node = target
    return None


def schema_verdict(schema, key):
    """refuses, accepts or unclear: does the schema admit this key path?"""
    node = schema
    for part in key:
        node = resolve(schema, node)
        if node is True:
            return "accepts"
        if not isinstance(node, dict) or any(k in node for k in UNREAD_KEYWORDS):
            return "unclear"
        props = node.get("properties") or {}
        patterns = node.get("patternProperties") or {}
        if part in props:
            node = props[part]
            continue
        hit = None
        for pattern, sub in patterns.items():
            try:
                if re.search(pattern, part):
                    hit = sub
                    break
            except re.error:
                return "unclear"
        if hit is not None:
            node = hit
            continue
        extra = node.get("additionalProperties", True)
        if extra is False:
            return "refuses"
        if not isinstance(extra, dict):
            return "accepts"
        node = extra
    return "accepts"


# ---- one pair --------------------------------------------------------------


def analyze(old_dir, new_dir):
    """What happens to each default key of the old package in the new one."""
    old = paths(load_values(os.path.join(old_dir, "values.yaml"), required=True))
    with tempfile.TemporaryDirectory() as scratch:
        charts, missing = load_package(new_dir, scratch)
        new = paths(charts[0].values)
        refs = scope_refs(charts)
        scopes = {c.prefix for c in charts}
        sub_defaults = set()
        for chart in charts[1:]:
            sub_defaults |= {chart.prefix + p for p in paths(chart.values)}
    absent = [k for k in old if k not in new]
    absent_set = set(absent)
    added = [k for k in new if k not in old]
    keys = {}
    for key in absent:
        reason = read_reason(key, refs, scopes)
        if key in sub_defaults:
            status = "subchart-default"
        elif reason:
            status = "read"
        elif any(key[:len(m)] == m for m in missing) or (missing and key[0] == "global"):
            status = "dependency-not-carried"
        else:
            status = "gone"
        keys[key] = {
            "status": status,
            "reason": reason or "",
            "topmost": key[:-1] not in absent_set,
            "renames": [dotted(p) for p in added if p[-1] == key[-1]][:3],
        }
    return keys
