# SPDX-License-Identifier: AGPL-3.0-only
"""Which template files of a chart can be affected by a `lookup`.

The answer is an over-approximation from the text: a file is named when it, a
helper it calls (through any number of helpers), a file it includes, a name
built at run time or a string it evaluates can reach a lookup. When the result
of a lookup may move to other templates through shared values, or the text
cannot be followed, no answer is given. Nothing is rendered or run.

Limit: a template that builds the words `lookup` or `include` from pieces is
not traced.
"""

import os
import re

import yaml

import chartread

ACTION =re.compile(r'\{\{((?:"(?:\\.|[^"\\\n])*"|`[^`]*`|/\*.*?\*/|[^"`}/]|\}(?!\})|/(?!\*))*)\}\}', re.S)
LITERAL = re.compile(r'"(?:\\.|[^"\\\n])*"|`[^`]*`|\'(?:\\.|[^\'\\\n])*\'|/\*.*?\*/', re.S)
WORD = r"(?<![.\w$])(?:%s)(?![\w])"
LOOKUP = re.compile(WORD % "lookup")
TPL = re.compile(WORD % "tpl")
MUTATOR = re.compile(r"(?<![.\w$])(set|unset|merge|mergeOverwrite|mustMerge|mustMergeOverwrite)(?![\w])\s*")
FRESH = r"\(?\s*(?:dict|deepCopy)(?![\w])"
ASSIGN = re.compile(r"(\$\w+)\s*:?=(?!=)\s*(.*)", re.S)
# A value that shares nothing with what it was made from; `dict` is new only at its top.
DEEP = re.compile(r"\(?\s*(?:deepCopy|fromYaml|fromJson|mustFromJson)(?![\w])|"
                  r".*\|\s*(?:fromYaml|fromJson|mustFromJson)\s*$", re.S)
SHALLOW = re.compile(r"\(?\s*dict(?![\w])")
# A part of a new value: pick and omit of one are new too.
PART_OF_DEEP = re.compile(r"\(\s*(?:pick|omit)\s*\([^()]*(?:\([^()]*\)[^()]*)*"
                          r"(?<![.\w$])(?:deepCopy|fromYaml|fromJson|mustFromJson)(?![\w])")
DEEP_LEVEL, SHALLOW_LEVEL, SHARED_LEVEL = 2, 1, 0
FIELD = re.compile(r"\.(\w+)")
ALL_VALUES = re.compile(r"\.Values(?![.\w])")
BUILDER = re.compile(WORD % "printf|print|cat|replace|b64dec|join|nospace|repeat|substr")
CALL = re.compile(r"(?<![.\w$])(include|template|block)(?![\w])\s*")
BY_PATH = re.compile(r"\(\s*(?:print\s+\$?\.Template\.BasePath\s+§(\d+)|"
                     r"printf\s+§(\d+)\s+\$?\.Template\.BasePath)\s*\)")
BY_NAME = re.compile(r"§(\d+)")
SUSPECT = re.compile(WORD % "lookup|include|template|tpl")
MAX_FILE = 4 * 1024 * 1024
MAX_STRINGS = 20000
# Each `{{` that does not close costs one more pass over the rest of the text.
MAX_UNCLOSED = 50
# Something read or walked whole that may be the top map: `.` or `$` by itself.
ROOT_USE = (r"(?<![.\w$])(?:toYaml|toJson|toPrettyJson|toRawJson|mustToJson|toToml|toString|deepCopy|keys|values|"
            r"pluck|printf|print|println|quote|squote)\s+%(top)s(?![\w.])|"
            r"(?<![.\w$])range\s+(?:\$\w+\s*(?:,\s*\$\w+\s*)?:=\s*)?%(top)s(?![\w.])|"
            r"(?:^|\(|:=)\s*%(top)s(?![\w.])\s*(?:\||\)|$)")
DOT_USE = re.compile(ROOT_USE % {"top": r"\."})
DOLLAR_USE = re.compile(ROOT_USE % {"top": r"\$"})
VALUES_PATH = re.compile(r"\$?\.Values((?:\.\w+)*)\s*$")


class Unclosed(chartread.Refused):
    pass


def actions(text):
    """The matches of ACTION in text, as finditer gives them, in bounded time."""
    at, unclosed = text.find("{{"), 0
    while at >= 0:
        match = ACTION.match(text, at)
        if match:
            yield match
            at = text.find("{{", match.end())
            continue
        unclosed += 1
        if unclosed > MAX_UNCLOSED:
            raise Unclosed("too many unclosed template actions")
        at = text.find("{{", at + 1)


class Unit:
    """One define, one template file outside its defines, or one string."""

    def __init__(self):
        self.lookup = self.dynamic = self.tpl = self.built = self.all_values = False
        self.tpl_variable = self.all_root = False
        self.defines, self.paths = set(), set()
        self.words = set()  # field names and strings this unit may read by name
        self.fresh = {}  # variable: how new the least new value it was given is
        self.alias = {}  # variable: the values path it stands for, or None
        self.writes = []  # (target, keys of the written path or None, whether the target may be the top)

    def changes(self):
        """(keys of shared maps this unit writes, the target of a write whose place is not known)."""
        keys, unknown = set(), ""
        for target, names, top in self.writes:
            name, dot, rest = target.partition(".")
            if name.startswith("$") and self.fresh.get(name, SHARED_LEVEL) >= (DEEP_LEVEL if dot else SHALLOW_LEVEL):
                continue
            below = None
            if names is not None:
                path = VALUES_PATH.match(target)
                if path:
                    below = path.group(1).split(".")[1:]
                elif target in (".", "$"):
                    below = [] if top else None
                elif name.startswith("$") and self.alias.get(name) is not None:
                    below = self.alias[name] + [p for p in rest.split(".") if p]
            if below is None:
                unknown = target or "(an expression)"
            else:
                keys |= names | set(below)
        return keys, unknown


class Trace:
    def __init__(self):
        self.files, self.defines, self.strings = {}, {}, []
        self.other = []  # files that are no templates; a template can only read them through .Files
        self.problems = set()
        self.queue = []
        self.charts = set()  # names of the sub charts: a parent reads their values under them

    # ---- reading ---------------------------------------------------------

    def read(self, text, unit, in_string=False, in_file=False):
        """Adds what the actions of text do to unit, or to the define they are in."""
        current, stack, last, left = unit, [], 0, []
        try:
            matches = list(actions(text))
        except Unclosed as bad:
            self.problems.add(str(bad))
            return
        for match in matches:
            left.append(text[last:match.start()])
            last = match.end()
            body = match.group(1).strip("- \t\r\n")
            if body.startswith("/*") or not body:
                continue
            literals = []

            def keep(found):
                if found.group(0).startswith("/*"):
                    return " "
                literals.append(found.group(0)[1:-1])
                return "§%d" % (len(literals) - 1)

            code = LITERAL.sub(keep, body)
            first = re.match(r"\w*", code)
            word = first.group(0)
            # Inside with or range `.` is something else, except after else.
            moved = any(kind in ("with", "range") for kind, _ in stack)
            top = in_file and not any(kind == "define" or kind == "block" for kind, _ in stack)
            if word in ("define", "block"):
                name = literals[0] if literals else ""
                if word == "block":
                    current.defines.add(name)
                    # The pipeline runs where the block stands.
                    pipeline = re.sub(r"^block\s*§\d+", "", code)
                    self.action(pipeline, literals, current, moved, top)
                stack.append((word, current))
                current = self.defines.setdefault(name, Unit())
            elif word in ("if", "with", "range"):
                stack.append((word, None))
            elif word == "else" and stack and stack[-1][0] in ("with", "range"):
                stack[-1] = ("if", None)
            elif word == "end":
                if not stack:
                    if not in_string:
                        self.problems.add("a template does not balance")
                    continue
                kind, before = stack.pop()
                if kind in ("define", "block"):
                    current = before
            if word not in ("define", "block"):
                self.action(code, literals, current, moved, top)
            for literal in literals:
                if "{{" in literal and SUSPECT.search(literal):
                    self.queue.append(literal.replace('\\"', '"'))
        left.append(text[last:])
        # A string may quote braces; a template action left unread may not.
        if not in_string and any(SUSPECT.search(piece)
                                 for piece in re.findall(r"\{\{(?:(?!\}\})[^\x00])*", "\x00".join(left))):
            self.problems.add("a template action is not understood")

    def action(self, code, literals, unit, moved, top):
        """moved: `.` is not what the unit was given. top: the unit is a template file, so `$` is the top."""
        unit.lookup |= bool(LOOKUP.search(code))
        unit.all_values |= bool(ALL_VALUES.search(code))
        unit.all_root |= bool(DOLLAR_USE.search(code)) or not moved and bool(DOT_USE.search(code))
        unit.built |= bool(BUILDER.search(code))
        unit.words.update(FIELD.findall(code), literals)
        for name, value in ASSIGN.findall(code):
            level = DEEP_LEVEL if DEEP.match(value) else SHALLOW_LEVEL if SHALLOW.match(value) else SHARED_LEVEL
            unit.fresh[name] = min(unit.fresh.get(name, DEEP_LEVEL), level)
            path = VALUES_PATH.match(value)
            stands = path.group(1).split(".")[1:] if path else None
            known = unit.alias.get(name, [])
            unit.alias[name] = None if stands is None or known is None else known + stands
        for change in MUTATOR.finditer(code):
            rest = code[change.end():]
            if re.match(FRESH, rest) or PART_OF_DEEP.match(rest) or re.match(r"\(\s*set(?![\w])", rest):
                continue  # a new map; for a chain of sets the inner one names the target
            target = re.match(r"[^\s()]*", rest).group(0)
            # Only a write of one literal key says what else may see it.
            known = change.group(1) in ("set", "unset") and re.match(r"\S+\s+§\d", rest)
            may_be_top = top and (target == "$" or not moved)
            unit.writes.append((target, set(literals) if known else None, may_be_top))
        if TPL.search(code):
            unit.tpl = True
            unit.tpl_variable |= bool(re.search(r"\$\w", code))
        for call in CALL.finditer(code):
            rest = code[call.end():]
            path, name = BY_PATH.match(rest), BY_NAME.match(rest)
            if path:
                unit.paths.add(literals[int(path.group(1) or path.group(2))].replace("%s", "", 1).lstrip("/"))
            elif name:
                unit.defines.add(literals[int(name.group(1))])
            else:
                unit.dynamic = True

    def string(self, text):
        if "{{" not in text:
            return
        if len(self.strings) >= MAX_STRINGS:
            self.problems.add("too many strings with actions")
            return
        unit = Unit()
        self.strings.append(unit)
        self.read(text, unit, in_string=True)

    def values(self, node, depth=0):
        if depth > 40:
            self.problems.add("values too deep")
        elif isinstance(node, str):
            self.string(node)
        elif isinstance(node, dict):
            for key, child in node.items():
                self.values(key, depth + 1)
                self.values(child, depth + 1)
        elif isinstance(node, list):
            for child in node:
                self.values(child, depth + 1)

    def text_of(self, path):
        try:
            if os.path.getsize(path) > MAX_FILE:
                self.problems.add("a chart file is too large to read")
                return ""
            with open(path, "rb") as handle:
                return handle.read().decode("utf-8", "replace").replace("\r\n", "\n")
        except OSError:
            self.problems.add("a chart file cannot be read")
            return ""

    def chart(self, root, label_prefix, library):
        for folder, dirs, files in os.walk(root):
            dirs.sort()
            inside = os.path.relpath(folder, root).split(os.sep)[0]
            if folder == root:
                dirs[:] = [d for d in dirs if d not in ("charts", "crds")]
            for name in sorted(files):
                path = os.path.join(folder, name)
                if inside == "templates":
                    label = label_prefix + os.path.relpath(path, root)
                    unit = self.files[label] = Unit()
                    unit.rendered = not library and not name.startswith("_") and name != "NOTES.txt"
                    self.read(self.text_of(path), unit, in_file=True)
                elif name not in ("Chart.yaml", "values.yaml", "values.schema.json"):
                    self.other.append(path)

    # ---- following -------------------------------------------------------

    def called(self, unit):
        """The units this one calls by a literal name or path."""
        out = [self.defines[n] for n in unit.defines if n in self.defines]
        for path in unit.paths:
            suffix = "templates/" + path
            out += [u for label, u in self.files.items() if label == suffix or label.endswith("/" + suffix)]
        return out

    def affected(self):
        """(labels of rendered files a lookup can reach, why they cannot be named or "")."""
        code = list(self.files.values()) + list(self.defines.values())
        if any("Files" in u.words for u in code):
            for path in self.other:
                self.string(self.text_of(path))
        while self.queue:
            self.string(self.queue.pop())
        if not any(u.tpl for u in list(self.files.values()) + list(self.defines.values())):
            self.strings = []  # a string is run only when a template evaluates it
        units = list(self.files.values()) + list(self.defines.values()) + self.strings
        if not any(u.lookup for u in units):
            # Nothing to follow; an unread part may still hide one.
            return set(), " and ".join(sorted(self.problems))
        if self.problems:
            return set(), " and ".join(sorted(self.problems))
        reach = {u for u in units if u.lookup or u.dynamic}
        while True:
            strings = any(u in reach for u in self.strings)
            more = {u for u in units if u not in reach and (
                any(c in reach for c in self.called(u)) or u.tpl and (u.built or u.tpl_variable or strings))}
            if more:
                reach |= more
                continue
            # A shared key written near a looked up value takes it to every reader of the key.
            keys = set()
            order = list(self.defines.values()) + list(self.files.values()) + self.strings
            near = self.near(reach)
            for unit in [u for u in order if u in near]:
                written_keys, unknown = unit.changes()
                if unknown:
                    where = next((n for n, u in list(self.defines.items()) + list(self.files.items()) if u is unit),
                                 "a string")
                    return set(), "shared values are changed under no known key near a looked up value (%s in %s)" % (
                        unknown, where)
                if unit.writes and written_keys:
                    keys |= written_keys | self.charts
            more = {u for u in units if u not in reach and keys and (u.all_values or u.all_root or u.words & keys)}
            if not more:
                return {label for label, u in self.files.items() if u.rendered and u in reach}, ""
            reach |= more

    def near(self, reach):
        """The reaching units and what they call, which may receive the looked up value."""
        near, todo = set(), list(reach)
        while todo:
            unit = todo.pop()
            if unit in near:
                continue
            near.add(unit)
            todo += self.called(unit)
            if unit.dynamic:
                todo += list(self.defines.values())
            if unit.tpl:
                todo += [u for u in self.strings if u in reach]
        return near


def affected(charts, user_values=None):
    """(affected file labels, all template file labels, why not or "") for one package.

    charts: (root, label prefix, is a library, default values) of each of its charts.
    """
    trace = Trace()
    for root, prefix, library, values in charts:
        trace.charts.update(prefix.split("/")[1::2])
        trace.chart(root, prefix, library)
        trace.values(values)
    if user_values:
        try:
            with open(user_values, "rb") as handle:
                trace.values(yaml.load(handle.read(MAX_FILE), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)))
        except (OSError, yaml.YAMLError, ValueError, RecursionError):
            trace.problems.add("the values file cannot be read")
    labels, why = trace.affected()
    return labels, set(trace.files), why
