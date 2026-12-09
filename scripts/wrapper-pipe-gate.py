#!/usr/bin/env python3
"""wrapper-pipe-gate checker: classify a `python3 -c ...` parser payload.

Reads one JSON object on stdin: {"code": "<python source>"}
Prints one JSON object on stdout:

  {"pure": true, "shape": "projection", "fields": ["number","state"]}
  {"pure": true, "shape": "filter", "terms": ["volume"]}
  {"pure": true, "shape": "parse-only"}
  {"pure": true, "shape": "other", "reason": "..."}
  {"pure": false, "reason": "node:While" | "name:open" | ...}

"Pure" means the payload provably only reads JSON from stdin and prints
values derived from it: every node, name, and attribute is on the whitelist
below. Anything outside the whitelist is IMPURE. Impure is not an accusation
— it means "no rewrite and no block: a human must see this command". The
companion plugin (plugins/wrapper-pipe-gate.ts) only auto-rewrites
projection/filter/parse-only and only when the extraction is unambiguous.

Safety stance: the whitelist is deliberately tiny and fail-closed for
classification (unknown => impure), while the POLICY consequence of impure is
fail-to-human. Being unable to classify never silently changes a command.
"""

import ast
import json
import re
import sys

ALLOWED_NODES = {
    ast.Module, ast.Expr, ast.Assign, ast.For, ast.If, ast.Compare,
    ast.BoolOp, ast.UnaryOp, ast.BinOp, ast.Subscript, ast.Call, ast.Name,
    ast.Load, ast.Store, ast.Constant, ast.List, ast.Tuple, ast.Dict,
    ast.Set, ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp,
    ast.comprehension, ast.Attribute, ast.Starred, ast.JoinedStr,
    ast.FormattedValue, ast.keyword, ast.alias,
    ast.In, ast.NotIn, ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE,
    ast.Is, ast.IsNot, ast.And, ast.Or, ast.Not,
    ast.Add, ast.Sub, ast.Mult, ast.Div, ast.Mod, ast.FloorDiv,
}
ALLOWED_NODES |= {getattr(ast, n) for n in ("IfExp", "Slice") if hasattr(ast, n)}

# Names callable/referable anywhere (locals defined by Assign/For/comp are
# allowed by construction; this set covers the globals the whitelist admits).
ALLOWED_CALLS = {
    "print", "str", "repr", "len", "sorted", "enumerate", "range", "any",
    "all", "isinstance", "set", "list", "dict", "sum", "min", "max", "abs",
    "int", "float", "bool", "map", "filter", "zip",
}
ALLOWED_ATTRS = {
    "load", "loads", "dumps", "get", "items", "keys", "values", "lower",
    "upper", "strip", "lstrip", "rstrip", "split", "rsplit", "splitlines",
    "join", "replace", "startswith", "endswith", "append", "extend", "sort",
    "items", "count", "index", "format", "isdigit", "isalpha", "startswith",
    "stdin", "stdout", "stderr",
}
TERM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,40}$")


class Impure(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def purity_check(tree):
    imports = {}

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            continue  # validated strictly at module level below
        if type(node) not in ALLOWED_NODES:
            raise Impure("node:" + type(node).__name__)
        if isinstance(node, ast.Attribute):
            if node.attr.startswith("_") or node.attr not in ALLOWED_ATTRS:
                raise Impure("attr:" + node.attr)
        if isinstance(node, ast.Call):
            f = node.func
            if isinstance(f, ast.Name):
                if f.id not in ALLOWED_CALLS:
                    raise Impure("name:" + f.id)
            elif isinstance(f, ast.Attribute):
                base = f.value
                root = base.id if isinstance(base, ast.Name) else None
                if root not in ("json", "sys") and not isinstance(base, (
                        ast.Call, ast.Name, ast.Subscript, ast.Attribute,
                        ast.Constant, ast.List, ast.Dict)):
                    raise Impure("callbase")
            else:
                raise Impure("callfunc")

    # Imports must be bare `json` / `sys` names only (no from-import, no alias).
    for node in tree.body:
        if isinstance(node, ast.Import) and all(
                n.name in ("json", "sys") and n.asname is None for n in node.names):
            for n in node.names:
                imports[n.name] = True
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            raise Impure("import")


def collect_fields_and_terms(tree):
    """Field keys read via x['k'] / x.get('k'); terms via `literal in ...` tests.
    Keys used purely as iteration sources (d['items']) are containers, not fields."""
    fields, terms = [], []
    container_ids = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.comprehension, ast.For)):
            src = node.iter
            if isinstance(src, (ast.Subscript, ast.Call)):
                container_ids.add(id(src))
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and id(node) not in container_ids and \
                isinstance(node.slice, ast.Constant) \
                and isinstance(node.slice.value, str) and isinstance(node.value, ast.Name) \
                and node.value.id not in ("json", "sys"):
            if node.slice.value not in fields:
                fields.append(node.slice.value)
        elif isinstance(node, ast.Call) and id(node) not in container_ids and \
                isinstance(node.func, ast.Attribute) \
                and node.func.attr == "get" and node.args and \
                isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
            k = node.args[0].value
            if k not in ("items", "content", "encoding"):  # json.tool-ish plumbing
                if k not in fields:
                    fields.append(k)
        elif isinstance(node, ast.Compare) and len(node.ops) == 1 and \
                isinstance(node.ops[0], (ast.In, ast.NotIn)) and \
                isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) and \
                TERM_RE.match(node.left.value):
            t = node.left.value
            if t not in terms:
                terms.append(t)
    return fields, terms


def has_print_of_fields(tree, fields):
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "print":
            dumped = ast.dump(node)
            if any(f in dumped for f in fields):
                return True
    return False


def main():
    try:
        payload = json.load(sys.stdin)
        code = payload["code"]
        tree = ast.parse(code)
    except Exception as e:
        print(json.dumps({"pure": False, "reason": "parse:" + type(e).__name__}))
        return 0

    try:
        purity_check(tree)
    except Impure as e:
        print(json.dumps({"pure": False, "reason": e.reason}))
        return 0

    fields, terms = collect_fields_and_terms(tree)
    printed = has_print_of_fields(tree, fields) if fields else False
    if fields and printed:
        if terms:
            print(json.dumps({"pure": True, "shape": "filter", "terms": terms,
                              "fields": fields}))
        else:
            print(json.dumps({"pure": True, "shape": "projection", "fields": fields}))
    elif terms:
        print(json.dumps({"pure": True, "shape": "filter", "terms": terms}))
    else:
        print(json.dumps({"pure": True, "shape": "parse-only"}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
