#!/usr/bin/env python3
"""Dump a structural index of a Python tree as JSON, for athar's variant and
data-flow passes.

For every function it records what a guard-and-sink analysis needs: parameters,
subscript writes (``obj[key] = value``), early-exit conditions, f-strings built
from a key, calls with their argument names, and simple assignments. At module
level it records imports and the names the module exports, so a sink can be
traced back to something a caller can actually reach.

This is an AST walk, not a type checker: it sees syntax, not values.
"""
import ast
import json
import os
import sys

SKIP = {".git", "node_modules", "tests", "test", "__pycache__", ".tox", "build",
        "dist", "docs", "examples", "benchmarks", ".venv", "venv", "site-packages",
        ".mypy_cache", "scripts", "perf"}


def names_in(node):
    out = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Name):
            out.append(sub.id)
    return out


def calls_in(node):
    out = []
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call):
            fn = sub.func
            if isinstance(fn, ast.Attribute):
                name = fn.attr
            elif isinstance(fn, ast.Name):
                name = fn.id
            else:
                name = None
            recv = None
            if isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name):
                recv = fn.value.id
            if name:
                args = []
                for a in sub.args:
                    if isinstance(a, ast.Name):
                        args.append(a.id)
                    elif isinstance(a, ast.Attribute):
                        args.append(a.attr)
                out.append({"name": name, "recv": recv, "line": getattr(sub, "lineno", 0), "args": args})
    return out


def exits(block):
    """True when the block ends in return/raise/continue/break."""
    if not block:
        return False
    last = block[-1]
    return isinstance(last, (ast.Return, ast.Raise, ast.Continue, ast.Break))


def index(root):
    functions = []
    modules = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP and not d.startswith(".")]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            full = os.path.join(dirpath, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            try:
                tree = ast.parse(open(full, encoding="utf-8", errors="replace").read())
            except Exception:
                continue
            mod = {"file": rel, "imports": [], "exports": [], "classes": []}
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom):
                    for alias in node.names:
                        mod["imports"].append({"local": alias.asname or alias.name,
                                               "name": alias.name,
                                               "module": node.module or "",
                                               "level": node.level or 0})
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        mod["imports"].append({"local": alias.asname or alias.name.split(".")[0],
                                               "name": alias.name, "module": alias.name, "level": 0})
                elif isinstance(node, ast.Assign):
                    for tgt in node.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == "__all__":
                            mod["exports"] = [n.value for n in ast.walk(node.value)
                                              if isinstance(n, ast.Constant) and isinstance(n.value, str)]
                elif isinstance(node, ast.ClassDef):
                    mod["classes"].append(node.name)
            modules[rel] = mod

            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                params = [a.arg for a in node.args.args] + [a.arg for a in node.args.kwonlyargs]
                if node.args.vararg:
                    params.append(node.args.vararg.arg)
                if node.args.kwarg:
                    params.append(node.args.kwarg.arg)

                sub_writes = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Subscript):
                                # keep the root object: `r.headers["X"] = v` writes into
                                # `r`, and the root is what taint has to follow
                                base = None
                                base_path = None
                                if isinstance(tgt.value, ast.Name):
                                    base = tgt.value.id
                                    base_path = tgt.value.id
                                elif isinstance(tgt.value, ast.Attribute):
                                    parts = []
                                    cur = tgt.value
                                    while isinstance(cur, ast.Attribute):
                                        parts.append(cur.attr)
                                        cur = cur.value
                                    if isinstance(cur, ast.Name):
                                        base = cur.id
                                        base_path = ".".join([cur.id] + list(reversed(parts)))
                                    else:
                                        base = tgt.value.attr
                                        base_path = tgt.value.attr
                                key = None
                                literal = False
                                s = tgt.slice
                                if isinstance(s, ast.Name):
                                    key = s.id
                                elif isinstance(s, ast.Attribute):
                                    key = s.attr
                                elif isinstance(s, ast.Constant) and isinstance(s.value, str):
                                    key = s.value
                                    literal = True
                                if base is not None:
                                    vnames = [n.id for n in ast.walk(sub.value) if isinstance(n, ast.Name)]
                                    sub_writes.append({"base": base, "base_path": base_path, "key": key,
                                                       "key_is_literal": literal,
                                                       "value_names": vnames,
                                                       "line": getattr(sub, "lineno", 0)})

                ifs = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.If):
                        try:
                            test_text = ast.unparse(sub.test)
                        except Exception:
                            test_text = ""
                        ifs.append({
                            "line": getattr(sub, "lineno", 0),
                            "test_text": test_text,
                            "names": names_in(sub.test),
                            "calls": calls_in(sub.test),
                            "literals": [n.value for n in ast.walk(sub.test)
                                         if isinstance(n, ast.Constant) and isinstance(n.value, str)],
                            "exits": exits(sub.body),
                        })

                fstrings = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.JoinedStr):
                        consts = [v.value for v in sub.values
                                  if isinstance(v, ast.Constant) and isinstance(v.value, str)]
                        has_call = any(isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Call)
                                       for v in sub.values)
                        fstrings.append({"line": getattr(sub, "lineno", 0),
                                         "names": names_in(sub),
                                         "calls": calls_in(sub),
                                         "attr_shape": any('="' in c for c in consts) and has_call})

                assigns = []
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Assign):
                        src = [n.id for n in ast.walk(sub.value) if isinstance(n, ast.Name)]
                        for tgt in sub.targets:
                            if isinstance(tgt, ast.Name):
                                assigns.append({"target": tgt.id, "from": src,
                                                "line": getattr(sub, "lineno", 0)})

                functions.append({
                    "file": rel,
                    "function": node.name,
                    "class": None,
                    "line": node.lineno,
                    "end": getattr(node, "end_lineno", node.lineno),
                    "params": params,
                    "calls": calls_in(node),
                    "names": sorted(set(names_in(node))),
                    "sub_writes": sub_writes,
                    "ifs": ifs,
                    "fstrings": fstrings,
                    "assigns": assigns,
                })

            # class context for methods: re-walk with the enclosing class name
            for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
                for item in cls.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        for fn in functions:
                            if fn["file"] == rel and fn["line"] == item.lineno and fn["class"] is None:
                                fn["class"] = cls.name

    return {"functions": functions, "modules": modules}


if __name__ == "__main__":
    print(json.dumps(index(sys.argv[1])))
