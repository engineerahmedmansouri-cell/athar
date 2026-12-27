#!/usr/bin/env python3
"""Dump a compact function-level index of a Python tree as JSON.

Used by athar's variant engine: every function with the call names, attribute
names and identifiers it contains, so a sink from a fix diff can be searched
across the rest of the project without a full static analyser.
"""
import ast
import json
import os
import sys

SKIP = {".git", "node_modules", "tests", "test", "__pycache__", ".tox", "build",
        "dist", "docs", "examples", "benchmarks", ".venv", "venv", "site-packages"}


def index(root):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP and not d.startswith(".")]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            full = os.path.join(dirpath, name)
            try:
                tree = ast.parse(open(full, encoding="utf-8", errors="replace").read())
            except Exception:
                continue
            rel = os.path.relpath(full, root)
            for node in ast.walk(tree):
                if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                calls, attrs, names = set(), set(), set()
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Call):
                        fn = sub.func
                        if isinstance(fn, ast.Attribute):
                            calls.add(fn.attr)
                            attrs.add(fn.attr)
                        elif isinstance(fn, ast.Name):
                            calls.add(fn.id)
                            names.add(fn.id)
                    elif isinstance(sub, ast.Attribute):
                        attrs.add(sub.attr)
                    elif isinstance(sub, ast.Name):
                        names.add(sub.id)
                out.append({
                    "file": rel,
                    "function": node.name,
                    "line": node.lineno,
                    "calls": sorted(calls),
                    "attrs": sorted(attrs),
                    "names": sorted(names),
                })
    return out


if __name__ == "__main__":
    print(json.dumps(index(sys.argv[1])))
