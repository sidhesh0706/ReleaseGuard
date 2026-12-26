"""Conservative endpoint inventory and verification of built-in demo contracts.

Imported source is inspected as data. Only the two bundled fixtures run.
"""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import PurePosixPath

from engine import safe_label

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
ROUTE = re.compile(r"""\b(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['"](/[^'"]*)['"]""", re.I)
NEXT_METHOD = re.compile(r"\bexport\s+(?:async\s+)?(?:function|const)\s+(GET|POST|PUT|PATCH|DELETE)\b")
CONTROL = re.compile(r"\b(?:auth(?:enticate|orize|entication|orization)?|require_?auth|require_?admin|check_?permission|current_?user|get_?user|owner_?id|session|is_?admin)\b", re.I)
PRIVATE = re.compile(r"document|record|project|customer|account|profile|user|order|invoice|payment|file", re.I)
ADMIN = re.compile(r"\badmin\b", re.I)


def inventory(files):
    """Return discovered endpoint candidates and source locations."""
    endpoints = []
    unsupported = []

    def add(path, method, route, number, lines, provenance):
        if len(endpoints) >= 201:
            return
        if len(route) > 180 or "?" in route or "#" in route:
            return
        endpoints.append({
            "id": "endpoint:" + hashlib.sha256(f"{path}:{number}:{method}:{route}".encode()).hexdigest()[:20],
            "file": safe_label(path), "line": number, "method": method,
            "route": safe_label(route), "provenance": provenance,
            "control_hint": bool(CONTROL.search(lines)),
        })

    for path, source in sorted(files.items()):
        suffix = PurePosixPath(path).suffix.lower()
        if suffix == ".py":
            try:
                tree = ast.parse(source)
            except (SyntaxError, RecursionError, ValueError):
                unsupported.append(safe_label(path))
                continue
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for decorator in node.decorator_list:
                        if (isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute)
                                and decorator.func.attr.lower() in {m.lower() for m in METHODS}
                                and decorator.args and isinstance(decorator.args[0], ast.Constant)
                                and isinstance(decorator.args[0].value, str)):
                            add(path, decorator.func.attr.upper(), decorator.args[0].value,
                                decorator.lineno, ast.get_source_segment(source, node) or "", "Python AST")
                if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
                    test = node.test
                    if (isinstance(test.left, ast.Name) and test.left.id == "path"
                            and len(test.ops) == 1 and isinstance(test.ops[0], ast.Eq)
                            and isinstance(test.comparators[0], ast.Constant)
                            and isinstance(test.comparators[0].value, str)
                            and test.comparators[0].value.startswith("/api/")):
                        add(path, "GET", test.comparators[0].value, node.lineno,
                            ast.get_source_segment(source, node) or "", "Python AST")
        elif suffix in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            parts = PurePosixPath(path).parts
            if "api" in parts and PurePosixPath(path).stem == "route":
                route = "/" + "/".join(parts[parts.index("api"):-1])
                for match in NEXT_METHOD.finditer(source):
                    add(path, match[1], route, source.count("\n", 0, match.start()) + 1, source, "Next.js convention")
            for match in ROUTE.finditer(source):
                add(path, match[1].upper(), match[2], source.count("\n", 0, match.start()) + 1, source, "Express route pattern")
    return endpoints[:200], unsupported, len(endpoints) > 200


def database_inventory(files):
    """Recognize Supabase migration candidates and RLS statements without executing SQL."""
    tables = {}
    name = r'([A-Za-z_][\w]*(?:\.[A-Za-z_][\w]*)?)'
    declarations = re.compile(r"\bCREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + name, re.I)
    enable = re.compile(r"\bALTER\s+TABLE\s+(?:ONLY\s+)?" + name + r"\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY", re.I)
    disable = re.compile(r"\bALTER\s+TABLE\s+(?:ONLY\s+)?" + name + r"\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY", re.I)
    policy = re.compile(r'\bCREATE\s+POLICY\s+(?:"[^"]+"|\w+)\s+ON\s+' + name, re.I)
    for path, source in sorted(files.items()):
        if not path.lower().endswith(".sql") or "supabase/" not in path.lower():
            continue
        # Comments are excluded; complex quoted identifiers are unsupported.
        source = re.sub(r"--[^\n]*|/\*[\s\S]*?\*/", lambda match: re.sub(r"[^\n]", " ", match[0]), source)
        for match in declarations.finditer(source):
            table = match[1].lower()
            tables.setdefault(table, {"table": table, "file": safe_label(path),
                "line": source.count("\n", 0, match.start()) + 1, "rls": "Unverified", "policies": 0})
        switches = sorted([(m.start(), m[1].lower(), "Enabled statement observed") for m in enable.finditer(source)]
                          + [(m.start(), m[1].lower(), "Disabled statement observed") for m in disable.finditer(source)])
        for _, table, state in switches:
            if table in tables:
                tables[table]["rls"] = state
        for match in policy.finditer(source):
            if match[1].lower() in tables:
                tables[match[1].lower()]["policies"] += 1
    return list(tables.values())[:200]


def requirements(endpoints, declared=()):
    result = []
    for endpoint in endpoints:
        categories = [("authentication", "Unauthenticated requests are rejected")]
        if PRIVATE.search(endpoint["route"]):
            categories.append(("ownership", "Users cannot access another user's private record"))
        if ADMIN.search(endpoint["route"]):
            categories.append(("admin", "Non-admin users cannot access administrative operations"))
        for kind, description in categories:
            result.append({
                "id": endpoint["id"] + ":" + kind, "kind": kind,
                "endpoint": endpoint["id"], "route": endpoint["route"],
                "requirement": description, "file": endpoint["file"], "line": endpoint["line"],
                "status": "Unverified", "origin": "inferred",
                "evidence": "Route inventory. Independent positive and negative tests required.",
            })
    descriptions = {
        "authentication": "Unauthenticated requests are rejected",
        "ownership": "Users cannot access another user's private record",
        "admin": "Non-admin users cannot access administrative operations",
        "privacy": "Sensitive data remains within approved destinations",
        "integrity": "Sensitive business operations enforce integrity controls",
    }
    if not isinstance(declared, (list, tuple)) or len(declared) > 100:
        raise ValueError("Supply at most 100 declared security contracts.")
    for contract in declared:
        if not isinstance(contract, dict):
            raise ValueError("Invalid declared security contract.")
        kind, method, route = contract.get("kind"), contract.get("method"), contract.get("route")
        if (not isinstance(kind, str) or kind not in descriptions or method not in METHODS
                or not isinstance(route, str) or not route.startswith("/") or len(route) > 180
                or safe_label(route) != route):
            raise ValueError("Declared contracts require a supported kind, method and route.")
        endpoint = next((item for item in endpoints if item["method"] == method and item["route"] == route), None)
        if endpoint is None:
            endpoint = {"id": "declared:" + hashlib.sha256(f"{method}:{route}".encode()).hexdigest()[:20],
                        "file": "Declared contract", "line": None, "method": method, "route": route,
                        "provenance": "User-declared endpoint; no source match", "control_hint": False}
            endpoints.append(endpoint)
        existing = next((item for item in result if item["endpoint"] == endpoint["id"] and item["kind"] == kind), None)
        if existing:
            existing["origin"] = "user-declared"
            existing["evidence"] = "Declared requirement. Independent verification required."
        else:
            result.append({"id": endpoint["id"] + ":" + kind, "kind": kind, "endpoint": endpoint["id"],
                "route": route, "requirement": descriptions[kind], "file": endpoint["file"], "line": endpoint["line"],
                "status": "Unsupported" if endpoint["line"] is None else "Unverified",
                "origin": "user-declared", "evidence": "Declared requirement. Independent verification required."})
    return result


def demo_probes(handle, contracts):
    """Execute positive and negative assertions against trusted synthetic code."""
    tests = {
        ("/api/documents", "authentication"): [
            ("Guest denied", None, "doc-a", 401), ("Owner allowed", "alice", "doc-a", 200)],
        ("/api/documents", "ownership"): [
            ("Own document allowed", "alice", "doc-a", 200),
            ("Other user's document denied", "alice", "doc-b", 403),
            ("Reverse cross-user access denied", "bob", "doc-a", 403)],
        ("/api/admin", "authentication"): [
            ("Guest denied", None, "doc-a", 401), ("Admin allowed", "admin", "doc-a", 200)],
        ("/api/admin", "admin"): [
            ("Regular user denied", "alice", "doc-a", 403), ("Admin allowed", "admin", "doc-a", 200)],
    }
    for contract in contracts:
        cases = tests.get((contract["route"], contract["kind"]))
        if not cases:
            continue
        observations = []
        for name, actor, document, expected in cases:
            actual, _ = handle(contract["route"], actor, document)
            observations.append({"name": name, "expected": expected, "actual": actual, "passed": actual == expected})
        contract.update({
            "status": "Passed" if all(row["passed"] for row in observations) else "Failed",
            "origin": "demo-declared", "evidence": "Executed synthetic handler assertions",
            "tests": observations,
        })
    return contracts
