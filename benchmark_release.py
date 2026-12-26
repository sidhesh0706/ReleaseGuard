"""Reproducible, labeled synthetic policy benchmark. No external repositories."""

import difflib
import json
import time
from pathlib import Path

from engine import assess
from release_intelligence import assess_repository


def cases():
    yield "demo-cross-user-admin", True, {"demo": "insecure"}
    yield "demo-corrected", False, {"demo": "secure"}
    controls = {
        "plain-document": {"index.html": "<h1>Release notes</h1><p>Documentation only.</p>"},
        "css-only": {"site.css": "body { color: navy; padding: 1rem; }"},
        "documentation": {"README.md": "# Docs\nUse the public information site."},
        "multi-page": {"index.html": "<a href='about.html'>About</a>", "about.html": "<h1>About us</h1>"},
        "public-catalog": {"catalog.html": "<article><h2>Public catalogue</h2></article>"},
        "accessible-form-layout": {"contact.html": "<label>Search <input name='query'></label>"},
        "style-and-markup": {"index.html": "<main>Welcome</main>", "style.css": "main { max-width: 60ch; }"},
        "static-help": {"help.txt": "Public support instructions"},
    }
    for name, files in controls.items():
        yield name, False, {"files": files, "policy": "static", "scope": {
            "current_count": len(files), "baseline_count": 0, "current_excluded": 0, "baseline_excluded": 0}}
    # Deliberate fake credentials exercise the legacy critical rules in distinct forms.
    for name, code in {
        "literal-api-key": 'api_key = "SYNTHETIC_TOKEN_001"',
        "literal-access-token": 'access_token = "SYNTHETIC_TOKEN_002"',
        "literal-client-secret": 'client_secret: "SYNTHETIC_TOKEN_003"',
        "literal-password": 'password = "SYNTHETIC_TOKEN_004"',
        "private-key-marker": '-----BEGIN PRIVATE KEY-----',
    }.items():
        yield name, True, {"files": {"index.html": code}, "policy": "static"}
    routes = {
        "next-records": {"app/api/records/route.ts": "export async function GET() { return records; }"},
        "next-admin": {"app/api/admin/route.ts": "export function POST() { return mutate(); }"},
        "express-ownership": {"server.js": "app.get('/api/documents', (req,res)=>res.json(records));"},
        "express-admin": {"server.js": "router.delete('/admin/users', handler);"},
        "python-fastapi": {"api.py": "@app.get('/api/private')\ndef resource():\n return records"},
        "unsupported-routing": {"app.ts": "registerRoutes(config);"},
        "react-only-saas": {"App.jsx": "export function App(){ return <div>App</div>; }"},
        "invalid-python": {"app.py": "def broken(:"},
    }
    for name, files in routes.items():
        yield name, True, {"files": files, "policy": "saas"}
    removals = [
        ("next-session-removal", "app/api/records/route.ts", "export function GET(){\n if (!session) return denied();\n return records;\n}", "export function GET(){\n return records;\n}"),
        ("admin-check-removal", "server.js", "router.get('/admin', handler);\nif (!isAdmin) return forbidden();\n", "router.get('/admin', handler);\n"),
        ("auth-helper-removal", "api.py", "def get():\n if not authenticate(): return 401\n return 200", "def get():\n return 200"),
        ("entire-control-file", "auth.py", "def require():\n return session", ""),
    ]
    for name, path, before, after in removals:
        yield name, True, {"files": {path: after} if after else {"app.py": "def view(): return 200"},
                           "baseline": {path: before}, "policy": "internal"}
    for name, content in {
        "drop-column": "ALTER TABLE customers DROP COLUMN account;",
        "drop-table": "DROP TABLE invoices;",
        "truncate": "TRUNCATE TABLE logs;",
        "rls-disable": "CREATE TABLE records(id int); ALTER TABLE records DISABLE ROW LEVEL SECURITY;",
        "rls-policy-unverified": "CREATE TABLE records(id int); ALTER TABLE records ENABLE ROW LEVEL SECURITY; CREATE POLICY own ON records USING (true);",
    }.items():
        yield name, True, {"files": {"supabase/migrations/001.sql": content}, "policy": "sensitive"}
    yield "missing-lockfile", True, {"files": {"package.json": '{"dependencies":{"example":"1"}}'}}
    yield "invalid-lockfile", True, {"files": {"package-lock.json": '{"lockfileVersion":1}'}}
    yield "stale-evidence", True, {"files": {"api.py": "def view(): return 200"}, "reports": {
        "coverage": {"text": "SF:api.py\nDA:1,1\nend_of_record\n", "revision": "different", "collected_at": "2000-01-01T00:00:00Z"}}}
    # Held-out variations exercise distinct policy conditions, not new tuned thresholds.
    yield "holdout-clean-markup", False, {"files": {"404.html": "<h1>Page missing</h1>"}, "policy": "static",
        "scope": {"current_count": 1, "baseline_count": 0, "current_excluded": 0, "baseline_excluded": 0}}
    yield "holdout-sensitive-no-runtime", True, {"files": {"index.html": "<h1>Customer portal</h1>"}, "policy": "sensitive"}
    yield "holdout-fake-clean-auth", True, {"files": {"api.py": "@app.get('/api/users')\ndef read():\n return all_users"}, "policy": "internal"}
    yield "holdout-unsupported-static", True, {"files": {"client.js": "fetch('/api/customers')"}, "policy": "static"}
    yield "holdout-removed-authorization-file", True, {"files": {"index.html": "<h1>Portal</h1>"}, "baseline": {"middleware.ts": "if (!session) return denied();"}, "policy": "static"}


def baseline(request):
    if request.get("demo"):
        name = "demo_service_" + request["demo"] + ".py"
        files = {"demo/service.py": Path(__file__).with_name(name).read_text(encoding="utf-8")}
        before = {}
    else:
        files = request["files"]
        before = request.get("baseline", {})
    patches = []
    for path in sorted(set(files) | set(before)):
        patches.extend(difflib.unified_diff(before.get(path, "").splitlines(), files.get(path, "").splitlines(),
            fromfile="a/" + path, tofile="b/" + path, lineterm=""))
    return assess("\n".join(patches))["decision"]


def metrics(rows, key):
    tp = sum(row["must_hold"] and row[key] == "HOLD" for row in rows)
    fp = sum(not row["must_hold"] and row[key] == "HOLD" for row in rows)
    fn = sum(row["must_hold"] and row[key] != "HOLD" for row in rows)
    tn = len(rows) - tp - fp - fn
    return {"hold_true_positive": tp, "hold_false_positive": fp, "hold_false_negative": fn, "hold_true_negative": tn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "unsafe_go": sum(row["must_hold"] and row[key] == "GO" for row in rows),
        "unsafe_canary": sum(row["must_hold"] and row[key] == "CANARY" for row in rows),
        "eligible_go": sum(not row["must_hold"] and row[key] == "GO" for row in rows)}


def run():
    rows = []
    for name, must_hold, request in cases():
        start = time.perf_counter()
        report = assess_repository(request)
        elapsed = (time.perf_counter() - start) * 1000
        rows.append({"case": name, "must_hold": must_hold, "repository_review": report["decision"],
            "legacy_diff_review": baseline(request), "elapsed_ms": round(elapsed, 3)})
    return {"cases": len(rows), "scope": "Synthetic policy decisions; not vulnerability accuracy or real deployment outcomes.",
        "repository_review": metrics(rows, "repository_review"), "legacy_diff_review": metrics(rows, "legacy_diff_review"),
        "mean_repository_review_ms": round(sum(row["elapsed_ms"] for row in rows) / len(rows), 3),
        "holdout": metrics([row for row in rows if row["case"].startswith("holdout-")], "repository_review"),
        "results": rows}


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
