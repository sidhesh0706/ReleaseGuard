import copy
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from engine import coverage_index
from release_diff import build_manifest
from release_intelligence import (
    assess_repository, demo_request, digest, simulate, source_manifest, verify_passport,
)
from review_cli import read_source


NOW = datetime(2026, 12, 26, 8, tzinfo=timezone.utc)


class RepositoryReviewTests(unittest.TestCase):
    def assess(self, **request):
        return assess_repository(request, now=NOW)

    def test_real_synthetic_contract_failures_and_corrected_variant(self):
        before = self.assess(demo="insecure")
        after = self.assess(demo="secure")
        self.assertEqual(before["decision"], "HOLD")
        self.assertEqual({row["kind"] for row in before["contracts"] if row["status"] == "Failed"}, {"ownership", "admin"})
        self.assertEqual(after["decision"], "GO")
        self.assertTrue(all(row["status"] == "Passed" for row in after["contracts"]))
        self.assertEqual(demo_request({"demo": "insecure", "actor": "alice", "path": "/api/documents", "document": "doc-b"})["status"], 200)
        self.assertEqual(demo_request({"demo": "secure", "actor": "alice", "path": "/api/documents", "document": "doc-b"})["status"], 403)

    def test_simulation_is_hypothetical_and_leaves_actual_passport_unchanged(self):
        report = self.assess(demo="insecure")
        original = copy.deepcopy(report)
        result = simulate(report, [row["id"] for row in report["remediation"]])
        self.assertEqual(result["hypothetical_decision"], "GO")
        self.assertEqual(result["current_decision"], "HOLD")
        self.assertEqual(report, original)
        with self.assertRaises(ValueError):
            simulate(report, ["invalid"])

    def test_passport_binds_source_evidence_and_expiration(self):
        original = self.assess(demo="insecure")
        passport = original["passport"]
        self.assertTrue(verify_passport(passport, original, NOW)["valid"])
        self.assertFalse(verify_passport(passport, self.assess(demo="secure"), NOW)["valid"])
        self.assertFalse(verify_passport(passport, original, NOW + timedelta(days=2))["valid"])
        tampered = copy.deepcopy(passport)
        tampered["payload"]["decision"] = "GO"
        self.assertFalse(verify_passport(tampered, original, NOW)["valid"])
        tampered["digest"] = digest(tampered["payload"])
        self.assertFalse(verify_passport(tampered, original, NOW)["valid"])

    def test_passport_binds_supplied_build_manifest(self):
        with tempfile.TemporaryDirectory() as folder:
            target = Path(folder) / "index.html"
            target.write_text("approved", encoding="utf-8")
            before = self.assess(files={"index.html": "<h1>Docs</h1>"}, policy="static", artifact_manifest=build_manifest(folder))
            target.write_text("changed", encoding="utf-8")
            after = self.assess(files={"index.html": "<h1>Docs</h1>"}, policy="static", artifact_manifest=build_manifest(folder))
            self.assertFalse(verify_passport(before["passport"], after, NOW)["valid"])

    def test_removal_aware_regression_and_unverified_import(self):
        before = {"app/api/documents/route.ts": "export async function GET() {\n if (!session) return denied();\n return getDocument();\n}"}
        after = {"app/api/documents/route.ts": "export async function GET() {\n return getDocument();\n}"}
        report = self.assess(files=after, baseline=before, policy="saas")
        self.assertEqual(report["decision"], "HOLD")
        self.assertTrue(any("control changed or removed" in row["title"] for row in report["findings"]))
        self.assertTrue(all(row["status"] == "Unverified" for row in report["contracts"]))
        self.assertEqual(report["changes"]["changed"], 1)

    def test_missing_evidence_does_not_reduce_observed_risk(self):
        report = self.assess(files={"app/api/records/route.ts": "export function GET() { return data; }"}, policy="saas")
        self.assertEqual(report["risk"], 0)
        self.assertEqual(report["decision"], "HOLD")
        self.assertLess(report["completeness"]["percent"], 100)

    def test_user_declared_contract_cannot_override_verification(self):
        report = self.assess(files={"index.html": "<h1>Portal</h1>"}, policy="static",
            contracts=[{"method": "POST", "route": "/api/payments", "kind": "integrity"}])
        self.assertEqual(report["decision"], "HOLD")
        self.assertEqual(report["contracts"][0]["origin"], "user-declared")
        self.assertEqual(report["contracts"][0]["status"], "Unsupported")
        nodes = {row["id"] for row in report["graph"]["nodes"]}
        self.assertTrue(all(row["source"] in nodes and row["target"] in nodes for row in report["graph"]["edges"]))

    def test_active_markup_is_not_a_verified_static_scope(self):
        report = self.assess(files={"index.html": "<script>fetch('/api/users')</script>"}, policy="static")
        self.assertEqual(report["decision"], "HOLD")

    def test_scope_is_conservative_and_bound_to_passport(self):
        files = {"index.html": "<h1>Public notes</h1>"}
        scope = {"current_count": 1, "baseline_count": 0, "current_excluded": 0, "baseline_excluded": 0}
        complete = self.assess(files=files, policy="static", scope=scope)
        self.assertEqual(complete["decision"], "GO")
        for report in (self.assess(files=files, policy="static"),
                       self.assess(files=files, policy="static", scope=scope | {"current_excluded": 1})):
            self.assertEqual(report["decision"], "HOLD")
            self.assertFalse(verify_passport(complete["passport"], report, NOW)["valid"])
        with self.assertRaises(ValueError):
            self.assess(files=files, scope=scope | {"current_count": 2})
        self.assertEqual(self.assess(files={"index.html": '<a href="javascript:run()">Go</a>'},
                                    policy="static", scope=scope)["decision"], "HOLD")

    def test_baseline_finding_revision_is_not_current_source(self):
        report = self.assess(files={"api.py": "def get():\n return 200"},
                             baseline={"api.py": "def get():\n if not authenticate(): return 401\n return 200"})
        row = next(row for row in report["findings"] if row["provenance"] == "Baseline line removal")
        self.assertEqual(row["source_revision"], report["baseline_revision"])
        edge = next(edge for edge in report["graph"]["edges"] if edge["target"] == row["id"])
        self.assertEqual(edge["source_revision"], report["baseline_revision"])

    def test_source_limits_and_paths(self):
        for path in ("../secret.py", "/abs/file.py", "a/../../b.py", ".env", "node_modules/a.js", "C:/secret.py"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                self.assess(files={path: "text"})
        with self.assertRaises(ValueError):
            self.assess(files={"x.py": "a" * 300001})
        with self.assertRaises(ValueError):
            self.assess(files={"x.py": "hello\x00world"})

    def test_imported_reports_require_fresh_matching_revision_and_valid_content(self):
        files = {"app/api/documents/route.ts": "export function GET() { return data; }"}
        revision = digest(source_manifest(files))
        valid = {"text": "TN:x\nSF:x.py\nDA:1,1\nend_of_record\n", "revision": revision, "collected_at": NOW.isoformat()}
        provided = self.assess(files=files, reports={"coverage": valid})
        self.assertEqual(next(row for row in provided["evidence"] if row["id"] == "coverage")["status"], "Provided")
        for invalid in (valid | {"revision": "other"}, valid | {"collected_at": (NOW - timedelta(days=8)).isoformat()},
                        valid | {"text": "bad report"}):
            report = self.assess(files=files, reports={"coverage": invalid})
            self.assertEqual(next(row for row in report["evidence"] if row["id"] == "coverage")["status"], "Unverified")
            self.assertEqual(report["decision"], "HOLD")

    def test_critical_risk_is_mandatory_even_with_low_score(self):
        report = self.assess(files={"index.html": '<script>const api_key = "FAKEsecret123";</script>'}, policy="static")
        self.assertEqual(report["decision"], "HOLD")
        self.assertLess(report["risk"], 45)
        self.assertNotIn("FAKEsecret123", json.dumps(report))

    def test_graph_references_existing_entities_and_revision(self):
        report = self.assess(demo="insecure")
        graph = report["graph"]
        nodes = {row["id"] for row in graph["nodes"]}
        for edge in graph["edges"]:
            self.assertIn(edge["source"], nodes)
            self.assertIn(edge["target"], nodes)
            self.assertEqual(edge["revision"], report["revision"])
        self.assertTrue(any(edge["relation"] == "failed verification" for edge in graph["edges"]))

    def test_actual_resolved_shared_dependency(self):
        lock = {"lockfileVersion": 3, "packages": {
            "": {"dependencies": {"a": "1", "b": "1"}},
            "node_modules/a": {"version": "1.0.0", "dependencies": {"shared": "1"}, "integrity": "sha512-x"},
            "node_modules/b": {"version": "1.0.0", "dependencies": {"shared": "1"}, "integrity": "sha512-y"},
            "node_modules/shared": {"version": "1.0.0", "integrity": "sha512-z"},
        }}
        report = self.assess(files={"package.json": "{}", "package-lock.json": json.dumps(lock)})
        shared = report["dependencies"][0]["shared_instances"][0]
        self.assertEqual(shared["version"], "1.0.0")
        self.assertEqual(len(shared["paths"]), 2)
        self.assertEqual(shared["paths"][0][-1], "node_modules/shared")
        self.assertEqual(report["decision"], "HOLD")

    def test_supabase_rls_disabled_candidate(self):
        report = self.assess(files={"supabase/migrations/001.sql": "CREATE TABLE records (id int);\nALTER TABLE records DISABLE ROW LEVEL SECURITY;"}, policy="sensitive")
        self.assertEqual(report["database"][0]["rls"], "Disabled statement observed")
        self.assertTrue(any("RLS disable" in row["title"] for row in report["findings"]))
        self.assertEqual(report["decision"], "HOLD")

    def test_cli_ignores_hidden_and_dependency_directories(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / ".env").write_text("secret", encoding="utf-8")
            (root / "index.html").write_text("safe", encoding="utf-8")
            (root / "node_modules").mkdir()
            (root / "node_modules" / "a.js").write_text("ignored", encoding="utf-8")
            self.assertEqual(read_source(root), {"index.html": "safe"})

    def test_coverage_contradictions_are_rejected(self):
        conflicting_json = '{"files":{"a.py":{"executed_lines":[1],"missing_lines":[1]}}}'
        conflicting_lcov = "SF:a.py\nDA:1,1\nDA:1,0\nend_of_record\n"
        for raw in (conflicting_json, conflicting_lcov):
            with self.assertRaises(ValueError):
                coverage_index(raw)


if __name__ == "__main__":
    unittest.main()
