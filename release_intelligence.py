"""Revision-bound repository review, conservative policies and what-if planning."""

from __future__ import annotations

import difflib
import hashlib
import html
import json
import re
from collections import deque
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath

from dependency_evidence import (
    FIELDS, declared_names, installed_name, read_lock, reachable, resolve,
    label_version, review_dependencies,
)
from engine import RULES, CAPS, classify, coverage_index, safe_label
from release_diff import compare_manifests
from security_contracts import CONTROL, database_inventory, demo_probes, inventory, requirements
from security_evidence import review_flows, review_npm_audit

POLICY_VERSION = "repository-review/1"
POLICIES = {
    "saas": "Public SaaS",
    "internal": "Internal business application",
    "sensitive": "Sensitive-data application",
    "static": "Static website",
}
MAX_FILES = 180
MAX_FILE = 300_000
MAX_TOTAL = 2_000_000
MAX_FINDINGS = 300
SUFFIXES = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".sql", ".json",
            ".html", ".css", ".md", ".yaml", ".yml", ".toml", ".tf", ".txt", ".lock"}
EXCLUDED = {".git", "node_modules", ".next", ".venv", "venv", "dist", "build", "__pycache__"}
EMPTY_LOCK = '{"lockfileVersion":3,"packages":{"":{}}}'
WEIGHTS = {"critical": 20, "high": 10, "medium": 5, "low": 1}
ACTIVE_MARKUP = re.compile(r"<(?:script|iframe|object|embed|form|svg|math|base)\b|\bon[a-z]+\s*=|javascript\s*:|http-equiv\s*=|@import\b", re.I)


def digest(value):
    raw = json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":")).encode()
    return hashlib.sha256(raw).hexdigest()


def supported_path(path):
    if not isinstance(path, str) or len(path) > 240 or not path or "\\" in path:
        return False
    parts = path.split("/")
    if any(part in {"", ".", ".."} or part.lower() in EXCLUDED or part.startswith(".") for part in parts):
        return False
    if not re.fullmatch(r"[A-Za-z0-9_./@()\[\] +\-]+", path):
        return False
    name = parts[-1].lower()
    if any(word in name for word in ("credentials", "id_rsa", "private_key", "secrets")):
        return False
    return PurePosixPath(path).suffix.lower() in SUFFIXES or name in {"dockerfile", "makefile"}


def validate_files(value, *, allow_empty=False):
    if not isinstance(value, dict) or len(value) > MAX_FILES or (not value and not allow_empty):
        raise ValueError(f"Supply a source map with 1–{MAX_FILES} supported files.")
    result = {}
    total = 0
    for path, source in value.items():
        if not supported_path(path) or not isinstance(source, str) or "\x00" in source:
            raise ValueError("Source map contains an unsupported path or non-text file.")
        size = len(source.encode("utf-8"))
        total += size
        if size > MAX_FILE or total > MAX_TOTAL:
            raise ValueError("Source map exceeds the supported file or total size limit.")
        result[path] = source
    return result


def review_scope(raw, files, before):
    """Importer-declared enumeration, never independent proof of a complete repository."""
    if raw is None:
        return {"declared": False, "current_excluded": None, "baseline_excluded": None}
    if not isinstance(raw, dict) or set(raw) != {"current_count", "baseline_count", "current_excluded", "baseline_excluded"}:
        raise ValueError("Invalid source scope declaration.")
    if any(type(value) is not int or not 0 <= value <= 1_000_000 for value in raw.values()):
        raise ValueError("Invalid source scope counts.")
    if raw["current_count"] != len(files) or raw["baseline_count"] != len(before):
        raise ValueError("Source scope counts do not match submitted files.")
    return {"declared": True, **raw}


def source_manifest(files):
    """Manifest of the submitted UTF-8 text snapshot, not a deployed binary."""
    return {"schema": 1, "files": [
        {"path": path, "kind": "file", "size": len(source.encode()),
         "sha256": hashlib.sha256(source.encode()).hexdigest(), "mode": 0o644}
        for path, source in sorted(files.items())
    ]}


def difference(before, after):
    changes = compare_manifests(source_manifest(before), source_manifest(after))
    return {**changes["summary"], "paths": [
        {"path": safe_label(row["path"]), "change": kind}
        for kind in ("added", "removed", "changed") for row in changes[kind]
    ]}


def artifact_digest(manifest):
    if manifest is None:
        return None
    if not isinstance(manifest, dict) or manifest.get("schema") != 1 or not isinstance(manifest.get("files"), list):
        raise ValueError("Build manifest must use release_diff.py schema 1.")
    entries = manifest["files"]
    if not entries or len(entries) > 5_000:
        raise ValueError("Build manifest must contain 1–5,000 regular files.")
    paths = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("Invalid build manifest entry.")
        path = entry.get("path")
        if (not isinstance(path, str) or not path or len(path) > 500 or "\\" in path
                or any(part in {"", ".", ".."} for part in path.split("/")) or ":" in path or path in paths
                or entry.get("kind") != "file" or type(entry.get("size")) is not int or entry["size"] < 0
                or type(entry.get("mode")) is not int or not 0 <= entry["mode"] <= 0o777
                or not isinstance(entry.get("sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"])):
            raise ValueError("Build manifest contains an invalid, duplicate or non-regular file entry.")
        paths.add(path)
    return digest({"schema": 1, "files": sorted(entries, key=lambda entry: entry["path"])})


def finding(area, severity, title, path, line, action, provenance, *, blocker=False, contract=None):
    identity = [area, title, path, line, contract]
    return {"id": digest(identity)[:16], "area": area, "severity": severity,
            "title": title, "file": safe_label(path), "line": line, "action": action,
            "provenance": provenance, "blocker": blocker or severity == "critical",
            "contract": contract}


def static_findings(before, files):
    result = []
    for path, source in sorted(files.items()):
        suffix = PurePosixPath(path).suffix.lower()
        if suffix in {".md", ".txt", ".css"} or path.endswith("package-lock.json"):
            continue
        for number, code in enumerate(source.splitlines(), 1):
            if code.lstrip().startswith(("#", "//", "/*", "*")):
                continue
            for area, severity, title, pattern, action in RULES:
                if pattern.search(code):
                    result.append(finding(area, severity, title, path, number, action, "Static pattern candidate"))
            if "Destructive migration" in classify(path, [(number, code)]):
                result.append(finding("Change impact", "critical", "Destructive schema change", path, number,
                    "Verify backup restoration and migration compatibility.", "Static migration candidate"))
            if len(result) >= MAX_FINDINGS:
                return result, True
    for path, old in sorted(before.items()):
        if path not in files or files[path] == old:
            continue
        old_lines = old.splitlines()
        new_lines = files[path].splitlines()
        if len(old_lines) + len(new_lines) > 12_000:
            return result, True
        for tag, start, end, _, _ in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=True).get_opcodes():
            if tag not in {"delete", "replace"}:
                continue
            for number in range(start, end):
                code = old_lines[number]
                if CONTROL.search(code) and re.search(r"\b(if|return|raise|deny|throw|await)\b", code):
                    result.append(finding("Security", "high", "Authorization control changed or removed", path, number + 1,
                        "Review the removed baseline control and rerun access-control tests.", "Baseline line removal"))
                if len(result) >= MAX_FINDINGS:
                    return result, True
    for path in sorted(set(before) - set(files)):
        if CONTROL.search(before[path]) and PurePosixPath(path).suffix in {".py", ".js", ".ts", ".jsx", ".tsx"}:
            result.append(finding("Security", "high", "File containing access-control indicators removed", path, None,
                "Verify the replacement control and rerun authorization tests.", "Baseline file removal"))
    return result[:MAX_FINDINGS], len(result) >= MAX_FINDINGS


def lock_intelligence(before, files):
    """Track actual resolved instances and multiple root paths without inferring conflicts."""
    lock_paths = [path for path in files if PurePosixPath(path).name == "package-lock.json"]
    summaries, findings, privacy = [], [], []
    # Bound lock analysis, and expose the missing scope to the policy.
    complete = len(lock_paths) <= 4
    for path in sorted(lock_paths)[:4]:
        raw = files[path]
        nodes, direct, edges = read_lock(raw)
        parent = reachable(direct.values(), edges)
        inverse = {node: [] for node in nodes}
        for origin, children in edges.items():
            for child in children:
                inverse[child].append(origin)
        roots = set(direct.values())
        root_paths = {}
        incomplete = 0
        root_document = json.loads(raw)["packages"][""]
        incomplete += len(declared_names(root_document, FIELDS + ("devDependencies",)) - set(direct))
        for node in parent:
            incomplete += sum(resolve(node, name, nodes) is None for name in declared_names(nodes[node], FIELDS))
            if len(inverse[node]) < 2 or len(root_paths) >= 40:
                continue
            # For each immediate parent, recover one bounded reachable path.
            chains = []
            for predecessor in sorted(inverse[node])[:8]:
                queue = deque([(predecessor, [predecessor])])
                seen = {node, predecessor}
                while queue:
                    current, chain = queue.popleft()
                    if current in roots:
                        chains.append(list(reversed(chain)) + [node])
                        break
                    if len(chain) >= 16:
                        continue
                    for upstream in inverse[current]:
                        if upstream not in seen:
                            seen.add(upstream)
                            queue.append((upstream, chain + [upstream]))
            if len(chains) >= 2 and len(root_paths) < 40:
                root_paths[safe_label(node)] = {
                    "package": installed_name(node), "version": label_version(nodes[node].get("version")),
                    "paths": [[safe_label(part) for part in chain] for chain in chains],
                }
        prior = before.get(path, EMPTY_LOCK)
        old_nodes, old_direct, old_edges = read_lock(prior)
        old_reachable = reachable(old_direct.values(), old_edges)
        directory = str(PurePosixPath(path).parent)
        changes, routes, flags = review_dependencies(prior, raw, {
            file: {"added": list(enumerate(source.splitlines(), 1)), "removed": 0}
            for file, source in files.items() if directory == "." or file.startswith(directory + "/")
        }, safe_label)
        privacy.extend(routes)
        for flag in flags:
            findings.append(finding(flag["area"], flag["severity"], flag["title"], flag["file"], flag["line"],
                flag["action"], "Lockfile or static candidate"))
        summaries.append({"file": safe_label(path), "reachable": len(parent), "unresolved_edges": incomplete,
            "changes": changes, "removed": [safe_label(node) for node in sorted(set(old_reachable) - set(parent))[:100]],
            "shared_instances": list(root_paths.values())})
        complete = complete and incomplete == 0
    return summaries, findings, privacy, complete


def evidence_status(key, label, status, mandatory, details, provenance):
    return {"id": key, "requirement": label, "status": status, "mandatory": mandatory,
            "evidence": details, "provenance": provenance}


def parse_reports(reports, revision, now):
    if not isinstance(reports, dict) or set(reports) - {"npm_audit", "network_flows", "coverage"}:
        raise ValueError("Unsupported report type.")
    result, findings, digests = {}, [], {}
    for kind, envelope in reports.items():
        if not isinstance(envelope, dict) or not isinstance(envelope.get("text"), str):
            raise ValueError("Evidence reports require text, revision and collected_at.")
        raw = envelope["text"]
        if len(raw.encode()) > 750_000:
            raise ValueError("Evidence report exceeds 750 KB.")
        try:
            collected = datetime.fromisoformat(envelope.get("collected_at", "").replace("Z", "+00:00"))
            valid_time = collected.tzinfo is not None and now - timedelta(days=7) <= collected <= now + timedelta(minutes=5)
        except (ValueError, TypeError, AttributeError):
            valid_time = False
        digests[kind] = digest({"text": raw, "revision": envelope.get("revision"), "collected_at": envelope.get("collected_at")})
        if envelope.get("revision") != revision or not valid_time:
            result[kind] = ("Unverified", "Report is stale, future-dated, or bound to a different source revision.")
            continue
        if not raw.strip():
            result[kind] = ("Unverified", "Report is empty.")
            continue
        try:
            if kind == "npm_audit":
                _, flags = review_npm_audit(raw)
            elif kind == "network_flows":
                _, flags = review_flows(raw)
            else:
                coverage_index(raw)
                flags = []
        except ValueError:
            result[kind] = ("Unverified", "Report could not be parsed or validated.")
            continue
        result[kind] = ("Provided", "Format, freshness and declared revision checked. Report origin is user-supplied.")
        for flag in flags:
            findings.append(finding(flag["area"], flag["severity"], flag["title"], flag["file"],
                flag["line"], flag["action"], "User-supplied revision-bound report"))
    return result, findings, digests


def evaluate(findings, evidence):
    points = dict.fromkeys(CAPS, 0)
    for row in findings:
        points[row["area"]] += WEIGHTS[row["severity"]]
    dimensions = [{"label": key, "points": min(points[key], cap), "max": cap} for key, cap in CAPS.items()]
    risk = sum(row["points"] for row in dimensions)
    blockers = [row["id"] for row in findings if row["blocker"]]
    missing = [row["id"] for row in evidence if row["mandatory"] and row["status"] not in {"Passed", "Provided"}]
    decision = "HOLD" if blockers or missing or risk >= 45 else (
        "CANARY" if risk >= 15 or any(row["severity"] == "high" for row in findings) else "GO")
    applicable = [row for row in evidence if row["status"] != "Not Applicable"]
    satisfied = sum(row["status"] in {"Passed", "Provided"} for row in applicable)
    return {"decision": decision, "risk": risk, "dimensions": dimensions, "blockers": blockers,
            "missing_mandatory": missing,
            "completeness": {"satisfied": satisfied, "applicable": len(applicable),
                "percent": round(100 * satisfied / len(applicable)) if applicable else None}}


def remediation(findings, evidence):
    actions = {}
    for row in findings:
        key = digest(row["action"])[:12]
        actions.setdefault(key, {"id": key, "title": row["action"], "findings": [], "requirements": []})
        actions[key]["findings"].append(row["id"])
        if row["contract"]:
            actions[key]["requirements"].append(row["contract"])
    linked = {key for action in actions.values() for key in action["requirements"]}
    for row in evidence:
        if row["mandatory"] and row["status"] not in {"Passed", "Provided"} and row["id"] not in linked:
            key = digest(["evidence", row["id"]])[:12]
            actions[key] = {"id": key, "title": "Verify " + row["requirement"], "findings": [], "requirements": [row["id"]]}
    return sorted(actions.values(), key=lambda action: (-len(action["findings"]) - len(action["requirements"]), action["id"]))


def simulate(report, choices):
    if not isinstance(choices, list) or len(choices) > MAX_FINDINGS + 600 or not all(isinstance(item, str) for item in choices):
        raise ValueError("Choose valid remediation action IDs.")
    actions = {row["id"]: row for row in report["remediation"]}
    if set(choices) - set(actions):
        raise ValueError("Unknown remediation action.")
    resolved = {key for choice in choices for key in actions[choice]["findings"]}
    fulfilled = {key for choice in choices for key in actions[choice]["requirements"]}
    outcome = evaluate([row for row in report["findings"] if row["id"] not in resolved],
                       [row | {"status": "Passed"} if row["id"] in fulfilled else row for row in report["evidence"]])
    return {"hypothetical": True, "current_decision": report["decision"], "current_risk": report["risk"],
            "hypothetical_decision": outcome["decision"], "hypothetical_risk": outcome["risk"],
            "remaining_blockers": len(outcome["blockers"]) + len(outcome["missing_mandatory"]),
            "assumed_actions": len(set(choices))}


def risk_graph(endpoints, contracts, findings, evidence, dependencies, routes, actions, database, revision):
    nodes, edges = {}, []

    def node(key, label, kind, detail):
        nodes.setdefault(key, {"id": key, "label": label, "kind": kind, "detail": detail})
        return key

    def edge(source, target, relation, proof, confidence, source_revision=None):
        edges.append({"source": source, "target": target, "relation": relation,
                      "evidence": proof, "confidence": confidence, "revision": revision,
                      "source_revision": source_revision or revision})

    gate = node("release", "Release gate", "gate", "Policy decision from verified and provided evidence.")
    for endpoint in endpoints:
        file = node("file:" + endpoint["file"], endpoint["file"], "file", "Submitted source")
        target = node(endpoint["id"], endpoint["method"] + " " + endpoint["route"], "endpoint", endpoint["provenance"])
        edge(file, target, "declares endpoint",
             f'{endpoint["file"]}:{endpoint["line"]}' if endpoint["line"] is not None else endpoint["provenance"],
             "inferred" if endpoint["line"] is not None else "declared")
    for table in database:
        source = node("file:" + table["file"], table["file"], "file", "Supabase migration")
        target = node("database:" + table["table"], table["table"], "database", table["rls"])
        edge(source, target, "declares table", f'{table["file"]}:{table["line"]}', "candidate")
        edge(target, gate, "requires policy verification", str(table["policies"]) + " policy statements observed", "unverified")
    for contract in contracts:
        target = node(contract["id"], contract["requirement"], "contract", contract["status"])
        edge(contract["endpoint"], target, "requires", contract["evidence"],
             "verified" if contract["origin"] == "demo-declared" else "declared" if contract["origin"] == "user-declared" else "inferred")
        for index, probe in enumerate(contract.get("tests", [])):
            test = node(contract["id"] + ":test:" + str(index), probe["name"], "test", "Passed" if probe["passed"] else "Failed")
            edge(test, target, "verifies", f'Expected {probe["expected"]}, observed {probe["actual"]}', "verified")
        edge(target, gate, "contributes to decision", contract["status"], "verified" if contract["origin"] == "demo-declared" else "unverified")
    for row in findings:
        file = node("file:" + row["file"], row["file"], "file", row["provenance"])
        target = node(row["id"], row["title"], "finding", row["severity"] + " · " + row["provenance"])
        edge(file, target, "contains evidence", row["provenance"], "verified" if row["contract"] else "candidate", row["source_revision"])
        if row["contract"]:
            edge(row["contract"], target, "failed verification", row["provenance"], "verified")
        edge(target, gate, "blocks release" if row["blocker"] else "affects risk", row["severity"], "policy")
    for row in evidence:
        if row["id"] in nodes:
            continue
        target = node(row["id"], row["requirement"], "evidence", row["status"])
        edge(target, gate, "mandatory evidence" if row["mandatory"] else "optional evidence", row["evidence"], row["provenance"])
    for dependency in dependencies:
        for shared in dependency["shared_instances"]:
            for chain in shared["paths"]:
                for parent, child in zip(chain, chain[1:]):
                    first = node("package:" + parent, parent, "package", dependency["file"])
                    second = node("package:" + child, child, "package", dependency["file"])
                    edge(first, second, "depends on", dependency["file"], "resolved")
    for index, route in enumerate(routes):
        file = node("file:" + route["file"], route["file"], "file", "Source candidate")
        target = node("privacy:" + str(index), "Potential sensitive-data route", "privacy", " → ".join(route["chain"]))
        edge(file, target, "potential data flow", f'{route["file"]}:{route["line"]}', "candidate")
        edge(target, gate, "privacy signal", "Runtime verification needed", "candidate")
    for action in actions:
        target = node("action:" + action["id"], action["title"], "action", "Proposed remediation")
        for key in action["findings"] + action["requirements"]:
            if key in nodes:
                edge(target, key, "proposed resolution", "Hypothetical only", "proposed")
    return {"nodes": list(nodes.values()), "edges": edges}


def make_passport(report, manifest, supplied_digests, build_digest, now, repository, commit):
    payload = {"schema": 1, "repository": repository, "declared_commit": commit,
        "source_digest": report["revision"], "baseline_digest": report["baseline_revision"],
        "source_manifest_digest": digest(manifest), "build_manifest_digest": build_digest,
        "artifact_scope": "submitted source and supplied build manifest" if build_digest else "submitted UTF-8 source snapshot",
        "policy_version": POLICY_VERSION, "policy": report["policy"], "decision": report["decision"],
        "risk": report["risk"], "evidence_digest": digest(report["evidence"]), "scope_digest": digest(report["scope"]),
        "report_digests": supplied_digests, "unresolved_findings": [row["id"] for row in report["findings"]],
        "verification": {row["id"]: row["status"] for row in report["contracts"]},
        "issued_at": now.isoformat(), "expires_at": (now + timedelta(hours=24)).isoformat(),
        "approval": "unsigned advisory", "rollback": "unverified"}
    return {"payload": payload, "digest": digest(payload)}


def verify_passport(passport, report, now):
    if not isinstance(passport, dict) or not isinstance(passport.get("payload"), dict):
        raise ValueError("Supply a Release Passport JSON object.")
    payload = passport["payload"]
    integrity = passport.get("digest") == digest(payload)
    expected = report["passport"]["payload"]
    keys = set(expected) - {"issued_at", "expires_at"}
    matching = all(payload.get(key) == expected[key] for key in keys)
    try:
        issued = datetime.fromisoformat(payload["issued_at"])
        expires = datetime.fromisoformat(payload["expires_at"])
        fresh = (issued.tzinfo is not None and expires.tzinfo is not None
                 and issued <= now < expires and expires - issued == timedelta(hours=24))
    except (TypeError, ValueError, KeyError):
        fresh = False
    return {"valid": integrity and matching and fresh, "integrity": integrity,
            "revision_and_assessment_match": matching, "fresh": fresh, "signed": False}


def demo_request(request):
    """Exercise a known synthetic handler; no uploaded code, network or credentials."""
    import demo_service_insecure
    import demo_service_secure

    variant = request.get("demo")
    actor = request.get("actor")
    path = request.get("path")
    document = request.get("document", "doc-a")
    if variant not in ("insecure", "secure") or actor not in (None, "alice", "bob", "admin"):
        raise ValueError("Unknown synthetic variant or account.")
    if path not in ("/api/documents", "/api/admin") or document not in ("doc-a", "doc-b"):
        raise ValueError("Unknown synthetic resource.")
    module = demo_service_insecure if variant == "insecure" else demo_service_secure
    status, payload = module.handle(path, actor, document)
    return {"status": status, "payload": payload, "synthetic": True}


def assess_repository(request, *, now=None):
    now = now or datetime.now(timezone.utc)
    if not isinstance(request, dict):
        raise ValueError("Supply a repository review object.")
    demo = request.get("demo")
    if demo is not None:
        if demo not in {"insecure", "secure"}:
            raise ValueError("Unknown built-in demo.")
        # This is the only executable source path. It never uses supplied files.
        import demo_service_insecure
        import demo_service_secure
        module = demo_service_insecure if demo == "insecure" else demo_service_secure
        files = {"demo/service.py": Path(module.__file__).read_text(encoding="utf-8")}
        before = ({"demo/service.py": Path(demo_service_insecure.__file__).read_text(encoding="utf-8")}
                  if demo == "secure" else {})
        policy = "internal"
        repository, commit = "synthetic-document-service", None
    else:
        files = validate_files(request.get("files"))
        before = validate_files(request.get("baseline", {}), allow_empty=True)
        policy = request.get("policy", "saas")
        if policy not in POLICIES:
            raise ValueError("Unknown release policy.")
        repository = request.get("repository", "local-source-snapshot")
        commit = request.get("commit")
        if not isinstance(repository, str) or len(repository) > 180:
            raise ValueError("Invalid repository label.")
        repository = safe_label(repository)
        if commit is not None and (not isinstance(commit, str) or not re.fullmatch(r"[a-fA-F0-9]{40,64}", commit)):
            raise ValueError("Commit must be a full hexadecimal revision identifier.")
    manifest = source_manifest(files)
    build_digest = artifact_digest(request.get("artifact_manifest")) if not demo else None
    revision = digest(manifest)
    endpoints, unsupported, inventory_truncated = inventory(files)
    database = database_inventory(files)
    contracts = requirements(endpoints, request.get("contracts", []) if not demo else [])
    if demo:
        demo_probes(module.handle, contracts)
    findings, truncated = static_findings(before, files)
    scope = review_scope(request.get("scope") if not demo else {
        "current_count": len(files), "baseline_count": len(before),
        "current_excluded": 0, "baseline_excluded": 0}, files, before)
    scope_complete = scope["declared"] and scope["current_excluded"] == scope["baseline_excluded"] == 0
    baseline_revision = digest(source_manifest(before)) if before else None
    evidence = [evidence_status("source", "Submitted source snapshot", "Passed", True,
        f"{len(files)} files hashed and inspected", "local computation")]
    evidence.append(evidence_status("source-scope", "Source selection and exclusions",
        "Passed" if scope_complete else "Unverified", True,
        ("Bounded synthetic fixture." if demo else
         "Importer declared no exclusions in selected scope; repository completeness is not independently verified."
         if scope_complete else
         f'{scope["current_excluded"]} current and {scope["baseline_excluded"]} baseline entries excluded; review scope incomplete.'
         if scope["declared"] else "No source enumeration supplied; completeness of the selected scope is unknown."),
        "local fixture" if demo else "importer-declared scope" if scope["declared"] else "missing"))
    is_static = (policy == "static" and scope_complete
        and all(PurePosixPath(path).suffix.lower() in {".html", ".css", ".md", ".txt"} for path in set(files) | set(before))
        and not any(ACTIVE_MARKUP.search(html.unescape(source)) for source in list(files.values()) + list(before.values())))
    inventory_status = "Passed" if demo or is_static else "Unverified"
    evidence.append(evidence_status("inventory", "Applicable endpoint inventory", inventory_status, True,
        f"{len(endpoints)} endpoint candidates. Full route coverage requires independent verification."
        if not demo and not is_static else f"{len(endpoints)} endpoints in the bounded scope.", "static analysis"))
    evidence.append(evidence_status("analysis-scope", "Analysis scope and parser limits",
        "Unverified" if unsupported or inventory_truncated or truncated or not (demo or is_static) else "Passed", True,
        "Analysis limits, unsupported routing or parse failures require review." if unsupported or inventory_truncated or truncated else
        "Pattern checks completed, but imported application behavior is not fully verified." if not (demo or is_static) else
        "Bounded supported source checks completed.", "local computation"))
    for contract in contracts:
        evidence.append(evidence_status(contract["id"], contract["requirement"] + " (" + contract["route"] + ")",
            contract["status"], True, contract["evidence"], contract["origin"]))
        if contract["status"] == "Failed":
            findings.append(finding("Security", "critical", "Security contract failed", contract["file"], contract["line"],
                "Implement and verify " + contract["kind"] + " for " + contract["route"] + ".",
                "Executed positive and negative synthetic assertions", contract=contract["id"]))
    if not demo and not is_static:
        evidence.append(evidence_status("runtime-tests", "Independent application security tests", "Unsupported", True,
            "Uploaded application execution is unsupported. Use an authorized test environment.", "unsupported"))
    for table in database:
        evidence.append(evidence_status("rls:" + table["table"], "Database access policy for " + table["table"],
            "Unverified", True, table["rls"] + f'; {table["policies"]} CREATE POLICY statement(s) observed. Database behavior requires independent tests.',
            "static migration candidate"))
        if table["rls"] == "Disabled statement observed":
            findings.append(finding("Security", "high", "RLS disable statement observed", table["file"], table["line"],
                "Review database exposure and verify user-specific row access with negative tests.", "Static SQL candidate"))
    lock_paths = [path for path in files if PurePosixPath(path).name == "package-lock.json"]
    package_json = [path for path in files if PurePosixPath(path).name == "package.json"]
    dependencies, routes = [], []
    try:
        dependencies, flags, routes, complete = lock_intelligence(before, files)
        findings.extend(flags)
    except (ValueError, RecursionError):
        complete = False
    if lock_paths or package_json:
        covered_locks = all(str(PurePosixPath(path).with_name("package-lock.json")) in files for path in package_json)
        evidence.append(evidence_status("lock", "Complete npm dependency resolution",
            "Passed" if complete and covered_locks else "Unverified", True,
            "Lockfile graph evaluated; unresolved or missing package instances require review." if not complete or not covered_locks else "All declared lockfile edges resolved.", "local computation"))
    report_states, flags, supplied_digests = parse_reports(request.get("reports", {}) if not demo else {}, revision, now)
    findings.extend(flags)
    for kind, label, required in (("npm_audit", "Current npm vulnerability report", bool(lock_paths or package_json)),
                                  ("network_flows", "Sensitive-data runtime flow evidence", policy == "sensitive"),
                                  ("coverage", "Revision-bound test coverage", not demo and not is_static)):
        status, reason = report_states.get(kind, ("Unverified" if required else "Not Applicable",
            "Applicable evidence is missing." if required else "Outside mandatory scope of this review."))
        evidence.append(evidence_status(kind, label, status, required, reason, "user-supplied" if kind in report_states else "missing"))
    if policy == "sensitive":
        evidence.append(evidence_status("privacy-policy", "Independent sensitive-data handling verification",
            "Unverified", True, "Static candidates and supplied metadata require a verified data-handling policy.", "unverified"))
    # Deduplicate stable findings without erasing their provenance.
    findings = list({row["id"]: row for row in findings}.values())
    findings.sort(key=lambda row: (-WEIGHTS[row["severity"]], row["id"]))
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        evidence.append(evidence_status("finding-limit", "Complete finding inventory", "Unverified", True,
            "Finding limit reached; split the review.", "local computation"))
    for row in findings:
        row["source_revision"] = baseline_revision if row["provenance"].startswith("Baseline") else revision
    outcome = evaluate(findings, evidence)
    actions = remediation(findings, evidence)
    report = {**outcome, "policy": policy, "policy_name": POLICIES[policy], "revision": revision,
        "baseline_revision": baseline_revision, "demo": demo, "scope": scope, "repository": repository,
        "changes": difference(before, files), "endpoints": endpoints, "contracts": contracts,
        "evidence": evidence, "findings": findings, "dependencies": dependencies, "database": database,
        "privacy_routes": routes, "remediation": actions}
    report["graph"] = risk_graph(endpoints, contracts, findings, evidence, dependencies, routes, actions, database, revision)
    report["passport"] = make_passport(report, manifest, supplied_digests, build_digest, now, repository, commit)
    return report
