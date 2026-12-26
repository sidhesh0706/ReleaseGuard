# ReleaseGuard repository review

## Engineering audit

Baseline: GitHub main at `bc2350174d85df215326860ff7711edd3c586a44`. The original test suite passed 20 of 21 tests, with the Windows symlink test skipped. The original release gate uses a weighted diff-only assessment, regex-based added-line inspection, optional coverage and incident evidence, npm lockfile traversal and network metadata. Its useful dashboards and assessment endpoints remain available.

The original engine can miss a removed authorization check and cannot independently demonstrate object-level authorization. It also treats several absent evidence types as optional and has no binding between the review decision and actual artifact identity. The repository workflow addresses these issues with a conservative source-snapshot policy, evidence requirements, executable synthetic security contracts, graph relationships and unsigned revision-bound passports.

## Architecture

```mermaid
flowchart TD
    A["Local source / baseline"] --> B["Bounded text intake"]
    C["Bundled synthetic handlers"] --> D["Contract assertions"]
    B --> E["Source manifest + inventory"]
    E --> F["Static and removal analysis"]
    E --> G["Dependency and privacy analysis"]
    D --> H["Verification evidence"]
    F --> H
    G --> H
    H --> I["Risk + evidence policy"]
    I --> J["Actual release recommendation"]
    H --> K["Typed risk graph"]
    I --> L["Hypothetical remediation"]
    J --> M["Unsigned Release Passport"]
```

The application retains the Python standard-library HTTP backend and ordinary HTML, CSS and JavaScript. New repository review endpoints return JSON. No external API key or hosted model is required.

### Source intake and evidence

The input is a map of repository-relative paths to UTF-8 file contents. Intake accepts up to 180 supported files, 300 KB per file and 2 MB total, separately for source and baseline. Browser folder selection and the CLI exclude dependency/build folders, hidden paths, and likely credential files. Excluded entries are counted and surfaced in evidence; unknown or excluded scope cannot receive a bounded passive static-site GO. Counts are importer-declared, not independent proof of repository completeness. No uploaded file is written or executed on the server. The CLI's local file reading assumes an explicitly selected stable directory.

The canonical manifest hashes each submitted file and records location and length. The baseline-to-current manifest comparison reports added, removed and modified paths. A declared Git commit is metadata and is not proof that the snapshot came from that commit.

The report envelope for npm audit, network metadata or coverage contains the original report text, actual collection timestamp and the source digest returned by the initial review. The system checks format, timestamp (within seven days), and declared revision. Provided reports are not independently authenticated. Report envelope digests are included in the passport even when evidence is stale or mismatched.

### Contracts and graph

Python AST inspection recognizes supported decorator routes and the bundled handler convention. Next.js App Router method exports and common Express route patterns provide candidate endpoint inventory. Supabase migration inspection surfaces table declarations, RLS enable/disable statements and observed policy statements. These candidates do not demonstrate complete route coverage or database authorization.

Declare additional requirements using an optional JSON array:

```json
[
  {"method":"GET","route":"/api/documents","kind":"ownership"},
  {"method":"POST","route":"/api/payments","kind":"integrity"}
]
```

Supported kinds are authentication, ownership, admin, privacy and integrity. Inferred and declared requirements remain unverified or unsupported for imported code. The two trusted Python fixtures execute the same nine assertions across authentication, object permission and administrator access. Positive and negative assertions verify only that synthetic handler's behavior with synthetic identities.

The risk graph relates source files, endpoint candidates, contracts, actual assertions, findings, database candidates, dependency instances, evidence, actions and the release gate. Relationships include evidence, confidence, reviewed source digest and the originating revision for baseline removals. The interactive view traces directed paths to the release gate. npm lockfile traversal resolves reachable package instances and exposes multiple observed parent paths to a single instance. A shared instance is not automatically a version conflict.

### Policy and simulation

Observed risk is the capped sum of finding severity weights in the original five dimensions. Evidence completeness counts applicable satisfied checks separately from risk. A failed or unverified mandatory contract is a release blocker, regardless of score. HOLD applies to blockers, missing mandatory evidence or a score of at least 45. CANARY applies to residual high-severity findings or a score of 15–44 once mandatory evidence is satisfied.

The four profiles are public SaaS, internal application, sensitive-data application and static website. The static profile only permits a bounded passive markup/documentation scope; active markup, application code, incomplete inventory or declared unverified requirements remain blocked. Imported dynamic applications remain on HOLD until independent verification can be integrated. The built-in demo completes its narrowly scoped synthetic handler tests.

Remediation groups findings by suggested corrective action, ranks by affected findings and requirements, and reevaluates a hypothetical evidence state. This is a deterministic heuristic rather than a globally optimal set-cover solver. The original report, decision and passport remain unchanged.

### Passport

The unsigned JSON passport includes the source and baseline digests, optional supplied build-manifest digest, policy version, finding IDs, contract statuses, evidence/report digests, issue time and 24-hour expiration. Verification compares the digest and a newly computed assessment with the submitted passport. A changed source, changed build manifest, changed evidence or expired passport invalidates the match. This provides content binding, not a cryptographic attestation of identity or approval. Signing, independent commit provenance and real rollback verification remain future work.

To bind a build manifest generated outside the review:

```sh
python release_diff.py manifest ./dist --out build-manifest.json
python review_cli.py --source ./application --artifact-manifest build-manifest.json --passport-out release-passport.json --out release-review.json
python review_cli.py --source ./application --artifact-manifest build-manifest.json --verify release-passport.json
```

Recreate the build manifest after changing an artifact. Verification will fail when the new manifest differs.

### API

| Endpoint | Request | Result |
|---|---|---|
| POST /api/repository/assess | `{"demo":"insecure"}` or source review object | Complete repository report |
| POST /api/repository/simulate | Review object and remediation action IDs | Hypothetical decision and risk |
| POST /api/repository/verify | Review object and passport | Integrity, match and freshness |
| POST /api/repository/demo-request | Built-in variant, synthetic actor and resource | Synthetic handler response |

For simulation and verification pass `{"review": {...}, "actions": [...]}` or `{"review": {...}, "passport": {...}}`. An imported review accepts `files`, optional `baseline`, `policy`, `repository`, `commit`, `contracts`, `reports`, and `artifact_manifest`.

## Comparison and defensible novelty

| Established capability | ReleaseGuard's contribution |
|---|---|
| [npm audit](https://docs.npmjs.com/auditing-package-dependencies-for-security-vulnerabilities/) reports known dependency vulnerabilities. | Import advisory evidence alongside changed dependency instance paths, source findings and release policy. |
| [Semgrep Code](https://docs.semgrep.dev/semgrep-code/overview) performs static code analysis with rules and data-flow techniques. | Combine static candidates with application-specific behavioral assertions, evidence sufficiency and a deployment recommendation. |
| [Sigstore Cosign](https://docs.sigstore.dev/quickstart/quickstart-cosign/) supports artifact signing and signature verification. | Bind the current unsigned advisory to source and evidence digests, with a clear future integration path for signing. |

Our defensible novelty claim is the integrated workflow: a functional synthetic application can fail access-control contracts, produce evidence-linked release blockers, simulate remediation and independently reassess a corrected version within a single local application. We do not claim individual algorithms, vulnerability detection or artifact hashing are novel by themselves.

## Benchmark and limitations

Run `python benchmark_release.py`. The 40 handcrafted policy cases include synthetic access-control failures and secure fixtures, passive static controls, critical secret-pattern candidates, review gaps, removed controls, migrations and stale evidence. The original engine blocks 8 of 30 policy-mandated HOLD cases; the repository engine blocks 30 of 30 on this bounded dataset. Safe eligible GO results are 9/10 and 10/10 respectively. The five labeled holdout variations are authored examples, not independent external validation. Timings vary by machine. These numbers cannot establish real-world security accuracy.

The local Python suite currently contains 42 tests, including HTTP integration, with 41 passing and one Windows-specific symlink test skipped. The browser integration script (`node test_browser.mjs`, Node 22 and Chrome required) exercises the original and repository workflows, mobile overflow, graph exploration, remediation and passports. Browser execution was blocked locally by Chrome's crash-server launch failure, so visual layout and screenshot generation require the browser verification run. The existing project screenshots remain available in the README.

Current limitations include partial framework inventory, lightweight static data-flow candidates, npm lockfiles only, user-supplied scanner and runtime metadata, no general sandbox execution or automatic GitHub repository ingestion, no external live OSV/Semgrep/Gitleaks adapter, no signed attestation, no live canary observation and no calibrated failure-probability model. The deterministic demo deliberately avoids paid models. A future external test integration should authenticate the runner, bind results to artifacts and retain mandatory failure gates.

## Three-minute technomeet walkthrough

**0:00–0:30 — Problem.** AI-generated applications often look and behave correctly for normal users. Security and release owners need evidence that the application enforces its intended access rules.

**0:30–1:05 — Reproduce.** Select Alice and Bob's budget in the original synthetic document workspace. Show the unexpected 200. Run the original build review. Explain the two failed contracts: users can read one another's documents, and a regular user can access administration.

**1:05–1:40 — Explain.** Inspect the contract matrix and risk graph. Follow a failed assertion to its security contract, finding and HOLD gate. Explain why a 20/100 risk score cannot override a failed security requirement.

**1:40–2:05 — Simulate.** Select both remediation actions and show a hypothetical GO while the actual decision stays HOLD. This illustrates how release owners can reason about remediation before modifying code.

**2:05–2:40 — Verify.** Select the corrected build and rerun the same assertions. Show the 403 for cross-user access, all contracts passing, and the new GO decision in the bounded synthetic scope.

**2:40–3:00 — Bind.** Export the corrected passport. Return to the original build and verify the corrected passport against it. Explain mismatch and the importance of revision-bound evidence.
