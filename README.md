# ReleaseGuard

**Evidence-based deployment review for release owners and AI-generated applications**

ReleaseGuard brings code changes, test coverage, incident history, and security evidence into a single release review. It returns a **GO**, **CANARY**, or **HOLD** recommendation with a risk breakdown, evidence for each finding, and a rollback checklist. The release owner makes the deployment decision.

Built by **Team LLmborghini**, first place at **Agent Forge 2026**.

ReleaseGuard now includes a repository review workflow alongside its original evidence-driven release assessment. Run `python server.py` and open [Repository review](http://127.0.0.1:8765/repository) to investigate application-specific contracts, evidence sufficiency, cross-layer risk and revision-bound release advisories.

[Demo video link](DEMO%20VIDEO%20LINK.txt) · [Submission deck](Releaseguard%20Final%20PPT.pptx) · [Run the checkout demo](#demo-walkthrough)

---

## Highlights

- **Security contracts.** Infer endpoint requirements from supported Python, Express and Next.js route patterns. Declare additional requirements with JSON. Bundled synthetic service tests independently demonstrate cross-user and administrator authorization failures and their correction.
- **Revision-bound evidence.** Assess a source snapshot and optional baseline, flag changed or removed security controls, check report freshness and identity and block releases when mandatory verification is missing.
- **Risk graph and remediation.** Navigate typed evidence relationships and simulate the effect of corrective actions. Hypothetical outcomes never change the actual recommendation.
- **Release Passport.** Export an unsigned advisory binding a source digest, policy, verification results and evidence digests. Verify it against a fresh assessment and optionally a supplied build manifest.
- **Dependency intelligence.** Trace resolved npm package instances and shared paths, including diamond-shaped dependencies. Identify candidate privacy flows and missing resolution evidence.

- **Network sniffing exposure.** Review supplied, classified network-flow metadata for sensitive data on cleartext or unverified transport. The app uses metadata from your monitoring workflow.
- **Transitive dependencies and vulnerabilities.** Import an npm audit report, compare baseline and proposed lockfiles, and inspect dependency paths in 3D or flat view.
- **Data privacy and sensitive data.** Flag sensitive fields and potential personal data in logs. Trace candidate exposure from changed JavaScript or TypeScript code through a direct npm dependency to a changed transitive package.
- **Explainable release gates.** Combine change impact, coverage, incident history, security, and privacy evidence with hard release gates and recommended actions.
- **Local execution.** Start with Python 3.10+ and its standard library. The server binds to loopback by default, analyzes evidence in memory, and exports a redacted JSON advisory.

---

## Repository review walkthrough

1. Run `python server.py` and visit `/repository`.
2. Expand **Try an access-control request** in the controlled demo, then select Alice and Bob's budget. The original handler returns HTTP 200 for Alice's unauthorized request. The corrected handler returns HTTP 403.
3. Click **Review original build**. ReleaseGuard executes nine positive and negative assertions across four contracts. Two contracts fail and trigger **HOLD**, even at an observed risk score of 20/100.
4. Inspect the source-linked findings and risk graph. Select the proposed remediation actions to simulate promotion eligibility.
5. Click **Review corrected build**. The source is different and the same assertions run again. All four contracts pass and the bounded synthetic review recommends **GO**.
6. Open **Passport**, download the JSON and verify it. Selecting the original build and checking the corrected build's passport demonstrates revision mismatch.

The synthetic service uses in-process, synthetic identity assertions. It does not expose an insecure production service or exercise an arbitrary uploaded repository. See [engineering details and presentation guide](docs/repository-review.md) for the complete trust model and limitations.

### Repository CLI and CI

```sh
python review_cli.py --demo secure --out secure-review.json --passport-out secure-passport.json
python review_cli.py --demo secure --verify secure-passport.json
python review_cli.py --source ./application --baseline ./previous --policy saas --out review.json
python -m unittest -v
python benchmark_release.py
```

The repository CLI ingests bounded UTF-8 source files from an explicitly selected local directory, counts excluded file/directory entries, and does not execute application code. Browser imports count excluded files. A static-site GO requires an explicitly enumerated, bounded passive source selection with no exclusions; the supplied scope is importer-declared, not independent proof of a complete repository. Imported dynamic applications remain HOLD while mandatory independent security tests are unsupported. Use `--fail-on-hold` for a blocking CI exit status. The included GitHub Actions workflow runs unit and API tests, syntax checks and synthetic release verification.

### Synthetic policy benchmark

Reproducible command `python benchmark_release.py`. The 40 handcrafted scenarios include 30 release-blocking cases and 10 eligible controls. Five additional variations within that set are labeled as holdout cases. They do not represent an independently collected dataset.

| Metric | Original diff engine | Repository review |
| --- | ---: | ---: |
| Cases correctly blocked (of 30) | 8 | 30 |
| Must-block cases recommended GO | 9 | 0 |
| Must-block cases recommended CANARY | 13 | 0 |
| Eligible controls recommended GO (of 10) | 9 | 10 |

The benchmark measures agreement with the stated synthetic release policy. It does not establish real-world vulnerability-detection accuracy, calibrated failure probabilities, or production readiness.

---

## Screenshots

Actual application captures from desktop browser verification and the live local Evidence Review. All populated examples use bundled synthetic evidence, not production findings.

### Repository import

![Import-first ReleaseGuard repository workspace](docs/screenshots/repository-import.webp)

### Security contracts and mandatory release gate

![Synthetic original build, HOLD decision, and executed access-control assertions](docs/screenshots/repository-contracts.webp)

### Interactive risk graph

![Focused security contract, typed relationships, and directed path to the release gate](docs/screenshots/repository-risk-graph.webp)

### Remediation simulator

![Hypothetical GO after proposed actions, with the actual assessment remaining HOLD](docs/screenshots/repository-remediation.webp)

### Release Passport

![Corrected synthetic build and matching unsigned revision-bound passport](docs/screenshots/repository-passport.webp)

### Original Evidence Review — landing page

The original award-winning dashboard brings seven release-evidence signals together in a local-first assessment workspace.

![Original ReleaseGuard Evidence Review landing page with scenario selection and evidence intake](docs/screenshots/evidence-review-landing.jpg)

### Original Evidence Review — release advisory

The checkout privacy scenario loads all seven evidence files and returns a HOLD recommendation at 88/100, with a mandatory restore-plan gate and an explainable score composition.

![Original Evidence Review after running the synthetic checkout privacy scenario](docs/screenshots/evidence-review-assessment.jpg)

Explore the original dashboard's detailed [security evidence](docs/screenshots/security-evidence.webp) and [privacy route](docs/screenshots/privacy-route.webp) captures.

---

## Quick start

Requires **Python 3.10** or newer.

```sh
python server.py
```

Then open [http://127.0.0.1:8765](http://127.0.0.1:8765) in your browser.

In PyCharm, open the repository folder, select a Python 3.10+ interpreter, and run the included **ReleaseGuard** configuration or `server.py`. In VS Code, run `server.py` with your selected interpreter.

### Environment configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `RELEASEGUARD_HOST` | `127.0.0.1` | HTTP server bind address |
| `PORT` | `8765` | HTTP server port |

To customize the port or host:
```sh
PORT=9000 python server.py
```
*(On Windows PowerShell: `$env:PORT=9000; python server.py`)*

---

## Repository architecture

```mermaid
flowchart LR
    A[Local folder or synthetic demo] --> B[Bounded source intake and SHA-256 manifest]
    C[Optional baseline and reports] --> B
    B --> D[Route and contract inventory]
    B --> E[Static findings and dependency graph]
    D --> F[Evidence status and mandatory policy gates]
    E --> F
    F --> G[GO / CANARY / HOLD advisory]
    G --> H[Risk graph and hypothetical remediation]
    G --> I[Revision-bound unsigned Release Passport]
```

| Component | Responsibility |
| --- | --- |
| `server.py` | Standard-library HTTP server, loopback by default; serves both dashboards and JSON APIs. |
| `engine.py`, `security_evidence.py`, `dependency_evidence.py` | Original diff, coverage, incidents, network metadata and npm lockfile evidence. |
| `release_intelligence.py`, `security_contracts.py` | Source manifest, baseline regression checks, contracts, policy gates, graph and passport. |
| `review_cli.py`, `release_diff.py` | Local selection, exclusion accounting and revision comparison. |
| `web/repository.html`, `web/repository.js`, `web/repository.css` | Import-first repository workspace with interactive evidence views; original dashboard unchanged. |
| `benchmark_release.py`, `test_browser.mjs`, `test_*.py` | Synthetic policy benchmark, desktop/mobile browser integration and unit/API regression checks. |

---

## Demo walkthrough

Start with **Checkout privacy route**. It loads seven synthetic evidence files and returns **HOLD · 88/100**. The destructive migration triggers a restore-plan gate. Security evidence also flags two of four network flows and shows the high-severity npm audit finding for `demo-replay`, pulled in by `@demo/telemetry`.

The bundled scenarios cover all three recommendations.

| Scenario | How to start | Expected decision | Why? |
| --- | --- | --- | --- |
| **Checkout privacy route** | Select **Checkout privacy route**, then **Run assessment**. | **HOLD · 88/100** | A destructive database migration requires a verified restore plan. Supplied network metadata and npm audit results add security and privacy findings. |
| **Moderate service change** | Select **Moderate service change**, then **Run assessment**. | **CANARY · 24/100** | Touches the checkout critical path, leaves an added line uncovered, and matches a previous incident. |
| **Payment retry logic** | Select **Payment retry logic**, then **Run assessment**. | **CANARY · 19/100** | Coverage reaches 8 of 9 added executable lines, and incident INC-204 matches the changed module. |
| **Low-risk maintenance** | Select **Low-risk maintenance**, then **Run assessment**. | **GO · 0/100** | Copy update on receipt label is fully covered by tests and triggers no release gates. |

### Interactive exploration

1. Select **Checkout privacy route** and click **Run assessment**.
2. Watch the live stage-by-stage workflow progression (Prepare → Dependencies → Network → Privacy → Decision).
3. Open **Security evidence** to inspect the two flagged network flows and explore the 3D dependency path linking direct dependency `@demo/telemetry` to transitive package `demo-replay`. Toggle **Flat view** for a 2D layout.
4. Open **Privacy routes** to trace the candidate route from `src/checkout.js:3` through `@demo/telemetry` to `demo-replay`.
5. In **Findings**, filter by severity (Critical, High, Medium, Low) to review actionable remediation steps.
6. Open **Rollback** for the checklist, including choosing an owner, setting abort thresholds, and verifying recovery. Click **Export** to save the assessment as JSON.
7. Use **Try another scenario** to compare recommendations across scenarios.

---

## Evidence and analysis

| Input | Format | How to generate | Analysis performed |
| --- | --- | --- | --- |
| **Code changes** *(Required)* | Unified diff or Git patch | `git diff main...HEAD > changes.patch` | Detects changed paths, critical areas (auth, billing), destructive schema changes, and static security/privacy anti-patterns. |
| **Test coverage** | LCOV (`.lcov`, `.info`) or `coverage.py` JSON | `coverage json -o coverage.json` | Maps executed and missed lines against added executable lines. Identifies untested changes. |
| **Incident history** | CSV with `id,module,severity` | Export from incident tracker | Correlates past incidents with modified modules using path-segment matching. |
| **Network flows** | CSV with `transport,destination_scope,data_class` | Export from network monitor / service mesh | Flags personal data or credentials sent over cleartext (`http`, `ftp`, `telnet`) or unverified transport. |
| **npm audit report** | JSON (`npm audit --json`) | `npm audit --json > audit.json` | Parses report version 2 vulnerabilities; distinguishes direct from transitive package risks. |
| **npm lockfiles** | Baseline and proposed `package-lock.json`, versions 2 or 3 | Current vs proposed branch lockfiles | Resolves dependency graph edges, identifies root-reachable updates, and checks package integrity metadata. |

*Each evidence file can be up to 750 KB. Use repository-relative paths and coverage data corresponding to the proposed release revision.*

### Security and privacy boundaries

- **Static code checks**: Scans added lines for potential secrets/keys, disabled TLS verification (`verify=False`, `rejectUnauthorized: false`), public network ingress (`0.0.0.0/0`), unsafe dynamic execution (`shell=True`, `eval()`), wildcard CORS (`*`), and personal data in logs.
- **Defensive network metadata**: Uses classification tags provided by the operator. Packet capture and payload inspection are outside the app’s scope.
- **Transitive dependency tracing**: Discovers candidate paths from source import statements to changed nested packages. ReleaseGuard flags candidate routes so teams can verify the runtime payload and destination.
- **Export sanitization**: Exported reports retain line locations and file names, but omit raw source code, matched secret strings, internal registry URLs, and integrity checksums.

### Release scoring and decisions

The composite risk score (0–100) sums five capped dimensions:
- **Change impact** (up to 30 points)
- **Test evidence** (up to 25 points)
- **Security** (up to 20 points)
- **Incident history** (up to 15 points)
- **Privacy** (up to 10 points)

| Recommendation | Assessment rule |
| --- | --- |
| **HOLD** | A hard release gate is active or the score is at least 45. Gates include destructive migrations and critical findings such as potential secrets or cleartext credentials. |
| **CANARY** | Without a HOLD condition: the score is 15–44, added executable lines lack coverage evidence, or a high-severity finding is present. |
| **GO** | The score is below 15, no release gate is active, all assessed added lines have known coverage, and no high or critical findings are present. |

---

## API reference

| Endpoint | Method | Format | Description |
| --- | --- | --- | --- |
| `/api/health` | `GET` | JSON | Service health status (`{"status": "ok"}`) |
| `/demo.json` | `GET` | JSON | Full checkout demo fixture bundle |
| `/demo-moderate.json` | `GET` | JSON | Moderate-risk fixture bundle |
| `/demo-payments.json` | `GET` | JSON | Payment retry fixture bundle |
| `/demo-go.json` | `GET` | JSON | Low-risk maintenance fixture bundle |
| `/api/assess` | `POST` | JSON | Synchronous complete risk assessment |
| `/api/assess/stream` | `POST` | NDJSON | Streaming assessment with stage-by-stage progress events |

### Request payload format

The `/demo*.json` fixtures return `{ "name": "...", "text": "..." }` objects. Both assessment POST endpoints accept plain text strings as artifact values. When reusing a fixture, send each artifact’s `text` value.
- `patch` *(string, required)*: The unified diff.
- `coverage` *(string, optional)*: LCOV or coverage.py JSON text.
- `incidents` *(string, optional)*: CSV text.
- `network_flows` *(string, optional)*: CSV text.
- `npm_audit` *(string, optional)*: npm audit JSON text.
- `baseline_lock` & `release_lock` *(string, optional, paired)*: Baseline and proposed lockfile texts.

### Quick curl example

```sh
# Health check
curl -s http://127.0.0.1:8765/api/health

# Run assessment with a minimal patch
curl -s -X POST http://127.0.0.1:8765/api/assess \
  -H "Content-Type: application/json" \
  -d '{"patch": "--- a/main.py\n+++ b/main.py\n@@ -0,0 +1,2 @@\n+def hello():\n+    return \"world\"\n"}'
```

### Python automation example

Run this while the server is active:

```python
import json
from urllib.request import Request, urlopen

base_url = "http://127.0.0.1:8765"

# Fetch moderate-risk demo bundle
with urlopen(f"{base_url}/demo-moderate.json") as response:
    fixture = json.load(response)

# Prepare plain-text payload
evidence = {key: artifact["text"] for key, artifact in fixture.items()}

# Request assessment
req = Request(
    f"{base_url}/api/assess",
    data=json.dumps(evidence).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urlopen(req) as response:
    report = json.load(response)

print(f"Decision: {report['decision']} (Score: {report['score']}/100)")
# Expected output: Decision: CANARY (Score: 24/100)
```

---

## Tests and verification

Run the complete test suite:

```sh
python -m unittest -v
```

Verify Python and JavaScript syntax:

```sh
python -m py_compile engine.py server.py security_evidence.py dependency_evidence.py test_dependency_evidence.py
node --check web/app.js
```

The test suite covers:
- All four scenario decisions (**HOLD**, **CANARY**, **GO**).
- Transitive dependency resolution and candidate privacy route tracing.
- Export redaction for resolved registry URLs and integrity hashes.
- Tolerating empty context lines and quoted paths in unified diffs.
- Automatic UTF-8 BOM handling across inputs.
- Whitespace tolerance in coverage and case-insensitive incident module matching. Coverage paths must match repository-relative paths, including case.
- Input validation and malformed artifact rejection.

## Future scope

**Diamond dependency analysis** would show both paths when two packages pull in a shared dependency and highlight potential version conflicts. CI integration could collect evidence on each pull request, and checks against historical releases could help calibrate the scoring thresholds.
