# ReleaseGuard

**Evidence-driven deployment assurance for modern and AI-generated applications.**

[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![ReleaseGuard verification](https://github.com/sidhesh0706/ReleaseGuard/actions/workflows/releaseguard-ci.yml/badge.svg?branch=main)](https://github.com/sidhesh0706/ReleaseGuard/actions/workflows/releaseguard-ci.yml)
![Agent Forge 2026 — 1st place](https://img.shields.io/badge/Agent%20Forge%202026-1st%20place-D4A017)

A working application is not necessarily ready to deploy. ReleaseGuard combines code changes, test coverage, incident history, and security evidence into an explainable **GO / CANARY / HOLD** recommendation. Its repository workflow adds application-specific security contracts, mandatory evidence gates, and revision-bound advisories to surface risks that a successful build alone cannot establish.

**First place at Agent Forge 2026** · Team LLmborghini, CMRIT's 24-hour Agentic AI Hackathon.

**Verified:** 42 automated tests passed in CI · 30/30 mandatory-HOLD cases blocked · 10/10 eligible controls recommended GO in a 40-case synthetic policy benchmark.

<p align="center">
  <a href="docs/screenshots/release-advisory.webp"><img src="docs/screenshots/release-advisory.webp" alt="Original Evidence Review showing a HOLD recommendation, 88 of 100 score, seven evidence files, and a release gate" width="820"></a>
</p>

*Original Evidence Review: the synthetic checkout scenario pauses deployment at 88/100 because a destructive migration requires a verified restore plan. Click any screenshot for the original image.*

## Technical innovations

| Capability | Engineering contribution |
| --- | --- |
| Application-specific security contracts | Infer candidate authentication, ownership and administrator requirements from supported route patterns; accept declared contracts and execute positive and negative assertions against trusted synthetic handlers. |
| Evidence sufficiency & release gates | Distinguish observed risk from missing or unsupported verification. Failed mandatory checks block promotion even at low observed risk. |
| Typed cross-layer risk graph | Connect source files, endpoints, contracts, findings, dependency instances, evidence and the release gate using directed, provenance-labelled relationships. |
| Dependency intelligence | Resolve direct and transitive npm instances, identify shared (diamond-shaped) dependency paths, compare lockfiles and flag candidate privacy routes. |
| Counterfactual remediation | Recompute a hypothetical release recommendation from proposed actions without changing the actual decision or passport. |
| Revision-bound Release Passport | Bind source, baseline, optional build manifest, scope, policy and evidence through digests; verify integrity, freshness and matching assessment. The passport is unsigned. |
| Local-first assessment | Inspect selected source and baseline snapshots with bounded intake and exclusion accounting; no arbitrary uploaded code execution or API key required. |

## Quick start

Python **3.10+**; no third-party Python dependencies.

```bash
git clone https://github.com/sidhesh0706/ReleaseGuard.git
cd ReleaseGuard
python server.py
```

If port `8765` is busy, start the server on an available alternative, such as `8766`:

```powershell
# Windows PowerShell
$env:PORT = '8766'; python server.py
```

```bash
# Linux/macOS
PORT=8766 python server.py
```

Open `http://127.0.0.1:8766/` (Evidence Review) or `http://127.0.0.1:8766/repository` (Repository Review). In PowerShell, remove the override after stopping the server with `Remove-Item Env:PORT` to restore the default.

| Workspace | What to try |
| --- | --- |
| [Evidence Review](http://127.0.0.1:8765/) | Load **Checkout privacy route**, then **Run assessment**. Explore HOLD, CANARY and GO scenarios, security evidence, privacy routes and rollback. |
| [Repository Review](http://127.0.0.1:8765/repository) | Select **Review original build** (HOLD), inspect failed contracts and their risk graph, simulate remediation, then review the corrected build (GO) and verify its Release Passport. Import your own authorized local source for a bounded analysis. |

[Watch the original hackathon demo video](https://drive.google.com/file/d/1_V-tnrRWpwkDlZiZykFptociP6N-bEAD/view?usp=sharing) · [Hackathon presentation deck](Releaseguard%20Final%20PPT.pptx) · [Technical walkthrough](docs/repository-review.md#three-minute-technomeet-walkthrough)

## Screenshots

<p align="center">
  <a href="docs/screenshots/repository-contracts.webp"><img src="docs/screenshots/repository-contracts.webp" alt="Repository Security Contracts showing failed and passed synthetic access-control assertions" width="395"></a>
  <a href="docs/screenshots/repository-risk-graph.webp"><img src="docs/screenshots/repository-risk-graph.webp" alt="Interactive Release Risk Graph highlighting a typed relationship path to the release gate" width="395"></a>
</p>

<p align="center"><strong>Security Contracts</strong> — observed assertions &amp; mandatory gates &nbsp; · &nbsp; <strong>Release Risk Graph</strong> — evidence provenance &amp; traceability</p>

<table>
  <tr>
    <td width="220"><a href="docs/screenshots/evidence-review-landing.jpg"><img src="docs/screenshots/evidence-review-landing.jpg" alt="Original Evidence Review landing page and evidence intake" width="200"></a></td>
    <td><strong>Original Evidence Review</strong><p>Four built-in release scenarios, seven evidence inputs and a transparent decision canvas. The original workflow remains available alongside Repository Review.</p><a href="docs/screenshots/evidence-review-assessment.jpg">View complete populated assessment</a></td>
  </tr>
</table>

## Architecture

```mermaid
flowchart TD
    A["HTML / CSS / JavaScript UI"] --> S["Python HTTP API · loopback by default"]
    S --> E["Evidence Review: diff + supplied artifacts"]
    S --> R["Repository Review: local source / baseline + declared reports or bundled demo"]
    C["Repository CLI"] --> R
    E --> D["Diff, coverage, incidents, static findings and dependency evidence"]
    R --> M["Bounded text intake, source manifest and baseline comparison"]
    R --> T["Controlled assertions · bundled synthetic handlers only"]
    M --> K["Route/contract inventory, static findings and dependency analysis"]
    K --> P["Repository policy: observed risk + evidence sufficiency"]
    T --> P
    D --> G["Original GO / CANARY / HOLD advisory"]
    P --> H["Revision-bound GO / CANARY / HOLD advisory"]
    H --> I["Typed risk graph"]
    H --> J["Hypothetical remediation"]
    H --> L["Unsigned Release Passport"]
```

**Stack:** Python standard-library HTTP server, Python AST and lightweight static rules, SHA-256 manifests, npm lockfile graph traversal, vanilla HTML/CSS/JavaScript, and GitHub Actions. Neither assessment executes uploaded application code. Only the bundled synthetic handlers are invoked for behavioral assertions.

[Architecture, APIs, scoring rules and CLI examples](docs/repository-review.md)

## Reproducible benchmark

Run `python benchmark_release.py`. The dataset contains 40 handcrafted policy cases: 30 mandatory-HOLD scenarios and 10 eligible controls.

| Synthetic policy comparison | Original diff engine | Repository review |
| --- | ---: | ---: |
| Mandatory-HOLD cases correctly blocked | 8/30 | **30/30** |
| Must-HOLD cases incorrectly recommended GO | 9 | **0** |
| Must-HOLD cases incorrectly recommended CANARY | 13 | **0** |
| Eligible controls recommended GO | 9/10 | **10/10** |

These results measure agreement with the specified **synthetic release policy**, not vulnerability-detection accuracy, calibrated failure probability or real-world deployment safety. The five labelled holdout cases are also authored examples, not independent validation.

## Testing & verification

```bash
python -m unittest -v
python benchmark_release.py
node --check web/app.js
node --check web/repository.js
node test_browser.mjs
```

**42/42 tests passed on Linux CI**, covering unit and HTTP integration tests, security contract and revision-bound verification, and the original evidence scenarios. GitHub Actions also verifies JavaScript syntax, the synthetic benchmark, and desktop/mobile browser workflows (Node.js 22 and Chrome for browser tests). [Verification run](https://github.com/sidhesh0706/ReleaseGuard/actions/runs/51972621135) · [Latest workflow runs](https://github.com/sidhesh0706/ReleaseGuard/actions/workflows/releaseguard-ci.yml).

## Supported scope & limitations

- Supports unified diffs, LCOV/coverage.py, incident and classified network-flow CSV, npm audit and npm lockfiles v2/v3. Repository review recognizes candidate Python, Express and Next.js endpoints and Supabase policy declarations.
- Imported code is assessed as a bounded source snapshot; exclusions and unsupported verification are explicit. Static candidates and user-supplied reports are not independently authenticated findings. Imported dynamic applications remain HOLD while mandatory independent behavioral verification is unavailable.
- Behavioral checks apply only to the bundled synthetic service. ReleaseGuard does not perform unrestricted runtime testing, live packet capture, arbitrary dependency installation or machine-learning inference.
- The Release Passport is an unsigned content-bound advisory, not an identity attestation or production safety guarantee. The release owner retains deployment authority.
- **Implemented:** project CI verification and CLI. **Not implemented:** automatic collection of evidence from external CI pipelines, signed attestations, external scanner integrations or live canary monitoring.

<details>
<summary><strong>Additional screenshots</strong> — click to expand</summary>

| Repository import | Remediation simulator |
| --- | --- |
| <a href="docs/screenshots/repository-import.webp"><img src="docs/screenshots/repository-import.webp" alt="Repository source import workspace" width="395"></a> | <a href="docs/screenshots/repository-remediation.webp"><img src="docs/screenshots/repository-remediation.webp" alt="Hypothetical GO result while actual assessment remains HOLD" width="395"></a> |
| **Release Passport** | **Full Evidence Review assessment** |
| <a href="docs/screenshots/repository-passport.webp"><img src="docs/screenshots/repository-passport.webp" alt="Corrected synthetic build and matching unsigned release passport" width="395"></a> | <a href="docs/screenshots/evidence-review-assessment.jpg"><img src="docs/screenshots/evidence-review-assessment.jpg" alt="Full original Evidence Review assessment" width="300"></a> |
| **Security evidence** | **Privacy route** |
| <a href="docs/screenshots/security-evidence.webp"><img src="docs/screenshots/security-evidence.webp" alt="Original security evidence and transitive dependency graph" width="395"></a> | <a href="docs/screenshots/privacy-route.webp"><img src="docs/screenshots/privacy-route.webp" alt="Original candidate privacy route" width="395"></a> |

</details>

## Documentation

- [Current engineering guide](docs/repository-review.md) — trust model, architecture, evidence formats, APIs, CLI, benchmark and presentation walkthrough.
- [Original prototype technical guide](info.md) — historical detailed reference for the original Evidence Review.
- [Hackathon presentation](Releaseguard%20Final%20PPT.pptx) — preserved submission material.

