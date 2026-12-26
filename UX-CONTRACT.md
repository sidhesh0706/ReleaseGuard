# ReleaseGuard UX contract

Visual identity: [DESIGN.md](DESIGN.md). Business policy and revision semantics: [repository review guide](docs/repository-review.md) and `release_intelligence.py`.

| Capability | Canonical owner | Behavior |
| --- | --- | --- |
| Form | Native HTML controls and `web/repository.js` | App-owned text feedback, source limits enforced by `release_intelligence.py`; preserve selected inputs on failure. |
| Select/Listbox | Native select | Platform popup accepted; keyboard and touch selection remain native. |
| Date | Native datetime-local input | Local collection time is converted to ISO UTC for evidence submission. |
| Scrollbar | `web/repository.css` | Document scrolling; assessment navigation and graph lanes may scroll internally. |
| Status | `status()` in `web/repository.js` | Live pending/success and actionable errors, no native dialog. |
| Assessment views | `render()` in `web/repository.js` | Pressed-state button navigation; revision-specific report stays in memory. |

## Workflow

- Import or demo review clears the prior recommendation before reading or requesting a new assessment. Editing source inputs invalidates the previous output. Results are not persisted or shared through URLs.
- A submitted source digest certifies selected content only. Excluded or unknown scope and unsupported independent tests remain unresolved. Backend gates are authoritative (`release_intelligence.py`).
- Graph focus only explores recorded relationships; remediation selection and passport verification do not mutate the actual report. Hypothetical outcomes are marked as such.
- Downloaded passports contain unsigned advisory data, never source contents. Read-only local selection and in-memory review need no destructive confirmation.
- Browser checks in `test_browser.mjs` cover both demo variants, graph focus, simulation, passport, invalid and incomplete imports, mobile reflow, and original dashboard regression.
