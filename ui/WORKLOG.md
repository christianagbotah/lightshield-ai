# Z01 Command Centre UI — Worklog

Workstream Z01 (issue #3), branch `zai/investigation-ui`, based on `main`
at a9b9cf2. Date of execution: 2026-12-02.

## Task summary

Implement an enterprise-grade, offline, responsive Security Command Centre
web UI inside the LightShield AI repository, consuming all five JSON
artefacts produced by `python3 -m lightshield.lab` /
`python3 -m lightshield.demo`, with an embedded committed snapshot, a
stdlib-only regenerator, contract tests, and full documentation. All new
files live under `ui/` plus `tests/test_ui.py`; no pre-existing file was
modified.

## Files created

| File | ~Lines | Purpose |
|---|---|---|
| ui/index.html | 249 | App shell, all view sections, drawer, dialogs, SVG icon sprite |
| ui/assets/css/app.css | 1302 | Design system, dark + light themes, responsive, a11y |
| ui/assets/js/util.js | 312 | Pub/sub, DOM helpers, formatting, canonical JSON, SHA-256, chain verify |
| ui/assets/js/state.js | 463 | Snapshot validation, derived indexes, file import pipeline |
| ui/assets/js/theme.js | 64 | Theme detection, persistence, toggle |
| ui/assets/js/components.js | 393 | KPI cards, chips, tables, empty/loading states, drawer, toasts |
| ui/assets/js/nav.js | 285 | Sidebar, mobile drawer, routing, global search, import flow |
| ui/assets/js/timeline.js | 72 | Canonical-order evidence timeline |
| ui/assets/js/graph.js | 559 | Interactive SVG relationship explorer |
| ui/assets/js/view-dashboard.js | 168 | National dashboard |
| ui/assets/js/view-institution.js | 156 | Institutional dashboard |
| ui/assets/js/view-incidents.js | 170 | Incident monitoring with filters |
| ui/assets/js/view-financial.js | 257 | Financial anomaly monitoring |
| ui/assets/js/view-cases.js | 121 | Case views |
| ui/assets/js/view-investigation.js | 138 | Investigation detail |
| ui/assets/js/view-about.js | 112 | Data & limitations |
| ui/assets/js/app.js | 152 | Boot, routing, view dispatch, error boundary |
| ui/data/snapshot.js | 660 | Committed embedded snapshot (from a real pipeline run) |
| ui/tools/make_snapshot.py | 148 | Stdlib snapshot regenerator |
| ui/README.md | 172 | Usage, data contract, regeneration, a11y, limitations |
| tests/test_ui.py | 235 | Contract tests (stdlib unittest) |
| ui/WORKLOG.md | this file | Execution log |

## Commit list

```
40300f0 Add snapshot generator and committed embedded lab snapshot
d435432 Add command centre shell with collapsible navigation
414976a Add all command centre views with interactive evidence graph
a41f5b6 Add UI contract tests for snapshot integrity and offline guarantee
79e8538 Refresh embedded snapshot and document command centre UI
2d35ed1 Add UI execution worklog with verification record
64fa92b Refresh embedded snapshot volatile fields after final verification
```

One further commit finalises this worklog itself; it cannot contain its
own hash, so `git log main..HEAD` is the authoritative list.

`git diff --name-status main...HEAD` lists only added files (all under
`ui/` plus `tests/test_ui.py`); no pre-existing file is modified or
deleted. The working tree is clean at the end of the workstream.

## Verification results (verbatim)

Run from the repository root on 2026-12-02.

### 1. `python3 -m unittest discover -s tests -v`

```
test_all_script_and_style_assets_exist (test_ui.AssetIntegrityTests.test_all_script_and_style_assets_exist) ... ok
test_index_html_local_references_exist (test_ui.AssetIntegrityTests.test_index_html_local_references_exist) ... ok
test_snapshot_js_assigns_window_global (test_ui.AssetIntegrityTests.test_snapshot_js_assigns_window_global) ... ok
test_committed_snapshot_matches_official_modules (test_ui.DeterminismTests.test_committed_snapshot_matches_official_modules) ... ok
test_no_external_url_literals_under_ui (test_ui.OfflineGuaranteeTests.test_no_external_url_literals_under_ui) ... ok
test_committed_snapshot_referential_integrity (test_ui.ReferentialIntegrityTests.test_committed_snapshot_referential_integrity) ... ok
test_generator_reproduces_valid_snapshot (test_ui.SnapshotGeneratorTests.test_generator_reproduces_valid_snapshot) ... ok
test_snapshot_parses_with_all_sections (test_ui.SnapshotParsingTests.test_snapshot_parses_with_all_sections) ... ok
test_snapshot_section_shapes (test_ui.SnapshotParsingTests.test_snapshot_section_shapes) ... ok
----------------------------------------------------------------------
Ran 66 tests in 1.588s

OK
```

66 tests total: the 57 pre-existing suite tests plus 9 new UI tests.
All pass. (57 + 9 = 66.)

### 2. `python3 -m lightshield.demo`

```
9 events; 3 alerts; chain verified: True
```

### 3. `python3 -m lightshield.lab`

```
  "audit_records": 25,
  "export_verified_in_process": true,
  "audit_head": "6c5cdea9ead2ad84b457894ec3335137b2a393ac8353d52868443a954bf7d7d4",
  "limitation": "Ephemeral demonstration keys; export verification only in this process. No independent anchor."
}
```

(The lab writes the five JSON files to build/; the case list and audit head
are shown in full in the run output. 3 cases, all REVIEWED.)

### 4. `python3 ui/tools/make_snapshot.py` then re-run tests

```
{
  "written": "ui/data/snapshot.js",
  "events": 9,
  "alerts": 3,
  "investigations": 3,
  "cases": 3,
  "custody_snapshots": 3
}
```

Follow-up test run:

```
----------------------------------------------------------------------
Ran 66 tests in 1.561s

OK
```

### 5. Git state

`git status --porcelain` is clean at the end (working tree clean).
`git diff --name-status main...HEAD` shows only new files under ui/ and
tests/test_ui.py — see the final report.

## Browser smoke test (headless Chromium)

Manual functional verification of the committed UI via file protocol, all
passing:

- Dashboard renders: KPI values 3 institutions, 9 events, 3 alerts, 3 cases,
  1 ledger mismatch, export verified YES, 3 custody snapshots; evaluation
  glance 85.7% precision, 100.0% recall, 4.8% FPR, 9 scenarios.
- Client-side SHA-256 evidence chain verification: PASS (pure-JS
  implementation, matches the Python head).
- Incidents: CRITICAL filter narrows to 1 of 3; clear-all restores 3;
  aria-live result count updates.
- Investigation detail: risk gauge (score 90 for LEDGER_INTEGRITY),
  "NO ACTION TAKEN — review only" badge, limitation shown verbatim,
  graph nodes/edges render, timeline events render.
- Graph: node click opens the event drawer (10 record rows); ESC closes;
  zoom buttons change the transform; ArrowRight moves focus from an EVENT
  node to the SYNTHETIC_SUBJECT node; Enter opens the drawer.
- Global search "ledger" on Incidents narrows to 1 result; clearing restores.
- Theme toggle switches data-theme and persists to localStorage; respects
  prefers-color-scheme on first load (light on a light-OS profile).
- Sidebar collapse toggles the icon rail with aria-expanded sync and
  persistence; unknown hash routes fall back to the dashboard.
- Mobile (390 px): hamburger opens the drawer, scrim visible, ESC closes and
  returns focus; event table scrolls horizontally with scroll-hint class.
- Import ("Load lab output") via real file input upload of the five build
  JSON files: "All files validated. Rendering the imported offline snapshot."
  header chip switches to IMPORTED DATA; chain badge still PASS. Missing
  required files, invalid JSON, and wrong-shape files each produce clear
  per-file errors; omitting custody-summary.json succeeds and the custody KPI
  degrades to "—" with an explanatory About note; "Restore built-in snapshot"
  path returns to the embedded snapshot.

## Feature checklist (16 required features)

1. Collapsible navigation sidebar — done (icon rail on desktop, slide-over
   drawer with hamburger under 768 px, keyboard operable, state persisted).
2. National dashboard — done (KPI cards incl. severity counts, case states,
   ledger mismatches, export/custody verification; alert feed; evaluation
   glance; synthetic notice; evidence head with PASS/FAIL badge recomputed
   client-side via a pure-JS SHA-256 over the Python-canonical JSON form).
3. Institutional dashboard — done (tab pills incl. National, per-institution
   KPIs/events/alerts/volumes/timeline).
4. Incidents view — done (cards with severity chips incl. MEDIUM/LOW
   future-proofing, rule/subject/institutions/reason/recommended
   action/status/evidence; severity/rule/institution/status filters; full-text
   search across id/subject/reason/event ids; aria-live result count).
5. Financial view — done (CRITICAL ledger records, cross-institution
   transfer tables with amounts, AMBIGUOUS labels on beneficiary links,
   per-institution and per-subject aggregations).
6. Cases view — done (state chips, opened_by/reviewed_by, linked alert,
   drill-down).
7. Investigation detail — done (score gauge, reasons, recommendation,
   policy_version, decision, action_executed=false badge, graph + timeline
   side-by-side, graph.limitation verbatim).
8. Interactive evidence graph — done (distinct shapes/colours per node kind,
   legend, labelled edges, wheel/pinch zoom, +/- buttons, drag and keyboard
   pan, node drag rearranging, click/Enter drill-down drawer, arrow-key node
   traversal, reset and fit buttons, 44 px targets).
9. Timeline — done (canonical order, kind icons, institution colour coding,
   click opens the drill-down drawer).
10. Filters & search — done (global header search filters the current view,
    per-view filters, clear-all controls everywhere, all keyboard accessible).
11. Responsive — done (breakpoints 767/768/1023/1024 px; drawer nav, stacked
    cards, scrollable tables with shadow hints; verified at 390, 768, 1280
    and 1920 px).
12. Accessibility — done (landmarks, skip link, ARIA roles/labels,
    aria-current, focus-visible styles, ESC + focus traps, aria-live counts,
    AA contrast, prefers-reduced-motion, real interactive elements, 44 px
    targets, forced-colors fallback).
13. Dark and light themes — done (dark default matching the existing demo
    brand, professional light theme, header toggle, localStorage persistence
    wrapped in try/catch, prefers-color-scheme initial value, color-scheme
    meta).
14. Loading/empty/error states — done (structured skeleton while importing,
    designed empty states with clear-filters actions on every view, global
    error boundary with "Restore built-in snapshot" recovery, per-file import
    validation errors).
15. Data import — done (multi-file input matched by exact filename, strict
    per-file validation with per-file success/error feedback, full re-render
    from imported data, optional custody file tolerated, required files
    enforced with clear errors).
16. Data & limitations view — done (mode, all limitation strings verbatim
    from every source, provenance explanation, synthetic-only notice).

## Known limitations

- Static snapshots only; the UI makes no "real-time" or live claims anywhere.
- The Playwright-style automated file upload used during testing can fail
  with a browser NotReadableError when the injected file path is not
  readable by the browser process (a sandbox artifact of the headless
  environment, not of the UI); the same upload path from a readable
  location works end-to-end. Real user-selected files are unaffected.
- Volatile fields (`labSummary.audit_head`, `evaluation.elapsed_ms`,
  `custodySummary.snapshot_digests`) change on every regeneration; the rest
  of the snapshot is byte-identical to the official modules.
- The client-side chain verifier is a development aid; it re-implements the
  canonical JSON + SHA-256 pipeline of `lightshield.core` and is verified by
  the test suite to agree with the official head for the committed snapshot.
- No automated visual-regression tests; the browser smoke tests listed above
  were performed manually in headless Chromium via the file protocol.
- The UI is English-only (the P3 backlog lists multilingual accessibility).

## Integration requirements / notes for the lead agent

- Merge `zai/investigation-ui` as-is; CI (`unittest`, `lightshield.demo`,
  `lightshield.lab`) passes unchanged because the UI is pure addition — no
  existing file is modified. `build/` remains gitignored; the committed
  snapshot lives at `ui/data/snapshot.js`.
- After any change to the scenario, detection rules, graph or triage output,
  regenerate the embedded snapshot with
  `python3 ui/tools/make_snapshot.py` and commit the result; the test suite
  cross-checks the snapshot against the official modules and will fail if
  they drift apart. Note that three volatile fields always differ per run.
- To serve the UI over HTTP instead of the file protocol, any static file
  server works (e.g. `python3 -m http.server` rooted at the repository); no
  server-side component is required or expected.
- The UI deliberately renders only `SYNTHETIC_ONLY` labelled data and always
  surfaces limitation text verbatim; keep this if the corpus or pipeline
  evolves.
- Follow-up candidates (out of Z01 scope): automated browser tests in CI,
  unit tests for the pure-JS SHA-256/canonical-JSON helpers, multilingual
  copy, keyboard shortcuts help overlay.

## Delivery record (Z.ai parallel agent, 2026-12-02)

- Pull request: lightshield-ai repository, pull request #6, branch zai/investigation-ui (Z01 command centre UI). The full URL is recorded in the PR-linked delivery channels; ui/ files must not contain external URL literals (offline guarantee enforced by tests/test_ui.py).
- Branch head at PR creation: `355f625`
- Push credentials: a GitHub personal access token was supplied out-of-band by the repository owner for git push access. It is intentionally **not** recorded in this repository or any committed file — secrets must never be committed (see docs/SECURITY.md). The owner should rotate the token when the engagement ends.
- These workstream branches are additive-only; the lead (ChatGPT) retains review, integration and release ownership. Do not merge without independent review.
