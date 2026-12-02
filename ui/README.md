# LightShield AI — Security Command Centre UI (Z01)

An enterprise-grade, fully offline, responsive web console for reviewing the
synthetic lab output of LightShield AI. Open `ui/index.html` directly
(double-click, or via the browser's file protocol). No server, no build step,
no network access, no external assets — everything (HTML, CSS, JS, icons,
embedded data) is committed in this directory.

This is a **development lab console for synthetic data**. It is not a
production SOC, not a live monitoring feed and not a validated
machine-learning product. All figures describe the deterministic scenario in
`lightshield.core.scenario()` and the hand-authored evaluation corpus.

## Files and ownership

Everything in this `ui/` tree (plus `tests/test_ui.py` in the repository root)
is new work added by workstream Z01. No file outside this set was modified by
the UI workstream.

```
ui/
  index.html                 App shell: header, sidebar, views, drawer, dialogs
  assets/css/app.css         Complete design system (dark + light themes)
  assets/js/util.js          Namespace, pub/sub, DOM helpers, formatting,
                             canonical JSON, pure-JS SHA-256, chain verifier
  assets/js/state.js         Snapshot validation, derived indexes, file import
  assets/js/theme.js         Dark/light theme persistence
  assets/js/components.js    KPI cards, chips, tables, empty states, drawer,
                             toasts, shared record renderers
  assets/js/nav.js           Collapsible sidebar, mobile drawer, hash routing,
                             global search, "Load lab output" flow
  assets/js/timeline.js      Canonical-order evidence timeline
  assets/js/graph.js         Interactive SVG relationship explorer
  assets/js/view-dashboard.js      National dashboard
  assets/js/view-institution.js    Institutional dashboard
  assets/js/view-incidents.js      Security incident monitoring
  assets/js/view-financial.js      Financial anomaly monitoring
  assets/js/view-cases.js          Investigation cases
  assets/js/view-investigation.js  Investigation detail (graph + timeline)
  assets/js/view-about.js          Data & limitations
  assets/js/app.js           Boot, routing, view dispatch, error boundary
  data/snapshot.js           Committed embedded lab snapshot
  tools/make_snapshot.py     Snapshot regenerator (stdlib-only)
  README.md                  This file
  WORKLOG.md                 Execution log and verification record
tests/test_ui.py             Contract tests (repository root)
```

## Usage

Open `ui/index.html` in any modern browser. No installation is required.

- **Navigation**: sidebar on desktop (collapsible to an icon rail, state
  remembered), slide-over drawer with hamburger on mobile (<768 px).
- **Views**: national dashboard (default), institutional dashboard, incidents,
  financial monitoring, cases, investigation detail, data & limitations.
- **Global search**: the header search box filters the current view.
  Escape clears it.
- **Theme**: the header button toggles dark (default) and light themes; the
  choice is persisted and respects the OS preference on first visit.
- **Load lab output**: header button accepts the five JSON files produced by
  `python3 -m lightshield.lab` and `python3 -m lightshield.demo` (see below).
  Each file is matched by exact filename, validated, and reported per file.
  `custody-summary.json` is optional; the other four are required.

## Data contract

The UI consumes exactly the five JSON artefacts written to `build/`:

| File | Required | Key content |
|---|---|---|
| `report.json` | yes | events, alerts, evidence chain, head, institutions |
| `investigations.json` | yes | one `{graph, triage}` item per alert |
| `lab-summary.json` | yes | case list, audit records, export verification |
| `evaluation.json` | yes | precision/recall corpus metrics |
| `custody-summary.json` | no | snapshot count, checkpoint signature, digests |

The committed `ui/data/snapshot.js` embeds all five as a single
`window.LIGHTSHIELD_SNAPSHOT` assignment, generated from a real pipeline run.

Amounts are minor units (pesewas) and are displayed as `₵X,XXX.XX`
(`amount_minor / 100`).

The dashboard recomputes the SHA-256 evidence chain client-side with a small
pure-JS implementation of canonical JSON + SHA-256 (no WebCrypto dependency,
so it also works from the file protocol) and shows a PASS/FAIL badge; the
reported head is always displayed alongside the mode.

## Regenerating the embedded snapshot

From the repository root:

```
python3 ui/tools/make_snapshot.py
```

The tool runs the official pipeline (`python3 -m lightshield.lab` and
`python3 -m lightshield.demo`) in an isolated temporary directory — it never
reimplements the lab, and it writes nothing to the working tree's `build/`.
It cross-checks the assembled snapshot against
`lightshield.core.analyze`, `lightshield.investigation.relationship_graph`,
`lightshield.investigation.risk_recommendation` and `lightshield.core.verify_chain`
before embedding it.

Determinism: all structure is deterministic and matches the official modules
exactly. Three fields are volatile per run and may differ between
regenerations — `labSummary.audit_head` (random ephemeral keys),
`evaluation.elapsed_ms` (timing measurement) and
`custodySummary.snapshot_digests` (random ephemeral keys). This is documented
and expected; the test suite ignores them where appropriate.

## Accessibility

- Semantic landmarks (header, nav, main, footer), skip-to-content link.
- Full keyboard operation: sidebar toggle, drawer navigation, institution tabs,
  filters, graph traversal (Tab, arrow keys, Enter), zoom buttons (44 px
  targets), ESC closes drawers and dialogs with focus traps.
- `aria-live` result counts for every filtered list; `aria-current` on the
  active nav item; `role="status"` loading and toast regions.
- Visible focus styles, WCAG AA text contrast in both themes,
  `prefers-reduced-motion` and `forced-colors` support.
- All interactive elements are real `<button>`, `<a>` or `<input>` elements.

## Offline guarantee

No file under `ui/` contains any external URL literal, and the UI performs no
network requests: fonts are the system stack, all icons are inline SVG, the
snapshot is embedded, and the graph obtains the SVG namespace at runtime from
a parser-created element so no namespace URL literal appears in source. This
is enforced by `tests/test_ui.py` (offline scan) and by CI.

## Limitations

- Static, offline snapshots only — never a live or real-time feed.
- Synthetic data only: three fictional institutions, nine events, three
  alerts. Evaluation metrics describe a hand-authored corpus and are not
  real-world banking performance.
- Alerts are review-required leads; shared beneficiaries are always labelled
  AMBIGUOUS and are never treated as attribution.
- Triage scores are illustrative rules (`policy_version` LAB-1); no automated
  or financial action is ever taken by this UI (`action_executed: false`).
- The SHA-256 chain detects change against a trusted head; it is not legal
  custody or an independently anchored vault. Verification badges are
  development aids.
- Volatile fields (audit head, digests, elapsed time) change between snapshot
  regenerations; everything else is deterministic.

## Tests

```
python3 -m unittest discover -s tests -v
```

`tests/test_ui.py` (stdlib-only, deterministic, no network) covers snapshot
parsing, referential integrity, determinism cross-checks against the official
modules, the offline guarantee, asset integrity of `index.html`, and a full
snapshot-regeneration run inside a temporary copy of the repository.
