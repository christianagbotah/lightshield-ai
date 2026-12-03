/*
 * LightShield AI — view-about.js
 * Data and limitations view: mode, provenance explanation, every
 * limitation string displayed verbatim, evaluation metrics, custody
 * status and the prominent synthetic-data-only notice.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  LS.views.about = {
    label: "Data and limitations",

    render: function (section) {
      var snapshot = LS.state.snapshot;
      var report = snapshot.report;
      var evaluation = snapshot.evaluation;
      var summary = snapshot.labSummary;
      var custody = LS.custody();
      var chain = LS.verifyEvidenceChain(report);

      var outcomeRows = evaluation.outcomes.map(function (outcome) {
        return "<tr><td>" + LS.esc(outcome.scenario) + "</td><td>" +
          (outcome.expected.length ? outcome.expected.map(LS.esc).join(", ") : '<span class="muted">none</span>') +
          "</td><td>" +
          (outcome.observed.length ? outcome.observed.map(LS.esc).join(", ") : '<span class="muted">none</span>') +
          "</td></tr>";
      }).join("");

      var custodyBlock = custody
        ? '<dl class="record">' +
            '<div class="record-row"><dt>Snapshots</dt><dd>' + custody.snapshot_count + "</dd></div>" +
            '<div class="record-row"><dt>Checkpoint signature</dt><dd>' +
              LS.esc(custody.signature_verified_in_process ? "Reported by lab — not independently verified here" : "Reported not verified") + "</dd></div>" +
            '<div class="record-row"><dt>Snapshot digests</dt><dd><ul class="digest-list">' +
              custody.snapshot_digests.map(function (digest) {
                return '<li><code class="mono mono-small">' + LS.esc(digest) + "</code></li>";
              }).join("") + "</ul></dd></div>" +
            '<div class="record-row"><dt>Limitation</dt><dd class="verbatim">' + LS.esc(custody.limitation) + "</dd></div>" +
          "</dl>"
        : '<p class="muted">custody-summary.json was not provided. It is optional; custody panels degrade ' +
          "gracefully when absent.</p>";

      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">Governance</p>' +
        '<h1 class="view-title">Data and limitations</h1>' +
        '<p class="view-sub">Provenance, verification and every recorded limitation of this offline snapshot</p></div></header>' +
        LS.ui.syntheticNotice() +
        LS.ui.panel({ title: "Provenance", subtitle: "How this snapshot was produced" },
          "<dl class=\"record\">" +
            '<div class="record-row"><dt>Mode</dt><dd>' + LS.ui.modeChip(report.mode) + "</dd></div>" +
            '<div class="record-row"><dt>Current source</dt><dd>' + (LS.state.source === "imported"
              ? "Imported lab output loaded from user-selected files"
              : "Embedded snapshot committed with the repository") + "</dd></div>" +
            '<div class="record-row"><dt>Generator</dt><dd>The offline pipeline <code class="mono">python3 -m ' +
              "lightshield.lab</code> (plus <code class=\"mono\">python3 -m lightshield.demo</code> for " +
              "report.json) writes five JSON files to <code class=\"mono\">build/</code>. " +
              "<code class=\"mono\">python3 ui/tools/make_snapshot.py</code> runs that pipeline in an isolated " +
              "temporary directory and embeds the result as <code class=\"mono\">ui/data/snapshot.js</code>.</dd></div>" +
            '<div class="record-row"><dt>Refresh</dt><dd>Fixed snapshot preview. Regenerate with <code class="mono">python3 ui/tools/' +
              "make_snapshot.py</code> from the repository root. Import disabled in this preview; source pipeline generates " +
              "the five files directly (report.json, investigations.json, lab-summary.json, evaluation.json; " +
              "custody-summary.json optional).</dd></div>" +
            '<div class="record-row"><dt>Events / alerts / cases</dt><dd>' + report.events.length +
              " events · " + report.alerts.length + " alerts · " + LS.cases().length + " cases · " +
              LS.fmtInt(summary.audit_records) + " audit records</dd></div>" +
            '<div class="record-row"><dt>Audit head</dt><dd><code class="mono mono-small mono-block">' +
              LS.esc(summary.audit_head) + "</code></dd></div>" +
            '<div class="record-row"><dt>Evidence chain</dt><dd>' + LS.ui.verifyBadge(chain.ok) +
              " — head <code class=\"mono mono-small\">" + LS.esc(LS.truncate(report.head, 20)) + "…</code></dd></div>" +
          "</dl>") +
        '<div class="dashboard-two">' +
          LS.ui.panel({ title: "Evaluation", subtitle: "Synthetic corpus metrics — not real-world accuracy" },
            '<div class="kpi-grid">' +
              LS.ui.kpi({ label: "Scenarios", value: evaluation.scenario_count }) +
              LS.ui.kpi({ label: "Precision", value: LS.fmtPct(evaluation.precision) }) +
              LS.ui.kpi({ label: "Recall", value: LS.fmtPct(evaluation.recall) }) +
              LS.ui.kpi({ label: "False-positive rate", value: LS.fmtPct(evaluation.false_positive_rate) }) +
            "</div>" +
            '<dl class="record record-inline">' +
              "<div class=\"record-row\"><dt>Outcomes</dt><dd>tp " + evaluation.tp + " · fp " + evaluation.fp +
                " · fn " + evaluation.fn + " · tn " + evaluation.tn + "</dd></div>" +
            "</dl>" +
            LS.ui.table({
              caption: "Scenario outcomes",
              columns: [{ label: "Scenario" }, { label: "Expected" }, { label: "Observed" }],
              rows: outcomeRows
            })) +
          LS.ui.panel({ title: "Evidence custody", subtitle: "Encrypted case snapshots and checkpoint signature" },
            custodyBlock) +
        "</div>" +
        LS.ui.panel({ title: "Limitations — displayed verbatim", subtitle: "From every source file in this snapshot" },
          LS.ui.limitationNote(evaluation.limitations, "evaluation.json — evaluation.limitations") +
          LS.ui.limitationNote(summary.limitation, "lab-summary.json — summary.limitation") +
          (custody ? LS.ui.limitationNote(custody.limitation, "custody-summary.json — custodySummary.limitation") : "") +
          LS.state.snapshot.investigations.map(function (item) {
            return LS.ui.limitationNote(item.graph.limitation,
              "investigations.json — graph.limitation for alert " + item.graph.alert);
          }).join("") +
          '<div class="notice notice-synthetic" role="note">' + LS.icon("alert-triangle", 18) +
          "<div><strong>Not production.</strong> This console renders static, offline, synthetic snapshots. " +
          "Metrics describe a hand-authored corpus and are not real banking performance. No network requests, " +
          "no live monitoring, no automated enforcement.</div></div>") +
        LS.ui.panel({ title: "Verification caveat" },
          '<p class="muted">The SHA-256 evidence chain detects changes against a trusted head. It does not ' +
          "establish legal custody, independent anchoring or authorship, and this UI is not a production " +
          "evidence vault. Verification badges in this console are advisory development aids. Reported signature checks are not cryptographic verification in this viewer.</p>");
    }
  };
})();
