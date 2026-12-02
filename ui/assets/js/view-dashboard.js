/*
 * LightShield AI — view-dashboard.js
 * National overview dashboard (default view): KPI cards, alert feed,
 * evaluation glance, evidence integrity panel with client-side SHA-256
 * chain verification, and a recent-events table.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function countsBySeverity(alerts) {
    var counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, other: 0 };
    alerts.forEach(function (alert) {
      if (counts[alert.severity] !== undefined) { counts[alert.severity]++; }
      else { counts.other++; }
    });
    return counts;
  }

  function alertCard(alert) {
    var case_ = LS.index.casesByAlert[alert.id];
    return '<article class="alert-card" data-alert-card="' + LS.esc(alert.id) + '">' +
      '<div class="alert-card-head">' + LS.ui.severityChip(alert.severity) +
      '<h3 class="alert-card-title">' + LS.esc(LS.titleCase(alert.rule)) + "</h3></div>" +
      '<p class="alert-card-reason">' + LS.esc(alert.reason) + "</p>" +
      '<p class="alert-card-meta">' + alert.institutions.map(LS.ui.instTag).join("") +
      '<span class="mono">' + LS.esc(alert.subject) + "</span></p>" +
      '<div class="alert-card-foot">' +
      (case_ ? LS.ui.stateChip(case_.state) : LS.ui.statusChip(alert.status)) +
      '<button type="button" class="btn btn-secondary btn-sm" data-open-alert="' + LS.esc(alert.id) + '">' +
      LS.icon("graph") + "Investigation</button></div></article>";
  }

  function integrityPanel(report) {
    var chain = LS.verifyEvidenceChain(report);
    return LS.ui.panel({ title: "Forensic integrity", subtitle: "Client-side SHA-256 evidence chain check" },
      '<div class="integrity">' +
        '<div class="integrity-row">' + LS.ui.verifyBadge(chain.ok) +
          '<p class="integrity-text">' + (chain.ok
            ? "All " + chain.entries + " evidence records re-hash to the reported head in this browser."
            : "Verification failed: " + LS.esc(chain.failure || "chain mismatch")) + "</p></div>" +
        '<p class="integrity-head-label">Evidence head (SHA-256)</p>' +
        '<p><code class="mono mono-small mono-block">' + LS.esc(report.head) + "</code></p>" +
        '<p class="muted small">Hash chaining detects change against a trusted head. It does not establish ' +
        "legal custody, independent anchoring or authorship. This is a development lab artifact, not a " +
        "production evidence vault.</p></div>");
  }

  function eventsTable(events) {
    var rows = events.map(function (event) {
      return "<tr>" +
        '<td><button type="button" class="link-btn mono" data-open-event="' + LS.esc(event.id) + '">' +
          LS.esc(event.id) + "</button></td>" +
        "<td>" + LS.esc(LS.fmtDate(event.timestamp)) + " " + LS.esc(LS.fmtTime(event.timestamp)) + "</td>" +
        "<td>" + LS.ui.instTag(event.institution) + "</td>" +
        "<td>" + LS.ui.kindChip(event.kind) + "</td>" +
        '<td class="mono">' + LS.esc(event.subject) + "</td>" +
        '<td class="num">' + LS.esc(LS.fmtMoney(event.amount_minor)) + "</td></tr>";
    }).join("");
    return LS.ui.table({
      caption: "All synthetic events",
      columns: [
        { label: "Evidence ID" }, { label: "Timestamp" }, { label: "Institution" },
        { label: "Kind" }, { label: "Subject" }, { label: "Amount", className: "num" }
      ],
      rows: rows
    });
  }

  LS.views.dashboard = {
    label: "National dashboard",

    search: function (alert) { return LS.alertMatchesQuery(alert, LS.state.query); },

    render: function (section) {
      var snapshot = LS.state.snapshot;
      var report = snapshot.report;
      var evaluation = snapshot.evaluation;
      var custody = LS.custody();
      var counts = countsBySeverity(report.alerts);
      var caseStates = { OPEN: 0, REVIEWED: 0, CLOSED: 0 };
      LS.cases().forEach(function (item) {
        if (caseStates[item.state] !== undefined) { caseStates[item.state]++; }
      });
      var ledgerAlerts = report.alerts.filter(function (a) { return a.rule === "LEDGER_INTEGRITY"; });

      var filteredAlerts = report.alerts.filter(function (alert) {
        return LS.alertMatchesQuery(alert, LS.state.query);
      });

      var kpis =
        LS.ui.kpi({ label: "Institutions", value: report.institutions.length, icon: "institution",
          sub: "synthetic demo institutions" }) +
        LS.ui.kpi({ label: "Events processed", value: LS.fmtInt(report.events.length), icon: "events",
          sub: "offline snapshot, deduplicated" }) +
        LS.ui.kpi({ label: "Alerts for review", value: LS.fmtInt(report.alerts.length), icon: "shield",
          sub: counts.CRITICAL + " critical · " + counts.HIGH + " high", tone: "alert" }) +
        LS.ui.kpi({ label: "Cases", value: LS.fmtInt(LS.cases().length), icon: "folder",
          sub: caseStates.REVIEWED + " reviewed · " + caseStates.OPEN + " open · " + caseStates.CLOSED + " closed" }) +
        LS.ui.kpi({ label: "Ledger mismatches", value: LS.fmtInt(LS.ledgerMismatchEvents().length), icon: "scale",
          sub: ledgerAlerts.length + " critical alert(s)", tone: "critical" }) +
        LS.ui.kpi({ label: "Export verified", value: snapshot.labSummary.export_verified_in_process ? "YES" : "NO",
          icon: "check-circle",
          sub: "in-process HMAC export check · " + LS.fmtInt(snapshot.labSummary.audit_records) + " audit records",
          tone: snapshot.labSummary.export_verified_in_process ? "ok" : "critical" }) +
        LS.ui.kpi({ label: "Custody snapshots", value: custody ? custody.snapshot_count : "—", icon: "lock",
          sub: custody ? (custody.signature_verified_in_process ? "Ed25519 checkpoint verified in-process" : "signature not verified")
            : "custody-summary.json not provided (optional)",
          tone: custody && custody.signature_verified_in_process ? "ok" : "muted" });

      var evaluationGlance = LS.ui.panel({
        title: "Evaluation glance",
        subtitle: "Synthetic corpus — not real-world accuracy",
        actions: '<a class="btn btn-secondary btn-sm" href="#/about">' + LS.icon("info") + "Limitations</a>"
      },
        '<div class="eval-glance">' +
          LS.ui.kpi({ label: "Precision", value: LS.fmtPct(evaluation.precision), icon: "target" }) +
          LS.ui.kpi({ label: "Recall", value: LS.fmtPct(evaluation.recall), icon: "target" }) +
          LS.ui.kpi({ label: "False-positive rate", value: LS.fmtPct(evaluation.false_positive_rate), icon: "target" }) +
          LS.ui.kpi({ label: "Scenarios", value: evaluation.scenario_count, icon: "beaker",
            sub: "tp " + evaluation.tp + " · fp " + evaluation.fp + " · fn " + evaluation.fn + " · tn " + evaluation.tn }) +
        "</div>");

      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">National overview</p>' +
        '<h1 class="view-title">Security command centre</h1>' +
        '<p class="view-sub">Cross-institution correlation and forensic review · offline snapshot' +
        " · " + LS.esc(LS.state.source === "imported" ? "imported lab output" : "embedded snapshot") + "</p></div></header>" +
        LS.ui.syntheticNotice() +
        '<div class="kpi-grid">' + kpis + "</div>" +
        LS.ui.panel({
          title: "Prioritised alert feed",
          subtitle: filteredAlerts.length + " of " + report.alerts.length + " alert(s) shown"
        },
          filteredAlerts.length
            ? '<div class="alert-grid">' + filteredAlerts.map(alertCard).join("") + "</div>"
            : LS.ui.emptyState({
              title: "No alerts match the current filters",
              message: "Adjust the search box in the header to see synthetic alerts.",
              actionId: "dashboard-clear-search",
              actionLabel: "Clear search"
            })) +
        '<div class="dashboard-two">' +
          evaluationGlance +
          integrityPanel(report) +
        "</div>" +
        LS.ui.panel({ title: "Event ledger", subtitle: "All synthetic events, canonical order" },
        eventsTable(report.events.filter(function (event) {
          return LS.eventMatchesQuery(event, LS.state.query);
        })));

      LS.qsa("[data-open-alert]", section).forEach(function (button) {
        button.addEventListener("click", function () {
          LS.ui.closeDrawers();
          LS.navigate("investigation", { alert: button.getAttribute("data-open-alert") });
        });
      });
      var clear = LS.qs("#dashboard-clear-search", section);
      if (clear) {
        clear.addEventListener("click", function () {
          LS.state.query = "";
          LS.bus.emit("view:change", { view: "dashboard", params: {}, reason: "query" });
        });
      }
    }
  };
})();
