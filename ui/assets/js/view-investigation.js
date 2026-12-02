/*
 * LightShield AI — view-investigation.js
 * Investigation detail: alert summary, transparent risk triage with score
 * gauge and reasons, the interactive evidence relationship graph and the
 * event timeline side by side, with the uncertainty limitation shown
 * verbatim. Review-only: no action has been executed.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function scoreTone(score) {
    if (score >= 80) { return "critical"; }
    if (score >= 60) { return "high"; }
    return "info";
  }

  function scoreGauge(score) {
    // Semi-circular arc gauge, 0-100. Deterministic SVG, no animation.
    var angle = Math.PI * (1 - Math.min(Math.max(score, 0), 100) / 100);
    var cx = 70, cy = 62, r = 52;
    var x = cx + r * Math.cos(angle), y = cy - r * Math.sin(angle);
    var large = score > 50 ? 1 : 0;
    return '<svg class="gauge" viewBox="0 0 140 80" role="img" aria-label="Risk score ' + score + ' of 100">' +
      '<path class="gauge-track" d="M ' + (cx - r) + " " + cy + " A " + r + " " + r + " 0 0 1 " + (cx + r) + " " + cy + '"></path>' +
      '<path class="gauge-fill gauge-' + scoreTone(score) + '" d="M ' + (cx - r) + " " + cy + " A " + r + " " + r +
      " 0 " + large + " 1 " + x + " " + y + '"></path>' +
      '<text x="70" y="56" class="gauge-value">' + score + "</text>" +
      '<text x="70" y="74" class="gauge-caption">/ 100</text></svg>';
  }

  function triagePanel(triage) {
    return LS.ui.panel({ title: "Risk triage", subtitle: "Policy " + triage.policy_version + " · review only" },
      '<div class="triage">' +
        '<div class="triage-gauge">' + scoreGauge(triage.score) +
          '<p class="triage-decision">' + LS.esc(triage.decision) + "</p></div>" +
        '<div class="triage-body">' +
          '<p class="triage-reasons"><span class="micro-label">Reasons</span>' +
            triage.reasons.map(function (reason) { return LS.esc(reason); }).join(" · ") + "</p>" +
          '<p class="triage-rec"><span class="micro-label">Recommendation</span>' +
            LS.esc(triage.recommendation) + "</p>" +
          '<div class="triage-badges">' +
            (triage.action_executed
              ? '<span class="chip chip-state state-open">ACTION EXECUTED</span>'
              : '<span class="chip chip-noaction">' + LS.icon("shield") + "NO ACTION TAKEN — review only</span>") +
            '<span class="chip chip-status">' + LS.esc(triage.decision) + "</span>" +
          "</div>" +
          '<p class="muted small">Illustrative rules from policy ' + LS.esc(triage.policy_version) +
            ". Triage never executes a financial action; a human decision is always required.</p>" +
        "</div></div>");
  }

  function alertSummary(alert) {
    var case_ = LS.index.casesByAlert[alert.id];
    return LS.ui.panel({ title: "Alert summary" },
      '<dl class="record record-inline">' +
        '<div class="record-row"><dt>Alert</dt><dd><code class="mono">' + LS.esc(alert.id) + "</code></dd></div>" +
        '<div class="record-row"><dt>Rule</dt><dd>' + LS.esc(alert.rule) + "</dd></div>" +
        '<div class="record-row"><dt>Severity</dt><dd>' + LS.ui.severityChip(alert.severity) + "</dd></div>" +
        '<div class="record-row"><dt>Status</dt><dd>' + LS.ui.statusChip(alert.status) + "</dd></div>" +
        '<div class="record-row"><dt>Subject</dt><dd><code class="mono">' + LS.esc(alert.subject) + "</code></dd></div>" +
        '<div class="record-row"><dt>Institutions</dt><dd>' + alert.institutions.map(LS.ui.instTag).join("") + "</dd></div>" +
        '<div class="record-row"><dt>Reason</dt><dd>' + LS.esc(alert.reason) + "</dd></div>" +
        '<div class="record-row"><dt>Recommended action</dt><dd>' + LS.esc(alert.recommended_action) + "</dd></div>" +
        '<div class="record-row"><dt>Case</dt><dd>' + (case_
          ? LS.ui.stateChip(case_.state) + ' <code class="mono">' + LS.esc(case_.id) + "</code>"
          : '<span class="muted">no case recorded</span>') + "</dd></div>" +
      "</dl>");
  }

  LS.views.investigation = {
    label: "Investigation detail",
    search: function () { return true; },

    render: function (section, params) {
      var alertId = (params && params.alert) || LS.state.selectedAlert;
      var investigation = alertId ? LS.index.investigationsByAlert[alertId] : null;
      var alert = alertId ? LS.index.alertsById[alertId] : null;

      if (!investigation || !alert) {
        section.innerHTML =
          '<header class="view-head"><div><p class="eyebrow">Investigation</p>' +
          '<h1 class="view-title">Investigation detail</h1></div></header>' +
          LS.ui.panel({}, LS.ui.emptyState({
            icon: "graph",
            title: "No investigation selected",
            message: alertId
              ? "No investigation is available for alert " + alertId + " in the current snapshot."
              : "Open an investigation from the Incidents or Cases view.",
            actionId: "investigation-back",
            actionLabel: "Back to incidents"
          }));
        LS.qs("#investigation-back", section).addEventListener("click", function () {
          LS.navigate("incidents");
        });
        return;
      }

      LS.state.selectedAlert = alertId;
      var graph = investigation.graph;
      var events = graph.timeline.filter(function (event) {
        return LS.eventMatchesQuery(event, LS.state.query);
      });

      section.innerHTML =
        '<header class="view-head">' +
          '<div><p class="eyebrow">Investigation</p>' +
          '<h1 class="view-title">' + LS.esc(LS.titleCase(alert.rule)) + " investigation</h1>" +
          '<p class="view-sub"><code class="mono">' + LS.esc(alert.id) + "</code> · " +
            LS.esc(alert.subject) + " · " + alert.institutions.map(LS.ui.instTag).join("") + "</p></div>" +
          '<div class="view-actions">' +
            '<a class="btn btn-secondary btn-sm" href="#/incidents">' + LS.icon("shield") + "Incidents</a>" +
            '<a class="btn btn-secondary btn-sm" href="#/cases">' + LS.icon("folder") + "Cases</a>" +
          "</div></header>" +
        LS.ui.syntheticNotice() +
        '<div class="invest-top">' + alertSummary(alert) + triagePanel(investigation.triage) + "</div>" +
        LS.ui.limitationNote(graph.limitation, "Uncertainty — shown verbatim from the evidence graph") +
        '<div class="graph-timeline-grid">' +
          '<section class="panel" id="investigation-graph-panel" aria-labelledby="investigation-graph-title">' +
            '<div class="panel-head"><div><h2 id="investigation-graph-title">Evidence relationship graph</h2>' +
            '<p class="panel-sub">Observed relationships only · nodes are clickable</p></div></div>' +
            '<div class="graph-slot" data-role="graph"></div>' +
          "</section>" +
          '<section class="panel" aria-labelledby="investigation-timeline-title">' +
            '<div class="panel-head"><div><h2 id="investigation-timeline-title">Event timeline</h2>' +
            '<p class="panel-sub">' + events.length + " of " + graph.timeline.length + " event(s) shown · canonical order</p></div></div>" +
            '<div class="timeline-slot" data-role="timeline"></div>' +
          "</section>" +
        "</div>";

      LS.graph.mount(LS.qs('[data-role="graph"]', section), graph, {});
      LS.timeline.render(LS.qs('[data-role="timeline"]', section), events, {
        emptyMessage: "No timeline events match the current search."
      });
    }
  };
})();
