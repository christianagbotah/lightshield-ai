/*
 * LightShield AI — view-cases.js
 * Investigation case views: case cards with state chips, actors, linked
 * alerts and drill-down into the full investigation (graph + triage).
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function visibleCases() {
    var stateFilter = LS.state.filters.cases.state;
    var query = LS.state.query;
    return LS.cases().filter(function (item) {
      if (stateFilter !== "ALL" && item.state !== stateFilter) { return false; }
      if (!query) { return true; }
      var alert = LS.index.alertsById[item.alert];
      var haystack = [item.id, item.alert, item.state, item.opened_by, item.reviewed_by || ""]
        .concat(alert ? [alert.rule, alert.subject, alert.severity, alert.reason] : []);
      var q = query.toLowerCase();
      return haystack.some(function (part) { return String(part).toLowerCase().indexOf(q) >= 0; });
    });
  }

  function caseCard(item) {
    var alert = LS.index.alertsById[item.alert];
    var investigation = LS.index.investigationsByAlert[item.alert];
    return '<article class="case-card" data-case-card="' + LS.esc(item.id) + '">' +
      '<div class="case-head">' + LS.ui.stateChip(item.state) +
      '<code class="mono mono-small case-id">' + LS.esc(item.id) + "</code></div>" +
      '<h3 class="case-title">' + (alert
        ? LS.ui.severityChip(alert.severity) + LS.esc(LS.titleCase(alert.rule))
        : "Unknown alert") + "</h3>" +
      (alert ? '<p class="case-meta">' + alert.institutions.map(LS.ui.instTag).join("") +
        '<span class="mono">' + LS.esc(alert.subject) + "</span></p>" : "") +
      '<dl class="case-grid">' +
        "<div><dt>Linked alert</dt><dd><button type=\"button\" class=\"link-btn mono\" data-open-alert-drawer=\"" +
          LS.esc(item.alert) + '">' + LS.esc(item.alert) + "</button></dd></div>" +
        "<div><dt>Opened by</dt><dd>" + LS.esc(item.opened_by) + "</dd></div>" +
        "<div><dt>Reviewed by</dt><dd>" + LS.esc(item.reviewed_by || "—") + "</dd></div>" +
        "<div><dt>Risk triage</dt><dd>" + (investigation
          ? "Score " + investigation.triage.score + "/100 · " + LS.esc(investigation.triage.recommendation)
          : '<span class="muted">not available</span>') + "</dd></div>" +
      "</dl>" +
      '<div class="case-foot">' +
      (investigation ? '<button type="button" class="btn btn-primary btn-sm" data-open-alert="' + LS.esc(item.alert) + '">' +
        LS.icon("graph") + "Open investigation</button>" : "") +
      '<button type="button" class="btn btn-secondary btn-sm" data-open-alert-drawer="' + LS.esc(item.alert) + '">' +
        LS.icon("info") + "Alert details</button></div></article>";
  }

  LS.views.cases = {
    label: "Cases",
    search: function () { return true; },

    render: function (section) {
      var all = LS.cases();
      var states = { OPEN: 0, REVIEWED: 0, CLOSED: 0 };
      all.forEach(function (item) { if (states[item.state] !== undefined) { states[item.state]++; } });
      var cases = visibleCases();

      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">Investigation casework</p>' +
        '<h1 class="view-title">Cases</h1>' +
        '<p class="view-sub">Synthetic case workflow · analyst opens, supervisor independently reviews</p></div></header>' +
        LS.ui.syntheticNotice() +
        '<div class="kpi-grid">' +
          LS.ui.kpi({ label: "Total cases", value: all.length, icon: "folder" }) +
          LS.ui.kpi({ label: "Open", value: states.OPEN, icon: "flag", tone: states.OPEN ? "critical" : "ok" }) +
          LS.ui.kpi({ label: "Reviewed", value: states.REVIEWED, icon: "check-circle", tone: "info" }) +
          LS.ui.kpi({ label: "Closed", value: states.CLOSED, icon: "lock", tone: "ok" }) +
        "</div>" +
        '<div class="filter-bar" role="group" aria-label="Case filters">' +
          '<div class="filter-field"><label for="case-filter-state">State</label>' +
          '<select id="case-filter-state" class="select">' +
            '<option value="ALL"' + (LS.state.filters.cases.state === "ALL" ? " selected" : "") + ">All states</option>" +
            LS.STATES.map(function (state) {
              return '<option value="' + state + '"' +
                (LS.state.filters.cases.state === state ? " selected" : "") + ">" + state + "</option>";
            }).join("") + "</select></div>" +
          '<div class="filter-actions"><button type="button" class="btn btn-secondary btn-sm" id="case-clear-filters">' +
            LS.icon("x-circle") + "Clear all filters</button></div></div>" +
        '<p class="result-count" role="status" aria-live="polite">Showing ' + cases.length + " of " + all.length + " cases</p>" +
        (cases.length
          ? '<div class="case-grid-cards">' + cases.map(caseCard).join("") + "</div>"
          : LS.ui.panel({}, LS.ui.emptyState({
            title: "No cases match the current filters",
            message: "Adjust the state filter or the header search box to see synthetic cases.",
            actionId: "cases-clear-all",
            actionLabel: "Clear all filters and search"
          })));

      function clearAll() {
        LS.state.filters.cases.state = "ALL";
        LS.state.query = "";
        LS.bus.emit("view:change", { view: "cases", params: {}, reason: "filters" });
      }

      var stateSelect = LS.qs("#case-filter-state", section);
      stateSelect.addEventListener("change", function () {
        LS.state.filters.cases.state = stateSelect.value;
        LS.bus.emit("view:change", { view: "cases", params: {}, reason: "filters" });
      });
      LS.qs("#case-clear-filters", section).addEventListener("click", clearAll);
      var clearAllButton = LS.qs("#cases-clear-all", section);
      if (clearAllButton) { clearAllButton.addEventListener("click", clearAll); }

      LS.qsa("[data-open-alert]", section).forEach(function (button) {
        button.addEventListener("click", function () {
          LS.ui.closeDrawers();
          LS.navigate("investigation", { alert: button.getAttribute("data-open-alert") });
        });
      });
      LS.qsa("[data-open-alert-drawer]", section).forEach(function (button) {
        button.addEventListener("click", function () {
          LS.ui.alertDrawer(button.getAttribute("data-open-alert-drawer"));
        });
      });
    }
  };
})();
