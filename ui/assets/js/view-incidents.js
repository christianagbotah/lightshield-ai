/*
 * LightShield AI — view-incidents.js
 * Security incident monitoring: alert cards with severity indicators and
 * full-text search, filters by severity, rule, institution and status,
 * an aria-live result count and designed empty states.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function filteredAlerts() {
    var filters = LS.state.filters.incidents;
    return LS.state.snapshot.report.alerts.filter(function (alert) {
      if (filters.severity !== "ALL" && alert.severity !== filters.severity) { return false; }
      if (filters.rule !== "ALL" && alert.rule !== filters.rule) { return false; }
      if (filters.institution !== "ALL" && alert.institutions.indexOf(filters.institution) < 0) { return false; }
      if (filters.status !== "ALL" && alert.status !== filters.status) { return false; }
      return LS.alertMatchesQuery(alert, LS.state.query);
    }).slice().sort(function (a, b) {
      var rank = (LS.SEVERITY_RANK[a.severity] !== undefined ? LS.SEVERITY_RANK[a.severity] : 2) -
        (LS.SEVERITY_RANK[b.severity] !== undefined ? LS.SEVERITY_RANK[b.severity] : 2);
      if (rank) { return rank; }
      return a.id < b.id ? -1 : 1;
    });
  }

  function select(id, label, options, value) {
    var opts = options.map(function (option) {
      var opt = typeof option === "string" ? { value: option, label: option } : option;
      return '<option value="' + LS.esc(opt.value) + '"' + (opt.value === value ? " selected" : "") + ">" +
        LS.esc(opt.label) + "</option>";
    }).join("");
    return '<div class="filter-field"><label for="' + id + '">' + LS.esc(label) + "</label>" +
      '<select id="' + id + '" class="select">' + opts + "</select></div>";
  }

  function alertCard(alert) {
    var case_ = LS.index.casesByAlert[alert.id];
    var investigation = LS.index.investigationsByAlert[alert.id];
    var evidence = alert.event_ids.map(function (id) {
      return '<button type="button" class="chip chip-evidence" data-open-event="' + LS.esc(id) + '" ' +
        'title="Open event ' + LS.esc(id) + '">' + LS.esc(id) + "</button>";
    }).join("");
    return '<article class="incident-card" data-alert-card="' + LS.esc(alert.id) + '">' +
      '<div class="incident-head">' +
        '<div class="incident-headline">' + LS.ui.severityChip(alert.severity) +
        '<h3 class="incident-title">' + LS.esc(LS.titleCase(alert.rule)) + "</h3></div>" +
        '<code class="mono mono-small incident-id">' + LS.esc(alert.id) + "</code></div>" +
      '<dl class="incident-grid">' +
        '<div><dt>Subject</dt><dd class="mono">' + LS.esc(alert.subject) + "</dd></div>" +
        "<div><dt>Institutions</dt><dd>" + alert.institutions.map(LS.ui.instTag).join("") + "</dd></div>" +
        "<div><dt>Status</dt><dd>" + LS.ui.statusChip(alert.status) + "</dd></div>" +
        "<div><dt>Case</dt><dd>" + (case_ ? LS.ui.stateChip(case_.state) : '<span class="muted">none</span>') + "</dd></div>" +
      "</dl>" +
      '<p class="incident-reason">' + LS.esc(alert.reason) + "</p>" +
      '<p class="incident-action"><span class="micro-label">Recommended action</span>' + LS.esc(alert.recommended_action) + "</p>" +
      '<p class="incident-evidence"><span class="micro-label">Evidence events</span>' + evidence + "</p>" +
      '<div class="incident-foot">' +
        '<button type="button" class="btn btn-secondary btn-sm" data-open-alert-drawer="' + LS.esc(alert.id) + '">' +
          LS.icon("info") + "Details</button>" +
        (investigation ? '<button type="button" class="btn btn-primary btn-sm" data-open-alert="' + LS.esc(alert.id) + '">' +
          LS.icon("graph") + "Open investigation</button>" : "") +
      "</div></article>";
  }

  function filterBar(alerts, rules, institutions, statuses) {
    var filters = LS.state.filters.incidents;
    return '<div class="filter-bar" role="group" aria-label="Incident filters">' +
      select("incident-filter-severity", "Severity",
        [{ value: "ALL", label: "All severities" }].concat(LS.SEVERITIES.map(function (s) { return { value: s, label: s }; })),
        filters.severity) +
      select("incident-filter-rule", "Rule",
        [{ value: "ALL", label: "All rules" }].concat(rules.map(function (r) { return { value: r, label: LS.titleCase(r) }; })),
        filters.rule) +
      select("incident-filter-institution", "Institution",
        [{ value: "ALL", label: "All institutions" }].concat(institutions),
        filters.institution) +
      select("incident-filter-status", "Status",
        [{ value: "ALL", label: "All statuses" }].concat(statuses),
        filters.status) +
      '<div class="filter-actions"><button type="button" class="btn btn-secondary btn-sm" id="incident-clear-filters">' +
      LS.icon("x-circle") + "Clear all filters</button></div>" +
      "</div>" +
      '<p class="result-count" role="status" aria-live="polite">Showing ' + alerts.length + " of " +
      LS.state.snapshot.report.alerts.length + " alerts</p>";
  }

  LS.views.incidents = {
    label: "Incidents",
    search: function () { return true; },

    render: function (section) {
      var report = LS.state.snapshot.report;
      var rules = [];
      var institutions = [];
      var statuses = [];
      report.alerts.forEach(function (alert) {
        if (rules.indexOf(alert.rule) < 0) { rules.push(alert.rule); }
        if (statuses.indexOf(alert.status) < 0) { statuses.push(alert.status); }
        alert.institutions.forEach(function (name) {
          if (institutions.indexOf(name) < 0) { institutions.push(name); }
        });
      });
      rules.sort();
      statuses.sort();
      var alerts = filteredAlerts();

      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">Security incident monitoring</p>' +
        '<h1 class="view-title">Incidents</h1>' +
        '<p class="view-sub">Rule-based synthetic alerts · every alert requires human review</p></div></header>' +
        LS.ui.syntheticNotice() +
        filterBar(alerts, rules, institutions.map(function (name) {
          return { value: name, label: name };
        }), statuses) +
        (alerts.length
          ? '<div class="incident-grid-cards">' + alerts.map(alertCard).join("") + "</div>"
          : LS.ui.panel({}, LS.ui.emptyState({
            title: "No alerts match the current filters",
            message: "Adjust or clear the filters and the header search box to see synthetic alerts.",
            actionId: "incidents-clear-all",
            actionLabel: "Clear all filters and search"
          })));

      function clearAll() {
        LS.state.filters.incidents = { severity: "ALL", rule: "ALL", institution: "ALL", status: "ALL" };
        LS.state.query = "";
        LS.bus.emit("view:change", { view: "incidents", params: {}, reason: "filters" });
      }

      var severitySelect = LS.qs("#incident-filter-severity", section);
      var ruleSelect = LS.qs("#incident-filter-rule", section);
      var institutionSelect = LS.qs("#incident-filter-institution", section);
      var statusSelect = LS.qs("#incident-filter-status", section);

      severitySelect.addEventListener("change", function () {
        LS.state.filters.incidents.severity = severitySelect.value;
        LS.bus.emit("view:change", { view: "incidents", params: {}, reason: "filters" });
      });
      ruleSelect.addEventListener("change", function () {
        LS.state.filters.incidents.rule = ruleSelect.value;
        LS.bus.emit("view:change", { view: "incidents", params: {}, reason: "filters" });
      });
      institutionSelect.addEventListener("change", function () {
        LS.state.filters.incidents.institution = institutionSelect.value;
        LS.bus.emit("view:change", { view: "incidents", params: {}, reason: "filters" });
      });
      statusSelect.addEventListener("change", function () {
        LS.state.filters.incidents.status = statusSelect.value;
        LS.bus.emit("view:change", { view: "incidents", params: {}, reason: "filters" });
      });
      LS.qs("#incident-clear-filters", section).addEventListener("click", clearAll);
      var clearAllButton = LS.qs("#incidents-clear-all", section);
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
