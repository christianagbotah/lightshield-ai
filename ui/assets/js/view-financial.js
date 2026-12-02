/*
 * LightShield AI — view-financial.js
 * Financial anomaly monitoring: ledger-integrity records (CRITICAL),
 * cross-institution transfer monitoring with amounts, beneficiary links
 * always labelled AMBIGUOUS (never attribution), and per-institution /
 * per-subject amount aggregations.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function matchesScope(alert) {
    var filters = LS.state.filters.financial;
    if (filters.institution !== "ALL" && alert.institutions.indexOf(filters.institution) < 0) { return false; }
    if (filters.focus !== "ALL") {
      var wanted = filters.focus === "LEDGER" ? "LEDGER_INTEGRITY" : "CROSS_INSTITUTION";
      if (alert.rule !== wanted) { return false; }
    }
    return LS.alertMatchesQuery(alert, LS.state.query);
  }

  function ledgerSection() {
    var filters = LS.state.filters.financial;
    var ledgerAlerts = LS.state.snapshot.report.alerts.filter(function (alert) {
      return alert.rule === "LEDGER_INTEGRITY" && matchesScope(alert);
    });
    var ledgerEvents = LS.ledgerMismatchEvents().filter(function (event) {
      return (filters.institution === "ALL" || event.institution === filters.institution) &&
        LS.eventMatchesQuery(event, LS.state.query);
    });
    if (!ledgerAlerts.length && !ledgerEvents.length) {
      return LS.ui.panel({ title: "Ledger integrity", subtitle: "Reconciliation mismatches (CRITICAL)" },
        LS.ui.emptyState({
          title: "No ledger mismatches match the current filters",
          message: "Reconciliation mismatch events and their critical alerts will appear here.",
          actionId: "financial-clear-ledger",
          actionLabel: "Clear filters"
        }));
    }
    var cards = ledgerAlerts.map(function (alert) {
      return '<article class="incident-card ledger-card">' +
        '<div class="incident-head"><div class="incident-headline">' + LS.ui.severityChip(alert.severity) +
        "<h3 class=\"incident-title\">" + LS.esc(LS.titleCase(alert.rule)) + "</h3></div>" +
        '<code class="mono mono-small incident-id">' + LS.esc(alert.id) + "</code></div>" +
        '<p class="incident-reason">' + LS.esc(alert.reason) + "</p>" +
        '<p class="incident-meta">' + alert.institutions.map(LS.ui.instTag).join("") +
        '<span class="mono">' + LS.esc(alert.subject) + "</span></p>" +
        '<div class="incident-foot">' +
        '<button type="button" class="btn btn-secondary btn-sm" data-open-alert-drawer="' + LS.esc(alert.id) + '">' +
        LS.icon("info") + "Details</button>" +
        '<button type="button" class="btn btn-primary btn-sm" data-open-alert="' + LS.esc(alert.id) + '">' +
        LS.icon("graph") + "Investigation</button></div></article>";
    }).join("");
    var events = ledgerEvents.map(function (event) {
      return "<tr>" +
        '<td><button type="button" class="link-btn mono" data-open-event="' + LS.esc(event.id) + '">' +
          LS.esc(event.id) + "</button></td>" +
        "<td>" + LS.esc(LS.fmtDate(event.timestamp)) + " " + LS.esc(LS.fmtTime(event.timestamp)) + "</td>" +
        "<td>" + LS.ui.instTag(event.institution) + "</td>" +
        '<td class="mono">' + LS.esc(event.subject) + "</td></tr>";
    }).join("");
    return LS.ui.panel({ title: "Ledger integrity", subtitle: "Reconciliation mismatches (CRITICAL)" },
      (cards ? '<div class="incident-grid-cards">' + cards + "</div>" : "") +
      (events ? LS.ui.table({
        caption: "Ledger mismatch events",
        columns: [{ label: "Evidence ID" }, { label: "Timestamp" }, { label: "Institution" }, { label: "Subject" }],
        rows: events
      }) : ""));
  }

  function crossSection() {
    var crossAlerts = LS.state.snapshot.report.alerts.filter(function (alert) {
      return alert.rule === "CROSS_INSTITUTION" && matchesScope(alert);
    });
    var limitation = "Observed relationships only. A shared beneficiary or identifier is not proof of wrongdoing.";
    var investigation = LS.state.snapshot.investigations.filter(function (item) {
      return item.graph.alert && LS.index.alertsById[item.graph.alert] &&
        LS.index.alertsById[item.graph.alert].rule === "CROSS_INSTITUTION";
    })[0];
    if (investigation) { limitation = investigation.graph.limitation; }

    if (!crossAlerts.length) {
      return LS.ui.panel({ title: "Cross-institution transfers", subtitle: "Shared-beneficiary monitoring" },
        LS.ui.emptyState({
          title: "No cross-institution alerts match the current filters",
          message: "Linked transfers observed at multiple institutions within ten minutes appear here.",
          actionId: "financial-clear-cross",
          actionLabel: "Clear filters"
        }));
    }
    var cards = crossAlerts.map(function (alert) {
      var rows = alert.event_ids.map(function (id) {
        var event = LS.index.eventsById[id];
        if (!event) { return ""; }
        return "<tr>" +
          "<td>" + LS.ui.instTag(event.institution) + "</td>" +
          '<td><button type="button" class="link-btn mono" data-open-event="' + LS.esc(event.id) + '">' +
            LS.esc(event.id) + "</button></td>" +
          "<td>" + LS.esc(LS.fmtTime(event.timestamp)) + "</td>" +
          '<td class="num">' + LS.esc(LS.fmtMoney(event.amount_minor)) + "</td></tr>";
      }).join("");
      var total = alert.event_ids.reduce(function (sum, id) {
        var event = LS.index.eventsById[id];
        return sum + (event ? event.amount_minor : 0);
      }, 0);
      return '<article class="incident-card cross-card">' +
        '<div class="incident-head"><div class="incident-headline">' + LS.ui.severityChip(alert.severity) +
        "<h3 class=\"incident-title\">" + LS.esc(LS.titleCase(alert.rule)) + "</h3></div>" +
        '<code class="mono mono-small incident-id">' + LS.esc(alert.id) + "</code></div>" +
        '<p class="incident-reason">' + LS.esc(alert.reason) + "</p>" +
        '<p class="incident-meta"><span class="micro-label">Beneficiary</span>' +
        '<span class="mono">' + LS.esc(alert.subject) + "</span>" + LS.ui.ambiguousTag() + "</p>" +
        LS.ui.table({
          caption: "Linked transfer events for alert " + alert.id,
          columns: [{ label: "Institution" }, { label: "Evidence ID" }, { label: "Time (UTC)" },
            { label: "Amount", className: "num" }],
          rows: rows
        }) +
        '<p class="cross-total"><span class="micro-label">Observed total</span>' +
        LS.esc(LS.fmtMoney(total)) + "</p>" +
        '<div class="incident-foot">' +
        '<button type="button" class="btn btn-secondary btn-sm" data-open-alert-drawer="' + LS.esc(alert.id) + '">' +
        LS.icon("info") + "Details</button>" +
        '<button type="button" class="btn btn-primary btn-sm" data-open-alert="' + LS.esc(alert.id) + '">' +
        LS.icon("graph") + "Investigation</button></div></article>";
    }).join("");
    return LS.ui.panel({ title: "Cross-institution transfers", subtitle: "Shared-beneficiary monitoring" },
      LS.ui.limitationNote(limitation, "Uncertainty — displayed verbatim from the investigation graph") +
      '<div class="incident-grid-cards">' + cards + "</div>");
  }

  function aggregationSections() {
    var filters = LS.state.filters.financial;
    var events = LS.state.snapshot.report.events.filter(function (event) {
      return event.kind === "transfer" &&
        (filters.institution === "ALL" || event.institution === filters.institution) &&
        LS.eventMatchesQuery(event, LS.state.query);
    });
    var byInstitution = {}, bySubject = {};
    events.forEach(function (event) {
      var inst = byInstitution[event.institution] = byInstitution[event.institution] ||
        { count: 0, volume: 0 };
      inst.count++; inst.volume += event.amount_minor;
      var subject = bySubject[event.subject] = bySubject[event.subject] ||
        { count: 0, volume: 0, institutions: [] };
      subject.count++; subject.volume += event.amount_minor;
      if (subject.institutions.indexOf(event.institution) < 0) { subject.institutions.push(event.institution); }
    });
    var institutionRows = Object.keys(byInstitution).sort().map(function (name) {
      var data = byInstitution[name];
      return "<tr><td>" + LS.ui.instTag(name) + "</td><td class=\"num\">" + data.count +
        '</td><td class="num">' + LS.esc(LS.fmtMoney(data.volume)) + "</td></tr>";
    }).join("");
    var subjectRows = Object.keys(bySubject).sort().map(function (subject) {
      var data = bySubject[subject];
      return "<tr><td class=\"mono\">" + LS.esc(subject) + "</td><td class=\"num\">" + data.count +
        "</td><td class=\"num\">" + LS.esc(LS.fmtMoney(data.volume)) + "</td><td>" +
        data.institutions.map(LS.ui.instTag).join(" ") +
        (data.institutions.length > 1 ? " " + LS.ui.ambiguousTag() : "") + "</td></tr>";
    }).join("");

    var institutionTable = institutionRows
      ? LS.ui.table({
          caption: "Transfer volume by institution",
          columns: [{ label: "Institution" }, { label: "Transfers" }, { label: "Volume" }],
          rows: institutionRows
        })
      : LS.ui.emptyState({ title: "No transfers match the current filters", message: "Adjust filters to aggregate transfer volumes." });
    var subjectTable = subjectRows
      ? LS.ui.table({
          caption: "Transfer totals by subject",
          columns: [{ label: "Subject" }, { label: "Transfers" }, { label: "Total" }, { label: "Institutions" }],
          rows: subjectRows
        })
      : LS.ui.emptyState({ title: "No transfers match the current filters", message: "Adjust filters to aggregate subject totals." });

    return '<div class="dashboard-two">' +
      LS.ui.panel({ title: "Volume by institution", subtitle: "Synthetic transfer amounts" }, institutionTable) +
      LS.ui.panel({ title: "Totals by subject", subtitle: "Ambiguous links are leads, never attribution" }, subjectTable) +
      "</div>";
  }

  function filterBar() {
    var filters = LS.state.filters.financial;
    var institutions = LS.institutions();
    return '<div class="filter-bar" role="group" aria-label="Financial monitoring filters">' +
      '<div class="filter-field"><label for="financial-filter-institution">Institution</label>' +
      '<select id="financial-filter-institution" class="select">' +
      '<option value="ALL"' + (filters.institution === "ALL" ? " selected" : "") + ">All institutions</option>" +
      institutions.map(function (name) {
        return '<option value="' + LS.esc(name) + '"' + (filters.institution === name ? " selected" : "") + ">" +
          LS.esc(name) + "</option>";
      }).join("") + "</select></div>" +
      '<div class="filter-field"><label for="financial-filter-focus">Focus</label>' +
      '<select id="financial-filter-focus" class="select">' +
      '<option value="ALL"' + (filters.focus === "ALL" ? " selected" : "") + ">All anomalies</option>" +
      '<option value="LEDGER"' + (filters.focus === "LEDGER" ? " selected" : "") + ">Ledger integrity</option>" +
      '<option value="CROSS"' + (filters.focus === "CROSS" ? " selected" : "") + ">Cross-institution</option>" +
      "</select></div>" +
      '<div class="filter-actions"><button type="button" class="btn btn-secondary btn-sm" id="financial-clear-filters">' +
      LS.icon("x-circle") + "Clear all filters</button></div></div>" +
      '<p class="result-count" role="status" aria-live="polite">' +
      LS.state.snapshot.report.alerts.filter(matchesScope).length + " financial alert(s) match the current filters</p>";
  }

  LS.views.financial = {
    label: "Financial monitoring",
    search: function () { return true; },

    render: function (section) {
      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">Financial anomaly monitoring</p>' +
        '<h1 class="view-title">Financial monitoring</h1>' +
        '<p class="view-sub">Ledger reconciliation and cross-institution transfer review · offline snapshot</p></div></header>' +
        LS.ui.syntheticNotice() +
        filterBar() +
        ledgerSection() +
        crossSection() +
        aggregationSections();

      var institutionSelect = LS.qs("#financial-filter-institution", section);
      var focusSelect = LS.qs("#financial-filter-focus", section);
      institutionSelect.addEventListener("change", function () {
        LS.state.filters.financial.institution = institutionSelect.value;
        LS.bus.emit("view:change", { view: "financial", params: {}, reason: "filters" });
      });
      focusSelect.addEventListener("change", function () {
        LS.state.filters.financial.focus = focusSelect.value;
        LS.bus.emit("view:change", { view: "financial", params: {}, reason: "filters" });
      });

      function clearAll() {
        LS.state.filters.financial = { institution: "ALL", focus: "ALL" };
        LS.state.query = "";
        LS.bus.emit("view:change", { view: "financial", params: {}, reason: "filters" });
      }
      LS.qs("#financial-clear-filters", section).addEventListener("click", clearAll);
      ["#financial-clear-ledger", "#financial-clear-cross"].forEach(function (id) {
        var button = LS.qs(id, section);
        if (button) { button.addEventListener("click", clearAll); }
      });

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
