/*
 * LightShield AI — view-institution.js
 * Institutional dashboard: institution selector (tab pills including a
 * "national" option), per-institution KPIs, events, alerts, transfer
 * volumes and an institution timeline.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function tabList() {
    var report = LS.state.snapshot.report;
    var counts = {};
    report.events.forEach(function (event) {
      counts[event.institution] = (counts[event.institution] || 0) + 1;
    });
    var tabs = ['<button type="button" class="inst-tab" role="tab" data-institution="ALL" ' +
      'aria-selected="' + (LS.state.institution === "ALL") + '">' +
      LS.icon("globe") + "National (all institutions)</button>"];
    LS.institutions().forEach(function (institution) {
      tabs.push('<button type="button" class="inst-tab" role="tab" data-institution="' + LS.esc(institution) +
        '" aria-selected="' + (LS.state.institution === institution) + '">' +
        '<span class="inst-dot ' + LS.institutionTone(institution) + '" aria-hidden="true"></span>' +
        LS.esc(institution) + ' <span class="inst-count">' + (counts[institution] || 0) + "</span></button>");
    });
    return '<div class="inst-tabs" role="tablist" aria-label="Institution selector">' + tabs.join("") + "</div>";
  }

  function eventsTable(events) {
    var rows = events.map(function (event) {
      return "<tr>" +
        '<td><button type="button" class="link-btn mono" data-open-event="' + LS.esc(event.id) + '">' +
          LS.esc(event.id) + "</button></td>" +
        "<td>" + LS.esc(LS.fmtTime(event.timestamp)) + "</td>" +
        "<td>" + LS.ui.kindChip(event.kind) + "</td>" +
        '<td class="mono">' + LS.esc(event.subject) + "</td>" +
        '<td class="num">' + LS.esc(LS.fmtMoney(event.amount_minor)) + "</td></tr>";
    }).join("");
    return LS.ui.table({
      caption: "Institution events",
      columns: [{ label: "Evidence ID" }, { label: "Time (UTC)" }, { label: "Kind" },
        { label: "Subject" }, { label: "Amount", className: "num" }],
      rows: rows
    });
  }

  function alertList(alerts) {
    if (!alerts.length) {
      return LS.ui.emptyState({
        title: "No alerts for this institution",
        message: "No synthetic alerts reference this institution in the current snapshot."
      });
    }
    return '<div class="alert-grid">' + alerts.map(function (alert) {
      return '<article class="alert-card">' +
        '<div class="alert-card-head">' + LS.ui.severityChip(alert.severity) +
        "<h3 class=\"alert-card-title\">" + LS.esc(LS.titleCase(alert.rule)) + "</h3></div>" +
        '<p class="alert-card-reason">' + LS.esc(alert.reason) + "</p>" +
        '<p class="alert-card-meta">' + alert.institutions.map(LS.ui.instTag).join("") +
        '<span class="mono">' + LS.esc(alert.subject) + "</span></p>" +
        '<div class="alert-card-foot">' + LS.ui.statusChip(alert.status) +
        '<button type="button" class="btn btn-secondary btn-sm" data-open-alert="' + LS.esc(alert.id) + '">' +
        LS.icon("graph") + "Investigation</button></div></article>";
    }).join("") + "</div>";
  }

  LS.views.institution = {
    label: "Institutional dashboard",
    search: function () { return true; },

    render: function (section) {
      var institution = LS.state.institution;
      var events = LS.eventsForInstitution(institution)
        .filter(function (event) { return LS.eventMatchesQuery(event, LS.state.query); });
      var alerts = LS.alertsForInstitution(institution)
        .filter(function (alert) { return LS.alertMatchesQuery(alert, LS.state.query); });
      var transfers = events.filter(function (event) { return event.kind === "transfer"; });
      var transferVolume = transfers.reduce(function (sum, event) { return sum + event.amount_minor; }, 0);
      var ledgerMismatches = events.filter(function (event) { return event.kind === "ledger_mismatch"; });
      var subjects = {};
      events.forEach(function (event) { subjects[event.subject] = true; });

      var title = institution === "ALL" ? "National overview" : institution;
      var subtitle = institution === "ALL"
        ? "Aggregated view across all synthetic institutions"
        : "Scoped to " + institution + " · offline snapshot";

      var kpis =
        LS.ui.kpi({ label: "Events", value: events.length, icon: "events", sub: "at this scope" }) +
        LS.ui.kpi({ label: "Alerts", value: alerts.length, icon: "shield", sub: "involving this scope" }) +
        LS.ui.kpi({ label: "Transfers", value: transfers.length, icon: "transfer",
          sub: "volume " + LS.fmtMoney(transferVolume) }) +
        LS.ui.kpi({ label: "Ledger mismatches", value: ledgerMismatches.length, icon: "scale",
          tone: ledgerMismatches.length ? "critical" : "ok" }) +
        LS.ui.kpi({ label: "Distinct subjects", value: Object.keys(subjects).length, icon: "users" });

      section.innerHTML =
        '<header class="view-head"><div><p class="eyebrow">Institutional view</p>' +
        '<h1 class="view-title">' + LS.esc(title) + "</h1>" +
        '<p class="view-sub">' + LS.esc(subtitle) + "</p></div></header>" +
        LS.ui.syntheticNotice() +
        tabList() +
        '<div class="kpi-grid">' + kpis + "</div>" +
        LS.ui.panel({ title: "Alerts", subtitle: alerts.length + " alert(s) shown" }, alertList(alerts)) +
        LS.ui.panel({ title: "Events", subtitle: events.length + " event(s) shown" },
          events.length ? eventsTable(events) : LS.ui.emptyState({
            title: "No events match the current filters",
            message: "Clear the search box in the header to see all synthetic events at this scope.",
            actionId: "inst-clear-search",
            actionLabel: "Clear search"
          })) +
        LS.ui.panel({ title: "Timeline", subtitle: "Canonical (timestamp, id) order" },
          '<div class="timeline-slot" data-role="timeline"></div>');

      var timelineSlot = LS.qs('[data-role="timeline"]', section);
      LS.timeline.render(timelineSlot, events, {
        emptyMessage: "No events at this scope."
      });

      var tabs = LS.qsa(".inst-tab", section);
      tabs.forEach(function (tab, index) {
        tab.addEventListener("click", function () {
          LS.state.institution = tab.getAttribute("data-institution");
          LS.bus.emit("view:change", { view: "institution", params: {}, reason: "institution" });
        });
        tab.addEventListener("keydown", function (event) {
          var target = null;
          if (event.key === "ArrowRight") { target = tabs[(index + 1) % tabs.length]; }
          else if (event.key === "ArrowLeft") { target = tabs[(index - 1 + tabs.length) % tabs.length]; }
          else if (event.key === "Home") { target = tabs[0]; }
          else if (event.key === "End") { target = tabs[tabs.length - 1]; }
          if (target) {
            event.preventDefault();
            target.focus();
            target.click();
          }
        });
      });

      LS.qsa("[data-open-alert]", section).forEach(function (button) {
        button.addEventListener("click", function () {
          LS.ui.closeDrawers();
          LS.navigate("investigation", { alert: button.getAttribute("data-open-alert") });
        });
      });
      var clear = LS.qs("#inst-clear-search", section);
      if (clear) {
        clear.addEventListener("click", function () {
          LS.state.query = "";
          LS.bus.emit("view:change", { view: "institution", params: {}, reason: "query" });
        });
      }
    }
  };
})();
