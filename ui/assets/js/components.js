/*
 * LightShield AI — components.js
 * Shared presentational building blocks: KPI cards, chips, tables with
 * scroll hints, empty/loading states, the drill-down drawer (with focus
 * trap), event/record detail renderers and the toast region.
 * All content is synthetic lab output; nothing here mutates data.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});
  var ui = (LS.ui = LS.ui || {});

  /* ------------------------------------------------------------------ */
  /* Chips and badges                                                    */
  /* ------------------------------------------------------------------ */

  ui.severityChip = function (severity) {
    var tone = (LS.SEVERITY_RANK[severity] !== undefined) ? severity.toLowerCase() : "medium";
    return '<span class="chip chip-severity chip-' + tone + '">' + LS.esc(severity) + "</span>";
  };

  ui.stateChip = function (state) {
    var tone = { OPEN: "state-open", REVIEWED: "state-reviewed", CLOSED: "state-closed" }[state];
    return '<span class="chip chip-state ' + (tone || "state-open") + '">' + LS.esc(state) + "</span>";
  };

  ui.statusChip = function (status) {
    return '<span class="chip chip-status">' + LS.icon("flag") + LS.esc(status) + "</span>";
  };

  ui.kindChip = function (kind) {
    return '<span class="chip chip-kind kind-' + LS.esc(kind) + '">' +
      LS.icon(LS.kindIcon(kind)) + LS.esc(kind) + "</span>";
  };

  ui.instTag = function (institution) {
    return '<span class="chip chip-inst ' + LS.institutionTone(institution) + '">' +
      '<span class="inst-dot" aria-hidden="true"></span>' + LS.esc(institution) + "</span>";
  };

  ui.modeChip = function (mode) {
    return '<span class="chip chip-mode">' + LS.esc(mode) + "</span>";
  };

  ui.ambiguousTag = function () {
    return '<span class="chip chip-ambiguous" title="Observed relationship only, not attribution">' +
      LS.icon("help") + "AMBIGUOUS</span>";
  };

  ui.verifyBadge = function (ok, label) {
    return '<span class="chip chip-verify ' + (ok ? "verify-pass" : "verify-fail") + '" role="img" ' +
      'aria-label="' + (ok ? "Verification passed" : "Verification failed") + '">' +
      LS.icon(ok ? "check-circle" : "x-circle") + LS.esc(label || (ok ? "PASS" : "FAIL")) + "</span>";
  };

  /* ------------------------------------------------------------------ */
  /* KPI cards                                                           */
  /* ------------------------------------------------------------------ */

  ui.kpi = function (options) {
    var label = LS.esc(options.label);
    var value = options.value === null || options.value === undefined ? "—" : LS.esc(options.value);
    var sub = options.sub ? '<p class="kpi-sub">' + LS.esc(options.sub) + "</p>" : "";
    var icon = options.icon ? '<span class="kpi-icon">' + LS.icon(options.icon, 18) + "</span>" : "";
    var tone = options.tone ? " kpi-" + LS.esc(options.tone) : "";
    return '<div class="kpi' + tone + '">' + icon +
      '<p class="kpi-label">' + label + "</p>" +
      '<p class="kpi-value">' + value + "</p>" + sub + "</div>";
  };

  /* ------------------------------------------------------------------ */
  /* Panels, notices, empty and loading states                           */
  /* ------------------------------------------------------------------ */

  ui.panel = function (options, bodyHtml) {
    var head = "";
    if (options && (options.title || options.actions)) {
      head = '<div class="panel-head"><div>' +
        (options.title ? "<h2>" + LS.esc(options.title) + "</h2>" : "") +
        (options.subtitle ? '<p class="panel-sub">' + LS.esc(options.subtitle) + "</p>" : "") +
        "</div>" + (options.actions || "") + "</div>";
    }
    return '<section class="panel"' +
      (options && options.id ? ' id="' + LS.esc(options.id) + '"' : "") + ">" + head + bodyHtml + "</section>";
  };

  ui.syntheticNotice = function (options) {
    var source = LS.state.source === "imported" ? "imported lab output" : "embedded snapshot";
    return '<div class="notice notice-synthetic" role="note">' + LS.icon("alert-triangle", 18) +
      "<div><strong>Synthetic data only.</strong> " + LS.esc(options && options.text ||
        ("Offline snapshot from the LightShield development lab (" + source +
          "). Not real banking data, not a live feed, and not a measure of real-world performance. " +
          "All alerts require human review; no automated action is ever taken.")) + "</div></div>";
  };

  ui.limitationNote = function (text, sourceLabel) {
    return '<blockquote class="limitation">' +
      (sourceLabel ? '<p class="limitation-source">' + LS.esc(sourceLabel) + "</p>" : "") +
      "<p>" + LS.esc(text) + "</p></blockquote>";
  };

  ui.emptyState = function (options) {
    var action = options.actionId
      ? '<button type="button" class="btn btn-secondary" id="' + LS.esc(options.actionId) + '">' +
        LS.icon("x-circle") + LS.esc(options.actionLabel || "Clear filters") + "</button>"
      : "";
    return '<div class="empty-state">' + LS.icon(options.icon || "search", 28) +
      '<p class="empty-title">' + LS.esc(options.title || "Nothing to show") + "</p>" +
      '<p class="empty-message">' + LS.esc(options.message || "") + "</p>" + action + "</div>";
  };

  ui.skeleton = function (repeat) {
    var blocks = "";
    for (var i = 0; i < (repeat || 3); i++) {
      blocks += '<div class="skeleton-card" aria-hidden="true"><div class="skeleton-line w-60"></div>' +
        '<div class="skeleton-line w-90"></div><div class="skeleton-line w-40"></div></div>';
    }
    return '<div class="skeleton">' + blocks + "</div>";
  };

  ui.loadingRegion = function (label) {
    return '<div class="loading-region" role="status" aria-live="polite">' +
      '<span class="spinner" aria-hidden="true"></span>' + LS.esc(label || "Loading snapshot data…") + "</div>";
  };

  /* ------------------------------------------------------------------ */
  /* Tables with horizontal scroll shadow hints                         */
  /* ------------------------------------------------------------------ */

  ui.table = function (options) {
    var head = options.columns.map(function (column) {
      return '<th scope="col"' + (column.className ? ' class="' + LS.esc(column.className) + '"' : "") + ">" +
        LS.esc(column.label) + "</th>";
    }).join("");
    return '<div class="tablewrap" tabindex="0" role="region" aria-label="' +
      LS.esc(options.caption || "Data table") + '">' +
      '<table><caption class="visually-hidden">' + LS.esc(options.caption || "Data table") + "</caption>" +
      "<thead><tr>" + head + "</tr></thead><tbody>" + options.rows + "</tbody></table>" +
      '<span class="scroll-hint scroll-hint-left" aria-hidden="true"></span>' +
      '<span class="scroll-hint scroll-hint-right" aria-hidden="true"></span></div>';
  };

  /** Wire scroll-shadow hints and keyboard scrolling for a rendered container. */
  ui.enhanceTables = function (container) {
    LS.qsa(".tablewrap", container).forEach(function (wrap) {
      var update = function () {
        var max = wrap.scrollWidth - wrap.clientWidth;
        wrap.classList.toggle("scrolled-left", wrap.scrollLeft > 4);
        wrap.classList.toggle("scrolled-right", wrap.scrollLeft < max - 4);
      };
      wrap.addEventListener("scroll", update, { passive: true });
      update();
    });
  };

  /* ------------------------------------------------------------------ */
  /* Focus trap and the drill-down drawer                                */
  /* ------------------------------------------------------------------ */

  var FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), ' +
    'textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

  ui.trapFocus = function (container) {
    function handler(event) {
      if (event.key !== "Tab") { return; }
      var nodes = LS.qsa(FOCUSABLE, container).filter(function (node) {
        return node.offsetParent !== null || node === document.activeElement;
      });
      if (!nodes.length) { return; }
      var first = nodes[0];
      var last = nodes[nodes.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    }
    document.addEventListener("keydown", handler, true);
    return function () { document.removeEventListener("keydown", handler, true); };
  };

  var drawerStack = [];

  function closeTopDrawer() {
    var entry = drawerStack[drawerStack.length - 1];
    if (entry) { entry.close(); }
  }

  ui.closeDrawers = function () { while (drawerStack.length) { closeTopDrawer(); } };

  /**
   * Open the shared drill-down drawer.
   * options: { title, subtitle, bodyHtml (string or Node), onClose, label }
   */
  ui.drawer = function (options) {
    var drawer = LS.qs("#drawer");
    var scrim = LS.qs("#drawer-scrim");
    var titleEl = LS.qs("#drawer-title");
    var subtitleEl = LS.qs("#drawer-subtitle");
    var body = LS.qs("#drawer-body");
    var opener = document.activeElement;

    titleEl.textContent = options.title || "";
    subtitleEl.textContent = options.subtitle || "";
    subtitleEl.hidden = !options.subtitle;
    body.innerHTML = "";
    if (typeof options.bodyHtml === "string") { body.innerHTML = options.bodyHtml; }
    else if (options.bodyHtml) { body.appendChild(options.bodyHtml); }

    drawer.hidden = false;
    scrim.hidden = false;
    requestAnimationFrame(function () {
      drawer.classList.add("open");
      scrim.classList.add("open");
    });
    document.body.classList.add("has-drawer");

    var releaseTrap = ui.trapFocus(drawer);
    var closed = false;

    function close() {
      if (closed) { return; }
      closed = true;
      drawerStack = drawerStack.filter(function (entry) { return entry.close !== close; });
      drawer.classList.remove("open");
      scrim.classList.remove("open");
      document.body.classList.remove("has-drawer");
      releaseTrap();
      LS.qs("#drawer-close").removeEventListener("click", close);
      scrim.removeEventListener("click", close);
      setTimeout(function () {
        drawer.hidden = true;
        scrim.hidden = true;
        body.innerHTML = "";
      }, 180);
      if (opener && typeof opener.focus === "function") { opener.focus(); }
      if (options.onClose) { options.onClose(); }
    }

    LS.qs("#drawer-close").addEventListener("click", close);
    scrim.addEventListener("click", close);

    var entry = { close: close };
    drawerStack.push(entry);

    var first = LS.qsa(FOCUSABLE, drawer)[0];
    if (first) { first.focus(); }
    return close;
  };

  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && drawerStack.length) { closeTopDrawer(); }
  });

  /* ------------------------------------------------------------------ */
  /* Toasts                                                              */
  /* ------------------------------------------------------------------ */

  ui.toast = function (message, tone) {
    var region = LS.qs("#toast-region");
    if (!region) { return; }
    var toast = LS.el("div", { class: "toast toast-" + (tone || "info"), role: "status" });
    toast.innerHTML = LS.icon(tone === "error" ? "x-circle" : "check-circle") + "<span>" + LS.esc(message) + "</span>";
    region.appendChild(toast);
    requestAnimationFrame(function () { toast.classList.add("show"); });
    setTimeout(function () {
      toast.classList.remove("show");
      setTimeout(function () { toast.remove(); }, 220);
    }, 4200);
  };

  /* ------------------------------------------------------------------ */
  /* Detail renderers shared by graph, timeline and tables               */
  /* ------------------------------------------------------------------ */

  function recordRow(label, valueHtml) {
    return '<div class="record-row"><dt>' + LS.esc(label) + '</dt><dd>' + valueHtml + "</dd></div>";
  }

  ui.alertsMentioningEvent = function (eventId) {
    return LS.state.snapshot.report.alerts.filter(function (alert) {
      return alert.event_ids.indexOf(eventId) >= 0;
    });
  };

  /** Full drawer body for an event record (used by graph nodes, timeline, tables). */
  ui.eventDetail = function (event) {
    var evidence = LS.index.evidenceByEventId[event.id];
    var alerts = ui.alertsMentioningEvent(event.id);
    var cases = alerts.map(function (alert) { return LS.index.casesByAlert[alert.id]; })
      .filter(function (item) { return !!item; });

    var alertHtml = alerts.length
      ? alerts.map(function (alert) {
          return '<li><button type="button" class="link-btn" data-open-alert="' + LS.esc(alert.id) + '">' +
            ui.severityChip(alert.severity) + LS.esc(alert.rule) +
            ' <code class="mono">' + LS.esc(alert.id) + "</code></button></li>";
        }).join("")
      : '<li class="muted">None</li>';
    var caseHtml = cases.length
      ? cases.map(function (item) {
          return "<li>" + ui.stateChip(item.state) + ' <code class="mono">' + LS.esc(item.id) + "</code> — " +
            LS.esc(item.opened_by) + "</li>";
        }).join("")
      : '<li class="muted">None</li>';

    return '<dl class="record">' +
      recordRow("Event ID", '<code class="mono">' + LS.esc(event.id) + "</code>") +
      recordRow("Kind", ui.kindChip(event.kind)) +
      recordRow("Institution", ui.instTag(event.institution)) +
      recordRow("Timestamp", LS.esc(LS.fmtDate(event.timestamp)) + " · " + LS.esc(LS.fmtTime(event.timestamp))) +
      recordRow("Subject", '<code class="mono">' + LS.esc(event.subject) + "</code>") +
      recordRow("Amount", LS.esc(LS.fmtMoney(event.amount_minor))) +
      recordRow("Evidence hash", evidence
        ? '<code class="mono mono-small">' + LS.esc(evidence.hash) + "</code>"
        : '<span class="muted">Not in evidence chain</span>') +
      recordRow("Previous", evidence
        ? '<code class="mono mono-small">' + LS.esc(evidence.previous) + "</code>"
        : '<span class="muted">—</span>') +
      recordRow("Alerts referencing this event", '<ul class="record-list">' + alertHtml + "</ul>") +
      recordRow("Linked cases", '<ul class="record-list">' + caseHtml + "</ul>") +
      "</dl>" +
      '<p class="drawer-note">' + LS.icon("info") +
      "Observed synthetic record only. Shared identifiers are not proof of wrongdoing.</p>";
  };

  ui.eventDrawer = function (eventId) {
    var event = LS.index.eventsById[eventId];
    if (!event) { ui.toast("Unknown event: " + eventId, "error"); return; }
    ui.drawer({
      title: "Event " + event.id,
      subtitle: event.kind.replace(/_/g, " ") + " · " + event.institution,
      bodyHtml: ui.eventDetail(event)
    });
  };

  /** Drawer body for an alert record. */
  ui.alertDetail = function (alert) {
    var investigation = LS.index.investigationsByAlert[alert.id];
    var case_ = LS.index.casesByAlert[alert.id];
    var events = alert.event_ids.map(function (id) { return LS.index.eventsById[id]; })
      .filter(function (event) { return !!event; });
    var eventsHtml = events.map(function (event) {
      return '<li><button type="button" class="link-btn" data-open-event="' + LS.esc(event.id) + '">' +
        LS.icon(LS.kindIcon(event.kind)) + LS.esc(event.id) + " · " + LS.esc(event.kind) +
        " · " + LS.esc(LS.fmtMoney(event.amount_minor)) + "</button></li>";
    }).join("");
    return '<dl class="record">' +
      recordRow("Alert ID", '<code class="mono">' + LS.esc(alert.id) + "</code>") +
      recordRow("Rule", LS.esc(alert.rule)) +
      recordRow("Severity", ui.severityChip(alert.severity)) +
      recordRow("Subject", '<code class="mono">' + LS.esc(alert.subject) + "</code>") +
      recordRow("Institutions", alert.institutions.map(ui.instTag).join(" ")) +
      recordRow("Status", ui.statusChip(alert.status)) +
      recordRow("Reason", LS.esc(alert.reason)) +
      recordRow("Recommended action", LS.esc(alert.recommended_action)) +
      recordRow("Evidence events", '<ul class="record-list">' + (eventsHtml || '<li class="muted">None</li>') + "</ul>") +
      recordRow("Case", case_ ? ui.stateChip(case_.state) + ' <code class="mono">' + LS.esc(case_.id) + "</code>"
        : '<span class="muted">No case recorded</span>') +
      recordRow("Risk triage", investigation
        ? "Score " + LS.esc(investigation.triage.score) + "/100 · " + LS.esc(investigation.triage.recommendation)
        : '<span class="muted">Not available</span>') +
      "</dl>" +
      (investigation ? '<button type="button" class="btn btn-primary btn-block" data-open-alert="' +
        LS.esc(alert.id) + '">' + LS.icon("graph") + "Open investigation</button>" : "");
  };

  ui.alertDrawer = function (alertId) {
    var alert = LS.index.alertsById[alertId];
    if (!alert) { ui.toast("Unknown alert: " + alertId, "error"); return; }
    ui.drawer({
      title: "Alert " + alert.id,
      subtitle: alert.rule + " · " + alert.severity,
      bodyHtml: ui.alertDetail(alert)
    });
  };

  /** Delegated actions inside drawers (open event / alert / case). */
  document.addEventListener("click", function (event) {
    var target = event.target.closest("[data-open-event],[data-open-alert]");
    if (!target) { return; }
    var eventId = target.getAttribute("data-open-event");
    var alertId = target.getAttribute("data-open-alert");
    if (eventId) { ui.eventDrawer(eventId); }
    else if (alertId) {
      ui.closeDrawers();
      LS.navigate("investigation", { alert: alertId });
    }
  });
})();
