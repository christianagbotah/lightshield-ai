/*
 * LightShield AI — timeline.js
 * Vertical evidence timeline shared by the institutional dashboard and the
 * investigation detail view. Canonical order: events arrive sorted by
 * (timestamp, id) from the report; the renderer re-sorts defensively.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  LS.timeline = {
    /** Sort defensively by (timestamp, id) — canonical pipeline order. */
    sorted: function (events) {
      return events.slice().sort(function (a, b) {
        if (a.timestamp !== b.timestamp) { return a.timestamp < b.timestamp ? -1 : 1; }
        return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
      });
    },

    /** Render the timeline into a container. options: { onSelect (optional), emptyMessage } */
    render: function (container, events, options) {
      options = options || {};
      container.innerHTML = "";
      if (!events.length) {
        container.innerHTML = LS.ui.emptyState({
          icon: "clock",
          title: "No timeline events",
          message: options.emptyMessage || "No events are available for this selection."
        });
        return;
      }
      var list = LS.el("ol", { class: "timeline", role: "list" });
      LS.timeline.sorted(events).forEach(function (event) {
        var item = LS.el("li", { class: "timeline-item", role: "listitem" });
        item.innerHTML =
          '<span class="timeline-rail ' + LS.institutionTone(event.institution) + '" aria-hidden="true">' +
            LS.icon(LS.kindIcon(event.kind)) + "</span>" +
          '<div class="timeline-card">' +
            '<button type="button" class="timeline-btn" data-event-id="' + LS.esc(event.id) + '" ' +
              'aria-label="Event ' + LS.esc(event.id) + ", " + LS.esc(event.kind.replace(/_/g, " ")) +
              " at " + LS.esc(event.institution) + ", " + LS.esc(LS.fmtDate(event.timestamp)) + " " +
              LS.esc(LS.fmtTime(event.timestamp)) + '">' +
              '<span class="timeline-when"><span class="timeline-time">' + LS.esc(LS.fmtTime(event.timestamp)) +
                "</span><span class=\"timeline-date\">" + LS.esc(LS.fmtDate(event.timestamp)) + "</span></span>" +
              uiKind(event) +
              '<span class="timeline-inst">' + LS.ui.instTag(event.institution) + "</span>" +
              '<span class="timeline-subject mono">' + LS.esc(event.subject) + "</span>" +
              (event.kind === "transfer" || event.amount_minor
                ? '<span class="timeline-amount">' + LS.esc(LS.fmtMoney(event.amount_minor)) + "</span>"
                : '<span class="timeline-amount muted">—</span>') +
            "</button>" +
          "</div>";
        list.appendChild(item);
      });
      container.appendChild(list);

      LS.qsa(".timeline-btn", list).forEach(function (button) {
        button.addEventListener("click", function () {
          var id = button.getAttribute("data-event-id");
          if (options.onSelect) { options.onSelect(LS.index.eventsById[id]); }
          else { LS.ui.eventDrawer(id); }
        });
      });
    }
  };

  function uiKind(event) {
    return '<span class="timeline-kind kind-' + LS.esc(event.kind) + '">' +
      LS.icon(LS.kindIcon(event.kind)) + LS.esc(event.kind.replace(/_/g, " ")) + "</span>";
  }
})();
