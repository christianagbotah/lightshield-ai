/*
 * LightShield AI — app.js
 * Application boot, hash routing, view dispatch, header status and the
 * global error boundary with "restore built-in snapshot" recovery.
 * Loaded last: all view modules have registered themselves in LS.views.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  function viewSection(view) {
    return LS.qs('.view-section[data-view="' + view + '"]');
  }

  function hideAllViews() {
    LS.qsa(".view-section").forEach(function (section) { section.hidden = true; });
  }

  function fallbackView(name) {
    return {
      label: name,
      render: function (section) {
        section.innerHTML = LS.ui.panel({ title: "View unavailable" },
          LS.ui.emptyState({
            icon: "alert-triangle",
            title: "This view did not load",
            message: "The view module for \"" + name + "\" failed to register. Reload ui/index.html and check that all assets loaded."
          }));
      }
    };
  }

  function showErrorBoundary(message, detail) {
    var root = LS.qs("#view-root");
    var boundary = LS.qs("#error-boundary");
    hideAllViews();
    boundary.hidden = false;
    LS.qs("#error-message").textContent = message;
    var detailEl = LS.qs("#error-detail");
    detailEl.textContent = detail || "";
    detailEl.hidden = !detail;
    LS.qs("#error-restore").onclick = function () {
      boundary.hidden = true;
      try {
        LS.restoreEmbeddedSnapshot();
        LS.ui.toast("Built-in snapshot restored", "ok");
        LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "restore" });
      } catch (err) {
        LS.qs("#error-message").textContent = err.message;
        boundary.hidden = false;
      }
    };
    var focusTarget = LS.qs("#error-title");
    if (focusTarget) { focusTarget.focus(); }
    if (root) { root.setAttribute("aria-busy", "false"); }
  }

  function renderCurrentView() {
    if (!LS.state.snapshot) { return; }
    var boundary = LS.qs("#error-boundary");
    boundary.hidden = true;
    var name = LS.state.view;
    var section = viewSection(name);
    if (!section) {
      // Unknown hash: fall back to the dashboard rather than a blank screen.
      LS.state.view = "dashboard";
      section = viewSection("dashboard");
      LS.nav.setActive("dashboard");
    }
    hideAllViews();
    section.hidden = false;
    // Clear previously rendered views so hidden sections never hold stale
    // content, duplicate IDs or detached listeners.
    LS.qsa(".view-section").forEach(function (other) {
      if (other !== section) { other.innerHTML = ""; }
    });
    var view = LS.views[name] || fallbackView(name);
    try {
      section.setAttribute("aria-busy", "true");
      view.render(section, LS.state.params);
      section.setAttribute("aria-busy", "false");
      LS.ui.enhanceTables(section);
    } catch (err) {
      console.error(err);
      showErrorBoundary(
        "The view could not be rendered from the current data.",
        (name + ": " + (err && err.message ? err.message : String(err)))
      );
      return;
    }
    LS.nav.setActive(name);
    LS.nav.syncSearch();
    // Move screen-reader/keyboard focus to the view heading on view changes.
    var heading = section.querySelector("h2, h1");
    if (heading && document.activeElement && !section.contains(document.activeElement)) {
      heading.setAttribute("tabindex", "-1");
      heading.focus({ preventScroll: false });
    }
  }

  function syncHeader() {
    var mode = LS.qs("#mode-chip");
    if (mode) { mode.textContent = LS.snapshotMode(); }
    var source = LS.qs("#source-chip");
    if (source) {
      source.textContent = LS.state.source === "imported" ? "IMPORTED DATA" : "EMBEDDED SNAPSHOT";
      source.classList.toggle("chip-source-imported", LS.state.source === "imported");
    }
  }

  function applyRoute() {
    var route = LS.parseHash();
    LS.state.view = route.view;
    LS.state.params = route.params;
    if (route.params.alert) { LS.state.selectedAlert = route.params.alert; }
    renderCurrentView();
  }

  function boot() {
    LS.theme.init();
    LS.nav.initAll();

    try {
      LS.restoreEmbeddedSnapshot();
    } catch (err) {
      console.error(err);
      showErrorBoundary(
        "The embedded snapshot could not be loaded or is malformed.",
        err && err.message ? err.message : String(err)
      );
      return;
    }

    LS.bus.on("data:change", function (payload) {
      syncHeader();
      LS.ui.toast(payload && payload.source === "imported"
        ? "Imported data applied" : "Snapshot data loaded", "ok");
    });

    LS.bus.on("view:change", function () { renderCurrentView(); });

    window.addEventListener("hashchange", applyRoute);
    applyRoute();
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", boot);
  } else {
    boot();
  }
})();
