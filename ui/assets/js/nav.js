/*
 * LightShield AI — nav.js
 * Collapsible navigation (desktop icon rail, mobile slide-over drawer),
 * hash routing, global search wiring and the "Load lab output" import
 * flow with per-file validation feedback.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});
  var SIDEBAR_KEY = "lightshield-sidebar";

  LS.navigate = function (view, params) {
    var hash = "#/" + view;
    if (params && params.alert) { hash += "/" + params.alert; }
    if (location.hash === hash) { LS.bus.emit("view:change", { view: view, params: params || {} }); }
    else { location.hash = hash; }
  };

  LS.parseHash = function () {
    var hash = location.hash.replace(/^#\/?/, "");
    var parts = hash.split("/").filter(Boolean);
    var allowed = ["dashboard","institutions","institution","incidents","financial","cases","investigation","about"];
    var view = allowed.indexOf(parts[0]) >= 0 ? parts[0] : "dashboard";
    var params = {};
    if (/^[0-9a-f]{16}$/.test(parts[1] || "")) { params.alert = parts[1]; }
    return { view: view, params: params };
  };

  /* ------------------------------------------------------------------ */
  /* Sidebar: desktop collapse + mobile drawer                           */
  /* ------------------------------------------------------------------ */

  var nav = {
    isMobile: function () { return window.matchMedia("(max-width: 767px)").matches; },

    init: function () {
      var sidebar = LS.qs("#sidebar");
      var collapseBtn = LS.qs("#sidebar-collapse");
      var toggleBtn = LS.qs("#nav-toggle");
      var scrim = LS.qs("#nav-scrim");

      if (collapseBtn) {
        collapseBtn.addEventListener("click", function () {
          nav.toggleCollapsed();
        });
        nav.applyCollapsed(nav.storedCollapsed(), { silent: true });
      }

      if (toggleBtn) {
        toggleBtn.addEventListener("click", function () {
          nav.toggleDrawer();
        });
      }
      if (scrim) { scrim.addEventListener("click", function () { nav.closeDrawer(); }); }

      document.addEventListener("keydown", function (event) {
        if (event.key === "Escape" && document.body.classList.contains("nav-open")) {
          nav.closeDrawer();
        }
      });

      window.addEventListener("resize", LS.debounce(function () {
        if (!nav.isMobile()) { nav.closeDrawer(); }
      }, 150));

      // Close the mobile drawer when a navigation link is chosen.
      LS.qsa(".nav-link").forEach(function (link) {
        link.addEventListener("click", function () { nav.closeDrawer(); });
      });
    },

    storedCollapsed: function () { return LS.storage.get(SIDEBAR_KEY) === "collapsed"; },

    toggleCollapsed: function () { nav.applyCollapsed(!nav.collapsed); },

    applyCollapsed: function (collapsed, options) {
      nav.collapsed = collapsed;
      var sidebar = LS.qs("#sidebar");
      var button = LS.qs("#sidebar-collapse");
      if (!sidebar || !button) { return; }
      sidebar.classList.toggle("collapsed", collapsed);
      button.setAttribute("aria-expanded", collapsed ? "false" : "true");
      var label = LS.qs("#sidebar-collapse-label");
      var next = collapsed ? "Expand navigation" : "Collapse navigation";
      button.setAttribute("aria-label", next);
      button.setAttribute("title", next);
      if (label) { label.textContent = collapsed ? "Expand" : "Collapse"; }
      if (!(options && options.silent)) { LS.storage.set(SIDEBAR_KEY, collapsed ? "collapsed" : "expanded"); }
    },

    openDrawer: function () {
      var sidebar = LS.qs("#sidebar");
      var scrim = LS.qs("#nav-scrim");
      var toggle = LS.qs("#nav-toggle");
      document.body.classList.add("nav-open");
      if (sidebar) { sidebar.classList.add("drawer-open"); }
      if (scrim) { scrim.hidden = false; }
      if (toggle) { toggle.setAttribute("aria-expanded", "true"); }
      var first = LS.qsa(".nav-link", sidebar)[0];
      if (first) { first.focus(); }
      nav.releaseTrap = LS.ui.trapFocus(sidebar);
    },

    closeDrawer: function () {
      var sidebar = LS.qs("#sidebar");
      var scrim = LS.qs("#nav-scrim");
      var toggle = LS.qs("#nav-toggle");
      if (!document.body.classList.contains("nav-open")) { return; }
      document.body.classList.remove("nav-open");
      if (sidebar) { sidebar.classList.remove("drawer-open"); }
      if (scrim) { scrim.hidden = true; }
      if (toggle) {
        toggle.setAttribute("aria-expanded", "false");
        toggle.focus();
      }
      if (nav.releaseTrap) { nav.releaseTrap(); nav.releaseTrap = null; }
    },

    toggleDrawer: function () {
      if (document.body.classList.contains("nav-open")) { nav.closeDrawer(); }
      else { nav.openDrawer(); }
    },

    setActive: function (view) {
      LS.qsa(".nav-link").forEach(function (link) {
        var active = link.dataset.view === view;
        link.classList.toggle("active", active);
        if (active) { link.setAttribute("aria-current", "page"); }
        else { link.removeAttribute("aria-current"); }
      });
    }
  };
  LS.nav = nav;

  /* ------------------------------------------------------------------ */
  /* Global search                                                       */
  /* ------------------------------------------------------------------ */

  nav.initSearch = function () {
    var input = LS.qs("#global-search");
    var clear = LS.qs("#global-search-clear");
    if (!input) { return; }
    var run = LS.debounce(function (value) {
      LS.state.query = value;
      LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "query" });
    }, 140);
    input.addEventListener("input", function () {
      if (clear) { clear.hidden = !input.value; }
      run(input.value.trim());
    });
    input.addEventListener("keydown", function (event) {
      if (event.key === "Escape") {
        input.value = "";
        if (clear) { clear.hidden = true; }
        LS.state.query = "";
        LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "query" });
      }
    });
    if (clear) {
      clear.addEventListener("click", function () {
        input.value = "";
        clear.hidden = true;
        LS.state.query = "";
        input.focus();
        LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "query" });
      });
    }
  };

  nav.syncSearch = function () {
    var input = LS.qs("#global-search");
    var clear = LS.qs("#global-search-clear");
    if (!input) { return; }
    var view = LS.views[LS.state.view] || {};
    var searchable = typeof view.search === "function";
    input.disabled = !searchable;
    input.setAttribute("aria-disabled", searchable ? "false" : "true");
    input.placeholder = searchable
      ? "Search " + (view.label || LS.state.view).toLowerCase() + "…"
      : "Search unavailable on this view";
    if (!searchable) { input.value = ""; LS.state.query = ""; }
    if (clear) { clear.hidden = !input.value; }
  };

  /* ------------------------------------------------------------------ */
  /* Import ("Load lab output")                                          */
  /* ------------------------------------------------------------------ */

  nav.initImport = function () {
    var button = LS.qs("#import-btn");
    var input = LS.qs("#import-input");
    if (!button || !input) { return; }
    button.addEventListener("click", function () { input.click(); });
    input.addEventListener("change", function () {
      if (!input.files || !input.files.length) { return; }
      var files = Array.prototype.slice.call(input.files);
      input.value = ""; // allow re-selecting the same files later
      nav.runImport(files);
    });
  };

  nav.runImport = function (files) {
    var panel = LS.qs("#import-panel");
    var list = LS.qs("#import-file-list");
    var heading = LS.qs("#import-heading");
    var summary = LS.qs("#import-summary");
    var closeBtn = LS.qs("#import-close");
    var main = LS.qs("#view-root");

    var opener = document.activeElement;
    panel.hidden = false;
    heading.textContent = "Loading lab output";
    summary.textContent = "Validating " + files.length + " file(s)…";
    summary.className = "import-summary muted";
    list.innerHTML = "";
    var releaseTrap = LS.ui.trapFocus(panel);
    var closed = false;
    function close() {
      if (closed) { return; }
      closed = true;
      panel.hidden = true;
      releaseTrap();
      closeBtn.removeEventListener("click", close);
      if (opener && typeof opener.focus === "function") { opener.focus(); }
    }
    closeBtn.addEventListener("click", close);
    var first = LS.qs("#import-close");
    if (first) { first.focus(); }

    if (main) {
      main.setAttribute("aria-busy", "true");
      LS.qsa(".view-section", main).forEach(function (section) { section.hidden = true; });
      var loading = LS.qs("#loading");
      if (loading) {
        loading.innerHTML = LS.ui.skeleton(3);
        loading.hidden = false;
      }
    }

    var onProgress = function (payload) {
      list.innerHTML = payload.status.map(function (item) {
        var icon = item.state === "ok" ? "check-circle"
          : item.state === "error" ? "x-circle" : "spinner";
        return '<li class="import-item import-' + item.state + '">' + LS.icon(icon) +
          '<span class="import-name mono">' + LS.esc(item.name) + "</span>" +
          '<span class="import-message">' + LS.esc(item.message) + "</span></li>";
      }).join("");
      if (payload.complete) {
        heading.textContent = "Lab output import";
        if (payload.problems && payload.problems.length) {
          summary.className = "import-summary import-error";
          summary.textContent = payload.problems.join(" · ");
        } else {
          summary.className = "import-summary import-ok";
          summary.textContent = payload.optionalSkipped
            ? "All required files validated. custody-summary.json was not provided and is optional — custody panels will degrade gracefully."
            : "All files validated. Rendering the imported offline snapshot.";
        }
      }
    };
    var off = LS.bus.on("import:progress", onProgress);

    LS.importFiles(files).then(function (snapshot) {
      LS.setSnapshot(snapshot, "imported");
      LS.ui.toast("Imported lab output loaded — " + LS.state.snapshot.report.events.length + " events", "ok");
      close();
      LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "data" });
    }).catch(function (err) {
      console.error(err);
      LS.ui.toast("Import failed — showing the previous snapshot", "error");
      LS.bus.emit("view:change", { view: LS.state.view, params: LS.state.params, reason: "import-failed" });
    }).finally(function () {
      off();
      var loadingEl = LS.qs("#loading");
      if (loadingEl) { loadingEl.hidden = true; }
      if (main) { main.setAttribute("aria-busy", "false"); }
    });
  };

  LS.nav.initAll = function () {
    nav.init();
    nav.initSearch();
    // Fixed-data preview: no import listeners.
  };
})();
