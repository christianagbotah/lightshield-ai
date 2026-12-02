/*
 * LightShield AI — theme.js
 * Dark (default) and light themes, persisted preference, respects the
 * operating-system preference on first visit. localStorage is wrapped in
 * try/catch because the file protocol may deny storage access.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});
  var KEY = "lightshield-theme";

  LS.theme = {
    current: "dark",

    detect: function () {
      var stored = LS.storage.get(KEY);
      if (stored === "dark" || stored === "light") { return stored; }
      try {
        if (window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches) {
          return "light";
        }
      } catch (err) { /* matchMedia unavailable — fall back to dark */ }
      return "dark";
    },

    apply: function (name, options) {
      LS.theme.current = name;
      document.documentElement.setAttribute("data-theme", name);
      var button = LS.qs("#theme-toggle");
      if (button) {
        var toDark = name === "dark";
        button.setAttribute("aria-label", toDark ? "Switch to light theme" : "Switch to dark theme");
        button.setAttribute("title", toDark ? "Switch to light theme" : "Switch to dark theme");
        button.setAttribute("aria-pressed", toDark ? "false" : "true");
        var label = LS.qs("#theme-toggle-label");
        if (label) { label.textContent = toDark ? "Light theme" : "Dark theme"; }
      }
      if (!(options && options.silent)) { LS.storage.set(KEY, name); }
    },

    toggle: function () {
      LS.theme.apply(LS.theme.current === "dark" ? "light" : "dark");
    },

    init: function () {
      LS.theme.apply(LS.theme.detect(), { silent: true });
      var button = LS.qs("#theme-toggle");
      if (button) {
        button.addEventListener("click", function () { LS.theme.toggle(); });
      }
      try {
        if (window.matchMedia) {
          var query = window.matchMedia("(prefers-color-scheme: light)");
          var handler = function () {
            if (!LS.storage.get(KEY)) { LS.theme.apply(LS.theme.detect(), { silent: true }); }
          };
          if (query.addEventListener) { query.addEventListener("change", handler); }
          else if (query.addListener) { query.addListener(handler); }
        }
      } catch (err) { /* ignore */ }
    }
  };
})();
