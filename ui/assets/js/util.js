/*
 * LightShield AI — util.js
 * Shared foundation: namespace, pub/sub, DOM helpers, formatting,
 * canonical JSON, SHA-256 evidence hashing, icon markup.
 * Offline, no dependencies, safe for file protocol. Synthetic data only.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  /* ------------------------------------------------------------------ */
  /* Tiny publish/subscribe bus                                          */
  /* ------------------------------------------------------------------ */

  var subscribers = {};
  LS.bus = {
    on: function (event, handler) {
      (subscribers[event] = subscribers[event] || []).push(handler);
      return function () { LS.bus.off(event, handler); };
    },
    off: function (event, handler) {
      var list = subscribers[event] || [];
      var i = list.indexOf(handler);
      if (i >= 0) { list.splice(i, 1); }
    },
    emit: function (event, payload) {
      (subscribers[event] || []).slice().forEach(function (handler) {
        try { handler(payload); } catch (err) { console.error(err); }
      });
    }
  };

  /* ------------------------------------------------------------------ */
  /* DOM helpers                                                         */
  /* ------------------------------------------------------------------ */

  LS.qs = function (selector, root) { return (root || document).querySelector(selector); };
  LS.qsa = function (selector, root) { return Array.prototype.slice.call((root || document).querySelectorAll(selector)); };

  /** Create an element: LS.el("button", {class:"btn", type:"button", "aria-label":"x"}, [children]) */
  LS.el = function (tag, attrs, children) {
    var node = document.createElement(tag);
    var key;
    if (attrs) {
      for (key in attrs) {
        if (!Object.prototype.hasOwnProperty.call(attrs, key)) { continue; }
        var value = attrs[key];
        if (value === null || value === undefined || value === false) { continue; }
        if (key === "class") { node.className = value; }
        else if (key === "text") { node.textContent = value; }
        else if (key === "html") { node.innerHTML = value; }
        else if (key === "dataset") {
          for (var d in value) { if (Object.prototype.hasOwnProperty.call(value, d)) { node.dataset[d] = value[d]; } }
        } else if (value === true) { node.setAttribute(key, ""); }
        else { node.setAttribute(key, String(value)); }
      }
    }
    (children || []).forEach(function (child) {
      if (child === null || child === undefined || child === false) { return; }
      node.appendChild(typeof child === "string" ? document.createTextNode(child) : child);
    });
    return node;
  };

  LS.esc = function (text) {
    return String(text === null || text === undefined ? "" : text)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };

  LS.debounce = function (fn, wait) {
    var timer = null;
    return function () {
      var args = arguments, self = this;
      clearTimeout(timer);
      timer = setTimeout(function () { fn.apply(self, args); }, wait);
    };
  };

  LS.storage = {
    get: function (key) {
      try { return window.localStorage.getItem(key); } catch (err) { return null; }
    },
    set: function (key, value) {
      try { window.localStorage.setItem(key, value); return true; } catch (err) { return false; }
    }
  };

  /* ------------------------------------------------------------------ */
  /* Formatting                                                          */
  /* ------------------------------------------------------------------ */

  /** Minor units (pesewas) to display currency: 250000 -> ₵2,500.00 */
  LS.fmtMoney = function (amountMinor) {
    var value = Number(amountMinor) / 100;
    var text = value.toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
    return "\u20B5" + text;
  };

  LS.fmtInt = function (value) {
    return Number(value).toLocaleString("en-US");
  };

  LS.fmtPct = function (ratio) {
    if (ratio === null || ratio === undefined || !isFinite(Number(ratio))) { return "—"; }
    return (Number(ratio) * 100).toFixed(1) + "%";
  };

  /** ISO timestamp fragments without timezone conversion ("2026-12-01T12:00:00+00:00"). */
  LS.fmtTime = function (iso) { return String(iso).slice(11, 19) + " UTC"; };
  LS.fmtDate = function (iso) { return String(iso).slice(0, 10); };

  LS.truncate = function (text, size) {
    text = String(text);
    return text.length <= size ? text : text.slice(0, size) + "…";
  };

  LS.titleCase = function (text) {
    return String(text).replace(/_/g, " ").toLowerCase().replace(/(^|\s)\S/g, function (c) { return c.toUpperCase(); });
  };

  /* ------------------------------------------------------------------ */
  /* Canonical JSON + SHA-256 (matches lightshield.core canonical/digest) */
  /* ------------------------------------------------------------------ */

  function pad4(code) {
    var hex = code.toString(16);
    while (hex.length < 4) { hex = "0" + hex; }
    return "\\u" + hex;
  }

  /** Python-compatible json.dumps(value, sort_keys=True, separators=(",",":"), ensure_ascii=True). */
  LS.canonicalJson = function (value) {
    if (value === null) { return "null"; }
    var type = typeof value;
    if (type === "boolean") { return value ? "true" : "false"; }
    if (type === "number") {
      if (!isFinite(value)) { throw new Error("Cannot canonicalise non-finite number"); }
      return String(value);
    }
    if (type === "string") {
      var out = '"';
      for (var i = 0; i < value.length; i++) {
        var ch = value.charAt(i), code = value.charCodeAt(i);
        if (ch === '"') { out += '\\"'; }
        else if (ch === "\\") { out += "\\\\"; }
        else if (ch === "\n") { out += "\\n"; }
        else if (ch === "\r") { out += "\\r"; }
        else if (ch === "\t") { out += "\\t"; }
        else if (ch === "\b") { out += "\\b"; }
        else if (ch === "\f") { out += "\\f"; }
        else if (code < 0x20 || code > 0x7e) {
          if (code >= 0xd800 && code <= 0xdbff) {
            // Surrogate pair: emit both halves as Python does with ensure_ascii.
            var lo = value.charCodeAt(i + 1);
            if (lo >= 0xdc00 && lo <= 0xdfff) { out += pad4(code) + pad4(lo); i++; }
            else { out += pad4(code); }
        } else { out += pad4(code); }
        } else { out += ch; }
      }
      return out + '"';
    }
    if (Array.isArray(value)) {
      return "[" + value.map(function (item) { return LS.canonicalJson(item); }).join(",") + "]";
    }
    if (type === "object") {
      var keys = Object.keys(value).sort();
      return "{" + keys.map(function (key) {
        return LS.canonicalJson(key) + ":" + LS.canonicalJson(value[key]);
      }).join(",") + "}";
    }
    throw new Error("Cannot canonicalise value of type " + type);
  };

  var SHA256_K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }

  /** SHA-256 hex digest of a UTF-8 string (pure client-side, no WebCrypto dependency). */
  LS.sha256 = function (message) {
    var bytes = new TextEncoder().encode(String(message));
    var length = bytes.length;
    var padded = new Uint8Array((((length + 8) >> 6) + 1) << 6);
    padded.set(bytes);
    padded[length] = 0x80;
    var view = new DataView(padded.buffer);
    view.setUint32(padded.length - 8, Math.floor(length / 0x20000000));
    view.setUint32(padded.length - 4, (length << 3) >>> 0);

    var H = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
      0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]);
    var w = new Uint32Array(64);
    var block, j;
    for (block = 0; block < padded.length; block += 64) {
      for (j = 0; j < 16; j++) { w[j] = view.getUint32(block + j * 4); }
      for (j = 16; j < 64; j++) {
        var w15 = w[j - 15], w2 = w[j - 2];
        var s0 = rotr(w15, 7) ^ rotr(w15, 18) ^ (w15 >>> 3);
        var s1 = rotr(w2, 17) ^ rotr(w2, 19) ^ (w2 >>> 10);
        w[j] = (w[j - 16] + s0 + w[j - 7] + s1) >>> 0;
      }
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (j = 0; j < 64; j++) {
        var S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        var ch = (e & f) ^ (~e & g);
        var t1 = (h + S1 + ch + SHA256_K[j] + w[j]) >>> 0;
        var S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        var maj = (a & b) ^ (a & c) ^ (b & c);
        var t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e;
        e = (d + t1) >>> 0;
        d = c; c = b; b = a;
        a = (t1 + t2) >>> 0;
      }
      H[0] = (H[0] + a) >>> 0; H[1] = (H[1] + b) >>> 0;
      H[2] = (H[2] + c) >>> 0; H[3] = (H[3] + d) >>> 0;
      H[4] = (H[4] + e) >>> 0; H[5] = (H[5] + f) >>> 0;
      H[6] = (H[6] + g) >>> 0; H[7] = (H[7] + h) >>> 0;
    }
    var hex = "";
    for (var i = 0; i < 8; i++) { hex += H[i].toString(16).padStart(8, "0"); }
    return hex;
  };

  /** SHA-256 of the canonical JSON form (matches lightshield.core.digest). */
  LS.digest = function (value) { return LS.sha256(LS.canonicalJson(value)); };

  /** Recompute the evidence chain and compare against the reported head. */
  LS.verifyEvidenceChain = function (report) {
    var result = { ok: true, entries: 0, expectedHead: null, computedHead: null, failure: null };
    if (!report || !Array.isArray(report.evidence)) {
      result.ok = false;
      result.failure = "Evidence list missing";
      return result;
    }
    result.entries = report.evidence.length;
    result.expectedHead = report.head || null;
    var previous = new Array(65).join("0");
    for (var i = 0; i < report.evidence.length; i++) {
      var entry = report.evidence[i];
      if (!entry || !entry.event || entry.previous !== previous) {
        result.ok = false;
        result.failure = "Broken previous link at entry " + i;
        break;
      }
      var hash = LS.digest({ event: entry.event, previous: previous });
      if (hash !== entry.hash) {
        result.ok = false;
        result.failure = "Hash mismatch at entry " + i + " (" + (entry.event && entry.event.id) + ")";
        break;
      }
      previous = entry.hash;
    }
    result.computedHead = previous;
    if (result.ok && previous !== report.head) {
      result.ok = false;
      result.failure = "Computed head does not match reported head";
    }
    return result;
  };

  /* ------------------------------------------------------------------ */
  /* Domain vocabularies (defensive defaults; actual values from data)   */
  /* ------------------------------------------------------------------ */

  LS.KINDS = ["login_failed", "login_success", "transfer", "ledger_mismatch", "normal"];
  LS.KIND_ORDER = ["login_failed", "login_success", "transfer", "ledger_mismatch", "normal"];
  LS.SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  LS.SEVERITY_RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
  LS.STATES = ["OPEN", "REVIEWED", "CLOSED"];

  LS.kindIcon = function (kind) {
    switch (kind) {
      case "login_failed": return "x-circle";
      case "login_success": return "check-circle";
      case "transfer": return "transfer";
      case "ledger_mismatch": return "scale";
      default: return "dot";
    }
  };

  LS.INSTITUTION_TONE = {
    "DEMO-BANK-A": "inst-a",
    "DEMO-BANK-B": "inst-b",
    "DEMO-MOMO": "inst-momo"
  };

  LS.institutionTone = function (institution) {
    return LS.INSTITUTION_TONE[institution] || "inst-other";
  };

  /* ------------------------------------------------------------------ */
  /* Inline icon markup (symbols defined once in index.html)             */
  /* ------------------------------------------------------------------ */

  LS.icon = function (name, size) {
    return '<svg class="icon" style="width:' + (size || 16) + 'px;height:' + (size || 16) +
      'px" aria-hidden="true" focusable="false"><use href="#i-' + name + '"></use></svg>';
  };
})();
