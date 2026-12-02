/*
 * LightShield AI — state.js
 * Application state, snapshot validation, derived indexes and the
 * "load lab output" import pipeline. All data is a synthetic offline
 * snapshot; nothing here performs network access or mutating actions.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});

  LS.state = {
    /** Validated snapshot: {report, investigations, labSummary, evaluation, custodySummary?} */
    snapshot: null,
    source: "embedded",
    view: "dashboard",
    params: {},
    query: "",
    filters: {
      incidents: { severity: "ALL", rule: "ALL", institution: "ALL", status: "ALL" },
      financial: { institution: "ALL", focus: "ALL" },
      cases: { state: "ALL" }
    },
    institution: "ALL",
    selectedAlert: null
  };

  LS.views = LS.views || {};

  /* ------------------------------------------------------------------ */
  /* Validation                                                          */
  /* ------------------------------------------------------------------ */

  function fail(message) { throw new Error(message); }

  function requireObject(value, label) {
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      fail(label + " must be an object");
    }
    return value;
  }

  function requireArray(value, label) {
    if (!Array.isArray(value)) { fail(label + " must be a list"); }
    return value;
  }

  function requireString(value, label) {
    if (typeof value !== "string" || !value) { fail(label + " must be a non-empty string"); }
    return value;
  }

  function requireNumber(value, label) {
    if (typeof value !== "number" || !isFinite(value)) { fail(label + " must be a number"); }
    return value;
  }

  function requireKeys(object, keys, label) {
    keys.forEach(function (key) {
      if (!(key in object)) { fail(label + " is missing the required key \"" + key + "\""); }
    });
  }

  function validateEvent(event, index) {
    requireObject(event, "report.events[" + index + "]");
    requireKeys(event, ["id", "institution", "timestamp", "kind", "subject", "amount_minor"],
      "report.events[" + index + "]");
    requireString(event.id, "event.id");
    requireString(event.institution, "event.institution");
    requireString(event.timestamp, "event.timestamp");
    requireString(event.kind, "event.kind");
    requireString(event.subject, "event.subject");
    requireNumber(event.amount_minor, "event.amount_minor");
  }

  function validateAlert(alert, index) {
    requireObject(alert, "report.alerts[" + index + "]");
    requireKeys(alert, ["id", "rule", "severity", "subject", "institutions", "event_ids",
      "reason", "recommended_action", "status"], "report.alerts[" + index + "]");
    requireString(alert.id, "alert.id");
    requireString(alert.rule, "alert.rule");
    requireString(alert.severity, "alert.severity");
    requireString(alert.subject, "alert.subject");
    requireArray(alert.institutions, "alert.institutions");
    requireArray(alert.event_ids, "alert.event_ids");
    requireString(alert.reason, "alert.reason");
    requireString(alert.recommended_action, "alert.recommended_action");
    requireString(alert.status, "alert.status");
  }

  function validateReport(report) {
    requireObject(report, "report");
    requireKeys(report, ["mode", "events", "alerts", "evidence", "head", "institutions"], "report");
    requireString(report.mode, "report.mode");
    requireArray(report.events, "report.events").forEach(validateEvent);
    requireArray(report.alerts, "report.alerts").forEach(validateAlert);
    requireArray(report.evidence, "report.evidence").forEach(function (entry, index) {
      requireObject(entry, "report.evidence[" + index + "]");
      requireKeys(entry, ["event", "previous", "hash"], "report.evidence[" + index + "]");
      requireObject(entry.event, "evidence entry event");
      requireString(entry.previous, "evidence.previous");
      requireString(entry.hash, "evidence.hash");
    });
    requireString(report.head, "report.head");
    requireArray(report.institutions, "report.institutions");
  }

  function validateInvestigation(item, index) {
    requireObject(item, "investigations[" + index + "]");
    requireKeys(item, ["graph", "triage"], "investigations[" + index + "]");
    var graph = requireObject(item.graph, "investigations[" + index + "].graph");
    requireKeys(graph, ["mode", "alert", "nodes", "edges", "timeline", "limitation"], "graph");
    requireString(graph.alert, "graph.alert");
    requireString(graph.limitation, "graph.limitation");
    requireArray(graph.nodes, "graph.nodes").forEach(function (node, i) {
      requireObject(node, "graph.nodes[" + i + "]");
      requireKeys(node, ["id", "kind", "label"], "graph.nodes[" + i + "]");
      requireString(node.id, "node.id");
      requireString(node.kind, "node.kind");
      requireString(node.label, "node.label");
    });
    requireArray(graph.edges, "graph.edges").forEach(function (edge, i) {
      requireObject(edge, "graph.edges[" + i + "]");
      requireKeys(edge, ["source", "target", "relationship", "evidence_id"], "graph.edges[" + i + "]");
    });
    requireArray(graph.timeline, "graph.timeline");
    var triage = requireObject(item.triage, "investigations[" + index + "].triage");
    requireKeys(triage, ["alert", "score", "reasons", "recommendation", "policy_version",
      "action_executed", "decision"], "triage");
    requireNumber(triage.score, "triage.score");
    requireArray(triage.reasons, "triage.reasons");
    requireString(triage.recommendation, "triage.recommendation");
    if (typeof triage.action_executed !== "boolean") { fail("triage.action_executed must be a boolean"); }
  }

  function validateLabSummary(summary) {
    requireObject(summary, "labSummary");
    requireKeys(summary, ["mode", "events", "cases", "audit_records", "export_verified_in_process",
      "audit_head", "limitation"], "labSummary");
    requireNumber(summary.events, "labSummary.events");
    requireNumber(summary.audit_records, "labSummary.audit_records");
    requireArray(summary.cases, "labSummary.cases").forEach(function (item, i) {
      requireObject(item, "labSummary.cases[" + i + "]");
      requireKeys(item, ["id", "alert", "state", "opened_by"], "labSummary.cases[" + i + "]");
      requireString(item.id, "case.id");
      requireString(item.alert, "case.alert");
      requireString(item.state, "case.state");
      if (LS.STATES.indexOf(item.state) < 0) { fail("case state must be one of " + LS.STATES.join(", ")); }
    });
    if (typeof summary.export_verified_in_process !== "boolean") {
      fail("labSummary.export_verified_in_process must be a boolean");
    }
  }

  function validateEvaluation(evaluation) {
    requireObject(evaluation, "evaluation");
    requireKeys(evaluation, ["mode", "scenario_count", "tp", "fp", "fn", "tn",
      "limitations"], "evaluation");
    requireNumber(evaluation.scenario_count, "evaluation.scenario_count");
    ["tp", "fp", "fn", "tn"].forEach(function (key) {
      requireNumber(evaluation[key], "evaluation." + key);
    });
    requireString(evaluation.limitations, "evaluation.limitations");
  }

  function validateCustody(custody) {
    requireObject(custody, "custodySummary");
    requireKeys(custody, ["mode", "snapshot_count", "signature_verified_in_process",
      "snapshot_digests", "limitation"], "custodySummary");
    requireNumber(custody.snapshot_count, "custodySummary.snapshot_count");
    requireArray(custody.snapshot_digests, "custodySummary.snapshot_digests");
    if (typeof custody.signature_verified_in_process !== "boolean") {
      fail("custodySummary.signature_verified_in_process must be a boolean");
    }
  }

  /** Validate the assembled snapshot and its internal referential integrity. */
  LS.validateSnapshot = function (data) {
    var snapshot = requireObject(data, "snapshot");
    if (!("report" in snapshot)) { fail("snapshot is missing the \"report\" section"); }
    if (!("investigations" in snapshot)) { fail("snapshot is missing the \"investigations\" section"); }
    if (!("labSummary" in snapshot)) { fail("snapshot is missing the \"labSummary\" section"); }
    if (!("evaluation" in snapshot)) { fail("snapshot is missing the \"evaluation\" section"); }
    validateReport(snapshot.report);
    requireArray(snapshot.investigations, "investigations").forEach(validateInvestigation);
    validateLabSummary(snapshot.labSummary);
    validateEvaluation(snapshot.evaluation);
    if ("custodySummary" in snapshot && snapshot.custodySummary !== null) {
      validateCustody(snapshot.custodySummary);
    }

    var report = snapshot.report;
    var eventIds = {};
    report.events.forEach(function (event) { eventIds[event.id] = event; });
    report.alerts.forEach(function (alert) {
      alert.event_ids.forEach(function (id) {
        if (!eventIds[id]) { fail("alert " + alert.id + " references unknown event " + id); }
      });
    });
    var alertIds = {};
    report.alerts.forEach(function (alert) { alertIds[alert.id] = alert; });
    snapshot.investigations.forEach(function (item) {
      if (!alertIds[item.graph.alert]) { fail("investigation references unknown alert " + item.graph.alert); }
      if (item.triage.alert !== item.graph.alert) { fail("triage alert does not match graph alert"); }
      var nodeIds = {};
      item.graph.nodes.forEach(function (node) { nodeIds[node.id] = node; });
      item.graph.edges.forEach(function (edge) {
        if (!nodeIds[edge.source]) { fail("edge references unknown source node " + edge.source); }
        if (!nodeIds[edge.target]) { fail("edge references unknown target node " + edge.target); }
      });
      item.graph.timeline.forEach(function (event) {
        var match = eventIds[event.id];
        if (!match) { fail("timeline references unknown event " + event.id); }
        if (JSON.stringify(match) !== JSON.stringify(event)) {
          fail("timeline event " + event.id + " differs from the report event");
        }
      });
    });
    snapshot.labSummary.cases.forEach(function (item) {
      if (!alertIds[item.alert]) { fail("case " + item.id + " references unknown alert " + item.alert); }
    });
    return snapshot;
  };

  /* ------------------------------------------------------------------ */
  /* Derived indexes (rebuilt on every snapshot change)                  */
  /* ------------------------------------------------------------------ */

  LS.index = {
    eventsById: {}, alertsById: {}, casesByAlert: {}, investigationsByAlert: {},
    evidenceByEventId: {}, eventsByInstitution: {}, alertsByInstitution: {},
    transferVolumeByInstitution: {}, transferVolumeBySubject: {}
  };

  function rebuildIndex(snapshot) {
    var index = LS.index;
    index.eventsById = {};
    index.alertsById = {};
    index.casesByAlert = {};
    index.investigationsByAlert = {};
    index.evidenceByEventId = {};
    index.eventsByInstitution = {};
    index.alertsByInstitution = {};
    index.transferVolumeByInstitution = {};
    index.transferVolumeBySubject = {};

    snapshot.report.events.forEach(function (event) {
      index.eventsById[event.id] = event;
      var list = (index.eventsByInstitution[event.institution] = index.eventsByInstitution[event.institution] || []);
      list.push(event);
    });
    snapshot.report.alerts.forEach(function (alert) {
      index.alertsById[alert.id] = alert;
      alert.institutions.forEach(function (institution) {
        var list = (index.alertsByInstitution[institution] = index.alertsByInstitution[institution] || []);
        list.push(alert);
      });
    });
    snapshot.report.evidence.forEach(function (entry) {
      index.evidenceByEventId[entry.event.id] = entry;
    });
    (snapshot.labSummary && snapshot.labSummary.cases || []).forEach(function (item) {
      index.casesByAlert[item.alert] = item;
    });
    snapshot.investigations.forEach(function (item) {
      index.investigationsByAlert[item.graph.alert] = item;
    });
    snapshot.report.events.forEach(function (event) {
      if (event.kind !== "transfer") { return; }
      index.transferVolumeByInstitution[event.institution] =
        (index.transferVolumeByInstitution[event.institution] || 0) + event.amount_minor;
      index.transferVolumeBySubject[event.subject] =
        (index.transferVolumeBySubject[event.subject] || 0) + event.amount_minor;
    });
  }

  /* ------------------------------------------------------------------ */
  /* Snapshot lifecycle                                                  */
  /* ------------------------------------------------------------------ */

  LS.setSnapshot = function (data, source) {
    LS.state.snapshot = LS.validateSnapshot(data);
    LS.state.source = source || LS.state.source;
    rebuildIndex(LS.state.snapshot);
    LS.state.selectedAlert = null;
    LS.bus.emit("data:change", { source: LS.state.source });
  };

  LS.restoreEmbeddedSnapshot = function () {
    if (!window.LIGHTSHIELD_SNAPSHOT) {
      throw new Error("The embedded snapshot is unavailable. Regenerate it with: python3 ui/tools/make_snapshot.py");
    }
    LS.setSnapshot(window.LIGHTSHIELD_SNAPSHOT, "embedded");
  };

  LS.snapshotMode = function () {
    var report = LS.state.snapshot && LS.state.snapshot.report;
    return (report && report.mode) || "SYNTHETIC_ONLY";
  };

  /* ------------------------------------------------------------------ */
  /* Derived queries                                                     */
  /* ------------------------------------------------------------------ */

  LS.institutions = function () {
    var report = LS.state.snapshot.report;
    var seen = {};
    report.events.forEach(function (event) { seen[event.institution] = true; });
    return report.institutions.filter(function (name) { return seen[name]; });
  };

  LS.alertsForInstitution = function (institution) {
    var alerts = LS.state.snapshot.report.alerts;
    if (institution === "ALL") { return alerts.slice(); }
    return alerts.filter(function (alert) { return alert.institutions.indexOf(institution) >= 0; });
  };

  LS.eventsForInstitution = function (institution) {
    var events = LS.state.snapshot.report.events;
    if (institution === "ALL") { return events.slice(); }
    return events.filter(function (event) { return event.institution === institution; });
  };

  LS.ledgerMismatchEvents = function () {
    return LS.state.snapshot.report.events.filter(function (event) {
      return event.kind === "ledger_mismatch";
    });
  };

  LS.cases = function () { return (LS.state.snapshot.labSummary && LS.state.snapshot.labSummary.cases) || []; };

  LS.evaluation = function () { return LS.state.snapshot.evaluation; };

  LS.custody = function () { return LS.state.snapshot.custodySummary || null; };

  /** Events that mention the query text (id, institution, kind, subject). */
  LS.eventMatchesQuery = function (event, query) {
    if (!query) { return true; }
    var q = query.toLowerCase();
    return [event.id, event.institution, event.kind, event.subject,
      String(event.amount_minor), LS.fmtMoney(event.amount_minor)]
      .some(function (part) { return String(part).toLowerCase().indexOf(q) >= 0; });
  };

  /** Alerts that mention the query text across id, rule, subject, reason, event ids. */
  LS.alertMatchesQuery = function (alert, query) {
    if (!query) { return true; }
    var q = query.toLowerCase();
    return [alert.id, alert.rule, alert.subject, alert.reason, alert.recommended_action, alert.status]
      .concat(alert.institutions).concat(alert.event_ids)
      .some(function (part) { return String(part).toLowerCase().indexOf(q) >= 0; });
  };

  /* ------------------------------------------------------------------ */
  /* Import pipeline ("Load lab output")                                 */
  /* ------------------------------------------------------------------ */

  var FILE_KEYS = {
    "report.json": "report",
    "investigations.json": "investigations",
    "lab-summary.json": "labSummary",
    "evaluation.json": "evaluation",
    "custody-summary.json": "custodySummary"
  };
  var REQUIRED_FILES = ["report.json", "investigations.json", "lab-summary.json", "evaluation.json"];

  function validateNamedFile(name, parsed) {
    if (name === "report.json") { validateReport(parsed); return; }
    if (name === "investigations.json") {
      requireArray(parsed, "investigations").forEach(validateInvestigation);
      return;
    }
    if (name === "lab-summary.json") { validateLabSummary(parsed); return; }
    if (name === "evaluation.json") { validateEvaluation(parsed); return; }
    if (name === "custody-summary.json") { validateCustody(parsed); return; }
    fail("Unrecognised file name: " + name);
  }

  /**
   * Read, validate and assemble imported lab output files.
   * Reports progress through the "import" bus event; resolves with the
   * assembled snapshot or rejects with an Error.
   */
  LS.importFiles = function (fileList) {
    var files = Array.prototype.slice.call(fileList);
    var status = files.map(function (file) {
      return { name: file.name, state: "pending", message: "Queued" };
    });
    LS.bus.emit("import:progress", { status: status, complete: false });

    var promises = files.map(function (file, position) {
      return file.text().then(function (text) {
        var parsed;
        try {
          parsed = JSON.parse(text);
        } catch (err) {
          status[position] = { name: file.name, state: "error", message: "Not valid JSON: " + err.message };
          return null;
        }
        var key = FILE_KEYS[file.name];
        if (!key) {
          status[position] = {
            name: file.name, state: "error",
            message: "Unrecognised file name. Expected: " + REQUIRED_FILES.join(", ") + " (custody-summary.json optional)."
          };
          return null;
        }
        try {
          validateNamedFile(file.name, parsed);
        } catch (err) {
          status[position] = { name: file.name, state: "error", message: err.message };
          return null;
        }
        status[position] = { name: file.name, state: "ok", message: "Validated" };
        return [key, parsed];
      }, function (err) {
        status[position] = { name: file.name, state: "error", message: "Could not be read: " + err.message };
        return null;
      });
    });

    return Promise.all(promises).then(function (pairs) {
      var assembled = {};
      pairs.forEach(function (pair) {
        if (pair) { assembled[pair[0]] = pair[1]; }
      });
      var failed = status.filter(function (item) { return item.state === "error"; });
      var missingRequired = REQUIRED_FILES.filter(function (name) {
        return !status.some(function (item) { return item.name === name && item.state === "ok"; });
      });
      var problems = [];
      if (failed.length) {
        problems.push(failed.map(function (item) { return item.name + ": " + item.message; }).join(" | "));
      }
      if (missingRequired.length) {
        problems.push("Missing required file(s): " + missingRequired.join(", "));
      }
      var custody = status.filter(function (item) {
        return item.name === "custody-summary.json" && item.state === "ok";
      });
      var snapshot = {};
      REQUIRED_FILES.forEach(function (name) { snapshot[FILE_KEYS[name]] = assembled[FILE_KEYS[name]]; });
      if (custody.length) { snapshot.custodySummary = assembled.custodySummary; }
      if (!problems.length) {
        try {
          LS.validateSnapshot(snapshot); // full referential gate before switching
        } catch (err) {
          problems.push("Cross-file consistency check failed: " + err.message);
        }
      }
      LS.bus.emit("import:progress", {
        status: status,
        complete: true,
        problems: problems,
        optionalSkipped: !custody.length
      });
      if (problems.length) {
        throw new Error(problems.join("\n"));
      }
      return snapshot;
    });
  };
})();
