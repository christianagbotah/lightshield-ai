/*
 * LightShield AI — graph.js
 * Interactive SVG evidence relationship explorer.
 *
 * - Deterministic three-column layout (INSTITUTION → EVENT → SUBJECT)
 * - Zoom via wheel, pinch and +/- buttons; pan via drag and arrow keys
 * - Node drag rearranging, click/Enter drill-down drawer, keyboard
 *   traversal between nodes with Tab and arrow keys
 * - Reset view and fit-to-view controls, kind legend, labelled edges
 *
 * The SVG namespace is obtained at runtime from a parser-created element
 * (see #graph-template in index.html) so this offline asset contains no
 * external URL literals. Data is synthetic; relationships are observed
 * leads only, never attribution.
 */
(function () {
  "use strict";

  var LS = (window.LS = window.LS || {});
  var NS = null;
  var mountCount = 0;

  var KIND_ORDER = { INSTITUTION: 0, EVENT: 1, SYNTHETIC_SUBJECT: 2 };
  var COL_X = { INSTITUTION: 100, EVENT: 350, SYNTHETIC_SUBJECT: 600 };
  var RADIUS = { INSTITUTION: 34, EVENT: 24, SYNTHETIC_SUBJECT: 26 };

  function svg() {
    if (!NS) { NS = LS.qs("#graph-template").namespaceURI; }
    return NS;
  }

  function applyAttrs(el, attrs) {
    var key;
    if (attrs) {
      for (key in attrs) {
        if (Object.prototype.hasOwnProperty.call(attrs, key) && attrs[key] !== null) {
          el.setAttribute(key, attrs[key]);
        }
      }
    }
    return el;
  }

  /** HTML element factory (the root, toolbar, legend and help are HTML). */
  function makeHtml(tag, attrs) {
    return applyAttrs(document.createElement(tag), attrs);
  }

  function make(tag, attrs) {
    var el = document.createElementNS(svg(), tag);
    applyAttrs(el, attrs);
    return el;
  }

  function clamp(value, min, max) { return Math.max(min, Math.min(max, value)); }

  function sortNodes(graph) {
    var timelineOrder = {};
    graph.timeline.forEach(function (event, index) { timelineOrder[event.id] = index; });
    return graph.nodes.slice().sort(function (a, b) {
      var kindDiff = (KIND_ORDER[a.kind] || 9) - (KIND_ORDER[b.kind] || 9);
      if (kindDiff) { return kindDiff; }
      if (a.kind === "EVENT") {
        var ta = timelineOrder[a.label], tb = timelineOrder[b.label];
        if (ta !== tb) { return ta < tb ? -1 : 1; }
      }
      return a.label < b.label ? -1 : a.label > b.label ? 1 : a.id < b.id ? -1 : 1;
    });
  }

  function computeLayout(graph) {
    var columns = { INSTITUTION: [], EVENT: [], SYNTHETIC_SUBJECT: [] };
    sortNodes(graph).forEach(function (node) { (columns[node.kind] || columns.EVENT).push(node); });

    var heights = {}, positions = {}, totalHeight = 0, kind;
    for (kind in columns) {
      if (!Object.prototype.hasOwnProperty.call(columns, kind)) { continue; }
      var count = columns[kind].length;
      var spacing = count <= 1 ? 0 : clamp(640 / (count - 1), 84, 140);
      heights[kind] = { spacing: spacing, height: spacing * Math.max(0, count - 1) };
      if (heights[kind].height > totalHeight) { totalHeight = heights[kind].height; }
    }
    for (kind in columns) {
      if (!Object.prototype.hasOwnProperty.call(columns, kind)) { continue; }
      columns[kind].forEach(function (node, index) {
        var yStart = 70 + (totalHeight - heights[kind].height) / 2;
        positions[node.id] = { x: COL_X[kind] || 350, y: yStart + index * heights[kind].spacing };
      });
    }
    return positions;
  }

  function nodeShape(node) {
    var shape;
    if (node.kind === "INSTITUTION") {
      shape = make("rect", { x: -34, y: -21, width: 68, height: 42, rx: 10 });
    } else if (node.kind === "SYNTHETIC_SUBJECT") {
      shape = make("polygon", { points: "0,-26 26,0 0,26 -26,0" });
    } else {
      shape = make("circle", { r: 24 });
    }
    shape.setAttribute("class", "node-shape node-shape-" + node.kind.toLowerCase());
    return shape;
  }

  function describeNode(node) {
    var text = { INSTITUTION: "Institution", EVENT: "Event", SYNTHETIC_SUBJECT: "Synthetic subject" }[node.kind] || "Node";
    var detail = "";
    if (node.kind === "EVENT") {
      var event = LS.index.eventsById[node.label];
      if (event) {
        detail = ", " + event.kind.replace(/_/g, " ") + ", " + event.institution + ", " +
          LS.fmtDate(event.timestamp) + " " + LS.fmtTime(event.timestamp);
      }
    } else if (node.kind === "SYNTHETIC_SUBJECT") {
      var count = 0, institutions = 0;
      LS.state.snapshot.report.events.forEach(function (item) {
        if (item.subject === node.label) { count++; }
      });
      institutions = LS.state.snapshot.report.events.filter(function (item) {
        return item.subject === node.label;
      }).map(function (item) { return item.institution; })
        .filter(function (value, index, list) { return list.indexOf(value) === index; }).length;
      detail = ", " + count + " event(s) across " + institutions + " institution(s)";
    } else {
      detail = ", reporting institution";
    }
    return text + " " + node.label + detail + ". Press Enter for details.";
  }

  /* ------------------------------------------------------------------ */

  function mount(container, graph, options) {
    if (container._lsGraph) { container._lsGraph.destroy(); }
    options = options || {};

    var mountId = ++mountCount;
    var positions = computeLayout(graph);
    var nodesById = {};
    graph.nodes.forEach(function (node) { nodesById[node.id] = node; });

    var transform = { k: 1, tx: 0, ty: 0 };

    var root = makeHtml("div", { class: "graph-root" });
    root.setAttribute("style", "position:relative;width:100%;height:100%");
    var svgEl = make("svg", { class: "graph-svg", tabindex: "0",
      role: "group", "aria-label": "Evidence relationship graph for alert " + graph.alert +
        ". Zoom with plus and minus or the scroll wheel; pan by dragging or with the arrow keys.",
      "aria-describedby": "graph-kbd-help" });

    var defs = make("defs");
    var marker = make("marker", { id: "graph-arrow-" + mountId, viewBox: "0 0 10 10", refX: "9",
      refY: "5", markerWidth: "7", markerHeight: "7", orient: "auto-start-reverse" });
    marker.appendChild(make("path", { d: "M 0 0 L 10 5 L 0 10 z", class: "edge-arrow" }));
    defs.appendChild(marker);
    svgEl.appendChild(defs);

    var viewport = make("g", { class: "graph-viewport" });
    var edgeLayer = make("g");
    var nodeLayer = make("g");
    viewport.appendChild(edgeLayer);
    viewport.appendChild(nodeLayer);
    svgEl.appendChild(viewport);
    root.appendChild(svgEl);

    var toolbar = makeHtml("div", { class: "graph-toolbar", role: "group", "aria-label": "Graph zoom controls" });
    toolbar.innerHTML =
      '<button type="button" class="graph-btn" data-graph-zoom="in" aria-label="Zoom in" title="Zoom in">' + LS.icon("plus", 18) + "</button>" +
      '<button type="button" class="graph-btn" data-graph-zoom="out" aria-label="Zoom out" title="Zoom out">' + LS.icon("minus", 18) + "</button>" +
      '<button type="button" class="graph-btn" data-graph-zoom="fit" aria-label="Fit graph to view" title="Fit to view">' + LS.icon("fit", 18) + "</button>" +
      '<button type="button" class="graph-btn" data-graph-zoom="reset" aria-label="Reset view and node layout" title="Reset view">' + LS.icon("reset", 18) + "</button>";
    root.appendChild(toolbar);

    var legend = makeHtml("div", { class: "graph-legend", role: "group", "aria-label": "Graph legend" });
    legend.innerHTML =
      '<span class="legend-item"><svg class="legend-shape" viewBox="-34 -21 68 42" aria-hidden="true"><rect x="-34" y="-21" width="68" height="42" rx="10"/></svg>Institution</span>' +
      '<span class="legend-item"><svg class="legend-shape" viewBox="-24 -24 48 48" aria-hidden="true"><circle r="24"/></svg>Event</span>' +
      '<span class="legend-item"><svg class="legend-shape" viewBox="-26 -26 52 52" aria-hidden="true"><polygon points="0,-26 26,0 0,26 -26,0"/></svg>Synthetic subject</span>' +
      '<span class="legend-item"><svg class="legend-line" viewBox="0 0 28 8" aria-hidden="true"><line x1="1" y1="4" x2="27" y2="4"/></svg>REPORTED</span>' +
      '<span class="legend-item"><svg class="legend-line legend-line-observed" viewBox="0 0 28 8" aria-hidden="true"><line x1="1" y1="4" x2="27" y2="4"/></svg>OBSERVED_SUBJECT</span>';
    root.appendChild(legend);

    var help = makeHtml("p", { class: "graph-help", id: "graph-kbd-help" });
    help.textContent = "Drag to pan, scroll or pinch to zoom. Tab moves between nodes; arrow keys move " +
      "between nodes or pan the canvas; Enter opens the evidence drawer.";
    root.appendChild(help);

    container.innerHTML = "";
    container.appendChild(root);

    /* ------------------------------ edges ------------------------------ */

    var edgeElements = [];
    graph.edges.forEach(function (edge) {
      var group = make("g", { class: "edge-group" });
      var line = make("line", { class: "graph-edge edge-" + edge.relationship,
        "marker-end": "url(#graph-arrow-" + mountId + ")" });
      var label = make("text", { class: "edge-label edge-label-" + edge.relationship });
      label.textContent = edge.relationship;
      group.appendChild(line);
      group.appendChild(label);
      edgeLayer.appendChild(group);
      edgeElements.push({ edge: edge, line: line, label: label });
    });

    /* ------------------------------ nodes ------------------------------ */

    var nodeElements = {};
    graph.nodes.forEach(function (node) {
      var group = make("g", { class: "graph-node node-" + node.kind.toLowerCase(),
        "data-node-id": node.id, tabindex: "0", role: "button", "aria-label": describeNode(node) });
      group.appendChild(nodeShape(node));
      var title = make("title");
      title.textContent = node.label;
      group.appendChild(title);
      var label = make("text", { class: "node-label", y: RADIUS[node.kind] + 16 });
      label.textContent = node.label;
      group.appendChild(label);
      nodeLayer.appendChild(group);
      nodeElements[node.id] = group;
    });

    /* --------------------------- transforms ---------------------------- */

    function applyTransform() {
      viewport.setAttribute("transform",
        "translate(" + transform.tx + "," + transform.ty + ") scale(" + transform.k + ")");
    }

    function toGraph(sx, sy) {
      return { x: (sx - transform.tx) / transform.k, y: (sy - transform.ty) / transform.k };
    }

    function contentBBox() {
      var minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
      graph.nodes.forEach(function (node) {
        var pos = positions[node.id];
        var r = (RADIUS[node.kind] || 24) + 30;
        minX = Math.min(minX, pos.x - r); minY = Math.min(minY, pos.y - r);
        maxX = Math.max(maxX, pos.x + r); maxY = Math.max(maxY, pos.y + r);
      });
      if (minX === Infinity) { return { x: 0, y: 0, w: 100, h: 100 }; }
      return { x: minX, y: minY, w: maxX - minX, h: maxY - minY };
    }

    function fitView() {
      var rect = svgEl.getBoundingClientRect();
      var width = Math.max(rect.width, 200), height = Math.max(rect.height, 200);
      var box = contentBBox();
      var pad = 24;
      transform.k = clamp(Math.min((width - pad * 2) / box.w, (height - pad * 2) / box.h, 1.8), 0.25, 3);
      transform.tx = (width - box.w * transform.k) / 2 - box.x * transform.k;
      transform.ty = (height - box.h * transform.k) / 2 - box.y * transform.k;
      applyTransform();
    }

    function resetView() {
      positions = computeLayout(graph);
      layoutNodes();
      fitView();
    }

    function zoomAt(cx, cy, factor) {
      var next = clamp(transform.k * factor, 0.25, 3);
      if (next === transform.k) { return; }
      var scale = next / transform.k;
      transform.tx = cx - (cx - transform.tx) * scale;
      transform.ty = cy - (cy - transform.ty) * scale;
      transform.k = next;
      applyTransform();
    }

    function panBy(dx, dy) {
      transform.tx += dx; transform.ty += dy;
      applyTransform();
    }

    /* ------------------------ position rendering ----------------------- */

    function layoutNodes() {
      graph.nodes.forEach(function (node) {
        var el = nodeElements[node.id], pos = positions[node.id];
        el.setAttribute("transform", "translate(" + pos.x + "," + pos.y + ")");
      });
      edgeElements.forEach(function (item) {
        updateEdge(item);
      });
    }

    function updateEdge(item) {
      var source = positions[item.edge.source], target = positions[item.edge.target];
      var nodeS = nodesById[item.edge.source], nodeT = nodesById[item.edge.target];
      var rs = RADIUS[nodeS.kind] + 4, rt = RADIUS[nodeT.kind] + 8;
      var dx = target.x - source.x, dy = target.y - source.y;
      var length = Math.sqrt(dx * dx + dy * dy) || 1;
      var ux = dx / length, uy = dy / length;
      var x1 = source.x + ux * rs, y1 = source.y + uy * rs;
      var x2 = target.x - ux * rt, y2 = target.y - uy * rt;
      item.line.setAttribute("x1", x1); item.line.setAttribute("y1", y1);
      item.line.setAttribute("x2", x2); item.line.setAttribute("y2", y2);
      // Label sits just outside the line, offset along its normal.
      var mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
      var nx = -uy, ny = ux;
      item.label.setAttribute("x", mx + nx * 9);
      item.label.setAttribute("y", my + ny * 9 - 3);
    }

    layoutNodes();
    requestAnimationFrame(fitView);

    /* ------------------------- node drawer ----------------------------- */

    function openNodeDrawer(nodeId) {
      var node = nodesById[nodeId];
      if (!node) { return; }
      if (node.kind === "EVENT") {
        LS.ui.eventDrawer(node.label);
        return;
      }
      var body;
      if (node.kind === "INSTITUTION") {
        var events = LS.eventsForInstitution(node.label);
        var volume = events.reduce(function (sum, event) {
          return sum + (event.kind === "transfer" ? event.amount_minor : 0);
        }, 0);
        var alerts = LS.alertsForInstitution(node.label);
        body = '<dl class="record">' +
          '<div class="record-row"><dt>Institution</dt><dd>' + LS.ui.instTag(node.label) + "</dd></div>" +
          '<div class="record-row"><dt>Events reported</dt><dd>' + events.length + "</dd></div>" +
          '<div class="record-row"><dt>Transfer volume</dt><dd>' + LS.esc(LS.fmtMoney(volume)) + "</dd></div>" +
          '<div class="record-row"><dt>Alerts involving</dt><dd>' + alerts.length + "</dd></div>" +
          '<div class="record-row"><dt>Events</dt><dd><ul class="record-list">' +
            events.map(function (event) {
              return '<li><button type="button" class="link-btn" data-open-event="' + LS.esc(event.id) + '">' +
                LS.icon(LS.kindIcon(event.kind)) + LS.esc(event.id) + " · " + LS.esc(event.kind) + "</button></li>";
            }).join("") + "</ul></dd></div></dl>";
      } else {
        var subjectEvents = LS.state.snapshot.report.events.filter(function (event) {
          return event.subject === node.label;
        });
        var institutions = subjectEvents.map(function (event) { return event.institution; })
          .filter(function (value, index, list) { return list.indexOf(value) === index; });
        var total = subjectEvents.reduce(function (sum, event) {
          return sum + (event.kind === "transfer" ? event.amount_minor : 0);
        }, 0);
        var subjectAlerts = LS.state.snapshot.report.alerts.filter(function (alert) {
          return alert.subject === node.label;
        });
        body = '<dl class="record">' +
          '<div class="record-row"><dt>Subject</dt><dd><code class="mono">' + LS.esc(node.label) + "</code></dd></div>" +
          '<div class="record-row"><dt>Observed at</dt><dd>' + institutions.map(LS.ui.instTag).join(" ") +
            (institutions.length > 1 ? " " + LS.ui.ambiguousTag() : "") + "</dd></div>" +
          '<div class="record-row"><dt>Events</dt><dd>' + subjectEvents.length + "</dd></div>" +
          '<div class="record-row"><dt>Transfer total</dt><dd>' + LS.esc(LS.fmtMoney(total)) + "</dd></div>" +
          '<div class="record-row"><dt>Alerts</dt><dd>' + subjectAlerts.map(function (alert) {
            return '<button type="button" class="link-btn" data-open-alert="' + LS.esc(alert.id) + '">' +
              uiSeverityText(alert) + "</button>";
          }).join(" ") + "</dd></div>" +
          '<div class="record-row"><dt>Events</dt><dd><ul class="record-list">' +
            subjectEvents.map(function (event) {
              return '<li><button type="button" class="link-btn" data-open-event="' + LS.esc(event.id) + '">' +
                LS.icon(LS.kindIcon(event.kind)) + LS.esc(event.id) + " · " + LS.esc(event.kind) + "</button></li>";
            }).join("") + "</ul></dd></div></dl>" +
          '<blockquote class="limitation"><p>' + LS.esc(graph.limitation) + "</p></blockquote>";
      }
      LS.ui.drawer({
        title: node.label,
        subtitle: node.kind === "INSTITUTION" ? "Institution node" : "Synthetic subject node",
        bodyHtml: body
      });
    }

    function uiSeverityText(alert) {
      return LS.esc(alert.severity) + " · " + LS.esc(alert.rule) + " · " + LS.esc(alert.id);
    }

    /* --------------------------- interactions -------------------------- */

    var pointers = new Map();
    var panState = null;
    var dragState = null;
    var pinchState = null;

    function localPoint(event) {
      var rect = svgEl.getBoundingClientRect();
      return { x: event.clientX - rect.left, y: event.clientY - rect.top };
    }

    function onPointerDown(event) {
      if (event.pointerType === "mouse" && event.button !== 0) { return; }
      pointers.set(event.pointerId, localPoint(event));
      try { svgEl.setPointerCapture(event.pointerId); } catch (err) { /* capture best-effort */ }

      if (pointers.size >= 2) {
        var pts = Array.from(pointers.values()).slice(0, 2);
        panState = null; dragState = null;
        pinchState = {
          dist: Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y),
          mid: { x: (pts[0].x + pts[1].x) / 2, y: (pts[0].y + pts[1].y) / 2 },
          k: transform.k, tx: transform.tx, ty: transform.ty
        };
        return;
      }
      var nodeGroup = event.target.closest ? event.target.closest(".graph-node") : null;
      if (nodeGroup) {
        var id = nodeGroup.getAttribute("data-node-id");
        var graphPoint = toGraph(localPoint(event).x, localPoint(event).y);
        var pos = positions[id];
        dragState = { id: id, offset: { x: graphPoint.x - pos.x, y: graphPoint.y - pos.y }, moved: false, start: localPoint(event) };
      } else {
        var point = localPoint(event);
        panState = { sx: point.x, sy: point.y, tx: transform.tx, ty: transform.ty, moved: false };
      }
    }

    function onPointerMove(event) {
      if (!pointers.has(event.pointerId)) { return; }
      pointers.set(event.pointerId, localPoint(event));

      if (pinchState && pointers.size >= 2) {
        var pts = Array.from(pointers.values()).slice(0, 2);
        var dist = Math.hypot(pts[0].x - pts[1].x, pts[0].y - pts[1].y);
        var mid = { x: (pts[0].x + pts[1].x) / 2, y: (pts[0].y + pts[1].y) / 2 };
        var next = clamp(pinchState.k * (dist / (pinchState.dist || 1)), 0.25, 3);
        var graphMid = toGraphWith(pinchState, pinchState.mid.x, pinchState.mid.y);
        transform.k = next;
        transform.tx = mid.x - graphMid.x * next;
        transform.ty = mid.y - graphMid.y * next;
        applyTransform();
        return;
      }
      if (dragState) {
        var current = localPoint(event);
        if (Math.hypot(current.x - dragState.start.x, current.y - dragState.start.y) > 4) {
          dragState.moved = true;
        }
        var g = toGraph(current.x, current.y);
        var pos = positions[dragState.id];
        var nextPos = { x: g.x - dragState.offset.x, y: g.y - dragState.offset.y };
        positions[dragState.id] = nextPos;
        nodeElements[dragState.id].setAttribute("transform", "translate(" + nextPos.x + "," + nextPos.y + ")");
        edgeElements.forEach(function (item) {
          if (item.edge.source === dragState.id || item.edge.target === dragState.id) { updateEdge(item); }
        });
        return;
      }
      if (panState) {
        var point = localPoint(event);
        transform.tx = panState.tx + (point.x - panState.sx);
        transform.ty = panState.ty + (point.y - panState.sy);
        if (Math.hypot(point.x - panState.sx, point.y - panState.sy) > 4) { panState.moved = true; }
        applyTransform();
      }
    }

    function toGraphWith(state, sx, sy) {
      return { x: (sx - state.tx) / state.k, y: (sy - state.ty) / state.k };
    }

    function onPointerUp(event) {
      pointers.delete(event.pointerId);
      if (pinchState && pointers.size < 2) { pinchState = null; }
      if (dragState) {
        if (!dragState.moved) { openNodeDrawer(dragState.id); }
        dragState = null;
      }
      panState = null;
    }

    svgEl.addEventListener("pointerdown", onPointerDown);
    svgEl.addEventListener("pointermove", onPointerMove);
    svgEl.addEventListener("pointerup", onPointerUp);
    svgEl.addEventListener("pointercancel", onPointerUp);
    svgEl.addEventListener("lostpointercapture", function () { /* keep state; pointerup cleans up */ });

    svgEl.addEventListener("wheel", function (event) {
      event.preventDefault();
      var factor = Math.exp(-event.deltaY * 0.0014);
      var point = localPoint(event);
      zoomAt(point.x, point.y, factor);
    }, { passive: false });

    // Prevent native touch scrolling only inside the graph canvas.
    svgEl.style.touchAction = "none";

    toolbar.addEventListener("click", function (event) {
      var button = event.target.closest("[data-graph-zoom]");
      if (!button) { return; }
      var rect = svgEl.getBoundingClientRect();
      var cx = rect.width / 2, cy = rect.height / 2;
      var action = button.getAttribute("data-graph-zoom");
      if (action === "in") { zoomAt(cx, cy, 1.25); }
      else if (action === "out") { zoomAt(cx, cy, 0.8); }
      else if (action === "fit") { fitView(); }
      else if (action === "reset") { resetView(); }
    });

    /* ----------------------------- keyboard ---------------------------- */

    var ARROWS = { ArrowLeft: { x: -1, y: 0 }, ArrowRight: { x: 1, y: 0 }, ArrowUp: { x: 0, y: -1 }, ArrowDown: { x: 0, y: 1 } };

    function nearestNode(fromId, dir) {
      var from = positions[fromId];
      var best = null, bestScore = Infinity;
      graph.nodes.forEach(function (node) {
        if (node.id === fromId) { return; }
        var pos = positions[node.id];
        var dx = pos.x - from.x, dy = pos.y - from.y;
        var primary = dx * dir.x + dy * dir.y;
        var perpendicular = Math.abs(dx * dir.y - dy * dir.x);
        if (primary < 8) { return; }
        var score = primary + perpendicular * 2.2;
        if (score < bestScore) { bestScore = score; best = node.id; }
      });
      return best;
    }

    nodeLayer.addEventListener("keydown", function (event) {
      var group = event.target.closest ? event.target.closest(".graph-node") : null;
      if (!group) { return; }
      var id = group.getAttribute("data-node-id");
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        openNodeDrawer(id);
        return;
      }
      var dir = ARROWS[event.key];
      if (!dir) { return; }
      event.preventDefault();
      var next = nearestNode(id, dir);
      if (next && nodeElements[next]) { nodeElements[next].focus(); }
    });

    svgEl.addEventListener("keydown", function (event) {
      var dir = ARROWS[event.key];
      if (!dir) { return; }
      if (event.target.closest && event.target.closest(".graph-node")) { return; } // node handled above
      event.preventDefault();
      panBy(dir.x * -48, dir.y * -48);
    });

    var onResize = LS.debounce(function () { fitView(); }, 150);
    window.addEventListener("resize", onResize);

    var api = {
      fit: fitView,
      reset: resetView,
      destroy: function () {
        window.removeEventListener("resize", onResize);
        container._lsGraph = null;
        container.innerHTML = "";
      }
    };
    container._lsGraph = api;
    return api;
  }

  LS.graph = { mount: mount };
})();
