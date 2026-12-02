"""Command centre UI contract tests (workstream Z01).

Stdlib-only and deterministic; runs offline in CI via:
    python3 -m unittest discover -s tests -v

Covers: embedded snapshot parsing and referential integrity, determinism
cross-checks against the official lightshield modules, the offline
guarantee (no external URL literals anywhere under ui/), asset integrity
of ui/index.html, and a full regeneration run of
ui/tools/make_snapshot.py inside a temporary copy of the repository.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
UI = REPO / "ui"
SNAPSHOT_JS = UI / "data" / "snapshot.js"
INDEX_HTML = UI / "index.html"

sys.path.insert(0, str(REPO))

from lightshield.core import analyze, scenario, verify_chain  # noqa: E402
from lightshield.evaluate import evaluate  # noqa: E402
from lightshield.investigation import relationship_graph, risk_recommendation  # noqa: E402


def load_snapshot_text(path):
    """Extract the JSON literal between the first '=' and the final ';'."""
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text.endswith(";"):
        raise AssertionError("snapshot.js must end with a terminating semicolon")
    body = text.split("=", 1)[1].rsplit(";", 1)[0]
    return json.loads(body)


def check_referential_integrity(test, snapshot):
    """Shared referential checks used for the committed and regenerated snapshots."""
    report = snapshot["report"]
    investigations = snapshot["investigations"]
    lab_summary = snapshot["labSummary"]

    event_ids = {event["id"] for event in report["events"]}
    alert_ids = {alert["id"] for alert in report["alerts"]}
    test.assertTrue(event_ids, "report must contain events")
    test.assertTrue(alert_ids, "report must contain alerts")

    for alert in report["alerts"]:
        for event_id in alert["event_ids"]:
            test.assertIn(event_id, event_ids,
                           "alert references unknown event " + event_id)

    for investigation in investigations:
        graph, triage = investigation["graph"], investigation["triage"]
        test.assertIn(graph["alert"], alert_ids,
                      "graph references unknown alert " + graph["alert"])
        test.assertEqual(triage["alert"], graph["alert"], "triage and graph alerts differ")
        nodes = {node["id"] for node in graph["nodes"]}
        test.assertTrue(nodes)
        for edge in graph["edges"]:
            test.assertIn(edge["source"], nodes, "edge references unknown source node")
            test.assertIn(edge["target"], nodes, "edge references unknown target node")
        by_id = {event["id"]: event for event in report["events"]}
        for timeline_event in graph["timeline"]:
            test.assertIn(timeline_event["id"], by_id,
                          "timeline references unknown event " + timeline_event["id"])
            test.assertEqual(by_id[timeline_event["id"]], timeline_event,
                             "timeline event differs from the report event")
        for node in graph["nodes"]:
            test.assertIn(node["kind"], {"EVENT", "INSTITUTION", "SYNTHETIC_SUBJECT"})

    case_states = {"OPEN", "REVIEWED", "CLOSED"}
    for case in lab_summary["cases"]:
        test.assertIn(case["alert"], alert_ids,
                      "case references unknown alert " + case["alert"])
        test.assertIn(case["state"], case_states, "case state must be a known state")


def check_determinism_against_modules(test, snapshot):
    """Shared cross-check against the official lightshield modules."""
    report = snapshot["report"]
    expected_report = analyze(scenario())
    test.assertEqual(report, expected_report, "report must equal analyze(scenario())")
    test.assertTrue(verify_chain(report["evidence"], report["head"]))
    test.assertEqual(report["events"], sorted(
        report["events"], key=lambda e: (e["timestamp"], e["id"])),
        "events must be in canonical (timestamp, id) order")

    alert_by_id = {alert["id"]: alert for alert in report["alerts"]}
    for investigation in snapshot["investigations"]:
        graph, triage = investigation["graph"], investigation["triage"]
        alert = alert_by_id[graph["alert"]]
        test.assertEqual(graph, relationship_graph(report, graph["alert"]),
                         "graph must equal the official relationship_graph output")
        test.assertEqual(triage, risk_recommendation(alert, report["events"]),
                         "triage must equal the official risk_recommendation output")

    expected_evaluation = evaluate()
    observed_evaluation = dict(snapshot["evaluation"])
    observed_evaluation.pop("elapsed_ms", None)
    expected_evaluation.pop("elapsed_ms", None)
    test.assertEqual(observed_evaluation, expected_evaluation,
                     "evaluation must equal evaluate() apart from elapsed_ms")

    test.assertEqual({i["graph"]["alert"] for i in snapshot["investigations"]},
                     {a["id"] for a in report["alerts"]},
                     "investigation and report alert sets must be identical")
    test.assertEqual({i["triage"]["alert"] for i in snapshot["investigations"]},
                     {i["graph"]["alert"] for i in snapshot["investigations"]},
                     "triage and graph alert sets must be identical")


class SnapshotParsingTests(unittest.TestCase):
    def test_snapshot_parses_with_all_sections(self):
        snapshot = load_snapshot_text(SNAPSHOT_JS)
        for section in ("report", "investigations", "labSummary", "evaluation"):
            self.assertIn(section, snapshot, "missing section " + section)
        # custodySummary is present in committed output; optional at runtime.
        self.assertIn("custodySummary", snapshot)

    def test_snapshot_section_shapes(self):
        snapshot = load_snapshot_text(SNAPSHOT_JS)
        report = snapshot["report"]
        self.assertEqual(report["mode"], "SYNTHETIC_ONLY")
        self.assertEqual(len(report["events"]), 9)
        self.assertEqual(len(report["institutions"]), 3)
        self.assertTrue(all(e["amount_minor"] >= 0 for e in report["events"]))
        for alert in report["alerts"]:
            self.assertIn(alert["rule"], {"AUTH_ANOMALY", "CROSS_INSTITUTION", "LEDGER_INTEGRITY"})
            self.assertIn(alert["severity"], {"HIGH", "CRITICAL"})
            self.assertEqual(alert["status"], "REVIEW_REQUIRED")
        self.assertTrue(re.fullmatch("[0-9a-f]{64}", report["head"]))
        self.assertTrue(snapshot["labSummary"]["export_verified_in_process"] is True)
        self.assertTrue(snapshot["evaluation"]["scenario_count"] > 0)
        self.assertEqual(snapshot["custodySummary"]["snapshot_count"],
                         len(snapshot["custodySummary"]["snapshot_digests"]))


class ReferentialIntegrityTests(unittest.TestCase):
    def test_committed_snapshot_referential_integrity(self):
        check_referential_integrity(self, load_snapshot_text(SNAPSHOT_JS))


class DeterminismTests(unittest.TestCase):
    def test_committed_snapshot_matches_official_modules(self):
        check_determinism_against_modules(self, load_snapshot_text(SNAPSHOT_JS))


class OfflineGuaranteeTests(unittest.TestCase):
    def test_no_external_url_literals_under_ui(self):
        offenders = []
        for path in sorted(UI.rglob("*")):
            if not path.is_file():
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, IsADirectoryError):
                continue
            for literal in ("http://", "https://"):
                if literal in text:
                    offenders.append(f"{path.relative_to(REPO)} contains {literal!r}")
        self.assertEqual(offenders, [],
                         "external URL literals found: " + "; ".join(offenders))


class AssetIntegrityTests(unittest.TestCase):
    def test_index_html_local_references_exist(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        self.assertIn('lang="en"', html)
        self.assertIn('name="viewport"', html)
        self.assertIn("<nav", html)
        self.assertIn("<main", html)
        # Skip-to-content link and its target anchor.
        self.assertRegex(html, r'class="skip-link"[^>]*href="#main-content"')
        self.assertRegex(html, r'id="main-content"')

        references = re.findall(r'(?:src|href)="([^"]+)"', html)
        self.assertTrue(references, "index.html must reference local assets")
        for ref in references:
            if ref.startswith("#") or "://" in ref or ref.startswith("data:"):
                continue
            target = (UI / ref).resolve()
            self.assertTrue(target.exists(), "missing local asset " + ref)

    def test_all_script_and_style_assets_exist(self):
        html = INDEX_HTML.read_text(encoding="utf-8")
        scripts = re.findall(r'<script[^>]+src="([^"]+)"', html)
        styles = []
        for attrs in re.findall(r'<link\b([^>]*)>', html):
            if re.search(r'rel="stylesheet"', attrs):
                match = re.search(r'href="([^"]+)"', attrs)
                if match:
                    styles.append(match.group(1))
        self.assertIn("data/snapshot.js", scripts)
        self.assertTrue(any(s.endswith("app.js") for s in scripts))
        self.assertIn("assets/css/app.css", styles)
        for ref in scripts + styles:
            self.assertTrue((UI / ref).exists(), "missing " + ref)

    def test_snapshot_js_assigns_window_global(self):
        text = SNAPSHOT_JS.read_text(encoding="utf-8")
        self.assertIn("window.LIGHTSHIELD_SNAPSHOT", text)


class SnapshotGeneratorTests(unittest.TestCase):
    """Regenerate the snapshot inside a temporary copy of the repository."""

    def test_generator_reproduces_valid_snapshot(self):
        with tempfile.TemporaryDirectory(prefix="lightshield-ui-test-") as tmp:
            copy_root = Path(tmp) / "repo"
            shutil.copytree(
                REPO, copy_root,
                ignore=shutil.ignore_patterns(
                    ".git", "build", "__pycache__", ".venv", "*.sqlite*", ".env*"),
            )
            result = subprocess.run(
                [sys.executable, "ui/tools/make_snapshot.py"],
                cwd=str(copy_root),
                capture_output=True,
                text=True,
            )
            self.assertEqual(result.returncode, 0,
                             "generator failed:\n" + result.stdout + "\n" + result.stderr)
            regenerated = load_snapshot_text(copy_root / "ui" / "data" / "snapshot.js")
            check_referential_integrity(self, regenerated)
            check_determinism_against_modules(self, regenerated)


if __name__ == "__main__":
    unittest.main()
