"""Corpus loader and validator for the Z02 detection evaluation framework.

The corpus fixture (``corpus.json`` next to this module) is the committed
ground truth: every scenario carries authored labels plus provenance (author,
created, rationale).  This module performs strict structural validation before
anything is measured, so a malformed corpus fails loudly instead of silently
producing a meaningless report.

Validation mirrors — but is deliberately independent of — the event rules in
``lightshield.core``: every event must be constructible as a ``core.Event``
and pass ``core.validate``.  Duplicate event identifiers are legal only when
the content is byte-identical (the same deduplication semantics as
``core.analyze``); a repeated identifier with conflicting content is rejected.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from lightshield.core import Event, validate as validate_event

#: Location of the committed corpus fixture (relative to this module).
CORPUS_PATH = Path(__file__).resolve().with_name("corpus.json")

#: Corpus scenario categories.  Each category exists to cover a distinct
#: family of detection behaviour (see docs/EVALUATION.md).
CATEGORIES: Tuple[str, ...] = (
    "ambiguous_beneficiary",
    "auth_anomaly",
    "composite",
    "cross_institution",
    "delayed_out_of_order",
    "duplicate_event",
    "ledger",
    "legitimate",
    "time_boundary",
)
SPLITS: Tuple[str, ...] = ("dev", "holdout")
RULES: Tuple[str, ...] = ("AUTH_ANOMALY", "CROSS_INSTITUTION", "LEDGER_INTEGRITY")

#: Required scenario fields (any extra field must be a known optional field).
SCENARIO_FIELDS: Tuple[str, ...] = (
    "id", "name", "category", "split", "expected_rules",
    "author", "created", "rationale", "events",
)
OPTIONAL_SCENARIO_FIELDS: Tuple[str, ...] = ("notes",)

#: Event fields — exactly the columns of ``core.Event``.
EVENT_FIELDS: Tuple[str, ...] = (
    "id", "institution", "timestamp", "kind", "subject", "amount_minor",
)

#: Committed-corpus size policy (docs/EVALUATION.md: 45–60 scenarios).
MIN_SCENARIOS, MAX_SCENARIOS = 45, 60

SCENARIO_ID_RE = re.compile(r"^EVAL-\d{4}$")
CREATED_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class CorpusError(ValueError):
    """Raised when the evaluation corpus fails structural validation."""


def load_corpus(path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """Parse corpus.json (or an explicit path) and return raw scenario dicts."""
    corpus_path = Path(path) if path is not None else CORPUS_PATH
    try:
        text = corpus_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CorpusError(f"cannot read corpus {corpus_path}: {exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CorpusError(f"corpus {corpus_path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, list):
        raise CorpusError("corpus must be a JSON array of scenario objects")
    return raw


def _require(condition: bool, scenario_id: str, message: str) -> None:
    if not condition:
        raise CorpusError(f"scenario {scenario_id}: {message}")


def validate_scenario(scenario: Any, index: int) -> Dict[str, Any]:
    """Validate a single scenario dict; returns it unchanged on success."""
    where = f"#{index}"
    if not isinstance(scenario, dict):
        raise CorpusError(f"scenario {where}: must be a JSON object")
    sid = scenario.get("id", f"#{index}")
    where = str(sid)

    for field in SCENARIO_FIELDS:
        _require(field in scenario, where, f"missing required field '{field}'")
    unknown = set(scenario) - set(SCENARIO_FIELDS) - set(OPTIONAL_SCENARIO_FIELDS)
    _require(not unknown, where, f"unknown fields {sorted(unknown)}")

    _require(isinstance(sid, str) and SCENARIO_ID_RE.match(sid), where,
             "id must match 'EVAL-NNNN' (four digits)")
    _require(isinstance(scenario["name"], str) and scenario["name"].strip(), where,
             "name must be a non-empty string")

    _require(scenario["category"] in CATEGORIES, where,
             f"category must be one of {list(CATEGORIES)}")
    _require(scenario["split"] in SPLITS, where,
             f"split must be one of {list(SPLITS)}")

    expected = scenario["expected_rules"]
    _require(isinstance(expected, list), where, "expected_rules must be a list")
    _require(all(isinstance(rule, str) for rule in expected), where,
             "expected_rules entries must be strings")
    _require(all(rule in RULES for rule in expected), where,
             f"expected_rules entries must be in {list(RULES)}")
    _require(len(set(expected)) == len(expected), where,
             "expected_rules must not repeat a rule")
    _require(expected == sorted(expected), where,
             "expected_rules must be sorted ascending (canonical form)")

    _require(isinstance(scenario["author"], str) and scenario["author"].strip(), where,
             "author provenance must be a non-empty string")
    created = scenario["created"]
    _require(isinstance(created, str) and bool(CREATED_RE.match(created)), where,
             "created must be an ISO date 'YYYY-MM-DD'")
    try:
        datetime.strptime(created, "%Y-%m-%d")
    except ValueError as exc:
        raise CorpusError(f"scenario {where}: created is not a real calendar date") from exc
    _require(isinstance(scenario["rationale"], str) and scenario["rationale"].strip(), where,
             "rationale provenance must be a non-empty string (why this ground truth)")
    if "notes" in scenario:
        _require(isinstance(scenario["notes"], str) and scenario["notes"].strip(), where,
                 "notes, when present, must be a non-empty string")

    events = scenario["events"]
    _require(isinstance(events, list) and events, where,
             "events must be a non-empty list")
    seen: Dict[str, str] = {}
    for position, row in enumerate(events):
        _require(isinstance(row, dict), where,
                 f"event {position} must be a JSON object")
        missing = set(EVENT_FIELDS) - set(row)
        extra = set(row) - set(EVENT_FIELDS)
        _require(not missing, where,
                 f"event {position} missing fields {sorted(missing)}")
        _require(not extra, where,
                 f"event {position} has unknown fields {sorted(extra)}")
        event = Event(**{field: row[field] for field in EVENT_FIELDS})
        try:
            validate_event(event)
        except ValueError as exc:
            raise CorpusError(f"scenario {where}: event {position} fails core validation: {exc}") from exc
        _require(event.id.startswith(f"DEMO-{sid}-"), where,
                 f"event {position} id must start with 'DEMO-{sid}-'")
        content = json.dumps(
            {field: row[field] for field in EVENT_FIELDS},
            sort_keys=True, separators=(",", ":"),
        )
        if event.id in seen:
            # Identical-content duplicates are legal (core dedup semantics);
            # conflicting content under one identifier is not.
            _require(seen[event.id] == content, where,
                     f"event id {event.id!r} repeats with conflicting content")
        seen[event.id] = content
    return scenario


def validate_scenarios(scenarios: Sequence[Any]) -> List[Dict[str, Any]]:
    """Validate every scenario and enforce unique scenario identifiers."""
    validated: List[Dict[str, Any]] = []
    seen_ids = set()
    for index, scenario in enumerate(scenarios):
        validate_scenario(scenario, index)
        sid = scenario["id"]
        if sid in seen_ids:
            raise CorpusError(f"scenario {sid}: duplicate scenario id")
        seen_ids.add(sid)
        validated.append(scenario)
    if not validated:
        raise CorpusError("scenario list is empty")
    return validated


def validate_corpus_policy(scenarios: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enforce the committed-corpus coverage policy.

    Applies only to the committed corpus fixture, not to ad-hoc mini-corpora:
    45–60 scenarios, every category present and every split non-empty.
    """
    count = len(scenarios)
    if not MIN_SCENARIOS <= count <= MAX_SCENARIOS:
        raise CorpusError(
            f"committed corpus must contain {MIN_SCENARIOS}-{MAX_SCENARIOS} "
            f"scenarios, found {count}")
    categories = {scenario["category"] for scenario in scenarios}
    missing = set(CATEGORIES) - categories
    if missing:
        raise CorpusError(f"corpus is missing categories {sorted(missing)}")
    splits = {scenario["split"] for scenario in scenarios}
    missing = set(SPLITS) - splits
    if missing:
        raise CorpusError(f"corpus is missing splits {sorted(missing)}")
    return list(scenarios)


def load_scenarios(path: Optional[Union[str, Path]] = None) -> List[Dict[str, Any]]:
    """Load and fully validate the committed corpus (structure + policy)."""
    return validate_corpus_policy(validate_scenarios(load_corpus(path)))


def scenario_events(scenario: Dict[str, Any]) -> List[Event]:
    """Build the validated ``core.Event`` list for a scenario.

    Event rows are returned as supplied — including byte-identical duplicate
    rows — so that ``core.analyze`` performs its own deduplication, matching
    production semantics exactly.  Conflicting duplicates raise ``CorpusError``.
    """
    events: List[Event] = []
    seen: Dict[str, Event] = {}
    for row in scenario["events"]:
        event = Event(**{field: row[field] for field in EVENT_FIELDS})
        try:
            validate_event(event)
        except ValueError as exc:
            raise CorpusError(
                f"scenario {scenario['id']}: event fails core validation: {exc}") from exc
        if event.id in seen and seen[event.id] != event:
            raise CorpusError(
                f"scenario {scenario['id']}: event id {event.id!r} "
                "repeats with conflicting content")
        seen[event.id] = event
        events.append(event)
    return events
