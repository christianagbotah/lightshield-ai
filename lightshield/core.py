"""Synthetic-only financial security event correlation. No external connections."""
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json

@dataclass(frozen=True)
class Event:
    id: str
    institution: str
    timestamp: str
    kind: str
    subject: str
    amount_minor: int = 0

KINDS = {"login_failed", "login_success", "transfer", "ledger_mismatch", "normal"}
INSTITUTIONS = {"DEMO-BANK-A", "DEMO-BANK-B", "DEMO-MOMO"}

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def validate(event):
    if not all(isinstance(v, str) for v in (event.id, event.institution, event.kind, event.subject, event.timestamp)):
        raise ValueError("Invalid string field")
    if event.institution not in INSTITUTIONS or event.kind not in KINDS:
        raise ValueError("Unrecognised synthetic source or event kind")
    if not event.id.startswith("DEMO-") or not event.subject.startswith("SYN-"):
        raise ValueError("Synthetic identifiers required")
    if type(event.amount_minor) is not int or event.amount_minor < 0:
        raise ValueError("Invalid amount")
    dt = datetime.fromisoformat(event.timestamp)
    if dt.utcoffset() != timedelta(0):
        raise ValueError("UTC timestamp required")
    return dt

def evidence_chain(events):
    result = []
    previous = "0" * 64
    for event in events:
        payload = {"event": asdict(event), "previous": previous}
        entry = {**payload, "hash": digest(payload)}
        result.append(entry)
        previous = entry["hash"]
    return result

def verify_chain(chain, expected_head):
    previous = "0" * 64
    for entry in chain:
        if entry["previous"] != previous or digest({"event": entry["event"], "previous": previous}) != entry["hash"]:
            return False
        previous = entry["hash"]
    return previous == expected_head

def analyze(events):
    seen = {}
    for event in events:
        validate(event)
        if event.id in seen and seen[event.id] != event:
            raise ValueError("Conflicting event identifier")
        seen[event.id] = event
    events = sorted(seen.values(), key=lambda e: (validate(e), e.id))
    alerts = []
    def alert(rule, severity, subject, evidence, reason, response):
        ids = [e.id for e in evidence]
        alerts.append({"id": digest([rule, subject, ids])[:16], "rule": rule,
                       "severity": severity, "subject": subject,
                       "institutions": sorted({e.institution for e in evidence}),
                       "event_ids": ids, "reason": reason,
                       "recommended_action": response, "status": "REVIEW_REQUIRED"})
    for subject in sorted({e.subject for e in events}):
        group = [e for e in events if e.subject == subject]
        cross_alerted = False
        for idx, end in enumerate(group):
            window = [e for e in group[:idx+1] if validate(end) - validate(e) <= timedelta(minutes=10)]
            failures = [e for e in window if e.kind == "login_failed"]
            transfers = [e for e in window if e.kind == "transfer"]
            if end.kind == "login_success" and len(failures) >= 3:
                alert("AUTH_ANOMALY", "HIGH", subject, failures+[end],
                      "Successful login after repeated failures within ten minutes.",
                      "Review authentication logs; request additional verification.")
            if not cross_alerted and end.kind == "transfer" and len({e.institution for e in transfers}) >= 2:
                alert("CROSS_INSTITUTION", "HIGH", subject, transfers,
                      "Synthetic linked beneficiary observed at multiple institutions within ten minutes.",
                      "Review linked transaction evidence and notify authorised analysts.")
                cross_alerted = True
        for e in group:
            if e.kind == "ledger_mismatch":
                alert("LEDGER_INTEGRITY", "CRITICAL", subject, [e],
                      "Synthetic reconciliation mismatch reported.",
                      "Investigate and reconcile; consider authorised containment.")
    chain = evidence_chain(events)
    return {"mode": "SYNTHETIC_ONLY", "events": [asdict(e) for e in events],
            "alerts": alerts, "evidence": chain,
            "head": chain[-1]["hash"] if chain else "0"*64,
            "institutions": sorted(INSTITUTIONS)}

def scenario():
    base = datetime(2026, 12, 1, 12, tzinfo=timezone.utc)
    rows = [
        ("DEMO-BANK-A","normal","SYN-CLEAN",0),
        ("DEMO-BANK-A","login_failed","SYN-ACCOUNT-01",0),
        ("DEMO-BANK-A","login_failed","SYN-ACCOUNT-01",0),
        ("DEMO-BANK-A","login_failed","SYN-ACCOUNT-01",0),
        ("DEMO-BANK-A","login_success","SYN-ACCOUNT-01",0),
        ("DEMO-BANK-A","transfer","SYN-BENEFICIARY-02",250000),
        ("DEMO-MOMO","transfer","SYN-BENEFICIARY-02",175000),
        ("DEMO-BANK-B","ledger_mismatch","SYN-LEDGER-03",0),
        ("DEMO-BANK-B","transfer","SYN-CLEAN",1000),
    ]
    return [Event(f"DEMO-{i+1:03}", institution, (base+timedelta(minutes=i)).isoformat(),
                  kind, subject, amount) for i,(institution,kind,subject,amount) in enumerate(rows)]
