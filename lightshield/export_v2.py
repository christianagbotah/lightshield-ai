"""Synthetic evidence export with an audit-anchored payload and detached Ed25519 checkpoint.

Trust the verifier's externally obtained public key and expected audit head, never
a key or head supplied only by the evidence package. HMAC source authentication
is optional at verification and requires separately provisioned source keys.
"""
import re
from dataclasses import asdict
from lightshield.core import Event, analyze, canonical, digest
from lightshield.cases import Cases, require
from lightshield.custody import sign_checkpoint, verify_checkpoint
from lightshield.connector import ConnectorRegistry,verify_source
from lightshield.store import verify_audit

MAX_EVENTS=1000
MAX_AUDIT=10000
MAX_CASES=500
MAX_BYTES=16*1024*1024

def _require(condition):
    if not condition:
        raise ValueError("Evidence package integrity or limit violation")

def _unique(rows, key):
    result={row[key]:row for row in rows}
    _require(len(result)==len(rows))
    return result

def _validate_payload(payload,audit,tenant,source_keys=None,connector_keys=None):
    _require(set(payload)=={"version","mode","tenant","report","cases","snapshots","source_envelopes"})
    _require(type(payload["version"]) is int and payload["version"]==2 and payload["mode"]=="SYNTHETIC_ONLY" and payload["tenant"]==tenant)
    report=payload["report"]
    events=report["events"]
    cases=payload["cases"]
    snapshots=payload["snapshots"]
    envelopes=payload["source_envelopes"]
    _require(len(events)<=MAX_EVENTS and len(cases)<=MAX_CASES and len(snapshots)==len(cases) and len(envelopes)==len(events))
    _require(report==analyze([Event(**e) for e in events]))
    event_map=_unique(events,"id")
    case_map=_unique(cases,"id")
    accepted={}
    lifecycle={}
    captured={}
    for row in audit:
        body=row["body"];action=body["action"];d=body["detail"]
        if action=="ACCEPTED":
            _require(d["event"] not in accepted)
            accepted[d["event"]]=d
        elif action=="CASE_OPEN":
            cid=d["case"]
            _require(cid not in lifecycle and cid==digest([tenant,d["alert"]])[:24])
            lifecycle[cid]={"id":cid,"alert":d["alert"],"state":"OPEN","opened_by":d["actor"],"reviewed_by":None}
        elif action=="SNAPSHOT_CAPTURE":
            cid=d["case"]
            _require(cid in lifecycle and cid not in captured and lifecycle[cid]["state"]=="OPEN" and lifecycle[cid]["opened_by"]==d["actor"])
            captured[cid]=d["digest"]
        elif action=="CASE_REVIEW":
            cid=d["case"];c=lifecycle[cid]
            _require(cid in captured and c["state"]=="OPEN" and c["opened_by"]!=d["actor"])
            c["state"]="REVIEWED";c["reviewed_by"]=d["actor"]
        elif action=="CASE_CLOSE":
            c=lifecycle[d["case"]]
            _require(c["state"]=="REVIEWED" and c["reviewed_by"]==d["actor"])
            c["state"]="CLOSED"
    _require(set(accepted)==set(event_map) and lifecycle==case_map and set(captured)==set(case_map))
    envelope_map={}
    for envelope in envelopes:
        inner=envelope["inner"];event=inner["event"];eid=event["id"]
        _require(eid not in envelope_map and eid in event_map and event==event_map[eid])
        _require(envelope["tenant"]==tenant and inner["source"]==event["institution"] and accepted[eid]["source"]==event["institution"] and digest(envelope)==accepted[eid]["fingerprint"])
        if source_keys is not None or connector_keys is not None:
            _require(asdict(verify_source(envelope,tenant,source_keys or {},connector_keys if connector_keys is not None else ConnectorRegistry()))==event)
        envelope_map[eid]=envelope
    _require(set(envelope_map)==set(event_map))
    seen=set()
    for snap in snapshots:
        body=snap["body"];cid=body["case_id"]
        _require(set(snap)=={"body","digest"} and cid in case_map and cid not in seen)
        case=case_map[cid]
        _require(body["version"]==1 and body["mode"]=="SYNTHETIC_ONLY" and body["tenant"]==tenant and body["captured_by"]==case["opened_by"])
        _require(snap["digest"]==digest(body)==captured[cid] and body["alert"]["id"]==case["alert"])
        snapshot_events=_unique(body["events"],"id")
        ids=body["alert"]["event_ids"]
        _require(len(ids)==len(set(ids)) and set(ids)==set(snapshot_events))
        _require(all(event_map.get(eid)==e for eid,e in snapshot_events.items()))
        originals={e["inner"]["event"]["id"]:e for e in body["source_envelopes"]}
        _require(len(originals)==len(body["source_envelopes"]) and set(originals)==set(snapshot_events))
        _require(all(envelope_map.get(eid)==e for eid,e in originals.items()))
        seen.add(cid)
    _require(seen==set(case_map))

def package_v2(store,actor,custody,signer):
    """Trusted local lab operator; only an authenticated auditor may export."""
    require(actor,{"AUDITOR"})
    _require(custody.store is store)
    with store.transaction():
        for table,limit in (("events",MAX_EVENTS),("audit",MAX_AUDIT-1),("cases",MAX_CASES)):
            _require(store.db.execute("SELECT COUNT(*) FROM "+table+" WHERE tenant=?",(store.tenant,)).fetchone()[0]<=limit)
        import json
        cases=Cases(store).list(actor)
        payload={"version":2,"mode":"SYNTHETIC_ONLY","tenant":store.tenant,"report":store.report(),
                 "cases":cases,"snapshots":[custody.read(actor,c["id"]) for c in cases],
                 "source_envelopes":[json.loads(row[0]) for row in store.db.execute("SELECT envelope FROM events WHERE tenant=? ORDER BY id",(store.tenant,))]}
        prior=store.audit()
        _require(verify_audit(prior,store.tenant,prior[-1]["hash"] if prior else "0"*64))
        _validate_payload(payload,prior,store.tenant,store.keys,store.connector_keys)
        store._audit("EVIDENCE_EXPORT_V2",{"actor":actor.id,"payload_digest":digest(payload)})
        audit=store.audit()
        checkpoint=sign_checkpoint(signer,store.tenant,audit)
        bundle={"payload":payload,"audit":audit,"checkpoint":checkpoint}
        _require(len(canonical(bundle))<=MAX_BYTES)
        return bundle

def verify_package_v2(bundle,public_key,expected_tenant,expected_audit_head,*,source_keys=None,connector_keys=None):
    """Offline validation. A True result is not a legal custody certification."""
    try:
        _require(isinstance(expected_tenant,str) and re.fullmatch(r"LAB-[A-Z0-9-]{1,40}",expected_tenant))
        _require(isinstance(expected_audit_head,str) and re.fullmatch(r"[0-9a-f]{64}",expected_audit_head))
        _require(set(bundle)=={"payload","audit","checkpoint"})
        payload=bundle["payload"];audit=bundle["audit"]
        _require(0<len(audit)<=MAX_AUDIT and len(canonical(bundle))<=MAX_BYTES)
        _require(verify_checkpoint(public_key,bundle["checkpoint"],expected_tenant,audit,expected_audit_head))
        last=audit[-1]["body"]
        _require(last["action"]=="EVIDENCE_EXPORT_V2" and last["detail"]["payload_digest"]==digest(payload))
        _validate_payload(payload,audit,expected_tenant,source_keys,connector_keys)
        return True
    except (ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError,RecursionError):
        return False
