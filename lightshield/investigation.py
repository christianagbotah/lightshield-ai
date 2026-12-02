"""Evidence-backed relationship view for synthetic cases, not identity attribution."""
from lightshield.core import digest

def relationship_graph(report,alert_id):
    alert=next((a for a in report["alerts"] if a["id"]==alert_id),None)
    if not alert: raise ValueError("Unknown alert")
    evidence=set(alert["event_ids"])
    events=[e for e in report["events"] if e["id"] in evidence]
    if {e["id"] for e in events}!=evidence:
        raise ValueError("Incomplete alert evidence")
    nodes={};edges=[]
    def node(kind,label):
        i=digest([kind,label])[:24]
        nodes[i]={"id":i,"kind":kind,"label":label}
        return i
    for event in events:
        institution=node("INSTITUTION",event["institution"])
        subject=node("SYNTHETIC_SUBJECT",event["subject"])
        record=node("EVENT",event["id"])
        edges.extend([
            {"source":institution,"target":record,"relationship":"REPORTED","evidence_id":event["id"]},
            {"source":record,"target":subject,"relationship":"OBSERVED_SUBJECT","evidence_id":event["id"]}])
    return {"mode":"SYNTHETIC_ONLY","alert":alert_id,"nodes":sorted(nodes.values(),key=lambda n:n["id"]),
            "edges":edges,"timeline":events,
            "limitation":"Observed relationships only. A shared beneficiary or identifier is not proof of wrongdoing."}

def risk_recommendation(alert,events):
    """Transparent review-only triage; no automatic holds or financial actions."""
    rule=alert["rule"]
    if rule=="LEDGER_INTEGRITY":
        score,reasons,action=90,["Reported reconciliation mismatch"],"URGENT_MANUAL_RECONCILIATION"
    elif rule=="AUTH_ANOMALY":
        score,reasons,action=70,["Repeated authentication failures followed by success"],"REVIEW_AUTHENTICATION"
    elif rule=="CROSS_INSTITUTION":
        score,reasons,action=35,["Shared synthetic beneficiary alone is ambiguous"],"REVIEW_CONTEXT"
        subject=alert["subject"]
        linked=[e for e in events if e["id"] in alert["event_ids"]]
        if any(e["subject"]!=subject for e in linked):
            raise ValueError("Inconsistent evidence")
    else:
        raise ValueError("Unsupported rule")
    return {"alert":alert["id"],"score":score,"reasons":reasons,"recommendation":action,
            "policy_version":"LAB-1","action_executed":False,"decision":"HUMAN_REVIEW_REQUIRED"}
