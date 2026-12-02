"""Audit-backed synthetic incident-response tabletop workflow. No execution adapters."""
import re
from lightshield.cases import require
from lightshield.core import digest
from lightshield.store import verify_audit

PLAYBOOKS={
    "AUTH_ANOMALY":("REVIEW_AUTH_EVIDENCE","SIMULATE_SESSION_CONTAINMENT","DOCUMENT_RECOVERY"),
    "CROSS_INSTITUTION":("REVIEW_LINKED_EVIDENCE","SIMULATE_INSTITUTION_NOTIFICATION","DOCUMENT_RECOVERY"),
    "LEDGER_INTEGRITY":("REVIEW_RECONCILIATION_EVIDENCE","SIMULATE_RECONCILIATION","DOCUMENT_RECOVERY"),
}
OUTCOMES={"EXERCISE_PASSED","EXERCISE_NEEDS_REMEDIATION"}
ACTIONS={"INCIDENT_PROPOSE","INCIDENT_APPROVE","INCIDENT_REJECT","INCIDENT_EXERCISE","INCIDENT_CLOSE"}

class IncidentResponse:
    def __init__(self,store,custody):
        if custody.store is not store:raise ValueError("Custody mismatch")
        self.store,self.custody=store,custody

    def _records(self):
        s=self.store;rows=s.audit()
        if not verify_audit(rows,s.tenant,rows[-1]["hash"] if rows else "0"*64):
            raise PermissionError("Audit integrity failed")
        return rows

    def _case(self,actor,case_id,records):
        if not isinstance(case_id,str) or not re.fullmatch(r"[0-9a-f]{24}",case_id):
            raise ValueError("Case identifier required")
        s=self.store
        row=s.db.execute("SELECT state,opened_by,reviewed_by FROM cases WHERE tenant=? AND id=?",(s.tenant,case_id)).fetchone()
        if not row or row[0] not in ("REVIEWED","CLOSED") or not row[2] or row[1]==row[2]:
            raise PermissionError("Independently reviewed case required")
        # The reviewed case projection must agree with the original audit lifecycle.
        state=None;owner=None;reviewer=None
        for record in records:
            b=record["body"];d=b["detail"]
            if d.get("case")!=case_id:continue
            if b["action"]=="CASE_OPEN":
                if state is not None:raise PermissionError("Duplicate case opening")
                state="OPEN";owner=d.get("actor")
            elif b["action"]=="CASE_REVIEW":
                if state!="OPEN" or d.get("actor")==owner:raise PermissionError("Invalid case review")
                state="REVIEWED";reviewer=d.get("actor")
            elif b["action"]=="CASE_CLOSE":
                if state!="REVIEWED" or d.get("actor")!=reviewer:raise PermissionError("Invalid case closure")
                state="CLOSED"
        if (state,owner,reviewer)!=tuple(row):raise PermissionError("Case lifecycle audit mismatch")
        snapshot=self.custody.read(actor,case_id)
        if snapshot["body"]["captured_by"]!=row[1]:raise PermissionError("Snapshot owner mismatch")
        rule=snapshot["body"]["alert"]["rule"]
        if rule not in PLAYBOOKS:raise ValueError("Unknown playbook")
        return row,snapshot,rule

    def _plan(self,actor,case_id,records):
        row,snapshot,rule=self._case(actor,case_id,records)
        return {"version":1,"mode":"SYNTHETIC_TABLETOP_ONLY","tenant":self.store.tenant,"case":case_id,
                "snapshot_digest":snapshot["digest"],"rule":rule,"steps":list(PLAYBOOKS[rule]),
                "analyst":row[1],"supervisor":row[2]}

    def _state(self,actor,case_id,records):
        plan=self._plan(actor,case_id,records);key=digest(plan)
        result={"plan":plan,"digest":key,"state":"NOT_PROPOSED","outcome":None}
        for record in records:
            body=record["body"];action=body["action"];d=body["detail"]
            if action not in ACTIONS or d.get("case")!=case_id:continue
            if d.get("digest")!=key:raise PermissionError("Incident plan binding failed")
            state=result["state"]
            if action=="INCIDENT_PROPOSE" and state=="NOT_PROPOSED" and d.get("actor")==plan["analyst"]:
                result["state"]="PROPOSED"
            elif action in ("INCIDENT_APPROVE","INCIDENT_REJECT") and state=="PROPOSED" and d.get("actor")==plan["supervisor"]:
                result["state"]="APPROVED" if action=="INCIDENT_APPROVE" else "REJECTED"
            elif action=="INCIDENT_EXERCISE" and state=="APPROVED" and d.get("actor")==plan["analyst"] and d.get("outcome") in OUTCOMES:
                result["state"]="EXERCISED";result["outcome"]=d["outcome"]
            elif action=="INCIDENT_CLOSE" and state=="EXERCISED" and result["outcome"]=="EXERCISE_PASSED" and d.get("actor")==plan["supervisor"]:
                result["state"]="CLOSED"
            else:raise PermissionError("Invalid incident audit transition")
        return result

    def status(self,actor,case_id):
        require(actor,{"ANALYST","SUPERVISOR","AUDITOR"})
        with self.store.transaction():
            result=self._state(actor,case_id,self._records())
            if actor.role!="AUDITOR" and actor.id!=result["plan"]["analyst" if actor.role=="ANALYST" else "supervisor"]:
                raise PermissionError("Assigned operator required")
            return result

    def _advance(self,actor,case_id,expected_digest,action,*,outcome=None):
        roles={"INCIDENT_PROPOSE":"ANALYST","INCIDENT_APPROVE":"SUPERVISOR","INCIDENT_REJECT":"SUPERVISOR","INCIDENT_EXERCISE":"ANALYST","INCIDENT_CLOSE":"SUPERVISOR"}
        require(actor,{roles[action]})
        s=self.store
        with s.transaction():
            current=self.status(actor,case_id)
            if action!="INCIDENT_PROPOSE" and expected_digest!=current["digest"]:raise ValueError("Exact reviewed plan digest required")
            expected={"INCIDENT_PROPOSE":"NOT_PROPOSED","INCIDENT_APPROVE":"PROPOSED","INCIDENT_REJECT":"PROPOSED","INCIDENT_EXERCISE":"APPROVED","INCIDENT_CLOSE":"EXERCISED"}[action]
            if current["state"]!=expected:raise ValueError("Invalid incident transition")
            if action=="INCIDENT_CLOSE" and current["outcome"]!="EXERCISE_PASSED":raise ValueError("Remediation remains outstanding")
            detail={"case":case_id,"digest":current["digest"],"actor":actor.id}
            if action=="INCIDENT_EXERCISE":
                if outcome not in OUTCOMES:raise ValueError("Synthetic exercise outcome required")
                detail["outcome"]=outcome
            s._audit(action,detail)
            return self.status(actor,case_id)

    def propose(self,actor,case_id):
        return self._advance(actor,case_id,None,"INCIDENT_PROPOSE")

    def decide(self,actor,case_id,expected_digest,approve):
        if type(approve) is not bool:raise ValueError("Explicit approval decision required")
        return self._advance(actor,case_id,expected_digest,"INCIDENT_APPROVE" if approve else "INCIDENT_REJECT")

    def exercise(self,actor,case_id,expected_digest,outcome):
        return self._advance(actor,case_id,expected_digest,"INCIDENT_EXERCISE",outcome=outcome)

    def close(self,actor,case_id,expected_digest):
        return self._advance(actor,case_id,expected_digest,"INCIDENT_CLOSE")
