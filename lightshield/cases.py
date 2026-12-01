"""Trusted local caller case workflow; no remote user authentication."""
from dataclasses import dataclass
import re
from lightshield.core import digest

@dataclass(frozen=True)
class Actor:
    id: str
    role: str

def require(actor, roles):
    if not isinstance(actor, Actor) or not re.fullmatch(r"LAB-USER-[A-Z0-9-]{1,40}",actor.id) or actor.role not in roles:
        raise PermissionError("Role not permitted")

class Cases:
    def __init__(self, store):
        self.store=store

    def open(self, actor, alert_id):
        require(actor,{"ANALYST"})
        with self.store.transaction():
            alerts={a["id"]:a for a in self.store.report()["alerts"]}
            if alert_id not in alerts:
                raise ValueError("Unknown alert in this tenant")
            case_id=digest([self.store.tenant,alert_id])[:24]
            row=self.store.db.execute("SELECT id FROM cases WHERE tenant=? AND id=?",(self.store.tenant,case_id)).fetchone()
            if row: return case_id
            self.store.db.execute("INSERT INTO cases VALUES(?,?,?,?,?,NULL)",(self.store.tenant,case_id,alert_id,"OPEN",actor.id))
            self.store._audit("CASE_OPEN",{"case":case_id,"alert":alert_id,"actor":actor.id})
            return case_id

    def review(self, actor, case_id):
        require(actor,{"SUPERVISOR"})
        with self.store.transaction():
            row=self.store.db.execute("SELECT state,opened_by FROM cases WHERE tenant=? AND id=?",(self.store.tenant,case_id)).fetchone()
            if not row: raise ValueError("Unknown case")
            if row[0]!="OPEN" or row[1]==actor.id:
                raise PermissionError("Independent review required")
            self.store.db.execute("UPDATE cases SET state='REVIEWED',reviewed_by=? WHERE tenant=? AND id=?",(actor.id,self.store.tenant,case_id))
            self.store._audit("CASE_REVIEW",{"case":case_id,"actor":actor.id})

    def close(self,actor,case_id):
        require(actor,{"SUPERVISOR"})
        with self.store.transaction():
            row=self.store.db.execute("SELECT state,opened_by,reviewed_by FROM cases WHERE tenant=? AND id=?",(self.store.tenant,case_id)).fetchone()
            if not row: raise ValueError("Unknown case")
            if row[0]!="REVIEWED" or row[1]==actor.id or row[2]!=actor.id:
                raise PermissionError("Reviewed case and assigned supervisor required")
            self.store.db.execute("UPDATE cases SET state='CLOSED' WHERE tenant=? AND id=?",(self.store.tenant,case_id))
            self.store._audit("CASE_CLOSE",{"case":case_id,"actor":actor.id})

    def list(self,actor):
        require(actor,{"ANALYST","SUPERVISOR","AUDITOR"})
        return [{"id":i,"alert":a,"state":s,"opened_by":o,"reviewed_by":r} for i,a,s,o,r in self.store.db.execute("SELECT id,alert,state,opened_by,reviewed_by FROM cases WHERE tenant=? ORDER BY id",(self.store.tenant,))]
