import tempfile,unittest
from pathlib import Path
from lightshield.core import scenario
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.custody import Custody
from lightshield.vault import Vault
from lightshield.identity import Identity,otp
from lightshield.portal import Portal
from lightshield.incident import IncidentResponse

class IncidentTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.path=Path(td.name)/"lab.sqlite"
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
        self.store=LabStore(self.path,"LAB-A",self.keys);self.addCleanup(self.store.close)
        self.vault=Vault(b"v"*32);self.custody=Custody(self.store,self.vault)
        self.incident=IncidentResponse(self.store,self.custody)
        self.a=Actor("LAB-USER-A","ANALYST");self.s=Actor("LAB-USER-S","SUPERVISOR")
        self.u=Actor("LAB-USER-U","AUDITOR")
        for e in scenario():self.store.ingest(sign_for_tenant(e,"LAB-A",self.keys[e.institution]))
        self.cases=Cases(self.store);self.cid=self.cases.open(self.a,self.store.report()["alerts"][0]["id"])
        self.custody.capture(self.a,self.cid)
    def ready(self):
        self.cases.review(self.s,self.cid)
        return self.incident.propose(self.a,self.cid)["digest"]
    def test_lifecycle_and_persistence(self):
        h=self.ready()
        self.assertEqual(self.incident.decide(self.s,self.cid,h,True)["state"],"APPROVED")
        self.assertEqual(self.incident.exercise(self.a,self.cid,h,"EXERCISE_PASSED")["state"],"EXERCISED")
        self.assertEqual(self.incident.close(self.s,self.cid,h)["state"],"CLOSED")
        with self.assertRaises(ValueError):self.incident.close(self.s,self.cid,h)
        other=LabStore(self.path,"LAB-A",self.keys);self.addCleanup(other.close)
        self.assertEqual(IncidentResponse(other,Custody(other,self.vault)).status(self.u,self.cid)["state"],"CLOSED")
    def test_review_required(self):
        with self.assertRaises(PermissionError):self.incident.propose(self.a,self.cid)
    def test_exact_approval_and_role(self):
        h=self.ready()
        with self.assertRaises(PermissionError):self.incident.decide(self.a,self.cid,h,True)
        with self.assertRaises(PermissionError):self.incident.decide(Actor("LAB-USER-X","SUPERVISOR"),self.cid,h,True)
        with self.assertRaises(ValueError):self.incident.decide(self.s,self.cid,"0"*64,True)
        with self.assertRaises(ValueError):self.incident.exercise(self.a,self.cid,h,"EXERCISE_PASSED")
        self.assertEqual(self.incident.status(self.u,self.cid)["state"],"PROPOSED")
    def test_rejection_terminal(self):
        h=self.ready();self.incident.decide(self.s,self.cid,h,False)
        with self.assertRaises(ValueError):self.incident.decide(self.s,self.cid,h,True)
        with self.assertRaises(ValueError):self.incident.propose(self.a,self.cid)
    def test_remediation_blocks_close(self):
        h=self.ready();self.incident.decide(self.s,self.cid,h,True)
        self.incident.exercise(self.a,self.cid,h,"EXERCISE_NEEDS_REMEDIATION")
        with self.assertRaises(ValueError):self.incident.close(self.s,self.cid,h)
    def test_audit_tamper_denied(self):
        h=self.ready()
        self.store.db.execute("UPDATE audit SET hash=? WHERE tenant=? AND seq=(SELECT MAX(seq) FROM audit WHERE tenant=?)",("0"*64,"LAB-A","LAB-A"))
        with self.assertRaises(PermissionError):self.incident.decide(self.s,self.cid,h,True)
    def test_cross_tenant_denied(self):
        h=self.ready();other=LabStore(self.path,"LAB-B",self.keys);self.addCleanup(other.close)
        ex=IncidentResponse(other,Custody(other,self.vault))
        with self.assertRaises(PermissionError):ex.decide(self.s,self.cid,h,True)
    def test_authenticated_facade(self):
        self.cases.review(self.s,self.cid)
        now=1800000000;identity=Identity(self.store,lambda:now,vault=self.vault)
        pw="synthetic password only"
        def login(actor):
            key=identity.provision(actor.id,actor.role,pw)
            return identity.login(actor.id,pw,otp(key,now//30))
        a=login(self.a);s=login(self.s);u=login(self.u)
        portal=Portal(identity,custody=self.custody,incident=self.incident)
        h=portal.propose_incident(a,self.cid)["digest"]
        with self.assertRaises(PermissionError):portal.decide_incident(u,self.cid,h,True)
        self.assertEqual(portal.decide_incident(s,self.cid,h,True)["state"],"APPROVED")
        identity.logout(a)
        with self.assertRaises(PermissionError):portal.exercise_incident(a,self.cid,h,"EXERCISE_PASSED")

    def test_case_projection_tamper(self):
        self.ready()
        self.store.db.execute("UPDATE cases SET reviewed_by=? WHERE tenant=? AND id=?",("LAB-USER-X","LAB-A",self.cid))
        with self.assertRaises(PermissionError):self.incident.status(self.u,self.cid)

    def test_audit_capacity_rollback(self):
        from lightshield.store import CapacityError
        h=self.ready()
        self.store.max_audit=self.store.audit()[-1]["body"]["seq"]
        with self.assertRaises(CapacityError):self.incident.decide(self.s,self.cid,h,True)
        self.assertEqual(self.incident.status(self.u,self.cid)["state"],"PROPOSED")
