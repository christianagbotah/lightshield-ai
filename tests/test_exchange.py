import tempfile,unittest
from pathlib import Path
from datetime import datetime,timezone
from dataclasses import replace
from copy import deepcopy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.core import scenario,canonical
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.custody import Custody
from lightshield.vault import Vault
from lightshield.exchange import Exchange,verify_release
from lightshield.identity import Identity,otp
from lightshield.portal import Portal

class ExchangeTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
        self.store=LabStore(Path(tmp.name)/"lab.sqlite","LAB-A",self.keys)
        self.addCleanup(self.store.close)
        self.vault=Vault(b"v"*32);self.custody=Custody(self.store,self.vault)
        self.signer=Ed25519PrivateKey.generate()
        self.analyst=Actor("LAB-USER-A","ANALYST");self.supervisor=Actor("LAB-USER-S","SUPERVISOR")
        self.recipient="LAB-RECIPIENT-ONE";self.source="DEMO-BANK-B";self.day="2026-12-01"
        self.clock=lambda:datetime(2026,12,2,tzinfo=timezone.utc)
        self.exchange=Exchange(self.store,self.custody,self.recipient,self.signer,clock=self.clock)
    def seed(self,count,review=True):
        base=scenario()[7]
        cases=Cases(self.store)
        for i in range(count):
            event=replace(base,id=f"DEMO-LEDGER-{i}",subject=f"SYN-LEDGER-{i}")
            self.store.ingest(sign_for_tenant(event,"LAB-A",self.keys[event.institution]))
        for alert in self.store.report()["alerts"]:
            cid=cases.open(self.analyst,alert["id"]);self.custody.capture(self.analyst,cid)
            if review:cases.review(self.supervisor,cid)
    def propose(self):return self.exchange.propose(self.analyst,self.source,self.day)
    def approve(self,h):return self.exchange.approve(self.supervisor,self.source,self.day,h)
    def verify(self,b,recipient=None):
        return verify_release(b,self.signer.public_key(),"LAB-A",recipient or self.recipient,self.source,self.day)
    def test_minimized_signed_release(self):
        self.seed(3);h=self.propose();b=self.approve(h)
        self.assertEqual(b["body"]["counts"],{"AUTH_ANOMALY":None,"CROSS_INSTITUTION":None,"LEDGER_INTEGRITY":3})
        self.assertNotIn(b"SYN-LEDGER",canonical(b));self.assertNotIn(b"DEMO-LEDGER",canonical(b))
        self.assertNotIn(b"amount_minor",canonical(b));self.assertTrue(self.verify(b))
        self.assertEqual(self.approve(h),b)
    def test_suppression_and_unreviewed(self):
        self.seed(2);b=self.approve(self.propose())
        self.assertTrue(all(x is None for x in b["body"]["counts"].values()))
    def test_unreviewed_excluded(self):
        self.seed(3,review=False);b=self.approve(self.propose())
        self.assertIsNone(b["body"]["counts"]["LEDGER_INTEGRITY"])
    def test_immutable_scope(self):
        self.seed(2);h=self.propose()
        other=Exchange(self.store,self.custody,"LAB-RECIPIENT-TWO",self.signer,clock=self.clock)
        with self.assertRaises(PermissionError):other.propose(self.analyst,self.source,self.day)
        self.assertEqual(self.propose(),h)
        with self.assertRaises(ValueError):self.exchange.propose(self.analyst,self.source,"2026-12-02")
    def test_review_binding(self):
        self.seed(3);h=self.propose()
        with self.assertRaises(PermissionError):self.exchange.approve(Actor(self.analyst.id,"SUPERVISOR"),self.source,self.day,h)
        with self.assertRaises(PermissionError):self.exchange.approve(self.analyst,self.source,self.day,h)
        with self.assertRaises(ValueError):self.approve("0"*64)
        b=self.approve(h);bad=deepcopy(b);bad["body"]["counts"]["LEDGER_INTEGRITY"]=4
        self.assertFalse(self.verify(bad));self.assertFalse(self.verify(b,"LAB-RECIPIENT-TWO"))
    def test_auth_facade(self):
        self.seed(3)
        now=1800000000;identity=Identity(self.store,lambda:now,vault=self.vault)
        pw="synthetic password only"
        def login(user,role):
            key=identity.provision(user,role,pw)
            return identity.login(user,pw,otp(key,now//30))
        a=login(self.analyst.id,"ANALYST");s=login(self.supervisor.id,"SUPERVISOR")
        portal=Portal(identity,custody=self.custody,exchange=self.exchange)
        with self.assertRaises(PermissionError):portal.propose_exchange(s,self.source,self.day)
        h=portal.propose_exchange(a,self.source,self.day)
        with self.assertRaises(PermissionError):portal.approve_exchange(a,self.source,self.day,h)
        self.assertTrue(self.verify(portal.approve_exchange(s,self.source,self.day,h)))

    def test_review_and_audit_commitment(self):
        self.seed(3);h=self.propose()
        review=self.exchange.review_proposal(self.supervisor,self.source,self.day)
        self.assertEqual(review["digest"],h)
        self.assertEqual(review["body"]["counts"]["LEDGER_INTEGRITY"],3)
        altered=deepcopy(review["body"]);altered["counts"]["LEDGER_INTEGRITY"]=4
        self.store.db.execute("UPDATE exchange_release SET body=?",(canonical(altered).decode(),))
        with self.assertRaises(PermissionError):
            self.exchange.review_proposal(self.supervisor,self.source,self.day)

    def test_tenant_separation(self):
        self.seed(3);h=self.propose()
        other=LabStore(self.store.db.execute("PRAGMA database_list").fetchone()[2],"LAB-B",self.keys)
        self.addCleanup(other.close)
        ex=Exchange(other,Custody(other,self.vault),self.recipient,self.signer,clock=self.clock)
        with self.assertRaises(PermissionError):ex.approve(self.supervisor,self.source,self.day,h)
        b=self.approve(h)
        self.assertFalse(verify_release(b,self.signer.public_key(),"LAB-B",self.recipient,self.source,self.day))
