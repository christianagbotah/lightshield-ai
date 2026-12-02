import tempfile,unittest
from pathlib import Path
from lightshield.core import scenario
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.identity import Identity,otp,TTL
from lightshield.portal import Portal
from lightshield.vault import Vault
from lightshield.export import verify_package

class IdentityTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"auth.sqlite"
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"m"*32}
        self.store=LabStore(self.path,"LAB-A",self.keys)
        self.addCleanup(self.store.close)
        self.now=1800000000
        self.ident=Identity(self.store,lambda:self.now,vault=Vault(b"v"*32))
        self.portal=Portal(self.ident,export_key=b"x"*32)
        self.pw="synthetic test password"
        self.user="LAB-USER-A"
        self.key=self.ident.provision(self.user,"ANALYST",self.pw)
    def login(self):
        return self.ident.login(self.user,self.pw,otp(self.key,self.now//30))
    def test_mfa_required(self):
        with self.assertRaises(PermissionError): self.ident.login(self.user,self.pw,"invalid")
        with self.assertRaises(PermissionError): self.ident.login(self.user,"wrong password",otp(self.key,self.now//30))
        token=self.login()
        with self.assertRaises(PermissionError): self.login()
        self.assertEqual(self.ident.actor(token,{"ANALYST"}).id,self.user)
    def test_otp_known_vector(self):
        self.assertEqual(otp(b"12345678901234567890",1),"287082")
    def test_session_expiry(self):
        t=self.login();self.now+=TTL
        with self.assertRaises(PermissionError): self.portal.report(t)
    def test_revocation(self):
        t=self.login();self.ident.logout(t)
        with self.assertRaises(PermissionError): self.portal.report(t)
        self.now+=60;t=self.login();self.ident.disable(self.user)
        with self.assertRaises(PermissionError): self.portal.report(t)
    def test_lockout(self):
        for _ in range(5):
            with self.assertRaises(PermissionError): self.ident.login(self.user,self.pw,"invalid")
        with self.assertRaises(PermissionError): self.login()
        self.now+=301; self.login()
    def test_cross_tenant(self):
        t=self.login()
        other=LabStore(self.path,"LAB-B",self.keys)
        try:
            ident=Identity(other,lambda:self.now,vault=Vault(b"v"*32))
            with self.assertRaises(PermissionError): ident.actor(t,{"ANALYST"})
        finally: other.close()
    def test_role_and_workflow(self):
        for e in scenario(): self.store.ingest(sign_for_tenant(e,"LAB-A",self.keys[e.institution]))
        t=self.login()
        alert=self.portal.report(t)["alerts"][0]["id"]
        case=self.portal.open_case(t,alert)
        with self.assertRaises(PermissionError): self.portal.review_case(t,case)
        key=self.ident.provision("LAB-USER-S","SUPERVISOR",self.pw)
        s=self.ident.login("LAB-USER-S",self.pw,otp(key,self.now//30))
        self.portal.review_case(s,case)
        self.portal.close_case(s,case)
        with self.assertRaises(PermissionError): self.portal.export(s)
        key=self.ident.provision("LAB-USER-E","AUDITOR",self.pw)
        a=self.ident.login("LAB-USER-E",self.pw,otp(key,self.now//30))
        b=self.portal.export(a)
        self.assertTrue(verify_package(b,b"x"*32,"LAB-A",b["body"]["audit_head"]))
        self.assertEqual(self.portal.list_cases(a)[0]["state"],"CLOSED")
    def test_session_secret_not_stored(self):
        t=self.login()
        self.assertNotEqual(self.store.db.execute("SELECT token_hash FROM lab_sessions").fetchone()[0],t)
    def test_transaction_rollback(self):
        t=self.login()
        with self.assertRaises(ValueError): self.portal.open_case(t,"missing")
        self.assertFalse(self.store.db.in_transaction)
        self.assertEqual(self.portal.list_cases(t),[])
    def test_export_key_not_user_supplied(self):
        key=self.ident.provision("LAB-USER-E","AUDITOR",self.pw)
        t=self.ident.login("LAB-USER-E",self.pw,otp(key,self.now//30))
        with self.assertRaises(RuntimeError): Portal(self.ident).export(t)
        with self.assertRaises(TypeError): self.portal.export(t,b"z"*32)
