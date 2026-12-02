"""Run a complete offline demonstration with durable state and authenticated evidence."""
import json
import secrets
import tempfile
from pathlib import Path
from lightshield.core import scenario,INSTITUTIONS
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.identity import Identity,otp
from lightshield.vault import Vault
from lightshield.custody import Custody,sign_checkpoint,verify_checkpoint,public_bytes
from lightshield.connector import ConnectorKey,ConnectorRegistry,sign_connector
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.portal import Portal
import time
from lightshield.export import verify_package
from lightshield.export_v2 import verify_package_v2
from lightshield.demo import render
from lightshield.evaluate import evaluate

def run():
    keys={source:secrets.token_bytes(32) for source in INSTITUTIONS}
    export_key=secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(prefix="lightshield-") as td:
        institution_signer=Ed25519PrivateKey.generate()
        issued=int(time.time())
        connector_keys=ConnectorRegistry([ConnectorKey("LAB-NATIONAL","DEMO-BANK-A","LAB-KEY-A",
            public_bytes(institution_signer.public_key()),issued-60,issued+600)])
        store=LabStore(Path(td)/"events.sqlite","LAB-NATIONAL",keys,connector_keys=connector_keys)
        def envelope(event):
            if event.institution=="DEMO-BANK-A":
                return sign_connector(event,store.tenant,"LAB-KEY-A",institution_signer,issued)
            return sign_for_tenant(event,store.tenant,keys[event.institution])
        try:
            for event in scenario():
                assert store.ingest(envelope(event))=="ACCEPTED"
            assert store.ingest(envelope(scenario()[0]))=="DUPLICATE"
            vault=Vault(secrets.token_bytes(32))
            identity=Identity(store,vault=vault)
            custody=Custody(store,vault)
            portal=Portal(identity,export_key=export_key,custody=custody)
            def session(label,role):
                user="LAB-USER-"+label
                password=secrets.token_urlsafe(24)
                key=identity.provision(user,role,password)
                return identity.login(user,password,otp(key,int(time.time())//30))
            analyst=session("ANALYST","ANALYST")
            supervisor=session("SUPERVISOR","SUPERVISOR")
            auditor=session("AUDITOR","AUDITOR")
            investigations=[]
            for alert in portal.report(analyst)["alerts"]:
                cid=portal.open_case(analyst,alert["id"])
                portal.review_case(supervisor,cid)
                investigations.append(portal.investigation(analyst,alert["id"]))
            snapshots=[portal.snapshot(auditor,c["id"]) for c in portal.list_cases(auditor)]
            bundle=portal.export(auditor)
            head=bundle["body"]["audit_head"]
            verified=verify_package(bundle,export_key,"LAB-NATIONAL",head)
            signer=Ed25519PrivateKey.generate()
            checkpoint=sign_checkpoint(signer,store.tenant,store.audit())
            checkpoint_verified=verify_checkpoint(signer.public_key(),checkpoint,store.tenant,store.audit(),head)
            v2=portal.export_v2(auditor,signer)
            v2_head=store.audit()[-1]["hash"]
            v2_verified=verify_package_v2(v2,signer.public_key(),store.tenant,v2_head,source_keys=keys,connector_keys=connector_keys)
            if not verified or not checkpoint_verified or not v2_verified: raise RuntimeError("Evidence verification failed")
            summary={"mode":"SYNTHETIC_ONLY","events":len(store.events()),"cases":portal.list_cases(auditor),
                     "audit_records":len(store.audit()),"export_verified_in_process":verified,"v2_export_verified":v2_verified,"connector_signature_count":sum(e["version"]==3 for e in v2["payload"]["source_envelopes"]),"audit_head":v2_head,
                     "limitation":"Ephemeral demonstration keys; export verification only in this process. No independent anchor."}
            output=Path("build");output.mkdir(exist_ok=True)
            (output/"index.html").write_text(render(store.report()),encoding="utf-8")
            (output/"lab-summary.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
            (output/"evaluation.json").write_text(json.dumps(evaluate(),indent=2),encoding="utf-8")
            (output/"investigations.json").write_text(json.dumps(investigations,indent=2),encoding="utf-8")
            (output/"custody-summary.json").write_text(json.dumps({"mode":"SYNTHETIC_ONLY","snapshot_count":len(snapshots),"signature_verified_in_process":checkpoint_verified,"v2_export_verified":v2_verified,"snapshot_digests":[s["digest"] for s in snapshots],"limitation":"Ephemeral local signer; no independent external anchor."},indent=2),encoding="utf-8")
            print(json.dumps(summary,indent=2))
        finally: store.close()

if __name__=="__main__": run()
