"""Run a complete offline demonstration with durable state and authenticated evidence."""
import json
import secrets
import tempfile
from pathlib import Path
from lightshield.core import scenario,INSTITUTIONS
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.export import package,verify_package
from lightshield.demo import render
from lightshield.evaluate import evaluate

def run():
    keys={source:secrets.token_bytes(32) for source in INSTITUTIONS}
    export_key=secrets.token_bytes(32)
    with tempfile.TemporaryDirectory(prefix="lightshield-") as td:
        store=LabStore(Path(td)/"events.sqlite","LAB-NATIONAL",keys)
        try:
            for event in scenario():
                assert store.ingest(sign_for_tenant(event,"LAB-NATIONAL",keys[event.institution]))=="ACCEPTED"
            assert store.ingest(sign_for_tenant(scenario()[0],"LAB-NATIONAL",keys[scenario()[0].institution]))=="DUPLICATE"
            cases=Cases(store)
            analyst=Actor("LAB-USER-ANALYST","ANALYST")
            supervisor=Actor("LAB-USER-SUPERVISOR","SUPERVISOR")
            auditor=Actor("LAB-USER-AUDITOR","AUDITOR")
            for alert in store.report()["alerts"]:
                cid=cases.open(analyst,alert["id"])
                cases.review(supervisor,cid)
            bundle=package(store,auditor,export_key)
            head=bundle["body"]["audit_head"]
            verified=verify_package(bundle,export_key,"LAB-NATIONAL",head)
            if not verified: raise RuntimeError("Evidence verification failed")
            summary={"mode":"SYNTHETIC_ONLY","events":len(store.events()),"cases":cases.list(auditor),
                     "audit_records":len(store.audit()),"export_verified_in_process":verified,"audit_head":head,
                     "limitation":"Ephemeral demonstration keys; export verification only in this process. No independent anchor."}
            output=Path("build");output.mkdir(exist_ok=True)
            (output/"index.html").write_text(render(store.report()),encoding="utf-8")
            (output/"lab-summary.json").write_text(json.dumps(summary,indent=2),encoding="utf-8")
            (output/"evaluation.json").write_text(json.dumps(evaluate(),indent=2),encoding="utf-8")
            print(json.dumps(summary,indent=2))
        finally: store.close()

if __name__=="__main__": run()
