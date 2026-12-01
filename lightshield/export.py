"""Lab evidence package with HMAC integrity; not a legal custody certification."""
import hmac
from lightshield.core import digest,verify_chain
from lightshield.envelope import signature
from lightshield.store import verify_audit
from lightshield.cases import require,Cases

def package(store,actor,key):
    require(actor,{"AUDITOR"})
    with store.transaction():
        store._audit("EVIDENCE_EXPORT",{"actor":actor.id})
        audit=store.audit()
        report=store.report()
        body={"version":1,"mode":"SYNTHETIC_ONLY","tenant":store.tenant,
              "report":report,"audit":audit,"audit_head":audit[-1]["hash"],"cases":Cases(store).list(actor)}
        return {"body":body,"signature":signature(body,key)}

def verify_package(bundle,key,expected_tenant,expected_audit_head):
    try:
        body=bundle["body"]
        if not hmac.compare_digest(bundle["signature"],signature(body,key)): return False
        if body["version"]!=1 or body["mode"]!="SYNTHETIC_ONLY" or body["tenant"]!=expected_tenant or body["audit_head"]!=expected_audit_head: return False
        return verify_audit(body["audit"],expected_tenant,expected_audit_head) and verify_chain(body["report"]["evidence"],body["report"]["head"])
    except (ValueError,TypeError,KeyError,AttributeError):
        return False
