"""Offline synthetic institution connector; no sockets or live integrations."""
import re
from dataclasses import dataclass,asdict
from types import MappingProxyType
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from lightshield.core import Event,INSTITUTIONS,canonical,validate

DOMAIN=b"LightShield/synthetic/institution/v3\x00"
TENANT=re.compile(r"LAB-[A-Z0-9-]{1,40}")
KEY_ID=re.compile(r"LAB-KEY-[A-Z0-9-]{1,40}")
MAX_AGE=300
FUTURE_SKEW=30

@dataclass(frozen=True)
class ConnectorKey:
    tenant:str
    source:str
    key_id:str
    public_key:bytes
    valid_from:int
    valid_until:int
    enabled:bool=True
    def __post_init__(self):
        if (not isinstance(self.tenant,str) or not TENANT.fullmatch(self.tenant)
            or self.source not in INSTITUTIONS or not isinstance(self.key_id,str)
            or not KEY_ID.fullmatch(self.key_id) or type(self.public_key) is not bytes
            or len(self.public_key)!=32 or type(self.valid_from) is not int
            or type(self.valid_until) is not int or not 0<=self.valid_from<self.valid_until<=2**63-1
            or type(self.enabled) is not bool):
            raise ValueError("Invalid synthetic connector key")
        Ed25519PublicKey.from_public_bytes(self.public_key)

class ConnectorRegistry:
    """Trusted, immutable configuration; never provision from incoming messages."""
    def __init__(self,records=()):
        records=tuple(records)
        if len(records)>64 or any(not isinstance(r,ConnectorKey) for r in records):
            raise ValueError("Invalid registry")
        keys={(r.tenant,r.source,r.key_id):r for r in records}
        if len(keys)!=len(records) or len({r.public_key for r in records})!=len(records):
            raise ValueError("Duplicate connector identity or reused key material")
        self._keys=MappingProxyType(keys)
    def get(self,tenant,source,key_id):
        return self._keys.get((tenant,source,key_id))
    def requires_asymmetric(self,tenant,source):
        return any(t==tenant and s==source for t,s,_ in self._keys)

def bounded_shape(envelope):
    if type(envelope) is not dict or len(envelope)!=4 or set(envelope)!={"version","tenant","inner","signature"}:return False
    inner=envelope["inner"]
    if type(inner) is not dict or len(inner)!=5 or set(inner)!={"version","source","event","key_id","issued_at"}:return False
    event=inner["event"]
    if type(event) is not dict or len(event)!=6 or set(event)!={"id","institution","timestamp","kind","subject","amount_minor"}:return False
    values=(envelope["tenant"],envelope["signature"],inner["source"],inner["key_id"],event["id"],event["institution"],event["timestamp"],event["kind"],event["subject"])
    return (all(type(v) is str and len(v)<=256 for v in values)
            and type(envelope["version"]) is int and envelope["version"]==3
            and type(inner["version"]) is int and inner["version"]==3
            and type(inner["issued_at"]) is int and 0<=inner["issued_at"]<=2**63-1
            and type(event["amount_minor"]) is int and 0<=event["amount_minor"]<=2**63-1)

def sign_connector(event,tenant,key_id,private_key,issued_at):
    validate(event)
    if not isinstance(private_key,Ed25519PrivateKey):raise ValueError("Ed25519 signer required")
    if not isinstance(tenant,str) or not TENANT.fullmatch(tenant) or not isinstance(key_id,str) or not KEY_ID.fullmatch(key_id):
        raise ValueError("Invalid synthetic connector identity")
    payload={"version":3,"tenant":tenant,"inner":{"version":3,"source":event.institution,"event":asdict(event),"key_id":key_id,"issued_at":issued_at}}
    if not bounded_shape({**payload,"signature":"0"*128}):raise ValueError("Invalid connector payload")
    return {**payload,"signature":private_key.sign(DOMAIN+canonical(payload)).hex()}

def verify_connector(envelope,tenant,registry,*,now=None):
    """now=None verifies historical signatures, not current intake eligibility."""
    if not bounded_shape(envelope) or not isinstance(registry,ConnectorRegistry):raise ValueError("Invalid connector shape or trust")
    inner=envelope["inner"];source=inner["source"];issued=inner["issued_at"]
    if envelope["tenant"]!=tenant or inner["event"]["institution"]!=source:raise ValueError("Connector binding mismatch")
    record=registry.get(tenant,source,inner["key_id"])
    if record is None or not record.valid_from<=issued<record.valid_until:raise ValueError("Untrusted connector key or issuance interval")
    if now is not None and (type(now) is not int or not record.enabled or not record.valid_from<=now<record.valid_until or not now-MAX_AGE<=issued<=now+FUTURE_SKEW):
        raise ValueError("Connector inactive or message outside freshness window")
    tag=envelope["signature"]
    if not re.fullmatch(r"[0-9a-f]{128}",tag):raise ValueError("Malformed connector signature")
    payload={k:envelope[k] for k in ("version","tenant","inner")}
    try:Ed25519PublicKey.from_public_bytes(record.public_key).verify(bytes.fromhex(tag),DOMAIN+canonical(payload))
    except InvalidSignature as exc:raise ValueError("Invalid connector signature") from exc
    event=Event(**inner["event"]);validate(event)
    return event

def verify_source(envelope,tenant,hmac_keys,registry,*,now=None):
    from lightshield.envelope import verify_for_tenant
    if isinstance(envelope,dict) and envelope.get("version")==3:
        return verify_connector(envelope,tenant,registry,now=now)
    event=verify_for_tenant(envelope,tenant,hmac_keys)
    if now is not None and registry.requires_asymmetric(tenant,event.institution):
        raise ValueError("Asymmetric source cannot downgrade to HMAC")
    return event
