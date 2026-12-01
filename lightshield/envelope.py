"""Lab-only signed event envelopes; demonstration HMAC keys, never production keys."""
import hmac
import hashlib
import re
from dataclasses import asdict
from lightshield.core import Event, canonical, validate, INSTITUTIONS

FIELDS = {"version", "source", "event", "signature"}
EVENT_FIELDS = {"id", "institution", "timestamp", "kind", "subject", "amount_minor"}

def signature(payload, key):
    if not isinstance(key, bytes) or len(key) < 32:
        raise ValueError("Lab key must be at least 32 bytes")
    return hmac.new(key, canonical(payload), hashlib.sha256).hexdigest()

def sign(event, key):
    validate(event)
    payload = {"version": 1, "source": event.institution, "event": asdict(event)}
    return {**payload, "signature": signature(payload, key)}

def verify(envelope, keys):
    if not isinstance(envelope, dict) or set(envelope) != FIELDS or type(envelope["version"]) is not int or envelope["version"] != 1:
        raise ValueError("Invalid envelope version or shape")
    source, data, tag = envelope["source"], envelope["event"], envelope["signature"]
    if not isinstance(source, str) or source not in INSTITUTIONS or source not in keys:
        raise ValueError("Unapproved source")
    if not isinstance(data, dict) or set(data) != EVENT_FIELDS or data["institution"] != source:
        raise ValueError("Invalid source binding")
    if not isinstance(tag, str) or not re.fullmatch("[0-9a-f]{64}", tag):
        raise ValueError("Malformed signature")
    payload = {k: envelope[k] for k in ("version", "source", "event")}
    if not hmac.compare_digest(tag, signature(payload, keys[source])):
        raise ValueError("Invalid signature")
    event = Event(**data)
    validate(event)
    return event

class LabIngest:
    """In-memory source verification and deduplication; not durable or distributed."""
    def __init__(self, keys):
        self._keys = dict(keys)
        self._seen = {}
        if not set(self._keys) <= INSTITUTIONS or len(set(self._keys.values())) != len(self._keys):
            raise ValueError("Distinct approved source keys required")

    def accept(self, envelope):
        event = verify(envelope, self._keys)
        if event.id in self._seen:
            if self._seen[event.id] != event:
                raise ValueError("Conflicting event identifier")
            return None
        self._seen[event.id] = event
        return event

def sign_for_tenant(event, tenant, key):
    """Bind the existing institution envelope to an explicit synthetic tenant."""
    if not isinstance(tenant,str) or not re.fullmatch(r"LAB-[A-Z0-9-]{1,40}",tenant):
        raise ValueError("Invalid tenant")
    payload={"version":2,"tenant":tenant,"inner":sign(event,key)}
    return {**payload,"signature":signature(payload,key)}

def verify_for_tenant(envelope,tenant,keys):
    if not isinstance(envelope,dict) or set(envelope)!={"version","tenant","inner","signature"} or type(envelope["version"]) is not int or envelope["version"]!=2:
        raise ValueError("Tenant-bound envelope required")
    if envelope["tenant"]!=tenant:
        raise ValueError("Tenant mismatch")
    inner=envelope["inner"]
    event=verify(inner,keys)
    tag=envelope["signature"]
    if not isinstance(tag,str) or not re.fullmatch("[0-9a-f]{64}",tag):
        raise ValueError("Invalid tenant signature")
    payload={k:envelope[k] for k in ("version","tenant","inner")}
    if not hmac.compare_digest(tag,signature(payload,keys[event.institution])):
        raise ValueError("Invalid tenant signature")
    return event
