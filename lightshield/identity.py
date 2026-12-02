"""Local synthetic identity lab. Trusted operator provisioning; no network server."""
import hashlib
import hmac
import re
import secrets
import struct
import time
from lightshield.cases import Actor

ROLES={"ANALYST","SUPERVISOR","AUDITOR"}
TTL=900
SCHEMA="""
CREATE TABLE IF NOT EXISTS lab_users(
 tenant TEXT NOT NULL, id TEXT NOT NULL, role TEXT NOT NULL,
 salt BLOB NOT NULL, password_hash BLOB NOT NULL, otp_key BLOB NOT NULL,
 last_step INTEGER NOT NULL DEFAULT -1, failures INTEGER NOT NULL DEFAULT 0,
 locked_until INTEGER NOT NULL DEFAULT 0, enabled INTEGER NOT NULL DEFAULT 1,
 PRIMARY KEY(tenant,id));
CREATE TABLE IF NOT EXISTS lab_sessions(
 tenant TEXT NOT NULL, token_hash TEXT NOT NULL, user_id TEXT NOT NULL,
 expires INTEGER NOT NULL, PRIMARY KEY(tenant,token_hash),
 FOREIGN KEY(tenant,user_id) REFERENCES lab_users(tenant,id));
"""

def _hash_password(password,salt):
    if not isinstance(password,str) or not 12<=len(password)<=128:
        raise ValueError("Password must be 12–128 characters")
    return hashlib.scrypt(password.encode(),salt=salt,n=16384,r=8,p=1,dklen=32)

def otp(key,step):
    mac=hmac.new(key,struct.pack(">Q",step),hashlib.sha1).digest()
    offset=mac[-1]&15
    return f"{(int.from_bytes(mac[offset:offset+4],'big')&0x7fffffff)%1000000:06d}"

def token_hash(token):
    if not isinstance(token,str) or not re.fullmatch(r"[A-Za-z0-9_-]{43}",token):
        raise PermissionError("Invalid session")
    return hashlib.sha256(token.encode()).hexdigest()

class Identity:
    def __init__(self,store,clock=time.time,*,vault):
        self.store=store
        self.clock=clock
        self.vault=vault
        store.db.executescript(SCHEMA)

    def provision(self,user_id,role,password):
        """Only called by trusted lab operator; returns TOTP enrollment key once."""
        if not isinstance(user_id,str) or not re.fullmatch(r"LAB-USER-[A-Z0-9-]{1,40}",user_id) or role not in ROLES:
            raise ValueError("Invalid identity")
        salt=secrets.token_bytes(16)
        ph=_hash_password(password,salt)
        key=secrets.token_bytes(20)
        with self.store.transaction():
            self.store.db.execute("INSERT INTO lab_users(tenant,id,role,salt,password_hash,otp_key) VALUES(?,?,?,?,?,?)",(self.store.tenant,user_id,role,salt,ph,self.vault.seal(key,self.store.tenant,"otp",user_id)))
            self.store._audit("USER_PROVISION",{"actor":user_id,"role":role})
        return key

    def login(self,user_id,password,code):
        now=int(self.clock()); token=None
        with self.store.transaction():
            row=self.store.db.execute("SELECT salt,password_hash,otp_key,last_step,failures,locked_until,enabled FROM lab_users WHERE tenant=? AND id=?",(self.store.tenant,user_id)).fetchone() if isinstance(user_id,str) else None
            # Dummy derivation for absent accounts to reduce timing differences.
            salt=row[0] if row else b"\0"*16
            try: candidate=_hash_password(password,salt)
            except ValueError: candidate=_hash_password("invalid-password",salt)
            if row and row[6] and row[5]<=now:
                salt,ph,sealed,last,failures,locked,enabled=row
                key=self.vault.open(sealed,self.store.tenant,"otp",user_id)
                valid_password=isinstance(password,str) and 12<=len(password)<=128 and hmac.compare_digest(candidate,ph)
                step=now//30
                matched=next((s for s in (step-1,step,step+1) if s>=0 and s>last and isinstance(code,str) and re.fullmatch(r"[0-9]{6}",code) and hmac.compare_digest(otp(key,s),code)),None)
                if valid_password and matched is not None:
                    token=secrets.token_urlsafe(32)
                    self.store.db.execute("UPDATE lab_users SET last_step=?,failures=0,locked_until=0 WHERE tenant=? AND id=?",(matched,self.store.tenant,user_id))
                    self.store.db.execute("DELETE FROM lab_sessions WHERE tenant=? AND expires<=?",(self.store.tenant,now))
                    self.store.db.execute("INSERT INTO lab_sessions VALUES(?,?,?,?)",(self.store.tenant,token_hash(token),user_id,now+TTL))
                    self.store._audit("LOGIN_OK",{"actor":user_id})
                else:
                    failures=failures+1
                    self.store.db.execute("UPDATE lab_users SET failures=?,locked_until=? WHERE tenant=? AND id=?",(0 if failures>=5 else failures,now+300 if failures>=5 else 0,self.store.tenant,user_id))
                    self.store._audit("LOGIN_DENIED",{"actor":user_id})
        if token is None: raise PermissionError("Authentication failed")
        return token

    def actor(self,token,roles):
        now=int(self.clock())
        row=self.store.db.execute("SELECT u.id,u.role FROM lab_sessions s JOIN lab_users u ON u.tenant=s.tenant AND u.id=s.user_id WHERE s.tenant=? AND s.token_hash=? AND s.expires>? AND u.enabled=1",(self.store.tenant,token_hash(token),now)).fetchone()
        if not row or row[1] not in roles: raise PermissionError("Session or role denied")
        return Actor(*row)

    def logout(self,token):
        with self.store.transaction():
            actor=self.actor(token,ROLES)
            self.store.db.execute("DELETE FROM lab_sessions WHERE tenant=? AND token_hash=?",(self.store.tenant,token_hash(token)))
            self.store._audit("LOGOUT",{"actor":actor.id})

    def disable(self,user_id):
        """Trusted local operator revocation, not a user-accessible action."""
        with self.store.transaction():
            changed=self.store.db.execute("UPDATE lab_users SET enabled=0 WHERE tenant=? AND id=?",(self.store.tenant,user_id)).rowcount
            if not changed: raise ValueError("Unknown user")
            self.store.db.execute("DELETE FROM lab_sessions WHERE tenant=? AND user_id=?",(self.store.tenant,user_id))
            self.store._audit("USER_DISABLED",{"actor":user_id})
