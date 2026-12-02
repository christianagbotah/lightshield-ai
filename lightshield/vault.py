"""Synthetic lab authenticated encryption. Keys belong to a trusted operator."""
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from lightshield.core import canonical

class Vault:
    def __init__(self,key):
        if type(key) is not bytes or len(key)!=32:
            raise ValueError("Explicit 256-bit lab vault key required")
        self._cipher=AESGCM(key)

    def seal(self,value,tenant,purpose,record):
        if type(value) is not bytes:
            raise ValueError("Bytes required")
        nonce=secrets.token_bytes(12)
        aad=canonical(["LightShieldVault",1,tenant,purpose,record])
        return b"LSV1"+nonce+self._cipher.encrypt(nonce,value,aad)

    def open(self,blob,tenant,purpose,record):
        if type(blob) is not bytes or not blob.startswith(b"LSV1") or len(blob)<32:
            raise PermissionError("Unsupported encrypted record; re-enrollment may be required")
        aad=canonical(["LightShieldVault",1,tenant,purpose,record])
        try:
            return self._cipher.decrypt(blob[4:16],blob[16:],aad)
        except InvalidTag as exc:
            raise PermissionError("Encrypted record authentication failed") from exc
