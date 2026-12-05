"""Offline synthetic checkpoint witness. Separate trust/storage, not a live service."""
import json
import os
import re
import sqlite3
import stat
from pathlib import Path
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey,
)
from lightshield.core import canonical, digest
from lightshield.custody import public_bytes, verify_checkpoint

DOMAIN = b"LightShield/synthetic/witness/v1\x00"
ZERO = "0" * 64
MAX_AUDIT = 10000
HEX = re.compile(r"[0-9a-f]{64}")
TENANT = re.compile(r"LAB-[A-Z0-9-]{1,40}")


def _key_id(key):
    return digest(public_bytes(key).hex())


def _require(condition):
    if not condition:
        raise ValueError("Witness integrity or scope violation")


def _checkpoint_valid(key, tenant, checkpoint, audit):
    if not isinstance(key, Ed25519PublicKey):
        return False
    if not isinstance(tenant, str) or not TENANT.fullmatch(tenant):
        return False
    if type(audit) is not list or not 1 <= len(audit) <= MAX_AUDIT:
        return False
    if type(checkpoint) is not dict or set(checkpoint) != {"body", "signature"}:
        return False
    body = checkpoint["body"]
    if type(body) is not dict or set(body) != {
        "version", "mode", "tenant", "sequence", "head", "key_id"
    }:
        return False
    if type(body["version"]) is not int or type(body["sequence"]) is not int:
        return False
    if not isinstance(body["head"], str) or not HEX.fullmatch(body["head"]):
        return False
    if not isinstance(checkpoint["signature"], str) or not re.fullmatch(
        r"[0-9a-f]{128}", checkpoint["signature"]
    ):
        return False
    for index, row in enumerate(audit, 1):
        if type(row) is not dict or set(row) != {"body", "previous", "hash"}:
            return False
        if type(row["body"]) is not dict or type(row["body"].get("seq")) is not int:
            return False
        if row["body"]["seq"] != index:
            return False
    return verify_checkpoint(key, checkpoint, tenant, audit, body["head"])


def verify_receipt(receipt, witness_key, source_key, tenant, checkpoint, audit,
                   expected_receipt_digest):
    """Verify exact receipt using externally retained trust inputs, not its own claims."""
    try:
        _require(isinstance(witness_key, Ed25519PublicKey))
        _require(_key_id(witness_key) != _key_id(source_key))
        _require(isinstance(expected_receipt_digest, str)
                 and HEX.fullmatch(expected_receipt_digest))
        _require(_checkpoint_valid(source_key, tenant, checkpoint, audit))
        _require(type(receipt) is dict and set(receipt) == {"body", "signature"})
        body = receipt["body"]
        _require(type(body) is dict and set(body) == {
            "version", "mode", "tenant", "source_key_id", "witness_key_id",
            "sequence", "head", "checkpoint_digest", "previous_receipt"
        })
        _require(type(body["version"]) is int and body["version"] == 1
                 and type(body["sequence"]) is int)
        _require(body["mode"] == "SYNTHETIC_ONLY" and body["tenant"] == tenant)
        _require(body["source_key_id"] == _key_id(source_key)
                 and body["witness_key_id"] == _key_id(witness_key))
        _require(body["sequence"] == len(audit)
                 and body["head"] == checkpoint["body"]["head"]
                 and body["checkpoint_digest"] == digest(checkpoint))
        _require(isinstance(body["previous_receipt"], str)
                 and HEX.fullmatch(body["previous_receipt"]))
        _require(isinstance(receipt["signature"], str)
                 and re.fullmatch(r"[0-9a-f]{128}", receipt["signature"]))
        _require(digest(receipt) == expected_receipt_digest)
        witness_key.verify(bytes.fromhex(receipt["signature"]), DOMAIN + canonical(body))
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError,
            OverflowError, RecursionError):
        return False


class Witness:
    """Trusted local operator; one tenant, source key and witness key per database.

    No private key is written to the witness database. No raw audit is retained.
    Caller must protect directory, keys and independent copies of receipt heads.
    """
    def __init__(self, path, tenant, source_key, signer):
        _require(isinstance(tenant, str) and TENANT.fullmatch(tenant))
        _require(isinstance(source_key, Ed25519PublicKey)
                 and isinstance(signer, Ed25519PrivateKey))
        _require(_key_id(source_key) != _key_id(signer.public_key()))
        self.tenant, self.source_key, self.signer = tenant, source_key, signer
        path = Path(path)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
                raise PermissionError("Witness database must be a private regular file")
        finally:
            os.close(fd)
        self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute("PRAGMA synchronous=FULL")
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS config(id INTEGER PRIMARY KEY CHECK(id=1), tenant TEXT NOT NULL, source TEXT NOT NULL, witness TEXT NOT NULL)")
            self.db.execute("CREATE TABLE IF NOT EXISTS receipts(sequence INTEGER PRIMARY KEY, head TEXT NOT NULL, body TEXT NOT NULL, receipt_digest TEXT NOT NULL)")
            config = (tenant, _key_id(source_key), _key_id(signer.public_key()))
            self.db.execute("INSERT OR IGNORE INTO config VALUES(1,?,?,?)", config)
            _require(self.db.execute("SELECT tenant,source,witness FROM config WHERE id=1").fetchone() == config)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.close()
            raise

    def close(self):
        self.db.close()

    def _latest(self):
        row = self.db.execute("SELECT sequence,head,body,receipt_digest FROM receipts ORDER BY sequence DESC LIMIT 1").fetchone()
        if not row:
            return None
        seq, head, raw, fingerprint = row
        receipt = json.loads(raw)
        body = receipt["body"]
        _require(digest(receipt) == fingerprint and body["sequence"] == seq
                 and body["head"] == head and body["tenant"] == self.tenant
                 and body["source_key_id"] == _key_id(self.source_key)
                 and body["witness_key_id"] == _key_id(self.signer.public_key()))
        try:
            self.signer.public_key().verify(bytes.fromhex(receipt["signature"]), DOMAIN + canonical(body))
        except InvalidSignature as exc:
            raise ValueError("Stored receipt signature invalid") from exc
        return seq, head, receipt, fingerprint

    def accept(self, checkpoint, audit, *, expected_previous):
        """Accept a prefix extension and reconcile exact retries after a lost acknowledgement."""
        _require(isinstance(expected_previous, str) and HEX.fullmatch(expected_previous))
        _require(_checkpoint_valid(self.source_key, self.tenant, checkpoint, audit))
        self.db.execute("BEGIN IMMEDIATE")
        try:
            latest = self._latest()
            seq, head = len(audit), checkpoint["body"]["head"]
            checkpoint_digest = digest(checkpoint)

            # A caller may have lost the response after the receipt committed.
            # Reconcile only the exact checkpoint and exact predecessor pin.
            existing = self.db.execute(
                "SELECT sequence,head,body,receipt_digest FROM receipts WHERE sequence=?",
                (seq,),
            ).fetchone()
            if existing:
                old_seq, old_head, raw, fingerprint = existing
                receipt = json.loads(raw)
                body = receipt.get("body", {}) if type(receipt) is dict else {}
                _require(old_seq == seq and old_head == head)
                _require(body.get("checkpoint_digest") == checkpoint_digest
                         and body.get("head") == head and body.get("sequence") == seq)
                original_pin = body.get("previous_receipt")
                current_pin_retry = bool(latest and latest[0] == seq
                                         and expected_previous == latest[3])
                _require(expected_previous == original_pin or current_pin_retry)
                _require(verify_receipt(
                    receipt, self.signer.public_key(), self.source_key, self.tenant,
                    checkpoint, audit, fingerprint,
                ))
                self.db.execute("COMMIT")
                return receipt

            _require(expected_previous == (latest[3] if latest else ZERO))
            previous = ZERO
            if latest:
                old_seq, old_head, old_receipt, previous = latest
                _require(seq > old_seq and audit[old_seq - 1]["hash"] == old_head)
            body = {
                "version": 1, "mode": "SYNTHETIC_ONLY", "tenant": self.tenant,
                "source_key_id": _key_id(self.source_key),
                "witness_key_id": _key_id(self.signer.public_key()),
                "sequence": seq, "head": head, "checkpoint_digest": checkpoint_digest,
                "previous_receipt": previous,
            }
            receipt = {"body": body, "signature": self.signer.sign(DOMAIN + canonical(body)).hex()}
            self.db.execute("INSERT INTO receipts VALUES(?,?,?,?)",
                            (seq, head, canonical(receipt).decode(), digest(receipt)))
            self.db.execute("COMMIT")
            return receipt
        except BaseException:
            if self.db.in_transaction:
                self.db.execute("ROLLBACK")
            raise
