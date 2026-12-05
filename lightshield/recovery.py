"""Offline, signed backup and verification for the synthetic evidence witness ledger."""
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import shutil

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from lightshield.core import canonical, digest
from lightshield.custody import public_bytes
from lightshield.witness import DOMAIN as WITNESS_DOMAIN, ZERO

RECOVERY_DOMAIN = b"LightShield/synthetic/witness-backup/v1\x00"
HEX = re.compile(r"[0-9a-f]{64}")
SIG = re.compile(r"[0-9a-f]{128}")
BODY_KEYS = {
    "version", "mode", "tenant", "source_key_id", "witness_key_id",
    "sequence", "head", "checkpoint_digest", "previous_receipt",
}


def _require(condition):
    if not condition:
        raise ValueError("Witness backup integrity or trust violation")


def _key_id(key):
    return digest(public_bytes(key).hex())


def _sha256(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _private_file(path):
    path = Path(path)
    _require(path.resolve(strict=True) == path)
    st = path.lstat()
    _require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
             and st.st_nlink == 1 and not st.st_mode & 0o077)
    return st


def _read_ledger(path):
    db = sqlite3.connect("file:" + str(Path(path)) + "?mode=ro", uri=True)
    try:
        _require(db.execute("PRAGMA integrity_check").fetchone() == ("ok",))
        config = db.execute(
            "SELECT tenant,source,witness FROM config WHERE id=1"
        ).fetchone()
        _require(config is not None and len(config) == 3)
        rows = db.execute(
            "SELECT sequence,head,body,receipt_digest FROM receipts ORDER BY sequence"
        ).fetchall()
        return config, rows
    finally:
        db.close()


def create_witness_backup(witness, destination, recovery_signer):
    """Create an atomic private SQLite backup and separately signed manifest.

    The recovery signing key must be independently protected from the source and
    witness signing keys. The returned manifest must be retained off-host.
    """
    _require(isinstance(recovery_signer, Ed25519PrivateKey))
    source_id = _key_id(witness.source_key)
    witness_id = _key_id(witness.signer.public_key())
    recovery_id = _key_id(recovery_signer.public_key())
    _require(recovery_id not in {source_id, witness_id})
    dest_arg = Path(destination)
    parent = dest_arg.parent.resolve(strict=True)
    pst = parent.stat()
    _require(stat.S_ISDIR(pst.st_mode) and pst.st_uid == os.geteuid()
             and not pst.st_mode & 0o077)
    dest = parent / dest_arg.name
    _require(dest.name not in {"", ".", ".."} and not dest.exists() and not dest.is_symlink())

    fd, temp_name = tempfile.mkstemp(prefix=".lightshield-witness-", suffix=".sqlite", dir=parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        os.chmod(temp, 0o600)
        target = sqlite3.connect(str(temp), timeout=5)
        try:
            target.execute("PRAGMA synchronous=FULL")
            witness.db.backup(target)
            target.execute("PRAGMA journal_mode=DELETE")
            _require(target.execute("PRAGMA integrity_check").fetchone() == ("ok",))
        finally:
            target.close()
        os.chmod(temp, 0o600)
        with temp.open("rb") as stream:
            os.fsync(stream.fileno())
        _private_file(temp)
        config, rows = _read_ledger(temp)
        _require(config == (witness.tenant, source_id, witness_id))

        previous = ZERO
        last_sequence = 0
        last_head = ZERO
        last_digest = ZERO
        for sequence, head, raw, fingerprint in rows:
            receipt = json.loads(raw)
            _require(type(receipt) is dict and set(receipt) == {"body", "signature"})
            body = receipt["body"]
            _require(type(body) is dict and set(body) == BODY_KEYS)
            _require(type(sequence) is int and sequence > last_sequence)
            _require(body["sequence"] == sequence and body["head"] == head)
            _require(body["tenant"] == witness.tenant and body["mode"] == "SYNTHETIC_ONLY")
            _require(body["source_key_id"] == source_id and body["witness_key_id"] == witness_id)
            _require(body["previous_receipt"] == previous)
            _require(digest(receipt) == fingerprint)
            _require(isinstance(receipt["signature"], str) and SIG.fullmatch(receipt["signature"]))
            witness.signer.public_key().verify(
                bytes.fromhex(receipt["signature"]), WITNESS_DOMAIN + canonical(body)
            )
            previous, last_sequence, last_head, last_digest = fingerprint, sequence, head, fingerprint

        body = {
            "version": 1, "mode": "SYNTHETIC_ONLY", "tenant": witness.tenant,
            "source_key_id": source_id, "witness_key_id": witness_id,
            "receipt_count": len(rows), "last_sequence": last_sequence,
            "last_head": last_head, "last_receipt_digest": last_digest,
            "database_sha256": _sha256(temp),
        }
        manifest = {
            "body": body,
            "signature": recovery_signer.sign(RECOVERY_DOMAIN + canonical(body)).hex(),
        }
        _require(verify_witness_backup(
            temp, manifest, recovery_signer.public_key(), witness.source_key,
            {witness_id: witness.signer.public_key()}, witness.tenant, last_digest,
        ))
        os.link(temp, dest, follow_symlinks=False)
        temp.unlink()
        dfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return manifest
    finally:
        if temp.exists():
            temp.unlink()


def verify_witness_backup(path, manifest, recovery_key, source_key,
                          witness_keys, expected_tenant, expected_receipt_digest):
    """Verify backup bytes, signed manifest, receipt chain and independent pin."""
    try:
        _require(isinstance(recovery_key, Ed25519PublicKey))
        _require(isinstance(source_key, Ed25519PublicKey))
        _require(isinstance(witness_keys, dict) and witness_keys)
        _require(isinstance(expected_tenant, str) and expected_tenant.startswith("LAB-"))
        _require(isinstance(expected_receipt_digest, str) and HEX.fullmatch(expected_receipt_digest))
        _private_file(path)
        _require(type(manifest) is dict and set(manifest) == {"body", "signature"})
        body = manifest["body"]
        _require(type(body) is dict and set(body) == {
            "version", "mode", "tenant", "source_key_id", "witness_key_id",
            "receipt_count", "last_sequence", "last_head", "last_receipt_digest",
            "database_sha256",
        })
        _require(type(body["version"]) is int and body["version"] == 1
                 and body["mode"] == "SYNTHETIC_ONLY")
        _require(body["tenant"] == expected_tenant)
        source_id = _key_id(source_key)
        _require(body["source_key_id"] == source_id)
        _require(isinstance(manifest["signature"], str) and SIG.fullmatch(manifest["signature"]))
        recovery_key.verify(bytes.fromhex(manifest["signature"]), RECOVERY_DOMAIN + canonical(body))
        _require(body["database_sha256"] == _sha256(path) and HEX.fullmatch(body["database_sha256"]))
        config, rows = _read_ledger(path)
        _require(config[0] == expected_tenant and config[1] == source_id)
        _require(config[2] == body["witness_key_id"])
        _require(body["witness_key_id"] in witness_keys)
        _require(all(isinstance(k, str) and isinstance(v, Ed25519PublicKey)
                     and k == _key_id(v) for k, v in witness_keys.items()))
        previous = ZERO
        last_sequence = 0
        last_head = ZERO
        last_digest = ZERO
        for sequence, head, raw, fingerprint in rows:
            receipt = json.loads(raw)
            _require(type(receipt) is dict and set(receipt) == {"body", "signature"})
            rb = receipt["body"]
            _require(type(rb) is dict and set(rb) == BODY_KEYS)
            _require(type(sequence) is int and sequence > last_sequence)
            _require(type(rb["sequence"]) is int and rb["sequence"] == sequence)
            _require(rb["head"] == head and HEX.fullmatch(head))
            _require(type(rb["version"]) is int and rb["version"] == 1
                     and rb["mode"] == "SYNTHETIC_ONLY")
            _require(rb["tenant"] == expected_tenant and rb["source_key_id"] == source_id)
            _require(rb["witness_key_id"] in witness_keys)
            _require(rb["previous_receipt"] == previous and HEX.fullmatch(previous))
            _require(isinstance(rb["checkpoint_digest"], str) and HEX.fullmatch(rb["checkpoint_digest"]))
            _require(isinstance(receipt["signature"], str) and SIG.fullmatch(receipt["signature"]))
            _require(digest(receipt) == fingerprint)
            witness_keys[rb["witness_key_id"]].verify(
                bytes.fromhex(receipt["signature"]), WITNESS_DOMAIN + canonical(rb)
            )
            previous, last_sequence, last_head, last_digest = fingerprint, sequence, head, fingerprint
        _require(type(body["receipt_count"]) is int and body["receipt_count"] == len(rows))
        _require(type(body["last_sequence"]) is int)
        _require(isinstance(body["last_head"], str) and HEX.fullmatch(body["last_head"]))
        _require(isinstance(body["last_receipt_digest"], str) and HEX.fullmatch(body["last_receipt_digest"]))
        _require(type(body["last_sequence"]) is int and body["last_sequence"] == last_sequence)
        _require(body["last_head"] == last_head and body["last_receipt_digest"] == last_digest)
        _require(expected_receipt_digest == last_digest)
        return True
    except (InvalidSignature, ValueError, TypeError, KeyError, AttributeError,
            OverflowError, RecursionError, sqlite3.Error, OSError):
        return False


def restore_witness_backup(backup_path, destination, manifest, recovery_key,
                           source_key, witness_signer, expected_tenant,
                           expected_receipt_digest):
    """Restore only after full offline verification; never overwrite a destination."""
    from lightshield.witness import Witness

    _require(isinstance(witness_signer, Ed25519PrivateKey))
    witness_public = witness_signer.public_key()
    witness_id = _key_id(witness_public)
    _require(type(manifest) is dict and type(manifest.get("body")) is dict)
    _require(manifest["body"].get("witness_key_id") == witness_id)
    _require(verify_witness_backup(
        backup_path, manifest, recovery_key, source_key,
        {witness_id: witness_public}, expected_tenant, expected_receipt_digest,
    ))
    dest_arg = Path(destination)
    parent = dest_arg.parent.resolve(strict=True)
    pst = parent.stat()
    _require(stat.S_ISDIR(pst.st_mode) and pst.st_uid == os.geteuid()
             and not pst.st_mode & 0o077)
    dest = parent / dest_arg.name
    _require(dest.name not in {"", ".", ".."} and not dest.exists() and not dest.is_symlink())

    fd, temp_name = tempfile.mkstemp(prefix=".lightshield-witness-restore-", suffix=".sqlite", dir=parent)
    os.close(fd)
    temp = Path(temp_name)
    try:
        os.chmod(temp, 0o600)
        with Path(backup_path).open("rb") as source, temp.open("wb") as target:
            shutil.copyfileobj(source, target, 1024 * 1024)
            target.flush()
            os.fsync(target.fileno())
        _private_file(temp)
        _require(verify_witness_backup(
            temp, manifest, recovery_key, source_key,
            {witness_id: witness_public}, expected_tenant, expected_receipt_digest,
        ))
        restored = Witness(temp, expected_tenant, source_key, witness_signer)
        restored.close()
        os.link(temp, dest, follow_symlinks=False)
        temp.unlink()
        dfd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return dest
    finally:
        if temp.exists():
            temp.unlink()
