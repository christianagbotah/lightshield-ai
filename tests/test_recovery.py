import os
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from lightshield.core import digest
from lightshield.custody import sign_checkpoint
from lightshield.recovery import create_witness_backup, verify_witness_backup
from lightshield.witness import Witness, ZERO


class WitnessRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db_path = self.root / "witness.sqlite"
        self.backup_path = self.root / "witness-backup.sqlite"
        self.source = Ed25519PrivateKey.generate()
        self.witness_key = Ed25519PrivateKey.generate()
        self.recovery_key = Ed25519PrivateKey.generate()
        self.tenant = "LAB-RECOVERY"
        self.witness = Witness(
            self.db_path, self.tenant, self.source.public_key(), self.witness_key
        )
        self.addCleanup(self.witness.close)

    def audit(self, count):
        rows = []
        previous = ZERO
        for sequence in range(1, count + 1):
            body = {"tenant": self.tenant, "seq": sequence, "action": "RECOVERY_TEST"}
            current = digest({"body": body, "previous": previous})
            rows.append({"body": body, "previous": previous, "hash": current})
            previous = current
        return rows

    def accept(self, count, previous):
        rows = self.audit(count)
        checkpoint = sign_checkpoint(self.source, self.tenant, rows)
        return self.witness.accept(checkpoint, rows, expected_previous=previous)

    def verify(self, manifest, expected):
        return verify_witness_backup(
            self.backup_path, manifest, self.recovery_key.public_key(),
            self.source.public_key(),
            {digest(self.witness_key.public_key().public_bytes_raw().hex()):
             self.witness_key.public_key()},
            self.tenant, expected,
        )

    def test_backup_round_trip_and_external_pin(self):
        first = self.accept(2, ZERO)
        second = self.accept(4, digest(first))
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        self.assertEqual(os.stat(self.backup_path).st_mode & 0o777, 0o600)
        self.assertTrue(self.verify(manifest, digest(second)))
        self.assertEqual(manifest["body"]["receipt_count"], 2)
        self.assertEqual(manifest["body"]["last_sequence"], 4)

    def test_empty_backup_requires_zero_external_pin(self):
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        self.assertTrue(self.verify(manifest, ZERO))
        self.assertFalse(self.verify(manifest, "f" * 64))

    def test_wrong_external_pin_rejected(self):
        receipt = self.accept(2, ZERO)
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        self.assertFalse(self.verify(manifest, "f" * 64))
        self.assertTrue(self.verify(manifest, digest(receipt)))

    def test_manifest_tampering_rejected(self):
        receipt = self.accept(2, ZERO)
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        manifest["body"]["receipt_count"] = 99
        self.assertFalse(self.verify(manifest, digest(receipt)))

    def test_backup_byte_tampering_rejected(self):
        receipt = self.accept(2, ZERO)
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        data = self.backup_path.read_bytes()
        self.backup_path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        self.assertFalse(self.verify(manifest, digest(receipt)))

    def test_verified_restore_preserves_chain_and_accepts_extension(self):
        from lightshield.recovery import restore_witness_backup

        first = self.accept(2, ZERO)
        second = self.accept(4, digest(first))
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        restored_path = self.root / "restored.sqlite"
        result = restore_witness_backup(
            self.backup_path, restored_path, manifest, self.recovery_key.public_key(),
            self.source.public_key(), self.witness_key, self.tenant, digest(second),
        )
        self.assertEqual(result, restored_path)
        restored = Witness(
            restored_path, self.tenant, self.source.public_key(), self.witness_key
        )
        try:
            self.assertEqual(
                restored.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 2
            )
            rows = self.audit(5)
            from lightshield.custody import sign_checkpoint
            checkpoint = sign_checkpoint(self.source, self.tenant, rows)
            third = restored.accept(
                checkpoint, rows, expected_previous=digest(second)
            )
            self.assertEqual(third["body"]["previous_receipt"], digest(second))
            self.assertEqual(
                restored.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 3
            )
        finally:
            restored.close()

    def test_restore_rejects_wrong_signer_and_existing_destination(self):
        from lightshield.recovery import restore_witness_backup

        receipt = self.accept(2, ZERO)
        manifest = create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        with self.assertRaises(ValueError):
            restore_witness_backup(
                self.backup_path, self.root / "wrong.sqlite", manifest,
                self.recovery_key.public_key(), self.source.public_key(),
                Ed25519PrivateKey.generate(), self.tenant, digest(receipt),
            )
        existing = self.root / "existing.sqlite"
        existing.write_bytes(b"do not overwrite")
        with self.assertRaises(ValueError):
            restore_witness_backup(
                self.backup_path, existing, manifest, self.recovery_key.public_key(),
                self.source.public_key(), self.witness_key, self.tenant, digest(receipt),
            )
        self.assertEqual(existing.read_bytes(), b"do not overwrite")

    def test_backup_path_must_not_exist(self):
        self.accept(2, ZERO)
        create_witness_backup(self.witness, self.backup_path, self.recovery_key)
        with self.assertRaises((FileExistsError, ValueError)):
            create_witness_backup(self.witness, self.backup_path, self.recovery_key)

    def test_recovery_signer_must_be_independent(self):
        with self.assertRaises(ValueError):
            create_witness_backup(self.witness, self.backup_path, self.witness_key)
        with self.assertRaises(ValueError):
            create_witness_backup(self.witness, self.backup_path, self.source)


if __name__ == "__main__":
    unittest.main()
