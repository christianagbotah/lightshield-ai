import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.core import digest
from lightshield.custody import sign_checkpoint
from lightshield.witness import Witness, verify_receipt, ZERO


class WitnessTests(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.path = Path(td.name) / "witness.sqlite"
        self.source = Ed25519PrivateKey.generate()
        self.signer = Ed25519PrivateKey.generate()
        self.tenant = "LAB-A"

    def open(self):
        w = Witness(self.path, self.tenant, self.source.public_key(), self.signer)
        self.addCleanup(w.close)
        return w

    def audit(self, n, *, tenant=None, variant="original"):
        rows = []
        prev = ZERO
        for seq in range(1, n+1):
            body = {"tenant": tenant or self.tenant, "seq": seq,
                    "action": "TEST", "detail": {"variant": variant}}
            h = digest({"body": body, "previous": prev})
            rows.append({"body": body, "previous": prev, "hash": h})
            prev = h
        return rows

    def cp(self, rows, key=None, tenant=None):
        return sign_checkpoint(key or self.source, tenant or self.tenant, rows)

    def test_extension_and_repeat(self):
        w = self.open()
        a = self.audit(2); c = self.cp(a)
        first = w.accept(c, a, expected_previous=ZERO)
        self.assertEqual(first["body"]["previous_receipt"], ZERO)
        self.assertEqual(w.accept(c, a, expected_previous=digest(first)), first)
        b = self.audit(3); second = w.accept(self.cp(b), b, expected_previous=digest(first))
        self.assertEqual(second["body"]["previous_receipt"], digest(first))
        self.assertEqual(w.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 2)

    def test_lost_acknowledgement_reconciles_exact_receipt(self):
        w = self.open()
        a = self.audit(2)
        checkpoint = self.cp(a)
        first = w.accept(checkpoint, a, expected_previous=ZERO)
        # Simulate a response lost after the transaction committed.
        recovered = w.accept(checkpoint, a, expected_previous=ZERO)
        self.assertEqual(recovered, first)
        self.assertEqual(w.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)

        b = self.audit(3)
        second = w.accept(self.cp(b), b, expected_previous=digest(first))
        # A delayed retry may arrive after a later prefix was already witnessed.
        historical = w.accept(checkpoint, a, expected_previous=ZERO)
        self.assertEqual(historical, first)
        self.assertNotEqual(historical, second)
        self.assertEqual(w.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 2)

    def test_lost_acknowledgement_rejects_different_checkpoint(self):
        w = self.open()
        a = self.audit(2)
        first = w.accept(self.cp(a), a, expected_previous=ZERO)
        fork = self.audit(2, variant="substituted")
        with self.assertRaises(ValueError):
            w.accept(self.cp(fork), fork, expected_previous=ZERO)
        self.assertEqual(w.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)
        self.assertEqual(w.db.execute(
            "SELECT receipt_digest FROM receipts WHERE sequence=2"
        ).fetchone()[0], digest(first))

    def test_signed_fork_and_rollback_rejected(self):
        w = self.open(); a = self.audit(3)
        first = w.accept(self.cp(a), a, expected_previous=ZERO)
        for b in (self.audit(2), self.audit(3, variant="fork"),
                  self.audit(4, variant="fork")):
            with self.assertRaises(ValueError):
                w.accept(self.cp(b), b, expected_previous=digest(first))
        self.assertEqual(w.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 1)

    def test_wrong_tenant_and_signer(self):
        w = self.open(); a = self.audit(2)
        with self.assertRaises(ValueError):
            w.accept(self.cp(a, key=Ed25519PrivateKey.generate()), a, expected_previous=ZERO)
        b = self.audit(2, tenant="LAB-B")
        with self.assertRaises(ValueError):
            w.accept(self.cp(b, tenant="LAB-B"), b, expected_previous=ZERO)

    def test_persistence_and_trust_config(self):
        w = self.open(); a = self.audit(2); r = w.accept(self.cp(a), a, expected_previous=ZERO)
        other = self.open(); b = self.audit(4)
        self.assertEqual(other.accept(self.cp(b), b, expected_previous=digest(r))["body"]["previous_receipt"], digest(r))
        with self.assertRaises(ValueError):
            Witness(self.path, self.tenant, self.source.public_key(), Ed25519PrivateKey.generate())
        with self.assertRaises(ValueError):
            Witness(self.path, "LAB-B", self.source.public_key(), self.signer)
        with self.assertRaises(ValueError):
            Witness(self.path, self.tenant, self.source.public_key(), self.source)

    def test_independent_verification_and_replay(self):
        w = self.open(); a = self.audit(2); c = self.cp(a)
        r = w.accept(c, a, expected_previous=ZERO)
        args = (self.signer.public_key(), self.source.public_key(), self.tenant, c, a)
        self.assertTrue(verify_receipt(r, *args, digest(r)))
        bad = deepcopy(r); bad["body"]["sequence"] = 1
        self.assertFalse(verify_receipt(bad, *args, digest(bad)))
        b = self.audit(3); new = w.accept(self.cp(b), b, expected_previous=digest(r))
        self.assertFalse(verify_receipt(r, *args, digest(new)))
        self.assertFalse(verify_receipt(r, Ed25519PrivateKey.generate().public_key(),
                                       self.source.public_key(), self.tenant, c, a, digest(r)))

    def test_corrupted_latest_fails_closed(self):
        w = self.open(); a = self.audit(2)
        r = w.accept(self.cp(a), a, expected_previous=ZERO)
        w.db.execute("UPDATE receipts SET head=?", (ZERO,))
        b = self.audit(3)
        with self.assertRaises(ValueError):
            w.accept(self.cp(b), b, expected_previous=digest(r))

    def test_malformed_input(self):
        w = self.open(); a = self.audit(2); c = self.cp(a)
        a[0]["body"]["seq"] = True
        with self.assertRaises(ValueError):
            w.accept(c, a, expected_previous=ZERO)

    def test_private_regular_database(self):
        self.path.write_text("")
        self.path.chmod(0o644)
        with self.assertRaises(PermissionError):
            self.open()

    def test_external_pin_rejects_restored_empty_database_and_stale_writer(self):
        w = self.open()
        a = self.audit(2); c = self.cp(a)
        first = w.accept(c, a, expected_previous=ZERO)
        b = self.audit(3)
        with self.assertRaises(ValueError):
            w.accept(self.cp(b), b, expected_previous=ZERO)
        restored = Witness(self.path.with_name("restored.sqlite"), self.tenant,
                           self.source.public_key(), self.signer)
        self.addCleanup(restored.close)
        with self.assertRaises(ValueError):
            restored.accept(self.cp(b), b, expected_previous=digest(first))
        self.assertEqual(restored.db.execute("SELECT COUNT(*) FROM receipts").fetchone()[0], 0)

    def test_v2_export_and_witness_binding(self):
        from lightshield.store import LabStore
        from lightshield.custody import Custody
        from lightshield.vault import Vault
        from lightshield.cases import Actor
        from lightshield.core import scenario
        from lightshield.envelope import sign_for_tenant
        from lightshield.export_v2 import package_v2, verify_package_v2
        keys = {"DEMO-BANK-A": b"a"*32, "DEMO-BANK-B": b"b"*32, "DEMO-MOMO": b"c"*32}
        s = LabStore(self.path.with_name("source.sqlite"), self.tenant, keys)
        self.addCleanup(s.close)
        for e in scenario():
            self.assertEqual(s.ingest(sign_for_tenant(e, self.tenant, keys[e.institution])), "ACCEPTED")
        pkg = package_v2(s, Actor("LAB-USER-U", "AUDITOR"), Custody(s, Vault(b"v"*32)), self.source)
        w = self.open()
        r = w.accept(pkg["checkpoint"], pkg["audit"], expected_previous=ZERO)
        pinned_digest = digest(r)
        self.assertTrue(verify_receipt(r, self.signer.public_key(), self.source.public_key(),
                                      self.tenant, pkg["checkpoint"], pkg["audit"], pinned_digest))
        self.assertTrue(verify_package_v2(pkg, self.source.public_key(), self.tenant,
                                         r["body"]["head"], source_keys=keys))
        altered = deepcopy(pkg); altered["payload"]["report"]["events"][0]["amount_minor"] += 1
        self.assertFalse(verify_package_v2(altered, self.source.public_key(), self.tenant,
                                          r["body"]["head"], source_keys=keys))
