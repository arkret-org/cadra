"""Isolated credential and immutable job checks. No service configuration required."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest

if __package__:
    from .supervisor import IsolationError, inspect_outbox, persist, protect, systemd_seed
else:
    from supervisor import IsolationError, inspect_outbox, persist, protect, systemd_seed


TEST_ROOT = "/dev/shm" if Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK) else None


class RecoveryTests(unittest.TestCase):
    def test_orphan_and_conflict_isolation_survives_restart(self):
        with tempfile.TemporaryDirectory(dir=TEST_ROOT) as d:
            ledger = Path(d) / "intent"
            box = Path(d) / "outbox"
            box.mkdir()
            intent = "a" * 64
            self.assertEqual(inspect_outbox(box, ledger), (None, False))
            ledger.write_bytes(intent.encode())
            with self.assertRaises(IsolationError):
                inspect_outbox(box, ledger)
            (box / (intent + ".intent")).write_bytes(b"frozen")
            self.assertEqual(inspect_outbox(box, ledger), (intent, False))
            for name in ("old.index", "old.pending", "b" * 64 + ".ready",
                         "b" * 64 + ".intent", intent + ".ready.01.pending",
                         intent + ".ready." + str(2**128) + ".pending"):
                orphan = box / name
                orphan.write_bytes(b"untrusted")
                for _ in range(2):
                    with self.assertRaises(IsolationError) as result:
                        inspect_outbox(box, ledger)
                    self.assertNotIn(name, str(result.exception))
                    self.assertEqual(orphan.read_bytes(), b"untrusted")
                orphan.unlink()
            staged = box / (intent + ".ready.42.pending")
            staged.write_bytes(b"stage-only")
            self.assertEqual(inspect_outbox(box, ledger), (intent, True))
            second = box / (intent + ".ready.43.pending")
            second.write_bytes(b"another")
            with self.assertRaises(IsolationError):
                inspect_outbox(box, ledger)
            second.unlink()
            (box / (intent + ".ready")).write_bytes(b"signed")
            self.assertEqual(inspect_outbox(box, ledger), (intent, True))
            ledger.write_bytes(b"b" * 64)
            with self.assertRaises(IsolationError):
                inspect_outbox(box, ledger)
            ledger.unlink()
            with self.assertRaises(IsolationError):
                inspect_outbox(box, ledger)

    def test_immutable_handoff(self):
        with tempfile.TemporaryDirectory(dir=TEST_ROOT) as d:
            target = Path(d) / "intent"
            persist(target, b"first")
            with self.assertRaises(FileExistsError):
                persist(target, b"replacement")
            self.assertEqual(target.read_bytes(), b"first")

    @unittest.skipUnless(os.name == "posix", "Linux credential")
    def test_private_seed_only(self):
        with tempfile.TemporaryDirectory(dir=TEST_ROOT) as directory:
            path = Path(directory) / "cadra.seed"
            path.write_bytes(secrets.token_bytes(32))
            path.chmod(0o400)
            self.assertEqual(systemd_seed(path), path.read_bytes())
            alias = path.with_suffix(".alias")
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                systemd_seed(alias)
            path.chmod(0o444)
            with self.assertRaises(RuntimeError):
                systemd_seed(path)
            path.chmod(0o600)
            path.write_bytes(b"short")
            with self.assertRaises(RuntimeError):
                systemd_seed(path)

    @unittest.skipUnless(os.name == "nt", "DPAPI")
    def test_protected_service_seed(self):
        seed = secrets.token_bytes(32)
        envelope = protect(seed)
        self.assertNotIn(seed, envelope)
        self.assertEqual(seed, protect(envelope, True))
        corrupted = envelope[:-1] + bytes([envelope[-1] ^ 1])
        with self.assertRaises(RuntimeError):
            protect(corrupted, True)


if __name__ == "__main__":
    unittest.main()
