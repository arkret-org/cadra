"""Isolated credential and immutable job checks. No service configuration required."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest

if __package__:
    from .supervisor import persist, protect, systemd_seed
else:
    from supervisor import persist, protect, systemd_seed


TEST_ROOT = "/dev/shm" if Path("/dev/shm").is_dir() and os.access("/dev/shm", os.W_OK) else None


class RecoveryTests(unittest.TestCase):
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
