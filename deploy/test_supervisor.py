"""Isolated credential and immutable job checks. No service configuration required."""
import os
from pathlib import Path
import secrets
import tempfile
import unittest

from supervisor import persist, protect


class RecoveryTests(unittest.TestCase):
    def test_immutable_handoff(self):
        root = Path(__file__).resolve().parents[1] / "artifacts" / "2215"
        root.mkdir(exist_ok=True, parents=True)
        with tempfile.TemporaryDirectory(dir=root) as d:
            target = Path(d) / "intent"
            persist(target, b"first")
            with self.assertRaises(FileExistsError):
                persist(target, b"replacement")
            self.assertEqual(target.read_bytes(), b"first")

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
