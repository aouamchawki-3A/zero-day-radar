import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from soc_modules import ZeroDaySOCModules


class TestHoneypot(unittest.TestCase):

    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "canary.env"
        self.check = ZeroDaySOCModules.setup_honeypot

    def test_initialization(self):
        self.assertIn("[OK]", self.check(str(self.path)))
        self.assertTrue(self.path.is_file())

    def test_integrity(self):
        self.check(str(self.path))
        self.assertIn("[OK]", self.check(str(self.path)))

    def test_permissions(self):
        self.check(str(self.path))
        self.path.chmod(0o644)
        self.assertIn("[ALERT]", self.check(str(self.path)))

    def test_tampering(self):
        self.check(str(self.path))
        self.path.write_text("TAMPERED")
        self.assertIn("[ALERT]", self.check(str(self.path)))

    def test_deletion(self):
        self.assertIn("[OK]", self.check(str(self.path)))
        self.path.unlink()
        self.assertEqual(
            self.check(str(self.path)),
            "[ALERT] Honeypot file deleted."
        )
        self.assertFalse(self.path.exists())

if __name__ == "__main__":
    unittest.main() 
