import pathlib
import subprocess
import sys
import unittest


class GuardrailsAuditTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]
        self.script = self.root / "evals" / "run_46_guardrails_audit.py"

    def test_46_guardrails_strict_audit_passes(self):
        res = subprocess.run(
            [sys.executable, str(self.script), "--strict"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()
