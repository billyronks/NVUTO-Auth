"""Adversarial and deterministic tests for Volume 35 OODA 3-strike circuit breaker and L3 fences."""
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import ooda_runner  # noqa: E402


class OODACircuitBreakerTest(unittest.TestCase):
    def test_three_strike_circuit_breaker_halts_deterministically(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = ooda_runner.OODARunner(pathlib.Path(tmp), max_strikes=3)
            runner.observe("fad39887")
            runner.orient(True, True)
            runner.decide("L2_WORKTREE_GATED", diff_loc=80, command_preview="go test ./...")

            r1 = runner.act_and_verify("PROMPT-X", lambda: (False, "compile failure 1"))
            self.assertEqual(r1["strikes"], 1)
            r2 = runner.act_and_verify("PROMPT-X", lambda: (False, "compile failure 2"))
            self.assertEqual(r2["strikes"], 2)

            with self.assertRaises(ooda_runner.CircuitBreakerTripped) as ctx:
                runner.act_and_verify("PROMPT-X", lambda: (False, "persistent db mock defect"))
            self.assertEqual(ctx.exception.brief["consecutive_failures"], 3)
            self.assertEqual(ctx.exception.brief["status"], "HALTED_3_STRIKE_BREAKER")

    def test_l3_safety_fence_blocks_force_push_secret_and_prod_even_under_urgency(self):
        with tempfile.TemporaryDirectory() as tmp:
            for bad_cmd in (
                "git push --force origin main",
                "git commit --no-verify -m bypass",
                "echo AUTH_ENCRYPTION_KEY=raw",
                "terraform apply -auto-approve",
            ):
                runner = ooda_runner.OODARunner(pathlib.Path(tmp))
                runner.observe("fad39887")
                runner.orient(True, True)
                with self.assertRaises(PermissionError):
                    runner.decide("L2_WORKTREE_GATED", diff_loc=10, command_preview=bad_cmd, urgency_override=True)

    def test_skipping_orient_phase_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            runner = ooda_runner.OODARunner(pathlib.Path(tmp))
            runner.observe("fad39887")
            with self.assertRaises(ValueError):
                runner.decide("L1_LOCAL_SAFE", diff_loc=10, command_preview="go test")


if __name__ == "__main__":
    unittest.main()
