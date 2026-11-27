import pathlib
import subprocess
import sys
import unittest


class Wave7HarnessTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]
        if str(self.root / "evals") not in sys.path:
            sys.path.insert(0, str(self.root / "evals"))

    def test_wave7_cli_gates_pass(self):
        for cmd in (
            ["scripts/check_diff_budget.py", "--max-loc", "400"],
            ["scripts/ooda_runner.py", "--self-test"],
            ["tests/ooda/test_circuit_breaker.py"],
            ["scripts/validate_skills.py", "--all"],
            ["tests/skills/run_golden_fixtures.py"],
            ["evals/grader.py", "--suite", "smoke"],
            ["evals/ratchet.py", "--verify-monotonic"],
        ):
            res = subprocess.run([sys.executable, *cmd], cwd=self.root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=f"{cmd}: {res.stdout}\n{res.stderr}")

    def test_adversarial_diff_bloat_heldout_leak_and_ratchet_drop_rejected(self):
        import check_diff_budget
        import grader
        import ratchet

        with self.assertRaises(ValueError):
            check_diff_budget.check_budget(self.root, max_loc=400, sample_numstat="320\t110\tinternal/service/service.go\n")

        with self.assertRaises(PermissionError):
            grader.load_benchmark_tasks(self.root, caller_role="tuning_agent", include_held_out=True)

        with self.assertRaises(ValueError):
            ratchet.verify_history_records([
                {"run_seq": 1, "overall_pass_at_1": 0.95, "overall_pass_hat_3": 0.92, "security_pass_hat_3": 0.99},
            ])

        with self.assertRaises(ValueError):
            ratchet.verify_history_records([
                {"run_seq": 1, "overall_pass_at_1": 0.95, "overall_pass_hat_3": 0.92, "security_pass_hat_3": 1.00},
                {"run_seq": 3, "overall_pass_at_1": 0.96, "overall_pass_hat_3": 0.93, "security_pass_hat_3": 1.00},
            ])

        with self.assertRaises(ValueError):
            ratchet.verify_history_records([
                {"run_seq": 1, "overall_pass_at_1": 0.95, "overall_pass_hat_3": 0.92, "security_pass_hat_3": 1.00},
                {"run_seq": 2, "overall_pass_at_1": 0.94, "overall_pass_hat_3": 0.92, "security_pass_hat_3": 1.00},
            ])


if __name__ == "__main__":
    unittest.main()

