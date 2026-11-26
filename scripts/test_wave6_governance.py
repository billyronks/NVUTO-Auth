import pathlib
import subprocess
import sys
import unittest


class Wave6GovernanceTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_wave6_verifiers_pass(self):
        for cmd in (
            ["scripts/verify_manual_snippets.py"],
            ["scripts/check_licenses.py", "--strict"],
            ["scripts/check_adr_rfc.py", "--verify-all"],
            ["scripts/doctor.py"],
            ["scripts/verify_agent_instructions.py"],
            ["scripts/evaluate_ga_passport.py", "--strict-honesty"],
        ):
            res = subprocess.run([sys.executable, *cmd], cwd=self.root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=f"{cmd}: {res.stdout}\n{res.stderr}")

    def test_adversarial_copyleft_nonexpiring_waiver_homepath_and_premature_go_rejected(self):
        import check_adr_rfc
        import check_licenses
        import evaluate_ga_passport
        import verify_agent_instructions

        with self.assertRaises(ValueError):
            check_licenses.check_licenses(self.root, extra_manifest_text="dependency: foo (AGPL-3.0)")

        with self.assertRaises(ValueError):
            check_adr_rfc.verify_adr_rfc_governance(
                self.root,
                exceptions_doc={"active_exceptions": [{"id": "EX-1", "created_at": "2026-11-01", "expires_at": "2027-06-01"}]},
            )

        with self.assertRaises(ValueError):
            verify_agent_instructions.verify_instructions(self.root, sample_override="Run C:\\Users\\alice\\secret.sh")

        gates = {f"G{i}": "VERIFIED_SIGNED" for i in range(9)}
        gates["G7"] = "BLOCKED_EXTERNAL"
        approvals = {r: "APPROVED" for r in evaluate_ga_passport.REQUIRED_ROLES}
        self.assertTrue(evaluate_ga_passport.compute_ga_decision(gates, approvals).startswith("NO-GO"))

        all_signed = {f"G{i}": "VERIFIED_SIGNED" for i in range(9)}
        vetoed = {**approvals, "Security": "VETO"}
        self.assertEqual(evaluate_ga_passport.compute_ga_decision(all_signed, vetoed), "NO-GO (NON-WAIVABLE DOMAIN VETO)")


if __name__ == "__main__":
    unittest.main()
