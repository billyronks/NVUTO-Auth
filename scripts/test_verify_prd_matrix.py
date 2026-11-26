import pathlib
import subprocess
import sys
import tempfile
import unittest


class VerifyPRDMatrixTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]
        self.script = self.root / "scripts" / "verify_prd_matrix.py"

    def test_strict_verification_passes_on_repository(self):
        res = subprocess.run(
            [sys.executable, str(self.script), "--strict"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

    def test_adversarial_fabricated_ga_claim_rejected(self):
        import verify_prd_matrix

        matrix = verify_prd_matrix.load_yaml_document(
            self.root / "docs" / "acceptance" / "prd-acceptance-matrix.yaml"
        )
        tampered = dict(matrix)
        tampered_reqs = [dict(r) for r in matrix["requirements"]]
        tampered_reqs[0]["evidence_state"] = "GA_CERTIFIED"
        tampered["requirements"] = tampered_reqs
        with self.assertRaises(ValueError):
            verify_prd_matrix.validate_prd_matrix(tampered, self.root)

    def test_adversarial_standalone_route_removal_rejected(self):
        import verify_prd_matrix

        contract = verify_prd_matrix.load_json(self.root / "openapi.json")
        tampered = dict(contract)
        tampered["paths"] = dict(contract["paths"])
        tampered["paths"].pop("/api/v1/auth/me", None)
        with self.assertRaises(ValueError):
            verify_prd_matrix.validate_standalone_contract_guard(tampered, self.root)


if __name__ == "__main__":
    unittest.main()

