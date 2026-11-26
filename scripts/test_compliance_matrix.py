import pathlib
import subprocess
import sys
import unittest


class EvidenceAndComplianceTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_evidence_bundle_and_22_framework_compliance_pass(self):
        for script_args in (
            ["scripts/generate_evidence_bundle.py", "--verify"],
            ["scripts/verify_compliance_matrix.py"],
        ):
            res = subprocess.run([sys.executable, *script_args], cwd=self.root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

    def test_adversarial_fake_soc2_certificate_or_weak_ttl_rejected(self):
        import verify_compliance_matrix as vcm

        doc = vcm.load_control_matrix(self.root / "compliance" / "control-matrix.yaml")
        forged = {"external_certificates_claimed": 0, "baseline_floors": dict(doc["baseline_floors"]), "frameworks": [dict(f) for f in doc["frameworks"]]}
        forged["frameworks"][0]["posture"] = "CERTIFIED_TYPE_II"
        with self.assertRaises(ValueError):
            vcm.validate_compliance(forged, self.root)

        weak_ttl = {"external_certificates_claimed": 0, "baseline_floors": {**doc["baseline_floors"], "max_access_token_ttl_seconds": 3600}, "frameworks": doc["frameworks"]}
        with self.assertRaises(ValueError):
            vcm.validate_compliance(weak_ttl, self.root)


if __name__ == "__main__":
    unittest.main()

