import pathlib
import subprocess
import sys
import unittest


class VerifyADRFitnessTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]
        self.script = self.root / "scripts" / "verify_adr_fitness.py"

    def test_adr_fitness_passes_on_repository(self):
        res = subprocess.run(
            [sys.executable, str(self.script)],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

    def test_adversarial_hydra_yugabytedb_manifest_rejected(self):
        import verify_adr_fitness

        with self.assertRaises(ValueError):
            verify_adr_fitness.check_adr004_manifests(
                {"compose.hydra.yaml": "DSN=postgres://hydra:pw@yugabyte-db:5433/hydra"}
            )

    def test_adversarial_public_hydra_admin_port_rejected(self):
        import verify_adr_fitness

        with self.assertRaises(ValueError):
            verify_adr_fitness.check_adr004_manifests(
                {"compose.hydra.yaml": 'ports:\n  - "0.0.0.0:4445:4445"'}
            )

    def test_adversarial_new_github_workflow_rejected(self):
        import verify_adr_fitness

        with self.assertRaises(ValueError):
            verify_adr_fitness.check_adr010_workflows({"ci.yml", "rogue-deploy.yml"})


if __name__ == "__main__":
    unittest.main()
