import pathlib
import unittest


class CrossPlatformCITest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_contra007_os_aware_binaries_and_non_mutating_gofmt(self):
        check_src = (self.root / "scripts" / "check.py").read_text(encoding="utf-8")
        self.assertNotIn("'.cache/nvuto-auth.exe'", check_src)
        self.assertNotIn("'gofmt','-w'", check_src)
        self.assertNotIn("'gofmt', '-w'", check_src)
        self.assertIn("'gofmt', '-l'", check_src)
        self.assertIn("--no-mutate", check_src)

        for script_name in ("verify_package.py", "integration.py", "example_smoke.py"):
            src = (self.root / "scripts" / script_name).read_text(encoding="utf-8")
            self.assertNotIn("nvuto-auth.exe'", src)
            self.assertNotIn("product-app.exe'", src)

    def test_helm_and_terraform_enforce_adr004_and_cis_uid65532(self):
        values = (self.root / "infra" / "helm" / "nvuto-auth" / "values.yaml").read_text(encoding="utf-8")
        self.assertIn("runAsUser: 65532", values)
        self.assertIn("readOnlyRootFilesystem: true", values)
        self.assertIn("databaseEngine: postgresql-18", values)
        self.assertNotIn("yugabyte", values.lower())


if __name__ == "__main__":
    unittest.main()

