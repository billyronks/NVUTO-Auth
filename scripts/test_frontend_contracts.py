import pathlib
import shutil
import subprocess
import sys
import unittest


class FrontendContractsTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_typescript_sdk_matches_openapi(self):
        import generate_ts_sdk

        expected = generate_ts_sdk.generate(self.root)
        sdk_path = self.root / "sdk" / "typescript" / "nvuto-auth-client.ts"
        self.assertTrue(sdk_path.is_file(), "Missing sdk/typescript/nvuto-auth-client.ts")
        self.assertEqual(sdk_path.read_text(encoding="utf-8"), expected)

    def test_account_js_single_flight_refresh_mutex(self):
        js_src = (self.root / "internal" / "service" / "account.js").read_text(encoding="utf-8")
        self.assertIn("refreshInFlight", js_src)
        for banned in ("localStorage", "sessionStorage", "document.cookie"):
            self.assertNotIn(banned, js_src)
        node = shutil.which("node")
        if node:
            res = subprocess.run(
                [node, str(self.root / "tests" / "frontend" / "refresh_mutex_test.mjs")],
                cwd=self.root,
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()
