import pathlib
import subprocess
import sys
import unittest


class DeploymentCutoverTest(unittest.TestCase):
    def test_preflight_dry_run_and_canary_abort_and_quarantine(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        res = subprocess.run(
            [sys.executable, str(root / "scripts" / "deploy_preflight.py"), "--dry-run"],
            cwd=root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

        import deploy_preflight
        import migrate_authentik_cohort as mac

        with self.assertRaises(ValueError):
            deploy_preflight.verify_preflight(
                {
                    "PUBLIC_URL": "https://auth.nvuto.example",
                    "DATABASE_URL": "postgres://postgres:pw@db.internal:5432/auth?sslmode=verify-full",
                    "BACKUP_AGE_MINUTES": 10,
                    "ROLLBACK_RTO_MINUTES": 5,
                }
            )

        plan = mac.plan_cohort_migration(
            [
                {"subject_id": "u1", "tenant_id": "t1", "email": "Alice@Example.com", "email_verified": True},
                {"subject_id": "u2", "tenant_id": "t1", "email": "alice@example.com", "email_verified": True},
                {"subject_id": "u3", "tenant_id": "t1", "email": "unverified@example.com", "email_verified": False},
            ]
        )
        self.assertEqual(len(plan["migrated"]), 1)
        self.assertEqual(len(plan["quarantined"]), 2)

        verdict, _ = mac.evaluate_canary_promotion("Stage-1-5pct", login_success_rate=0.98, p99_ms=120.0)
        self.assertEqual(verdict, "ABORT_ROLLBACK_TO_AUTHENTIK")


if __name__ == "__main__":
    unittest.main()
