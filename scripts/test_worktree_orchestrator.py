import pathlib
import subprocess
import sys
import unittest


class WorkforceOrchestratorTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_ownership_and_handoffs_pass(self):
        r1 = subprocess.run(
            [sys.executable, str(self.root / "scripts" / "worktree_orchestrator.py"), "--validate-ownership"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r1.returncode, 0, msg=r1.stdout + "\n" + r1.stderr)
        r2 = subprocess.run(
            [sys.executable, str(self.root / "scripts" / "verify_handoffs.py")],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r2.returncode, 0, msg=r2.stdout + "\n" + r2.stderr)

    def test_adversarial_overlapping_pod_globs_and_self_approval_rejected(self):
        import worktree_orchestrator

        bad_map = {
            "pods": [
                {"id": "P01", "globs": ["internal/service/"]},
                {"id": "P02", "globs": ["internal/service/crypto/"]},
                {"id": "P03", "globs": ["a/"]},
                {"id": "P04", "globs": ["b/"]},
                {"id": "P05", "globs": ["c/"]},
                {"id": "P06", "globs": ["d/"]},
            ]
        }
        with self.assertRaises(ValueError):
            worktree_orchestrator.validate_disjoint_pods(bad_map)
        with self.assertRaises(ValueError):
            worktree_orchestrator.verify_peer_review_gate("agent-A", "agent-A", 50)
        with self.assertRaises(ValueError):
            worktree_orchestrator.verify_peer_review_gate("agent-A", "verifier-B", 450)


if __name__ == "__main__":
    unittest.main()
