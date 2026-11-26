import pathlib
import subprocess
import sys
import unittest


class RepoArchaeologyTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]
        self.script = self.root / "scripts" / "repo_archaeology.py"

    def test_readonly_verify_baseline_succeeds_without_mutating_git(self):
        res = subprocess.run(
            [sys.executable, str(self.script), "--read-only", "--verify-baseline"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

    def test_adversarial_fabricated_competitor_or_ga_score_rejected(self):
        import repo_archaeology

        scorecard = repo_archaeology.load_parity_scorecard(
            self.root / "discovery" / "parity-scorecard.yaml"
        )
        tampered = dict(scorecard)
        tampered_caps = [dict(c) for c in scorecard["capabilities"]]
        tampered_caps[0]["as_is_score"] = 4
        tampered["capabilities"] = tampered_caps
        with self.assertRaises(ValueError):
            repo_archaeology.validate_parity_scorecard(tampered, self.root)

    def test_adversarial_undated_competitor_citation_rejected(self):
        import repo_archaeology

        scorecard = repo_archaeology.load_parity_scorecard(
            self.root / "discovery" / "parity-scorecard.yaml"
        )
        tampered = dict(scorecard)
        tampered_comps = [dict(c) for c in scorecard["comparators_cited"]]
        tampered_comps[0]["access_date"] = "unknown"
        tampered["comparators_cited"] = tampered_comps
        with self.assertRaises(ValueError):
            repo_archaeology.validate_parity_scorecard(tampered, self.root)


if __name__ == "__main__":
    unittest.main()
