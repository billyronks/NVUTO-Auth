import json
import pathlib
import subprocess
import sys
import unittest


class ValidateRoadmapDAGTest(unittest.TestCase):
    def setUp(self):
        self.root = pathlib.Path(__file__).resolve().parents[1]

    def test_roadmap_dag_valid(self):
        res = subprocess.run(
            [sys.executable, str(self.root / "scripts" / "validate_roadmap_dag.py"), "--input", "roadmap/backlog-batches.json"],
            cwd=self.root,
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)

    def test_adversarial_cycle_and_unverified_done_rejected(self):
        import validate_roadmap_dag

        doc = json.loads((self.root / "roadmap" / "backlog-batches.json").read_text(encoding="utf-8"))
        cyclic = {"tickets": [dict(t) for t in doc["tickets"]]}
        cyclic["tickets"][0]["depends_on"] = ["TK-011"]
        with self.assertRaises(ValueError):
            validate_roadmap_dag.validate_dag(cyclic)

        fake_done = {"tickets": [dict(t) for t in doc["tickets"]]}
        fake_done["tickets"][-1]["status"] = "DONE"
        fake_done["tickets"][-1]["commit_ref"] = ""
        with self.assertRaises(ValueError):
            validate_roadmap_dag.validate_dag(fake_done)


if __name__ == "__main__":
    unittest.main()
