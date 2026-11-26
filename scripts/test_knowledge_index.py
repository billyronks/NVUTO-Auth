import pathlib
import subprocess
import sys
import unittest


class KnowledgeIndexWrapperTest(unittest.TestCase):
    def test_knowledge_links_and_groundedness_suite(self):
        root = pathlib.Path(__file__).resolve().parents[1]
        for cmd in (
            [sys.executable, str(root / "scripts" / "build_knowledge_index.py"), "--verify-links"],
            [sys.executable, str(root / "tests" / "knowledge" / "test_retrieval_groundedness.py")],
        ):
            res = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)


if __name__ == "__main__":
    unittest.main()

