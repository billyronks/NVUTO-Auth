"""Verify 100% citation groundedness, Recall@5, DSAR purge hooks, and .env/secret rejection on the NVUTO-Auth knowledge index."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
import build_knowledge_index as bki  # noqa: E402


class RetrievalGroundednessTest(unittest.TestCase):
    def setUp(self):
        self.ontology = bki.load_ontology(ROOT / "knowledge" / "ontology.yaml")
        self.chunks = bki.build_chunks(ROOT)

    def test_citation_groundedness_and_recall_at_5(self):
        queries = [
            ("ADR-004 Ory Hydra PostgreSQL 18 YugabyteDB", "00-control/decisions-and-contradictions.md"),
            ("CONTRA-001 clock_timestamp refreshLockQuery", "knowledge/ontology.yaml"),
            ("Gates G0 G7 NO-GO GA_EVIDENCE", "docs/acceptance/gates-g0-g7-checklist.md"),
            ("bcrypt cost 12 AES-256-GCM", "docs/ARCHITECTURE.md"),
        ]
        for query, expected_path in queries:
            hits = bki.retrieve_hybrid(query, self.chunks, self.ontology, top_k=5)
            self.assertTrue(hits, f"Zero hits for {query}")
            for h in hits:
                self.assertTrue((ROOT / h["repo_path"]).is_file())
                self.assertTrue(h["sha256"])
                self.assertRegex(h["line_range"], r"^L\d+-L\d+$")
            hit_paths = {h["repo_path"] for h in hits}
            self.assertIn(expected_path, hit_paths, f"Expected {expected_path} in top-5 for {query}, got {hit_paths}")

    def test_adversarial_dotenv_and_private_key_rejected_and_dsar_purge(self):
        with self.assertRaises(ValueError):
            bki.assert_safe_for_indexing(".env.production", "DATABASE_URL=postgres://localhost/db")
        with self.assertRaises(ValueError):
            bki.assert_safe_for_indexing("docs/leak.md", "-----BEGIN PRIVATE KEY-----\nabc")

        sample = [{"chunk_id": "1", "text": "sub_erased_999"}, {"chunk_id": "2", "text": "clean architecture"}]
        purged = bki.purge_subject_from_index(sample, "sub_erased_999")
        self.assertEqual(len(purged), 1)
        self.assertEqual(purged[0]["chunk_id"], "2")


if __name__ == "__main__":
    unittest.main()

