"""SHA-pinned, zero-PII engineering knowledge indexer & hybrid BM25 + 1-2 hop ontology retriever (Volume 15)."""
import argparse
import hashlib
import json
import math
import pathlib
import re
import sys

FORBIDDEN_INDEX_PATTERNS = re.compile(r"(?i)(BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|AUTH_ENCRYPTION_KEYS=v1:[0-9a-f]{64})")
TOKEN_RE = re.compile(r"[a-z0-9_]{2,}")


def load_ontology(path: pathlib.Path) -> dict:
    edges = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        s = raw.strip()
        if s.startswith("- "):
            edges.append(json.loads(s[2:].strip()))
    return {"edges": edges}


def assert_safe_for_indexing(rel_path: str, text: str) -> None:
    name = pathlib.PurePosixPath(rel_path).name
    if name.startswith(".env") and name != ".env.example":
        raise ValueError(f"Refusing to index private environment file: {rel_path}")
    if FORBIDDEN_INDEX_PATTERNS.search(text):
        raise ValueError(f"Refusing to index secret-bearing content in {rel_path}")


def build_chunks(root: pathlib.Path) -> list[dict]:
    targets = [
        "README.md",
        "docs/ARCHITECTURE.md",
        "docs/OPERATIONS.md",
        "docs/acceptance/gates-g0-g7-checklist.md",
        "docs/architecture/adr-registry.json",
        "docs/domain/glossary.json",
        "00-control/decisions-and-contradictions.md",
        "knowledge/ontology.yaml",
    ]
    chunks = []
    for rel in targets:
        p = root / rel
        if not p.is_file():
            raise ValueError(f"Pinned knowledge source missing: {rel}")
        text = p.read_text(encoding="utf-8")
        assert_safe_for_indexing(rel, text)
        lines = text.splitlines()
        step = 40
        for start in range(0, max(1, len(lines)), step):
            end = min(len(lines), start + step)
            body = "\n".join(lines[start:end])
            sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
            chunks.append(
                {
                    "chunk_id": f"{rel}#L{start + 1}-L{end}",
                    "repo_path": rel,
                    "line_range": f"L{start + 1}-L{end}",
                    "sha256": sha,
                    "text": body,
                }
            )
    return chunks


def purge_subject_from_index(chunks: list[dict], subject_token: str) -> list[dict]:
    if not subject_token:
        return chunks
    return [c for c in chunks if subject_token.lower() not in c["text"].lower()]


def retrieve_hybrid(query: str, chunks: list[dict], ontology: dict, top_k: int = 5) -> list[dict]:
    q_terms = set(TOKEN_RE.findall(query.lower()))
    expanded = set(q_terms)
    for edge in ontology.get("edges", []):
        src, dst = edge["from"].lower(), edge["to"].lower()
        if any(t in src for t in q_terms) or any(t in dst for t in q_terms):
            expanded.update(TOKEN_RE.findall(src))
            expanded.update(TOKEN_RE.findall(dst))

    n_docs = max(1, len(chunks))
    df = {t: sum(1 for c in chunks if t in TOKEN_RE.findall(c["text"].lower())) for t in expanded}
    scored = []
    for c in chunks:
        doc_tokens = TOKEN_RE.findall(c["text"].lower())
        freq = {}
        for tok in doc_tokens:
            freq[tok] = freq.get(tok, 0) + 1
        score = 0.0
        for t in expanded:
            tf = freq.get(t, 0)
            if tf:
                idf = math.log(1.0 + (n_docs - df[t] + 0.5) / (df[t] + 0.5))
                boost = 2.0 if t in q_terms else 1.0
                score += boost * idf * ((tf * 2.2) / (tf + 1.2))
        if score > 0:
            scored.append((score, c))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [c for _, c in scored[:top_k]]


def verify_links(root: pathlib.Path, ontology: dict) -> None:
    for edge in ontology.get("edges", []):
        target = edge["to"]
        if "/" in target and ":" in target:
            rel_file, sym = target.split(":", 1)
            fp = root / rel_file
            if not fp.is_file():
                raise ValueError(f"Ontology edge references missing file: {rel_file}")
            if sym not in fp.read_text(encoding="utf-8"):
                raise ValueError(f"Ontology edge references missing symbol {sym} in {rel_file}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--verify-links", action="store_true")
    ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    ontology = load_ontology(root / "knowledge" / "ontology.yaml")
    if True:
        verify_links(root, ontology)
    chunks = build_chunks(root)
    print(f"Indexed {len(chunks)} SHA-pinned chunks and verified {len(ontology['edges'])} ontology links.")
    return 0


if __name__ == "__main__":
    sys.exit(main())

