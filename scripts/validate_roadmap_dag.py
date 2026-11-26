"""Critical-path roadmap topological DAG validator, Sprint-1 CONTRA-001..007 check, and Git commit-backed DONE verifier (Volume 16)."""
import argparse
import collections
import json
import os
import pathlib
import subprocess
import sys


def validate_dag(doc: dict, root: pathlib.Path | None = None) -> list[str]:
    tickets = doc.get("tickets", [])
    if not tickets:
        raise ValueError("Backlog tickets empty")
    by_id = {}
    indegree = {}
    adj = collections.defaultdict(list)
    sprint1_contras = set()

    for t in tickets:
        tid = t["id"]
        if tid in by_id:
            raise ValueError(f"Duplicate ticket ID: {tid}")
        by_id[tid] = t
        indegree[tid] = 0
        if t.get("sprint") == 1:
            sprint1_contras.update(t.get("contradictions", []))
        if t.get("status") == "DONE":
            ref = t.get("commit_ref", "")
            if not ref:
                raise ValueError(f"{tid}: status DONE forbidden without commit_ref")
            if root is not None and (root / ".git").exists():
                env = {**os.environ, "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*"}
                chk = subprocess.run(["git", "-C", str(root), "rev-parse", "--verify", f"{ref}^{{commit}}"], capture_output=True, env=env)
                if chk.returncode != 0:
                    raise ValueError(f"{tid}: unverified commit_ref {ref!r}")

    for t in tickets:
        tid = t["id"]
        for dep in t.get("depends_on", []):
            if dep not in by_id:
                raise ValueError(f"{tid}: unknown dependency {dep}")
            adj[dep].append(tid)
            indegree[tid] += 1

    queue = collections.deque(sorted(tid for tid, deg in indegree.items() if deg == 0))
    order = []
    while queue:
        cur = queue.popleft()
        order.append(cur)
        for nxt in sorted(adj[cur]):
            indegree[nxt] -= 1
            if indegree[nxt] == 0:
                queue.append(nxt)

    if len(order) != len(tickets):
        raise ValueError("Circular dependency detected in roadmap DAG")

    required_contras = {f"CONTRA-00{i}" for i in range(1, 8)}
    if required_contras - sprint1_contras:
        raise ValueError(f"Sprint 1 missing baseline contradictions: {sorted(required_contras - sprint1_contras)}")
    return order


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="roadmap/backlog-batches.json")
    args = ap.parse_args(argv)
    root = pathlib.Path(__file__).resolve().parents[1]
    doc = json.loads((root / args.input).read_text(encoding="utf-8"))
    order = validate_dag(doc, root)
    print(f"Validated acyclic roadmap DAG ({len(order)} batches) and Sprint-1 CONTRA-001..007 coverage.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
