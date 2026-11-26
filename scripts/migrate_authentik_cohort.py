"""Stage 0..4 Authentik cohort migration dry-run planner, duplicate-email quarantiner, and canary abort gate (Volume 21)."""

COHORT_STAGES = ["Stage-0-Internal", "Stage-1-5pct", "Stage-2-25pct", "Stage-3-100pct", "Stage-4-Stabilized"]


def plan_cohort_migration(records: list[dict]) -> dict:
    migrated = []
    quarantined = []
    seen_per_tenant: set[tuple[str, str]] = set()
    for rec in records:
        tenant = rec["tenant_id"].strip()
        email = rec["email"].strip().lower()
        key = (tenant, email)
        if key in seen_per_tenant or not rec.get("email_verified", False):
            quarantined.append({**rec, "reason": "duplicate_or_unverified_email"})
            continue
        seen_per_tenant.add(key)
        migrated.append({"subject_id": rec["subject_id"], "tenant_id": tenant, "email": email})
    return {"migrated": migrated, "quarantined": quarantined}


def evaluate_canary_promotion(current_stage: str, login_success_rate: float, p99_ms: float) -> tuple[str, str]:
    if login_success_rate < 0.995 or p99_ms > 500.0:
        return "ABORT_ROLLBACK_TO_AUTHENTIK", "SLO breach: instant <=15m traffic rollback triggered"
    idx = COHORT_STAGES.index(current_stage)
    next_stage = COHORT_STAGES[min(idx + 1, len(COHORT_STAGES) - 1)]
    return "PROMOTE", next_stage
