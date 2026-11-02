"""P7.5 safe change management, step 4: fingerprints, a hash chain, and append-only triggers.

- policy_versions gains content_fingerprint (taken at submit) and approved_fingerprint (at approval),
  each with its basis. Versions that predate this are fingerprinted here and labelled "upgrade"
  (an org's imported first version: "seeded"), never as if taken at submit or approval.
- policy_change_events gains previous_hash and event_hash: a chain per org. Existing events are
  chained here, in order, and labelled chained_at_upgrade.
- Triggers: events refuse UPDATE; a version's identity never changes, its content is frozen once it
  leaves DRAFT, its status only moves forward, and fingerprints and approval columns are written
  once. DELETE stays possible, for organization deletion.

The hashes must equal backend/app/policy_control.content_fingerprint and event_hash exactly; they are
inlined because migrations do not import application code (the rehearsal checks them against it).
"""
import hashlib
import json
from datetime import datetime, timezone

import sqlalchemy as sa
from alembic import op

revision = "20261102_41"
down_revision = "20261102_40"
branch_labels = None
depends_on = None

GENESIS_HASH = "0" * 64


def _canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)


def _fingerprint(row):
    return hashlib.sha256(_canonical({
        "policy_id": row.policy_id, "version_number": row.version_number,
        "permissions": json.loads(row.permissions_json), "risk_weights": json.loads(row.risk_weights_json),
        "max_blocked_attempts": row.max_blocked_attempts, "max_risk_score": row.max_risk_score,
    }).encode()).hexdigest()


def _event_hash(previous, row):
    body = _canonical({"org_id": row.org_id, "policy_id": row.policy_id, "timestamp": row.timestamp, "actor": row.actor,
                       "event_type": row.event_type, "note": row.note})
    return hashlib.sha256(f"{previous}:{body}".encode()).hexdigest()


IDENTITY = ("policy_id", "version_number", "org_id", "created_by", "created_at", "supersedes_policy_id")
CONTENT = ("permissions_json", "risk_weights_json", "max_blocked_attempts", "max_risk_score", "change_summary")
SET_ONCE = ("submitted_at", "approved_by", "approved_at", "published_at", "content_fingerprint", "content_fingerprint_basis",
            "approved_fingerprint", "approved_fingerprint_basis", "fingerprinted_at_upgrade")


def upgrade():
    for column in ("content_fingerprint", "content_fingerprint_basis", "approved_fingerprint", "approved_fingerprint_basis",
                   "fingerprinted_at_upgrade"):
        op.execute(f"ALTER TABLE public.policy_versions ADD COLUMN {column} text")
    for column in ("previous_hash", "event_hash", "chained_at_upgrade"):
        op.execute(f"ALTER TABLE public.policy_change_events ADD COLUMN {column} text")

    bind = op.get_bind()
    now = datetime.now(timezone.utc).isoformat()
    for row in bind.execute(sa.text("SELECT * FROM public.policy_versions WHERE status <> 'DRAFT' ORDER BY org_id, version_number")):
        seeded = row.created_by == "SYSTEM_MIGRATION" and row.version_number == 1
        basis = "seeded" if seeded else "upgrade"
        fingerprint = _fingerprint(row)
        approved = row.status in ("PUBLISHED", "ARCHIVED")
        bind.execute(sa.text(
            "UPDATE public.policy_versions SET content_fingerprint = :f, content_fingerprint_basis = :b, approved_fingerprint = :a, "
            "approved_fingerprint_basis = :ab, fingerprinted_at_upgrade = :at WHERE policy_id = :id AND org_id = :org"),
            {"f": fingerprint, "b": basis, "a": fingerprint if approved else None, "ab": basis if approved else None,
             "at": None if seeded else now, "id": row.policy_id, "org": row.org_id})
    heads = {}
    for row in bind.execute(sa.text("SELECT event_id, org_id, policy_id, \"timestamp\", actor, event_type, note "
                                    "FROM public.policy_change_events ORDER BY event_id")):
        previous = heads.get(row.org_id, GENESIS_HASH)
        link = _event_hash(previous, row)
        bind.execute(sa.text("UPDATE public.policy_change_events SET previous_hash = :p, event_hash = :h, chained_at_upgrade = :at "
                             "WHERE event_id = :id AND org_id = :org"),
                     {"p": previous, "h": link, "at": now, "id": row.event_id, "org": row.org_id})
        heads[row.org_id] = link

    op.execute("CREATE INDEX idx_policy_change_events_org ON public.policy_change_events (org_id, event_id)")
    differs = lambda columns: " OR ".join(f"NEW.{c} IS DISTINCT FROM OLD.{c}" for c in columns)  # noqa: E731
    once = " OR ".join(f"(OLD.{c} IS NOT NULL AND NEW.{c} IS DISTINCT FROM OLD.{c})" for c in SET_ONCE)
    op.execute(f"""
        CREATE FUNCTION public.policy_versions_guard() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF {differs(IDENTITY)} THEN
                RAISE EXCEPTION 'policy version identity is immutable';
            END IF;
            IF OLD.status <> 'DRAFT' AND ({differs(CONTENT)}) THEN
                RAISE EXCEPTION 'policy version content is immutable once submitted';
            END IF;
            IF NEW.status IS DISTINCT FROM OLD.status AND NOT (
                (OLD.status = 'DRAFT' AND NEW.status IN ('PENDING_APPROVAL', 'SUPERSEDED'))
                OR (OLD.status = 'PENDING_APPROVAL' AND NEW.status IN ('PUBLISHED', 'REJECTED', 'SUPERSEDED'))
                OR (OLD.status = 'PUBLISHED' AND NEW.status = 'ARCHIVED')) THEN
                RAISE EXCEPTION 'policy version status may not move this way';
            END IF;
            IF {once} THEN
                RAISE EXCEPTION 'policy version fingerprints and approval are written once';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("CREATE TRIGGER policy_versions_guard BEFORE UPDATE ON public.policy_versions "
               "FOR EACH ROW EXECUTE FUNCTION public.policy_versions_guard()")
    op.execute("""
        CREATE FUNCTION public.policy_change_events_append_only() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            RAISE EXCEPTION 'policy change events are append-only';
        END;
        $$
    """)
    op.execute("CREATE TRIGGER policy_change_events_append_only BEFORE UPDATE ON public.policy_change_events "
               "FOR EACH ROW EXECUTE FUNCTION public.policy_change_events_append_only()")


def downgrade():
    op.execute("DROP TRIGGER IF EXISTS policy_change_events_append_only ON public.policy_change_events")
    op.execute("DROP FUNCTION IF EXISTS public.policy_change_events_append_only()")
    op.execute("DROP TRIGGER IF EXISTS policy_versions_guard ON public.policy_versions")
    op.execute("DROP FUNCTION IF EXISTS public.policy_versions_guard()")
    op.execute("DROP INDEX IF EXISTS public.idx_policy_change_events_org")
    for column in ("previous_hash", "event_hash", "chained_at_upgrade"):
        op.execute(f"ALTER TABLE public.policy_change_events DROP COLUMN IF EXISTS {column}")
    for column in ("content_fingerprint", "content_fingerprint_basis", "approved_fingerprint", "approved_fingerprint_basis",
                   "fingerprinted_at_upgrade"):
        op.execute(f"ALTER TABLE public.policy_versions DROP COLUMN IF EXISTS {column}")
