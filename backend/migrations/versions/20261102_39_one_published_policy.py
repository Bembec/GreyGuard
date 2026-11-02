"""P7.5 safe change management, step 2: at most one published policy version per organization.

Approval now archives the version it was based on and publishes the new one as a single
compare-and-swap (backend/app/policy_control.approve_policy). This index makes a second PUBLISHED
row impossible even if two approvals ever raced. Any duplicate that already exists is repaired
first: the highest version stays published (it is the one enforcement already used), the others are
archived, and each repair is recorded as a policy change event.
"""
from alembic import op

revision = "20261102_39"
down_revision = "20261102_38"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        WITH ranked AS (
            SELECT policy_id, org_id,
                   ROW_NUMBER() OVER (PARTITION BY org_id ORDER BY version_number DESC) AS position
            FROM public.policy_versions WHERE status = 'PUBLISHED'
        ), repaired AS (
            UPDATE public.policy_versions AS versions SET status = 'ARCHIVED'
            FROM ranked WHERE ranked.position > 1 AND versions.policy_id = ranked.policy_id AND versions.org_id = ranked.org_id
            RETURNING versions.policy_id, versions.org_id
        )
        INSERT INTO public.policy_change_events (policy_id, "timestamp", actor, event_type, note, org_id)
        SELECT policy_id, to_char(now() AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'), 'system',
               'ARCHIVED_DUPLICATE_PUBLISHED', 'A newer version was also published; only one published version may exist.', org_id
        FROM repaired
    """)
    op.execute("CREATE UNIQUE INDEX idx_policy_versions_one_published ON public.policy_versions (org_id) WHERE status = 'PUBLISHED'")


def downgrade():
    op.execute("DROP INDEX IF EXISTS public.idx_policy_versions_one_published")
