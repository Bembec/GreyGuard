"""P7.5 safe change management, step 3: index tool requests by org and time.

The impact preview (backend/app/policy_impact.py) aggregates one org's requests over a window;
without this index that is a scan of every org's requests. SQLite creates the same index at startup
(backend/app/database.py).
"""
from alembic import op

revision = "20261102_40"
down_revision = "20261102_39"
branch_labels = None
depends_on = None


def upgrade():
    op.execute('CREATE INDEX IF NOT EXISTS idx_tool_requests_org_time ON public.tool_requests (org_id, "timestamp")')


def downgrade():
    op.execute("DROP INDEX IF EXISTS public.idx_tool_requests_org_time")
