"""Tests only: lift the policy evidence triggers for a test that tampers on purpose.

Some tests must rewrite a stored policy version, as someone with direct database access could, to
prove the tampering is detected (fingerprints, decision records). The triggers of P7.5 item 7 step 4
refuse that, so those tests lift them here and reinstall them at once. Production code has no way to
do this: it is not imported anywhere under backend/app (a test checks).
"""
from contextlib import contextmanager

from backend.app import database, db_compat, policy_control

TRIGGERS = (("policy_versions", "policy_versions_guard"), ("policy_change_events", "policy_change_events_append_only"))


@contextmanager
def triggers_lifted():
    """A connection on which the policy triggers are off; they are back when the block ends."""
    postgres = db_compat.backend_name() == "postgresql"
    with db_compat.connect(database.database_path) as connection:
        for table, trigger in TRIGGERS:
            connection.execute(f"ALTER TABLE {table} DISABLE TRIGGER {trigger} /* every org_id: test bypass */" if postgres
                               else f"DROP TRIGGER IF EXISTS {trigger} /* every org_id: test bypass */")
        try:
            yield connection
        finally:
            if postgres:
                for table, trigger in TRIGGERS:
                    connection.execute(f"ALTER TABLE {table} ENABLE TRIGGER {trigger} /* every org_id: test bypass */")
            else:
                policy_control.create_sqlite_triggers(connection)
