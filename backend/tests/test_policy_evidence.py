"""P7.5 item 7, step 4: immutable policy evidence.

Design section 6 and the review's should-fix list (approved 2026-11-02):
- a version is fingerprinted at submit and at approval, with the decision records' own function,
  so "decided by version N" can be checked against exactly that content;
- what predates this is labelled ("upgrade", "seeded"), never passed off as approval-time;
- triggers: events are append-only; a version's identity never changes, its content is frozen
  once submitted, its status only moves forward, fingerprints and approval are written once;
- the org's change events form a hash chain: a rewritten or deleted event is detected;
- the change record export: any read role (also while offboarding), verifiable, and recorded.
"""
import importlib.util
import pathlib
import threading

import pytest

from backend.app import api, database, db_compat, decision_provenance, main, organizations, policy_control
from backend.tests.integrity_bypass import triggers_lifted
from backend.tests.test_agent_tenancy import tenants  # noqa: F401  (fixture)
from backend.tests.test_control_graph import make_auditor, warmed_client, world  # noqa: F401  (fixture)
from backend.tests.test_policy_safe_publish import approve, draft, events, published, submit, tools

OURS = organizations.DEFAULT_ORG_ID
ROOT = pathlib.Path(__file__).resolve().parents[2]


def version(policy_id, org_id=OURS):
    return policy_control.get_policy_version(policy_id, org_id=org_id)


def sql(statement, parameters=()):
    with db_compat.connect(database.database_path) as connection:
        connection.execute(statement, parameters)


def refused(statement, parameters=()):
    with pytest.raises(Exception) as error:
        sql(statement, parameters)
    return str(error.value)


def change(weight=7, author="author@x"):
    return draft(weights={tools()[0]: weight}, author=author)


# --- Fingerprints ----------------------------------------------------------------------------------

def test_a_version_is_fingerprinted_at_submit_and_at_approval_with_the_decision_records_function(world):
    pending = submit(change())
    stored = version(pending["policy_id"])
    assert stored["content_fingerprint"] == decision_provenance.policy_fingerprint(stored)
    assert stored["content_fingerprint_basis"] == "submit" and stored["approved_fingerprint"] is None
    approve(pending)
    stored = version(pending["policy_id"])
    assert stored["approved_fingerprint"] == stored["content_fingerprint"] and stored["approved_fingerprint_basis"] == "approval"
    note = next(item["note"] for item in policy_control.get_policy_history(pending["policy_id"], org_id=OURS)
                if item["event_type"] == "APPROVED_AND_PUBLISHED")
    assert stored["approved_fingerprint"] in note


def test_a_decision_under_a_published_version_carries_its_approved_fingerprint(world):
    api.register_agent_identity(api.AgentRegistration(agent_name="a1", scopes=["read_file"]), world["ours"])
    approve(submit(change()))
    request = main.submit_tool_request("a1", "read_file", "note.txt", {"content": "x"})
    record = decision_provenance.get_decision_records([request["request_id"]], org_id=OURS)[request["request_id"]]
    assert record["policy_fingerprint"] == published()["approved_fingerprint"]


def test_the_seeded_first_version_is_labelled_seeded(world):
    first = next(v for v in policy_control.list_policy_versions(org_id=OURS) if v["version_number"] == 1)
    assert first["content_fingerprint_basis"] == first["approved_fingerprint_basis"] == "seeded"
    assert first["content_fingerprint"] == decision_provenance.policy_fingerprint(first) and first["fingerprinted_at_upgrade"] is None


def test_drafts_carry_no_fingerprint_until_submitted(world):
    assert version(change()["policy_id"])["content_fingerprint"] is None


def test_content_changed_after_submit_cannot_be_approved(world):
    pending = submit(change())
    with triggers_lifted() as connection:  # someone with direct database access, past the triggers
        connection.execute("UPDATE policy_versions SET max_risk_score = 1 WHERE policy_id = ? AND org_id = ?", (pending["policy_id"], OURS))
    with pytest.raises(policy_control.ApprovalRefused) as error:
        approve(pending)
    assert error.value.code == "fingerprint_mismatch"
    assert version(pending["policy_id"])["status"] == "PENDING_APPROVAL"


# --- Triggers --------------------------------------------------------------------------------------

def test_a_submitted_versions_content_and_identity_are_frozen(world):
    pending = submit(change())
    where = (pending["policy_id"], OURS)
    assert "content is immutable" in refused("UPDATE policy_versions SET permissions_json = '{}' WHERE policy_id = ? AND org_id = ?", where)
    assert "content is immutable" in refused("UPDATE policy_versions SET change_summary = 'x' WHERE policy_id = ? AND org_id = ?", where)
    assert "identity is immutable" in refused("UPDATE policy_versions SET created_by = 'someone' WHERE policy_id = ? AND org_id = ?", where)
    assert "identity is immutable" in refused("UPDATE policy_versions SET supersedes_policy_id = NULL WHERE policy_id = ? AND org_id = ?", where)


def test_a_draft_may_still_be_edited_but_not_reassigned(world):
    editable = change()
    updated = policy_control.update_policy_draft(editable["policy_id"], editable["permissions"], {**editable["risk_weights"], tools()[0]: 3},
                                                 editable["max_blocked_attempts"], editable["max_risk_score"], "edited", "author@x", org_id=OURS)
    assert updated["risk_weights"][tools()[0]] == 3
    assert "identity is immutable" in refused("UPDATE policy_versions SET created_by = 'someone' WHERE policy_id = ? AND org_id = ?",
                                              (editable["policy_id"], OURS))


@pytest.mark.parametrize("start,target", [("DRAFT", "PUBLISHED"), ("PUBLISHED", "PENDING_APPROVAL"), ("ARCHIVED", "PUBLISHED"),
                                          ("REJECTED", "PENDING_APPROVAL")])
def test_status_only_moves_forward(world, start, target):
    subject = change()
    if start != "DRAFT":
        subject = submit(subject)
    if start in ("PUBLISHED", "ARCHIVED"):
        approve(subject)
    if start == "ARCHIVED":
        approve(submit(change(weight=8, author="other@x")))
    if start == "REJECTED":
        policy_control.reject_policy(subject["policy_id"], "approver@x", "not this one", org_id=OURS)
    assert version(subject["policy_id"])["status"] == start
    assert "may not move" in refused("UPDATE policy_versions SET status = ? WHERE policy_id = ? AND org_id = ?", (target, subject["policy_id"], OURS))


def test_fingerprints_and_approval_are_written_once(world):
    approved = submit(change())
    approve(approved)
    where = (approved["policy_id"], OURS)
    for column in ("approved_fingerprint", "content_fingerprint", "approved_by", "published_at"):
        assert "written once" in refused(f"UPDATE policy_versions SET {column} = 'forged' WHERE policy_id = ? AND org_id = ?", where)


def test_events_are_append_only_but_an_org_can_still_be_deleted(world):
    pending = submit(change())
    assert "append-only" in refused("UPDATE policy_change_events SET note = 'rewritten' WHERE policy_id = ? AND org_id = ?", (pending["policy_id"], OURS))
    sql("DELETE FROM policy_test_cases WHERE org_id = ?", (OURS,))
    sql("DELETE FROM policy_change_events WHERE policy_id = ? AND org_id = ?", (pending["policy_id"], OURS))
    sql("DELETE FROM policy_versions WHERE policy_id = ? AND org_id = ?", (pending["policy_id"], OURS))  # as org deletion does


def test_the_test_bypass_is_never_reachable_from_production_code():
    offenders = [path.name for path in (ROOT / "backend" / "app").rglob("*.py") if "integrity_bypass" in path.read_text()]
    assert offenders == []


# --- The hash chain --------------------------------------------------------------------------------

def test_every_event_is_chained_and_the_chain_verifies(world):
    approve(submit(change()))
    result = policy_control.verify_policy_chain(org_id=OURS)
    assert result["intact"] and result["events_checked"] >= 4 and result["unchained"] == 0
    assert result["head"] == events_with_hashes()[-1]["event_hash"]


def events_with_hashes(org_id=OURS):
    with db_compat.connect(database.database_path) as connection:
        connection.row_factory = db_compat.Row
        return [dict(row) for row in connection.execute("SELECT * FROM policy_change_events WHERE org_id = ? ORDER BY event_id", (org_id,))]


def test_a_rewritten_event_breaks_the_chain_there(world):
    approve(submit(change()))
    target = events_with_hashes()[2]
    with triggers_lifted() as connection:
        connection.execute("UPDATE policy_change_events SET actor = 'someone-else' WHERE event_id = ? AND org_id = ?", (target["event_id"], OURS))
    result = policy_control.verify_policy_chain(org_id=OURS)
    assert not result["intact"] and result["first_break_event_id"] == target["event_id"] and "rewritten" in result["reason"]


def test_a_deleted_event_breaks_the_chain_after_it(world):
    approve(submit(change()))
    chain = events_with_hashes()
    sql("DELETE FROM policy_change_events WHERE event_id = ? AND org_id = ?", (chain[1]["event_id"], OURS))
    result = policy_control.verify_policy_chain(org_id=OURS)
    assert not result["intact"] and result["first_break_event_id"] == chain[2]["event_id"] and "deleted" in result["reason"]


def test_each_org_has_its_own_chain(world):
    submit(change())
    submit(draft(weights={tools(world["other_org"])[0]: 5}, org_id=world["other_org"]), org_id=world["other_org"])
    first = events_with_hashes()[0]
    with triggers_lifted() as connection:
        connection.execute("UPDATE policy_change_events SET note = 'x' WHERE event_id = ? AND org_id = ?", (first["event_id"], OURS))
    assert not policy_control.verify_policy_chain(org_id=OURS)["intact"]
    assert policy_control.verify_policy_chain(org_id=world["other_org"])["intact"]
    assert events_with_hashes(world["other_org"])[0]["previous_hash"] == policy_control.GENESIS_HASH


@pytest.mark.skipif(db_compat.backend_name() != "sqlite", reason="one SQLite file shared by threads; PostgreSQL serializes with an advisory lock")
def test_concurrent_writers_never_fork_the_chain(world):
    pending = submit(change())

    def write(index):
        with policy_control.connect() as connection:
            policy_control.add_policy_event(connection, pending["policy_id"], f"writer{index}", "NOTE", str(index), org_id=OURS)

    threads = [threading.Thread(target=write, args=(index,)) for index in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert policy_control.verify_policy_chain(org_id=OURS)["intact"]


# --- What predates step 4 ------------------------------------------------------------------------

@pytest.mark.skipif(db_compat.backend_name() != "sqlite", reason="PostgreSQL backfills in migration 20261102_41 (rehearsed)")
def test_an_upgrade_labels_what_it_fingerprints_and_chains(world):
    approve(submit(change()))
    pending = submit(change(weight=8, author="other@x"))
    with triggers_lifted() as connection:  # back to how a database looked before step 4
        connection.execute("UPDATE policy_versions SET content_fingerprint = NULL, content_fingerprint_basis = NULL, approved_fingerprint = NULL, "
                           "approved_fingerprint_basis = NULL WHERE org_id = ?", (OURS,))
        connection.execute("UPDATE policy_change_events SET previous_hash = NULL, event_hash = NULL WHERE org_id = ?", (OURS,))
    with db_compat.connect(database.database_path) as connection:  # a database from before step 4 has no triggers
        connection.execute("DROP TRIGGER IF EXISTS policy_versions_guard /* every org_id: test */")
        connection.execute("DROP TRIGGER IF EXISTS policy_change_events_append_only /* every org_id: test */")
    policy_control.install_integrity_guards()
    upgraded = version(pending["policy_id"])
    assert upgraded["content_fingerprint_basis"] == "upgrade" and upgraded["fingerprinted_at_upgrade"] and upgraded["approved_fingerprint"] is None
    current = published()
    assert current["approved_fingerprint_basis"] == "upgrade" and current["approved_fingerprint"] == decision_provenance.policy_fingerprint(current)
    first = next(v for v in policy_control.list_policy_versions(org_id=OURS) if v["version_number"] == 1)
    assert first["content_fingerprint_basis"] == "seeded"
    result = policy_control.verify_policy_chain(org_id=OURS)
    assert result["intact"] and result["unchained"] == 0 and result["chained_at_upgrade"]
    assert "written once" in refused("UPDATE policy_versions SET content_fingerprint = 'x' WHERE policy_id = ? AND org_id = ?", (pending["policy_id"], OURS))


def test_the_migration_hashes_exactly_as_the_application_does():
    spec = importlib.util.spec_from_file_location("m41", ROOT / "backend/migrations/versions/20261102_41_policy_evidence_integrity.py")
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    class Row:
        policy_id, version_number, org_id = "p1", 3, "org_x"
        permissions_json, risk_weights_json = '{"b": "ASK", "a": "ALLOW"}', '{"a": 0, "b": 10}'
        max_blocked_attempts, max_risk_score = 3, 100
        timestamp, actor, event_type, note = "2026-11-02T10:00:00+00:00", "admin-1", "SUBMITTED_FOR_APPROVAL", "note"

    as_version = {"policy_id": "p1", "version_number": 3, "permissions": {"a": "ALLOW", "b": "ASK"}, "risk_weights": {"a": 0, "b": 10},
                  "max_blocked_attempts": 3, "max_risk_score": 100}
    assert migration._fingerprint(Row) == policy_control.content_fingerprint(as_version) == decision_provenance.policy_fingerprint(as_version)
    assert migration._event_hash("f" * 64, Row) == policy_control.event_hash("f" * 64, "org_x", "p1", Row.timestamp, "admin-1", Row.event_type, "note")
    assert migration.SET_ONCE == ("submitted_at", "approved_by", "approved_at", "published_at", *policy_control.FINGERPRINT_COLUMNS)


# --- The change record export ----------------------------------------------------------------------

def test_an_auditor_exports_a_verifiable_change_record_and_the_export_is_recorded(world):
    pending = submit(change())
    approve(pending)
    token = make_auditor()
    client = warmed_client({"X-Admin-Pin": token})
    response = client.post(f"/policy-versions/{pending['policy_id']}/change-record", headers={"X-Admin-Pin": token})
    assert response.status_code == 200
    record = response.json()
    canonical = policy_control._canonical
    import hashlib
    for name, part in record["parts"].items():
        assert hashlib.sha256(canonical(part).encode()).hexdigest() == record["manifest"]["parts"][name]
    assert hashlib.sha256(canonical(record["manifest"]["parts"]).encode()).hexdigest() == record["manifest"]["record"]
    parts = record["parts"]
    assert parts["version"]["approved_fingerprint"] == version(pending["policy_id"])["approved_fingerprint"]
    assert parts["change"]["against"] == "its base" and parts["change"]["rules"]
    assert parts["chain"]["intact"] is True
    # Anyone can re-verify the exported events' links from the record alone.
    previous = parts["events"][0]["previous_hash"]
    for event in parts["events"]:
        assert event["previous_hash"] == previous or event is parts["events"][0]
        assert event["event_hash"] == policy_control.event_hash(event["previous_hash"], OURS, pending["policy_id"], event["timestamp"],
                                                                event["actor"], event["event_type"], event["note"])
        previous = event["event_hash"]
    exported = [event for event in policy_control.get_policy_history(pending["policy_id"], org_id=OURS) if event["event_type"] == "EXPORTED"]
    assert len(exported) == 1 and record["manifest"]["record"] in exported[0]["note"]
    assert policy_control.verify_policy_chain(org_id=OURS)["intact"]
    assert client.get("/policy-versions/integrity", headers={"X-Admin-Pin": token}).json()["intact"] is True


def test_another_orgs_version_cannot_be_exported(world):
    theirs = draft(weights={tools(world["other_org"])[0]: 5}, org_id=world["other_org"])
    client = warmed_client({"X-Admin-Pin": world["ours"]})
    assert client.post(f"/policy-versions/{theirs['policy_id']}/change-record", headers={"X-Admin-Pin": world["ours"]}).status_code == 404
    assert events(theirs["policy_id"], org_id=world["other_org"]) == ["DRAFT_CREATED"]


def test_exporting_stays_possible_while_offboarding_and_drafting_does_not(world):
    other = world["other_org"]
    theirs = draft(weights={tools(other)[0]: 5}, org_id=other)
    sql("UPDATE organizations SET status = 'OFFBOARDING' WHERE org_id = ?", (other,))
    client = warmed_client({"X-Admin-Pin": world["theirs"]})
    headers = {"X-Admin-Pin": world["theirs"]}
    assert client.post(f"/policy-versions/{theirs['policy_id']}/change-record", headers=headers).status_code == 200
    current = policy_control.get_published_policy(org_id=other)
    refused_draft = client.post("/policy-versions/drafts", headers=headers, json={
        "permissions": current["permissions"], "risk_weights": current["risk_weights"], "max_blocked_attempts": 3,
        "max_risk_score": 100, "change_summary": "should not be allowed"})
    assert refused_draft.status_code == 403
