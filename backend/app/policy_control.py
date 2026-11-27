"""GreyGuard policy versioning and change-control storage."""

import hashlib
import json
from . import db_compat as sqlite3
from datetime import datetime, timezone
from uuid import uuid4

from .database import database_path


POLICY_STATUSES = {
    "DRAFT",
    "PENDING_APPROVAL",
    "PUBLISHED",
    "ARCHIVED",
    "REJECTED",
    "SUPERSEDED",  # replaced by a rebased draft (P7.5 item 7)
}

# Events that make an administrator part of a change: they may not approve it (four-eyes).
AUTHORING_EVENTS = ("DRAFT_CREATED", "DRAFT_UPDATED", "SUBMITTED_FOR_APPROVAL", "REBASED")
CONTENT_FIELDS = ("permissions", "risk_weights", "max_blocked_attempts", "max_risk_score")


class ApprovalRefused(ValueError):
    """A change that may not be published as it is. `code` says why, for the interface."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def policy_content(version):
    """What a version enforces: never its id, number, status or authors."""
    return {field: version[field] for field in CONTENT_FIELDS}


# --- Evidence integrity (P7.5 item 7, step 4) -------------------------------------------------------
# A version's content is fingerprinted when it is submitted and again when it is approved, with the
# function decision records already use (decision_provenance.policy_fingerprint), so "decided by
# version 6" can be checked against exactly this content. Rows that predate this are labelled
# "upgrade" (or "seeded" for an org's first, imported version), never passed off as approval-time.
# policy_change_events form a hash chain per org: deleting or rewriting an event breaks it.
# Triggers (SQLite here, PostgreSQL migration 20261102_41) refuse UPDATE of an event and of a
# submitted version's content; DELETE stays possible for organization deletion.

GENESIS_HASH = "0" * 64
FINGERPRINT_COLUMNS = {
    "content_fingerprint": "TEXT", "content_fingerprint_basis": "TEXT",
    "approved_fingerprint": "TEXT", "approved_fingerprint_basis": "TEXT",
    "fingerprinted_at_upgrade": "TEXT",
}
CHAIN_COLUMNS = {"previous_hash": "TEXT", "event_hash": "TEXT", "chained_at_upgrade": "TEXT"}


def _canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, default=str)


def content_fingerprint(version):
    """decision_provenance.policy_fingerprint, inlined so this module stays import-light (a test
    pins the two together)."""
    return hashlib.sha256(_canonical({
        "policy_id": version.get("policy_id"), "version_number": version.get("version_number"),
        "permissions": version.get("permissions", {}), "risk_weights": version.get("risk_weights", {}),
        "max_blocked_attempts": version.get("max_blocked_attempts"), "max_risk_score": version.get("max_risk_score"),
    }).encode()).hexdigest()


def event_hash(previous_hash, org_id, policy_id, timestamp, actor, event_type, note):
    """One link of an org's policy change chain."""
    body = _canonical({"org_id": org_id, "policy_id": policy_id, "timestamp": timestamp, "actor": actor,
                       "event_type": event_type, "note": note})
    return hashlib.sha256(f"{previous_hash}:{body}".encode()).hexdigest()


def _lock_chain(connection, org_id):
    """Serialize writers of one org's chain, so two events never link to the same predecessor."""
    if sqlite3.backend_name() == "postgresql":
        connection.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", (f"greyguard.policy_change_chain:{org_id}",))
    elif not connection.in_transaction:
        connection.execute("BEGIN IMMEDIATE")  # SQLite: take the write lock before reading the chain head


def verify_policy_chain(*, org_id):
    """Recompute an org's policy change chain. A rewritten or deleted event breaks it; removing the
    most recent events is detectable only against a head hash recorded earlier (exports carry it)."""
    with connect() as connection:
        rows = connection.execute(
            "SELECT event_id, policy_id, timestamp, actor, event_type, note, previous_hash, event_hash, chained_at_upgrade "
            "FROM policy_change_events WHERE org_id = ? ORDER BY event_id", (org_id,)).fetchall()
    expected, checked, unchained, upgraded = GENESIS_HASH, 0, 0, None
    for row in rows:
        if row["event_hash"] is None:
            unchained += 1
            continue
        recomputed = event_hash(row["previous_hash"], org_id, row["policy_id"], row["timestamp"], row["actor"], row["event_type"], row["note"])
        if row["previous_hash"] != expected or row["event_hash"] != recomputed:
            return {"intact": False, "events_checked": checked, "first_break_event_id": row["event_id"],
                    "reason": "linked to a different previous event (one was deleted or reordered)" if row["previous_hash"] != expected
                    else "its content no longer matches its hash (it was rewritten)",
                    "unchained": unchained, "chained_at_upgrade": upgraded, "head": expected}
        upgraded = row["chained_at_upgrade"] or upgraded
        expected, checked = row["event_hash"], checked + 1
    return {"intact": True, "events_checked": checked, "first_break_event_id": None, "reason": None,
            "unchained": unchained, "chained_at_upgrade": upgraded, "head": expected}


def utc_now():
    """Return a consistent UTC timestamp."""

    return datetime.now(timezone.utc).isoformat()


def connect():
    """Open the GreyGuard database with named columns."""

    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")

    return connection


def serialize_policy(row):
    """Convert a stored policy row into API-safe data."""

    if row is None:
        return None

    return {
        "policy_id": row["policy_id"],
        "version_number": row["version_number"],
        "status": row["status"],
        "permissions": json.loads(row["permissions_json"]),
        "risk_weights": json.loads(row["risk_weights_json"]),
        "max_blocked_attempts": row["max_blocked_attempts"],
        "max_risk_score": row["max_risk_score"],
        "change_summary": row["change_summary"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "submitted_at": row["submitted_at"],
        "approved_by": row["approved_by"],
        "approved_at": row["approved_at"],
        "published_at": row["published_at"],
        "supersedes_policy_id": row["supersedes_policy_id"],
        **{name: (row[name] if name in row.keys() else None) for name in FINGERPRINT_COLUMNS},
    }


def get_published_policy(*, org_id):
    """Return an org's published policy - the one its agents are enforced against.

    Every org has one: an org without any policy version yet is seeded on first use with the
    install defaults (see seed_org_policy())."""

    with connect() as connection:
        row = connection.execute(
            """
            SELECT *
            FROM policy_versions
            WHERE status = 'PUBLISHED' AND org_id = ?
            ORDER BY version_number DESC
            LIMIT 1
            """,
            (org_id,),
        ).fetchone()

    if row is None and seed_org_policy(org_id):
        return get_published_policy(org_id=org_id)

    return serialize_policy(row)


def list_policy_versions(*, org_id):
    """Return every policy version of one org, newest first."""

    with connect() as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM policy_versions
            WHERE org_id = ?
            ORDER BY version_number DESC
            """,
            (org_id,),
        ).fetchall()

    return [serialize_policy(row) for row in rows]


def get_policy_version(policy_id, *, org_id):
    """Return one of an org's policy versions or raise KeyError - another org's version is
    indistinguishable from a missing one."""

    with connect() as connection:
        row = connection.execute(
            """
            SELECT *
            FROM policy_versions
            WHERE policy_id = ? AND org_id = ?
            """,
            (policy_id, org_id),
        ).fetchone()

    if row is None:
        raise KeyError("Policy version not found.")

    return serialize_policy(row)


def get_policy_history(policy_id, *, org_id):
    """Return the immutable change history for one policy."""

    get_policy_version(policy_id, org_id=org_id)

    with connect() as connection:
        rows = connection.execute(
            """
            SELECT
                event_id,
                policy_id,
                timestamp,
                actor,
                event_type,
                note
            FROM policy_change_events
            WHERE policy_id = ? AND org_id = ?
            ORDER BY event_id DESC
            """,
            (policy_id, org_id),
        ).fetchall()

    return [dict(row) for row in rows]


def validate_policy_values(
    permissions,
    risk_weights,
    max_blocked_attempts,
    max_risk_score,
):
    """Reject malformed or unsafe policy documents."""

    if not permissions:
        raise ValueError(
            "A policy must contain at least one action."
        )

    if set(permissions) != set(risk_weights):
        raise ValueError(
            "Permissions and risk weights must use identical actions."
        )

    invalid_decisions = {
        decision
        for decision in permissions.values()
        if decision not in {"ALLOW", "ASK", "BLOCK"}
    }

    if invalid_decisions:
        raise ValueError(
            "Policy decisions must be ALLOW, ASK, or BLOCK."
        )

    if any(
        not isinstance(weight, int)
        or isinstance(weight, bool)
        or weight < 0
        or weight > 100
        for weight in risk_weights.values()
    ):
        raise ValueError(
            "Risk weights must be integers from 0 to 100."
        )

    if (
        not isinstance(max_blocked_attempts, int)
        or isinstance(max_blocked_attempts, bool)
        or max_blocked_attempts < 1
        or max_blocked_attempts > 100
    ):
        raise ValueError(
            "Blocked-attempt threshold must be from 1 to 100."
        )

    if (
        not isinstance(max_risk_score, int)
        or isinstance(max_risk_score, bool)
        or max_risk_score < 1
        or max_risk_score > 10_000
    ):
        raise ValueError(
            "Risk-score threshold must be from 1 to 10000."
        )


def add_policy_event(
    connection,
    policy_id,
    actor,
    event_type,
    note=None,
    *,
    org_id,
):
    """Append an immutable policy change event, linked to the org's previous one (hash chain)."""

    _lock_chain(connection, org_id)
    head = connection.execute(
        "SELECT event_hash FROM policy_change_events WHERE org_id = ? AND event_hash IS NOT NULL ORDER BY event_id DESC LIMIT 1",
        (org_id,)).fetchone()
    previous = head[0] if head else GENESIS_HASH
    timestamp = utc_now()
    connection.execute(
        "INSERT INTO policy_change_events (policy_id, timestamp, actor, event_type, note, org_id, previous_hash, event_hash) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (policy_id, timestamp, actor, event_type, note, org_id, previous,
         event_hash(previous, org_id, policy_id, timestamp, actor, event_type, note)),
    )


def create_policy_draft(
    permissions,
    risk_weights,
    max_blocked_attempts,
    max_risk_score,
    change_summary,
    created_by,
    *,
    org_id,
):
    """Create a new draft without changing live enforcement."""

    validate_policy_values(
        permissions,
        risk_weights,
        max_blocked_attempts,
        max_risk_score,
    )

    normalized_summary = change_summary.strip()

    if not normalized_summary:
        raise ValueError("A change summary is required.")

    policy_id = str(uuid4())
    timestamp = utc_now()

    active = get_published_policy(org_id=org_id)

    if active is None:
        raise RuntimeError(
            "No published policy is available."
        )

    with connect() as connection:
        next_version = connection.execute(
            """
            SELECT COALESCE(MAX(version_number), 0) + 1
            FROM policy_versions
            WHERE org_id = ?
            """,
            (org_id,),
        ).fetchone()[0]

        connection.execute(
            """
            INSERT INTO policy_versions (
                policy_id,
                version_number,
                status,
                permissions_json,
                risk_weights_json,
                max_blocked_attempts,
                max_risk_score,
                change_summary,
                created_by,
                created_at,
                supersedes_policy_id,
                org_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                policy_id,
                next_version,
                "DRAFT",
                json.dumps(permissions, sort_keys=True),
                json.dumps(risk_weights, sort_keys=True),
                max_blocked_attempts,
                max_risk_score,
                normalized_summary,
                created_by,
                timestamp,
                active["policy_id"],
                org_id,
            ),
        )

        add_policy_event(
            connection,
            policy_id,
            created_by,
            "DRAFT_CREATED",
            normalized_summary,
            org_id=org_id,
        )
        # Saved tests belong to the policy, not to one version: they follow every new draft.
        carry_tests_forward(connection, active["policy_id"], policy_id, org_id=org_id)

    return get_policy_version(policy_id, org_id=org_id)


def carry_tests_forward(connection, source_policy_id, target_policy_id, *, org_id):
    """Copy the source version's saved tests to a new draft, without duplicating any it has."""
    existing = {(row["name"], row["action"], row["expected_decision"], row["has_scope"], row["suspended"]) for row in connection.execute(
        "SELECT * FROM policy_test_cases WHERE policy_id = ? AND org_id = ?", (target_policy_id, org_id)).fetchall()}
    for row in connection.execute("SELECT * FROM policy_test_cases WHERE policy_id = ? AND org_id = ? ORDER BY created_at",
                                  (source_policy_id, org_id)).fetchall():
        key = (row["name"], row["action"], row["expected_decision"], row["has_scope"], row["suspended"])
        if key in existing:
            continue
        existing.add(key)
        connection.execute(
            "INSERT INTO policy_test_cases (test_id, policy_id, name, action, expected_decision, has_scope, suspended, created_at, org_id)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (str(uuid4()), target_policy_id, row["name"], row["action"], row["expected_decision"], row["has_scope"], row["suspended"],
             utc_now(), org_id))


def update_policy_draft(
    policy_id,
    permissions,
    risk_weights,
    max_blocked_attempts,
    max_risk_score,
    change_summary,
    actor,
    *,
    org_id,
):
    """Replace an editable draft policy document."""

    validate_policy_values(
        permissions,
        risk_weights,
        max_blocked_attempts,
        max_risk_score,
    )

    normalized_summary = change_summary.strip()

    if not normalized_summary:
        raise ValueError("A change summary is required.")

    with connect() as connection:
        existing = connection.execute(
            """
            SELECT status
            FROM policy_versions
            WHERE policy_id = ? AND org_id = ?
            """,
            (policy_id, org_id),
        ).fetchone()

        if existing is None:
            raise KeyError("Policy version not found.")

        if existing["status"] != "DRAFT":
            raise ValueError(
                "Only draft policy versions can be edited."
            )

        connection.execute(
            """
            UPDATE policy_versions
            SET
                permissions_json = ?,
                risk_weights_json = ?,
                max_blocked_attempts = ?,
                max_risk_score = ?,
                change_summary = ?
            WHERE policy_id = ? AND org_id = ?
            """,
            (
                json.dumps(permissions, sort_keys=True),
                json.dumps(risk_weights, sort_keys=True),
                max_blocked_attempts,
                max_risk_score,
                normalized_summary,
                policy_id,
                org_id,
            ),
        )

        add_policy_event(
            connection,
            policy_id,
            actor,
            "DRAFT_UPDATED",
            normalized_summary,
            org_id=org_id,
        )

    return get_policy_version(policy_id, org_id=org_id)


def submit_policy(policy_id, actor, *, org_id):
    """Freeze a draft and send it for approval. An unchanged draft is refused; a stale base or
    failing saved tests are returned as warnings (they block approval, not submission)."""
    version = get_policy_version(policy_id, org_id=org_id)
    if version["status"] != "DRAFT":
        raise ValueError("Only draft policies can be submitted.")
    published = get_published_policy(org_id=org_id)
    if published is not None and policy_content(version) == policy_content(published):
        raise ValueError("This draft is identical to the published version; there is nothing to submit.")
    tests = run_policy_tests(policy_id, org_id=org_id)
    with connect() as connection:
        # The content approved later must be exactly this content: fingerprinted at submit.
        changed = connection.execute(
            "UPDATE policy_versions SET status = 'PENDING_APPROVAL', submitted_at = ?, content_fingerprint = ?, content_fingerprint_basis = 'submit' "
            "WHERE policy_id = ? AND org_id = ? AND status = 'DRAFT'",
            (utc_now(), content_fingerprint(version), policy_id, org_id)).rowcount
        if changed != 1:
            raise ValueError("Only draft policies can be submitted.")
        add_policy_event(connection, policy_id, actor, "SUBMITTED_FOR_APPROVAL", "Policy locked pending Platform Admin review.", org_id=org_id)
    warnings = []
    if published is not None and version["supersedes_policy_id"] != published["policy_id"]:
        warnings.append(f"Version {published['version_number']} was published after this draft was started: it must be rebased before it can be approved.")
    if tests["total"] and not tests["passed"]:
        failed = sum(1 for item in tests["results"] if not item["passed"])
        warnings.append(f"{failed} of {tests['total']} saved tests fail: approval stays blocked until they pass.")
    return {**get_policy_version(policy_id, org_id=org_id), "warnings": warnings}


def change_lineage(connection, policy_id, *, org_id):
    """This version and every version it was rebased from (REBASED events name their source)."""
    lineage, current = [policy_id], policy_id
    while True:
        row = connection.execute("SELECT note FROM policy_change_events WHERE policy_id = ? AND org_id = ? AND event_type = 'REBASED' ORDER BY event_id LIMIT 1",
                                 (current, org_id)).fetchone()
        source = (row["note"] or "").split("source=", 1)[1].split()[0] if row and "source=" in (row["note"] or "") else None
        if not source or source in lineage:
            return lineage
        lineage.append(source)
        current = source


def change_authors(connection, policy_id, *, org_id):
    """Everyone who drafted, edited, submitted or rebased this change, across its lineage."""
    lineage = change_lineage(connection, policy_id, org_id=org_id)
    marks = ",".join("?" for _ in lineage)
    kinds = ",".join("?" for _ in AUTHORING_EVENTS)
    authors = {row["actor"] for row in connection.execute(
        f"SELECT actor FROM policy_change_events WHERE org_id = ? AND policy_id IN ({marks}) AND event_type IN ({kinds})",  # nosec B608  # placeholders only
        (org_id, *lineage, *AUTHORING_EVENTS)).fetchall()}
    authors |= {row["created_by"] for row in connection.execute(
        f"SELECT created_by FROM policy_versions WHERE org_id = ? AND policy_id IN ({marks})", (org_id, *lineage)).fetchall()}  # nosec B608
    return authors


def end_rollouts(connection, policy_ids, actor, reason, *, org_id):
    """End every rollout that stages one of these versions: a rollout applies only while its
    version is pending or published (owner decision, 2026-11-02)."""
    if not policy_ids:
        return []
    marks = ",".join("?" for _ in policy_ids)
    ended = [row["rollout_id"] for row in connection.execute(
        f"SELECT rollout_id FROM policy_rollouts WHERE org_id = ? AND status IN ('ACTIVE', 'PAUSED') AND policy_id IN ({marks})",  # nosec B608
        (org_id, *policy_ids)).fetchall()]
    for rollout_id in ended:
        connection.execute("UPDATE policy_rollouts SET status = 'CANCELLED', updated_at = ? WHERE rollout_id = ? AND org_id = ?", (utc_now(), rollout_id, org_id))
        connection.execute("INSERT INTO policy_integration_events (timestamp, actor, event_type, detail, org_id) VALUES (?, ?, ?, ?, ?)",
                           (utc_now(), actor, "POLICY_ROLLOUT_ENDED", f"{rollout_id}: {reason}", org_id))
    return ended


def approve_policy(policy_id, actor, *, org_id, acknowledge_conflicts=False, impact_note=None):
    """Publish an approved policy and archive the version it was based on, as one compare-and-swap.

    Publishing *is* enforcement: main.evaluate_action() reads the agent's org's published policy
    from here on every decision. Refused (ApprovalRefused) when:
    - the approver drafted, edited, submitted or rebased this change (four-eyes);
    - the version is no longer based on the published one (it would silently undo that version);
    - its content is identical to the published version;
    - a saved test fails;
    - conflicts were found and the approver did not acknowledge them.
    The base is archived only `WHERE status = 'PUBLISHED'` and this version published only
    `WHERE status = 'PENDING_APPROVAL'`; each must change exactly one row, or nothing is kept. Two
    approvals racing can therefore never both publish, on SQLite or PostgreSQL."""
    timestamp = utc_now()
    version = get_policy_version(policy_id, org_id=org_id)
    if version["status"] != "PENDING_APPROVAL":
        raise ValueError("Only pending policies can be approved.")
    tests = run_policy_tests(policy_id, org_id=org_id)
    conflicts = detect_policy_conflicts(policy_id, org_id=org_id)["conflicts"]
    with connect() as connection:
        if actor in change_authors(connection, policy_id, org_id=org_id):
            raise ApprovalRefused("four_eyes", "Four-eyes approval requires an administrator who did not draft, edit, submit or rebase this change.")
        published = connection.execute("SELECT * FROM policy_versions WHERE org_id = ? AND status = 'PUBLISHED' ORDER BY version_number DESC LIMIT 1",
                                       (org_id,)).fetchone()
        if published is None or version["supersedes_policy_id"] != published["policy_id"]:
            raise ApprovalRefused("stale", "This version is based on an older policy: approving it would undo changes published since. Rebase it first.")
        if policy_content(version) == policy_content(serialize_policy(published)):
            raise ApprovalRefused("identical", "This version is identical to the published one; there is nothing to approve.")
        if tests["total"] and not tests["passed"]:
            failed = sum(1 for item in tests["results"] if not item["passed"])
            raise ApprovalRefused("tests_failing", f"{failed} of {tests['total']} saved tests fail. Fix the draft or the tests before approving.")
        if conflicts and not acknowledge_conflicts:
            raise ApprovalRefused("conflicts_unacknowledged", f"{len(conflicts)} conflict finding(s) must be acknowledged before approval.")
        current = serialize_policy(connection.execute("SELECT * FROM policy_versions WHERE policy_id = ? AND org_id = ?", (policy_id, org_id)).fetchone())
        fingerprint = content_fingerprint(current)
        if current["content_fingerprint"] is not None and fingerprint != current["content_fingerprint"]:
            raise ApprovalRefused("fingerprint_mismatch", "This version's content changed after it was submitted. It cannot be approved; "
                                  "check the database's integrity and submit a new draft.")
        archived = connection.execute("UPDATE policy_versions SET status = 'ARCHIVED' WHERE policy_id = ? AND org_id = ? AND status = 'PUBLISHED'",
                                      (published["policy_id"], org_id)).rowcount
        if archived != 1:
            raise ApprovalRefused("stale", "The published policy changed while this was being approved. Reload the review.")
        published_now = connection.execute(
            "UPDATE policy_versions SET status = 'PUBLISHED', approved_by = ?, approved_at = ?, published_at = ?, "
            "approved_fingerprint = ?, approved_fingerprint_basis = 'approval' "
            "WHERE policy_id = ? AND org_id = ? AND status = 'PENDING_APPROVAL'",
            (actor, timestamp, timestamp, fingerprint, policy_id, org_id)).rowcount
        if published_now != 1:
            raise ApprovalRefused("changed", "This version changed while it was being approved. Reload the review.")
        if conflicts:
            add_policy_event(connection, policy_id, actor, "CONFLICTS_ACKNOWLEDGED",
                             "; ".join(f"{item['code']} on {item['action']}" for item in conflicts), org_id=org_id)
        if impact_note:
            # What the impact preview said at approval, and whether the approver saw it (step 3).
            add_policy_event(connection, policy_id, actor, "IMPACT_AT_APPROVAL", impact_note, org_id=org_id)
        add_policy_event(connection, policy_id, actor, "APPROVED_AND_PUBLISHED",
                         f"Approved policy became the active enforcement version. Content fingerprint {fingerprint}.", org_id=org_id)
        end_rollouts(connection, [published["policy_id"]], actor, "the version it staged was archived", org_id=org_id)
    return get_policy_version(policy_id, org_id=org_id)


def reject_policy(policy_id, actor, note, *, org_id):
    """Reject a pending policy without affecting enforcement. A reason is required, and any
    rollout staging it ends."""
    if len((note or "").strip()) < 3:
        raise ValueError("Give the reason for rejecting this change; the author will see it.")
    with connect() as connection:
        row = connection.execute("SELECT status FROM policy_versions WHERE policy_id = ? AND org_id = ?", (policy_id, org_id)).fetchone()
        if row is None:
            raise KeyError("Policy version not found.")
        if row["status"] != "PENDING_APPROVAL":
            raise ValueError("Only pending policies can be rejected.")
        connection.execute("UPDATE policy_versions SET status = 'REJECTED' WHERE policy_id = ? AND org_id = ? AND status = 'PENDING_APPROVAL'", (policy_id, org_id))
        add_policy_event(connection, policy_id, actor, "REJECTED", note.strip(), org_id=org_id)
        end_rollouts(connection, [policy_id], actor, "the version it staged was rejected", org_id=org_id)
    return get_policy_version(policy_id, org_id=org_id)


def create_rollback_draft(policy_id, actor, *, org_id):
    """A new draft with an earlier version's rules, approved like any change (P7.5 item 7, step 5).

    Only a version that was once enforced (ARCHIVED) can be rolled back to: a rejected, superseded or
    never-submitted version never decided anything. Its source is recorded (ROLLBACK_OF), so the
    change review can say exactly what approving it would revert."""
    source = get_policy_version(policy_id, org_id=org_id)
    if source["status"] != "ARCHIVED":
        raise ValueError("Only a version that was published before (now archived) can be rolled back to.")
    published = get_published_policy(org_id=org_id)
    if published is not None and policy_content(source) == policy_content(published):
        raise ValueError(f"Version {source['version_number']} enforces the same rules as the published version: there is nothing to roll back.")
    draft = create_policy_draft(
        source["permissions"], source["risk_weights"],
        source["max_blocked_attempts"], source["max_risk_score"],
        f"Rollback to version {source['version_number']}", actor, org_id=org_id,
    )
    with connect() as connection:
        add_policy_event(connection, draft["policy_id"], actor, "ROLLBACK_OF",
                         f"source={policy_id} Rolls back to the rules of version {source['version_number']}.", org_id=org_id)
    return draft


def rollback_source(policy_id, *, org_id):
    """The version a rollback draft returns to, or None."""
    with connect() as connection:
        row = connection.execute("SELECT note FROM policy_change_events WHERE policy_id = ? AND org_id = ? AND event_type = 'ROLLBACK_OF' "
                                 "ORDER BY event_id LIMIT 1", (policy_id, org_id)).fetchone()
    if row is None or not (row["note"] or "").startswith("source="):
        return None
    try:
        return get_policy_version(row["note"].split()[0][len("source="):], org_id=org_id)
    except KeyError:
        return None


def explain_decision(decision):
    """Return an operator-facing explanation for a policy decision."""
    return {
        "ALLOW": "The scoped request may proceed without human approval.",
        "ASK": "The request requires authorized human approval before execution.",
        "BLOCK": "The request is denied by policy and contributes to risk.",
        "REFUSED": "The request is refused because the agent is suspended or globally disabled.",
    }.get(decision, "Unknown actions fail closed and are blocked.")


def simulate_policy(policy_id, action, has_scope=True, suspended=False, current_risk=0, *, org_id):
    """Evaluate a policy without changing enforcement or agent state."""
    policy = get_policy_version(policy_id, org_id=org_id)
    configured = policy["permissions"].get(action, "BLOCK")
    risk_added = policy["risk_weights"].get(action, 50)  # as enforcement: an unlisted tool weighs 50
    decision = "REFUSED" if suspended else (configured if has_scope else "BLOCK")
    projected_risk = min(current_risk + (risk_added if decision in {"ASK", "BLOCK"} else 0), 10_000)
    return {
        "policy_id": policy_id, "action": action, "decision": decision,
        "configured_decision": configured, "risk_added": risk_added,
        "projected_risk": projected_risk,
        "would_suspend": projected_risk >= policy["max_risk_score"],
        "explanation": explain_decision(decision), "simulated": True,
        "side_effects": False,
    }


def detect_policy_conflicts(policy_id, *, org_id):
    """Identify unsafe policy combinations before approval."""
    policy = get_policy_version(policy_id, org_id=org_id)
    findings = []
    for action, decision in policy["permissions"].items():
        risk = policy["risk_weights"][action]
        if decision == "ALLOW" and risk >= 40:
            findings.append({"action": action, "severity": "HIGH", "code": "HIGH_RISK_ALLOWED", "detail": "High-risk action is allowed without approval."})
        if decision == "BLOCK" and risk == 0:
            findings.append({"action": action, "severity": "MEDIUM", "code": "BLOCK_WITHOUT_RISK", "detail": "Blocked action does not increase risk."})
    return {"policy_id": policy_id, "conflicts": findings, "conflict_count": len(findings)}


def add_policy_test_case(policy_id, name, action, expected_decision, has_scope=True, suspended=False, *, org_id):
    """Store a repeatable policy expectation."""
    if expected_decision not in {"ALLOW", "ASK", "BLOCK", "REFUSED"}:
        raise ValueError("Expected decision is invalid.")
    get_policy_version(policy_id, org_id=org_id)
    test_id = str(uuid4())
    with connect() as connection:
        connection.execute(
            """INSERT INTO policy_test_cases
            (test_id,policy_id,name,action,expected_decision,has_scope,suspended,created_at,org_id)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (test_id, policy_id, name.strip(), action, expected_decision, int(has_scope), int(suspended), utc_now(), org_id),
        )
    return {"test_id": test_id, "policy_id": policy_id, "name": name.strip(), "action": action, "expected_decision": expected_decision}


def run_policy_tests(policy_id, *, org_id):
    """Run stored test cases against a draft or historical policy."""
    get_policy_version(policy_id, org_id=org_id)
    with connect() as connection:
        rows = connection.execute("SELECT * FROM policy_test_cases WHERE policy_id=? AND org_id=? ORDER BY created_at", (policy_id, org_id)).fetchall()
    results = []
    for row in rows:
        actual = simulate_policy(policy_id, row["action"], bool(row["has_scope"]), bool(row["suspended"]), org_id=org_id)["decision"]
        results.append({"test_id": row["test_id"], "name": row["name"], "expected": row["expected_decision"], "actual": actual, "passed": actual == row["expected_decision"]})
    return {"policy_id": policy_id, "passed": all(item["passed"] for item in results), "total": len(results), "results": results}


def get_emergency_controls(*, org_id):
    """Return one org's fail-closed emergency controls. global_deny stops every agent *of that
    org*; it can no longer stop other orgs' agents."""
    with connect() as connection:
        connection.execute(
            """INSERT OR IGNORE INTO policy_emergency_controls
            (control_id,org_id,global_deny,disabled_agents_json,disabled_tools_json,disabled_integrations_json,updated_by,updated_at)
            VALUES(1,?,0,'[]','[]','[]','SYSTEM',?)""", (org_id, utc_now())
        )
        row = connection.execute("SELECT * FROM policy_emergency_controls WHERE control_id=1 AND org_id=?", (org_id,)).fetchone()
    return {
        "global_deny": bool(row["global_deny"]),
        "disabled_agents": json.loads(row["disabled_agents_json"]),
        "disabled_tools": json.loads(row["disabled_tools_json"]),
        "disabled_integrations": json.loads(row["disabled_integrations_json"]),
        "updated_by": row["updated_by"], "updated_at": row["updated_at"],
    }


def update_emergency_controls(global_deny, disabled_agents, disabled_tools, disabled_integrations, actor, *, org_id):
    """Atomically update one org's audited emergency policy switches."""
    get_emergency_controls(org_id=org_id)
    timestamp = utc_now()
    with connect() as connection:
        connection.execute(
            """UPDATE policy_emergency_controls SET global_deny=?,disabled_agents_json=?,
            disabled_tools_json=?,disabled_integrations_json=?,updated_by=?,updated_at=? WHERE control_id=1 AND org_id=?""",
            (int(global_deny), json.dumps(sorted(set(disabled_agents))), json.dumps(sorted(set(disabled_tools))), json.dumps(sorted(set(disabled_integrations))), actor, timestamp, org_id),
        )
        connection.execute(
            "INSERT INTO policy_emergency_events(timestamp,actor,global_deny,detail,org_id) VALUES(?,?,?,?,?)",
            (timestamp, actor, int(global_deny), "Emergency policy controls updated.", org_id),
        )
    return get_emergency_controls(org_id=org_id)


_POLICY_VERSIONS_SCHEMA = """(
    policy_id TEXT PRIMARY KEY,
    version_number INTEGER NOT NULL,
    status TEXT NOT NULL,
    permissions_json TEXT NOT NULL,
    risk_weights_json TEXT NOT NULL,
    max_blocked_attempts INTEGER NOT NULL,
    max_risk_score INTEGER NOT NULL,
    change_summary TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    submitted_at TEXT,
    approved_by TEXT,
    approved_at TEXT,
    published_at TEXT,
    supersedes_policy_id TEXT,
    org_id TEXT NOT NULL DEFAULT 'org_default',
    UNIQUE (version_number, org_id),
    FOREIGN KEY (supersedes_policy_id)
        REFERENCES policy_versions(policy_id)
)"""
_POLICY_VERSION_COLUMNS = (
    "policy_id,version_number,status,permissions_json,risk_weights_json,max_blocked_attempts,"
    "max_risk_score,change_summary,created_by,created_at,submitted_at,approved_by,approved_at,"
    "published_at,supersedes_policy_id"
)

# The install defaults each org's first published policy is seeded from (main.py's built-in
# rules, handed over by initialize_policy_control() at startup).
_DEFAULT_POLICY = {}


def _upgrade_legacy_policy_tables():
    """Bring a pre-org database up to the org-scoped schema (P2.2 policy batch).

    Runs on a plain connection, *without* connect()'s PRAGMA foreign_keys = ON: SQLite's
    DROP TABLE performs an implicit DELETE, which would fail against policy_change_events' and
    policy_test_cases' foreign keys. Uses batch 15's build-new/drop/rename-into-place order, so
    SQLite never rewrites those inbound foreign keys (or the table's own self-reference) to point
    at a renamed-aside table."""

    with sqlite3.connect(database_path) as connection:
        version_columns = [row[1] for row in connection.execute("PRAGMA table_info(policy_versions)")]
        if version_columns and "org_id" not in version_columns:
            # version_number was globally UNIQUE: two orgs could never both have a version 1.
            connection.execute("CREATE TABLE policy_versions_org " + _POLICY_VERSIONS_SCHEMA)
            connection.execute(
                f"INSERT INTO policy_versions_org ({_POLICY_VERSION_COLUMNS},org_id) "
                f"SELECT {_POLICY_VERSION_COLUMNS},'org_default' FROM policy_versions"  # nosec B608  # table and column names are code constants (one-time schema migration)
            )
            connection.execute("DROP TABLE policy_versions")
            connection.execute("ALTER TABLE policy_versions_org RENAME TO policy_versions")
        control_columns = [row[1] for row in connection.execute("PRAGMA table_info(policy_emergency_controls)")]
        if control_columns and "org_id" not in control_columns:
            # The former singleton (PK control_id, CHECK control_id = 1): one org's global_deny
            # stopped every org's agents. Nothing references it, so renaming aside is safe.
            connection.execute("ALTER TABLE policy_emergency_controls RENAME TO policy_emergency_controls_pre_org")
        for table in ("policy_change_events", "policy_test_cases", "policy_emergency_events"):
            columns = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
            if columns and "org_id" not in columns:
                connection.execute(f"ALTER TABLE {table} ADD COLUMN org_id TEXT NOT NULL DEFAULT 'org_default'")


def repair_duplicate_published(connection):
    """Before the one-published-per-org index exists: keep each org's highest published version,
    archive any other, and record why. Enforcement already used the highest one."""
    rows = connection.execute("SELECT org_id, policy_id, version_number FROM policy_versions WHERE status = 'PUBLISHED' "
                              "/* every org_id: install-wide integrity repair */ ORDER BY org_id, version_number DESC").fetchall()
    kept = set()
    for row in rows:
        if row["org_id"] not in kept:
            kept.add(row["org_id"])
            continue
        connection.execute("UPDATE policy_versions SET status = 'ARCHIVED' WHERE policy_id = ? AND org_id = ?", (row["policy_id"], row["org_id"]))
        add_policy_event(connection, row["policy_id"], "system", "ARCHIVED_DUPLICATE_PUBLISHED",
                         "A newer version was also published; only one published version may exist.", org_id=row["org_id"])


def initialize_policy_control(
    permissions,
    risk_weights,
    max_blocked_attempts,
    max_risk_score,
):
    """Create the org-scoped policy tables and record the install defaults new orgs are seeded
    from. The default org's first policy is seeded here, as it always was; every other org is
    seeded on first use (get_published_policy())."""

    _DEFAULT_POLICY.update(
        permissions=dict(permissions),
        risk_weights=dict(risk_weights),
        max_blocked_attempts=max_blocked_attempts,
        max_risk_score=max_risk_score,
    )
    _upgrade_legacy_policy_tables()

    with connect() as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS policy_versions " + _POLICY_VERSIONS_SCHEMA)

        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS policy_change_events (
                event_id INTEGER PRIMARY KEY AUTOINCREMENT,
                policy_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                event_type TEXT NOT NULL,
                note TEXT,
                org_id TEXT NOT NULL DEFAULT 'org_default',
                FOREIGN KEY (policy_id)
                    REFERENCES policy_versions(policy_id)
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_policy_versions_status
            ON policy_versions (
                status,
                version_number
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS
            idx_policy_change_events_policy
            ON policy_change_events (
                policy_id,
                event_id
            )
            """
        )

        if sqlite3.backend_name() == "sqlite":  # PostgreSQL: migration 20261102_39
            repair_duplicate_published(connection)
            # At most one PUBLISHED version per org: the database refuses a second one outright.
            connection.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_policy_versions_one_published "
                               "ON policy_versions (org_id) WHERE status = 'PUBLISHED' /* one per org_id */")

        connection.execute(
            """CREATE TABLE IF NOT EXISTS policy_test_cases (
            test_id TEXT PRIMARY KEY, policy_id TEXT NOT NULL, name TEXT NOT NULL,
            action TEXT NOT NULL, expected_decision TEXT NOT NULL, has_scope INTEGER NOT NULL,
            suspended INTEGER NOT NULL, created_at TEXT NOT NULL,
            org_id TEXT NOT NULL DEFAULT 'org_default',
            FOREIGN KEY(policy_id) REFERENCES policy_versions(policy_id))"""
        )
        connection.execute(
            """CREATE TABLE IF NOT EXISTS policy_emergency_controls (
            control_id INTEGER NOT NULL CHECK(control_id=1),
            org_id TEXT NOT NULL DEFAULT 'org_default', global_deny INTEGER NOT NULL,
            disabled_agents_json TEXT NOT NULL, disabled_tools_json TEXT NOT NULL,
            disabled_integrations_json TEXT NOT NULL, updated_by TEXT NOT NULL, updated_at TEXT NOT NULL,
            PRIMARY KEY (control_id, org_id))"""
        )
        legacy_controls = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='policy_emergency_controls_pre_org'"
        ).fetchone() if sqlite3.backend_name() == "sqlite" else None
        if legacy_controls:
            connection.execute(
                """INSERT INTO policy_emergency_controls
                (control_id,org_id,global_deny,disabled_agents_json,disabled_tools_json,disabled_integrations_json,updated_by,updated_at)
                SELECT control_id,'org_default',global_deny,disabled_agents_json,disabled_tools_json,disabled_integrations_json,updated_by,updated_at
                FROM policy_emergency_controls_pre_org"""
            )
            connection.execute("DROP TABLE policy_emergency_controls_pre_org")
        connection.execute(
            """CREATE TABLE IF NOT EXISTS policy_emergency_events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            actor TEXT NOT NULL, global_deny INTEGER NOT NULL, detail TEXT NOT NULL,
            org_id TEXT NOT NULL DEFAULT 'org_default')"""
        )

    if sqlite3.backend_name() == "sqlite":  # PostgreSQL: migration 20261102_41
        install_integrity_guards()
    seed_org_policy("org_default")
    get_emergency_controls(org_id="org_default")


# The rules the triggers hold a version to. Identity never changes; content is frozen once the version
# leaves DRAFT; status moves only forward; fingerprints and approval columns are written once.
_IDENTITY = ("policy_id", "version_number", "org_id", "created_by", "created_at", "supersedes_policy_id")
_CONTENT = ("permissions_json", "risk_weights_json", "max_blocked_attempts", "max_risk_score", "change_summary")
_SET_ONCE = ("submitted_at", "approved_by", "approved_at", "published_at", *FINGERPRINT_COLUMNS)
STATUS_MOVES = {"DRAFT": ("PENDING_APPROVAL", "SUPERSEDED"), "PENDING_APPROVAL": ("PUBLISHED", "REJECTED", "SUPERSEDED"),
                "PUBLISHED": ("ARCHIVED",)}


def _sqlite_version_trigger() -> str:
    differs = lambda columns: " OR ".join(f"NEW.{c} IS NOT OLD.{c}" for c in columns)  # noqa: E731
    moves = " OR ".join(f"(OLD.status = '{old}' AND NEW.status IN ({', '.join(repr(n) for n in new)}))" for old, new in STATUS_MOVES.items())
    once = " OR ".join(f"(OLD.{c} IS NOT NULL AND NEW.{c} IS NOT OLD.{c})" for c in _SET_ONCE)
    return f"""CREATE TRIGGER IF NOT EXISTS policy_versions_guard
        BEFORE UPDATE ON policy_versions /* every org_id: integrity guard */
        BEGIN
            SELECT RAISE(ABORT, 'policy version identity is immutable') WHERE {differs(_IDENTITY)};
            SELECT RAISE(ABORT, 'policy version content is immutable once submitted') WHERE OLD.status <> 'DRAFT' AND ({differs(_CONTENT)});
            SELECT RAISE(ABORT, 'policy version status may not move this way') WHERE NEW.status IS NOT OLD.status AND NOT ({moves});
            SELECT RAISE(ABORT, 'policy version fingerprints and approval are written once') WHERE {once};
        END"""


def install_integrity_guards():
    """SQLite: add the evidence columns, label what predates them, then install the triggers.

    The backfill runs only before the triggers exist (a fresh upgrade): afterwards every event is
    chained and every submitted version fingerprinted when written, and the triggers would refuse
    the backfill's UPDATEs anyway."""
    sqlite3.ensure_columns(database_path, "policy_versions", FINGERPRINT_COLUMNS)
    sqlite3.ensure_columns(database_path, "policy_change_events", CHAIN_COLUMNS)
    with connect() as connection:
        # Reading the chain head per org (PostgreSQL: migration 20261102_41).
        connection.execute("CREATE INDEX IF NOT EXISTS idx_policy_change_events_org ON policy_change_events (org_id, event_id)")
        installed = connection.execute("SELECT name FROM sqlite_master WHERE type = 'trigger' AND name = 'policy_change_events_append_only'").fetchone()
        if not installed:
            backfill_integrity(connection, utc_now())
        create_sqlite_triggers(connection)


def create_sqlite_triggers(connection):
    connection.execute(_sqlite_version_trigger())
    connection.execute("""CREATE TRIGGER IF NOT EXISTS policy_change_events_append_only
        BEFORE UPDATE ON policy_change_events /* append-only for every org_id */
        BEGIN
            SELECT RAISE(ABORT, 'policy change events are append-only');
        END""")


def backfill_integrity(connection, now):
    """Fingerprint and chain what predates step 4, labelled as done at upgrade (never as at approval).
    The PostgreSQL migration does the same in SQL-adjacent Python; a test pins them together."""
    for row in connection.execute("SELECT * FROM policy_versions WHERE status <> 'DRAFT' AND content_fingerprint IS NULL "
                                  "/* every org_id: one-time upgrade */ ORDER BY org_id, version_number").fetchall():
        version = serialize_policy(row)
        seeded = row["created_by"] == "SYSTEM_MIGRATION" and row["version_number"] == 1
        basis = "seeded" if seeded else "upgrade"
        fingerprint = content_fingerprint(version)
        approved = row["status"] in ("PUBLISHED", "ARCHIVED")
        connection.execute(
            "UPDATE policy_versions SET content_fingerprint = ?, content_fingerprint_basis = ?, approved_fingerprint = ?, "
            "approved_fingerprint_basis = ?, fingerprinted_at_upgrade = ? WHERE policy_id = ? AND org_id = ?",
            (fingerprint, basis, fingerprint if approved else None, basis if approved else None, None if seeded else now,
             row["policy_id"], row["org_id"]))
    heads: dict = {}
    for row in connection.execute("SELECT event_id, org_id, policy_id, timestamp, actor, event_type, note FROM policy_change_events "
                                  "WHERE event_hash IS NULL /* every org_id: one-time upgrade */ ORDER BY event_id").fetchall():
        previous = heads.get(row["org_id"], GENESIS_HASH)
        link = event_hash(previous, row["org_id"], row["policy_id"], row["timestamp"], row["actor"], row["event_type"], row["note"])
        connection.execute("UPDATE policy_change_events SET previous_hash = ?, event_hash = ?, chained_at_upgrade = ? WHERE event_id = ? AND org_id = ?",
                           (previous, link, now, row["event_id"], row["org_id"]))
        heads[row["org_id"]] = link


def seed_org_policy(org_id):
    """Give an org with no policy version yet its first published policy, from the install
    defaults. Returns True if a policy was created. Safe to call repeatedly."""

    if not _DEFAULT_POLICY:
        return False

    with connect() as connection:
        existing_policy = connection.execute(
            """
            SELECT policy_id
            FROM policy_versions
            WHERE org_id = ?
            LIMIT 1
            """,
            (org_id,),
        ).fetchone()

        if existing_policy is not None:
            return False

        policy_id = str(uuid4())
        timestamp = utc_now()
        seeded_fingerprint = content_fingerprint({"policy_id": policy_id, "version_number": 1, **_DEFAULT_POLICY})

        try:
            connection.execute(
                """
                INSERT INTO policy_versions (
                    policy_id,
                    version_number,
                    status,
                    permissions_json,
                    risk_weights_json,
                    max_blocked_attempts,
                    max_risk_score,
                    change_summary,
                    created_by,
                    created_at,
                    approved_by,
                    approved_at,
                    published_at,
                    org_id,
                    content_fingerprint,
                    content_fingerprint_basis,
                    approved_fingerprint,
                    approved_fingerprint_basis
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seeded', ?, 'seeded')
                """,
                (
                    policy_id,
                    1,
                    "PUBLISHED",
                    json.dumps(_DEFAULT_POLICY["permissions"], sort_keys=True),
                    json.dumps(_DEFAULT_POLICY["risk_weights"], sort_keys=True),
                    _DEFAULT_POLICY["max_blocked_attempts"],
                    _DEFAULT_POLICY["max_risk_score"],
                    (
                        "Initial policy imported from "
                        "GreyGuard's existing enforcement rules."
                    ),
                    "SYSTEM_MIGRATION",
                    timestamp,
                    "SYSTEM_MIGRATION",
                    timestamp,
                    timestamp,
                    org_id,
                    seeded_fingerprint,
                    seeded_fingerprint,
                ),
            )
        except sqlite3.IntegrityError:
            # Another request seeded this org concurrently (UNIQUE(version_number, org_id)).
            return False

        add_policy_event(
            connection,
            policy_id,
            "SYSTEM_MIGRATION",
            "POLICY_IMPORTED",
            (
                "Existing GreyGuard policy stored "
                "as the initial published version."
            ),
            org_id=org_id,
        )

    return True
