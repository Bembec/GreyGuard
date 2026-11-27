"""P7.5 item 7, step 2: safe publishing.

The silent overwrite (reproduced 2026-11-02), rebase as a three-way merge, publishing as one
compare-and-swap, four-eyes across the whole change, saved tests, conflict acknowledgement, invalid
rollouts, and drafting for Platform Admins only (owner decision, 2026-11-02).
"""
import pytest

from backend.app import admin_auth, api, database, db_compat, organizations, policy_change, policy_control, policy_integrations
from backend.tests.test_agent_tenancy import PASSWORD, tenants  # noqa: F401  (fixture)
from backend.tests.test_control_graph import database_fingerprint, make_auditor, warmed_client, world  # noqa: F401  (fixture)
from backend.tests.integrity_bypass import triggers_lifted

OURS = organizations.DEFAULT_ORG_ID


def tools(org_id=OURS):
    return sorted(policy_control.get_published_policy(org_id=org_id)["permissions"])


def flip(decision):
    return "ALLOW" if decision == "BLOCK" else "BLOCK"


def draft(change=None, weights=None, author="author@x", org_id=OURS, summary="change"):
    current = policy_control.get_published_policy(org_id=org_id)
    return policy_control.create_policy_draft({**current["permissions"], **(change or {})}, {**current["risk_weights"], **(weights or {})},
                                              current["max_blocked_attempts"], current["max_risk_score"], summary, author, org_id=org_id)


def submit(version, org_id=OURS):
    return policy_control.submit_policy(version["policy_id"], version["created_by"], org_id=org_id)


def approve(version, approver="approver@x", org_id=OURS):
    return policy_control.approve_policy(version["policy_id"], approver, org_id=org_id, acknowledge_conflicts=True)


def published(org_id=OURS):
    return policy_control.get_published_policy(org_id=org_id)


def events(policy_id, org_id=OURS):
    return [event["event_type"] for event in policy_control.get_policy_history(policy_id, org_id=org_id)]


def person(role, email, org_id=OURS):
    created = admin_auth.create_administrator(email, role.title(), role, PASSWORD)
    organizations.ensure_membership(org_id, created["admin_id"], role, "MEMBER")
    return admin_auth.authenticate(email, PASSWORD)["access_token"]


def http(token):
    return warmed_client({"X-Admin-Pin": token}), {"X-Admin-Pin": token}


# --- The silent overwrite, and rebase --------------------------------------------------------------

def test_a_stale_version_can_no_longer_be_approved(world):
    a, b = tools()[:2]
    stale = submit(draft({a: flip(published()["permissions"][a])}, author="first@x"))
    approve(submit(draft({b: flip(published()["permissions"][b])}, author="second@x")))
    newer = published()
    with pytest.raises(policy_control.ApprovalRefused) as refused:
        approve(stale)
    assert refused.value.code == "stale"
    assert published() == newer  # nothing changed: the newer change still stands


def test_rebase_keeps_both_changes_and_supersedes_the_old_version(world):
    a, b = tools()[:2]
    original = published()["permissions"]
    stale = submit(draft({a: flip(original[a])}, author="first@x", summary="Block a"))
    approve(submit(draft({b: flip(original[b])}, author="second@x")))
    rebased = policy_change.rebase(stale["policy_id"], "first@x", org_id=OURS)
    assert rebased["status"] == "DRAFT" and rebased["supersedes_policy_id"] == published()["policy_id"]
    assert rebased["permissions"][a] == flip(original[a]) and rebased["permissions"][b] == flip(original[b])
    assert rebased["change_summary"].startswith("Block a (rebased onto version")
    assert policy_control.get_policy_version(stale["policy_id"], org_id=OURS)["status"] == "SUPERSEDED"
    assert "REBASED" in events(rebased["policy_id"]) and "SUPERSEDED" in events(stale["policy_id"])
    approve(submit(rebased))
    assert published()["permissions"][a] == flip(original[a]) and published()["permissions"][b] == flip(original[b])


def test_a_conflict_is_returned_never_resolved_silently(world):
    a = tools()[0]
    original = published()
    stale = submit(draft(weights={a: 11}, author="first@x"))
    approve(submit(draft(weights={a: 22}, author="second@x")))
    with pytest.raises(policy_change.RebaseConflict) as conflict:
        policy_change.rebase(stale["policy_id"], "first@x", org_id=OURS)
    [item] = conflict.value.conflicts
    assert item["item"] == f"tool:{a}" and item["draft"][1] == 11 and item["published"][1] == 22
    assert item["base"] == (original["permissions"][a], original["risk_weights"][a])
    assert policy_control.get_policy_version(stale["policy_id"], org_id=OURS)["status"] == "PENDING_APPROVAL"
    kept = policy_change.rebase(stale["policy_id"], "first@x", {f"tool:{a}": "draft"}, org_id=OURS)
    assert kept["risk_weights"][a] == 11


def test_a_rebase_that_would_change_nothing_is_refused(world):
    a = tools()[0]
    target = flip(published()["permissions"][a])
    stale = submit(draft({a: target}, author="first@x"))
    approve(submit(draft({a: target}, author="second@x")))
    with pytest.raises(ValueError, match="already contains this change"):
        policy_change.rebase(stale["policy_id"], "first@x", org_id=OURS)


def test_three_way_merge_handles_added_and_removed_tools():
    base = {"permissions": {"x": "ALLOW", "y": "ALLOW"}, "risk_weights": {"x": 1, "y": 1}, "max_blocked_attempts": 3, "max_risk_score": 100}
    draft_version = {"permissions": {"x": "ALLOW", "z": "ASK"}, "risk_weights": {"x": 1, "z": 5}, "max_blocked_attempts": 3, "max_risk_score": 90}
    current = {"permissions": {"x": "BLOCK", "y": "ALLOW"}, "risk_weights": {"x": 1, "y": 1}, "max_blocked_attempts": 4, "max_risk_score": 100}
    content, conflicts = policy_change.three_way(base, draft_version, current)
    assert conflicts == []
    assert content["permissions"] == {"x": "BLOCK", "z": "ASK"}  # y removed by the draft, x changed by the current version
    assert content["max_blocked_attempts"] == 4 and content["max_risk_score"] == 90


# --- Publishing is one compare-and-swap ------------------------------------------------------------

def test_two_approvals_racing_can_never_both_publish(world, monkeypatch):
    a, b = tools()[:2]
    first = submit(draft({a: flip(published()["permissions"][a])}, author="first@x"))
    second = submit(draft({b: flip(published()["permissions"][b])}, author="second@x"))
    real_content, raced = policy_control.policy_content, []

    def race(version):
        # After the approval of `first` has read the published version, `second` is approved.
        if not raced:
            raced.append(True)
            monkeypatch.setattr(policy_control, "policy_content", real_content)
            approve(second, approver="other@x")
        return real_content(version)

    monkeypatch.setattr(policy_control, "policy_content", race)
    with pytest.raises(policy_control.ApprovalRefused) as refused:
        approve(first)
    assert refused.value.code == "stale"
    with db_compat.connect(database.database_path) as connection:
        rows = connection.execute("SELECT policy_id FROM policy_versions WHERE org_id = ? AND status = 'PUBLISHED'", (OURS,)).fetchall()
    assert [row[0] for row in rows] == [second["policy_id"]]
    assert policy_control.get_policy_version(first["policy_id"], org_id=OURS)["status"] == "PENDING_APPROVAL"


def test_a_version_rejected_during_its_approval_is_never_published(world, monkeypatch):
    a = tools()[0]
    before = published()
    pending = submit(draft({a: flip(before["permissions"][a])}, author="author@x"))
    real_content, raced = policy_control.policy_content, []

    def race(version):
        # After the approval has read the version, another administrator rejects it.
        if not raced:
            raced.append(True)
            monkeypatch.setattr(policy_control, "policy_content", real_content)
            policy_control.reject_policy(pending["policy_id"], "other@x", "not this one", org_id=OURS)
        return real_content(version)

    monkeypatch.setattr(policy_control, "policy_content", race)
    with pytest.raises(policy_control.ApprovalRefused) as refused:
        approve(pending)
    assert refused.value.code == "changed"
    assert published()["policy_id"] == before["policy_id"]  # the base was not archived either
    assert policy_control.get_policy_version(pending["policy_id"], org_id=OURS)["status"] == "REJECTED"


def test_the_database_refuses_a_second_published_version(world):
    version = submit(draft(weights={tools()[0]: 9}))
    with pytest.raises(Exception):
        with db_compat.connect(database.database_path) as connection:
            connection.execute("UPDATE policy_versions SET status = 'PUBLISHED' WHERE policy_id = ? AND org_id = ?", (version["policy_id"], OURS))


@pytest.mark.skipif(db_compat.backend_name() != "sqlite",
                    reason="PostgreSQL repairs duplicates in migration 20261102_39 (rehearsed with seeded duplicates), not at startup")
def test_duplicate_published_versions_are_repaired_keeping_the_newest(world):
    version = draft(weights={tools()[0]: 9})
    with triggers_lifted() as connection:  # forcing an impossible state, as an older install could have left it
        connection.execute("DROP INDEX idx_policy_versions_one_published")
        connection.execute("UPDATE policy_versions SET status = 'PUBLISHED' WHERE policy_id = ? AND org_id = ?", (version["policy_id"], OURS))
    older = [v for v in policy_control.list_policy_versions(org_id=OURS) if v["status"] == "PUBLISHED" and v["policy_id"] != version["policy_id"]][0]
    policy_control.initialize_policy_control({}, {}, 3, 100)
    assert published()["policy_id"] == version["policy_id"]
    assert policy_control.get_policy_version(older["policy_id"], org_id=OURS)["status"] == "ARCHIVED"
    assert "ARCHIVED_DUPLICATE_PUBLISHED" in events(older["policy_id"])


# --- Four-eyes across the whole change -------------------------------------------------------------

def test_anyone_who_edited_submitted_or_rebased_the_change_cannot_approve_it(world):
    a, b = tools()[:2]
    version = draft({a: flip(published()["permissions"][a])}, author="author@x")
    current = policy_control.get_policy_version(version["policy_id"], org_id=OURS)
    policy_control.update_policy_draft(version["policy_id"], current["permissions"], {**current["risk_weights"], a: 3}, current["max_blocked_attempts"],
                                       current["max_risk_score"], "edited", "editor@x", org_id=OURS)
    policy_control.submit_policy(version["policy_id"], "submitter@x", org_id=OURS)
    for person_who_touched_it in ("author@x", "editor@x", "submitter@x"):
        with pytest.raises(policy_control.ApprovalRefused, match="Four-eyes"):
            approve(version, approver=person_who_touched_it)
    # Rebased by someone else: the original author still may not approve it, nor may the rebaser.
    approve(submit(draft({b: flip(published()["permissions"][b])}, author="second@x")))
    rebased = submit(policy_change.rebase(version["policy_id"], "rebaser@x", org_id=OURS))
    for person_who_touched_it in ("author@x", "editor@x", "rebaser@x"):
        with pytest.raises(policy_control.ApprovalRefused, match="Four-eyes"):
            approve(rebased, approver=person_who_touched_it)
    assert approve(rebased, approver="independent@x")["status"] == "PUBLISHED"


# --- Checks: identical, saved tests, conflicts -----------------------------------------------------

def test_an_identical_draft_cannot_be_submitted(world):
    with pytest.raises(ValueError, match="identical"):
        submit(draft())


def test_saved_tests_follow_every_new_draft_and_failing_ones_block_approval(world):
    a = tools()[0]
    expected = published()["permissions"][a]
    policy_control.add_policy_test_case(published()["policy_id"], f"{a} keeps its decision", a, expected, org_id=OURS)
    breaking = draft({a: flip(expected)})
    assert policy_control.run_policy_tests(breaking["policy_id"], org_id=OURS)["total"] == 1
    result = submit(breaking)
    assert any("saved tests fail" in warning for warning in result["warnings"])
    with pytest.raises(policy_control.ApprovalRefused) as refused:
        approve(breaking)
    assert refused.value.code == "tests_failing"
    # A rollback draft (only to a version enforced before: archived) carries them too.
    original = published()["policy_id"]
    approve(submit(draft(weights={a: 9}, author="other@x")))
    rollback = policy_control.create_rollback_draft(original, "author@x", org_id=OURS)
    assert policy_control.run_policy_tests(rollback["policy_id"], org_id=OURS)["total"] == 1


def test_conflicts_must_be_acknowledged_and_the_acknowledgement_is_recorded(world):
    a = tools()[0]
    version = submit(draft({a: "ALLOW"}, weights={a: 90}))
    with pytest.raises(policy_control.ApprovalRefused) as refused:
        policy_control.approve_policy(version["policy_id"], "approver@x", org_id=OURS)
    assert refused.value.code == "conflicts_unacknowledged"
    approve(version)
    assert "CONFLICTS_ACKNOWLEDGED" in events(version["policy_id"])


def test_a_rejection_needs_a_reason(world):
    version = submit(draft(weights={tools()[0]: 9}))
    with pytest.raises(ValueError, match="reason"):
        policy_control.reject_policy(version["policy_id"], "approver@x", "  ", org_id=OURS)
    token = world["ours"]
    client, headers = http(token)
    assert client.post(f"/policy-versions/{version['policy_id']}/reject", headers=headers).status_code == 422
    assert client.post(f"/policy-versions/{version['policy_id']}/reject?note=Not%20now", headers=headers).status_code == 200


# --- Rollouts of versions that are no longer valid ------------------------------------------------

def test_a_rollout_of_a_rejected_version_ends_and_never_decides_again(world):
    version = submit(draft(weights={tools()[0]: 9}))
    rollout = policy_integrations.create_rollout(version["policy_id"], 100, [], "author@x", org_id=OURS)
    assert policy_integrations.effective_rollout_policy("any_agent", org_id=OURS)["policy_id"] == version["policy_id"]
    policy_control.reject_policy(version["policy_id"], "approver@x", "Not this one", org_id=OURS)
    assert policy_integrations.get_rollout(rollout["rollout_id"], org_id=OURS)["status"] == "CANCELLED"
    assert policy_integrations.effective_rollout_policy("any_agent", org_id=OURS) is None


def test_an_existing_rollout_of_an_archived_version_never_decides(world):
    old = published()
    approve(submit(draft(weights={tools()[0]: 9})))
    with db_compat.connect(database.database_path) as connection:  # a rollout left over from before this fix
        connection.execute("INSERT INTO policy_rollouts (rollout_id, policy_id, percentage, agent_allowlist_json, status, created_by, created_at, updated_at, org_id)"
                           " VALUES ('legacy', ?, 100, '[]', 'ACTIVE', 'x', '2026-01-01', '2026-01-01', ?)", (old["policy_id"], OURS))
    assert policy_integrations.effective_rollout_policy("any_agent", org_id=OURS) is None


def test_approval_ends_the_rollout_of_the_version_it_archives(world):
    base = published()
    rollout = policy_integrations.create_rollout(base["policy_id"], 50, [], "author@x", org_id=OURS)
    approve(submit(draft(weights={tools()[0]: 9})))
    assert policy_integrations.get_rollout(rollout["rollout_id"], org_id=OURS)["status"] == "CANCELLED"


# --- Who may do what -------------------------------------------------------------------------------

def test_the_permission_layer_maps_policy_routes_explicitly():
    assert admin_auth.required_permission("POST", "/policy-versions/x/simulate") == "read"
    assert admin_auth.required_permission("POST", "/policy-versions/x/tests/run") == "read"
    for path in ("/policy-versions/drafts", "/policy-versions/x/submit", "/policy-versions/x/rebase", "/policy-versions/x/rollback",
                 "/policy-versions/x/tests", "/policy-versions/x/approve"):
        assert admin_auth.required_permission("POST", path) == "admin:manage", path


def test_drafting_is_for_platform_admins_only_for_now(world):
    analyst = person("SECURITY_ANALYST", "analyst@greyguard.local")
    current = published()
    body = {"permissions": current["permissions"], "risk_weights": current["risk_weights"], "max_blocked_attempts": 3, "max_risk_score": 100,
            "change_summary": "try"}
    client, headers = http(analyst)
    assert client.post("/policy-versions/drafts", headers=headers, json=body).status_code == 403
    with pytest.raises(api.HTTPException) as refused:  # and the route itself agrees with the layer
        api.require_policy_editor(analyst)
    assert refused.value.status_code == 403


def test_an_auditor_can_simulate_and_run_tests_but_change_nothing(world):
    auditor = make_auditor()
    client, headers = http(auditor)
    policy_id = published()["policy_id"]
    before = database_fingerprint()
    assert client.post(f"/policy-versions/{policy_id}/simulate", headers=headers, json={"action": tools()[0]}).status_code == 200
    assert client.post(f"/policy-versions/{policy_id}/tests/run", headers=headers).status_code == 200
    assert client.post(f"/policy-versions/{policy_id}/rebase", headers=headers).status_code == 403
    assert client.post(f"/policy-versions/{policy_id}/approve", headers=headers).status_code == 403
    assert database_fingerprint() == before


def test_the_review_says_who_may_approve_and_why_not(world):
    client, headers = http(world["ours"])
    me = client.get("/auth/me", headers=headers).json()
    mine = submit(draft(weights={tools()[0]: 9}, author=me["admin_id"]))
    checks = client.get(f"/policy-versions/{mine['policy_id']}/review", headers=headers).json()["checks"]
    assert checks["can_approve"] is False and "another Platform Administrator" in checks["approve_unavailable_reason"]
    assert checks["tests"]["state"] == "none" and checks["base_is_published"] is True
    other = person("PLATFORM_ADMIN", "second-admin@greyguard.local")
    client2, headers2 = http(other)
    assert client2.get(f"/policy-versions/{mine['policy_id']}/review", headers=headers2).json()["checks"]["can_approve"] is True
    auditor_view = http(make_auditor())
    assert "Only a Platform Administrator" in auditor_view[0].get(f"/policy-versions/{mine['policy_id']}/review", headers=auditor_view[1]).json()["checks"]["approve_unavailable_reason"]


def test_approval_refusals_are_409_with_a_reason_code(world):
    a, b = tools()[:2]
    stale = submit(draft({a: flip(published()["permissions"][a])}, author="first@x"))
    approve(submit(draft({b: flip(published()["permissions"][b])}, author="second@x")))
    client, headers = http(world["ours"])
    response = client.post(f"/policy-versions/{stale['policy_id']}/approve?acknowledge_conflicts=true", headers=headers)
    assert response.status_code == 409 and response.headers["X-GreyGuard-Refusal"] == "stale"
    conflict = client.post(f"/policy-versions/{stale['policy_id']}/rebase", headers=headers)
    assert conflict.status_code == 201, conflict.text


# --- Tenant isolation ------------------------------------------------------------------------------

def test_another_orgs_version_cannot_be_rebased_approved_or_rejected(world):
    theirs = policy_control.create_policy_draft(*[published(world["other_org"])[key] for key in ("permissions", "risk_weights")],
                                                3, 100, "theirs", "them@x", org_id=world["other_org"])
    client, headers = http(world["ours"])
    for path in (f"/policy-versions/{theirs['policy_id']}/rebase", f"/policy-versions/{theirs['policy_id']}/approve",
                 f"/policy-versions/{theirs['policy_id']}/reject?note=nope"):
        assert client.post(path, headers=headers).status_code == 404, path
    assert policy_control.get_policy_version(theirs["policy_id"], org_id=world["other_org"])["status"] == "DRAFT"
