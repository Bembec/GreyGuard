"""P7.5 item 7, step 5: version history and rollback information.

Rollback only to a version that was once enforced (archived) and differs from the published one; the
rollback draft records what it returns to; the review says when checks apply and what to return to if
the change goes wrong; the timeline is org-scoped and read-only for auditors.
"""
import pytest

from backend.app import organizations, policy_change, policy_control
from backend.tests.test_agent_tenancy import tenants  # noqa: F401  (fixture)
from backend.tests.test_control_graph import database_fingerprint, make_auditor, warmed_client, world  # noqa: F401  (fixture)

OURS = organizations.DEFAULT_ORG_ID


def published(org_id=OURS):
    return policy_control.get_published_policy(org_id=org_id)


def change(org_id=OURS, author="author@x", summary="change"):
    """Draft that flips the first tool's decision."""
    current = published(org_id)
    tool = sorted(current["permissions"])[0]
    flipped = "ALLOW" if current["permissions"][tool] == "BLOCK" else "BLOCK"
    return policy_control.create_policy_draft({**current["permissions"], tool: flipped}, current["risk_weights"],
                                              current["max_blocked_attempts"], current["max_risk_score"], summary, author, org_id=org_id)


def publish(version, org_id=OURS):
    policy_control.submit_policy(version["policy_id"], version["created_by"], org_id=org_id)
    return policy_control.approve_policy(version["policy_id"], "approver@x", org_id=org_id, acknowledge_conflicts=True)


def call(token, method, path):
    client = warmed_client({"X-Admin-Pin": token})
    return client.request(method, path, headers={"X-Admin-Pin": token})


# --- Rollback rules --------------------------------------------------------------------------------

def test_rollback_is_only_to_an_archived_version_that_differs(world):
    first = published()
    with pytest.raises(ValueError, match="published before"):
        policy_control.create_rollback_draft(first["policy_id"], "a@x", org_id=OURS)  # the published one itself
    never = change()
    with pytest.raises(ValueError, match="published before"):
        policy_control.create_rollback_draft(never["policy_id"], "a@x", org_id=OURS)  # a draft never enforced anything
    publish(change(author="b@x"))
    rollback = policy_control.create_rollback_draft(first["policy_id"], "a@x", org_id=OURS)
    assert rollback["status"] == "DRAFT" and rollback["permissions"] == first["permissions"]
    assert policy_control.rollback_source(rollback["policy_id"], org_id=OURS)["policy_id"] == first["policy_id"]
    assert "ROLLBACK_OF" in [event["event_type"] for event in policy_control.get_policy_history(rollback["policy_id"], org_id=OURS)]


def test_rollback_to_an_archived_version_with_the_same_rules_is_refused(world):
    first = published()
    second = publish(change(author="b@x"))
    # Publish the original rules again: version 1 is archived but identical to what is enforced.
    publish(policy_control.create_rollback_draft(first["policy_id"], "c@x", org_id=OURS))
    assert policy_control.get_policy_version(second["policy_id"], org_id=OURS)["status"] == "ARCHIVED"
    with pytest.raises(ValueError, match="nothing to roll back"):
        policy_control.create_rollback_draft(first["policy_id"], "a@x", org_id=OURS)
    # The history agrees: no rollback offered to the identical version, but to the different one.
    offered = {item["policy_id"]: item["can_roll_back_to"] for item in policy_change.timeline(org_id=OURS)["versions"]}
    assert offered[first["policy_id"]] is False and offered[second["policy_id"]] is True


def test_the_rollback_route_says_why_it_refuses(world):
    response = call(world["ours"], "POST", f"/policy-versions/{published()['policy_id']}/rollback")
    assert response.status_code == 400 and "published before" in response.json()["detail"]


# --- Review fields ---------------------------------------------------------------------------------

def test_the_review_of_a_rollback_says_what_it_returns_to_and_what_to_return_to_if_it_goes_wrong(world):
    first = published()
    second = publish(change(author="b@x"))
    rollback = policy_control.create_rollback_draft(first["policy_id"], "a@x", org_id=OURS)
    body = policy_change.review(rollback["policy_id"], org_id=OURS)
    assert body["checks_apply"] is True
    assert body["rollback_of"]["version_number"] == first["version_number"]
    assert body["if_this_goes_wrong"] == {"policy_id": second["policy_id"], "version_number": second["version_number"]}
    assert body["rules"]  # it shows what reverting undoes


def test_checks_and_rollback_information_apply_only_to_an_open_change(world):
    first = published()
    publish(change(author="b@x"))
    for version_id in (first["policy_id"], published()["policy_id"]):  # archived, published
        body = policy_change.review(version_id, org_id=OURS)
        assert body["checks_apply"] is False and body["if_this_goes_wrong"] is None and body["rollback_of"] is None


# --- Timeline --------------------------------------------------------------------------------------

def test_the_timeline_lists_every_version_newest_first_with_labels(world):
    first = published()
    second = publish(change(author="b@x"))
    rollback = policy_control.create_rollback_draft(first["policy_id"], "a@x", org_id=OURS)
    response = call(world["ours"], "GET", "/policy-versions/timeline")
    assert response.status_code == 200, response.text
    body = response.json()
    numbers = [item["version_number"] for item in body["versions"]]
    assert numbers == sorted(numbers, reverse=True)
    by_id = {item["policy_id"]: item for item in body["versions"]}
    assert by_id[rollback["policy_id"]]["rollback_of_version"] == first["version_number"]
    assert by_id[first["policy_id"]]["can_roll_back_to"] is True
    assert by_id[second["policy_id"]]["can_roll_back_to"] is False  # it is the published one
    assert by_id[rollback["policy_id"]]["can_roll_back_to"] is False  # never enforced
    assert body["published_version"] == second["version_number"]
    assert body["chain"]["intact"] is True


def test_the_timeline_never_shows_another_orgs_versions(world):
    published(world["other_org"])  # the other org's first policy exists
    theirs = {item["policy_id"] for item in policy_control.list_policy_versions(org_id=world["other_org"])}
    ours = {item["policy_id"] for item in call(world["ours"], "GET", "/policy-versions/timeline").json()["versions"]}
    assert ours and theirs and not ours & theirs


def test_another_orgs_version_cannot_be_rolled_back_to(world):
    theirs = published(world["other_org"])
    response = call(world["ours"], "POST", f"/policy-versions/{theirs['policy_id']}/rollback")
    assert response.status_code == 404


def test_an_auditor_reads_the_timeline_and_cannot_roll_back(world):
    first = published()
    publish(change(author="b@x"))
    auditor = make_auditor()
    warmed_client({"X-Admin-Pin": auditor})
    before = database_fingerprint()
    assert call(auditor, "GET", "/policy-versions/timeline").status_code == 200
    assert call(auditor, "POST", f"/policy-versions/{first['policy_id']}/rollback").status_code == 403
    assert database_fingerprint() == before


def test_the_timeline_needs_a_session(world):
    assert warmed_client({"X-Admin-Pin": world["ours"]}).get("/policy-versions/timeline").status_code == 401
