"""P7.5 item 7, step 1: the before/after diff and comparing policy versions.

Reads only, one org: another org's version is the same 404 as a missing one.
"""
import pytest

from backend.app import organizations, policy_change, policy_control
from backend.tests.test_agent_tenancy import tenants  # noqa: F401  (fixture)
from backend.tests.test_control_graph import database_fingerprint, make_auditor, warmed_client, world  # noqa: F401  (fixture)

OURS = organizations.DEFAULT_ORG_ID


def policy(permissions, weights, blocked=3, risk=100):
    return {"permissions": permissions, "risk_weights": weights, "max_blocked_attempts": blocked, "max_risk_score": risk}


def draft(change=None, weights=None, org_id=OURS, author="author@greyguard.local", **thresholds):
    current = policy_control.get_published_policy(org_id=org_id)
    permissions = {**current["permissions"], **(change or {})}
    risk_weights = {**current["risk_weights"], **(weights or {})}
    for action in [action for action, decision in permissions.items() if decision is None]:
        permissions.pop(action), risk_weights.pop(action)
    return policy_control.create_policy_draft(permissions, risk_weights, thresholds.get("blocked", current["max_blocked_attempts"]),
                                              thresholds.get("risk", current["max_risk_score"]), "test change", author, org_id=org_id)


def publish(version, org_id=OURS):
    policy_control.submit_policy(version["policy_id"], version["created_by"], org_id=org_id)
    return policy_control.approve_policy(version["policy_id"], "approver@greyguard.local", org_id=org_id, acknowledge_conflicts=True)


def get(token, path):
    client = warmed_client({"X-Admin-Pin": token})
    return client.get(path, headers={"X-Admin-Pin": token})


# --- The diff --------------------------------------------------------------------------------------

def test_each_kind_of_change_has_its_own_plain_sentence():
    before = policy({"a": "ALLOW", "b": "ALLOW", "c": "ASK", "d": "BLOCK", "e": "ALLOW"}, {"a": 10, "b": 10, "c": 30, "d": 50, "e": 5})
    after = policy({"a": "BLOCK", "b": "ASK", "c": "ASK", "e": "ALLOW", "f": "ALLOW"}, {"a": 60, "b": 10, "c": 45, "e": 5, "f": 0})
    result = policy_change.diff(before, after)
    by_action = {rule["action"]: rule for rule in result["rules"]}
    assert by_action["a"]["text"] == "`a` would be blocked (was allowed). Risk weight 10 → 60."
    assert by_action["b"]["text"] == "`b` would need approval (was allowed)."
    assert by_action["c"]["text"] == "`c` risk weight 30 → 45 (still needs approval)."
    assert by_action["d"]["text"] == "`d` removed: still blocked, because tools not in the policy are blocked."
    assert by_action["f"]["text"] == "`f` added: allowed, risk weight 0."
    assert "e" not in by_action and result["unchanged_rules"] == 1
    assert [rule["kind"] for rule in result["rules"]] == ["decision", "removed", "decision", "added", "weight"]


def test_the_most_restrictive_changes_come_first_and_weights_last():
    before = policy({"x": "BLOCK", "y": "ALLOW", "z": "ALLOW", "w": "ASK"}, {"x": 50, "y": 1, "z": 1, "w": 30})
    after = policy({"x": "ALLOW", "y": "BLOCK", "z": "ASK", "w": "ASK"}, {"x": 50, "y": 1, "z": 1, "w": 31})
    order = [rule["action"] for rule in policy_change.diff(before, after)["rules"]]
    assert order == ["y", "z", "x", "w"]


def test_a_removed_tool_counts_as_blocked_because_enforcement_blocks_unlisted_tools():
    before = policy({"x": "ALLOW", "y": "ALLOW", "z": "BLOCK"}, {"x": 1, "y": 1, "z": 1})
    result = policy_change.diff(before, policy({"y": "ALLOW"}, {"y": 1}))
    by_action = {rule["action"]: rule for rule in result["rules"]}
    assert by_action["x"]["kind"] == "removed" and by_action["x"]["effective_after"] == "BLOCK" and by_action["x"]["more_restrictive"] is True
    assert by_action["z"]["more_restrictive"] is False
    assert result["summary"] == "1 rule more restrictive, 1 blocked tool removed."


def test_thresholds_and_the_summary():
    before = policy({"x": "ALLOW"}, {"x": 1}, blocked=3, risk=100)
    after = policy({"x": "BLOCK", "n": "ALLOW"}, {"x": 1, "n": 0}, blocked=5, risk=100)
    result = policy_change.diff(before, after)
    assert [item["name"] for item in result["thresholds"]] == ["max_blocked_attempts"]
    assert result["thresholds"][0]["text"] == "Blocked attempts before an agent is suspended: 3 → 5."
    assert result["summary"] == "1 rule more restrictive, 1 tool added, 1 threshold changed."


def test_identical_content_is_said_and_ids_never_count():
    content = policy({"x": "ALLOW"}, {"x": 1})
    result = policy_change.diff({**content, "policy_id": "a", "version_number": 1}, {**content, "policy_id": "b", "version_number": 9})
    assert result["identical"] is True and result["rules"] == [] and result["summary"] == "No change: the content is identical."


# --- Review and compare through the API ------------------------------------------------------------

def test_a_draft_is_reviewed_against_the_published_version(world):
    tool = sorted(policy_control.get_published_policy(org_id=OURS)["permissions"])[0]
    version = draft({tool: "BLOCK"} if policy_control.get_published_policy(org_id=OURS)["permissions"][tool] != "BLOCK" else {tool: "ALLOW"})
    response = get(world["ours"], f"/policy-versions/{version['policy_id']}/review")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["against"] == "published" and body["base_is_published"] is True and body["stale_note"] is None
    assert [rule["action"] for rule in body["rules"]] == [tool] and body["identical"] is False


def test_a_draft_whose_base_was_superseded_is_flagged_stale(world):
    tools = sorted(policy_control.get_published_policy(org_id=OURS)["permissions"])
    stale = draft({tools[0]: "BLOCK"}, author="first@greyguard.local")
    publish(draft({tools[1]: "BLOCK"}, author="second@greyguard.local"))
    body = get(world["ours"], f"/policy-versions/{stale['policy_id']}/review").json()
    assert body["base_is_published"] is False
    assert "Approving it as it is would undo that version's changes." in body["stale_note"]
    # Against what is enforced now, the stale draft visibly loosens the newer change: the revert is no longer silent.
    assert any(rule["action"] == tools[1] for rule in body["rules"])


def test_compare_any_two_versions_and_the_route_is_not_taken_for_a_version_id(world):
    first = policy_control.get_published_policy(org_id=OURS)
    tool = sorted(first["permissions"])[0]
    second = publish(draft({tool: "BLOCK" if first["permissions"][tool] != "BLOCK" else "ALLOW"}))
    response = get(world["ours"], f"/policy-versions/compare?from={first['policy_id']}&to={second['policy_id']}")
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["from"]["version_number"] == first["version_number"] and body["to"]["version_number"] == second["version_number"]
    assert [rule["action"] for rule in body["rules"]] == [tool]


def test_another_orgs_version_is_the_same_404_as_a_missing_one(world):
    theirs = policy_control.get_published_policy(org_id=world["other_org"])
    ours = policy_control.get_published_policy(org_id=OURS)
    for path in (f"/policy-versions/{theirs['policy_id']}/review", "/policy-versions/no-such/review",
                 f"/policy-versions/compare?from={ours['policy_id']}&to={theirs['policy_id']}",
                 f"/policy-versions/compare?from={theirs['policy_id']}&to={ours['policy_id']}",
                 f"/policy-versions/compare?from=no-such&to={ours['policy_id']}"):
        response = get(world["ours"], path)
        assert response.status_code == 404 and response.json()["detail"] == "Policy version not found.", path


def test_an_auditor_reads_the_review_and_the_comparison_and_nothing_changes(world):
    auditor = make_auditor()
    warmed_client({"X-Admin-Pin": auditor})
    published = policy_control.get_published_policy(org_id=OURS)
    before = database_fingerprint()
    assert get(auditor, f"/policy-versions/{published['policy_id']}/review").status_code == 200
    assert get(auditor, f"/policy-versions/compare?from={published['policy_id']}&to={published['policy_id']}").json()["identical"] is True
    assert database_fingerprint() == before


@pytest.mark.parametrize("query", ["", "?from=x", "?to=x"])
def test_compare_needs_both_versions(world, query):
    assert get(world["ours"], f"/policy-versions/compare{query}").status_code == 422


def test_authors_are_shown_by_email_not_by_internal_id(world):
    client = warmed_client({"X-Admin-Pin": world["ours"]})
    me = client.get("/auth/me", headers={"X-Admin-Pin": world["ours"]}).json()
    version = draft({}, weights={sorted(policy_control.get_published_policy(org_id=OURS)["risk_weights"])[0]: 77}, author=me["admin_id"])
    body = get(world["ours"], f"/policy-versions/{version['policy_id']}/review").json()
    assert body["version"]["created_by"] == me["email"]
