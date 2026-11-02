"""P7.5 item 7, step 3: the impact preview of a policy version.

Design section 3 and the review's should-fix list (approved 2026-11-02). These tests hold it to:
- the baseline is each agent's current effective policy, and only the rule is replayed;
- refused decisions, dry runs, tools GreyGuard cannot execute and agents kept on a rollout are
  counted separately, never as "decided differently";
- a removed tool is BLOCK, as in enforcement;
- agents that are suspended, emergency-disabled or revoked are excluded and counted;
- rollouts: kept, ended by publication, or no longer applying;
- 30 days by default and never past retained history;
- one org only; read-only for an auditor; capped lists that say they are capped;
- what the preview said at approval, and whether the approver saw it, is recorded.
"""
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

from backend.app import api, database, db_compat, gateways, main, organizations, policy_control, policy_impact, policy_integrations
from backend.tests.test_agent_tenancy import PASSWORD, tenants  # noqa: F401  (fixture)
from backend.tests.test_control_graph import database_fingerprint, make_auditor, warmed_client, world  # noqa: F401  (fixture)
from backend.tests.test_policy_safe_publish import approve, draft, events, published, submit

OURS = organizations.DEFAULT_ORG_ID


@pytest.fixture()
def org(world, monkeypatch):  # noqa: F811
    for module in (policy_impact, gateways):
        monkeypatch.setattr(module, "database_path", database.database_path)
    gateways.initialize_gateways()
    return world


def agent(token, name, scopes=("read_file", "write_note", "delete_file")):
    return api.register_agent_identity(api.AgentRegistration(agent_name=name, scopes=list(scopes)), token)


def request(name, action="read_file", dry_run=False):
    return main.submit_tool_request(name, action, "note.txt", {"content": "x"}, dry_run=dry_run)


def sql(statement, parameters=()):
    with db_compat.connect(database.database_path) as connection:
        connection.execute(statement, parameters)


def runtime(name, status="ACTIVE", risk=0, blocked=0):
    sql("UPDATE agent_runtime_states SET agent_status = ?, risk_score = ?, blocked_attempts = ? WHERE agent_name = ? AND org_id = ?",
        (status, risk, blocked, name, OURS))


def preview(version, org_id=OURS, **kwargs):
    return policy_impact.impact(version["policy_id"], org_id=org_id, **kwargs)


def names(capped):
    return sorted(item["agent_name"] for item in capped["items"])


# --- Requests, replayed against the rule ----------------------------------------------------------

def test_requests_are_replayed_against_the_draft_rule(org):
    agent(org["ours"], "a1")
    for _ in range(3):
        request("a1", "read_file")
    request("a1", "write_note")
    result = preview(draft({"read_file": "ASK"}))
    assert result["requests"]["in_window"] == 4 and result["requests"]["replayed"] == 4
    assert result["requests"]["changed"] == 3
    assert result["requests"]["transitions"] == [{"from": "ALLOW", "to": "ASK", "requests": 3}]
    [tool] = result["requests"]["tools"]
    assert tool["action"] == "read_file" and tool["requests"] == 3 and tool["agents"] == 1
    assert names(result["agents"]["affected"]) == ["a1"]


def test_a_removed_tool_is_replayed_as_block(org):
    agent(org["ours"], "a1")
    request("a1", "read_file")
    current = published()
    removed = policy_control.create_policy_draft(
        {k: v for k, v in current["permissions"].items() if k != "read_file"},
        {k: v for k, v in current["risk_weights"].items() if k != "read_file"},
        current["max_blocked_attempts"], current["max_risk_score"], "remove read_file", "author@x", org_id=OURS)
    assert preview(removed)["requests"]["transitions"] == [{"from": "ALLOW", "to": "BLOCK", "requests": 1}]


def test_refused_dry_run_and_unexecutable_requests_are_counted_apart(org):
    agent(org["ours"], "a1")
    request("a1", "read_file")
    request("a1", "read_file", dry_run=True)
    request("a1", "delete_file")  # ASK in policy, but not a tool this install can execute
    policy_control.update_emergency_controls(False, [], ["read_file"], [], "x", org_id=OURS)
    request("a1", "read_file")  # refused by the emergency control
    policy_control.update_emergency_controls(False, [], [], [], "x", org_id=OURS)
    result = preview(draft({"read_file": "BLOCK", "delete_file": "BLOCK"}))["requests"]
    assert result["in_window"] == 4
    assert result["excluded"] == {"refused": 1, "dry_run": 1, "not_executable": 1, "in_rollout": 0}
    assert result["replayed"] == 1 and result["changed"] == 1


def test_the_baseline_is_the_current_policy_not_the_recorded_decision(org):
    agent(org["ours"], "a1")
    request("a1", "read_file")  # recorded ALLOW
    approve(submit(draft({"read_file": "BLOCK"}, author="first@x")))
    # The published policy already blocks read_file; a draft that also blocks it changes nothing
    # for that request, although its recorded decision was ALLOW.
    result = preview(draft({"read_file": "BLOCK", "write_note": "BLOCK"}))
    assert result["requests"]["changed"] == 0 and result["requests"]["replayed"] == 1


# --- Pending approvals and incidents --------------------------------------------------------------

def test_pending_approvals_whose_tool_would_no_longer_ask_are_listed_with_the_caveat(org):
    agent(org["ours"], "a1")
    first, second = request("a1", "write_note"), request("a1", "write_note")
    result = preview(draft({"write_note": "BLOCK"}))["pending_approvals"]
    assert result["total"] == 2 and {item["request_id"] for item in result["items"]} == {first["request_id"], second["request_id"]}
    assert all(item["would_be"] == "BLOCK" for item in result["items"])
    assert "still lets the request run" in result["note"]
    assert preview(draft({"read_file": "BLOCK"}))["pending_approvals"]["total"] == 0


def alert(alert_id, request_id, org_id=OURS, status="OPEN"):
    now = datetime.now(timezone.utc).isoformat()
    sql("INSERT INTO security_alerts (alert_id, source_event_id, created_at, updated_at, agent_name, request_id, event_type, action, "
        "outcome, severity, status, title, summary, evidence_json, org_id) VALUES (?, ?, ?, ?, 'a1', ?, 'POLICY', 'read_file', 'ALLOW', "
        "'HIGH', ?, ?, 'summary', '{}', ?)", (alert_id, f"src-{alert_id}", now, now, request_id, status, f"Alert {alert_id}", org_id))


def test_open_incidents_count_only_exact_links_to_a_reversed_decision(org):
    agent(org["ours"], "a1")
    agent(org["theirs"], "b1")
    allowed = request("a1", "read_file")
    theirs = request("b1", "read_file")
    alert("linked", allowed["request_id"])
    alert("resolved", allowed["request_id"], status="RESOLVED")
    alert("unlinked", None)
    alert("theirs", theirs["request_id"], org_id=org["other_org"])
    result = preview(draft({"read_file": "BLOCK"}))["incidents"]
    assert [item["alert_id"] for item in result["affected"]["items"]] == ["linked"]
    assert result["affected"]["items"][0]["would_be"] == "BLOCK"
    assert result["open"] == 2 and result["unlinked"] == 1


def test_an_incident_already_reversed_by_an_earlier_change_is_not_counted_again(org):
    agent(org["ours"], "a1")
    allowed = request("a1", "read_file")  # recorded ALLOW
    alert("linked", allowed["request_id"])
    approve(submit(draft({"read_file": "ASK"}, author="first@x")))  # the published policy already reversed it
    assert preview(draft({"read_file": "BLOCK"}))["incidents"]["affected"]["total"] == 0


# --- Agents: who is affected, and who is excluded -----------------------------------------------

def test_agents_without_a_scope_for_a_changed_tool_are_not_affected(org):
    agent(org["ours"], "reader", scopes=["read_file"])
    agent(org["ours"], "writer", scopes=["write_note"])
    assert names(preview(draft({"read_file": "ASK"}))["agents"]["affected"]) == ["reader"]


def test_suspended_emergency_disabled_and_revoked_agents_are_excluded_and_counted(org):
    for name in ("ok", "suspended", "disabled", "revoked"):
        agent(org["ours"], name)
    runtime("suspended", "SUSPENDED")
    policy_control.update_emergency_controls(False, ["disabled"], [], [], "x", org_id=OURS)
    main.revoke_agent_credential("revoked", org_id=OURS)
    result = preview(draft({"read_file": "ASK"}))["agents"]
    assert names(result["affected"]) == ["ok"]
    assert {key: names(value) for key, value in result["excluded"].items()} == {
        "suspended": ["suspended"], "emergency_disabled": ["disabled"], "credential_revoked": ["revoked"], "in_rollout": []}


def test_a_weight_change_counts_the_agents_it_applies_to(org):
    agent(org["ours"], "a1", scopes=["write_note"])
    result = preview(draft(weights={"write_note": 33}))
    assert names(result["agents"]["affected"]) == ["a1"] and result["requests"]["changed"] == 0


def test_a_threshold_change_counts_every_agent_and_those_newly_over_the_limit(org):
    agent(org["ours"], "near", scopes=["read_file"])
    agent(org["ours"], "far", scopes=["read_file"])
    agent(org["ours"], "over", scopes=["read_file"])
    runtime("near", risk=60)
    runtime("far", risk=5)
    runtime("over", risk=120)  # already over the old limit (raised earlier): not newly over
    current = published()
    lower = policy_control.create_policy_draft(current["permissions"], current["risk_weights"], current["max_blocked_attempts"], 50,
                                               "lower the risk limit", "author@x", org_id=OURS)
    result = preview(lower)
    assert result["agents"]["basis"] == "thresholds" and names(result["agents"]["affected"]) == ["far", "near", "over"]
    [threshold] = result["thresholds"]
    assert threshold["name"] == "max_risk_score" and threshold["agents_newly_over"] == 1 and threshold["agent_names"] == ["near"]


# --- Rollouts ------------------------------------------------------------------------------------

def test_agents_in_a_rollout_keep_its_version_and_their_requests_are_set_apart(org):
    agent(org["ours"], "staged")
    agent(org["ours"], "plain")
    other = submit(draft({"write_note": "BLOCK"}, author="other@x"))
    policy_integrations.create_rollout(other["policy_id"], 0, ["staged"], "x", org_id=OURS)
    request("staged", "read_file")
    request("plain", "read_file")
    result = preview(draft({"read_file": "ASK"}))
    assert result["rollout"]["effect"] == "keeps_its_version" and result["rollout"]["version_number"] == other["version_number"]
    assert names(result["agents"]["affected"]) == ["plain"] and names(result["agents"]["excluded"]["in_rollout"]) == ["staged"]
    assert result["requests"]["excluded"]["in_rollout"] == 1 and result["requests"]["changed"] == 1


def test_a_rollout_of_the_published_version_ends_on_publication(org):
    agent(org["ours"], "staged")
    policy_integrations.create_rollout(published()["policy_id"], 0, ["staged"], "x", org_id=OURS)
    result = preview(draft({"read_file": "ASK"}))
    assert result["rollout"]["effect"] == "ends_on_publish" and names(result["agents"]["affected"]) == ["staged"]


def test_a_rollout_of_a_version_no_longer_valid_is_flagged_and_ignored(org):
    agent(org["ours"], "staged")
    other = submit(draft({"write_note": "BLOCK"}, author="other@x"))
    policy_integrations.create_rollout(other["policy_id"], 0, ["staged"], "x", org_id=OURS)
    sql("UPDATE policy_versions SET status = 'REJECTED' WHERE policy_id = ? AND org_id = ?", (other["policy_id"], OURS))  # as an older install left it
    result = preview(draft({"read_file": "ASK"}))
    assert result["rollout"]["effect"] == "not_applying" and result["rollout"]["version_status"] == "REJECTED"
    assert names(result["agents"]["affected"]) == ["staged"]


def test_preview_and_enforcement_select_the_same_rollout_agents(org):
    selected = [name for name in (f"agent{i}" for i in range(200)) if policy_integrations.rollout_includes(name, [], 30)]
    assert 30 < len(selected) < 90  # the deterministic bucket, shared by both


# --- Gateways ------------------------------------------------------------------------------------

def gateway(name, org_id=OURS, seen_ago=None, status="ACTIVE", allowance=3600):
    seen = None if seen_ago is None else (datetime.now(timezone.utc) - seen_ago).isoformat()
    sql("INSERT INTO gateway_nodes (node_id, org_id, name, status, max_offline_seconds, created_by, created_at, last_seen_at) "
        "VALUES (?, ?, ?, ?, ?, 'x', ?, ?)", (f"node-{name}", org_id, name, status, allowance, datetime.now(timezone.utc).isoformat(), seen))


def test_active_gateways_are_listed_with_how_long_they_may_keep_the_old_version(org):
    gateway("online", seen_ago=timedelta(minutes=5))
    gateway("quiet", seen_ago=timedelta(hours=3))
    gateway("revoked", status="REVOKED", seen_ago=timedelta(minutes=1))
    gateway("theirs", org_id=org["other_org"], seen_ago=timedelta(minutes=1))
    result = preview(draft({"read_file": "ASK"}))["gateways"]
    assert result["active"] == 2 and result["silent"] == 1
    online, quiet = result["nodes"]
    assert online["name"] == "online" and online["old_version_valid_until_at_most"] is not None
    assert quiet["name"] == "quiet" and quiet["silent"] and quiet["old_version_valid_until_at_most"] is None


# --- Window and retention ------------------------------------------------------------------------

def test_the_default_window_is_30_days_and_wider_ranges_stay_within_retention(org):
    agent(org["ours"], "a1")
    old = request("a1", "read_file")
    request("a1", "read_file")
    sql("UPDATE tool_requests SET timestamp = ? WHERE request_id = ? AND org_id = ?",
        ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), old["request_id"], OURS))
    version = draft({"read_file": "ASK"})
    default = preview(version)
    assert default["window"]["default"] is True and default["requests"]["in_window"] == 1
    token = org["ours"]
    since = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    wider = api.policy_version_impact(version["policy_id"], since=since, until=None, x_admin_pin=token)
    assert wider["window"]["default"] is False and wider["requests"]["in_window"] == 2
    with pytest.raises(HTTPException) as error:
        api.policy_version_impact(version["policy_id"], since=(datetime.now(timezone.utc) - timedelta(days=500)).isoformat(),
                                  until=None, x_admin_pin=token)
    assert error.value.status_code == 422


# --- Tenant isolation, read-only, caps -------------------------------------------------------------

def test_another_orgs_records_are_never_counted_and_its_versions_are_404(org):
    agent(org["ours"], "a1")
    agent(org["theirs"], "b1")
    request("a1", "read_file")
    for _ in range(5):
        request("b1", "read_file")
    request("b1", "write_note")
    result = preview(draft({"read_file": "ASK", "write_note": "BLOCK"}))
    assert result["requests"]["in_window"] == 1 and names(result["agents"]["affected"]) == ["a1"]
    assert result["pending_approvals"]["total"] == 0
    theirs = draft({"read_file": "ASK"}, org_id=org["other_org"])
    with pytest.raises(HTTPException) as error:
        api.policy_version_impact(theirs["policy_id"], since=None, until=None, x_admin_pin=org["ours"])
    assert error.value.status_code == 404
    with pytest.raises(KeyError):
        preview(theirs)  # under our org: the same as missing


def test_an_auditor_reads_the_preview_and_changes_nothing(org):
    agent(org["ours"], "a1")
    request("a1", "read_file")
    version = draft({"read_file": "ASK"})
    token = make_auditor()
    client, headers = warmed_client({"X-Admin-Pin": token}), {"X-Admin-Pin": token}
    before = database_fingerprint()
    response = client.get(f"/policy-versions/{version['policy_id']}/impact", headers=headers)
    assert response.status_code == 200 and response.json()["requests"]["changed"] == 1
    assert database_fingerprint() == before


def test_lists_are_capped_and_say_how_many_more(org, monkeypatch):
    monkeypatch.setattr(policy_impact, "SAMPLE", 2)
    for name in ("a1", "a2", "a3"):
        agent(org["ours"], name)
    affected = preview(draft({"read_file": "ASK"}))["agents"]["affected"]
    assert len(affected["items"]) == 2 and affected["total"] == 3 and affected["more"] == 1


def test_the_digest_is_stable_and_follows_the_data(org):
    agent(org["ours"], "a1")
    version = draft({"read_file": "ASK"})
    first, again = preview(version), preview(version)
    assert first["digest"] == again["digest"]
    request("a1", "read_file")
    assert preview(version)["digest"] != first["digest"]


# --- What approval records ------------------------------------------------------------------------

def approve_via_api(version, token, **kwargs):
    params = {"acknowledge_conflicts": True, "impact_digest": None, "without_preview": False, "impact_since": None, "impact_until": None, **kwargs}
    return api.approve_policy_version(version["policy_id"], x_admin_pin=token, **params)


def impact_note(version):
    [event] = [item for item in policy_control.get_policy_history(version["policy_id"], org_id=OURS) if item["event_type"] == "IMPACT_AT_APPROVAL"]
    return event["note"]


def test_approval_records_the_preview_the_approver_saw(org):
    agent(org["ours"], "a1")
    request("a1", "read_file")
    version = submit(draft({"read_file": "ASK"}))
    seen = preview(version)["digest"]
    approve_via_api(version, org["ours"], impact_digest=seen)
    note = impact_note(version)
    assert "1 of 1 replayed request(s) decided differently" in note and "saw this same preview" in note
    assert events(version["policy_id"])[:2] == ["APPROVED_AND_PUBLISHED", "IMPACT_AT_APPROVAL"]  # newest first


def test_approval_records_a_stale_preview_or_none(org):
    agent(org["ours"], "a1")
    stale = submit(draft({"read_file": "ASK"}))
    seen = preview(stale)["digest"]
    request("a1", "read_file")  # the data changes after the approver loaded the preview
    approve_via_api(stale, org["ours"], impact_digest=seen)
    assert "saw a different preview" in impact_note(stale)
    without = submit(draft({"write_note": "BLOCK"}))
    approve_via_api(without, org["ours"], without_preview=True)
    assert "confirmed approving without a preview" in impact_note(without)
    silent = submit(draft({"list_files": "ASK"}))
    approve_via_api(silent, org["ours"])
    assert "did not send the preview" in impact_note(silent)


def test_a_refused_approval_records_nothing(org):
    version = submit(draft({"read_file": "ASK"}, author="ours@greyguard.local"))
    before = events(version["policy_id"])
    with pytest.raises(HTTPException):
        approve_via_api(policy_control.get_policy_version(version["policy_id"], org_id=OURS), "not-a-token")
    assert events(version["policy_id"]) == before


def test_a_failing_preview_never_blocks_approval_and_is_recorded(org, monkeypatch):
    version = submit(draft({"read_file": "ASK"}))
    monkeypatch.setattr(policy_impact, "impact", lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("boom")))
    assert approve_via_api(version, org["ours"], without_preview=True)["status"] == "PUBLISHED"
    assert "could not be computed at approval" in impact_note(version)


def test_approval_recomputes_the_preview_over_the_window_the_approver_chose(org):
    agent(org["ours"], "a1")
    old = request("a1", "read_file")
    sql("UPDATE tool_requests SET timestamp = ? WHERE request_id = ? AND org_id = ?",
        ((datetime.now(timezone.utc) - timedelta(days=40)).isoformat(), old["request_id"], OURS))
    version = submit(draft({"read_file": "ASK"}))
    since = (datetime.now(timezone.utc) - timedelta(days=60)).isoformat()
    seen = api.policy_version_impact(version["policy_id"], since=since, until=None, x_admin_pin=org["ours"])
    assert seen["requests"]["changed"] == 1
    approve_via_api(version, org["ours"], impact_digest=seen["digest"], impact_since=since)
    assert "saw this same preview" in impact_note(version)
