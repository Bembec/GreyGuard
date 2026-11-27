"""Impact preview for a policy version (P7.5 item 7, step 3).

Design: docs/roadmap/archive/p7.5-safe-change-design.md, section 3 and the review's should-fix list,
approved by the owner on 2026-11-02. What publishing this version would change, counted from
existing records.

Rules this module keeps:
- **Read-only.** Every source is a SELECT of its own; nothing is seeded, derived or cached
  (get_published_policy and get_emergency_controls seed on read, so they are not used here).
- **One org.** Every query filters on the caller's org_id. Another org's version is the same
  KeyError (404) as a missing one, and another org's agents, requests, gateways and incidents are
  never counted, even for tools both orgs use.
- **The baseline is what enforces now:** each agent's effective policy (an active, valid rollout's
  version, else the published one), not the decision recorded at the time, which an earlier change
  may already have reversed. A tool not in a policy is BLOCK with weight 50, as in enforcement.
- **Only the rule is replayed.** Risk accumulation, suspension and emergency controls depend on the
  order of past events, so they are described, not replayed. Refused decisions, dry runs and tools
  GreyGuard cannot execute are counted separately, never mixed into "decided differently".
- **Bounded.** The window is 30 days by default and never reaches past retained history. Requests
  are aggregated in SQL; listed items are capped, and every cap is reported.
- **Honest links.** An incident without an exact request link is counted as unlinked, never as
  affected.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

from . import db_compat as sqlite3
from . import main
from .control_graph import default_window, retained_from
from .database import database_path
from .policy_change import diff
from .policy_integrations import rollout_includes
from .time_range import TimeRange
from .tool_gateway import get_supported_tools

SAMPLE = 50
MAX_GROUPS = 20_000
UNLISTED_WEIGHT = 50  # main.evaluate_action: a tool not in the policy is BLOCK, weight 50
LIVE = ("PENDING_APPROVAL", "PUBLISHED")  # a rollout applies only while its version is one of these


def _rows(sql: str, parameters: tuple, *, table_may_be_missing: bool = False) -> list[Any]:
    with sqlite3.connect(database_path) as connection:
        connection.row_factory = sqlite3.Row
        try:
            return connection.execute(sql, parameters).fetchall()
        except sqlite3.Error as error:
            # gateway_nodes is created on first use on SQLite: no table means no gateways.
            if table_may_be_missing and "no such table" in str(error):
                return []
            raise


def _policy(row) -> dict[str, Any]:
    return {"policy_id": row["policy_id"], "version_number": row["version_number"], "status": row["status"],
            "permissions": json.loads(row["permissions_json"]), "risk_weights": json.loads(row["risk_weights_json"]),
            "max_blocked_attempts": row["max_blocked_attempts"], "max_risk_score": row["max_risk_score"]}


def _version(policy_id: str, org_id: str) -> dict[str, Any] | None:
    rows = _rows("SELECT * FROM policy_versions WHERE policy_id = ? AND org_id = ?", (policy_id, org_id))
    return _policy(rows[0]) if rows else None


def _published(org_id: str) -> dict[str, Any] | None:
    rows = _rows("SELECT * FROM policy_versions WHERE status = 'PUBLISHED' AND org_id = ? ORDER BY version_number DESC LIMIT 1", (org_id,))
    return _policy(rows[0]) if rows else None


def _builtin() -> dict[str, Any]:
    """What enforcement uses when an org has no published version at all."""
    return {"policy_id": None, "version_number": None, "status": "BUILTIN", "permissions": dict(main.permissions),
            "risk_weights": dict(main.risk_weights), "max_blocked_attempts": main.max_blocked_attempts,
            "max_risk_score": main.max_risk_score}


def decide(policy: dict[str, Any], action: str) -> str:
    return policy["permissions"].get(action, "BLOCK")


def weight(policy: dict[str, Any], action: str) -> int:
    return policy["risk_weights"].get(action, UNLISTED_WEIGHT)


def _emergency(org_id: str) -> dict[str, Any]:
    rows = _rows("SELECT global_deny, disabled_agents_json, disabled_tools_json FROM policy_emergency_controls "
                 "WHERE control_id = 1 AND org_id = ?", (org_id,))
    if not rows:
        return {"global_deny": False, "disabled_agents": [], "disabled_tools": []}
    return {"global_deny": bool(rows[0]["global_deny"]), "disabled_agents": json.loads(rows[0]["disabled_agents_json"]),
            "disabled_tools": json.loads(rows[0]["disabled_tools_json"])}


def _rollout(org_id: str, version: dict[str, Any], published: dict[str, Any] | None) -> dict[str, Any] | None:
    """The org's active rollout, and what publishing this version does to it.

    Enforcement uses the newest ACTIVE rollout, and only while its version is pending or published.
    Approval ends a rollout that staged the version it archives (policy_control.approve_policy)."""
    rows = _rows("SELECT rollout_id, policy_id, percentage, agent_allowlist_json FROM policy_rollouts "
                 "WHERE status = 'ACTIVE' AND org_id = ? ORDER BY created_at DESC LIMIT 1", (org_id,))
    if not rows:
        return None
    row = rows[0]
    staged = _version(row["policy_id"], org_id)
    if staged is None or staged["status"] not in LIVE:
        effect = "not_applying"
    elif published is not None and staged["policy_id"] == published["policy_id"]:
        effect = "ends_on_publish"
    elif staged["policy_id"] == version["policy_id"]:
        effect = "stages_this_version"
    else:
        effect = "keeps_its_version"
    return {"rollout_id": row["rollout_id"], "percentage": row["percentage"],
            "allowlist": json.loads(row["agent_allowlist_json"]), "policy": staged, "effect": effect,
            "version_number": staged["version_number"] if staged else None,
            "version_status": staged["status"] if staged else None}


def _changed_tools(baseline: dict[str, Any], version: dict[str, Any]) -> tuple[set[str], set[str]]:
    """Tools whose effective decision changes, and tools whose decision or effective weight does."""
    actions = set(baseline["permissions"]) | set(version["permissions"])
    decisions = {action for action in actions if decide(baseline, action) != decide(version, action)}
    either = decisions | {action for action in actions if weight(baseline, action) != weight(version, action)}
    return decisions, either


def _capped(items: list[Any]) -> dict[str, Any]:
    return {"items": items[:SAMPLE], "total": len(items), "more": max(0, len(items) - SAMPLE)}


def impact(policy_id: str, *, org_id: str, window: TimeRange | None = None, now: datetime | None = None) -> dict[str, Any]:
    """What publishing this version would change in the org, over the window (default 30 days)."""
    now = now or datetime.now(timezone.utc)
    version = _version(policy_id, org_id)
    if version is None:
        raise KeyError("Policy version not found.")
    published = _published(org_id)
    baseline = published or _builtin()
    window = window or default_window(org_id, now)
    changes = diff(baseline, version)
    decision_tools, changed_tools = _changed_tools(baseline, version)
    thresholds_changed = bool(changes["thresholds"])
    emergency = _emergency(org_id)
    rollout = _rollout(org_id, version, published)

    def in_rollout(agent_name: str) -> bool:
        return bool(rollout) and rollout["effect"] in ("keeps_its_version", "stages_this_version") and \
            rollout_includes(agent_name, rollout["allowlist"], rollout["percentage"])

    # --- Agents -------------------------------------------------------------------------------------
    runtime = {row["agent_name"]: row for row in _rows(
        "SELECT agent_name, agent_status, risk_score, blocked_attempts FROM agent_runtime_states WHERE org_id = ?", (org_id,))}
    agents = {"affected": [], "suspended": [], "emergency_disabled": [], "credential_revoked": [], "in_rollout": []}
    for row in _rows("SELECT agent_name, scopes_json, credential_status FROM agent_identities "
                     "WHERE org_id = ? AND archived_at IS NULL ORDER BY agent_name", (org_id,)):
        name = row["agent_name"]
        tools = sorted(set(json.loads(row["scopes_json"] or "[]")) & changed_tools)
        if not tools and not thresholds_changed:
            continue
        entry = {"agent_name": name, "tools": tools}
        if row["credential_status"] != "ACTIVE":
            agents["credential_revoked"].append(entry)
        elif emergency["global_deny"] or name in emergency["disabled_agents"]:
            agents["emergency_disabled"].append(entry)
        elif name in runtime and runtime[name]["agent_status"] == "SUSPENDED":
            agents["suspended"].append(entry)
        elif in_rollout(name):
            agents["in_rollout"].append(entry)
        else:
            agents["affected"].append(entry)

    # --- Requests in the window, replayed against the rule ---------------------------------------
    fragment, bounds = window.condition("timestamp")
    groups = _rows(
        "SELECT agent_name, action, policy_decision, dry_run, COUNT(*) AS requests FROM tool_requests "
        f"WHERE org_id = ? AND {fragment} GROUP BY agent_name, action, policy_decision, dry_run LIMIT ?",  # nosec B608  # fragment is built from constants; every value is a bound parameter
        (org_id, *bounds, MAX_GROUPS + 1))
    truncated = len(groups) > MAX_GROUPS
    supported = set(get_supported_tools())
    excluded = {"refused": 0, "dry_run": 0, "not_executable": 0, "in_rollout": 0}
    replayed = changed = in_window = 0
    transitions: dict[tuple[str, str], int] = {}
    per_tool: dict[str, dict[str, Any]] = {}
    for group in groups[:MAX_GROUPS]:
        count, action, name = group["requests"], group["action"], group["agent_name"]
        in_window += count
        if group["dry_run"]:
            excluded["dry_run"] += count
        elif group["policy_decision"] == "REFUSED":
            excluded["refused"] += count
        elif action not in supported:
            excluded["not_executable"] += count
        elif in_rollout(name):
            excluded["in_rollout"] += count
        else:
            replayed += count
            before, after = decide(baseline, action), decide(version, action)
            if before != after:
                changed += count
                transitions[(before, after)] = transitions.get((before, after), 0) + count
                tool = per_tool.setdefault(action, {"action": action, "from": before, "to": after, "requests": 0, "agents": set()})
                tool["requests"] += count
                tool["agents"].add(name)
    tools_list = sorted(({**tool, "agents": len(tool["agents"]),
                          "emergency_disabled": action in emergency["disabled_tools"] or emergency["global_deny"]}
                         for action, tool in per_tool.items()), key=lambda tool: (-tool["requests"], tool["action"]))

    # --- Pending approvals: open items, whatever the window ------------------------------------------
    pending = []
    if decision_tools:
        marks = ",".join("?" for _ in decision_tools)
        for row in _rows(
                "SELECT request_id, agent_name, action, timestamp FROM tool_requests WHERE org_id = ? AND approval_status = 'PENDING' "
                f"AND policy_decision = 'ASK' AND action IN ({marks}) ORDER BY timestamp DESC",  # nosec B608  # placeholders only; every value is a bound parameter
                (org_id, *sorted(decision_tools))):
            if decide(version, row["action"]) != "ASK":
                pending.append({"request_id": row["request_id"], "agent_name": row["agent_name"], "action": row["action"],
                                "requested_at": row["timestamp"], "would_be": decide(version, row["action"])})

    # --- Open incidents whose triggering decision this change reverses -----------------------------
    open_clause = "a.status NOT IN ('RESOLVED', 'DISMISSED')"
    unlinked = _rows(
        "SELECT COUNT(*) AS n FROM security_alerts a LEFT JOIN tool_requests r ON r.request_id = a.request_id AND r.org_id = a.org_id "
        f"WHERE a.org_id = ? AND {open_clause} AND r.request_id IS NULL", (org_id,))[0]["n"]  # nosec B608  # constant clause
    open_total = _rows(f"SELECT COUNT(*) AS n FROM security_alerts a WHERE a.org_id = ? AND {open_clause}", (org_id,))[0]["n"]  # nosec B608  # constant clause
    incidents = []
    if decision_tools:
        marks = ",".join("?" for _ in decision_tools)
        for row in _rows(
                "SELECT a.alert_id, a.title, a.severity, a.status, a.created_at, r.request_id, r.action, r.policy_decision "
                "FROM security_alerts a JOIN tool_requests r ON r.request_id = a.request_id AND r.org_id = a.org_id "
                f"WHERE a.org_id = ? AND {open_clause} AND r.action IN ({marks}) ORDER BY a.created_at DESC",  # nosec B608  # constant clause and placeholders; every value is a bound parameter
                (org_id, *sorted(decision_tools))):
            recorded, now_decides, would = row["policy_decision"], decide(baseline, row["action"]), decide(version, row["action"])
            if recorded == now_decides and would != recorded:
                incidents.append({"alert_id": row["alert_id"], "title": row["title"], "severity": row["severity"],
                                  "status": row["status"], "request_id": row["request_id"], "action": row["action"],
                                  "decided": recorded, "would_be": would})

    # --- Integrations: gateways and the rollout ----------------------------------------------------
    gateways = []
    for row in _rows("SELECT node_id, name, last_seen_at, max_offline_seconds FROM gateway_nodes "
                     "WHERE org_id = ? AND status = 'ACTIVE' ORDER BY name", (org_id,), table_may_be_missing=True):
        seen = datetime.fromisoformat(row["last_seen_at"]) if row["last_seen_at"] else None
        allowance = timedelta(seconds=row["max_offline_seconds"])
        silent = seen is None or seen < now - allowance
        gateways.append({
            "node_id": row["node_id"], "name": row["name"], "last_seen_at": row["last_seen_at"], "silent": silent,
            # A bundle is valid for the offline allowance from issue, and was issued no later than the
            # last heartbeat, so a node that stops refreshing enforces the old version at most until then.
            "old_version_valid_until_at_most": None if silent else (seen + allowance).isoformat(),
        })

    thresholds = []
    for item in changes["thresholds"]:
        column = "risk_score" if item["name"] == "max_risk_score" else "blocked_attempts"
        over = sorted(entry["agent_name"] for entry in agents["affected"]
                      if entry["agent_name"] in runtime and item["after"] <= runtime[entry["agent_name"]][column] < item["before"])
        thresholds.append({**item, "agents_newly_over": len(over), "agent_names": over[:SAMPLE]})

    result = {
        "version": {key: version[key] for key in ("policy_id", "version_number", "status")},
        "against": {key: baseline[key] for key in ("policy_id", "version_number", "status")},
        "generated_at": now.isoformat(),
        "window": {**window.as_dict(), "retained_from": retained_from(org_id, now), "default": window.since == default_window(org_id, now).since},
        "summary": changes["summary"],
        "identical": changes["identical"],
        "changed_tools": sorted(changed_tools),
        "agents": {"affected": _capped(agents["affected"]),
                   "excluded": {key: _capped(agents[key]) for key in ("suspended", "emergency_disabled", "credential_revoked", "in_rollout")},
                   "basis": "thresholds" if thresholds_changed else "scopes"},
        "requests": {"in_window": in_window, "replayed": replayed, "changed": changed, "excluded": excluded,
                     "transitions": [{"from": before, "to": after, "requests": count}
                                     for (before, after), count in sorted(transitions.items(), key=lambda pair: -pair[1])],
                     "tools": tools_list[:SAMPLE], "more_tools": max(0, len(tools_list) - SAMPLE), "truncated": truncated},
        "pending_approvals": {**_capped(pending),
                              "note": "Execution checks the decision recorded when the request was made, so an approval given after "
                                      "this change is published still lets the request run." if pending else None},
        "incidents": {"affected": _capped(incidents), "open": open_total, "unlinked": unlinked},
        "thresholds": thresholds,
        "gateways": {"active": len(gateways), "silent": sum(1 for node in gateways if node["silent"]), "nodes": gateways[:SAMPLE]},
        "rollout": None if rollout is None else {
            key: rollout[key] for key in ("rollout_id", "percentage", "effect", "version_number", "version_status")},
        "emergency": {"global_deny": emergency["global_deny"], "disabled_tools": sorted(set(emergency["disabled_tools"]) & changed_tools)},
        "limitations": [
            "Only the rule is replayed: risk accumulation, suspensions and emergency controls depend on the order of past "
            "events and are not replayed.",
            "Requests outside the window, or older than retained history, are not counted.",
            "Counts compare each agent's current policy with this version, not the decision recorded at the time.",
        ],
    }
    result["digest"] = digest(result)
    return result


def digest(preview: dict[str, Any]) -> str:
    """A fingerprint of what the preview says (its counts and lists, not when it was generated), so
    the approval can record whether the approver saw the same preview the server computes then."""
    body = {key: value for key, value in preview.items() if key not in ("generated_at", "digest", "window")}
    # The default window's start moves with the clock, so it is recorded as "default", not its start.
    window = preview["window"]
    body["window"] = {"default": True} if window["default"] else {"since": window["since"], "until": window["until"]}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def approval_note(preview: dict[str, Any] | None, seen_digest: str | None, without_preview: bool) -> str:
    """One readable sentence for the history: what the preview said at approval, and what the approver saw."""
    if preview is None:
        counts = "The impact preview could not be computed at approval."
    else:
        requests = preview["requests"]
        counts = (f"Impact at approval (window from {preview['window']['since'][:10]}): "
                  f"{preview['agents']['affected']['total']} agent(s) affected, "
                  f"{requests['changed']} of {requests['replayed']} replayed request(s) decided differently, "
                  f"{preview['pending_approvals']['total']} pending approval(s), "
                  f"{preview['incidents']['affected']['total']} open incident(s), "
                  f"{preview['gateways']['active']} active gateway(s). Digest {preview['digest'][:16]}.")
    if without_preview:
        saw = "The approver confirmed approving without a preview."
    elif not seen_digest:
        saw = "The approver did not send the preview they saw."
    elif preview is not None and seen_digest == preview["digest"]:
        saw = "The approver saw this same preview."
    else:
        saw = f"The approver saw a different preview (digest {seen_digest[:16]}); the data changed after they loaded it."
    return f"{counts} {saw}"
