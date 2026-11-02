"""Safe change management for policy versions (P7.5 item 7, design approved 2026-11-02).

Step 1: the before/after diff, and comparing any two versions of one organization.

- **Reads only, one org.** Every version is read under the caller's org; another org's version is
  the same KeyError (404) as a missing one.
- **Only what changes.** One entry per tool whose decision or weight differs, plus each threshold
  that differs. Unchanged rules are counted, not listed.
- **The most restrictive first:** anything that becomes BLOCK (a removed tool counts, because
  enforcement treats an unlisted tool as BLOCK), then ASK, then ALLOW, then weight-only changes.
- **Plain language, never generated:** one fixed sentence per kind of change.
"""
from __future__ import annotations

from typing import Any

from .policy_control import get_policy_version, get_published_policy

THRESHOLDS = {
    "max_blocked_attempts": "Blocked attempts before an agent is suspended",
    "max_risk_score": "Risk score at which an agent is suspended",
}
RANK = {"BLOCK": 0, "ASK": 1, "ALLOW": 2}
PHRASE = {"ALLOW": "allowed", "ASK": "would need approval", "BLOCK": "blocked"}
WAS = {"ALLOW": "allowed", "ASK": "needed approval", "BLOCK": "blocked"}
STILL = {"ALLOW": "still allowed", "ASK": "still needs approval", "BLOCK": "still blocked"}


def _rule_change(action: str, before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any] | None:
    b_decision, a_decision = before["permissions"].get(action), after["permissions"].get(action)
    b_weight, a_weight = before["risk_weights"].get(action), after["risk_weights"].get(action)
    if b_decision is None:
        kind, text = "added", f"`{action}` added: {PHRASE[a_decision]}, risk weight {a_weight}."
    elif a_decision is None:
        kind = "removed"
        text = (f"`{action}` removed: still blocked, because tools not in the policy are blocked." if b_decision == "BLOCK"
                else f"`{action}` removed: it would be blocked (was {WAS[b_decision]}).")
    elif b_decision != a_decision:
        kind = "decision"
        text = f"`{action}` {'would be ' if a_decision != 'ASK' else ''}{PHRASE[a_decision]} (was {WAS[b_decision]})."
        if b_weight != a_weight:
            text += f" Risk weight {b_weight} → {a_weight}."
    elif b_weight != a_weight:
        kind, text = "weight", f"`{action}` risk weight {b_weight} → {a_weight} ({STILL[a_decision]})."
    else:
        return None
    effective_after = a_decision or "BLOCK"
    return {
        "action": action, "kind": kind, "text": text,
        "before": None if b_decision is None else {"decision": b_decision, "risk_weight": b_weight},
        "after": None if a_decision is None else {"decision": a_decision, "risk_weight": a_weight},
        "effective_after": effective_after,
        "more_restrictive": b_decision is not None and RANK[effective_after] < RANK[b_decision],
    }


def diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """What changes from `before` to `after`: content only, never ids, status or authors."""
    actions = sorted(set(before["permissions"]) | set(after["permissions"]))
    rules = [change for action in actions if (change := _rule_change(action, before, after))]
    rules.sort(key=lambda change: (change["kind"] == "weight", RANK[change["effective_after"]], change["action"]))
    thresholds = [
        {"name": name, "label": label, "before": before[name], "after": after[name],
         "text": f"{label}: {before[name]} → {after[name]}."}
        for name, label in THRESHOLDS.items() if before[name] != after[name]
    ]
    unchanged = len(actions) - len(rules)
    return {
        "rules": rules,
        "thresholds": thresholds,
        "unchanged_rules": unchanged,
        "identical": not rules and not thresholds,
        "summary": _summary(rules, thresholds),
    }


def _summary(rules: list[dict[str, Any]], thresholds: list[dict[str, Any]]) -> str:
    if not rules and not thresholds:
        return "No change: the content is identical."
    parts = []
    restrictive = sum(1 for rule in rules if rule["more_restrictive"])
    removed_no_effect = sum(1 for rule in rules if rule["kind"] == "removed" and not rule["more_restrictive"])
    loosened = sum(1 for rule in rules if rule["before"] and RANK[rule["effective_after"]] > RANK[rule["before"]["decision"]])
    added = sum(1 for rule in rules if rule["kind"] == "added")
    weights = sum(1 for rule in rules if rule["kind"] == "weight")
    for count, singular, plural in ((restrictive, "rule more restrictive", "rules more restrictive"),
                                     (loosened, "rule less restrictive", "rules less restrictive"),
                                     (added, "tool added", "tools added"),
                                     (removed_no_effect, "blocked tool removed", "blocked tools removed"),
                                     (weights, "risk weight changed", "risk weights changed"),
                                     (len(thresholds), "threshold changed", "thresholds changed")):
        if count:
            parts.append(f"{count} {singular if count == 1 else plural}")
    return ", ".join(parts) + "."


def _person(actor: str | None) -> str | None:
    """Policy versions record administrators by id; show their email where the id is known."""
    if not actor:
        return actor
    from .admin_auth import get_administrator
    try:
        return get_administrator(actor).get("email") or actor
    except KeyError:
        return actor  # already an email, a system actor, or a removed administrator


def _label(version: dict[str, Any]) -> dict[str, Any]:
    label = {key: version[key] for key in ("policy_id", "version_number", "status", "change_summary", "created_by",
                                            "created_at", "approved_by", "published_at", "supersedes_policy_id")}
    label["created_by"], label["approved_by"] = _person(label["created_by"]), _person(label["approved_by"])
    return label


def compare(from_id: str, to_id: str, *, org_id: str) -> dict[str, Any]:
    """Diff between any two versions of one org (KeyError if either is not the org's)."""
    before = get_policy_version(from_id, org_id=org_id)
    after = get_policy_version(to_id, org_id=org_id)
    if before is None or after is None:
        raise KeyError("Policy version not found.")
    return {"from": _label(before), "to": _label(after), **diff(before, after)}


def review(policy_id: str, *, org_id: str) -> dict[str, Any]:
    """A version against what is enforced now, and whether it is still based on that."""
    version = get_policy_version(policy_id, org_id=org_id)
    if version is None:
        raise KeyError("Policy version not found.")
    published = get_published_policy(org_id=org_id)
    base_id = version["supersedes_policy_id"]
    base = get_policy_version(base_id, org_id=org_id) if base_id else None
    stale = version["status"] in ("DRAFT", "PENDING_APPROVAL") and published is not None and base_id != published["policy_id"]
    return {
        "version": _label(version),
        "published": _label(published) if published else None,
        "base": _label(base) if base else None,
        "against": "published",
        "base_is_published": not stale,
        "stale_note": (f"This draft was based on version {base['version_number'] if base else '?'}, but version "
                       f"{published['version_number']} has been published since. Approving it as it is would undo that version's "
                       "changes.") if stale else None,
        **(diff(published, version) if published else {"rules": [], "thresholds": [], "unchanged_rules": 0,
                                                        "identical": False, "summary": "No published version to compare with."}),
    }
