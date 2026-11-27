"""Safe change management for policy versions (P7.5 item 7, design approved 2026-11-02).

Step 1: the before/after diff, and comparing any two versions of one organization.
Step 2: the checks shown before approval, and rebase (a three-way merge onto the published version).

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

from . import policy_control
from .policy_control import connect, get_policy_version, get_published_policy, policy_content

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
                                            "created_at", "approved_by", "published_at", "supersedes_policy_id",
                                            *policy_control.FINGERPRINT_COLUMNS)}
    label["created_by"], label["approved_by"] = _person(label["created_by"]), _person(label["approved_by"])
    return label


def compare(from_id: str, to_id: str, *, org_id: str) -> dict[str, Any]:
    """Diff between any two versions of one org (KeyError if either is not the org's)."""
    before = get_policy_version(from_id, org_id=org_id)
    after = get_policy_version(to_id, org_id=org_id)
    if before is None or after is None:
        raise KeyError("Policy version not found.")
    return {"from": _label(before), "to": _label(after), **diff(before, after)}


def checks(version: dict[str, Any], published: dict[str, Any] | None, stale: bool, identical: bool, *,
           org_id: str, viewer: dict[str, Any] | None, viewer_actor: str | None) -> dict[str, Any]:
    """What stands between this version and publication, and what this viewer may do about it."""
    tests = policy_control.run_policy_tests(version["policy_id"], org_id=org_id)
    conflicts = policy_control.detect_policy_conflicts(version["policy_id"], org_id=org_id)["conflicts"]
    failed = [item["name"] for item in tests["results"] if not item["passed"]]
    pending = version["status"] == "PENDING_APPROVAL"
    with connect() as connection:
        authors = policy_control.change_authors(connection, version["policy_id"], org_id=org_id)
    is_admin = bool(viewer) and viewer.get("role") == "PLATFORM_ADMIN"
    reason = None
    if not is_admin:
        reason = "Only a Platform Administrator can approve policy changes."
    elif not pending:
        reason = "Only a version waiting for approval can be approved."
    elif viewer_actor in authors:
        reason = "You drafted, edited, submitted or rebased this change; another Platform Administrator must approve it."
    elif stale:
        reason = "It is based on an older version: rebase it first."
    elif identical:
        reason = "It is identical to the published version."
    elif failed:
        reason = f"{len(failed)} saved test(s) fail."
    return {
        "base_is_published": not stale,
        "identical": identical,
        "tests": {"total": tests["total"], "failed": failed,
                  "state": "none" if not tests["total"] else "failing" if failed else "passing"},
        "conflicts": conflicts,
        "can_approve": reason is None,
        "approve_unavailable_reason": reason,
        "can_rebase": is_admin and stale and version["status"] in ("DRAFT", "PENDING_APPROVAL"),
        "can_reject": is_admin and pending,
    }


def review(policy_id: str, *, org_id: str, viewer: dict[str, Any] | None = None, viewer_actor: str | None = None) -> dict[str, Any]:
    """A version against what is enforced now, and whether it is still based on that."""
    version = get_policy_version(policy_id, org_id=org_id)
    if version is None:
        raise KeyError("Policy version not found.")
    published = get_published_policy(org_id=org_id)
    base_id = version["supersedes_policy_id"]
    base = get_policy_version(base_id, org_id=org_id) if base_id else None
    stale = version["status"] in ("DRAFT", "PENDING_APPROVAL") and published is not None and base_id != published["policy_id"]
    changes = (diff(published, version) if published else {"rules": [], "thresholds": [], "unchanged_rules": 0,
                                                            "identical": False, "summary": "No published version to compare with."})
    source = policy_control.rollback_source(policy_id, org_id=org_id)
    open_change = version["status"] in ("DRAFT", "PENDING_APPROVAL")
    return {
        "checks": checks(version, published, stale, changes["identical"], org_id=org_id, viewer=viewer, viewer_actor=viewer_actor),
        # Checks gate publication, so they apply only to a change still open (step 5).
        "checks_apply": open_change,
        "rollback_of": _label(source) if source else None,
        # Rollback information shown before approval: what to return to if this change goes wrong.
        "if_this_goes_wrong": ({"policy_id": published["policy_id"], "version_number": published["version_number"]}
                               if open_change and published else None),
        "version": _label(version),
        "published": _label(published) if published else None,
        "base": _label(base) if base else None,
        "against": "published",
        "base_is_published": not stale,
        "stale_note": (f"This draft was based on version {base['version_number'] if base else '?'}, but version "
                       f"{published['version_number']} has been published since. Approving it as it is would undo that version's "
                       "changes.") if stale else None,
        **changes,
    }


# --- Rebase (step 2) -------------------------------------------------------------------------------


class RebaseConflict(ValueError):
    """Both this draft and the published version changed the same item differently."""

    def __init__(self, conflicts: list[dict[str, Any]]):
        super().__init__(f"{len(conflicts)} item(s) were changed both here and in the published version. Choose which to keep.")
        self.conflicts = conflicts


def _items(version: dict[str, Any]) -> dict[str, Any]:
    """Each tool (decision and weight together) and each threshold, as one comparable value."""
    items: dict[str, Any] = {f"tool:{action}": (decision, version["risk_weights"].get(action))
                             for action, decision in version["permissions"].items()}
    items.update({f"threshold:{name}": version[name] for name in THRESHOLDS})
    return items


def three_way(base: dict[str, Any], draft: dict[str, Any], current: dict[str, Any],
              resolutions: dict[str, str] | None = None) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Apply this draft's own changes (draft vs its base) on top of the current version. An item both
    sides changed differently is a conflict unless `resolutions` says which side to keep."""
    resolutions = resolutions or {}
    b, d, c = _items(base), _items(draft), _items(current)
    merged, conflicts = {}, []
    for key in sorted(set(b) | set(d) | set(c)):
        before, mine, theirs = b.get(key), d.get(key), c.get(key)
        if mine == before:
            chosen = theirs
        elif theirs == before or mine == theirs:
            chosen = mine
        elif resolutions.get(key) in ("draft", "published"):
            chosen = mine if resolutions[key] == "draft" else theirs
        else:
            conflicts.append({"item": key, "base": before, "draft": mine, "published": theirs})
            continue
        merged[key] = chosen
    content = {"permissions": {}, "risk_weights": {}}
    for key, value in merged.items():
        kind, name = key.split(":", 1)
        if kind == "threshold":
            content[name] = value
        elif value is not None:
            content["permissions"][name], content["risk_weights"][name] = value
    return content, conflicts


def rebase(policy_id: str, actor: str, resolutions: dict[str, str] | None = None, *, org_id: str) -> dict[str, Any]:
    """A new draft with this version's own changes on top of the published version. The old version
    becomes SUPERSEDED. Nothing is overwritten silently: a conflict is returned, not resolved."""
    version = get_policy_version(policy_id, org_id=org_id)
    if version["status"] not in ("DRAFT", "PENDING_APPROVAL"):
        raise ValueError("Only a draft or a version waiting for approval can be rebased.")
    published = get_published_policy(org_id=org_id)
    if published is None or version["supersedes_policy_id"] == published["policy_id"]:
        raise ValueError("This version is already based on the published one.")
    base = get_policy_version(version["supersedes_policy_id"], org_id=org_id)
    content, conflicts = three_way(base, version, published, resolutions)
    if conflicts:
        raise RebaseConflict(conflicts)
    for name in THRESHOLDS:
        content.setdefault(name, published[name])
    if content == policy_content(published):
        raise ValueError("After rebasing nothing would change: the published version already contains this change.")
    summary = f"{version['change_summary']} (rebased onto version {published['version_number']})"
    rebased = policy_control.create_policy_draft(content["permissions"], content["risk_weights"], content["max_blocked_attempts"],
                                                 content["max_risk_score"], summary, actor, org_id=org_id)
    with connect() as connection:
        policy_control.add_policy_event(connection, rebased["policy_id"], actor, "REBASED",
                                        f"source={policy_id} Rebased from version {version['version_number']} onto version {published['version_number']}.",
                                        org_id=org_id)
        policy_control.carry_tests_forward(connection, policy_id, rebased["policy_id"], org_id=org_id)
        connection.execute("UPDATE policy_versions SET status = 'SUPERSEDED' WHERE policy_id = ? AND org_id = ? AND status IN ('DRAFT', 'PENDING_APPROVAL')",
                           (policy_id, org_id))
        policy_control.add_policy_event(connection, policy_id, actor, "SUPERSEDED",
                                        f"Replaced by version {rebased['version_number']}, rebased onto version {published['version_number']}.", org_id=org_id)
        policy_control.end_rollouts(connection, [policy_id], actor, "the version it staged was superseded by a rebase", org_id=org_id)
    return get_policy_version(rebased["policy_id"], org_id=org_id)


# --- Change record export (step 4) ------------------------------------------------------------------

def change_record(policy_id: str, *, org_id: str, viewer: dict[str, Any], viewer_actor: str) -> dict[str, Any]:
    """One version's change record, like the incident package: what changed, what the approver saw,
    the checks, every event with its chain hashes, and the fingerprints, with a SHA-256 manifest.
    Any read role may export; every export is recorded (as a chained EXPORTED event)."""
    import hashlib
    from datetime import datetime, timezone

    version = get_policy_version(policy_id, org_id=org_id)
    base = get_policy_version(version["supersedes_policy_id"], org_id=org_id) if version["supersedes_policy_id"] else None
    with connect() as connection:
        events = [dict(row) for row in connection.execute(
            "SELECT event_id, timestamp, actor, event_type, note, previous_hash, event_hash, chained_at_upgrade "
            "FROM policy_change_events WHERE policy_id = ? AND org_id = ? ORDER BY event_id", (policy_id, org_id)).fetchall()]
    for event in events:
        # The chain hashes the stored actor, so it is kept as stored; the display name is added beside it.
        event["actor_display"] = _person(event["actor"])
        event["org_id"], event["policy_id"] = org_id, policy_id
    published = get_published_policy(org_id=org_id)
    stale = version["status"] in ("DRAFT", "PENDING_APPROVAL") and published is not None and version["supersedes_policy_id"] != published["policy_id"]
    parts = {
        "version": {**_label(version), **{field: version[field] for field in policy_control.CONTENT_FIELDS}},
        "change": ({"against": "its base", "base": _label(base), **diff(base, version)} if base
                   else {"against": None, "note": "The first version of this organization's policy: there is nothing before it to compare with."}),
        "approval": {
            "impact_at_approval": [event["note"] for event in events if event["event_type"] == "IMPACT_AT_APPROVAL"],
            "conflicts_acknowledged": [event["note"] for event in events if event["event_type"] == "CONFLICTS_ACKNOWLEDGED"],
            "fingerprints": {name: version[name] for name in policy_control.FINGERPRINT_COLUMNS},
        },
        "checks_now": checks(version, published, stale, published is not None and diff(published, version)["identical"],
                             org_id=org_id, viewer=None, viewer_actor=None),
        "events": events,
        "chain": policy_control.verify_policy_chain(org_id=org_id),
    }
    parts["checks_now"] = {key: value for key, value in parts["checks_now"].items() if not key.startswith("can_") and key != "approve_unavailable_reason"}
    manifest = {name: hashlib.sha256(policy_control._canonical(part).encode()).hexdigest() for name, part in parts.items()}
    record = {
        "format": "greyguard.policy-change-record/1",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "exported_by": viewer.get("email") or viewer.get("admin_id"),
        "parts": parts,
        "manifest": {"algorithm": "sha256", "parts": manifest,
                     "record": hashlib.sha256(policy_control._canonical(manifest).encode()).hexdigest()},
        "note": ("Verify a part by hashing its canonical JSON (sorted keys, no spaces). The chain head lets a later check "
                 "detect events removed after this export; fingerprints use the same function as decision records."),
    }
    with connect() as connection:
        policy_control.add_policy_event(connection, policy_id, viewer_actor, "EXPORTED", f"Change record {record['manifest']['record']}", org_id=org_id)
    return record


# --- Version history (step 5) ----------------------------------------------------------------------

def timeline(*, org_id: str) -> dict[str, Any]:
    """Every version of the org, newest first, with who and when, fingerprints, what each rollback
    returns to, and the state of the change chain. Read-only."""
    with connect() as connection:
        rows = connection.execute("SELECT policy_id, note FROM policy_change_events WHERE org_id = ? AND event_type = 'ROLLBACK_OF'",
                                  (org_id,)).fetchall()
    rollbacks = {row["policy_id"]: (row["note"] or "").split()[0][len("source="):] for row in rows}
    versions = policy_control.list_policy_versions(org_id=org_id)
    numbers = {item["policy_id"]: item["version_number"] for item in versions}
    published = next((item for item in versions if item["status"] == "PUBLISHED"), None)
    items = []
    for item in versions:
        label = _label(item)
        label["approved_at"] = item["approved_at"]
        label["rollback_of_version"] = numbers.get(rollbacks.get(item["policy_id"]))
        label["base_version"] = numbers.get(item["supersedes_policy_id"])
        label["can_roll_back_to"] = (item["status"] == "ARCHIVED" and published is not None
                                     and policy_control.policy_content(item) != policy_control.policy_content(published))
        items.append(label)
    return {"versions": items, "published_version": published["version_number"] if published else None,
            "chain": policy_control.verify_policy_chain(org_id=org_id)}
