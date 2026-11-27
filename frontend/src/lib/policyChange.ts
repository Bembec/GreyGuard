/** Policy change review (P7.5 item 7): the shapes the diff endpoints return. */

export type Decision = "ALLOW" | "ASK" | "BLOCK"
export type RuleChange = {
  action: string
  kind: "added" | "removed" | "decision" | "weight"
  text: string
  before: { decision: Decision; risk_weight: number } | null
  after: { decision: Decision; risk_weight: number } | null
  effective_after: Decision
  more_restrictive: boolean
}
export type ThresholdChange = { name: string; label: string; before: number; after: number; text: string }
export type VersionLabel = {
  policy_id: string
  version_number: number
  status: string
  change_summary: string
  created_by: string
  created_at: string
  approved_by: string | null
  published_at: string | null
  supersedes_policy_id: string | null
  content_fingerprint?: string | null
  content_fingerprint_basis?: FingerprintBasis | null
  approved_fingerprint?: string | null
  approved_fingerprint_basis?: FingerprintBasis | null
  fingerprinted_at_upgrade?: string | null
}
export type FingerprintBasis = "submit" | "approval" | "upgrade" | "seeded"

/** Which fingerprint to show for a version, and how honestly to label when it was taken. */
export function describeFingerprint(version: VersionLabel, formatDate: (value: string) => string): { value: string; label: string } | null {
  const approved = version.approved_fingerprint
  const value = approved ?? version.content_fingerprint
  if (!value) return null
  const basis = approved ? version.approved_fingerprint_basis : version.content_fingerprint_basis
  const label = basis === "approval" ? "taken at approval"
    : basis === "submit" ? "taken at submit"
    : basis === "seeded" ? "of the imported first version"
    : `taken at upgrade${version.fingerprinted_at_upgrade ? ` on ${formatDate(version.fingerprinted_at_upgrade)}` : ""}, not at approval`
  return { value, label }
}
export type Diff = { rules: RuleChange[]; thresholds: ThresholdChange[]; unchanged_rules: number; identical: boolean; summary: string }
export type Conflict = { action: string; severity: string; code: string; detail: string }
export type Checks = {
  base_is_published: boolean
  identical: boolean
  tests: { total: number; failed: string[]; state: "none" | "passing" | "failing" }
  conflicts: Conflict[]
  can_approve: boolean
  approve_unavailable_reason: string | null
  can_rebase: boolean
  can_reject: boolean
}
export type RebaseConflict = { item: string; base: unknown; draft: unknown; published: unknown }

/** "tool:send_email" → "send_email"; "threshold:max_risk_score" → "Risk-score limit". */
export function describeItem(item: string): string {
  const [kind, name] = item.split(":", 2)
  if (kind === "threshold") return name === "max_risk_score" ? "Risk-score limit" : "Blocked-attempt limit"
  return name
}

/** A merge value: a tool's [decision, weight], a threshold's number, or absent. */
export function describeValue(value: unknown): string {
  if (value == null) return "Not in the policy"
  if (Array.isArray(value)) return `${value[0]} · ${value[1]}`
  return String(value)
}

export type Review = Diff & {
  checks: Checks
  version: VersionLabel
  published: VersionLabel | null
  base: VersionLabel | null
  against: "published"
  base_is_published: boolean
  stale_note: string | null
  /** Checks gate publication, so they apply only while the change is open (DRAFT or PENDING_APPROVAL). */
  checks_apply: boolean
  /** The version a rollback draft returns to. */
  rollback_of: VersionLabel | null
  /** Rollback information shown before approval: the version to return to if this change goes wrong. */
  if_this_goes_wrong: { policy_id: string; version_number: number } | null
}
export type Comparison = Diff & { from: VersionLabel; to: VersionLabel }

export const KIND_LABEL: Record<RuleChange["kind"], string> = { added: "Added", removed: "Removed", decision: "Decision", weight: "Risk weight" }

/** "ALLOW · 10" for a side of a rule, or the reason it has none. */
export function describeSide(side: RuleChange["before"], kind: RuleChange["kind"], which: "before" | "after"): string {
  if (side) return `${side.decision} · ${side.risk_weight}`
  if (kind === "added" && which === "before") return "Not in the policy"
  return "Not in the policy (blocked)"
}

/* --- Impact preview (P7.5 item 7, step 3) ------------------------------------------------------ */

export type Capped<T> = { items: T[]; total: number; more: number }
export type AgentEntry = { agent_name: string; tools: string[] }
export type ToolImpact = { action: string; from: Decision; to: Decision; requests: number; agents: number; emergency_disabled: boolean }
export type PendingImpact = { request_id: string; agent_name: string; action: string; requested_at: string; would_be: Decision }
export type IncidentImpact = { alert_id: string; title: string; severity: string; status: string; request_id: string; action: string; decided: Decision; would_be: Decision }
export type GatewayImpact = { node_id: string; name: string; last_seen_at: string | null; silent: boolean; old_version_valid_until_at_most: string | null }
export type RolloutEffect = "keeps_its_version" | "ends_on_publish" | "stages_this_version" | "not_applying"
export type VersionRef = { policy_id: string | null; version_number: number | null; status: string }

export type Impact = {
  version: VersionRef
  against: VersionRef
  generated_at: string
  window: { since: string; until: string | null; retained_from: string; default: boolean }
  summary: string
  identical: boolean
  changed_tools: string[]
  agents: {
    affected: Capped<AgentEntry>
    excluded: Record<"suspended" | "emergency_disabled" | "credential_revoked" | "in_rollout", Capped<AgentEntry>>
    basis: "scopes" | "thresholds"
  }
  requests: {
    in_window: number
    replayed: number
    changed: number
    excluded: Record<"refused" | "dry_run" | "not_executable" | "in_rollout", number>
    transitions: { from: Decision; to: Decision; requests: number }[]
    tools: ToolImpact[]
    more_tools: number
    truncated: boolean
  }
  pending_approvals: Capped<PendingImpact> & { note: string | null }
  incidents: { affected: Capped<IncidentImpact>; open: number; unlinked: number }
  thresholds: (ThresholdChange & { agents_newly_over: number; agent_names: string[] })[]
  gateways: { active: number; silent: number; nodes: GatewayImpact[] }
  rollout: { rollout_id: string; percentage: number; effect: RolloutEffect; version_number: number | null; version_status: string | null } | null
  emergency: { global_deny: boolean; disabled_tools: string[] }
  limitations: string[]
  digest: string
}

const plural = (count: number, one: string, many = `${one}s`) => `${count.toLocaleString()} ${count === 1 ? one : many}`

/** "30 ALLOW → ASK, 7 ALLOW → BLOCK", or null when nothing is decided differently. */
export function describeTransitions(transitions: Impact["requests"]["transitions"]): string | null {
  if (!transitions.length) return null
  return transitions.map((item) => `${item.requests.toLocaleString()} ${item.from} → ${item.to}`).join(", ")
}

/** The requests that were not replayed, and why, as one sentence (null when none). */
export function describeExcluded(excluded: Impact["requests"]["excluded"]): string | null {
  const parts = [
    excluded.refused && `${plural(excluded.refused, "refused request")} (emergency control or suspension)`,
    excluded.dry_run && plural(excluded.dry_run, "dry run"),
    excluded.not_executable && `${plural(excluded.not_executable, "request")} for tools GreyGuard cannot execute`,
    excluded.in_rollout && `${plural(excluded.in_rollout, "request")} from agents kept on a rollout`,
  ].filter(Boolean)
  return parts.length ? `Not replayed: ${parts.join("; ")}.` : null
}

/** What publication does to the active rollout, in one sentence. */
export function describeRollout(rollout: Impact["rollout"], inRollout: number, thisVersion: number): string | null {
  if (!rollout) return null
  const v = rollout.version_number == null ? "an unknown version" : `version ${rollout.version_number}`
  switch (rollout.effect) {
    case "keeps_its_version":
      return `${plural(inRollout, "agent")} in the active rollout keep ${v}: publication does not change rollouts.`
    case "stages_this_version":
      return `${plural(inRollout, "agent")} in the active rollout already use version ${thisVersion}; nothing changes for them.`
    case "ends_on_publish":
      return `The active rollout stages the published ${v}; approval archives that version and ends the rollout, so its agents move to version ${thisVersion}.`
    case "not_applying":
      return `The active rollout stages ${v}, which is ${(rollout.version_status ?? "no longer valid").toLowerCase().replace("_", " ")}; it no longer decides anything, so its agents already use the published version.`
  }
}

/** One gateway's line: when it picks up the new version, and how long it may keep the old one. */
export function describeGateway(node: GatewayImpact, thisVersion: number, formatDate: (value: string) => string): string {
  if (node.silent) return "Past its offline allowance: it denies every request until it refreshes, then receives this version."
  const until = node.old_version_valid_until_at_most
  return `Receives version ${thisVersion} at its next refresh${until ? `; if it cannot refresh, its current bundle expires by ${formatDate(until)} at the latest` : ""}.`
}

/** A link to the tool requests behind a count: same tool, same window. Not filtered by decision,
 * because the preview compares with the current policy, and a request may have been recorded under an older one. */
export function requestsLink(action: string, since: string, until: string | null): string {
  const query = new URLSearchParams({ q: action, since })
  if (until) query.set("until", until)
  return `/requests?${query.toString()}`
}

/* --- Version history (P7.5 item 7, step 5) ----------------------------------------------------- */

export type TimelineVersion = VersionLabel & {
  approved_at: string | null
  rollback_of_version: number | null
  base_version: number | null
  can_roll_back_to: boolean
}
export type ChainStatus = { intact: boolean; events_checked: number; first_break_event_id: number | string | null; reason: string | null }
export type Timeline = { versions: TimelineVersion[]; published_version: number | null; chain: ChainStatus }

/** What a version is, in a few words, for the history list. */
export function describeVersionOrigin(version: TimelineVersion): string {
  if (version.rollback_of_version != null) return `Rollback to version ${version.rollback_of_version}`
  if (version.base_version != null) return `Based on version ${version.base_version}`
  return "First version"
}

/** The sentence under the history heading: is the change chain intact? */
export function describeChain(chain: ChainStatus): string {
  if (chain.intact) return `Change history verified: ${chain.events_checked.toLocaleString()} recorded event${chain.events_checked === 1 ? "" : "s"}, unbroken hash chain.`
  return `Change history does not verify${chain.reason ? `: ${chain.reason}` : ""}. Treat this history as suspect and export the change records for investigation.`
}
