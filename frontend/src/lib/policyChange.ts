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
}
export type Diff = { rules: RuleChange[]; thresholds: ThresholdChange[]; unchanged_rules: number; identical: boolean; summary: string }
export type Review = Diff & {
  version: VersionLabel
  published: VersionLabel | null
  base: VersionLabel | null
  against: "published"
  base_is_published: boolean
  stale_note: string | null
}
export type Comparison = Diff & { from: VersionLabel; to: VersionLabel }

export const KIND_LABEL: Record<RuleChange["kind"], string> = { added: "Added", removed: "Removed", decision: "Decision", weight: "Risk weight" }

/** "ALLOW · 10" for a side of a rule, or the reason it has none. */
export function describeSide(side: RuleChange["before"], kind: RuleChange["kind"], which: "before" | "after"): string {
  if (side) return `${side.decision} · ${side.risk_weight}`
  if (kind === "added" && which === "before") return "Not in the policy"
  return "Not in the policy (blocked)"
}
