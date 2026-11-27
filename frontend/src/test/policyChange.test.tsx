// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ToastProvider } from "../context/ToastContext"
import { describeExcluded, describeFingerprint, describeGateway, describeItem, describeRollout, describeSide, describeTransitions, describeValue, requestsLink, type Checks, type Impact, type Review, type VersionLabel } from "../lib/policyChange"
import PolicyChangePage from "../pages/PolicyChangePage"

const label = (n: number, status: string, id = `p${n}`): VersionLabel => ({ policy_id: id, version_number: n, status, change_summary: `v${n}`,
  created_by: "ada@example.com", created_at: "2026-11-02T10:00:00+00:00", approved_by: null, published_at: null, supersedes_policy_id: null })

const CHECKS: Checks = { base_is_published: true, identical: false, tests: { total: 0, failed: [], state: "none" }, conflicts: [],
  can_approve: true, approve_unavailable_reason: null, can_rebase: false, can_reject: true }

const REVIEW: Review = {
  checks: CHECKS,
  version: { ...label(3, "PENDING_APPROVAL"), change_summary: "Tighten email" }, published: label(2, "PUBLISHED"), base: label(2, "PUBLISHED"),
  against: "published", base_is_published: true, stale_note: null,
  checks_apply: true, rollback_of: null, if_this_goes_wrong: { policy_id: "p2", version_number: 2 },
  rules: [
    { action: "send_email", kind: "decision", text: "`send_email` would be blocked (was allowed).", before: { decision: "ALLOW", risk_weight: 10 },
      after: { decision: "BLOCK", risk_weight: 10 }, effective_after: "BLOCK", more_restrictive: true },
    { action: "new_tool", kind: "added", text: "`new_tool` added: allowed, risk weight 0.", before: null, after: { decision: "ALLOW", risk_weight: 0 },
      effective_after: "ALLOW", more_restrictive: false },
  ],
  thresholds: [{ name: "max_risk_score", label: "Risk score", before: 100, after: 80, text: "Risk score at which an agent is suspended: 100 → 80." }],
  unchanged_rules: 7, identical: false, summary: "1 rule more restrictive, 1 tool added, 1 threshold changed.",
}

const empty = { items: [], total: 0, more: 0 }
const IMPACT: Impact = {
  version: { policy_id: "p3", version_number: 3, status: "PENDING_APPROVAL" }, against: { policy_id: "p2", version_number: 2, status: "PUBLISHED" },
  generated_at: "2026-11-02T10:00:00+00:00",
  window: { since: "2026-10-03T10:00:00+00:00", until: null, retained_from: "2025-10-28T10:00:00+00:00", default: true },
  summary: "1 rule more restrictive.", identical: false, changed_tools: ["send_email"],
  agents: { affected: { items: [{ agent_name: "mailer", tools: ["send_email"] }], total: 1, more: 0 },
    excluded: { suspended: { items: [{ agent_name: "frozen", tools: ["send_email"] }], total: 1, more: 0 }, emergency_disabled: empty, credential_revoked: empty, in_rollout: empty },
    basis: "scopes" },
  requests: { in_window: 40, replayed: 37, changed: 30, excluded: { refused: 2, dry_run: 1, not_executable: 0, in_rollout: 0 },
    transitions: [{ from: "ALLOW", to: "BLOCK", requests: 30 }],
    tools: [{ action: "send_email", from: "ALLOW", to: "BLOCK", requests: 30, agents: 1, emergency_disabled: false }], more_tools: 0, truncated: false },
  pending_approvals: { items: [{ request_id: "r9", agent_name: "mailer", action: "send_email", requested_at: "2026-11-02T09:00:00+00:00", would_be: "BLOCK" }], total: 1, more: 0,
    note: "Execution checks the decision recorded when the request was made, so an approval given after this change is published still lets the request run." },
  incidents: { affected: { items: [{ alert_id: "a1", title: "ALLOW detected for mailer", severity: "HIGH", status: "OPEN", request_id: "r1", action: "send_email", decided: "ALLOW", would_be: "BLOCK" }], total: 1, more: 0 }, open: 3, unlinked: 1 },
  thresholds: [], gateways: { active: 1, silent: 0, nodes: [{ node_id: "n1", name: "edge-1", last_seen_at: "2026-11-02T09:59:00+00:00", silent: false, old_version_valid_until_at_most: "2026-11-02T10:59:00+00:00" }] },
  rollout: null, emergency: { global_deny: false, disabled_tools: [] },
  limitations: ["Only the rule is replayed."], digest: "abc123",
}

const fetchMock = vi.fn()
let impactReply: { status: number; body: unknown } = { status: 200, body: IMPACT }

function serve(review: Review | null, status = 200, writes: Record<string, { status: number; body: unknown }> = {}) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const path = String(url)
    if (init?.method === "POST") {
      const key = Object.keys(writes).find((part) => path.includes(part))
      const reply = key ? writes[key] : { status: 200, body: label(3, "PUBLISHED") }
      return { ok: reply.status < 400, status: reply.status, json: async () => reply.body }
    }
    if (path.includes("/impact")) return { ok: impactReply.status < 400, status: impactReply.status, json: async () => impactReply.body }
    if (path.includes("/compare")) return { ok: true, status: 200, json: async () => ({ ...REVIEW, from: label(1, "ARCHIVED"), to: REVIEW.version, rules: [], thresholds: [], identical: true, summary: "No change: the content is identical." }) }
    if (path.endsWith("/policy-versions")) return { ok: true, status: 200, json: async () => ({ versions: [label(3, "PENDING_APPROVAL"), label(2, "PUBLISHED"), label(1, "ARCHIVED")] }) }
    return { ok: status < 400, status, json: async () => review ?? { detail: "Policy version not found." } }
  })
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}><ToastProvider><MemoryRouter initialEntries={["/policies/changes/p3"]}>
    <Routes><Route path="/policies/changes/:policyId" element={<PolicyChangePage />} /></Routes>
  </MemoryRouter></ToastProvider></QueryClientProvider>)
}

beforeEach(() => { fetchMock.mockReset(); impactReply = { status: 200, body: IMPACT }; vi.stubGlobal("fetch", fetchMock) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe("the policy change review", () => {
  it("shows only what changes against the published version, most restrictive first", async () => {
    serve(REVIEW)
    renderPage()
    expect(await screen.findByRole("heading", { level: 1, name: "Policy version 3: change review" })).toBeTruthy()
    expect(screen.getByTestId("change-summary").textContent).toBe("1 rule more restrictive, 1 tool added, 1 threshold changed.")
    const rows = within(screen.getByRole("table", { name: "Rule changes" })).getAllByRole("row").slice(1)
    expect(rows.map((row) => row.querySelector("th")?.textContent)).toEqual(["send_email", "new_tool"])
    expect(rows[0].className).toBe("is-restrictive")
    expect(rows[0].textContent).toContain("send_email would be blocked (was allowed).")
    expect(rows[1].textContent).toContain("Not in the policy")
    expect(screen.getByText("Risk score at which an agent is suspended: 100 → 80.")).toBeTruthy()
    expect(screen.getByText("7 rules unchanged.")).toBeTruthy()
    expect(screen.queryByText(/Based on an older version\./)).toBeNull()
  })

  it("warns when the version is based on an older one", async () => {
    serve({ ...REVIEW, base_is_published: false, stale_note: "This draft was based on version 1, but version 2 has been published since." })
    renderPage()
    expect((await screen.findByRole("alert")).textContent).toContain("Based on an older version.")
  })

  it("compares with any other version of the organization", async () => {
    serve(REVIEW)
    renderPage()
    fireEvent.change(await screen.findByLabelText("Compare with"), { target: { value: "p1" } })
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/policy-versions/compare?from=p1&to=p3"))).toBe(true))
    expect(await screen.findByText("No change: the content is identical.")).toBeTruthy()
  })

  it("says not found without saying whether it exists elsewhere", async () => {
    serve(null, 404)
    renderPage()
    expect(await screen.findByText("Policy version not found")).toBeTruthy()
    expect(screen.getByText("It does not exist, or it is not in your organization.")).toBeTruthy()
  })

  it("describes a side that is not in the policy", () => {
    expect(describeSide(null, "added", "before")).toBe("Not in the policy")
    expect(describeSide(null, "removed", "after")).toBe("Not in the policy (blocked)")
    expect(describeSide({ decision: "ASK", risk_weight: 30 }, "decision", "after")).toBe("ASK · 30")
  })

  it("needs the conflict findings acknowledged before approving, and sends the acknowledgement", async () => {
    serve({ ...REVIEW, checks: { ...CHECKS, conflicts: [{ action: "send_email", severity: "HIGH", code: "HIGH_RISK_ALLOWED", detail: "High-risk action is allowed without approval." }] } })
    renderPage()
    const approve = await screen.findByRole("button", { name: "Approve and publish" }) as HTMLButtonElement
    await screen.findByLabelText("Impact counts")
    expect(approve.disabled).toBe(true)
    fireEvent.click(screen.getByRole("checkbox"))
    expect(approve.disabled).toBe(false)
    fireEvent.click(approve)
    await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => String(url).includes("/approve?acknowledge_conflicts=true") && (init as RequestInit).method === "POST")).toBe(true))
  })

  it("says why a viewer cannot approve, and offers no approve button", async () => {
    serve({ ...REVIEW, checks: { ...CHECKS, can_approve: false, can_reject: false, approve_unavailable_reason: "You drafted this change; another Platform Administrator must approve it." } })
    renderPage()
    expect(await screen.findByText(/another Platform Administrator must approve it/)).toBeTruthy()
    expect(screen.queryByRole("button", { name: "Approve and publish" })).toBeNull()
  })

  it("asks for a reason before rejecting", async () => {
    serve(REVIEW)
    renderPage()
    fireEvent.click(await screen.findByRole("button", { name: "Reject" }))
    const dialog = screen.getByRole("alertdialog")
    const confirm = within(dialog).getByRole("button", { name: "Reject" }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    fireEvent.change(within(dialog).getByLabelText(/Reason/), { target: { value: "Too broad" } })
    fireEvent.click(confirm)
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("/reject?note=Too%20broad"))).toBe(true))
  })

  it("shows rebase conflicts and sends the chosen side for each", async () => {
    serve({ ...REVIEW, base_is_published: false, stale_note: "Based on version 1.", checks: { ...CHECKS, base_is_published: false, can_approve: false, can_rebase: true,
      approve_unavailable_reason: "It is based on an older version: rebase it first." } }, 200,
      { "/rebase": { status: 409, body: { detail: { message: "1 item(s) were changed both here and in the published version.", conflicts: [{ item: "tool:send_email", base: ["ALLOW", 10], draft: ["BLOCK", 10], published: ["ASK", 10] }] } } } })
    renderPage()
    fireEvent.click(await screen.findByRole("button", { name: "Rebase onto the published version" }))
    const group = await screen.findByRole("group", { name: "Changed in both places: choose what to keep" })
    const retry = within(group).getByRole("button", { name: "Rebase with these choices" }) as HTMLButtonElement
    expect(retry.disabled).toBe(true)
    fireEvent.click(within(group).getByLabelText(/Published: ASK · 10/))
    fireEvent.click(retry)
    await waitFor(() => expect(fetchMock.mock.calls.filter(([url]) => String(url).includes("/rebase")).length).toBe(2))
    const last = fetchMock.mock.calls.filter(([url]) => String(url).includes("/rebase")).at(-1)!
    expect(JSON.parse(String((last[1] as RequestInit).body))).toEqual({ resolutions: { "tool:send_email": "published" } })
  })

  it("names merge items and values plainly", () => {
    expect(describeItem("tool:send_email")).toBe("send_email")
    expect(describeItem("threshold:max_risk_score")).toBe("Risk-score limit")
    expect(describeValue(["ALLOW", 10])).toBe("ALLOW · 10")
    expect(describeValue(null)).toBe("Not in the policy")
  })
})

describe("the impact preview", () => {
  it("shows the counts, the records behind them, and what is not counted", async () => {
    serve(REVIEW)
    renderPage()
    const counts = await screen.findByLabelText("Impact counts")
    expect(within(counts).getByText("Requests changed").closest("div")!.textContent).toContain("30decided differently, of 37 replayed")
    const tool = screen.getByRole("link", { name: "send_email" })
    expect(tool.getAttribute("href")).toBe(requestsLink("send_email", IMPACT.window.since, null))
    expect(screen.getByRole("link", { name: "mailer" }).getAttribute("href")).toBe("/agents/mailer")
    expect(screen.getByRole("link", { name: "ALLOW detected for mailer" }).getAttribute("href")).toBe("/incidents/a1")
    expect(screen.getByText(/Not counted: 1 suspended/)).toBeTruthy()
    expect(screen.getByText(/1 open incident has no exact link to a request/)).toBeTruthy()
    expect(screen.getByText(/still lets the request run/)).toBeTruthy()
    expect(screen.getByText("Only the rule is replayed.")).toBeTruthy()
  })

  it("sends the digest of the preview the approver saw", async () => {
    serve(REVIEW)
    renderPage()
    await screen.findByLabelText("Impact counts")
    fireEvent.click(screen.getByRole("button", { name: "Approve and publish" }))
    await waitFor(() => expect(fetchMock.mock.calls.some(([url, init]) => String(url).includes("/approve?acknowledge_conflicts=false&impact_digest=abc123") && (init as RequestInit).method === "POST")).toBe(true))
  })

  it("lets an approval go ahead without a preview only after an explicit confirmation", async () => {
    impactReply = { status: 500, body: { detail: "boom" } }
    serve(REVIEW)
    renderPage()
    expect(await screen.findByText(/could not be loaded: boom/)).toBeTruthy()
    const approve = screen.getByRole("button", { name: "Approve and publish" }) as HTMLButtonElement
    expect(approve.disabled).toBe(true)
    fireEvent.click(screen.getByLabelText(/I want to approve without it/))
    expect(approve.disabled).toBe(false)
    fireEvent.click(approve)
    await waitFor(() => expect(fetchMock.mock.calls.some(([url]) => String(url).includes("without_preview=true"))).toBe(true))
  })

  it("describes transitions, exclusions, rollouts and gateways plainly", () => {
    expect(describeTransitions([{ from: "ALLOW", to: "ASK", requests: 30 }, { from: "ALLOW", to: "BLOCK", requests: 7 }])).toBe("30 ALLOW → ASK, 7 ALLOW → BLOCK")
    expect(describeTransitions([])).toBeNull()
    expect(describeExcluded({ refused: 0, dry_run: 0, not_executable: 0, in_rollout: 0 })).toBeNull()
    expect(describeExcluded({ refused: 1, dry_run: 2, not_executable: 0, in_rollout: 0 })).toBe("Not replayed: 1 refused request (emergency control or suspension); 2 dry runs.")
    const rollout = { rollout_id: "r", percentage: 10, version_number: 4, version_status: "PENDING_APPROVAL" }
    expect(describeRollout({ ...rollout, effect: "keeps_its_version" }, 2, 5)).toBe("2 agents in the active rollout keep version 4: publication does not change rollouts.")
    expect(describeRollout({ ...rollout, effect: "not_applying", version_status: "REJECTED" }, 0, 5)).toMatch(/which is rejected; it no longer decides anything/)
    expect(describeRollout(null, 0, 5)).toBeNull()
    const node = { node_id: "n", name: "edge", last_seen_at: null, silent: true, old_version_valid_until_at_most: null }
    expect(describeGateway(node, 5, String)).toMatch(/denies every request until it refreshes/)
    expect(describeGateway({ ...node, silent: false, old_version_valid_until_at_most: "T" }, 5, String)).toBe("Receives version 5 at its next refresh; if it cannot refresh, its current bundle expires by T at the latest.")
  })
})

describe("evidence on the review", () => {
  const at = (value: string) => value.slice(0, 10)
  it("labels a fingerprint by when it was taken, never passing an upgrade off as approval", () => {
    const v = label(4, "PUBLISHED")
    expect(describeFingerprint(v, at)).toBeNull()
    expect(describeFingerprint({ ...v, content_fingerprint: "c".repeat(64), content_fingerprint_basis: "submit" }, at)).toEqual({ value: "c".repeat(64), label: "taken at submit" })
    expect(describeFingerprint({ ...v, content_fingerprint: "c".repeat(64), approved_fingerprint: "a".repeat(64), approved_fingerprint_basis: "approval" }, at)!.label).toBe("taken at approval")
    expect(describeFingerprint({ ...v, approved_fingerprint: "a".repeat(64), approved_fingerprint_basis: "upgrade", fingerprinted_at_upgrade: "2026-11-02T20:00:00+00:00" }, at)!.label)
      .toBe("taken at upgrade on 2026-11-02, not at approval")
  })

  it("exports the change record for any viewer", async () => {
    serve({ ...REVIEW, checks: { ...CHECKS, can_approve: false, can_reject: false } }, 200, { "/change-record": { status: 200, body: { manifest: { record: "f".repeat(64) } } } })
    const createObjectURL = vi.fn(() => "blob:x")
    vi.stubGlobal("URL", { ...URL, createObjectURL, revokeObjectURL: vi.fn() })
    renderPage()
    fireEvent.click(await screen.findByRole("button", { name: "Export change record" }))
    await waitFor(() => expect(createObjectURL).toHaveBeenCalled())
    expect(fetchMock.mock.calls.some(([url, init]) => String(url).endsWith("/policy-versions/p3/change-record") && (init as RequestInit).method === "POST")).toBe(true)
  })

  it("names the version to return to if the change goes wrong, with a link to the history", async () => {
    serve(REVIEW)
    renderPage()
    const text = await screen.findByTestId("if-this-goes-wrong")
    expect(text.textContent).toContain("version 2 (enforced now)")
    expect(within(text).getByRole("link", { name: "version history" }).getAttribute("href")).toBe("/policies/history")
  })

  it("shows a rollback as a rollback, with what it returns to", async () => {
    serve({ ...REVIEW, rollback_of: label(1, "ARCHIVED") })
    renderPage()
    expect((await screen.findByTestId("rollback-of")).textContent).toContain("rollback to version 1")
  })

  it("shows no checks on a published or archived version, only its status", async () => {
    for (const status of ["PUBLISHED", "ARCHIVED"]) {
      serve({ ...REVIEW, version: label(3, status), checks: { ...CHECKS, identical: true, can_approve: false, can_reject: false }, checks_apply: false, if_this_goes_wrong: null })
      renderPage()
      expect((await screen.findByTestId("closed-status")).textContent).toMatch(status === "PUBLISHED" ? /enforced now/ : /rollback draft/)
      expect(screen.queryByText(/Identical to the published version/)).toBeNull()
      expect(screen.queryByRole("button", { name: "Approve and publish" })).toBeNull()
      cleanup()
    }
  })
})
