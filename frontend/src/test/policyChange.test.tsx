// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { ToastProvider } from "../context/ToastContext"
import { describeItem, describeSide, describeValue, type Checks, type Review, type VersionLabel } from "../lib/policyChange"
import PolicyChangePage from "../pages/PolicyChangePage"

const label = (n: number, status: string, id = `p${n}`): VersionLabel => ({ policy_id: id, version_number: n, status, change_summary: `v${n}`,
  created_by: "ada@example.com", created_at: "2026-11-02T10:00:00+00:00", approved_by: null, published_at: null, supersedes_policy_id: null })

const CHECKS: Checks = { base_is_published: true, identical: false, tests: { total: 0, failed: [], state: "none" }, conflicts: [],
  can_approve: true, approve_unavailable_reason: null, can_rebase: false, can_reject: true }

const REVIEW: Review = {
  checks: CHECKS,
  version: { ...label(3, "PENDING_APPROVAL"), change_summary: "Tighten email" }, published: label(2, "PUBLISHED"), base: label(2, "PUBLISHED"),
  against: "published", base_is_published: true, stale_note: null,
  rules: [
    { action: "send_email", kind: "decision", text: "`send_email` would be blocked (was allowed).", before: { decision: "ALLOW", risk_weight: 10 },
      after: { decision: "BLOCK", risk_weight: 10 }, effective_after: "BLOCK", more_restrictive: true },
    { action: "new_tool", kind: "added", text: "`new_tool` added: allowed, risk weight 0.", before: null, after: { decision: "ALLOW", risk_weight: 0 },
      effective_after: "ALLOW", more_restrictive: false },
  ],
  thresholds: [{ name: "max_risk_score", label: "Risk score", before: 100, after: 80, text: "Risk score at which an agent is suspended: 100 → 80." }],
  unchanged_rules: 7, identical: false, summary: "1 rule more restrictive, 1 tool added, 1 threshold changed.",
}

const fetchMock = vi.fn()

function serve(review: Review | null, status = 200, writes: Record<string, { status: number; body: unknown }> = {}) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    const path = String(url)
    if (init?.method === "POST") {
      const key = Object.keys(writes).find((part) => path.includes(part))
      const reply = key ? writes[key] : { status: 200, body: label(3, "PUBLISHED") }
      return { ok: reply.status < 400, status: reply.status, json: async () => reply.body }
    }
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

beforeEach(() => { fetchMock.mockReset(); vi.stubGlobal("fetch", fetchMock) })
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
