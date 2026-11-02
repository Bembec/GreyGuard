// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { describeSide, type Review, type VersionLabel } from "../lib/policyChange"
import PolicyChangePage from "../pages/PolicyChangePage"

const label = (n: number, status: string, id = `p${n}`): VersionLabel => ({ policy_id: id, version_number: n, status, change_summary: `v${n}`,
  created_by: "ada@example.com", created_at: "2026-11-02T10:00:00+00:00", approved_by: null, published_at: null, supersedes_policy_id: null })

const REVIEW: Review = {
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

function serve(review: Review | null, status = 200) {
  fetchMock.mockImplementation(async (url: string) => {
    const path = String(url)
    if (path.includes("/compare")) return { ok: true, status: 200, json: async () => ({ ...REVIEW, from: label(1, "ARCHIVED"), to: REVIEW.version, rules: [], thresholds: [], identical: true, summary: "No change: the content is identical." }) }
    if (path.endsWith("/policy-versions")) return { ok: true, status: 200, json: async () => ({ versions: [label(3, "PENDING_APPROVAL"), label(2, "PUBLISHED"), label(1, "ARCHIVED")] }) }
    return { ok: status < 400, status, json: async () => review ?? { detail: "Policy version not found." } }
  })
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}><MemoryRouter initialEntries={["/policies/changes/p3"]}>
    <Routes><Route path="/policies/changes/:policyId" element={<PolicyChangePage />} /></Routes>
  </MemoryRouter></QueryClientProvider>)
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
    expect(screen.queryByRole("alert")).toBeNull()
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
})
