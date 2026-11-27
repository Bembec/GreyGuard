// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react"
import { MemoryRouter, Route, Routes } from "react-router-dom"
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"

import { AuthContext, type Administrator } from "../context/AuthContext"
import { ToastProvider } from "../context/ToastContext"
import { describeChain, describeVersionOrigin, type Timeline, type TimelineVersion } from "../lib/policyChange"
import PolicyHistoryPage from "../pages/PolicyHistoryPage"

const row = (n: number, status: string, extra: Partial<TimelineVersion> = {}): TimelineVersion => ({
  policy_id: `p${n}`, version_number: n, status, change_summary: `Change ${n}`, created_by: "ada@example.com", created_at: "2026-11-02T10:00:00+00:00",
  approved_by: status === "DRAFT" ? null : "grace@example.com", approved_at: status === "DRAFT" ? null : "2026-11-02T11:00:00+00:00",
  published_at: null, supersedes_policy_id: null, rollback_of_version: null, base_version: n > 1 ? n - 1 : null, can_roll_back_to: false, ...extra,
})
const TIMELINE: Timeline = {
  versions: [row(3, "PUBLISHED"), row(2, "ARCHIVED", { can_roll_back_to: true }), row(1, "ARCHIVED", { base_version: null })],
  published_version: 3, chain: { intact: true, events_checked: 12, first_break_event_id: null, reason: null },
}

const fetchMock = vi.fn()
function serve(timeline: Timeline) {
  fetchMock.mockImplementation(async (url: string, init?: RequestInit) => {
    if (init?.method === "POST") return { ok: true, status: 201, json: async () => ({ ...row(4, "DRAFT"), policy_id: "p4" }) }
    if (String(url).endsWith("/policy-versions/timeline")) return { ok: true, status: 200, json: async () => timeline }
    return { ok: false, status: 404, json: async () => ({ detail: "nope" }) }
  })
}

function renderPage(role = "PLATFORM_ADMIN") {
  const admin = { admin_id: "a", email: "ada@example.com", display_name: "Ada", role } as unknown as Administrator
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={client}><ToastProvider>
      <AuthContext.Provider value={{
        sessionToken: "gga_test", administrator: admin, isAuthenticated: true, isResumingSession: false, isWaitingForControlPlane: false,
        login: async () => {}, completeSso: async () => {}, completeSetup: async () => {}, switchActiveOrg: async () => {}, logout: async () => {},
      }}><MemoryRouter initialEntries={["/policies/history"]}><Routes>
        <Route path="/policies/history" element={<PolicyHistoryPage />} />
        <Route path="/policies/changes/:policyId" element={<p>review page</p>} />
      </Routes></MemoryRouter></AuthContext.Provider>
    </ToastProvider></QueryClientProvider>,
  )
}

beforeEach(() => { fetchMock.mockReset(); vi.stubGlobal("fetch", fetchMock) })
afterEach(() => { cleanup(); vi.unstubAllGlobals() })

describe("the policy version history", () => {
  it("lists every version newest first with how it came about, and says the chain verifies", async () => {
    serve(TIMELINE)
    renderPage()
    expect((await screen.findByTestId("chain-status")).textContent).toContain("12 recorded events, unbroken hash chain")
    const rows = screen.getAllByRole("row").slice(1)
    expect(rows.map((item) => within(item).getByRole("rowheader").textContent)).toEqual(["v3", "v2", "v1"])
    expect(rows[2].textContent).toContain("First version")
  })

  it("offers a rollback only where the server allows it, and opens the new draft's review", async () => {
    serve(TIMELINE)
    renderPage()
    const buttons = await screen.findAllByRole("button", { name: "Roll back to this" })
    expect(buttons).toHaveLength(1)
    expect(within(screen.getByTestId("history-row-2")).getByRole("button", { name: "Roll back to this" })).toBeTruthy()
    fireEvent.click(buttons[0])
    fireEvent.click(await screen.findByRole("button", { name: "Create rollback draft" }))
    await screen.findByText("review page")
    expect(fetchMock.mock.calls.some(([url, init]) => String(url).endsWith("/policy-versions/p2/rollback") && (init as RequestInit).method === "POST")).toBe(true)
  })

  it("gives a read-only role no rollback button", async () => {
    serve(TIMELINE)
    renderPage("AUDITOR")
    await screen.findByTestId("chain-status")
    expect(screen.queryByRole("button", { name: "Roll back to this" })).toBeNull()
    expect(screen.getByText(/Rolling back needs the Platform Administrator role/)).toBeTruthy()
  })

  it("warns loudly when the chain does not verify", async () => {
    serve({ ...TIMELINE, chain: { intact: false, events_checked: 5, first_break_event_id: 4, reason: "event 4 was changed" } })
    renderPage()
    const status = await screen.findByRole("alert")
    expect(status.textContent).toContain("does not verify: event 4 was changed")
  })

  it("opens a comparison of any two versions", async () => {
    serve(TIMELINE)
    renderPage()
    fireEvent.change(await screen.findByLabelText("Compare from"), { target: { value: "p1" } })
    fireEvent.change(screen.getByLabelText("Compare to"), { target: { value: "p3" } })
    fireEvent.click(screen.getByRole("button", { name: "Compare" }))
    await waitFor(() => expect(screen.getByText("review page")).toBeTruthy())
  })

  it("describes origins and the chain plainly", () => {
    expect(describeVersionOrigin(row(5, "DRAFT", { rollback_of_version: 2 }))).toBe("Rollback to version 2")
    expect(describeVersionOrigin(row(5, "DRAFT"))).toBe("Based on version 4")
    expect(describeChain({ intact: true, events_checked: 1, first_break_event_id: null, reason: null })).toContain("1 recorded event,")
  })
})
