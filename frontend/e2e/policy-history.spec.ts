import { expect, test, type Page } from "./fixtures"

import { adminSession, openWithSession } from "./session"

// P7.5 item 7, step 5: the version history, and a rollback draft that opens in its change review
// showing exactly what it reverts. Changes risk weights only, so enforcement for the rest of the
// suite is untouched; the rollback draft is submitted and rejected at the end, so no draft is left.

const SECOND_EMAIL = "e2e-second-approver@example.com"
const SECOND_PASSWORD = "SecondApproverOnly!2026"

let session: Record<string, string> = {}
test.beforeAll(() => { session = adminSession() })

type Api = (path: string, init?: { method?: string; body?: unknown; token?: string }) => Promise<{ status: number; body: any }>

function api(page: Page): Api {
  return (path, init = {}) => page.evaluate(async ({ path, method, body, token }) => {
    const headers = { "Content-Type": "application/json", "X-Admin-Pin": token ?? sessionStorage.getItem("greyguard_admin_pin") ?? "" }
    const response = await fetch(`/api${path}`, { method: method ?? "GET", headers, body: body === undefined ? undefined : JSON.stringify(body) })
    const text = await response.text()
    return { status: response.status, body: text ? JSON.parse(text) : null }
  }, { path, method: init.method, body: init.body, token: init.token })
}

test("the history lists every version, and a rollback draft shows what it reverts", async ({ page }) => {
  test.setTimeout(120_000)
  await openWithSession(page, session, "/getting-started")
  const call = api(page)
  const created = await call("/administrators", { method: "POST", body: { email: SECOND_EMAIL, display_name: "E2E second approver", role: "PLATFORM_ADMIN", password: SECOND_PASSWORD } })
  expect([201, 409]).toContain(created.status)
  const login = await call("/auth/login", { method: "POST", body: { email: SECOND_EMAIL, password: SECOND_PASSWORD } })
  expect(login.status, JSON.stringify(login.body)).toBe(200)
  const second = login.body.access_token as string

  // Publish a weight change (drafted by us, approved by the second administrator), so the version
  // enforced until now becomes archived and can be rolled back to.
  const { published } = (await call("/policy-versions")).body
  const previous = published.version_number as number
  const tool = Object.keys(published.risk_weights).sort()[0]
  const draft = await call("/policy-versions/drafts", { method: "POST", body: {
    permissions: published.permissions, risk_weights: { ...published.risk_weights, [tool]: (published.risk_weights[tool] ?? 0) % 9 + 1 },
    max_blocked_attempts: published.max_blocked_attempts, max_risk_score: published.max_risk_score, change_summary: `e2e history ${Date.now()}` } })
  expect(draft.status, JSON.stringify(draft.body)).toBe(201)
  expect((await call(`/policy-versions/${draft.body.policy_id}/submit`, { method: "POST" })).status).toBe(200)
  const approved = await call(`/policy-versions/${draft.body.policy_id}/approve?acknowledge_conflicts=true&without_preview=true`, { method: "POST", token: second })
  expect(approved.status, JSON.stringify(approved.body)).toBe(200)

  await page.goto("/policies/history")
  await expect(page.getByRole("heading", { level: 1, name: "Policy version history" })).toBeVisible()
  await expect(page.getByTestId("chain-status")).toContainText("unbroken hash chain")
  await expect(page.getByTestId(`history-row-${draft.body.version_number}`)).toContainText("PUBLISHED")
  const archived = page.getByTestId(`history-row-${previous}`)
  await expect(archived).toContainText("ARCHIVED")

  await archived.getByRole("button", { name: "Roll back to this" }).click()
  await page.getByRole("alertdialog").getByRole("button", { name: "Create rollback draft" }).click()
  await expect(page.getByTestId("rollback-of")).toContainText(`rollback to version ${previous}`)
  await expect(page.getByRole("table", { name: "Rule changes" })).toContainText(tool)
  await expect(page.getByTestId("if-this-goes-wrong")).toContainText(`version ${draft.body.version_number} (enforced now)`)
  const rollback = page.url().split("/").pop()!

  // A published version shows its status, not the checks.
  await page.goto(`/policies/changes/${draft.body.policy_id}`)
  await expect(page.getByTestId("closed-status")).toContainText("enforced now")
  await expect(page.getByText("Identical to the published version")).toHaveCount(0)

  // Leave no draft behind.
  expect((await call(`/policy-versions/${rollback}/submit`, { method: "POST" })).status).toBe(200)
  expect((await call(`/policy-versions/${rollback}/reject?note=${encodeURIComponent("e2e cleanup")}`, { method: "POST", token: second })).status).toBe(200)
})
