import { expect, test, type Page } from "./fixtures"

import { adminSession, openWithSession } from "./session"

// P7.5 item 7, steps 2 to 4: four-eyes across the change, approval by a second Platform Administrator
// after the impact preview (recorded with the approval), a stale change refused until rebased, and a
// rejection that requires a reason.
// Changes risk weights only, so enforcement for the rest of the suite is untouched.

const SECOND_EMAIL = "e2e-second-approver@example.com"
const SECOND_PASSWORD = "SecondApproverOnly!2026"

let session: Record<string, string> = {}
test.beforeAll(() => { session = adminSession() })

type Api = (path: string, init?: { method?: string; body?: unknown }) => Promise<{ status: number; body: any }>

function api(page: Page): Api {
  return (path, init = {}) => page.evaluate(async ({ path, method, body }) => {
    const headers = { "Content-Type": "application/json", "X-Admin-Pin": sessionStorage.getItem("greyguard_admin_pin") ?? "" }
    const response = await fetch(`/api${path}`, { method: method ?? "GET", headers, body: body === undefined ? undefined : JSON.stringify(body) })
    const text = await response.text()
    return { status: response.status, body: text ? JSON.parse(text) : null }
  }, { path, method: init.method, body: init.body })
}

async function submitWeightChange(call: Api, tool: string, summary: string) {
  const { published } = (await call("/policy-versions")).body
  const draft = await call("/policy-versions/drafts", { method: "POST", body: {
    permissions: published.permissions, risk_weights: { ...published.risk_weights, [tool]: (published.risk_weights[tool] ?? 0) % 9 + 1 },
    max_blocked_attempts: published.max_blocked_attempts, max_risk_score: published.max_risk_score, change_summary: summary } })
  expect(draft.status, JSON.stringify(draft.body)).toBe(201)
  const submitted = await call(`/policy-versions/${draft.body.policy_id}/submit`, { method: "POST" })
  expect(submitted.status, JSON.stringify(submitted.body)).toBe(200)
  return draft.body.policy_id as string
}

test("a change needs a second administrator, a stale change must be rebased, and a rejection needs a reason", async ({ page, browser }) => {
  test.setTimeout(120_000)
  await openWithSession(page, session, "/getting-started")
  const call = api(page)
  const created = await call("/administrators", { method: "POST", body: { email: SECOND_EMAIL, display_name: "E2E second approver", role: "PLATFORM_ADMIN", password: SECOND_PASSWORD } })
  expect([201, 409]).toContain(created.status)

  const stamp = Date.now()
  const tools = Object.keys((await call("/policy-versions")).body.published.risk_weights).sort()
  const first = await submitWeightChange(call, tools[0], `e2e first ${stamp}`)
  const second = await submitWeightChange(call, tools[1], `e2e second ${stamp}`)

  // The author cannot approve their own change, and the page says why.
  await page.goto(`/policies/changes/${first}`)
  await expect(page.getByText("Why can't I approve?")).toBeVisible()
  await expect(page.getByRole("button", { name: "Approve and publish" })).toBeDisabled()

  // A second Platform Administrator approves it.
  const other = await (await browser.newContext()).newPage()
  await other.goto("/")
  await other.locator("#admin-email").fill(SECOND_EMAIL)
  await other.locator("#admin-password").fill(SECOND_PASSWORD)
  await Promise.all([
    other.waitForResponse((response) => response.url().endsWith("/auth/login") && response.request().method() === "POST", { timeout: 30_000 }),
    other.getByRole("button", { name: /Enter command center/i }).click(),
  ])
  await expect(other.getByRole("heading", { level: 1 })).not.toHaveText(/Every action passes/i, { timeout: 15_000 })
  await other.goto(`/policies/changes/${first}`)
  // The impact preview loads before approval opens, with its counts and how they are counted.
  const preview = other.getByTestId("impact-preview")
  await expect(preview.getByLabel("Impact counts")).toBeVisible()
  await expect(preview.getByText("Requests changed")).toBeVisible()
  await expect(preview.getByRole("heading", { name: "How this is counted" })).toBeVisible()
  const ack = other.getByRole("checkbox", { name: /conflict findings/ })
  if (await ack.count()) await ack.check()
  await other.getByRole("button", { name: "Approve and publish" }).click()
  await expect(other.getByTestId("change-meta")).toContainText("PUBLISHED")
  const history = (await call(`/policy-versions/${first}/history`)).body.events as { event_type: string; note: string }[]
  const recorded = history.find((event) => event.event_type === "IMPACT_AT_APPROVAL")
  expect(recorded?.note).toContain("The approver saw this same preview.")
  // Step 4: the published version's fingerprint, the change record export, and the intact chain.
  await expect(other.getByTestId("fingerprint")).toContainText("taken at approval")
  const [download] = await Promise.all([other.waitForEvent("download"), other.getByRole("button", { name: "Export change record" }).click()])
  expect(download.suggestedFilename()).toBe(`policy-change-record-${first}.json`)
  expect((await call("/policy-versions/integrity")).body.intact).toBe(true)

  // The other pending change is now stale: approval is refused until it is rebased.
  await other.goto(`/policies/changes/${second}`)
  await expect(other.getByRole("alert").filter({ hasText: "Based on an older version" })).toBeVisible()
  await expect(other.getByRole("button", { name: "Approve and publish" })).toBeDisabled()
  const refused = await api(other)(`/policy-versions/${second}/approve?acknowledge_conflicts=true`, { method: "POST" })
  expect(refused.status).toBe(409)

  // Its author rebases it: a new draft with only its own change, on the published version.
  await page.goto(`/policies/changes/${second}`)
  await page.getByRole("button", { name: "Rebase onto the published version" }).click()
  await expect(page).not.toHaveURL(new RegExp(`/policies/changes/${second}$`))
  const rebased = page.url().split("/").pop()!
  await expect(page.getByTestId("change-meta")).toContainText("DRAFT")
  const rules = page.getByRole("table", { name: "Rule changes" })
  await expect(rules).toContainText(tools[1])
  await expect(rules).not.toContainText(tools[0])
  expect((await call(`/policy-versions/${rebased}/submit`, { method: "POST" })).status).toBe(200)

  // The second administrator rejects it; a reason is required.
  await other.goto(`/policies/changes/${rebased}`)
  await other.getByRole("button", { name: "Reject" }).click()
  const dialog = other.getByRole("alertdialog", { name: "Reject this change?" })
  await expect(dialog.getByRole("button", { name: "Reject" })).toBeDisabled()
  await dialog.getByLabel(/Reason/).fill("Not needed after all")
  await dialog.getByRole("button", { name: "Reject" }).click()
  await expect(other.getByTestId("change-meta")).toContainText("REJECTED")
  await other.context().close()
})
