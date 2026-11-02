import { expect, test } from "./fixtures"

import { adminSession, openWithSession } from "./session"

// P7.5 item 7, step 1: a policy draft opens on its own change review, showing only what changes.

let session: Record<string, string> = {}
test.beforeAll(() => { session = adminSession() })

test("a draft's change review shows what it changes against the published version", async ({ page }) => {
  await openWithSession(page, session, "/getting-started")
  const summary = `e2e change ${Date.now()}`
  const { tool, before, after } = await page.evaluate(async (changeSummary) => {
    const headers = { "Content-Type": "application/json", "X-Admin-Pin": sessionStorage.getItem("greyguard_admin_pin") ?? "" }
    const { published } = await (await fetch("/api/policy-versions", { headers })).json()
    const tool = Object.keys(published.permissions).sort()[0]
    const before = published.permissions[tool]
    const after = before === "BLOCK" ? "ALLOW" : "BLOCK"
    await fetch("/api/policy-versions/drafts", { method: "POST", headers, body: JSON.stringify({
      permissions: { ...published.permissions, [tool]: after }, risk_weights: published.risk_weights,
      max_blocked_attempts: published.max_blocked_attempts, max_risk_score: published.max_risk_score, change_summary: changeSummary }) })
    return { tool, before, after }
  }, summary)

  await page.getByRole("link", { name: /Policies & Controls/ }).first().click()
  const row = page.getByRole("listitem").filter({ hasText: summary })
  await row.getByRole("link", { name: "Review changes" }).click()
  await expect(page).toHaveURL(/\/policies\/changes\/[^/]+$/)
  await expect(page.getByRole("heading", { level: 1 })).toContainText("change review")
  const table = page.getByRole("table", { name: "Rule changes" })
  await expect(table.getByRole("row")).toHaveCount(2)
  await expect(table).toContainText(tool)
  await expect(table).toContainText(`${before} ·`)
  await expect(table).toContainText(`${after} ·`)
  await expect(page.getByText(/rules? unchanged\./)).toBeVisible()

  await page.setViewportSize({ width: 390, height: 844 })
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth + 1)).toBe(true)
})
