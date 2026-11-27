import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertTriangle, ArrowLeft, CheckCircle2, CircleHelp, Download, Fingerprint, GitCompare, GitMerge, History, Undo2, XCircle } from "lucide-react"
import { useState } from "react"
import { Link, useNavigate, useParams } from "react-router-dom"

import { EmptyState, ErrorState, LoadingState } from "../components/AsyncState"
import { ConfirmDialog } from "../components/ConfirmDialog"
import { ImpactPreview } from "../components/policyChange/ImpactPreview"
import { PageHeader } from "../components/page/PageHeader"
import { useToast } from "../context/ToastContext"
import { useTimeRangeParam, useUrlParam } from "../hooks/useUrlState"
import { describeFingerprint, describeItem, describeSide, describeValue, KIND_LABEL, type Checks, type Comparison, type Diff, type Impact, type RebaseConflict, type Review, type VersionLabel } from "../lib/policyChange"
import { rangeKey, rangeQuery } from "../lib/timeRange"
import "../styles/policy-change.css"

const API = import.meta.env.VITE_API_BASE_URL ?? "/api"

class HttpError extends Error {
  status: number
  detail: unknown
  constructor(message: string, status: number, detail: unknown) { super(message); this.status = status; this.detail = detail }
}

async function call<T>(path: string, init: RequestInit = {}): Promise<T> {
  const response = await fetch(`${API}${path}`, {
    ...init, headers: { "Content-Type": "application/json", "X-Admin-Pin": sessionStorage.getItem("greyguard_admin_pin") ?? "", ...init.headers },
  })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) {
    const detail = (body as { detail?: unknown }).detail
    const message = typeof detail === "string" ? detail : (detail as { message?: string } | undefined)?.message ?? `Request failed with status ${response.status}.`
    throw new HttpError(message, response.status, detail)
  }
  return body as T
}

function Check({ ok, warn, children }: { ok: boolean; warn?: boolean; children: React.ReactNode }) {
  const Icon = ok ? CheckCircle2 : warn ? AlertTriangle : XCircle
  return <li className={ok ? "is-ok" : warn ? "is-warn" : "is-bad"}><Icon size={15} aria-hidden="true" /><span>{children}</span></li>
}

function ChecksList({ checks }: { checks: Checks }) {
  return (
    <ul className="policy-change__checks" aria-label="Checks before approval">
      <Check ok={checks.base_is_published}>{checks.base_is_published ? "Based on the published version." : "Based on an older version: rebase before approval."}</Check>
      <Check ok={!checks.identical}>{checks.identical ? "Identical to the published version: nothing to approve." : "Changes the published policy."}</Check>
      <Check ok={checks.tests.state !== "failing"} warn={checks.tests.state === "none"}>
        {checks.tests.state === "none" ? "No saved tests for this policy." : checks.tests.state === "passing" ? `All ${checks.tests.total} saved tests pass.` : `${checks.tests.failed.length} of ${checks.tests.total} saved tests fail: ${checks.tests.failed.join(", ")}.`}
      </Check>
      <Check ok={checks.conflicts.length === 0} warn>
        {checks.conflicts.length === 0 ? "No conflict findings." : `${checks.conflicts.length} conflict finding${checks.conflicts.length === 1 ? "" : "s"} to acknowledge: ${checks.conflicts.map((item) => `${item.action} (${item.detail})`).join("; ")}`}
      </Check>
    </ul>
  )
}

function formatDate(value: string | null) {
  if (!value) return "—"
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date)
}

function DiffView({ diff, beforeLabel, afterLabel }: { diff: Diff; beforeLabel: string; afterLabel: string }) {
  if (diff.identical) return <p className="policy-change__identical">{diff.summary}</p>
  return (
    <>
      <p className="policy-change__summary" data-testid="change-summary">{diff.summary}</p>
      {diff.rules.length > 0 && (
        <div className="policy-change__table-wrap">
          <table className="policy-change__table" aria-label="Rule changes">
            <thead><tr><th scope="col">Tool</th><th scope="col">Change</th><th scope="col">{beforeLabel}</th><th scope="col">{afterLabel}</th><th scope="col">What it means</th></tr></thead>
            <tbody>
              {diff.rules.map((rule) => (
                <tr key={rule.action} className={rule.more_restrictive ? "is-restrictive" : undefined}>
                  <th scope="row"><code className="gg-code">{rule.action}</code></th>
                  <td>{KIND_LABEL[rule.kind]}</td>
                  <td>{describeSide(rule.before, rule.kind, "before")}</td>
                  <td>{describeSide(rule.after, rule.kind, "after")}</td>
                  <td>{rule.text.replace(/`/g, "")}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {diff.thresholds.length > 0 && (
        <ul className="policy-change__thresholds" aria-label="Threshold changes">
          {diff.thresholds.map((item) => <li key={item.name}>{item.text}</li>)}
        </ul>
      )}
      <p className="policy-change__unchanged">{diff.unchanged_rules} rule{diff.unchanged_rules === 1 ? "" : "s"} unchanged.</p>
    </>
  )
}

export default function PolicyChangePage() {
  const { policyId = "" } = useParams()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const { pushToast } = useToast()
  const [compareWith, setCompareWith] = useUrlParam("compare", "published")
  const [acknowledged, setAcknowledged] = useState(false)
  const [withoutPreview, setWithoutPreview] = useState(false)
  const [range, setRange] = useTimeRangeParam("30d")
  const [rejecting, setRejecting] = useState(false)
  const [note, setNote] = useState("")
  const [mergeConflicts, setMergeConflicts] = useState<RebaseConflict[] | null>(null)
  const [choices, setChoices] = useState<Record<string, "draft" | "published">>({})
  const refresh = () => {
    for (const key of ["policy-review", "policy-versions-list", "policy-impact"]) void queryClient.invalidateQueries({ queryKey: [key] })
  }
  const failed = (title: string) => (error: Error) => pushToast({ tone: "error", title, message: error.message })

  // The preview is evidence, never computed from cache: it loads on its own, after the diff, and
  // its digest goes with the approval so the record says whether the approver saw the same numbers.
  const impact = useQuery({
    queryKey: ["policy-impact", policyId, rangeKey(range)],
    queryFn: () => call<Impact>(`/policy-versions/${encodeURIComponent(policyId)}/impact${range.kind === "preset" && range.preset === "30d" ? "" : `?${rangeQuery(range)}`}`),
    staleTime: 0,
  })
  const approve = useMutation({
    mutationFn: () => {
      const query = new URLSearchParams({ acknowledge_conflicts: String(acknowledged) })
      if (impact.data) {
        query.set("impact_digest", impact.data.digest)
        // The server recomputes the preview over the same window, so a widened range still matches.
        if (!impact.data.window.default) {
          query.set("impact_since", impact.data.window.since)
          if (impact.data.window.until) query.set("impact_until", impact.data.window.until)
        }
      }
      else if (withoutPreview) query.set("without_preview", "true")
      return call<VersionLabel>(`/policy-versions/${encodeURIComponent(policyId)}/approve?${query.toString()}`, { method: "POST" })
    },
    onSuccess: (result) => { refresh(); pushToast({ tone: "success", title: "Published", message: `Version ${result.version_number} is now enforced.` }) },
    onError: failed("Not approved"),
  })
  // The change record (step 4): any read role may export it; the export itself is recorded.
  const exportRecord = useMutation({
    mutationFn: () => call<{ manifest: { record: string } }>(`/policy-versions/${encodeURIComponent(policyId)}/change-record`, { method: "POST" }),
    onSuccess: (record) => {
      const url = URL.createObjectURL(new Blob([JSON.stringify(record, null, 2)], { type: "application/json" }))
      const link = document.createElement("a")
      link.href = url
      link.download = `policy-change-record-${policyId}.json`
      link.click()
      URL.revokeObjectURL(url)
      pushToast({ tone: "success", title: "Change record exported", message: `Record ${record.manifest.record.slice(0, 12)}…; the export is recorded in this version's history.` })
    },
    onError: failed("Not exported"),
  })
  const reject = useMutation({
    mutationFn: () => call<VersionLabel>(`/policy-versions/${encodeURIComponent(policyId)}/reject?note=${encodeURIComponent(note.trim())}`, { method: "POST" }),
    onSuccess: () => { setRejecting(false); setNote(""); refresh(); pushToast({ tone: "success", title: "Rejected", message: "The author sees your reason in the history." }) },
    onError: failed("Not rejected"),
  })
  const rebase = useMutation({
    mutationFn: (resolutions: Record<string, string>) => call<VersionLabel>(`/policy-versions/${encodeURIComponent(policyId)}/rebase`, { method: "POST", body: JSON.stringify({ resolutions }) }),
    onSuccess: (result) => {
      setMergeConflicts(null); setChoices({}); refresh()
      pushToast({ tone: "success", title: "Rebased", message: `Version ${result.version_number} holds this change on top of the published version. Submit it for approval.` })
      navigate(`/policies/changes/${encodeURIComponent(result.policy_id)}`)
    },
    onError: (error: Error) => {
      const detail = error instanceof HttpError ? (error.detail as { conflicts?: RebaseConflict[] } | undefined) : undefined
      if (detail?.conflicts) { setMergeConflicts(detail.conflicts); return }
      failed("Not rebased")(error)
    },
  })

  const review = useQuery({ queryKey: ["policy-review", policyId], queryFn: () => call<Review>(`/policy-versions/${encodeURIComponent(policyId)}/review`) })
  const versions = useQuery({ queryKey: ["policy-versions-list"], queryFn: () => call<{ versions: VersionLabel[] }>("/policy-versions") })
  const comparison = useQuery({
    queryKey: ["policy-compare", compareWith, policyId],
    enabled: compareWith !== "published",
    queryFn: () => call<Comparison>(`/policy-versions/compare?from=${encodeURIComponent(compareWith)}&to=${encodeURIComponent(policyId)}`),
  })

  if (review.isLoading) return <main className="policy-change gg-page-pad"><LoadingState label="Loading the change" rows={5} /></main>
  if (review.isError) {
    const missing = review.error instanceof HttpError && review.error.status === 404
    return (
      <main className="policy-change gg-page-pad">
        {missing
          ? <EmptyState title="Policy version not found" description="It does not exist, or it is not in your organization." action={<Link className="gg-button" to="/policies">Back to Policies</Link>} />
          : <ErrorState message={review.error.message} onRetry={() => void review.refetch()} />}
      </main>
    )
  }
  const data = review.data!
  const version = data.version
  const list = versions.data?.versions ?? []
  const others = list.filter((item) => item.policy_id !== version.policy_id)
  const fingerprint = describeFingerprint(version, formatDate)

  return (
    <main className="policy-change gg-page-pad">
      <PageHeader
        title={`Policy version ${version.version_number}: change review`}
        icon={<GitCompare size={22} />}
        description={version.change_summary}
        actions={<>
          <button type="button" className="gg-button" disabled={exportRecord.isPending} onClick={() => exportRecord.mutate()}><Download size={16} aria-hidden="true" />Export change record</button>
          <Link className="gg-button" to="/policies/history"><History size={16} aria-hidden="true" />Version history</Link>
          <Link className="gg-button" to="/policies"><ArrowLeft size={16} aria-hidden="true" />All policies</Link>
        </>}
        meta={
          <div className="policy-change__meta" data-testid="change-meta">
            <span className={`policy-change__badge status--${version.status.toLowerCase()}`}>{version.status.replace("_", " ")}</span>
            <span>Drafted by {version.created_by}, {formatDate(version.created_at)}</span>
            {data.base && <span>Based on version {data.base.version_number}</span>}
            {version.approved_by && <span>Approved by {version.approved_by}</span>}
            {fingerprint && (
              <span className="policy-change__fingerprint" title={fingerprint.value} data-testid="fingerprint">
                <Fingerprint size={14} aria-hidden="true" />Fingerprint <code className="gg-code">{fingerprint.value.slice(0, 12)}…</code> {fingerprint.label}
              </span>
            )}
          </div>
        }
      />

      {data.stale_note && (
        <p className="policy-change__stale" role="alert"><AlertTriangle size={16} aria-hidden="true" /><span><strong>Based on an older version.</strong> {data.stale_note}</span></p>
      )}

      {data.rollback_of && (
        <p className="policy-change__rollback-of" data-testid="rollback-of"><Undo2 size={16} aria-hidden="true" /><span><strong>This is a rollback to version {data.rollback_of.version_number}.</strong> Approving it restores that version's rules. "What changes" below lists exactly what it reverts.</span></p>
      )}

      {!data.checks_apply ? (
        <section className="policy-change__panel" aria-labelledby="checks-heading">
          <h2 id="checks-heading">Status</h2>
          <p className="policy-change__closed" data-testid="closed-status">
            {version.status === "PUBLISHED" ? "This version is enforced now. Checks apply only to changes still waiting for approval."
              : version.status === "ARCHIVED" ? "This version was enforced before and has since been replaced. It can be restored with a rollback draft from the version history."
              : `This version is ${version.status.toLowerCase().replace("_", " ")}: it can no longer be approved.`}
          </p>
        </section>
      ) : (
      <section className="policy-change__panel" aria-labelledby="checks-heading">
        <h2 id="checks-heading">Checks before approval</h2>
        <ChecksList checks={data.checks} />
        {data.checks.can_rebase && (
          <div className="policy-change__actions">
            <button type="button" className="gg-button gg-button--primary" disabled={rebase.isPending} onClick={() => rebase.mutate({})}><GitMerge size={16} aria-hidden="true" />Rebase onto the published version</button>
          </div>
        )}
        {mergeConflicts && (
          <div className="policy-change__merge" role="group" aria-labelledby="merge-heading">
            <h3 id="merge-heading">Changed in both places: choose what to keep</h3>
            {mergeConflicts.map((conflict) => (
              <fieldset key={conflict.item}>
                <legend><code className="gg-code">{describeItem(conflict.item)}</code> was {describeValue(conflict.base)}</legend>
                <label><input type="radio" name={conflict.item} checked={choices[conflict.item] === "draft"} onChange={() => setChoices({ ...choices, [conflict.item]: "draft" })} /> This change: {describeValue(conflict.draft)}</label>
                <label><input type="radio" name={conflict.item} checked={choices[conflict.item] === "published"} onChange={() => setChoices({ ...choices, [conflict.item]: "published" })} /> Published: {describeValue(conflict.published)}</label>
              </fieldset>
            ))}
            <button type="button" className="gg-button gg-button--primary" disabled={rebase.isPending || mergeConflicts.some((conflict) => !choices[conflict.item])} onClick={() => rebase.mutate(choices)}>Rebase with these choices</button>
          </div>
        )}
        {data.checks.can_approve && data.checks.conflicts.length > 0 && (
          <label className="policy-change__ack"><input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} /> I have read the conflict findings above and still want to publish. (Recorded with the approval.)</label>
        )}
        {data.checks.can_approve && impact.isError && (
          <label className="policy-change__ack"><input type="checkbox" checked={withoutPreview} onChange={(event) => setWithoutPreview(event.target.checked)} /> The impact preview could not be loaded. I want to approve without it. (Recorded with the approval.)</label>
        )}
        {(data.checks.can_approve || data.checks.can_reject) && (
          <div className="policy-change__actions">
            <button type="button" className="gg-button gg-button--primary"
              disabled={!data.checks.can_approve || approve.isPending || (data.checks.conflicts.length > 0 && !acknowledged) || impact.isLoading || (impact.isError && !withoutPreview)}
              onClick={() => approve.mutate()}>Approve and publish</button>
            {data.checks.can_reject && <button type="button" className="gg-button gg-button--danger" onClick={() => setRejecting(true)}>Reject</button>}
          </div>
        )}
        {data.checks.can_approve && impact.isLoading && <p className="policy-change__why"><CircleHelp size={14} aria-hidden="true" /><span>Approval opens once the impact preview below has loaded.</span></p>}
        {!data.checks.can_approve && data.checks.approve_unavailable_reason && version.status === "PENDING_APPROVAL" && (
          <p className="policy-change__why"><CircleHelp size={14} aria-hidden="true" /><span><strong>Why can't I approve?</strong> {data.checks.approve_unavailable_reason}</span></p>
        )}
        <p className="policy-change__rollback" data-testid="if-this-goes-wrong">
          {data.if_this_goes_wrong
            ? <>If this change goes wrong after publishing: version {data.if_this_goes_wrong.version_number} (enforced now) stays in the <Link to="/policies/history">version history</Link>, and a rollback draft to it restores its rules. The rollback is approved like any change. To stop a tool or an agent at once, use emergency controls.</>
            : <>Nothing is enforced yet, so there is no earlier version to return to. To stop a tool or an agent at once, use emergency controls.</>}
        </p>
      </section>
      )}

      <ConfirmDialog open={rejecting} title="Reject this change?" tone="warning" description="The version will not be published. Your reason is recorded and shown to its author."
        confirmLabel="Reject" busy={reject.isPending} confirmDisabled={note.trim().length < 3} onCancel={() => setRejecting(false)} onConfirm={() => reject.mutate()}>
        <div className="policy-change__note">
          <label htmlFor="reject-note">Reason (at least 3 characters)</label>
          <textarea id="reject-note" value={note} maxLength={1000} onChange={(event) => setNote(event.target.value)} />
        </div>
      </ConfirmDialog>

      <section className="policy-change__panel" aria-labelledby="diff-heading">
        <header className="policy-change__panel-header">
          <h2 id="diff-heading">What changes</h2>
          <label>
            Compare with
            <select value={compareWith} onChange={(event) => setCompareWith(event.target.value)}>
              <option value="published">{data.published ? `The published version (v${data.published.version_number})` : "The published version"}</option>
              {others.map((item) => <option key={item.policy_id} value={item.policy_id}>Version {item.version_number} ({item.status.toLowerCase().replace("_", " ")})</option>)}
            </select>
          </label>
        </header>
        {compareWith === "published"
          ? <DiffView diff={data} beforeLabel={data.published ? `Published (v${data.published.version_number})` : "Published"} afterLabel={`This version (v${version.version_number})`} />
          : comparison.isLoading ? <LoadingState label="Comparing" rows={3} />
          : comparison.isError ? <ErrorState message={comparison.error.message} onRetry={() => void comparison.refetch()} />
          : comparison.data && <DiffView diff={comparison.data} beforeLabel={`Version ${comparison.data.from.version_number}`} afterLabel={`This version (v${version.version_number})`} />}
      </section>

      <ImpactPreview impact={impact.data} loading={impact.isLoading} error={impact.error} onRetry={() => void impact.refetch()}
        range={range} onRangeChange={setRange} versionNumber={version.version_number} formatDate={formatDate} />
    </main>
  )
}
