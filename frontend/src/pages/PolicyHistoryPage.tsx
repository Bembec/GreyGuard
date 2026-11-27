import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowLeft, Fingerprint, GitCompare, History, ShieldAlert, ShieldCheck, Undo2 } from "lucide-react"
import { useState } from "react"
import { Link, useNavigate } from "react-router-dom"

import { EmptyState, ErrorState, LoadingState } from "../components/AsyncState"
import { ConfirmDialog } from "../components/ConfirmDialog"
import { PageHeader } from "../components/page/PageHeader"
import { StatusBadge } from "../components/page/StatusBadge"
import { useAuth } from "../context/AuthContext"
import { useToast } from "../context/ToastContext"
import { adminCall } from "../lib/adminApi"
import { describeChain, describeFingerprint, describeVersionOrigin, type Timeline, type TimelineVersion, type VersionLabel } from "../lib/policyChange"
import "../styles/policy-change.css"

function formatDate(value: string | null) {
  if (!value) return "—"
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" }).format(date)
}

const tone = (status: string) => status === "PUBLISHED" ? "success" : status === "PENDING_APPROVAL" ? "warning" : status === "REJECTED" ? "danger" : "neutral"

/** Every policy version of the org, the state of its change chain, comparison of any two, and
 * rollback drafts (P7.5 item 7, step 5). Any read role sees it; only Platform Admins roll back. */
export default function PolicyHistoryPage() {
  const { sessionToken, administrator } = useAuth()
  const { pushToast } = useToast()
  const navigate = useNavigate()
  const queryClient = useQueryClient()
  const [from, setFrom] = useState("")
  const [to, setTo] = useState("")
  const [rollingBack, setRollingBack] = useState<TimelineVersion | null>(null)
  const isPlatformAdmin = administrator?.role === "PLATFORM_ADMIN"

  const timeline = useQuery({
    queryKey: ["policy-timeline"],
    enabled: Boolean(sessionToken),
    queryFn: () => adminCall<Timeline>("/policy-versions/timeline", sessionToken),
  })
  const rollback = useMutation({
    mutationFn: (version: TimelineVersion) => adminCall<VersionLabel>(`/policy-versions/${encodeURIComponent(version.policy_id)}/rollback`, sessionToken, { method: "POST" }),
    onSuccess: (draft, source) => {
      setRollingBack(null)
      for (const key of ["policy-timeline", "policy-versions-list", "policy-review"]) void queryClient.invalidateQueries({ queryKey: [key] })
      pushToast({ tone: "success", title: "Rollback draft created", message: `Version ${draft.version_number} restores version ${source.version_number}'s rules. Review what it reverts, then submit it.` })
      navigate(`/policies/changes/${encodeURIComponent(draft.policy_id)}`)
    },
    onError: (error: Error) => { setRollingBack(null); pushToast({ tone: "error", title: "No rollback draft", message: error.message }) },
  })

  if (timeline.isLoading) return <main className="policy-history gg-page-pad"><LoadingState label="Loading the version history" rows={5} /></main>
  if (timeline.isError) return <main className="policy-history gg-page-pad"><ErrorState message={timeline.error.message} onRetry={() => void timeline.refetch()} /></main>
  const data = timeline.data!
  const versions = data.versions
  const compare = () => navigate(`/policies/changes/${encodeURIComponent(to)}?compare=${encodeURIComponent(from)}`)

  return (
    <main className="policy-history gg-page-pad">
      <PageHeader
        title="Policy version history"
        icon={<History size={22} />}
        description="Every version of this organization's policy, who made and approved it, its fingerprint, and what each rollback returns to. Nothing here changes the policy on its own: a rollback is a new draft, approved like any change."
        actions={<Link className="gg-button" to="/policies"><ArrowLeft size={16} aria-hidden="true" />All policies</Link>}
      />

      <p className={`policy-history__chain${data.chain.intact ? "" : " is-broken"}`} role={data.chain.intact ? undefined : "alert"} data-testid="chain-status">
        {data.chain.intact ? <ShieldCheck size={16} aria-hidden="true" /> : <ShieldAlert size={16} aria-hidden="true" />}
        <span>{describeChain(data.chain)}</span>
      </p>

      {versions.length === 0 ? (
        <EmptyState title="No policy versions yet" description="The first version appears when the organization's policy is created." />
      ) : (
        <>
          <section className="policy-change__panel" aria-labelledby="compare-heading">
            <h2 id="compare-heading">Compare two versions</h2>
            <div className="policy-history__compare">
              <label>From <select aria-label="Compare from" value={from} onChange={(event) => setFrom(event.target.value)}>
                <option value="">Choose…</option>
                {versions.map((item) => <option key={item.policy_id} value={item.policy_id}>Version {item.version_number}</option>)}
              </select></label>
              <label>To <select aria-label="Compare to" value={to} onChange={(event) => setTo(event.target.value)}>
                <option value="">Choose…</option>
                {versions.map((item) => <option key={item.policy_id} value={item.policy_id}>Version {item.version_number}</option>)}
              </select></label>
              <button type="button" className="gg-button" disabled={!from || !to || from === to} onClick={compare}><GitCompare size={16} aria-hidden="true" />Compare</button>
            </div>
          </section>

          <section className="policy-change__panel" aria-labelledby="versions-heading">
            <h2 id="versions-heading">Versions, newest first</h2>
            <div className="policy-change__table-wrap">
              <table className="policy-change__table policy-history__table" aria-label="Policy versions">
                <thead><tr><th scope="col">Version</th><th scope="col">Status</th><th scope="col">Change</th><th scope="col">Drafted and approved</th><th scope="col">Fingerprint</th><th scope="col"><span className="gg-sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {versions.map((item) => {
                    const fingerprint = describeFingerprint(item, formatDate)
                    return (
                      <tr key={item.policy_id} data-testid={`history-row-${item.version_number}`}>
                        <th scope="row">v{item.version_number}</th>
                        <td><StatusBadge value={item.status} tone={tone(item.status)} /></td>
                        <td>{item.change_summary}<small>{describeVersionOrigin(item)}</small></td>
                        <td>{item.created_by}, {formatDate(item.created_at)}<small>{item.approved_by ? `Approved by ${item.approved_by}, ${formatDate(item.approved_at ?? item.published_at)}` : "Not approved"}</small></td>
                        <td>{fingerprint ? <span title={fingerprint.value}><Fingerprint size={13} aria-hidden="true" /> <code className="gg-code">{fingerprint.value.slice(0, 12)}…</code><small>{fingerprint.label}</small></span> : <small>None yet (taken at submit)</small>}</td>
                        <td>
                          <div className="policy-history__actions">
                            <Link className="gg-button" to={`/policies/changes/${encodeURIComponent(item.policy_id)}`}>Open</Link>
                            {item.can_roll_back_to && isPlatformAdmin && (
                              <button type="button" className="gg-button" onClick={() => setRollingBack(item)}><Undo2 size={14} aria-hidden="true" />Roll back to this</button>
                            )}
                          </div>
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            {!isPlatformAdmin && <p className="policy-change__closed">Your role can read this history. Rolling back needs the Platform Administrator role.</p>}
          </section>
        </>
      )}

      <ConfirmDialog open={rollingBack !== null} title={rollingBack ? `Create a rollback draft to version ${rollingBack.version_number}?` : ""} tone="warning"
        description={`This creates a new draft with version ${rollingBack?.version_number ?? ""}'s rules. Nothing changes until a different administrator approves it. Next you see exactly what it would revert.`}
        confirmLabel="Create rollback draft" busy={rollback.isPending} onCancel={() => setRollingBack(null)} onConfirm={() => rollingBack && rollback.mutate(rollingBack)} />
    </main>
  )
}
