import { useQuery } from "@tanstack/react-query"
import { AlertTriangle, ArrowLeft, GitCompare } from "lucide-react"
import { Link, useParams } from "react-router-dom"

import { EmptyState, ErrorState, LoadingState } from "../components/AsyncState"
import { PageHeader } from "../components/page/PageHeader"
import { useUrlParam } from "../hooks/useUrlState"
import { describeSide, KIND_LABEL, type Comparison, type Diff, type Review, type VersionLabel } from "../lib/policyChange"
import "../styles/policy-change.css"

const API = import.meta.env.VITE_API_BASE_URL ?? "/api"

class HttpError extends Error {
  status: number
  constructor(message: string, status: number) { super(message); this.status = status }
}

async function call<T>(path: string): Promise<T> {
  const response = await fetch(`${API}${path}`, { headers: { "X-Admin-Pin": sessionStorage.getItem("greyguard_admin_pin") ?? "" } })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new HttpError((body as { detail?: string }).detail ?? `Request failed with status ${response.status}.`, response.status)
  return body as T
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
  const [compareWith, setCompareWith] = useUrlParam("compare", "published")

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

  return (
    <main className="policy-change gg-page-pad">
      <PageHeader
        title={`Policy version ${version.version_number}: change review`}
        icon={<GitCompare size={22} />}
        description={version.change_summary}
        actions={<Link className="gg-button" to="/policies"><ArrowLeft size={16} aria-hidden="true" />All policies</Link>}
        meta={
          <div className="policy-change__meta" data-testid="change-meta">
            <span className={`policy-change__badge status--${version.status.toLowerCase()}`}>{version.status.replace("_", " ")}</span>
            <span>Drafted by {version.created_by}, {formatDate(version.created_at)}</span>
            {data.base && <span>Based on version {data.base.version_number}</span>}
            {version.approved_by && <span>Approved by {version.approved_by}</span>}
          </div>
        }
      />

      {data.stale_note && (
        <p className="policy-change__stale" role="alert"><AlertTriangle size={16} aria-hidden="true" /><span><strong>Based on an older version.</strong> {data.stale_note}</span></p>
      )}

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
    </main>
  )
}
