/**
 * The impact preview of a policy version (P7.5 item 7, step 3): what publishing it would change,
 * counted by the server from the org's own records. Read-only. Every count links to the records
 * behind it where a page for them exists; every exclusion and limitation is shown, never hidden.
 */
import { Activity, AlertTriangle, Bot, Info, Radio, ShieldAlert, Timer } from "lucide-react"
import type { ReactNode } from "react"
import { Link } from "react-router-dom"

import { ErrorState, LoadingState } from "../AsyncState"
import { TimeRangeControl } from "../page/TimeRangeControl"
import type { TimeRangeValue } from "../../lib/timeRange"
import {
  describeExcluded, describeGateway, describeRollout, describeTransitions, requestsLink,
  type AgentEntry, type Capped, type Impact,
} from "../../lib/policyChange"

const EXCLUDED_LABEL = {
  suspended: "suspended",
  emergency_disabled: "emergency-disabled",
  credential_revoked: "with a revoked credential",
  in_rollout: "kept on a rollout",
} as const

function Stat({ icon, label, value, detail, tone }: { icon: ReactNode; label: string; value: string; detail?: string; tone?: "warn" }) {
  return (
    <div className={`policy-impact__stat${tone === "warn" ? " is-warn" : ""}`}>
      <dt>{icon}<span>{label}</span></dt>
      <dd><strong>{value}</strong>{detail && <span>{detail}</span>}</dd>
    </div>
  )
}

function More({ capped }: { capped: Capped<unknown> }) {
  return capped.more > 0 ? <li className="policy-impact__more">and {capped.more.toLocaleString()} more</li> : null
}

function AgentList({ capped, label }: { capped: Capped<AgentEntry>; label: string }) {
  if (!capped.total) return null
  return (
    <ul className="policy-impact__chips" aria-label={label}>
      {capped.items.map((agent) => (
        <li key={agent.agent_name}>
          <Link to={`/agents/${encodeURIComponent(agent.agent_name)}`}>{agent.agent_name}</Link>
          {agent.tools.length > 0 && <span>{agent.tools.join(", ")}</span>}
        </li>
      ))}
      <More capped={capped} />
    </ul>
  )
}

interface Props {
  impact: Impact | undefined
  loading: boolean
  error: Error | null
  onRetry: () => void
  range: TimeRangeValue
  onRangeChange: (value: TimeRangeValue) => void
  versionNumber: number
  formatDate: (value: string) => string
}

export function ImpactPreview({ impact, loading, error, onRetry, range, onRangeChange, versionNumber, formatDate }: Props) {
  return (
    <section className="policy-change__panel policy-impact" aria-labelledby="impact-heading" data-testid="impact-preview">
      <header className="policy-change__panel-header">
        <h2 id="impact-heading">Impact if published</h2>
        <TimeRangeControl value={range} onChange={onRangeChange} label="Requests replayed from" />
      </header>
      {loading ? <LoadingState label="Counting what this change would affect" rows={3} />
        : error ? (
          <>
            <ErrorState message={`The impact preview could not be loaded: ${error.message}`} onRetry={onRetry} />
            <p className="policy-change__why"><Info size={14} aria-hidden="true" /><span>Approval is still possible, with an extra confirmation that it was approved without a preview. That is recorded with the approval.</span></p>
          </>
        )
        : impact && <ImpactBody impact={impact} versionNumber={versionNumber} formatDate={formatDate} />}
    </section>
  )
}

function ImpactBody({ impact, versionNumber, formatDate }: { impact: Impact; versionNumber: number; formatDate: (value: string) => string }) {
  const { agents, requests, pending_approvals: pending, incidents, gateways } = impact
  const against = impact.against.version_number == null ? "the built-in rules" : `version ${impact.against.version_number}`
  const excludedAgents = (Object.keys(EXCLUDED_LABEL) as (keyof typeof EXCLUDED_LABEL)[]).filter((key) => agents.excluded[key].total > 0)
  const transitions = describeTransitions(requests.transitions)
  const notReplayed = describeExcluded(requests.excluded)
  const rollout = describeRollout(impact.rollout, agents.excluded.in_rollout.total, versionNumber)

  return (
    <>
      <p className="policy-impact__lede">
        Compared with what each agent uses now ({against}, or its rollout), over requests since {formatDate(impact.window.since)}
        {impact.window.until ? ` until ${formatDate(impact.window.until)}` : ""}. History is retained from {formatDate(impact.window.retained_from)}; nothing older is counted.
      </p>
      {impact.identical && <p className="policy-change__identical">Publishing this version would change nothing: its content is the same as {against}.</p>}

      <dl className="policy-impact__stats" aria-label="Impact counts">
        <Stat icon={<Bot size={15} aria-hidden="true" />} label="Agents" value={agents.affected.total.toLocaleString()}
          detail={agents.basis === "thresholds" ? "a threshold applies to every agent" : "hold a scope for a changed tool"} />
        <Stat icon={<Activity size={15} aria-hidden="true" />} label="Requests changed" value={requests.changed.toLocaleString()}
          detail={`decided differently, of ${requests.replayed.toLocaleString()} replayed`} tone={requests.changed ? "warn" : undefined} />
        <Stat icon={<Timer size={15} aria-hidden="true" />} label="Pending approvals" value={pending.total.toLocaleString()} detail="would no longer need approval" tone={pending.total ? "warn" : undefined} />
        <Stat icon={<ShieldAlert size={15} aria-hidden="true" />} label="Incidents reversed" value={incidents.affected.total.toLocaleString()}
          detail={`of ${incidents.open.toLocaleString()} open incidents`} />
        <Stat icon={<Radio size={15} aria-hidden="true" />} label="Gateways" value={gateways.active.toLocaleString()}
          detail={!gateways.active ? "none active" : gateways.silent ? `${gateways.silent} past their offline allowance` : "receive it at their next refresh"} tone={gateways.silent ? "warn" : undefined} />
      </dl>

      {(requests.tools.length > 0 || notReplayed || requests.truncated) && (
        <div className="policy-impact__block">
          <h3>Requests</h3>
          {transitions && <p>{transitions}.</p>}
          {requests.tools.length > 0 && (
            <div className="policy-change__table-wrap">
              <table className="policy-change__table policy-impact__table" aria-label="Requests decided differently, by tool">
                <thead><tr><th scope="col">Tool</th><th scope="col">Now</th><th scope="col">Would be</th><th scope="col">Requests</th><th scope="col">Agents</th></tr></thead>
                <tbody>
                  {requests.tools.map((tool) => (
                    <tr key={tool.action}>
                      <th scope="row"><Link to={requestsLink(tool.action, impact.window.since, impact.window.until)}><code className="gg-code">{tool.action}</code></Link>
                        {tool.emergency_disabled && <span className="policy-impact__flag">emergency-disabled now</span>}</th>
                      <td>{tool.from}</td>
                      <td>{tool.to}</td>
                      <td>{tool.requests.toLocaleString()}</td>
                      <td>{tool.agents.toLocaleString()}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {requests.more_tools > 0 && <p className="policy-impact__muted">And {requests.more_tools} more tools.</p>}
          {notReplayed && <p className="policy-impact__muted">{notReplayed}</p>}
          {requests.truncated && <p className="policy-impact__muted">There were too many distinct agent and tool combinations to count them all: these counts are partial.</p>}
        </div>
      )}
      {requests.in_window === 0 && requests.tools.length === 0 && !notReplayed && (
        <p className="policy-impact__muted">No requests in this window to replay; the preview counts agents and integrations only.</p>
      )}

      {(agents.affected.total > 0 || excludedAgents.length > 0) && (
        <div className="policy-impact__block">
          <h3>Agents</h3>
          <AgentList capped={agents.affected} label="Agents" />
          {excludedAgents.length > 0 && (
            <p className="policy-impact__muted">
              Not counted: {excludedAgents.map((key) => `${agents.excluded[key].total} ${EXCLUDED_LABEL[key]}`).join(", ")}.
            </p>
          )}
          {impact.thresholds.map((threshold) => (
            <p key={threshold.name}>{threshold.text} {threshold.agents_newly_over > 0
              ? `${threshold.agents_newly_over} agent${threshold.agents_newly_over === 1 ? " is" : "s are"} already over the new limit but not the old one, and would be suspended on ${threshold.agents_newly_over === 1 ? "its" : "their"} next request: ${threshold.agent_names.join(", ")}.`
              : "No agent is between the old and the new limit."}</p>
          ))}
        </div>
      )}

      {pending.total > 0 && (
        <div className="policy-impact__block">
          <h3>Pending approvals</h3>
          <ul className="policy-impact__list" aria-label="Pending approvals affected">
            {pending.items.map((item) => (
              <li key={item.request_id}><Link to={`/requests/${encodeURIComponent(item.request_id)}`}>{item.action} by {item.agent_name}</Link> <span>would be {item.would_be}</span></li>
            ))}
            <More capped={pending} />
          </ul>
          {pending.note && <p className="policy-impact__caveat"><AlertTriangle size={14} aria-hidden="true" /><span>{pending.note}</span></p>}
        </div>
      )}

      {(incidents.affected.total > 0 || incidents.unlinked > 0) && (
        <div className="policy-impact__block">
          <h3>Open incidents</h3>
          {incidents.affected.total > 0 && (
            <ul className="policy-impact__list" aria-label="Open incidents this change reverses">
              {incidents.affected.items.map((item) => (
                <li key={item.alert_id}><Link to={`/incidents/${encodeURIComponent(item.alert_id)}`}>{item.title}</Link> <span>{item.action}: {item.decided} would be {item.would_be}</span></li>
              ))}
              <More capped={incidents.affected} />
            </ul>
          )}
          {incidents.unlinked > 0 && <p className="policy-impact__muted">{incidents.unlinked} open incident{incidents.unlinked === 1 ? " has" : "s have"} no exact link to a request, so {incidents.unlinked === 1 ? "it is" : "they are"} not counted.</p>}
        </div>
      )}

      {(gateways.active > 0 || rollout || impact.emergency.global_deny || impact.emergency.disabled_tools.length > 0) && (
        <div className="policy-impact__block">
          <h3>Integrations</h3>
          {gateways.nodes.length > 0 && (
            <ul className="policy-impact__list" aria-label="Gateways">
              {gateways.nodes.map((node) => <li key={node.node_id}><strong>{node.name}</strong> <span>{describeGateway(node, versionNumber, formatDate)}</span></li>)}
            </ul>
          )}
          {rollout && <p>{rollout}</p>}
          {impact.emergency.global_deny && <p>The emergency global deny is on: every request is refused until it is lifted, whatever this version says.</p>}
          {impact.emergency.disabled_tools.length > 0 && <p>Emergency-disabled now, so this change has no effect on them until lifted: {impact.emergency.disabled_tools.join(", ")}.</p>}
        </div>
      )}

      <div className="policy-impact__limits">
        <h3>How this is counted</h3>
        <ul>{impact.limitations.map((item) => <li key={item}>{item}</li>)}</ul>
      </div>
    </>
  )
}
