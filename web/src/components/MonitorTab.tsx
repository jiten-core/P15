import { useState } from 'react'
import {
  Area,
  Bar,
  ComposedChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts'
import { Code2, Copy, Download, EyeOff, GitCommitHorizontal, ShieldCheck, X } from 'lucide-react'
import { buildFullAlertRecord, fmtDuration, fmtHostPort, severityColor, shortTime } from '../api'
import type { AlertItem, OverviewResponse } from '../types'
import { Sparkline } from './Sparkline'

interface Props {
  data: OverviewResponse
  onTriage: (alertId: string, label: string) => Promise<void>
  onMutePattern: (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => Promise<void>
  onFollowFlow: (flowKey: string) => void
  onCopy: (msg: string) => void
  timeWindow: string
  onTimeWindow: (w: string) => void
}

export function MonitorTab({ data, onTriage, onMutePattern, onFollowFlow, onCopy, timeWindow, onTimeWindow }: Props) {
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [triageBusy, setTriageBusy] = useState(false)
  const [jsonModalOpen, setJsonModalOpen] = useState(false)

  const k = data.kpis
  const inc: AlertItem | null =
    (selectedId ? data.consensus_feed.find((a) => (a.incident_id || a.id) === selectedId || a.id === selectedId) : null) ||
    data.selected_incident

  // Bucket traffic curve + aligned bottom alert-count bars (zero floating scatter confetti).
  const bucketMap = new Map<
    string,
    { label: string; epoch: number; rate: number; critical: number; high: number; medium: number; low: number }
  >()
  for (const p of data.timeline.rate) {
    const lbl = shortTime(p.timestamp)
    bucketMap.set(lbl, {
      label: lbl,
      epoch: p.epoch ?? 0,
      rate: Number(p.events_per_second || 0),
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    })
  }
  const rateKeys = Array.from(bucketMap.values()).sort((a, b) => a.epoch - b.epoch)
  for (const a of data.timeline.alerts) {
    const aEp = a.epoch ?? 0
    const aLbl = shortTime(a.timestamp)
    let target = bucketMap.get(aLbl)
    if (!target && rateKeys.length > 0) {
      let best = rateKeys[0]
      let bestDist = Math.abs(best.epoch - aEp)
      for (const rk of rateKeys) {
        const d = Math.abs(rk.epoch - aEp)
        if (d < bestDist) {
          best = rk
          bestDist = d
        }
      }
      if (bestDist <= 10) target = best
    }
    if (!target) {
      target = { label: aLbl, epoch: aEp, rate: 0, critical: 0, high: 0, medium: 0, low: 0 }
      bucketMap.set(aLbl, target)
    }
    const sev = (a.severity || '').toLowerCase()
    if (sev === 'critical') target.critical += 1
    else if (sev === 'high') target.high += 1
    else if (sev === 'medium') target.medium += 1
    else target.low += 1
  }
  const chartData = Array.from(bucketMap.values()).sort((a, b) => a.epoch - b.epoch)
  const maxAlertStack = Math.max(
    1,
    ...chartData.map((d) => d.critical + d.high + d.medium + d.low)
  )

  const doTriage = async (label: string) => {
    if (!inc) return
    setTriageBusy(true)
    try {
      await onTriage(inc.incident_id || inc.id, label)
    } finally {
      setTriageBusy(false)
    }
  }

  const doMute = async () => {
    if (!inc) return
    setTriageBusy(true)
    try {
      if (inc.tls_ja4) {
        await onMutePattern('ja4', inc.tls_ja4, inc.threat_class)
      } else if (inc.query_name) {
        await onMutePattern('domain', inc.query_name, inc.threat_class)
      } else if (inc.src_ip) {
        await onMutePattern('cidr', inc.src_ip, inc.threat_class)
      }
    } finally {
      setTriageBusy(false)
    }
  }

  const copyRule = async (fmt: 'nftables' | 'iptables' | 'suricata' | 'winfw') => {
    if (!inc?.advisory_mitigation) return
    const text = {
      nftables: inc.advisory_mitigation.suggested_nftables,
      iptables: inc.advisory_mitigation.suggested_iptables,
      suricata: inc.advisory_mitigation.suggested_suricata,
      winfw: inc.advisory_mitigation.suggested_windows_firewall,
    }[fmt]
    if (!text) return
    try {
      await navigator.clipboard.writeText(`# advisory_only: true | executed: false\n${text}`)
      onCopy(`Copied advisory ${fmt} rule`)
    } catch {
      onCopy(`Copy unavailable — use download`)
    }
  }

  return (
    <div className="space-y-3">
      {/* 5-Card KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-2.5">
        <KpiCard
          label="THROUGHPUT"
          value={`${k.throughput_eps.toLocaleString()} ev/s`}
          sub={`${k.mbps.toFixed(2)} Mbps represented`}
        />
        <KpiCard
          label="PACKETS SEEN"
          value={k.packets_seen.toLocaleString()}
          sub={`${k.parse_errors} parse errors · ${k.dropped_events} dropped`}
        />
        <KpiCard
          label="ACTIVE ALERTS"
          value={k.active_alerts.toLocaleString()}
          sub={`${k.active_incidents ?? data.consensus_feed.length} incidents · ${k.dedup_suppressed} suppressed`}
        />
        <KpiCard
          label="FALSE-POS GUARD"
          value={k.allowlist_rules > 0 ? 'Allowlist ON' : 'Baseline ON'}
          sub={`${k.allowlist_rules} rules · ${k.policy_muted} muted · ${k.baseline_state}`}
        />
        <KpiCard
          label="P95 LATENCY"
          value={k.p95_latency_ms !== null ? `${k.p95_latency_ms.toFixed(3)} ms` : '—'}
          sub={`Bounded keys ${k.tracked_keys}/${k.max_keys}`}
        />
      </div>

      {/* Middle Row: Combined Timeline | Grouped Incidents Consensus Feed */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.45fr_1fr] gap-2.5">
        <div className="dg-card p-3.5 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <div>
              <div className="text-[13px] font-semibold">Live Alert &amp; Traffic Timeline</div>
              <div className="flex items-center gap-3 mt-0.5 text-[11px]" style={{ color: 'var(--text-3)' }}>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm inline-block" style={{ background: 'var(--crit)' }} />Critical</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} />High</span>
                <span className="flex items-center gap-1"><span className="w-2 h-2 rounded-sm inline-block" style={{ background: 'var(--med)' }} />Medium</span>
                <span className="hidden sm:inline mono text-[10px]">Stacked alerts / traffic rate</span>
              </div>
            </div>
            <select
              value={timeWindow}
              onChange={(e) => onTimeWindow(e.target.value)}
              className="dg-btn px-2 py-1 text-[11px] mono outline-none"
              aria-label="Timeline window"
            >
              <option value="all">All events</option>
              <option value="15m">Last 15m</option>
              <option value="5m">Last 5m</option>
              <option value="1m">Last 1m</option>
            </select>
          </div>
          <div className="h-[225px] w-full">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={chartData} margin={{ top: 6, right: 8, bottom: 2, left: -12 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: 'var(--text-3)', fontSize: 10 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} minTickGap={28} />
                  <YAxis yAxisId="rate" tick={{ fill: 'var(--text-3)', fontSize: 10 }} axisLine={false} tickLine={false} />
                  <YAxis yAxisId="alerts" orientation="right" hide domain={[0, maxAlertStack * 4]} />
                  <Tooltip
                    content={({ active, payload }) => {
                      if (!active || !payload?.length) return null
                      const d = payload[0].payload as (typeof chartData)[number]
                      const totalA = d.critical + d.high + d.medium + d.low
                      const parts: string[] = []
                      if (d.critical) parts.push(`${d.critical} crit`)
                      if (d.high) parts.push(`${d.high} high`)
                      if (d.medium) parts.push(`${d.medium} med`)
                      if (d.low) parts.push(`${d.low} low`)
                      return (
                        <div
                          className="mono text-[11px] px-2.5 py-1.5 rounded shadow-lg"
                          style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', color: 'var(--text)' }}
                        >
                          <div style={{ color: 'var(--text-3)' }}>{d.label} UTC</div>
                          <div><strong>{d.rate.toFixed(1)}</strong> pkt/s</div>
                          <div>
                            {totalA > 0 ? `${totalA} alert${totalA === 1 ? '' : 's'} (${parts.join(', ')})` : '0 alerts'}
                          </div>
                        </div>
                      )
                    }}
                  />
                  <Bar yAxisId="alerts" dataKey="critical" stackId="a" barSize={4} fill="var(--crit)" fillOpacity={0.85} isAnimationActive={false} />
                  <Bar yAxisId="alerts" dataKey="high" stackId="a" barSize={4} fill="var(--high)" fillOpacity={0.8} isAnimationActive={false} />
                  <Bar yAxisId="alerts" dataKey="medium" stackId="a" barSize={4} fill="var(--med)" fillOpacity={0.75} isAnimationActive={false} />
                  <Bar yAxisId="alerts" dataKey="low" stackId="a" barSize={4} fill="var(--text-3)" fillOpacity={0.55} isAnimationActive={false} />
                  <Area
                    yAxisId="rate"
                    type="monotone"
                    dataKey="rate"
                    name="Packets/sec"
                    stroke="var(--chart-line)"
                    strokeWidth={1.9}
                    fill="var(--chart-fill)"
                    connectNulls
                    isAnimationActive={false}
                  />
                </ComposedChart>
              </ResponsiveContainer>
            ) : (
              <div className="h-full flex items-center justify-center text-[12px]" style={{ color: 'var(--text-3)' }}>
                No stream events yet. Press Play or load a capture.
              </div>
            )}
          </div>
        </div>

        <div className="dg-card p-3.5 flex flex-col">
          <div className="flex items-center justify-between mb-0.5">
            <div className="text-[13px] font-semibold">Grouped Incidents Consensus</div>
            <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>{data.consensus_feed.length} groups</span>
          </div>
          <div className="text-[11px] mb-2" style={{ color: 'var(--text-3)' }}>
            DG = DiodeGuard · Z = Zeek · S = Suricata
          </div>
          <div className="overflow-auto max-h-[235px]">
            <table className="w-full text-[11.5px] border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1.5 pr-2 font-medium">Last</th>
                  <th className="py-1.5 pr-2 font-medium">Incident</th>
                  <th className="py-1.5 pr-2 font-medium">Dur</th>
                  <th className="py-1.5 pr-2 font-medium">Sensors</th>
                  <th className="py-1.5 font-medium text-right">Sev</th>
                </tr>
              </thead>
              <tbody>
                {data.consensus_feed.slice(0, 7).map((a) => {
                  const key = a.incident_id || a.id
                  const active = (inc?.incident_id || inc?.id) === key
                  const repCount = Number(a.repeat_count || a.alert_count || 1)
                  return (
                    <tr
                      key={key}
                      onClick={() => setSelectedId(key)}
                      className="cursor-pointer transition-colors"
                      style={{
                        borderBottom: '1px solid var(--border)',
                        background: active ? 'var(--surface-2)' : 'transparent',
                        opacity: a.triage_state === 'muted' ? 0.55 : 1,
                      }}
                    >
                      <td className="py-1.5 pr-2 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{shortTime(a.last_seen || a.timestamp)}</td>
                      <td className="py-1.5 pr-2 mono whitespace-nowrap" title={a.threat_class}>
                        {a.short_class}
                        {repCount > 1 && (
                          <span
                            className="ml-1 text-[9.5px] px-1 rounded"
                            style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}
                          >
                            ×{repCount}
                          </span>
                        )}
                      </td>
                      <td className="py-1.5 pr-2 mono text-[10.5px] whitespace-nowrap" style={{ color: 'var(--text-3)' }}>
                        {fmtDuration(a.duration_s)}
                      </td>
                      <td className="py-1.5 pr-2 whitespace-nowrap">
                        <span
                          className="mono px-1.5 py-0.5 rounded text-[10px]"
                          style={{
                            border: '1px solid var(--border-strong)',
                            background: a.multi_sensor_confirmed ? 'var(--accent)' : 'var(--surface-2)',
                            color: a.multi_sensor_confirmed ? 'var(--accent-fg)' : 'var(--text-2)',
                          }}
                        >
                          {a.sensor_badge}
                        </span>
                      </td>
                      <td className="py-1.5 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 mono text-[10px] uppercase">
                          <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(a.highest_severity || a.severity) }} />
                          {(a.highest_severity || a.severity) === 'critical' ? 'CRIT' : (a.highest_severity || a.severity) === 'medium' ? 'MED' : (a.highest_severity || a.severity).toUpperCase()}
                        </span>
                      </td>
                    </tr>
                  )
                })}
                {data.consensus_feed.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>
                      No incidents match current filters.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Bottom Row: 6-Class MITRE Sparklines (3x2) | Selected Incident · Advisory Action */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.45fr_1fr] gap-2.5">
        <div className="grid grid-cols-2 md:grid-cols-3 gap-2.5">
          {data.threat_cards.map((c) => (
            <div key={c.threat_class} className="dg-card p-3 flex flex-col justify-between">
              <div className="flex items-center justify-between gap-1 mb-1">
                <div className="text-[11.5px] font-medium truncate">{c.title}</div>
                <span className="flex items-center gap-1 shrink-0">
                  <span className="mono text-[9.5px] px-1 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}>
                    {c.mitre}
                  </span>
                  <span className="w-2 h-2 rounded-full" style={{ background: c.severity !== 'none' ? severityColor(c.severity) : 'var(--border-strong)' }} />
                </span>
              </div>
              <div className="flex items-end justify-between gap-2 my-1">
                <div className="text-[18px] font-semibold mono leading-none">{c.alerts.toLocaleString()}</div>
                <div className="w-[58%]"><Sparkline points={c.spark_points} kind={c.spark_kind} /></div>
              </div>
              <div className="flex items-center justify-between text-[10px]" style={{ color: 'var(--text-3)' }}>
                <span>{c.metrics[0]?.[0] || 'Alerts'}</span>
                <span className="mono" style={{ color: 'var(--text-2)' }}>{c.metrics[0]?.[1] || '0'}</span>
              </div>
            </div>
          ))}
        </div>

        <div className="dg-card p-3.5 flex flex-col justify-between">
          <div>
            <div className="flex items-center justify-between mb-1.5">
              <div className="flex items-center gap-1.5 text-[13px] font-semibold">
                <ShieldCheck size={14} /> Selected Incident · Advisory Action
              </div>
              {inc && (
                <div className="flex items-center gap-1">
                  <button
                    onClick={() => setJsonModalOpen(true)}
                    className="dg-btn px-2 py-0.5 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                    title="Inspect Full Standardized Alert JSON"
                  >
                    <Code2 size={11} /> JSON
                  </button>
                  <button
                    onClick={() => onFollowFlow(inc.flow_key || inc.flow_id)}
                    className="dg-btn px-2 py-0.5 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                    title="Open Flow Metadata Stream in Traffic & Captures"
                  >
                    <GitCommitHorizontal size={11} /> Follow Flow
                  </button>
                </div>
              )}
            </div>
            {inc ? (
              <>
                <div className="mono text-[11.5px] font-medium whitespace-nowrap overflow-x-auto pb-0.5">
                  {fmtHostPort(inc.src_ip, inc.src_port)} → {fmtHostPort(inc.dst_ip, inc.dst_port)}
                </div>
                <div className="text-[11px] mb-2" style={{ color: 'var(--text-3)' }}>
                  <span className="inline-flex items-center gap-1 mr-1.5">
                    <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(inc.highest_severity || inc.severity) }} />
                    <strong style={{ color: 'var(--text)' }}>{inc.threat_class}</strong>
                  </span>
                  · ×{inc.repeat_count || inc.alert_count || 1} ({fmtDuration(inc.duration_s)}) · state: <span className="mono">{inc.triage_state || inc.triage_status}</span>
                </div>
                <div className="flex flex-wrap gap-1 mb-2.5">
                  <span className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                    MITRE {inc.mitre_attack}
                  </span>
                  {inc.tls_fingerprint && (
                    <span className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                      JA3 {String(inc.tls_fingerprint).slice(0, 12)}…
                    </span>
                  )}
                  {inc.tls_ja4 && (
                    <span className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                      JA4 {String(inc.tls_ja4).slice(0, 14)}…
                    </span>
                  )}
                  {inc.tls_ja3s && (
                    <span className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}>
                      JA3S {String(inc.tls_ja3s).slice(0, 12)}…
                    </span>
                  )}
                  <span className="mono text-[9.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}>
                    METADATA ONLY · NOT DECRYPTED
                  </span>
                </div>
                <div className="grid grid-cols-4 gap-1.5 mb-2.5">
                  <button disabled={triageBusy} onClick={() => doTriage('acknowledged')} className="dg-btn py-1.5 text-[11px] font-medium cursor-pointer">Ack</button>
                  <button disabled={triageBusy} onClick={() => doTriage('false_positive')} className="dg-btn py-1.5 text-[11px] font-medium cursor-pointer">False Pos</button>
                  <button disabled={triageBusy} onClick={() => doTriage('escalated')} className="dg-btn py-1.5 text-[11px] font-medium cursor-pointer">Escalate</button>
                  <button disabled={triageBusy} onClick={doMute} className="dg-btn py-1.5 text-[11px] font-medium inline-flex items-center justify-center gap-1 cursor-pointer" title="Add audited, reversible allowlist rule">
                    <EyeOff size={11} /> Mute
                  </button>
                </div>
              </>
            ) : (
              <div className="text-[12px] py-6 text-center" style={{ color: 'var(--text-3)' }}>
                No incident selected.
              </div>
            )}
          </div>
          <div className="pt-2" style={{ borderTop: '1px solid var(--border)' }}>
            <div className="text-[10.5px] mb-1.5" style={{ color: 'var(--text-3)' }}>
              Offline Mitigation Pack (advisory_only: true · executed: false)
            </div>
            <div className="grid grid-cols-2 xl:grid-cols-4 gap-1.5">
              {(['nftables', 'iptables', 'suricata', 'winfw'] as const).map((fmt) => (
                <div key={fmt} className="flex items-center gap-0.5">
                  <a
                    href={`/api/mitigation/pack/${fmt}`}
                    className="dg-btn flex-1 px-1.5 py-1 text-[10.5px] flex items-center justify-center gap-1 no-underline"
                    title={`Download ${fmt} advisory pack`}
                  >
                    <Download size={10} />
                    {fmt === 'suricata' ? 'Suricata' : fmt === 'winfw' ? 'WinFW' : fmt}
                  </a>
                  <button
                    onClick={() => copyRule(fmt)}
                    className="dg-btn px-1.5 py-1 text-[10.5px] cursor-pointer"
                    title={`Copy ${fmt} rule snippet`}
                    aria-label={`Copy ${fmt} rule`}
                  >
                    <Copy size={10} />
                  </button>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {jsonModalOpen && inc && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ background: 'rgba(0,0,0,0.65)' }}
          onClick={() => setJsonModalOpen(false)}
        >
          <div
            className="dg-card max-w-2xl w-full p-4 space-y-2.5 max-h-[85vh] flex flex-col"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between">
              <div>
                <div className="text-[13px] font-semibold">Full Standardized Alert JSON</div>
                <div className="text-[10.5px] mono" style={{ color: 'var(--text-3)' }}>
                  schema_version 1.0 · metadata_only: true · payload_decrypted: false
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(JSON.stringify(buildFullAlertRecord(inc as unknown as Record<string, unknown>), null, 2))
                      onCopy('Copied full alert JSON')
                    } catch {
                      onCopy('Copy unavailable')
                    }
                  }}
                  className="dg-btn px-2 py-1 text-[11px] inline-flex items-center gap-1 cursor-pointer"
                >
                  <Copy size={11} /> Copy JSON
                </button>
                <button onClick={() => setJsonModalOpen(false)} className="dg-btn p-1 cursor-pointer" aria-label="Close JSON modal">
                  <X size={13} />
                </button>
              </div>
            </div>
            <pre
              className="mono text-[11px] p-3 rounded overflow-auto flex-1"
              style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}
            >
              {JSON.stringify(buildFullAlertRecord(inc as unknown as Record<string, unknown>), null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  )
}

function KpiCard({ label, value, sub }: { label: string; value: string; sub: string }) {
  return (
    <div className="dg-card px-3.5 py-2.5">
      <div className="text-[10px] font-medium uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</div>
      <div className="text-[17.5px] font-semibold mono leading-tight mt-0.5 whitespace-nowrap">{value}</div>
      <div className="text-[10.5px] mt-0.5 truncate" style={{ color: 'var(--text-3)' }}>{sub}</div>
    </div>
  )
}
