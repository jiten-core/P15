import { useEffect, useState } from 'react'
import {
  Area,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ComposedChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  ChevronDown,
  ChevronRight,
  Code2,
  Copy,
  Download,
  EyeOff,
  GitCommitHorizontal,
  X,
} from 'lucide-react'
import { buildFullAlertRecord, fmtDuration, fmtHostPort, severityColor, shortTime } from '../api'
import type { AlertItem, OverviewResponse } from '../types'

interface Props {
  data: OverviewResponse
  onTriage: (alertId: string, label: string) => Promise<void>
  onMutePattern: (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => Promise<void>
  onFollowFlow: (flowKey: string) => void
  onJumpClass: (threatClass: string) => void
  onJumpTrafficFilter: (expr: string) => void
  onResetTimeline?: () => Promise<void>
  onCopy: (msg: string) => void
}

const MITRE_SHORT: Record<string, string> = {
  ddos: 'DDoS',
  c2_beaconing: 'C2',
  dga_dns_tunnelling: 'DNS',
  encrypted_session_anomaly: 'TLS',
  reconnaissance: 'Scan',
  data_exfiltration: 'Exfil',
}

const HUMAN_CLASS: Record<string, string> = {
  ddos: 'DDoS / Traffic Flood',
  c2_beaconing: 'Suspicious Periodic Beaconing (C2)',
  dga_dns_tunnelling: 'Random Domain / DNS Tunnel',
  encrypted_session_anomaly: 'Unusual Encrypted Session (TLS)',
  reconnaissance: 'Network / Port Scanning',
  data_exfiltration: 'Large Outbound Upload (Exfil)',
}

const PROTO_COLORS = ['#60a5fa', '#a78bfa', '#34d399', '#fbbf24', '#94a3b8', '#f87171']

const SENSOR_TIP =
  'Sensor consensus: DG = DiodeGuard passive core · Z = Zeek metadata logs · S = Suricata EVE alerts. Multi-sensor badges mean ≥2 tools agreed.'

export function MonitorTab({
  data,
  onTriage,
  onMutePattern,
  onFollowFlow,
  onJumpClass,
  onJumpTrafficFilter,
  onResetTimeline,
  onCopy,
}: Props) {
  const [drawerId, setDrawerId] = useState<string | null>(null)
  const [triageBusy, setTriageBusy] = useState(false)
  const [jsonOpen, setJsonOpen] = useState(false)

  const k = data.kpis
  const feed = data.consensus_feed
  const inc: AlertItem | null = drawerId
    ? feed.find((a) => (a.incident_id || a.id) === drawerId || a.id === drawerId) || null
    : null

  const doTriage = async (target: AlertItem, label: string) => {
    setTriageBusy(true)
    try {
      await onTriage(target.incident_id || target.id, label)
      if (label === 'false_positive' || label === 'acknowledged') {
        setDrawerId(null)
        setJsonOpen(false)
      }
    } finally {
      setTriageBusy(false)
    }
  }

  const doMute = async (target: AlertItem) => {
    setTriageBusy(true)
    try {
      if (target.tls_ja4) {
        await onMutePattern('ja4', target.tls_ja4, target.threat_class)
      } else if (target.query_name) {
        await onMutePattern('domain', target.query_name, target.threat_class)
      } else if (target.src_ip) {
        await onMutePattern('cidr', target.src_ip, target.threat_class)
      }
      setDrawerId(null)
      setJsonOpen(false)
    } finally {
      setTriageBusy(false)
    }
  }

  // Keyboard shortcuts: j/k navigate incidents, a Ack, m Mute, e Escalate, f Follow Flow, Esc close drawer.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      if (
        target &&
        (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT' || target.isContentEditable)
      ) {
        return
      }
      if (e.metaKey || e.ctrlKey || e.altKey) return
      const key = e.key.toLowerCase()
      if (key === 'escape' && drawerId) {
        setDrawerId(null)
        setJsonOpen(false)
        return
      }
      if ((key === 'j' || key === 'k') && feed.length > 0) {
        e.preventDefault()
        const idx = drawerId ? feed.findIndex((a) => (a.incident_id || a.id) === drawerId || a.id === drawerId) : -1
        const nextIdx = key === 'j' ? Math.min(feed.length - 1, idx + 1) : Math.max(0, idx <= 0 ? 0 : idx - 1)
        const next = feed[nextIdx]
        if (next) {
          setDrawerId(next.incident_id || next.id)
          setJsonOpen(false)
        }
        return
      }
      if (!inc) return
      if (key === 'a') {
        e.preventDefault()
        void doTriage(inc, 'acknowledged')
      } else if (key === 'x') {
        e.preventDefault()
        void doTriage(inc, 'false_positive')
      } else if (key === 'e') {
        e.preventDefault()
        void doTriage(inc, 'escalated')
      } else if (key === 'm') {
        e.preventDefault()
        void doMute(inc)
      } else if (key === 'f') {
        e.preventDefault()
        onFollowFlow(inc.flow_key || inc.flow_id)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [drawerId, feed, inc])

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
  const rawChart = Array.from(bucketMap.values()).sort((a, b) => a.epoch - b.epoch)
  // Zero-fill quiet gaps > 10s so the line drops cleanly to 0 instead of holding flat across idle periods.
  const chartData: typeof rawChart = []
  for (let i = 0; i < rawChart.length; i += 1) {
    const cur = rawChart[i]
    if (i > 0) {
      const prev = rawChart[i - 1]
      if (prev.epoch > 0 && cur.epoch > 0 && cur.epoch - prev.epoch > 10) {
        chartData.push({
          label: shortTime(new Date((prev.epoch + 5) * 1000).toISOString()),
          epoch: prev.epoch + 5,
          rate: 0,
          critical: 0,
          high: 0,
          medium: 0,
          low: 0,
        })
        if (cur.epoch - prev.epoch > 20) {
          chartData.push({
            label: shortTime(new Date((cur.epoch - 5) * 1000).toISOString()),
            epoch: cur.epoch - 5,
            rate: 0,
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
          })
        }
      }
    }
    chartData.push(cur)
  }
  const maxAlertStack = Math.max(1, ...chartData.map((d) => d.critical + d.high + d.medium + d.low))

  const protocolMix = data.protocol_mix || []
  const alertsByClass = (
    data.alerts_by_class && data.alerts_by_class.length > 0
      ? data.alerts_by_class
      : data.threat_cards.map((c) => ({
          threat_class: c.threat_class,
          label: MITRE_SHORT[c.threat_class] || c.title,
          count: c.alerts,
        }))
  ).map((row) => ({
    ...row,
    shortLabel: MITRE_SHORT[row.threat_class] || row.label,
  }))
  const totalClassAlerts = alertsByClass.reduce((acc, r) => acc + r.count, 0)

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
      onCopy('Copy unavailable — use download')
    }
  }

  const activeCount = k.active_incidents ?? feed.filter((i) => i.triage_state === 'open').length
  const hasCritical = feed.some(
    (a) => (a.highest_severity || a.severity || '').toLowerCase() === 'critical'
  )
  const bannerColor = activeCount === 0 ? '#10b981' : hasCritical ? 'var(--crit)' : 'var(--high)'
  const bannerTitle =
    activeCount === 0
      ? 'Your Network Looks Safe Right Now'
      : hasCritical
      ? `Urgent Check Needed — ${activeCount} ${activeCount === 1 ? 'Thing' : 'Things'} to Check`
      : `Your Network Looks Mostly Safe — ${activeCount} ${activeCount === 1 ? 'Thing' : 'Things'} to Check`

  return (
    <div className="space-y-4">
      {/* Compact Hybrid Plain-English Status Strip */}
      <div
        className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 rounded-lg"
        style={{
          background: activeCount === 0 ? 'rgba(16,185,129,0.08)' : hasCritical ? 'rgba(239,68,68,0.09)' : 'rgba(245,158,11,0.08)',
          border: `1px solid ${activeCount === 0 ? 'rgba(16,185,129,0.35)' : hasCritical ? 'rgba(239,68,68,0.4)' : 'rgba(245,158,11,0.35)'}`,
        }}
      >
        <div className="flex items-center gap-2 text-[12.5px] font-medium">
          <span className="w-2 h-2 rounded-full shrink-0" style={{ background: bannerColor }} />
          <span>{bannerTitle}</span>
        </div>
        <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>
          Headers only · never reads messages, passwords, or private website contents
        </span>
      </div>

      {/* Borderless 4-KPI Stat Strip with thin vertical hairlines */}
      <div className="grid grid-cols-2 lg:grid-cols-4 py-1 min-w-0" style={{ borderBottom: '1px solid var(--border)' }}>
        <StatCell
          label="Throughput"
          value={`${k.throughput_eps.toLocaleString()} ev/s`}
          sub={`${k.mbps.toFixed(2)} Mbps represented`}
        />
        <StatCell
          label="Packets Seen"
          value={k.packets_seen.toLocaleString()}
          sub={`${k.parse_errors} errors · ${k.dropped_events} dropped`}
          divider
        />
        <StatCell
          label="Actionable Incidents"
          value={String(k.active_incidents ?? feed.filter((i) => i.triage_state === 'open').length)}
          sub={
            totalClassAlerts > 0 && totalClassAlerts !== (k.active_incidents ?? feed.length)
              ? `${totalClassAlerts} alerts grouped · ${k.policy_muted} muted`
              : `${k.multi_sensor_confirmed} multi-sensor · ${k.policy_muted} muted`
          }
          divider
          tone={(k.active_incidents ?? 0) > 0 ? 'var(--text)' : 'var(--text-2)'}
        />
        <StatCell
          label="p95 Latency"
          value={k.p95_latency_ms !== null ? `${k.p95_latency_ms.toFixed(3)} ms` : '—'}
          sub={`Bounded keys ${k.tracked_keys}/${k.max_keys}`}
          divider
        />
      </div>

      {/* Sleek 1-Line Clickable MITRE Strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 -mt-2">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          {alertsByClass.map((row) => {
            const hot = row.count > 0
            return (
              <button
                key={row.threat_class}
                onClick={() => onJumpClass(row.threat_class)}
                className="inline-flex items-center gap-1.5 text-[12px] cursor-pointer transition-opacity hover:opacity-100"
                style={{ color: hot ? 'var(--text)' : 'var(--text-3)', opacity: hot ? 1 : 0.8 }}
                title={`View ${row.threat_class} alerts`}
              >
                <span
                  className="w-1.5 h-1.5 rounded-full"
                  style={{ background: hot ? 'var(--high)' : 'var(--border-strong)' }}
                />
                <span>{row.shortLabel}</span>
                <span className="mono font-medium">{row.count}</span>
              </button>
            )
          })}
        </div>
        {(data.detection_profile || data.sensitivity_profile) && (
          <span
            className="mono text-[10px]"
            style={{ color: 'var(--text-3)' }}
            title="standard = synthetic fixtures; balanced_live = home Wi-Fi/hotspot; public_high_noise = busy shared campus/airport/govt Wi-Fi."
          >
            profile: {data.detection_profile || data.sensitivity_profile}
          </span>
        )}
      </div>

      {/* Row 1: Spacious Live Traffic + Alert Histogram (70%) | Top Actionable Incidents (30%) */}
      <div className="grid grid-cols-1 lg:grid-cols-[2.1fr_1fr] gap-5 min-w-0">
        <section className="dg-panel p-4 flex flex-col min-w-0" style={{ border: '1px solid var(--border)' }}>
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-[13px] font-medium">Traffic &amp; Alert Timeline</h2>
            <div className="flex items-center gap-3 text-[11px]" style={{ color: 'var(--text-3)' }}>
              <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-sm" style={{ background: 'var(--crit)' }} />Crit</span>
              <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-sm" style={{ background: 'var(--high)' }} />High</span>
              <span className="inline-flex items-center gap-1"><span className="w-2 h-2 rounded-sm" style={{ background: 'var(--med)' }} />Med</span>
              {onResetTimeline && (
                <button
                  onClick={() => void onResetTimeline()}
                  className="dg-btn px-2 py-0.5 text-[10px] mono cursor-pointer"
                  title="Clear current timeline buffer and start fresh"
                >
                  Clear
                </button>
              )}
            </div>
          </div>
          <div className="h-[244px] w-full">
            {chartData.length > 0 ? (
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={chartData} margin={{ top: 8, right: 8, bottom: 2, left: -12 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: 'var(--text-3)', fontSize: 10.5 }} axisLine={{ stroke: 'var(--border)' }} tickLine={false} minTickGap={34} />
                  <YAxis yAxisId="rate" domain={[0, 'auto']} tick={{ fill: 'var(--text-3)', fontSize: 10.5 }} axisLine={false} tickLine={false} />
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
                          className="mono text-[11px] px-2.5 py-1.5 rounded-md shadow-lg"
                          style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', color: 'var(--text)' }}
                        >
                          <div style={{ color: 'var(--text-3)' }}>{d.label} UTC</div>
                          <div><strong>{d.rate.toFixed(1)}</strong> pkt/s</div>
                          <div>{totalA > 0 ? `${totalA} alert${totalA === 1 ? '' : 's'} (${parts.join(', ')})` : '0 alerts'}</div>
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
                    strokeWidth={1.8}
                    fill="var(--chart-fill)"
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
        </section>

        <section className="dg-panel p-4 flex flex-col min-w-0" style={{ border: '1px solid var(--border)' }}>
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[13px] font-medium">Top Actionable Incidents</h2>
            <div className="flex items-center gap-2">
              <span className="mono text-[10.5px]" style={{ color: 'var(--text-3)' }}>{feed.length}</span>
              {feed.length > 0 && (
                <button
                  onClick={() => onJumpClass('')}
                  className="text-[10.5px] cursor-pointer hover:underline"
                  style={{ color: 'var(--text-2)' }}
                >
                  View all →
                </button>
              )}
            </div>
          </div>
          <div className="overflow-y-auto overflow-x-hidden max-h-[244px] flex-1 pr-1">
            <table className="w-full text-[11.5px] border-collapse table-fixed">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>
                  <th className="py-1.5 pr-1.5 font-medium w-[62px]">Last</th>
                  <th className="py-1.5 pr-1.5 font-medium">Incident</th>
                  <th className="py-1.5 pr-1.5 font-medium w-[58px]" title={SENSOR_TIP}>Sensors</th>
                  <th className="py-1.5 pr-1 font-medium text-right w-[52px]">Sev</th>
                </tr>
              </thead>
              <tbody>
                {feed.slice(0, 8).map((a) => {
                  const key = a.incident_id || a.id
                  const active = drawerId === key
                  const repCount = Number(a.repeat_count || a.alert_count || 1)
                  const sev = a.highest_severity || a.severity
                  return (
                    <tr
                      key={key}
                      onClick={() => {
                        setDrawerId(key)
                        setJsonOpen(false)
                      }}
                      className="cursor-pointer transition-colors"
                      style={{
                        borderTop: '1px solid var(--border)',
                        background: active ? 'var(--surface-2)' : 'transparent',
                        opacity: a.triage_state === 'muted' ? 0.55 : 1,
                      }}
                      title="Click to inspect, triage, or press j/k to navigate"
                    >
                      <td className="py-2 pr-2 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}>
                        {shortTime(a.last_seen || a.timestamp)}
                      </td>
                      <td className="py-2 pr-2 min-w-0">
                        <div className="mono whitespace-nowrap flex items-center gap-1">
                          <span>{a.short_class}</span>
                          {repCount > 1 && (
                            <span className="text-[10px]" style={{ color: 'var(--text-3)' }}>×{repCount}</span>
                          )}
                          <span className="text-[9.5px]" style={{ color: 'var(--text-3)' }}>{fmtDuration(a.duration_s)}</span>
                        </div>
                        {(a.why_it_fired || a.why_summary) && (
                          <div className="text-[10px] truncate max-w-[175px]" style={{ color: 'var(--text-3)' }} title={a.why_it_fired || a.why_summary}>
                            {a.why_it_fired || a.why_summary}
                          </div>
                        )}
                      </td>
                      <td className="py-2 pr-2 mono whitespace-nowrap text-[10.5px]" title={SENSOR_TIP} style={{ color: a.multi_sensor_confirmed ? 'var(--text)' : 'var(--text-3)' }}>
                        {a.sensor_badge}
                      </td>
                      <td className="py-2 pr-1 text-right whitespace-nowrap">
                        <span className="inline-flex items-center gap-1 mono text-[10px] uppercase">
                          <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(sev) }} />
                          {sev === 'critical' ? 'CRIT' : sev === 'medium' ? 'MED' : sev.toUpperCase()}
                        </span>
                      </td>
                    </tr>
                  )
                })}
                {feed.length === 0 && (
                  <tr>
                    <td colSpan={4} className="py-16 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>
                      Quiet link — 0 actionable incidents.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      </div>

      {/* Row 2: 2 Big Clean Analytical Graphs (Protocol Mix Donut + Alerts by Class Horizontal Bar) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 min-w-0">
        <section className="dg-panel p-4 min-w-0" style={{ border: '1px solid var(--border)' }}>
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[13px] font-medium">Protocol Mix</h2>
            <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>Click slice to filter Traffic</span>
          </div>
          {protocolMix.length > 0 ? (
            <div className="grid grid-cols-1 sm:grid-cols-[200px_1fr] items-center gap-4 h-[210px]">
              <div className="h-[195px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={protocolMix}
                      dataKey="count"
                      nameKey="protocol"
                      innerRadius={54}
                      outerRadius={80}
                      paddingAngle={2}
                      stroke="none"
                      isAnimationActive={false}
                      onClick={(entry: { protocol?: string }) => {
                        if (entry?.protocol) onJumpTrafficFilter(entry.protocol.toLowerCase())
                      }}
                      className="cursor-pointer"
                    >
                      {protocolMix.map((entry, idx) => (
                        <Cell key={entry.protocol} fill={PROTO_COLORS[idx % PROTO_COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        background: 'var(--surface)',
                        border: '1px solid var(--border-strong)',
                        borderRadius: 6,
                        fontSize: 11,
                        color: 'var(--text)',
                      }}
                      formatter={(val: unknown, name: unknown) => [Number(val).toLocaleString(), String(name)]}
                    />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <div className="space-y-1.5">
                {protocolMix.map((p, idx) => (
                  <button
                    key={p.protocol}
                    onClick={() => onJumpTrafficFilter(p.protocol.toLowerCase())}
                    className="w-full flex items-center justify-between gap-2 px-2 py-1 rounded text-[12px] cursor-pointer hover:opacity-90 transition-colors"
                    style={{ background: 'transparent' }}
                    title={`Filter Traffic by ${p.protocol}`}
                  >
                    <span className="inline-flex items-center gap-2">
                      <span className="w-2.5 h-2.5 rounded-sm" style={{ background: PROTO_COLORS[idx % PROTO_COLORS.length] }} />
                      <span className="mono">{p.protocol}</span>
                    </span>
                    <span className="mono text-[11.5px]" style={{ color: 'var(--text-2)' }}>
                      {p.pct.toFixed(1)}% <span style={{ color: 'var(--text-3)' }}>({p.count.toLocaleString()})</span>
                    </span>
                  </button>
                ))}
              </div>
            </div>
          ) : (
            <div className="h-[210px] flex items-center justify-center text-[12px]" style={{ color: 'var(--text-3)' }}>
              No packets observed yet.
            </div>
          )}
        </section>

        <section className="dg-panel p-4 min-w-0" style={{ border: '1px solid var(--border)' }}>
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-[13px] font-medium">Alerts by Class</h2>
            <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>Click bar to filter Alerts</span>
          </div>
          <div className="h-[210px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={alertsByClass}
                layout="vertical"
                margin={{ top: 6, right: 20, bottom: 4, left: 4 }}
              >
                <CartesianGrid stroke="var(--grid)" horizontal={false} />
                <XAxis type="number" allowDecimals={false} tick={{ fill: 'var(--text-3)', fontSize: 10.5 }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="shortLabel" width={48} tick={{ fill: 'var(--text-2)', fontSize: 11.5 }} axisLine={false} tickLine={false} />
                <Tooltip
                  contentStyle={{
                    background: 'var(--surface)',
                    border: '1px solid var(--border-strong)',
                    borderRadius: 6,
                    fontSize: 11,
                    color: 'var(--text)',
                  }}
                  formatter={(val: unknown) => [Number(val).toLocaleString(), 'Alerts']}
                />
                <Bar
                  dataKey="count"
                  radius={[0, 4, 4, 0]}
                  barSize={18}
                  isAnimationActive={false}
                  className="cursor-pointer"
                  onClick={(entry: { threat_class?: string }) => {
                    if (entry?.threat_class) onJumpClass(entry.threat_class)
                  }}
                >
                  {alertsByClass.map((row) => (
                    <Cell
                      key={row.threat_class}
                      fill={row.count > 0 ? 'var(--high)' : 'var(--border-strong)'}
                      fillOpacity={row.count > 0 ? 0.85 : 0.45}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
          {totalClassAlerts === 0 && (
            <div className="text-[11px] -mt-5 text-right" style={{ color: 'var(--text-3)' }}>
              All 6 classes quiet on current window.
            </div>
          )}
        </section>
      </div>

      {/* Slim Unified Transparency Strip (CAN See vs NEVER Sees) */}
      <div
        className="grid grid-cols-1 md:grid-cols-2 gap-3 px-3.5 py-2.5 rounded-lg text-[11.5px]"
        style={{ background: 'var(--surface)', border: '1px solid var(--border)' }}
      >
        <div>
          <span className="font-medium" style={{ color: '#10b981' }}>CAN see:</span>{' '}
          <span style={{ color: 'var(--text-2)' }}>
            Time · IP address · Speed &amp; size · DNS domain names · TLS/QUIC handshake fingerprints
          </span>
        </div>
        <div>
          <span className="font-medium" style={{ color: 'var(--text-2)' }}>NEVER sees:</span>{' '}
          <span style={{ color: 'var(--text-3)' }}>
            Passwords · Messages · Videos · Files · Decrypted HTTPS · Zero packets sent back
          </span>
        </div>
      </div>

      {/* Sleek Slide-Over Drawer: Opens ONLY when an incident row is clicked (or j/k pressed) */}
      {inc && (
        <div
          className="fixed inset-0 z-40 flex justify-end"
          style={{ background: 'rgba(0,0,0,0.45)' }}
          onClick={() => {
            setDrawerId(null)
            setJsonOpen(false)
          }}
        >
          <aside
            className="dg-drawer w-full max-w-md h-full overflow-y-auto p-5 flex flex-col gap-4"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Selected Incident Advisory Action"
          >
            <div className="flex items-start justify-between gap-3">
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-[14px] font-semibold">
                  <span className="w-2 h-2 rounded-full shrink-0" style={{ background: severityColor(inc.highest_severity || inc.severity) }} />
                  <span className="truncate">{HUMAN_CLASS[inc.threat_class] || inc.threat_class}</span>
                </div>
                <div className="mono text-[10.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>
                  {inc.threat_class}
                </div>
                <div className="mono text-[11.5px] mt-1 break-all" style={{ color: 'var(--text-2)' }}>
                  {fmtHostPort(inc.src_ip, inc.src_port)} → {fmtHostPort(inc.dst_ip, inc.dst_port)}
                </div>
              </div>
              <button
                onClick={() => {
                  setDrawerId(null)
                  setJsonOpen(false)
                }}
                className="dg-btn p-1.5 cursor-pointer shrink-0"
                aria-label="Close incident drawer"
              >
                <X size={14} />
              </button>
            </div>

            {(inc.why_it_fired || inc.why_summary) && (
              <div className="text-[12px] leading-relaxed px-3 py-2.5 rounded-lg space-y-1.5" style={{ background: 'var(--surface-2)', color: 'var(--text)' }}>
                <div><strong>Why:</strong> {inc.why_it_fired || inc.why_summary}</div>
                {inc.suggested_next_step && (
                  <div style={{ color: 'var(--text-2)' }}><strong>Next:</strong> {inc.suggested_next_step}</div>
                )}
              </div>
            )}

            <div className="flex flex-wrap gap-1.5 text-[10.5px] mono">
              {inc.risk_score != null && (
                <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text)' }} title="Composite risk = severity × multi-sensor agreement × intel hit × repeat escalation">
                  risk {inc.risk_score.toFixed(1)}
                </span>
              )}
              {inc.triggered_rule && (
                <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                  rule: {inc.triggered_rule}
                </span>
              )}
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                MITRE {inc.mitre_attack}
              </span>
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }} title={SENSOR_TIP}>
                {inc.sensor_badge}
              </span>
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                ×{inc.repeat_count || inc.alert_count || 1} ({fmtDuration(inc.duration_s)})
              </span>
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                state: {inc.triage_state || inc.triage_status}
              </span>
              {inc.tls_fingerprint && (
                <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }} title={String(inc.tls_fingerprint)}>
                  JA3 {String(inc.tls_fingerprint).slice(0, 12)}…
                </span>
              )}
              {inc.tls_ja4 && (
                <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }} title={String(inc.tls_ja4)}>
                  JA4 {String(inc.tls_ja4).slice(0, 14)}…
                </span>
              )}
              {inc.tls_ja3s && (
                <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }} title={String(inc.tls_ja3s)}>
                  JA3S {String(inc.tls_ja3s).slice(0, 12)}…
                </span>
              )}
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}>
                METADATA ONLY · NOT DECRYPTED
              </span>
            </div>

            <div className="space-y-2">
              <div className="text-[10.5px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Actions</div>
              <div className="grid grid-cols-2 gap-2">
                <button disabled={triageBusy} onClick={() => doTriage(inc, 'acknowledged')} className="dg-btn py-2 text-[12px] font-medium cursor-pointer">
                  Ack <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>(a)</span>
                </button>
                <button disabled={triageBusy} onClick={() => doTriage(inc, 'false_positive')} className="dg-btn py-2 text-[12px] font-medium cursor-pointer">
                  False Pos <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>(x)</span>
                </button>
                <button disabled={triageBusy} onClick={() => doTriage(inc, 'escalated')} className="dg-btn py-2 text-[12px] font-medium cursor-pointer">
                  Escalate <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>(e)</span>
                </button>
                <button disabled={triageBusy} onClick={() => doMute(inc)} className="dg-btn py-2 text-[12px] font-medium inline-flex items-center justify-center gap-1.5 cursor-pointer" title="Add audited, reversible allowlist rule">
                  <EyeOff size={12} /> Mute <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>(m)</span>
                </button>
              </div>
              <button
                onClick={() => onFollowFlow(inc.flow_key || inc.flow_id)}
                className="dg-btn-primary w-full py-2 text-[12px] inline-flex items-center justify-center gap-1.5 cursor-pointer"
              >
                <GitCommitHorizontal size={13} /> Follow Flow <span className="mono text-[10px] opacity-75">(f)</span>
              </button>
            </div>

            <div className="pt-3 space-y-2" style={{ borderTop: '1px solid var(--border)' }}>
              <div className="flex items-center justify-between text-[10.5px]" style={{ color: 'var(--text-3)' }}>
                <span className="uppercase tracking-wider">Offline Mitigation Pack</span>
                <span className="mono">advisory_only: true · executed: false</span>
              </div>
              <div className="grid grid-cols-2 gap-1.5">
                {(['nftables', 'iptables', 'suricata', 'winfw'] as const).map((fmt) => (
                  <div key={fmt} className="flex items-center gap-1">
                    <a
                      href={`/api/mitigation/pack/${fmt}`}
                      className="dg-btn flex-1 px-2 py-1.5 text-[11px] flex items-center justify-center gap-1 no-underline"
                    >
                      <Download size={11} />
                      {fmt === 'suricata' ? 'Suricata' : fmt === 'winfw' ? 'WinFW' : fmt}
                    </a>
                    <button
                      onClick={() => copyRule(fmt)}
                      className="dg-btn px-2 py-1.5 text-[11px] cursor-pointer"
                      title={`Copy ${fmt} advisory rule`}
                      aria-label={`Copy ${fmt} rule`}
                    >
                      <Copy size={11} />
                    </button>
                  </div>
                ))}
              </div>
            </div>

            <div className="pt-3" style={{ borderTop: '1px solid var(--border)' }}>
              <button
                onClick={() => setJsonOpen((o) => !o)}
                className="w-full flex items-center justify-between text-[11.5px] mono cursor-pointer"
                style={{ color: 'var(--text-2)' }}
              >
                <span className="inline-flex items-center gap-1.5"><Code2 size={12} /> Full Alert JSON</span>
                {jsonOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
              </button>
              {jsonOpen && (
                <div className="mt-2 space-y-2">
                  <pre
                    className="mono text-[10.5px] p-2.5 rounded overflow-auto max-h-60"
                    style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}
                  >
                    {JSON.stringify(buildFullAlertRecord(inc as unknown as Record<string, unknown>), null, 2)}
                  </pre>
                  <button
                    onClick={async () => {
                      try {
                        await navigator.clipboard.writeText(
                          JSON.stringify(buildFullAlertRecord(inc as unknown as Record<string, unknown>), null, 2)
                        )
                        onCopy('Copied full alert JSON')
                      } catch {
                        onCopy('Copy unavailable')
                      }
                    }}
                    className="dg-btn px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 cursor-pointer"
                  >
                    <Copy size={11} /> Copy JSON
                  </button>
                </div>
              )}
            </div>
          </aside>
        </div>
      )}
    </div>
  )
}

function StatCell({
  label,
  value,
  sub,
  divider = false,
  tone,
}: {
  label: string
  value: string
  sub: string
  divider?: boolean
  tone?: string
}) {
  return (
    <div
      className={`px-3 xl:px-4 py-1.5 min-w-0 ${divider ? 'lg:border-l' : ''}`}
      style={divider ? { borderColor: 'var(--border)' } : undefined}
    >
      <div className="text-[11px] font-medium" style={{ color: 'var(--text-3)' }}>{label}</div>
      <div className="text-[18px] xl:text-[21px] font-semibold mono leading-tight mt-0.5 whitespace-nowrap" style={tone ? { color: tone } : undefined}>
        {value}
      </div>
      <div className="text-[11px] mt-0.5 truncate" style={{ color: 'var(--text-3)' }}>{sub}</div>
    </div>
  )
}
