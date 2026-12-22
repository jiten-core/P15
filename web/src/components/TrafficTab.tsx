import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { Filter, GitCommitHorizontal, ListOrdered, Search, ShieldCheck, X } from 'lucide-react'
import { api, fmtHostPort, shortTime } from '../api'
import type { FlowStreamResponse, PacketRow, TrafficResponse } from '../types'

interface Props {
  initialFollowFlow?: string | null
  onClearFollowFlow?: () => void
}

const QUICK_CHIPS: { label: string; value: string }[] = [
  { label: 'All', value: '' },
  { label: 'Alerts', value: 'alerts' },
  { label: 'SYN', value: 'syn' },
  { label: 'DNS', value: 'dns' },
  { label: 'TLS/JA4', value: 'tls' },
  { label: 'QUIC', value: 'quic' },
  { label: 'Large Flows', value: 'large' },
  { label: 'RST/Failed', value: 'rst' },
]

function edgeColor(tag?: string): string {
  switch (tag) {
    case 'alert': return 'var(--crit)'
    case 'rare': return 'var(--med)'
    case 'tls':
    case 'quic': return '#3b82f6'
    default: return 'transparent'
  }
}

export function TrafficTab({ initialFollowFlow, onClearFollowFlow }: Props) {
  const [mode, setMode] = useState<'packets' | 'flows'>('packets')
  const [filterInput, setFilterInput] = useState('')
  const [applied, setApplied] = useState('')
  const [hintsOpen, setHintsOpen] = useState(false)
  const [convOpen, setConvOpen] = useState(false)
  const [data, setData] = useState<TrafficResponse | null>(null)
  const [selected, setSelected] = useState<PacketRow | null>(null)
  const [followResp, setFollowResp] = useState<FlowStreamResponse | null>(null)
  const followRef = useRef<HTMLDivElement | null>(null)

  const load = async (q: string, m: 'packets' | 'flows') => {
    const res = await api.traffic(q, m, 200)
    setData(res)
    setSelected(res.packets[0] || null)
  }

  useEffect(() => {
    load(applied, mode)
  }, [applied, mode])

  useEffect(() => {
    if (initialFollowFlow) {
      api.followFlow(initialFollowFlow).then((res) => setFollowResp(res))
    }
  }, [initialFollowFlow])

  useEffect(() => {
    if (followResp) {
      followRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    }
  }, [followResp])

  const openFollow = async (flowKey: string) => {
    const res = await api.followFlow(flowKey)
    setFollowResp(res)
  }

  const s = data?.summary || {}
  const hints = (data?.filter_hints || []).filter((h) =>
    !filterInput.trim() || h.toLowerCase().includes(filterInput.trim().toLowerCase())
  )
  const filterValid = data?.filter_valid !== false || applied === ''
  const hierarchy = data?.protocol_hierarchy || []
  const analytics = data?.analytics
  const protoColors = ['#60a5fa', '#a78bfa', '#34d399', '#fbbf24', '#94a3b8', '#f87171']
  const tooltipStyle = {
    background: 'var(--surface)',
    border: '1px solid var(--border-strong)',
    borderRadius: 6,
    fontSize: 10.5,
    color: 'var(--text)',
  }

  const applyChip = (expr: string) => {
    setFilterInput(expr)
    setApplied(expr)
    setHintsOpen(false)
  }

  return (
    <div className="space-y-2.5">
      {/* 4-Card Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <MiniKpi label="FORMAT" value={data?.format_label || 'PCAP / pcapng'} />
        <MiniKpi
          label="UNIQUE IPs"
          value={`${String(s.unique_sources ?? 0)} src · ${String(s.unique_destinations ?? 0)} dst`}
        />
        <MiniKpi
          label="PROTOCOLS"
          value={hierarchy.slice(0, 3).map((h) => `${h.protocol} ${h.pct}%`).join(' · ') || '—'}
        />
        <MiniKpi label="ENCRYPTED META" value="TLS 1.3 · JA3/JA4/JA3S" />
      </div>

      {/* Clickable Protocol Hierarchy Stacked Bar */}
      {hierarchy.length > 0 && (
        <div className="dg-card px-3.5 py-2 space-y-1.5">
          <div className="flex items-center justify-between text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>
            <span>Protocol Hierarchy (click to filter)</span>
            <span className="mono">{data?.total_events ?? 0} {mode === 'flows' ? 'flows' : 'packets'} · 0 payload bytes stored</span>
          </div>
          <div className="h-2.5 rounded overflow-hidden flex w-full" style={{ background: 'var(--surface-2)' }}>
            {hierarchy.map((h, i) => (
              <button
                key={h.protocol}
                onClick={() => applyChip(h.protocol.toLowerCase())}
                style={{ width: `${Math.max(2, h.pct)}%`, background: protoColors[i % protoColors.length] }}
                className="h-full cursor-pointer hover:opacity-80 transition-opacity"
                title={`Filter ${h.protocol}: ${h.count} (${h.pct}%)`}
              />
            ))}
          </div>
          <div className="flex flex-wrap gap-3 text-[10.5px] mono">
            {hierarchy.map((h, i) => (
              <button
                key={h.protocol}
                onClick={() => applyChip(h.protocol.toLowerCase())}
                className="inline-flex items-center gap-1 cursor-pointer"
                style={{ color: 'var(--text-2)' }}
              >
                <span className="w-2 h-2 rounded-sm" style={{ background: protoColors[i % protoColors.length] }} />
                {h.protocol} {h.pct}%
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Metadata-Only Trend Charts (TAD §8 Traffic & Captures) */}
      {analytics && (
        <div className="dg-card p-3 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[12.5px] font-semibold">Traffic Trends · Metadata Only</div>
              <div className="text-[10.5px]" style={{ color: 'var(--text-3)' }}>
                {analytics.span_seconds.toFixed(1)}s span · {analytics.bucket_seconds}s rate buckets · bounded local history · no payload values
              </div>
            </div>
            <span
              className="mono text-[9.5px] px-1.5 py-0.5 rounded"
              style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}
            >
              payload_decrypted: false
            </span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
            <TrendCard
              title="Event Rate Trend (ev/s)"
              subtitle={`${analytics.rate_trend.length} buckets`}
              hasData={analytics.rate_trend.length > 0}
              emptyText="No capture events yet."
            >
              <ResponsiveContainer width="100%" height={108}>
                <AreaChart data={analytics.rate_trend} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => shortTime(String(v))}
                    tick={{ fill: 'var(--text-3)', fontSize: 9 }}
                    minTickGap={28}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    labelFormatter={(v) => `${shortTime(String(v))} UTC`}
                    formatter={(value: any) => [Number(value).toLocaleString(), 'ev/s']}
                  />
                  <Area
                    type="monotone"
                    dataKey="events_per_second"
                    name="ev/s"
                    stroke="var(--chart-line)"
                    strokeWidth={1.6}
                    fill="var(--chart-fill)"
                    isAnimationActive={false}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard
              title="Directional Bytes"
              subtitle="out vs in · missing stays null"
              hasData={analytics.rate_trend.length > 0}
              emptyText="No byte metadata yet."
            >
              <ResponsiveContainer width="100%" height={108}>
                <BarChart data={analytics.rate_trend} margin={{ top: 6, right: 8, bottom: 0, left: -14 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => shortTime(String(v))}
                    tick={{ fill: 'var(--text-3)', fontSize: 9 }}
                    minTickGap={28}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <Tooltip
                    contentStyle={tooltipStyle}
                    labelFormatter={(v) => `${shortTime(String(v))} UTC`}
                    formatter={(value: any, name: any) => [
                      value == null ? 'not observed' : `${Number(value).toLocaleString()} B`,
                      name === 'bytes_out' ? 'bytes out' : 'bytes in',
                    ]}
                  />
                  <Bar dataKey="bytes_out" fill="var(--chart-line)" isAnimationActive={false} />
                  <Bar dataKey="bytes_in" fill="var(--text-3)" fillOpacity={0.55} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard
              title="DNS Query Length & Entropy"
              subtitle={
                analytics.dns_stats.events > 0
                  ? `${analytics.dns_stats.events} queries · max len ${analytics.dns_stats.max_query_length ?? '—'} · max ent ${analytics.dns_stats.max_query_entropy ?? '—'}`
                  : '0 queries'
              }
              hasData={analytics.dns_trend.length > 0}
              emptyText="No DNS query metadata in bounded history."
            >
              <ResponsiveContainer width="100%" height={108}>
                <LineChart data={analytics.dns_trend} margin={{ top: 6, right: 2, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => shortTime(String(v))}
                    tick={{ fill: 'var(--text-3)', fontSize: 9 }}
                    minTickGap={28}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis yAxisId="len" tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <YAxis yAxisId="ent" orientation="right" domain={[0, 8]} hide />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line
                    yAxisId="len"
                    type="monotone"
                    dataKey="query_length"
                    name="query length"
                    stroke="var(--chart-line)"
                    strokeWidth={1.5}
                    dot={{ r: 1.5 }}
                    isAnimationActive={false}
                  />
                  <Line
                    yAxisId="ent"
                    type="monotone"
                    dataKey="query_entropy"
                    name="char entropy"
                    stroke="var(--high)"
                    strokeWidth={1.5}
                    strokeDasharray="3 2"
                    dot={{ r: 1.5 }}
                    connectNulls
                    isAnimationActive={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard
              title="Scan Fan-Out"
              subtitle={`peak ${analytics.fanout_stats.max_unique_hosts} hosts · ${analytics.fanout_stats.max_unique_ports} ports`}
              hasData={analytics.fanout.length > 0}
              emptyText="No source fan-out metadata yet."
            >
              <ResponsiveContainer width="100%" height={108}>
                <LineChart data={analytics.fanout} margin={{ top: 6, right: 8, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => shortTime(String(v))}
                    tick={{ fill: 'var(--text-3)', fontSize: 9 }}
                    minTickGap={28}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line
                    type="monotone"
                    dataKey="unique_hosts"
                    name="unique hosts"
                    stroke="var(--chart-line)"
                    strokeWidth={1.5}
                    dot={false}
                    isAnimationActive={false}
                  />
                  <Line
                    type="monotone"
                    dataKey="unique_ports"
                    name="unique ports"
                    stroke="var(--high)"
                    strokeWidth={1.5}
                    strokeDasharray="3 2"
                    dot={false}
                    isAnimationActive={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard
              title="Beacon Interval Regularity"
              subtitle="pairwise mean gap (s) & CV · ≥3 events"
              hasData={analytics.beacon_intervals.length > 0}
              emptyText="Need repeated source→destination timings (≥3 events) for interval regularity."
            >
              <ResponsiveContainer width="100%" height={108}>
                <LineChart data={analytics.beacon_intervals} margin={{ top: 6, right: 2, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis
                    dataKey="timestamp"
                    tickFormatter={(v) => shortTime(String(v))}
                    tick={{ fill: 'var(--text-3)', fontSize: 9 }}
                    minTickGap={28}
                    axisLine={{ stroke: 'var(--border)' }}
                    tickLine={false}
                  />
                  <YAxis yAxisId="gap" tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <YAxis yAxisId="cv" orientation="right" domain={[0, 'auto']} hide />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line
                    yAxisId="gap"
                    type="monotone"
                    dataKey="interarrival_mean_s"
                    name="mean gap (s)"
                    stroke="var(--chart-line)"
                    strokeWidth={1.5}
                    dot={false}
                    isAnimationActive={false}
                  />
                  <Line
                    yAxisId="cv"
                    type="monotone"
                    dataKey="interarrival_cv"
                    name="interval CV"
                    stroke="var(--high)"
                    strokeWidth={1.5}
                    strokeDasharray="3 2"
                    dot={false}
                    isAnimationActive={false}
                  />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>
          </div>
        </div>
      )}

      {/* Display Filter Bar + Mode Toggle + Conversations Toggle */}
      <div className="dg-card p-3 space-y-2">
        <div className="flex flex-wrap items-center gap-2 relative">
          <div
            className="flex-1 min-w-[240px] flex items-center gap-2 px-2.5 py-1.5 rounded relative"
            style={{
              background: 'var(--surface-2)',
              border: `1px solid ${
                !filterValid ? 'var(--crit)' : applied ? 'var(--ok)' : 'var(--border-strong)'
              }`,
            }}
          >
            <Search size={13} style={{ color: 'var(--text-3)' }} />
            <input
              value={filterInput}
              onFocus={() => setHintsOpen(true)}
              onBlur={() => window.setTimeout(() => setHintsOpen(false), 160)}
              onChange={(e) => {
                setFilterInput(e.target.value)
                setHintsOpen(true)
              }}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  setApplied(filterInput)
                  setHintsOpen(false)
                } else if (e.key === 'Escape') {
                  setHintsOpen(false)
                }
              }}
              placeholder='dns.qry.name contains "x8f" || quic || tcp.dstport == 443'
              className="flex-1 bg-transparent mono text-[12px] outline-none"
              aria-label="Display filter"
            />
            {filterInput && (
              <button
                onMouseDown={(e) => {
                  e.preventDefault()
                  applyChip('')
                }}
                className="cursor-pointer"
                style={{ color: 'var(--text-3)' }}
                aria-label="Clear filter"
              >
                <X size={12} />
              </button>
            )}
            {hintsOpen && hints.length > 0 && (
              <div
                className="absolute left-0 right-0 top-full mt-1 rounded z-30 shadow-lg overflow-hidden"
                style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)' }}
              >
                {hints.slice(0, 7).map((h) => (
                  <button
                    key={h}
                    onMouseDown={(e) => {
                      e.preventDefault()
                      setFilterInput(h)
                      if (!h.endsWith(' ')) {
                        setApplied(h)
                        setHintsOpen(false)
                      }
                    }}
                    className="w-full text-left px-2.5 py-1.5 text-[11px] mono cursor-pointer hover:opacity-90"
                    style={{ borderBottom: '1px solid var(--border)', color: 'var(--text-2)' }}
                  >
                    {h}
                  </button>
                ))}
              </div>
            )}
          </div>

          <button onClick={() => { setApplied(filterInput); setHintsOpen(false) }} className="dg-btn-primary px-3 py-1.5 text-[11px] cursor-pointer">
            Apply
          </button>

          {/* Flows (5-tuple) ↔ Packets (raw) pill toggle */}
          <div className="inline-flex rounded p-0.5" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
            {(['flows', 'packets'] as const).map((m) => (
              <button
                key={m}
                onClick={() => setMode(m)}
                className="px-2.5 py-1 rounded text-[11px] mono cursor-pointer"
                style={{
                  background: mode === m ? 'var(--accent)' : 'transparent',
                  color: mode === m ? 'var(--accent-fg)' : 'var(--text-2)',
                }}
              >
                {m === 'flows' ? 'Flows (5-tuple)' : 'Packets (raw)'}
              </button>
            ))}
          </div>

          <button
            onClick={() => setConvOpen((o) => !o)}
            className={convOpen ? 'dg-btn-primary px-2.5 py-1.5 text-[11px] flex items-center gap-1 cursor-pointer' : 'dg-btn px-2.5 py-1.5 text-[11px] flex items-center gap-1 cursor-pointer'}
          >
            <ListOrdered size={12} /> Conversations
          </button>
        </div>

        {!filterValid && data?.filter_error && (
          <div className="mono text-[10.5px]" style={{ color: 'var(--crit)' }}>
            Filter syntax error: {data.filter_error}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap gap-1">
            {QUICK_CHIPS.map((c) => (
              <button
                key={c.label}
                onClick={() => applyChip(c.value)}
                className={applied === c.value ? 'dg-btn-primary px-2 py-0.5 text-[10.5px] mono cursor-pointer' : 'dg-btn px-2 py-0.5 text-[10.5px] mono cursor-pointer'}
              >
                {c.label}
              </button>
            ))}
          </div>
          <span className="mono text-[10.5px]" style={{ color: 'var(--text-3)' }}>
            Showing {data?.packets.length ?? 0} / {data?.matched_events ?? 0} matched
          </span>
        </div>
      </div>

      {/* Live Conversations Slide-Over Panel */}
      {convOpen && (
        <div className="dg-card p-3 space-y-2">
          <div className="flex items-center justify-between">
            <div className="text-[12.5px] font-semibold">Top Conversations (metadata only)</div>
            <button onClick={() => setConvOpen(false)} className="dg-btn p-1 cursor-pointer" aria-label="Close conversations">
              <X size={12} />
            </button>
          </div>
          <div className="overflow-x-auto max-h-44 overflow-y-auto">
            <table className="w-full text-[11px] mono border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1 pr-3">Flow Key</th>
                  <th className="py-1 pr-3">Pkts</th>
                  <th className="py-1 pr-3">Bytes Out/In</th>
                  <th className="py-1 pr-3">Alerts</th>
                  <th className="py-1 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {(data?.top_conversations || []).map((c) => (
                  <tr key={c.flow_key} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td className="py-1 pr-3 whitespace-nowrap">{c.flow_key}</td>
                    <td className="py-1 pr-3">{c.packets}</td>
                    <td className="py-1 pr-3">{Math.round(c.bytes_out).toLocaleString()} / {Math.round(c.bytes_in).toLocaleString()}</td>
                    <td className="py-1 pr-3" style={{ color: c.alerts > 0 ? 'var(--high)' : 'var(--text-3)' }}>{c.alerts}</td>
                    <td className="py-1 text-right">
                      <button onClick={() => openFollow(c.flow_key)} className="dg-btn px-2 py-0.5 text-[10px] cursor-pointer">
                        Follow
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Main Explorer Table + Single-Panel 3-Group Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.55fr_1fr] gap-2.5">
        <div className="dg-card p-3 overflow-x-auto max-h-[380px] overflow-y-auto">
          <table className="w-full text-[11.5px] border-collapse">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                <th className="py-1.5 pl-2 pr-2">Time</th>
                <th className="py-1.5 pr-2 text-right">Δt ms</th>
                <th className="py-1.5 pr-2">Proto</th>
                <th className="py-1.5 pr-2">Src:Port → Dst:Port</th>
                <th className="py-1.5 pr-2 text-right">Bytes</th>
                <th className="py-1.5 pr-2">Info (no payload)</th>
                <th className="py-1.5 text-right">Pivot</th>
              </tr>
            </thead>
            <tbody>
              {(data?.packets || []).map((p) => (
                <tr
                  key={`${p.flow_id}-${p.index}`}
                  onClick={() => setSelected(p)}
                  className="cursor-pointer"
                  style={{
                    borderBottom: '1px solid var(--border)',
                    borderLeft: `2px solid ${edgeColor(p.row_tag)}`,
                    background: selected?.index === p.index && selected?.flow_id === p.flow_id ? 'var(--surface-2)' : 'transparent',
                  }}
                >
                  <td className="py-1.5 pl-2 pr-2 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{shortTime(p.timestamp)}</td>
                  <td className="py-1.5 pr-2 mono text-right whitespace-nowrap" style={{ color: 'var(--text-3)' }}>
                    {Number(p.delta_t_ms || 0).toFixed(1)}
                  </td>
                  <td className="py-1.5 pr-2 mono whitespace-nowrap">{p.protocol}</td>
                  <td className="py-1.5 pr-2 mono truncate max-w-[240px]" title={`${fmtHostPort(p.src_ip, p.src_port)} → ${fmtHostPort(p.dst_ip, p.dst_port)}`}>
                    {fmtHostPort(p.src_ip, p.src_port)} → {fmtHostPort(p.dst_ip, p.dst_port)}
                  </td>
                  <td className="py-1.5 pr-2 mono text-right whitespace-nowrap">
                    {p.bytes_out ?? 0}/{p.bytes_in ?? '—'}
                  </td>
                  <td className="py-1.5 pr-2 mono truncate max-w-[190px]" style={{ color: 'var(--text-2)' }}>
                    <Tag label={(p.row_tag || 'plain').toUpperCase()} tag={p.row_tag} />{' '}
                    {p.info_summary || 'metadata'}
                  </td>
                  <td className="py-1.5 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <div className="inline-flex gap-0.5">
                      <button onClick={() => applyChip(`ip.src == ${p.src_ip}`)} className="dg-btn px-1 py-0.5 text-[9.5px] cursor-pointer" title="Filter Src">S</button>
                      <button onClick={() => applyChip(`ip.dst == ${p.dst_ip}`)} className="dg-btn px-1 py-0.5 text-[9.5px] cursor-pointer" title="Filter Dst">D</button>
                      {p.tls_ja4 && (
                        <button onClick={() => applyChip(`tls.ja4 contains ${p.tls_ja4}`)} className="dg-btn px-1 py-0.5 text-[9.5px] cursor-pointer" title="Filter JA4">J</button>
                      )}
                      <button onClick={() => openFollow(p.flow_key || p.flow_id)} className="dg-btn px-1 py-0.5 text-[9.5px] cursor-pointer" title="Follow Flow">
                        <GitCommitHorizontal size={10} />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
              {data && data.packets.length === 0 && (
                <tr><td colSpan={7} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>No rows match filter <code>{applied}</code>.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Single-panel 3-group Metadata Inspector */}
        <div className="dg-card p-3.5 flex flex-col gap-2">
          <div className="flex items-center justify-between">
            <div className="text-[13px] font-semibold">Metadata Inspector</div>
            <span className="inline-flex items-center gap-1 mono text-[9.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)' }}>
              <ShieldCheck size={11} /> NO PAYLOAD
            </span>
          </div>
          {selected ? (
            <>
              <div className="mono text-[10px] px-2 py-1 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--med)', color: 'var(--med)' }}>
                PAYLOAD DISCARDED AT INGEST · NOT DECRYPTED
              </div>

              <InspectorGroup
                title="Transport (L3 / L4)"
                entries={[
                  ['Src IP/Port', fmtHostPort(selected.src_ip, selected.src_port)],
                  ['Dst IP/Port', fmtHostPort(selected.dst_ip, selected.dst_port)],
                  ['Protocol', selected.protocol],
                  ['TCP Flags', selected.tcp_flags || '—'],
                  ['Packets', String(selected.packets ?? 1)],
                  ['Δt / Dur', `${Number(selected.delta_t_ms || 0).toFixed(1)} ms / ${selected.duration_ms ?? 0} ms`],
                ]}
              />

              <InspectorGroup
                title="TLS / QUIC Metadata"
                entries={[
                  ['Version', selected.tls_version || '—'],
                  ['SNI', selected.tls_sni || '—'],
                  ['JA3', selected.tls_fingerprint || '—'],
                  ['JA4', selected.tls_ja4 || '—'],
                  ['JA3S', selected.tls_ja3s || '—'],
                ]}
              />

              <InspectorGroup
                title="DNS / Evidence"
                entries={[
                  ['Query Name', selected.query_name || '—'],
                  ['Record Type', selected.record_type || '—'],
                  ['Alerts Linked', String(selected.alerts || 0)],
                  ['Flow Key', selected.flow_key || selected.flow_id],
                ]}
              />

              <div className="pt-1">
                <div className="flex items-center justify-between mb-1">
                  <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Packet-Size &amp; Timing Shape</span>
                  <button
                    onClick={() => openFollow(selected.flow_key || selected.flow_id)}
                    className="dg-btn px-2 py-0.5 text-[10px] mono inline-flex items-center gap-1 cursor-pointer"
                  >
                    <Filter size={9} /> Follow Flow
                  </button>
                </div>
                <div className="flex items-end gap-[2px] h-8 px-1 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
                  {(selected.packet_sizes && selected.packet_sizes.length > 0
                    ? selected.packet_sizes
                    : (data?.packets || []).slice(0, 24).map((p) => Number(p.bytes_out || 0) + Number(p.bytes_in || 0))
                  ).map((sz, i) => {
                    const hPct = Math.min(100, Math.max(12, Math.log1p(Math.max(0, sz)) * 9))
                    return <div key={i} className="flex-1 rounded-t" style={{ height: `${hPct}%`, background: selected.alerts > 0 ? 'var(--high)' : 'var(--chart-line)', opacity: 0.78 }} />
                  })}
                </div>
              </div>
            </>
          ) : (
            <div className="text-[12px] py-10 text-center" style={{ color: 'var(--text-3)' }}>Select a row to inspect metadata.</div>
          )}
        </div>
      </div>

      {/* Follow Flow Metadata Stream Panel */}
      {followResp && (
        <div ref={followRef} className="dg-card p-3.5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-[13px] font-semibold mono">Follow Flow: {followResp.flow_key}</div>
              <div className="text-[11px] mono" style={{ color: 'var(--text-3)' }}>
                {followResp.packet_count} events · Out {followResp.total_bytes_out.toLocaleString()} B · In {followResp.total_bytes_in.toLocaleString()} B · 0 payload bytes stored
              </div>
              {followResp.packet_count === 0 && (
                <div className="text-[11px] mt-0.5" style={{ color: 'var(--text-3)' }}>
                  No packets for this flow remain in the bounded live capture history.
                </div>
              )}
            </div>
            <button
              onClick={() => {
                setFollowResp(null)
                onClearFollowFlow?.()
              }}
              className="dg-btn px-2 py-1 text-[11px] inline-flex items-center gap-1 cursor-pointer"
            >
              <X size={12} /> Close
            </button>
          </div>
          <div className="flex items-end gap-[2px] h-9 px-2 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
            {followResp.packet_sizes.map((sz, i) => (
              <div
                key={i}
                className="flex-1 rounded-t"
                style={{ height: `${Math.min(100, Math.max(10, Math.log1p(Math.max(0, sz)) * 9))}%`, background: 'var(--chart-line)', opacity: 0.8 }}
                title={`#${i + 1}: ${sz} B`}
              />
            ))}
          </div>
          <div className="overflow-x-auto max-h-48 overflow-y-auto">
            <table className="w-full text-[11px] mono border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1 pr-2">#</th>
                  <th className="py-1 pr-2">Time</th>
                  <th className="py-1 pr-2 text-right">Δt ms</th>
                  <th className="py-1 pr-2">Direction</th>
                  <th className="py-1 pr-2">Flags</th>
                  <th className="py-1 pr-2 text-right">Bytes</th>
                  <th className="py-1">Metadata</th>
                </tr>
              </thead>
              <tbody>
                {followResp.stream.map((st) => (
                  <tr key={st.seq} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td className="py-1 pr-2" style={{ color: 'var(--text-3)' }}>{st.seq}</td>
                    <td className="py-1 pr-2">{shortTime(st.timestamp)}</td>
                    <td className="py-1 pr-2 text-right" style={{ color: 'var(--text-3)' }}>{st.delta_t_ms.toFixed(1)}</td>
                    <td className="py-1 pr-2">{fmtHostPort(st.src_ip, st.src_port)} → {fmtHostPort(st.dst_ip, st.dst_port)}</td>
                    <td className="py-1 pr-2">{st.tcp_flags || '—'}</td>
                    <td className="py-1 pr-2 text-right">{st.bytes_out ?? 0}/{st.bytes_in ?? '—'}</td>
                    <td className="py-1 truncate max-w-[200px]" style={{ color: 'var(--text-2)' }}>{st.info_summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  )
}

function TrendCard({
  title,
  subtitle,
  hasData,
  emptyText,
  children,
}: {
  title: string
  subtitle: string
  hasData: boolean
  emptyText: string
  children: ReactNode
}) {
  return (
    <div className="rounded p-2" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
      <div className="flex items-baseline justify-between gap-2 mb-1">
        <div className="text-[11px] font-medium whitespace-nowrap">{title}</div>
        <div className="mono text-[9px] truncate" style={{ color: 'var(--text-3)' }} title={subtitle}>{subtitle}</div>
      </div>
      {hasData ? (
        children
      ) : (
        <div className="h-[108px] flex items-center justify-center text-center px-3 text-[10.5px]" style={{ color: 'var(--text-3)' }}>
          {emptyText}
        </div>
      )}
    </div>
  )
}

function InspectorGroup({ title, entries }: { title: string; entries: [string, string][] }) {
  return (
    <div className="space-y-1">
      <div className="text-[10px] uppercase tracking-wider font-medium" style={{ color: 'var(--text-3)' }}>{title}</div>
      <div className="rounded overflow-hidden" style={{ border: '1px solid var(--border)', background: 'var(--surface-2)' }}>
        {entries.map(([k, v]) => (
          <div key={k} className="flex items-center justify-between gap-2 px-2 py-1 text-[11px]" style={{ borderBottom: '1px solid var(--border)' }}>
            <span style={{ color: 'var(--text-3)' }}>{k}</span>
            <span className="mono truncate max-w-[65%]" title={v}>{v}</span>
          </div>
        ))}
      </div>
    </div>
  )
}

function MiniKpi({ label, value }: { label: string; value: string }) {
  return (
    <div className="dg-card px-3.5 py-2.5">
      <div className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</div>
      <div className="text-[14px] font-semibold mono mt-0.5 truncate">{value}</div>
    </div>
  )
}

function Tag({ label, tag }: { label: string; tag?: string }) {
  const color =
    tag === 'alert' ? 'var(--crit)' :
    tag === 'rare' ? 'var(--med)' :
    tag === 'tls' || tag === 'quic' ? '#60a5fa' :
    'var(--text-3)'
  return (
    <span
      className="mono text-[9px] px-1 py-0 rounded"
      style={{ border: `1px solid ${color}`, color, background: 'var(--surface-2)' }}
    >
      {label}
    </span>
  )
}
