import { useEffect, useState, type ReactNode } from 'react'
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
import { BarChart3, ChevronDown, ChevronRight, GitCommitHorizontal, ListOrdered, Search, ShieldCheck, X } from 'lucide-react'
import { api, fmtHostPort, shortTime } from '../api'
import type { FlowStreamResponse, PacketRow, TrafficResponse } from '../types'

interface Props {
  initialFollowFlow?: string | null
  onClearFollowFlow?: () => void
  initialFilter?: string
  onFilterChange?: (expr: string) => void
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

export function TrafficTab({ initialFollowFlow, onClearFollowFlow, initialFilter = '', onFilterChange }: Props) {
  const [mode, setMode] = useState<'packets' | 'flows'>('packets')
  const [filterInput, setFilterInput] = useState(initialFilter)
  const [applied, setApplied] = useState(initialFilter)
  const [hintsOpen, setHintsOpen] = useState(false)
  const [trendsOpen, setTrendsOpen] = useState(false)
  const [convOpen, setConvOpen] = useState(false)
  const [data, setData] = useState<TrafficResponse | null>(null)
  const [selected, setSelected] = useState<PacketRow | null>(null)
  const [followResp, setFollowResp] = useState<FlowStreamResponse | null>(null)

  useEffect(() => {
    setFilterInput(initialFilter)
    setApplied(initialFilter)
  }, [initialFilter])

  const load = async (q: string, m: 'packets' | 'flows') => {
    const res = await api.traffic(q, m, 200)
    setData(res)
  }

  useEffect(() => {
    void load(applied, mode)
  }, [applied, mode])

  useEffect(() => {
    if (initialFollowFlow) {
      api.followFlow(initialFollowFlow).then((res) => setFollowResp(res))
    }
  }, [initialFollowFlow])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        if (followResp) {
          setFollowResp(null)
          onClearFollowFlow?.()
        } else if (selected) {
          setSelected(null)
        } else if (convOpen) {
          setConvOpen(false)
        }
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [followResp, selected, convOpen, onClearFollowFlow])

  const openFollow = async (flowKey: string) => {
    const res = await api.followFlow(flowKey)
    setFollowResp(res)
  }

  const commitFilter = (expr: string) => {
    setFilterInput(expr)
    setApplied(expr)
    setHintsOpen(false)
    onFilterChange?.(expr)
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

  return (
    <div className="space-y-3.5">
      {/* Compact Borderless Summary Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3 py-1" style={{ borderBottom: '1px solid var(--border)' }}>
        <div className="flex flex-wrap items-center gap-x-6 gap-y-1 text-[12px]">
          <span>
            <span style={{ color: 'var(--text-3)' }}>Format </span>
            <strong className="mono">{data?.format_label || 'PCAP / pcapng'}</strong>
          </span>
          <span>
            <span style={{ color: 'var(--text-3)' }}>Unique IPs </span>
            <strong className="mono">{String(s.unique_sources ?? 0)} src · {String(s.unique_destinations ?? 0)} dst</strong>
          </span>
          <span title="JA3/JA4/JA3S are unencrypted TLS/QUIC handshake fingerprints; dcid = QUIC Destination Connection ID.">
            <span style={{ color: 'var(--text-3)' }}>Meta </span>
            <strong className="mono">TLS/QUIC · JA3/JA4/JA3S</strong>
          </span>
          <span className="mono text-[11px]" style={{ color: 'var(--text-3)' }}>
            {data?.total_events ?? 0} {mode === 'flows' ? 'flows' : 'packets'} · 0 payload bytes
          </span>
        </div>
        <button
          onClick={() => setTrendsOpen((o) => !o)}
          className={trendsOpen ? 'dg-btn-primary px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 cursor-pointer'}
        >
          <BarChart3 size={12} /> Trend Charts {trendsOpen ? <ChevronDown size={11} /> : <ChevronRight size={11} />}
        </button>
      </div>

      {/* Clickable Protocol Hierarchy Stacked Bar */}
      {hierarchy.length > 0 && (
        <div className="space-y-1.5">
          <div className="h-2 rounded-full overflow-hidden flex w-full" style={{ background: 'var(--surface-2)' }}>
            {hierarchy.map((h, i) => (
              <button
                key={h.protocol}
                onClick={() => commitFilter(h.protocol.toLowerCase())}
                style={{ width: `${Math.max(2, h.pct)}%`, background: protoColors[i % protoColors.length] }}
                className="h-full cursor-pointer hover:opacity-80 transition-opacity"
                title={`Filter ${h.protocol}: ${h.count} (${h.pct}%)`}
              />
            ))}
          </div>
          <div className="flex flex-wrap gap-3 text-[11px] mono">
            {hierarchy.map((h, i) => (
              <button
                key={h.protocol}
                onClick={() => commitFilter(h.protocol.toLowerCase())}
                className="inline-flex items-center gap-1.5 cursor-pointer hover:opacity-80"
                style={{ color: 'var(--text-2)' }}
              >
                <span className="w-2 h-2 rounded-sm" style={{ background: protoColors[i % protoColors.length] }} />
                {h.protocol} {h.pct}%
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Collapsible 5 Trend Charts */}
      {trendsOpen && analytics && (
        <div className="dg-panel p-3.5 space-y-2.5" style={{ border: '1px solid var(--border)' }}>
          <div className="flex items-center justify-between text-[11px]" style={{ color: 'var(--text-3)' }}>
            <span>Metadata trends · {analytics.span_seconds.toFixed(1)}s span · {analytics.bucket_seconds}s buckets</span>
            <span className="mono">payload_decrypted: false</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-2.5">
            <TrendCard title="Event Rate (ev/s)" subtitle={`${analytics.rate_trend.length} buckets`} hasData={analytics.rate_trend.length > 0} emptyText="No events yet.">
              <ResponsiveContainer width="100%" height={116}>
                <AreaChart data={analytics.rate_trend} margin={{ top: 6, right: 8, bottom: 0, left: -18 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => shortTime(String(v))} tick={{ fill: 'var(--text-3)', fontSize: 9 }} minTickGap={28} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} formatter={(value: unknown) => [Number(value).toLocaleString(), 'ev/s']} />
                  <Area type="monotone" dataKey="events_per_second" stroke="var(--chart-line)" strokeWidth={1.6} fill="var(--chart-fill)" isAnimationActive={false} />
                </AreaChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard title="Directional Bytes" subtitle="out vs in" hasData={analytics.rate_trend.length > 0} emptyText="No byte metadata yet.">
              <ResponsiveContainer width="100%" height={116}>
                <BarChart data={analytics.rate_trend} margin={{ top: 6, right: 8, bottom: 0, left: -14 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => shortTime(String(v))} tick={{ fill: 'var(--text-3)', fontSize: 9 }} minTickGap={28} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Bar dataKey="bytes_out" fill="var(--chart-line)" isAnimationActive={false} />
                  <Bar dataKey="bytes_in" fill="var(--text-3)" fillOpacity={0.55} isAnimationActive={false} />
                </BarChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard title="DNS Length & Entropy" subtitle={analytics.dns_stats.events > 0 ? `${analytics.dns_stats.events} queries` : '0 queries'} hasData={analytics.dns_trend.length > 0} emptyText="No DNS query metadata.">
              <ResponsiveContainer width="100%" height={116}>
                <LineChart data={analytics.dns_trend} margin={{ top: 6, right: 2, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => shortTime(String(v))} tick={{ fill: 'var(--text-3)', fontSize: 9 }} minTickGap={28} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis yAxisId="len" tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <YAxis yAxisId="ent" orientation="right" domain={[0, 8]} hide />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line yAxisId="len" type="monotone" dataKey="query_length" name="length" stroke="var(--chart-line)" strokeWidth={1.5} dot={{ r: 1.5 }} isAnimationActive={false} />
                  <Line yAxisId="ent" type="monotone" dataKey="query_entropy" name="entropy" stroke="var(--high)" strokeWidth={1.5} strokeDasharray="3 2" dot={{ r: 1.5 }} connectNulls isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard title="Scan Fan-Out" subtitle={`peak ${analytics.fanout_stats.max_unique_hosts}h · ${analytics.fanout_stats.max_unique_ports}p`} hasData={analytics.fanout.length > 0} emptyText="No fan-out metadata.">
              <ResponsiveContainer width="100%" height={116}>
                <LineChart data={analytics.fanout} margin={{ top: 6, right: 8, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => shortTime(String(v))} tick={{ fill: 'var(--text-3)', fontSize: 9 }} minTickGap={28} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} allowDecimals={false} />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line type="monotone" dataKey="unique_hosts" name="hosts" stroke="var(--chart-line)" strokeWidth={1.5} dot={false} isAnimationActive={false} />
                  <Line type="monotone" dataKey="unique_ports" name="ports" stroke="var(--high)" strokeWidth={1.5} strokeDasharray="3 2" dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>

            <TrendCard
              title="Beacon Interval CV"
              subtitle="CV = std/mean gap (low = periodic)"
              hasData={analytics.beacon_intervals.length > 0}
              emptyText="Need ≥3 repeated pair timings."
            >
              <ResponsiveContainer width="100%" height={116}>
                <LineChart data={analytics.beacon_intervals} margin={{ top: 6, right: 2, bottom: 0, left: -20 }}>
                  <CartesianGrid stroke="var(--grid)" vertical={false} />
                  <XAxis dataKey="timestamp" tickFormatter={(v) => shortTime(String(v))} tick={{ fill: 'var(--text-3)', fontSize: 9 }} minTickGap={28} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                  <YAxis yAxisId="gap" tick={{ fill: 'var(--text-3)', fontSize: 9 }} axisLine={false} tickLine={false} />
                  <YAxis yAxisId="cv" orientation="right" domain={[0, 'auto']} hide />
                  <Tooltip contentStyle={tooltipStyle} labelFormatter={(v) => `${shortTime(String(v))} UTC`} />
                  <Line yAxisId="gap" type="monotone" dataKey="interarrival_mean_s" name="mean gap (s)" stroke="var(--chart-line)" strokeWidth={1.5} dot={false} isAnimationActive={false} />
                  <Line yAxisId="cv" type="monotone" dataKey="interarrival_cv" name="interval CV" stroke="var(--high)" strokeWidth={1.5} strokeDasharray="3 2" dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </TrendCard>
          </div>
        </div>
      )}

      {/* Sticky Display Filter Bar + Mode Toggle + Conversations Drawer Trigger */}
      <div className="sticky top-12 z-20 py-2.5 space-y-2" style={{ background: 'var(--bg)', borderBottom: '1px solid var(--border)' }}>
        <div className="flex flex-wrap items-center gap-2 relative">
          <div
            className="flex-1 min-w-[240px] flex items-center gap-2 px-2.5 py-1.5 rounded-md relative"
            style={{
              background: 'var(--surface-2)',
              border: `1px solid ${!filterValid ? 'var(--crit)' : applied ? 'var(--ok)' : 'var(--border)'}`,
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
                if (e.key === 'Enter') commitFilter(filterInput)
                else if (e.key === 'Escape') setHintsOpen(false)
              }}
              placeholder='dns.qry.name contains "x8f" || quic || tcp.dstport == 443'
              className="flex-1 bg-transparent mono text-[12px] outline-none"
              aria-label="Display filter"
            />
            {filterInput && (
              <button
                onMouseDown={(e) => {
                  e.preventDefault()
                  commitFilter('')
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
                className="absolute left-0 right-0 top-full mt-1 rounded-md z-30 shadow-lg overflow-hidden"
                style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)' }}
              >
                {hints.slice(0, 7).map((h) => (
                  <button
                    key={h}
                    onMouseDown={(e) => {
                      e.preventDefault()
                      if (!h.endsWith(' ')) commitFilter(h)
                      else setFilterInput(h)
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

          <button onClick={() => commitFilter(filterInput)} className="dg-btn-primary px-3 py-1.5 text-[11px] cursor-pointer">
            Apply
          </button>

          <div className="inline-flex rounded-md p-0.5" style={{ background: 'var(--surface-2)' }}>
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
                {m === 'flows' ? 'Flows' : 'Packets'}
              </button>
            ))}
          </div>

          <button
            onClick={() => setConvOpen(true)}
            className="dg-btn px-2.5 py-1.5 text-[11px] flex items-center gap-1 cursor-pointer"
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
                onClick={() => commitFilter(c.value)}
                className={applied === c.value ? 'dg-btn-primary px-2 py-0.5 text-[10.5px] mono cursor-pointer' : 'dg-btn px-2 py-0.5 text-[10.5px] mono cursor-pointer'}
              >
                {c.label}
              </button>
            ))}
          </div>
          <span className="mono text-[10.5px]" style={{ color: 'var(--text-3)' }}>
            Showing {data?.packets.length ?? 0} / {data?.matched_events ?? 0} matched · click row for inspector
          </span>
        </div>
      </div>

      {/* Full-Width Explorer Table with sticky headers */}
      <div className="dg-panel overflow-x-auto max-h-[540px] overflow-y-auto" style={{ border: '1px solid var(--border)' }}>
        <table className="w-full text-[12px] border-collapse">
          <thead className="sticky top-0 z-10" style={{ background: 'var(--surface)' }}>
            <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
              <th className="py-2 pl-3 pr-2 font-medium">Time</th>
              <th className="py-2 pr-2 text-right font-medium" title="Inter-arrival delta in milliseconds from previous row">Δt ms</th>
              <th className="py-2 pr-2 font-medium">Proto</th>
              <th className="py-2 pr-2 font-medium">Src:Port → Dst:Port</th>
              <th className="py-2 pr-2 text-right font-medium">Bytes</th>
              <th className="py-2 pr-2 font-medium">Info (metadata only)</th>
              <th className="py-2 pr-3 text-right font-medium">Pivot</th>
            </tr>
          </thead>
          <tbody>
            {(data?.packets || []).map((p) => {
              const active = selected?.index === p.index && selected?.flow_id === p.flow_id
              return (
                <tr
                  key={`${p.flow_id}-${p.index}`}
                  onClick={() => setSelected(p)}
                  className="cursor-pointer transition-colors"
                  style={{
                    borderBottom: '1px solid var(--border)',
                    borderLeft: `2px solid ${edgeColor(p.row_tag)}`,
                    background: active ? 'var(--surface-2)' : 'transparent',
                  }}
                >
                  <td className="py-1.5 pl-3 pr-2 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}>{shortTime(p.timestamp)}</td>
                  <td className="py-1.5 pr-2 mono text-right whitespace-nowrap" style={{ color: 'var(--text-3)' }}>
                    {Number(p.delta_t_ms || 0).toFixed(1)}
                  </td>
                  <td className="py-1.5 pr-2 mono whitespace-nowrap">{p.protocol}</td>
                  <td className="py-1.5 pr-2 mono truncate max-w-[220px]" title={`${fmtHostPort(p.src_ip, p.src_port)} → ${fmtHostPort(p.dst_ip, p.dst_port)}`}>
                    {fmtHostPort(p.src_ip, p.src_port)} → {fmtHostPort(p.dst_ip, p.dst_port)}
                  </td>
                  <td className="py-1.5 pr-2 mono text-right whitespace-nowrap">
                    {p.bytes_out ?? 0}/{p.bytes_in ?? '—'}
                  </td>
                  <td className="py-1.5 pr-2 mono truncate max-w-[200px]" style={{ color: 'var(--text-2)' }}>
                    <Tag label={(p.row_tag || 'plain').toUpperCase()} tag={p.row_tag} />{' '}
                    {p.info_summary || 'metadata'}
                  </td>
                  <td className="py-1.5 pr-3 text-right whitespace-nowrap" onClick={(e) => e.stopPropagation()}>
                    <div className="inline-flex gap-0.5">
                      <button onClick={() => commitFilter(`ip.src == ${p.src_ip}`)} className="dg-btn px-1.5 py-0.5 text-[9.5px] cursor-pointer" title="Filter Src IP">S</button>
                      <button onClick={() => commitFilter(`ip.src != ${p.src_ip}`)} className="dg-btn px-1.5 py-0.5 text-[9.5px] cursor-pointer" title="Exclude Src IP (!=)">−</button>
                      <button onClick={() => commitFilter(`ip.dst == ${p.dst_ip}`)} className="dg-btn px-1.5 py-0.5 text-[9.5px] cursor-pointer" title="Filter Dst IP">D</button>
                      {p.tls_ja4 && (
                        <button onClick={() => commitFilter(`tls.ja4 contains ${p.tls_ja4}`)} className="dg-btn px-1.5 py-0.5 text-[9.5px] cursor-pointer" title="Filter JA4 fingerprint">J</button>
                      )}
                      <button onClick={() => openFollow(p.flow_key || p.flow_id)} className="dg-btn px-1.5 py-0.5 text-[9.5px] cursor-pointer" title="Follow Flow">
                        <GitCommitHorizontal size={10} />
                      </button>
                    </div>
                  </td>
                </tr>
              )
            })}
            {data && data.packets.length === 0 && (
              <tr>
                <td colSpan={7} className="py-12 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>
                  No rows match filter <code>{applied}</code>.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Slide-Over Packet Metadata Inspector Drawer (hidden until row click) */}
      {selected && (
        <div className="fixed inset-0 z-40 flex justify-end" style={{ background: 'rgba(0,0,0,0.4)' }} onClick={() => setSelected(null)}>
          <aside className="dg-drawer w-full max-w-md h-full overflow-y-auto p-5 space-y-4" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Metadata Inspector">
            <div className="flex items-center justify-between">
              <div className="text-[14px] font-semibold">Metadata Inspector</div>
              <div className="flex items-center gap-2">
                <span className="inline-flex items-center gap-1 mono text-[9.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                  <ShieldCheck size={11} /> NO PAYLOAD
                </span>
                <button onClick={() => setSelected(null)} className="dg-btn p-1 cursor-pointer" aria-label="Close inspector"><X size={14} /></button>
              </div>
            </div>
            <div className="mono text-[10.5px] px-2.5 py-1.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--med)' }}>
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
            <div className="space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Packet-Size &amp; Timing Shape</span>
                <button
                  onClick={() => openFollow(selected.flow_key || selected.flow_id)}
                  className="dg-btn-primary px-2.5 py-1 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                >
                  <GitCommitHorizontal size={11} /> Follow Flow
                </button>
              </div>
              <div className="flex items-end gap-1 h-11 px-2 py-1 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
                {selected.packet_sizes && selected.packet_sizes.length > 0 ? (
                  selected.packet_sizes.map((sz, i) => {
                    const hPct = Math.min(100, Math.max(12, Math.log1p(Math.max(0, sz)) * 9))
                    return (
                      <div
                        key={i}
                        className="flex-1 max-w-[8px] rounded-t"
                        style={{ height: `${hPct}%`, background: selected.alerts > 0 ? 'var(--high)' : 'var(--text-2)', opacity: 0.78 }}
                        title={`#${i + 1}: ${sz} B`}
                      />
                    )
                  })
                ) : (
                  <span className="mono text-[10px] self-center" style={{ color: 'var(--text-3)' }}>
                    No per-packet size sequence recorded for this row.
                  </span>
                )}
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Slide-Over Conversations Drawer */}
      {convOpen && (
        <div className="fixed inset-0 z-40 flex justify-end" style={{ background: 'rgba(0,0,0,0.4)' }} onClick={() => setConvOpen(false)}>
          <aside className="dg-drawer w-full max-w-lg h-full overflow-y-auto p-5 space-y-3" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Top Conversations">
            <div className="flex items-center justify-between">
              <div className="text-[14px] font-semibold">Top Conversations (metadata only)</div>
              <button onClick={() => setConvOpen(false)} className="dg-btn p-1 cursor-pointer" aria-label="Close conversations"><X size={14} /></button>
            </div>
            <table className="w-full text-[11px] mono border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1.5 pr-2">Flow Key</th>
                  <th className="py-1.5 pr-2">Pkts</th>
                  <th className="py-1.5 pr-2">Out/In</th>
                  <th className="py-1.5 pr-2">Alerts</th>
                  <th className="py-1.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {(data?.top_conversations || []).map((c) => (
                  <tr key={c.flow_key} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td className="py-1.5 pr-2 truncate max-w-[200px]" title={c.flow_key}>{c.flow_key}</td>
                    <td className="py-1.5 pr-2">{c.packets}</td>
                    <td className="py-1.5 pr-2 whitespace-nowrap">{Math.round(c.bytes_out).toLocaleString()}/{Math.round(c.bytes_in).toLocaleString()}</td>
                    <td className="py-1.5 pr-2" style={{ color: c.alerts > 0 ? 'var(--high)' : 'var(--text-3)' }}>{c.alerts}</td>
                    <td className="py-1.5 text-right">
                      <button
                        onClick={() => {
                          setConvOpen(false)
                          void openFollow(c.flow_key)
                        }}
                        className="dg-btn px-2 py-0.5 text-[10px] cursor-pointer"
                      >
                        Follow
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </aside>
        </div>
      )}

      {/* Slide-Over Follow Flow Drawer */}
      {followResp && (
        <div
          className="fixed inset-0 z-50 flex justify-end"
          style={{ background: 'rgba(0,0,0,0.45)' }}
          onClick={() => {
            setFollowResp(null)
            onClearFollowFlow?.()
          }}
        >
          <aside className="dg-drawer w-full max-w-2xl h-full overflow-y-auto p-5 space-y-3" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Follow Flow">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="min-w-0">
                <div className="text-[13.5px] font-semibold mono break-all">Follow Flow: {followResp.flow_key}</div>
                <div className="text-[11px] mono" style={{ color: 'var(--text-3)' }}>
                  {followResp.packet_count} events · Out {followResp.total_bytes_out.toLocaleString()} B · In {followResp.total_bytes_in.toLocaleString()} B · 0 payloads
                </div>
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
            {followResp.packet_sizes.length > 0 && (
              <div className="flex items-end gap-[2px] h-10 px-2 rounded" style={{ background: 'var(--surface-2)' }}>
                {followResp.packet_sizes.map((sz, i) => (
                  <div
                    key={i}
                    className="flex-1 rounded-t"
                    style={{ height: `${Math.min(100, Math.max(10, Math.log1p(Math.max(0, sz)) * 9))}%`, background: 'var(--chart-line)', opacity: 0.8 }}
                    title={`#${i + 1}: ${sz} B`}
                  />
                ))}
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-[11px] mono border-collapse">
                <thead>
                  <tr className="text-left text-[10px] uppercase" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                    <th className="py-1.5 pr-2">#</th>
                    <th className="py-1.5 pr-2">Time</th>
                    <th className="py-1.5 pr-2 text-right">Δt ms</th>
                    <th className="py-1.5 pr-2">Direction</th>
                    <th className="py-1.5 pr-2">Flags</th>
                    <th className="py-1.5 pr-2 text-right">Bytes</th>
                    <th className="py-1.5">Metadata</th>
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
                      <td className="py-1 truncate max-w-[180px]" style={{ color: 'var(--text-2)' }}>{st.info_summary}</td>
                    </tr>
                  ))}
                  {followResp.stream.length === 0 && (
                    <tr><td colSpan={7} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>No packets remain for this flow in the bounded history.</td></tr>
                  )}
                </tbody>
              </table>
            </div>
          </aside>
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
    <div className="rounded-lg p-2.5" style={{ background: 'var(--surface-2)' }}>
      <div className="flex items-baseline justify-between gap-2 mb-1">
        <div className="text-[11px] font-medium whitespace-nowrap">{title}</div>
        <div className="mono text-[9.5px] truncate" style={{ color: 'var(--text-3)' }} title={subtitle}>{subtitle}</div>
      </div>
      {hasData ? (
        children
      ) : (
        <div className="h-[116px] flex items-center justify-center text-center px-3 text-[10.5px]" style={{ color: 'var(--text-3)' }}>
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
      <div className="rounded-lg overflow-hidden" style={{ background: 'var(--surface-2)' }}>
        {entries.map(([k, v]) => (
          <div key={k} className="flex items-center justify-between gap-2 px-2.5 py-1.5 text-[11px]" style={{ borderBottom: '1px solid var(--border)' }}>
            <span style={{ color: 'var(--text-3)' }}>{k}</span>
            <span className="mono truncate max-w-[65%]" title={v}>{v}</span>
          </div>
        ))}
      </div>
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
      style={{ color, background: 'var(--surface-2)' }}
    >
      {label}
    </span>
  )
}
