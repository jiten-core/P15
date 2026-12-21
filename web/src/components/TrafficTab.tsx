import { useEffect, useState } from 'react'
import { Search, ShieldCheck } from 'lucide-react'
import { api, shortTime } from '../api'
import type { PacketRow, TrafficResponse } from '../types'

export function TrafficTab() {
  const [filterInput, setFilterInput] = useState('')
  const [applied, setApplied] = useState('')
  const [data, setData] = useState<TrafficResponse | null>(null)
  const [selected, setSelected] = useState<PacketRow | null>(null)

  const load = async (q: string) => {
    const res = await api.traffic(q, 200)
    setData(res)
    setSelected(res.packets[0] || null)
  }

  useEffect(() => {
    load(applied)
  }, [applied])

  const s = data?.summary || {}
  const kv: Record<string, unknown> = selected
    ? {
        ...selected.dissection.frame,
        ...selected.dissection.network,
        ...selected.dissection.transport,
        ...(selected.dissection.application || {}),
      }
    : {}

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
        <MiniKpi label="FORMAT" value={data?.format_label || '—'} />
        <MiniKpi label="EVENTS MATCHED" value={data ? `${data.matched_events.toLocaleString()} / ${data.total_events.toLocaleString()}` : '—'} />
        <MiniKpi label="UNIQUE SOURCES" value={String(s.unique_sources ?? '—')} />
        <MiniKpi label="PAYLOAD BYTES STORED" value="0 B (metadata only)" />
      </div>

      {/* Display Filter Bar */}
      <div className="dg-card p-3 flex flex-wrap items-center gap-2">
        <Search size={14} style={{ color: 'var(--text-3)' }} />
        <input
          value={filterInput}
          onChange={(e) => setFilterInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') setApplied(filterInput)
          }}
          placeholder="Wireshark-style filter: quic · tcp.dstport == 443 · dns.qry.name contains .evil"
          className="flex-1 bg-transparent mono text-[12px] outline-none min-w-[240px]"
        />
        {['', 'quic', 'dns', 'tls', 'syn'].map((chip) => (
          <button
            key={chip || 'all'}
            onClick={() => {
              setFilterInput(chip)
              setApplied(chip)
            }}
            className={applied === chip ? 'dg-btn-primary px-2 py-1 text-[10.5px] mono cursor-pointer' : 'dg-btn px-2 py-1 text-[10.5px] mono cursor-pointer'}
          >
            {chip || 'all'}
          </button>
        ))}
        <button onClick={() => setApplied(filterInput)} className="dg-btn-primary px-3 py-1 text-[11px] cursor-pointer">
          Apply
        </button>
      </div>

      {/* Packet Explorer + Single Compact Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.5fr_1fr] gap-2.5">
        <div className="dg-card p-3.5 overflow-x-auto max-h-[380px] overflow-y-auto">
          <table className="w-full text-[11.5px] border-collapse">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                <th className="py-1.5 pr-2">Time</th>
                <th className="py-1.5 pr-2">Proto</th>
                <th className="py-1.5 pr-2">Source</th>
                <th className="py-1.5 pr-2">Destination</th>
                <th className="py-1.5 pr-2 text-right">Out/In B</th>
                <th className="py-1.5">Info (no payload)</th>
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
                    background: selected?.flow_id === p.flow_id ? 'var(--surface-2)' : 'transparent',
                  }}
                >
                  <td className="py-1.5 pr-2 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{shortTime(p.timestamp)}</td>
                  <td className="py-1.5 pr-2 mono">{p.protocol}</td>
                  <td className="py-1.5 pr-2 mono whitespace-nowrap">{p.src_ip}:{p.src_port ?? '-'}</td>
                  <td className="py-1.5 pr-2 mono whitespace-nowrap">{p.dst_ip}:{p.dst_port ?? '-'}</td>
                  <td className="py-1.5 pr-2 mono text-right whitespace-nowrap">{p.bytes_out ?? 0}/{p.bytes_in ?? 0}</td>
                  <td className="py-1.5 mono truncate max-w-[180px]" style={{ color: 'var(--text-2)' }}>
                    {p.query_name ? (
                      <span className="inline-flex items-center gap-1"><Tag label="DNS" /> {p.query_name}</span>
                    ) : p.tls_ja4 ? (
                      <span className="inline-flex items-center gap-1"><Tag label={String(p.tls_version || '').toLowerCase().includes('quic') ? 'QUIC' : 'TLS'} /> JA4 {p.tls_ja4.slice(0, 12)}…</span>
                    ) : p.tls_version ? (
                      <span className="inline-flex items-center gap-1"><Tag label={p.tls_version.toLowerCase().includes('quic') ? 'QUIC' : 'TLS'} /> {p.tls_version}</span>
                    ) : p.alerts > 0 ? (
                      <span className="inline-flex items-center gap-1"><Tag label="ALERT" warn /> metadata alert</span>
                    ) : (
                      'flow metadata'
                    )}
                  </td>
                </tr>
              ))}
              {data && data.packets.length === 0 && (
                <tr><td colSpan={6} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>No packets match filter <code>{applied}</code>.</td></tr>
              )}
            </tbody>
          </table>
        </div>

        <div className="dg-card p-3.5 flex flex-col gap-2">
          <div className="flex items-center justify-between">
            <div className="text-[13px] font-semibold">Packet / Frame Inspector</div>
            <span className="inline-flex items-center gap-1 mono text-[9.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)' }}>
              <ShieldCheck size={11} /> NO PAYLOAD
            </span>
          </div>
          {selected ? (
            <>
              <div className="mono text-[10px] px-2 py-1 rounded flex items-center gap-1.5" style={{ background: 'var(--surface-2)', border: '1px solid var(--warn)', color: 'var(--warn)' }}>
                PAYLOAD DISCARDED AT INGEST · NOT DECRYPTED
              </div>
              <div className="grid grid-cols-2 gap-1.5 text-[11px] max-h-[260px] overflow-auto">
                {Object.entries(kv).map(([k, v]) => (
                  <div key={k} className="px-2 py-1 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
                    <div className="text-[9.5px] uppercase tracking-wider truncate" style={{ color: 'var(--text-3)' }}>{k}</div>
                    <div className="mono truncate" title={String(v ?? '—')}>{String(v ?? '—')}</div>
                  </div>
                ))}
              </div>
              <div className="pt-1">
                <div className="text-[10px] uppercase tracking-wider mb-1" style={{ color: 'var(--text-3)' }}>Stream Packet-Size Shape (Recent Flows)</div>
                <div className="flex items-end gap-[2px] h-7 px-1 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
                  {(data?.packets || []).slice(0, 24).map((pkt, i) => {
                    const b = Math.max(0, Number(pkt.bytes_out || 0) + Number(pkt.bytes_in || 0))
                    const hPct = Math.min(100, Math.max(12, Math.log1p(b) * 8.5))
                    return <div key={i} className="flex-1 rounded-t" style={{ height: `${hPct}%`, background: pkt.alerts > 0 ? 'var(--high)' : 'var(--chart-line)', opacity: pkt.alerts > 0 ? 0.95 : 0.65 }} />
                  })}
                </div>
              </div>
            </>
          ) : (
            <div className="text-[12px] py-10 text-center" style={{ color: 'var(--text-3)' }}>Select a packet row to inspect metadata.</div>
          )}
        </div>
      </div>

      {/* Top Destinations */}
      <div className="dg-card p-3.5">
        <div className="text-[13px] font-semibold mb-2">Top Destinations</div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2 text-[11.5px]">
          {(data?.top_destinations || []).slice(0, 8).map((d, i) => (
            <div key={i} className="px-2.5 py-2 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
              <div className="mono font-medium truncate">{String(d.Destination ?? d.dst_ip ?? d.destination ?? '—')}</div>
              <div className="text-[10.5px] mono" style={{ color: 'var(--text-3)' }}>
                {String(d.Events ?? d.events ?? d.count ?? 0)} flows · {Number(d['Bytes out'] ?? d.bytes_out ?? 0).toLocaleString()} B
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  )
}

function MiniKpi({ label, value }: { label: string; value: string }) {
  return (
    <div className="dg-card px-3.5 py-2.5">
      <div className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</div>
      <div className="text-[15px] font-semibold mono mt-0.5 truncate">{value}</div>
    </div>
  )
}

function Tag({ label, warn }: { label: string; warn?: boolean }) {
  return (
    <span
      className="mono text-[9.5px] px-1 py-0 rounded"
      style={{
        border: `1px solid ${warn ? 'var(--high)' : 'var(--border-strong)'}`,
        color: warn ? 'var(--high)' : 'var(--text)',
        background: 'var(--surface-2)',
      }}
    >
      {label}
    </span>
  )
}
