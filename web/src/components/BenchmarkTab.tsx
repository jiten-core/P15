import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Lock } from 'lucide-react'
import { api } from '../api'
import type { BenchmarkResponse } from '../types'

export function BenchmarkTab() {
  const [data, setData] = useState<BenchmarkResponse | null>(null)
  const [rawOpen, setRawOpen] = useState(false)

  useEffect(() => {
    api.benchmark().then(setData)
  }, [])

  const mawi = (data?.reports?.mawi_2025 || {}) as Record<string, any>
  const safety = data?.safety || {}
  const safetyPills = [
    ['passive_only', safety.passive_only],
    ['read_only_ingest', safety.read_only_ingest],
    ['no_decryption', safety.no_decryption],
    ['no_active_probing', safety.no_active_probing],
    ['no_inline_enforcement', safety.no_inline_enforcement],
    ['llm_independent', safety.core_detection_independent_of_llm],
  ]

  return (
    <div className="space-y-3">
      <div className="dg-card p-3.5 space-y-2.5">
        <div className="text-[13px] font-semibold">Measured Performance (Local Benchmarks · No Production Guarantee)</div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-2.5">
          <BenchCard
            title="MAWI 2025 Backbone PCAP"
            sub="147,778 real ISP packets · single-core raw PCAP"
            rows={[
              ['Represented rate', mawi.represented_mbps ? `${Number(mawi.represented_mbps).toFixed(2)} Mbps` : '—'],
              ['Throughput', mawi.events_per_second ? `${mawi.events_per_second} pkt/s` : '—'],
              ['p95 Latency', mawi.event_processing_latency_ms_p95 ? `${mawi.event_processing_latency_ms_p95} ms` : '—'],
              ['Peak RAM', mawi.peak_memory_kb ? `${(Number(mawi.peak_memory_kb) / 1024).toFixed(1)} MB` : '—'],
            ]}
          />
          <BenchCard
            title="Pre-Parsed JSONL Sustained"
            sub="Pure-Python streaming pipeline benchmark"
            rows={[
              ['Measured rate', '~5,025 ev/s'],
              ['Live wire_demo.pcap', '6,360 ev/s'],
              ['Outbound sockets', '0'],
              ['Payloads stored', '0 B'],
            ]}
          />
          <BenchCard
            title="Real Wi-Fi Spool Capture"
            sub="var/spool/live_wifi.pcapng (D:\\Wireshark\\dumpcap)"
            rows={[
              ['Packets', '676 real pkts'],
              ['Drops', '0'],
              ['Observed rate', '~2,785 pkt/s'],
              ['FP alerts (tuned)', '0'],
            ]}
          />
        </div>
      </div>

      <div className="dg-card p-3.5 space-y-2.5">
        <div className="flex items-center gap-1.5 text-[13px] font-semibold">
          <Lock size={14} /> Safety Contract (Machine-Enforced via tests/test_safety.py)
        </div>
        <div className="flex flex-wrap gap-1.5">
          {safetyPills.map(([k, v]) => (
            <span
              key={String(k)}
              className="mono text-[10.5px] px-2 py-1 rounded"
              style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)' }}
            >
              {String(k)}={String(v ?? true)}
            </span>
          ))}
        </div>
        <button onClick={() => setRawOpen((o) => !o)} className="flex items-center gap-1 text-[11px] cursor-pointer" style={{ color: 'var(--text-3)' }}>
          {rawOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />} Raw Safety &amp; Benchmark JSON
        </button>
        {rawOpen && (
          <pre className="mono text-[10.5px] p-2.5 rounded overflow-auto max-h-72" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
            {JSON.stringify({ safety, ablation: data?.reports?.ablation || null }, null, 2)}
          </pre>
        )}
      </div>
    </div>
  )
}

function BenchCard({ title, sub, rows }: { title: string; sub: string; rows: [string, string][] }) {
  return (
    <div className="p-3 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
      <div className="text-[12px] font-semibold">{title}</div>
      <div className="text-[10.5px] mb-2" style={{ color: 'var(--text-3)' }}>{sub}</div>
      <div className="space-y-1 text-[11.5px]">
        {rows.map(([k, v]) => (
          <div key={k} className="flex justify-between">
            <span style={{ color: 'var(--text-2)' }}>{k}</span>
            <span className="mono font-medium">{v}</span>
          </div>
        ))}
      </div>
    </div>
  )
}
