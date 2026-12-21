import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Download } from 'lucide-react'
import { api, severityColor, shortTime } from '../api'
import type { AlertItem } from '../types'

interface Props {
  severityFilter: string
  multiSensorOnly: boolean
  timeWindow: string
  search: string
  onTriage: (alertId: string, label: string, note: string) => Promise<void>
}

export function AlertsTab({ severityFilter, multiSensorOnly, timeWindow, search, onTriage }: Props) {
  const [alerts, setAlerts] = useState<AlertItem[]>([])
  const [selected, setSelected] = useState<AlertItem | null>(null)
  const [jsonOpen, setJsonOpen] = useState(false)
  const [ruleFmt, setRuleFmt] = useState<'nftables' | 'iptables' | 'suricata' | 'winfw'>('nftables')
  const [note, setNote] = useState('')
  const [loading, setLoading] = useState(false)

  const reload = async () => {
    setLoading(true)
    try {
      const res = await api.alerts({
        severity: severityFilter,
        multi_sensor_only: multiSensorOnly,
        time_window: timeWindow,
        search,
      })
      setAlerts(res.alerts)
      setSelected((prev) => res.alerts.find((a) => a.id === prev?.id) || res.alerts[0] || null)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
  }, [severityFilter, multiSensorOnly, timeWindow, search])

  const ruleText = selected?.advisory_mitigation
    ? {
        nftables: selected.advisory_mitigation.suggested_nftables,
        iptables: selected.advisory_mitigation.suggested_iptables,
        suricata: selected.advisory_mitigation.suggested_suricata,
        winfw: selected.advisory_mitigation.suggested_windows_firewall,
      }[ruleFmt]
    : ''

  return (
    <div className="space-y-3">
      <div className="dg-card p-3.5">
        <div className="flex items-center justify-between mb-2">
          <div>
            <div className="text-[13px] font-semibold">Alert Feed · {alerts.length} visible {loading && '…'}</div>
            <div className="text-[11px]" style={{ color: 'var(--text-3)' }}>
              Correlated cross-sensor incidents · metadata_only: true · payload_decrypted: false
            </div>
          </div>
          <a href="/api/mitigation/pack/nftables" className="dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 no-underline">
            <Download size={12} /> Export Rule Pack
          </a>
        </div>
        <div className="overflow-x-auto max-h-[310px] overflow-y-auto">
          <table className="w-full text-[11.5px] border-collapse">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                <th className="py-1.5 pr-3">Time</th>
                <th className="py-1.5 pr-3">Class</th>
                <th className="py-1.5 pr-3">Severity</th>
                <th className="py-1.5 pr-3">Conf</th>
                <th className="py-1.5 pr-3">Sensors</th>
                <th className="py-1.5 pr-3">Flow</th>
                <th className="py-1.5 pr-3">Src → Dst</th>
                <th className="py-1.5 pr-3">Detector</th>
                <th className="py-1.5">Triage</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => setSelected(a)}
                  className="cursor-pointer"
                  style={{
                    borderBottom: '1px solid var(--border)',
                    background: selected?.id === a.id ? 'var(--surface-2)' : 'transparent',
                  }}
                >
                  <td className="py-1.5 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{shortTime(a.timestamp)}</td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap" title={a.threat_class}>{a.short_class}</td>
                  <td className="py-1.5 pr-3 whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 mono text-[10px] uppercase">
                      <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(a.severity) }} />
                      {a.severity}
                    </span>
                  </td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap">{Number(a.confidence).toFixed(2)}</td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap">{a.sensor_badge}</td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap">{a.flow_id}</td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap">{a.src_ip} → {a.dst_ip}</td>
                  <td className="py-1.5 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{a.detector_id}</td>
                  <td className="py-1.5 mono whitespace-nowrap text-[10.5px]" style={{ color: 'var(--text-2)' }}>{a.triage_status}</td>
                </tr>
              ))}
              {alerts.length === 0 && (
                <tr><td colSpan={9} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>No alerts match current filters.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
          <div className="dg-card p-3.5 space-y-2">
            <div className="text-[13px] font-semibold">Evidence &amp; Provenance</div>
            <div className="text-[12px]">{selected.explanation || 'No explanation provided.'}</div>
            <div className="grid grid-cols-2 gap-2 text-[11px] mono pt-1" style={{ color: 'var(--text-2)' }}>
              <div>Detector: <span style={{ color: 'var(--text)' }}>{selected.detector_id}</span></div>
              <div>Model: <span style={{ color: 'var(--text)' }}>{selected.model_version || 'n/a'}</span></div>
              <div>MITRE: <span style={{ color: 'var(--text)' }}>{selected.mitre_attack}</span></div>
              <div>Dedup: <span style={{ color: 'var(--text)' }}>{selected.deduplication_status || 'new'}</span></div>
              <div>Semantics: <span style={{ color: 'var(--text)' }}>{selected.confidence_semantics || 'heuristic'}</span></div>
              <div>Policy: <span style={{ color: 'var(--text)' }}>{selected.policy_status || 'active'}</span></div>
            </div>
            <div className="flex gap-1.5 pt-2">
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Local triage note (var/state/feedback.jsonl)…"
                className="dg-btn flex-1 px-2 py-1 text-[11px] outline-none"
              />
              {(['acknowledged', 'false_positive', 'escalated'] as const).map((lbl) => (
                <button
                  key={lbl}
                  onClick={async () => {
                    await onTriage(selected.id, lbl, note)
                    setNote('')
                    reload()
                  }}
                  className="dg-btn px-2 py-1 text-[11px] cursor-pointer"
                >
                  {lbl === 'acknowledged' ? 'Ack' : lbl === 'false_positive' ? 'FP' : 'Escalate'}
                </button>
              ))}
            </div>
            <button onClick={() => setJsonOpen((o) => !o)} className="flex items-center gap-1 text-[11px] pt-1 cursor-pointer" style={{ color: 'var(--text-3)' }}>
              {jsonOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />} Raw Evidence JSON
            </button>
            {jsonOpen && (
              <pre className="mono text-[10.5px] p-2.5 rounded overflow-auto max-h-52" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
                {JSON.stringify(selected.evidence_features || {}, null, 2)}
              </pre>
            )}
          </div>

          <div className="dg-card p-3.5 space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-[13px] font-semibold">Mitigation Rules (Advisory Only)</div>
              <span className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-3)' }}>
                executed: false
              </span>
            </div>
            <div className="flex gap-1.5">
              {(['nftables', 'iptables', 'suricata', 'winfw'] as const).map((fmt) => (
                <button
                  key={fmt}
                  onClick={() => setRuleFmt(fmt)}
                  className={ruleFmt === fmt ? 'dg-btn-primary px-2.5 py-1 text-[11px] cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] cursor-pointer'}
                >
                  {fmt === 'suricata' ? 'Suricata' : fmt === 'winfw' ? 'WinFW' : fmt}
                </button>
              ))}
            </div>
            <pre className="mono text-[10.5px] p-2.5 rounded overflow-auto max-h-40" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>
              {ruleText || '# No advisory rule for this alert'}
            </pre>
            <a href={`/api/mitigation/pack/${ruleFmt}`} className="dg-btn px-2.5 py-1.5 text-[11px] inline-flex items-center gap-1.5 no-underline">
              <Download size={12} /> Download full {ruleFmt} pack
            </a>
          </div>
        </div>
      )}
    </div>
  )
}
