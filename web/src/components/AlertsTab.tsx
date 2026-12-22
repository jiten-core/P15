import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Copy, Download, EyeOff, GitCommitHorizontal, Shield, Trash2 } from 'lucide-react'
import { api, fmtDuration, severityColor, shortTime } from '../api'
import type { AlertItem, AllowlistRule, IncidentsResponse } from '../types'

interface Props {
  severityFilter: string
  multiSensorOnly: boolean
  timeWindow: string
  search: string
  onTriage: (alertId: string, label: string, note: string) => Promise<void>
  onMutePattern: (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => Promise<void>
  onFollowFlow: (flowKey: string) => void
  onCopy: (msg: string) => void
}

type IncTab = 'actionable' | 'muted' | 'escalated' | 'all'

export function AlertsTab({
  severityFilter,
  multiSensorOnly,
  timeWindow,
  search,
  onTriage,
  onMutePattern,
  onFollowFlow,
  onCopy,
}: Props) {
  const [subTab, setSubTab] = useState<IncTab>('all')
  const [incResp, setIncResp] = useState<IncidentsResponse | null>(null)
  const [selected, setSelected] = useState<AlertItem | null>(null)
  const [jsonOpen, setJsonOpen] = useState(false)
  const [allowlistOpen, setAllowlistOpen] = useState(false)
  const [allowlistRules, setAllowlistRules] = useState<AllowlistRule[]>([])
  const [ruleFmt, setRuleFmt] = useState<'nftables' | 'iptables' | 'suricata' | 'winfw'>('nftables')
  const [note, setNote] = useState('')
  const [loading, setLoading] = useState(false)

  const reload = async () => {
    setLoading(true)
    try {
      const res = await api.incidents({
        tab: subTab,
        severity: severityFilter,
        multi_sensor_only: multiSensorOnly,
        time_window: timeWindow,
        search,
      })
      setIncResp(res)
      setSelected((prev) => res.incidents.find((a) => (a.incident_id || a.id) === (prev?.incident_id || prev?.id)) || res.incidents[0] || null)
      const al = await api.allowlist()
      setAllowlistRules(al.rules)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    reload()
  }, [subTab, severityFilter, multiSensorOnly, timeWindow, search])

  const incidents = incResp?.incidents || []
  const counts = incResp?.tab_counts || { actionable: 0, muted: 0, escalated: 0, all: 0 }

  const ruleText = selected?.advisory_mitigation
    ? {
        nftables: selected.advisory_mitigation.suggested_nftables,
        iptables: selected.advisory_mitigation.suggested_iptables,
        suricata: selected.advisory_mitigation.suggested_suricata,
        winfw: selected.advisory_mitigation.suggested_windows_firewall,
      }[ruleFmt]
    : ''

  const exportUrl = api.alertsExportUrl({
    severity: severityFilter,
    multi_sensor_only: multiSensorOnly,
    time_window: timeWindow,
    search,
  })

  return (
    <div className="space-y-3">
      <div className="dg-card p-3.5">
        <div className="flex flex-wrap items-center justify-between gap-2 mb-2.5">
          <div className="flex flex-wrap items-center gap-1.5">
            {([
              ['actionable', `Actionable (${counts.actionable})`],
              ['muted', `Muted / Allowlisted (${counts.muted})`],
              ['escalated', `Escalated (${counts.escalated})`],
              ['all', `All (${counts.all})`],
            ] as [IncTab, string][]).map(([id, label]) => (
              <button
                key={id}
                onClick={() => setSubTab(id)}
                className={subTab === id ? 'dg-btn-primary px-2.5 py-1 text-[11px] mono cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] mono cursor-pointer'}
              >
                {label}
              </button>
            ))}
            {loading && <span className="text-[11px] mono" style={{ color: 'var(--text-3)' }}>…</span>}
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              onClick={() => setAllowlistOpen((o) => !o)}
              className={allowlistOpen ? 'dg-btn-primary px-2.5 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer'}
            >
              <Shield size={12} /> Manage Allowlist ({allowlistRules.length})
            </button>
            <a href={exportUrl} className="dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 no-underline">
              <Download size={12} /> Filtered JSONL
            </a>
            <a href="/api/mitigation/pack/nftables" className="dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 no-underline">
              <Download size={12} /> Rule Pack
            </a>
          </div>
        </div>

        {/* Audited Allowlist Drawer */}
        {allowlistOpen && (
          <div className="mb-3 p-3 rounded space-y-2" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)' }}>
            <div className="flex items-center justify-between">
              <div className="text-[12px] font-semibold">Audited Local Allowlist (var/state/allowlist.json)</div>
              <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>Tags alerts suppressed_by_policy · reversible</span>
            </div>
            {allowlistRules.length > 0 ? (
              <div className="space-y-1 max-h-40 overflow-auto">
                {allowlistRules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between gap-2 px-2 py-1 rounded text-[11px] mono" style={{ background: 'var(--surface)', border: '1px solid var(--border)' }}>
                    <div className="truncate">
                      <strong>{r.kind}={r.value}</strong>
                      {r.threat_class && <span style={{ color: 'var(--text-3)' }}> · class={r.threat_class}</span>}
                      {r.note && <span style={{ color: 'var(--text-3)' }}> · {r.note}</span>}
                    </div>
                    <button
                      onClick={async () => {
                        await api.deleteAllowlist(r.id)
                        onCopy(`Removed allowlist rule ${r.id}`)
                        reload()
                      }}
                      className="dg-btn px-2 py-0.5 text-[10.5px] inline-flex items-center gap-1 cursor-pointer shrink-0"
                    >
                      <Trash2 size={10} /> Undo
                    </button>
                  </div>
                ))}
              </div>
            ) : (
              <div className="text-[11px]" style={{ color: 'var(--text-3)' }}>
                No allowlist rules saved yet. Click "Mute pattern" on any incident to add a reversible rule.
              </div>
            )}
          </div>
        )}

        <div className="overflow-x-auto max-h-[310px] overflow-y-auto">
          <table className="w-full text-[11.5px] border-collapse">
            <thead>
              <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                <th className="py-1.5 pr-3">Last Seen</th>
                <th className="py-1.5 pr-3">Incident Class</th>
                <th className="py-1.5 pr-3">Count</th>
                <th className="py-1.5 pr-3">Duration</th>
                <th className="py-1.5 pr-3">Severity</th>
                <th className="py-1.5 pr-3">Conf</th>
                <th className="py-1.5 pr-3">Sensors</th>
                <th className="py-1.5 pr-3">Src → Dst</th>
                <th className="py-1.5 pr-3">Detector</th>
                <th className="py-1.5">State</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((a) => {
                const key = a.incident_id || a.id
                const isSel = (selected?.incident_id || selected?.id) === key
                return (
                  <tr
                    key={key}
                    onClick={() => setSelected(a)}
                    className="cursor-pointer"
                    style={{
                      borderBottom: '1px solid var(--border)',
                      background: isSel ? 'var(--surface-2)' : 'transparent',
                      opacity: a.triage_state === 'muted' ? 0.6 : 1,
                    }}
                  >
                    <td className="py-1.5 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{shortTime(a.last_seen || a.timestamp)}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap" title={a.threat_class}>{a.short_class}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap">×{a.repeat_count || a.alert_count || 1}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}>{fmtDuration(a.duration_s)}</td>
                    <td className="py-1.5 pr-3 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1 mono text-[10px] uppercase">
                        <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(a.highest_severity || a.severity) }} />
                        {a.highest_severity || a.severity}
                      </span>
                    </td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap">{Number(a.confidence).toFixed(2)}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap">{a.sensor_badge}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap">{a.src_ip} → {a.dst_ip}</td>
                    <td className="py-1.5 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{a.detector_id}</td>
                    <td className="py-1.5 mono whitespace-nowrap text-[10.5px]" style={{ color: 'var(--text-2)' }}>{a.triage_state || a.triage_status}</td>
                  </tr>
                )
              })}
              {incidents.length === 0 && (
                <tr><td colSpan={10} className="py-8 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>No incidents in this tab match current filters.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {selected && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
          <div className="dg-card p-3.5 space-y-2">
            <div className="flex items-center justify-between">
              <div className="text-[13px] font-semibold">Evidence &amp; Provenance</div>
              <button
                onClick={() => onFollowFlow(selected.flow_key || selected.flow_id)}
                className="dg-btn px-2 py-0.5 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
              >
                <GitCommitHorizontal size={11} /> Follow Flow
              </button>
            </div>
            <div className="text-[12px]">{selected.explanation || 'No explanation provided.'}</div>
            <div className="grid grid-cols-2 gap-2 text-[11px] mono pt-1" style={{ color: 'var(--text-2)' }}>
              <div>Detector: <span style={{ color: 'var(--text)' }}>{selected.detector_id}</span></div>
              <div>Model: <span style={{ color: 'var(--text)' }}>{selected.model_version || 'n/a'}</span></div>
              <div>MITRE: <span style={{ color: 'var(--text)' }}>{selected.mitre_attack}</span></div>
              <div>Grouped: <span style={{ color: 'var(--text)' }}>{selected.alert_count || 1} alerts (×{selected.repeat_count || 1})</span></div>
              <div>Window: <span style={{ color: 'var(--text)' }}>{shortTime(selected.first_seen)} → {shortTime(selected.last_seen)}</span></div>
              <div>Policy: <span style={{ color: 'var(--text)' }}>{selected.policy_reason || selected.policy_status || 'active'}</span></div>
            </div>
            <div className="flex flex-wrap gap-1.5 pt-2">
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Local triage note (var/state/feedback.jsonl)…"
                className="dg-btn flex-1 min-w-[160px] px-2 py-1 text-[11px] outline-none"
              />
              {(['acknowledged', 'false_positive', 'escalated', 'open'] as const).map((lbl) => (
                <button
                  key={lbl}
                  onClick={async () => {
                    await onTriage(selected.id, lbl, note)
                    setNote('')
                    reload()
                  }}
                  className="dg-btn px-2 py-1 text-[11px] cursor-pointer"
                >
                  {lbl === 'acknowledged' ? 'Ack' : lbl === 'false_positive' ? 'FP' : lbl === 'open' ? 'Reopen' : 'Escalate'}
                </button>
              ))}
              <button
                onClick={async () => {
                  if (selected.tls_ja4) {
                    await onMutePattern('ja4', selected.tls_ja4, selected.threat_class)
                  } else if (selected.query_name) {
                    await onMutePattern('domain', selected.query_name, selected.threat_class)
                  } else if (selected.src_ip) {
                    await onMutePattern('cidr', selected.src_ip, selected.threat_class)
                  }
                  reload()
                }}
                className="dg-btn px-2 py-1 text-[11px] inline-flex items-center gap-1 cursor-pointer"
              >
                <EyeOff size={11} /> Mute pattern
              </button>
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
            <div className="flex items-center gap-2">
              <button
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(`# advisory_only: true | executed: false\n${ruleText}`)
                    onCopy(`Copied ${ruleFmt} rule`)
                  } catch {
                    onCopy('Copy unavailable — use download')
                  }
                }}
                className="dg-btn px-2.5 py-1.5 text-[11px] inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Copy size={12} /> Copy snippet
              </button>
              <a href={`/api/mitigation/pack/${ruleFmt}`} className="dg-btn px-2.5 py-1.5 text-[11px] inline-flex items-center gap-1.5 no-underline">
                <Download size={12} /> Download full {ruleFmt} pack
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
