import { useEffect, useState } from 'react'
import { ChevronDown, ChevronRight, Code2, Copy, Download, Eye, EyeOff, GitCommitHorizontal, ListTree, Shield, Trash2, X } from 'lucide-react'
import { api, buildFullAlertRecord, fmtDuration, fmtHostPort, severityColor, shortTime } from '../api'
import type { AlertItem, AllowlistRule, IncidentsResponse } from '../types'

interface Props {
  severityFilter: string
  threatClassFilter: string
  onClearThreatClass: () => void
  multiSensorOnly: boolean
  timeWindow: string
  search: string
  onClearSearch: () => void
  onTriage: (alertId: string, label: string, note: string) => Promise<void>
  onMutePattern: (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => Promise<void>
  onFollowFlow: (flowKey: string) => void
  onCopy: (msg: string) => void
}

type IncTab = 'actionable' | 'baseline_learning' | 'muted' | 'escalated' | 'all'

const SENSOR_TIP =
  'Sensor consensus: DG = DiodeGuard passive core · Z = Zeek metadata logs · S = Suricata EVE alerts.'

export function AlertsTab({
  severityFilter,
  threatClassFilter,
  onClearThreatClass,
  multiSensorOnly,
  timeWindow,
  search,
  onClearSearch,
  onTriage,
  onMutePattern,
  onFollowFlow,
  onCopy,
}: Props) {
  const [subTab, setSubTab] = useState<IncTab>('actionable')
  const [incResp, setIncResp] = useState<IncidentsResponse | null>(null)
  const [selected, setSelected] = useState<AlertItem | null>(null)
  const [viewMode, setViewMode] = useState<'fields' | 'json'>('fields')
  const [allowlistOpen, setAllowlistOpen] = useState(false)
  const [visOpen, setVisOpen] = useState(false)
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
        threat_class: threatClassFilter || undefined,
        multi_sensor_only: multiSensorOnly,
        time_window: timeWindow,
        search,
      })
      setIncResp(res)
      setSelected((prev) =>
        prev ? res.incidents.find((a) => (a.incident_id || a.id) === (prev.incident_id || prev.id)) || null : null
      )
      const al = await api.allowlist()
      setAllowlistRules(al.rules)
    } finally {
      setLoading(false)
    }
  }

  useEffect(() => {
    void reload()
  }, [subTab, severityFilter, threatClassFilter, multiSensorOnly, timeWindow, search])

  const incidents = incResp?.incidents || []
  const counts = incResp?.tab_counts || { actionable: 0, baseline_learning: 0, muted: 0, escalated: 0, all: 0 }

  const ruleText = selected?.advisory_mitigation
    ? {
        nftables: selected.advisory_mitigation.suggested_nftables,
        iptables: selected.advisory_mitigation.suggested_iptables,
        suricata: selected.advisory_mitigation.suggested_suricata,
        winfw: selected.advisory_mitigation.suggested_windows_firewall,
      }[ruleFmt]
    : ''

  const fullRecord = selected ? buildFullAlertRecord(selected as unknown as Record<string, unknown>) : null
  const fullJsonStr = fullRecord ? JSON.stringify(fullRecord, null, 2) : ''

  const downloadAlertJson = () => {
    if (!fullJsonStr || !selected) return
    const blob = new Blob([fullJsonStr + '\n'], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `alert_${selected.flow_id || 'record'}.json`
    a.click()
    URL.revokeObjectURL(url)
    onCopy('Downloaded full alert JSON')
  }

  const exportUrl = api.alertsExportUrl({
    severity: severityFilter,
    threat_class: threatClassFilter || undefined,
    multi_sensor_only: multiSensorOnly,
    time_window: timeWindow,
    search,
  })

  return (
    <div className="space-y-4">
      <div className="dg-panel p-4" style={{ border: '1px solid var(--border)' }}>
        <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
          <div className="flex flex-wrap items-center gap-1.5">
            {([
              ['actionable', `Actionable (${counts.actionable})`],
              ['baseline_learning', `Baseline (${counts.baseline_learning ?? 0})`],
              ['muted', `Muted (${counts.muted})`],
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
              onClick={() => setVisOpen((o) => !o)}
              className={visOpen ? 'dg-btn-primary px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] inline-flex items-center gap-1.5 cursor-pointer'}
              title="See what metadata fields are kept vs discarded at ingest"
            >
              <Eye size={12} /> Visibility
            </button>
            <button
              onClick={() => setAllowlistOpen((o) => !o)}
              className={allowlistOpen ? 'dg-btn-primary px-2.5 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer' : 'dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer'}
            >
              <Shield size={12} /> Allowlist ({allowlistRules.length})
            </button>
            <a href={exportUrl} className="dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 no-underline">
              <Download size={12} /> JSONL
            </a>
            <a href="/api/mitigation/pack/nftables" className="dg-btn px-2.5 py-1 text-[11px] flex items-center gap-1.5 no-underline">
              <Download size={12} /> Rule Pack
            </a>
          </div>
        </div>

        {visOpen && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-3 p-3 rounded-lg text-[11px]" style={{ background: 'var(--surface-2)' }}>
            <div>
              <div className="mono text-[10px] uppercase mb-1" style={{ color: 'var(--ok)' }}>Collected (Metadata Only)</div>
              <div style={{ color: 'var(--text-2)' }}>
                Timestamps, IPv4/IPv6 &amp; ports, protocols, TCP flags, packet counts, directional bytes, Δt ms, DNS query names &amp; record types, TLS SNI &amp; JA3/JA4/JA3S, evidence, SHA-256 chain links.
              </div>
            </div>
            <div>
              <div className="mono text-[10px] uppercase mb-1" style={{ color: 'var(--high)' }}>Discarded at Ingest (Never Stored)</div>
              <div style={{ color: 'var(--text-2)' }}>
                Decrypted HTTPS/TLS content, HTTP headers/bodies, passwords, cookies, file payloads, raw packet bytes, hex/ASCII dumps, active probes.
              </div>
            </div>
          </div>
        )}

        {(search || severityFilter || threatClassFilter || multiSensorOnly || timeWindow !== 'all') && (
          <div className="mb-3 flex flex-wrap items-center gap-1.5 text-[10.5px] mono" aria-label="Active alert filters">
            <span style={{ color: 'var(--text-3)' }}>Filters:</span>
            {threatClassFilter && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text)' }}>
                class: <strong>{threatClassFilter}</strong>
                <button
                  onClick={onClearThreatClass}
                  aria-label="Clear threat class filter"
                  className="ml-1 inline-flex items-center gap-0.5 px-1 rounded cursor-pointer"
                  style={{ background: 'var(--surface)' }}
                >
                  <X size={9} /> Clear
                </button>
              </span>
            )}
            {search && (
              <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text)' }}>
                search: <strong>{search}</strong>
                <button
                  onClick={onClearSearch}
                  aria-label="Clear search filter"
                  className="ml-1 inline-flex items-center gap-0.5 px-1 rounded cursor-pointer"
                  style={{ background: 'var(--surface)' }}
                >
                  <X size={9} /> Clear
                </button>
              </span>
            )}
            {severityFilter && (
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                severity: {severityFilter}
              </span>
            )}
            {multiSensorOnly && (
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                multi-sensor only
              </span>
            )}
            {timeWindow !== 'all' && (
              <span className="px-2 py-0.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                window: {timeWindow}
              </span>
            )}
          </div>
        )}

        {/* Audited Allowlist Drawer */}
        {allowlistOpen && (
          <div className="mb-3 p-3 rounded-lg space-y-2" style={{ background: 'var(--surface-2)' }}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-[12px] font-semibold">Audited Local Allowlist (var/state/allowlist.json)</div>
              <div className="flex items-center gap-2">
                <button
                  onClick={async () => {
                    const anyPreset = allowlistRules.some((r) => (r as unknown as { preset?: string }).preset === 'public_wifi')
                    await api.togglePublicWifiPreset(!anyPreset)
                    onCopy(!anyPreset ? 'Enabled Public Wi-Fi preset' : 'Removed Public Wi-Fi preset')
                    void reload()
                  }}
                  className="dg-btn px-2 py-0.5 text-[10.5px] cursor-pointer"
                >
                  {allowlistRules.some((r) => (r as unknown as { preset?: string }).preset === 'public_wifi')
                    ? 'Disable Public Wi-Fi Preset'
                    : 'Enable Public Wi-Fi Preset'}
                </button>
                <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>reversible · suppressed_by_policy</span>
              </div>
            </div>
            {allowlistRules.length > 0 ? (
              <div className="space-y-1 max-h-40 overflow-auto">
                {allowlistRules.map((r) => (
                  <div key={r.id} className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded text-[11px] mono" style={{ background: 'var(--surface)' }}>
                    <div className="truncate">
                      <strong>{r.kind}={r.value}</strong>
                      {r.threat_class && <span style={{ color: 'var(--text-3)' }}> · {r.threat_class}</span>}
                      {r.note && <span style={{ color: 'var(--text-3)' }}> · {r.note}</span>}
                    </div>
                    <button
                      onClick={async () => {
                        await api.deleteAllowlist(r.id)
                        onCopy(`Removed allowlist rule ${r.id}`)
                        void reload()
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
                No allowlist rules saved yet. Click "Mute pattern" on any incident to add one.
              </div>
            )}
          </div>
        )}

        <div className="overflow-x-auto max-h-[380px] overflow-y-auto">
          <table className="w-full text-[12px] border-collapse">
            <thead className="sticky top-0 z-10" style={{ background: 'var(--surface)' }}>
              <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                <th className="py-2 pr-3 font-medium">Last Seen</th>
                <th className="py-2 pr-3 font-medium">Class</th>
                <th className="py-2 pr-3 font-medium">Count</th>
                <th className="py-2 pr-3 font-medium">Dur</th>
                <th className="py-2 pr-3 font-medium">Severity</th>
                <th className="py-2 pr-3 font-medium">Conf</th>
                <th className="py-2 pr-3 font-medium" title={SENSOR_TIP}>Sensors</th>
                <th className="py-2 pr-3 font-medium">Src → Dst</th>
                <th className="py-2 pr-3 font-medium">Detector</th>
                <th className="py-2 font-medium">State</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((a) => {
                const key = a.incident_id || a.id
                const isSel = (selected?.incident_id || selected?.id) === key
                return (
                  <tr
                    key={key}
                    onClick={() => setSelected(isSel ? null : a)}
                    className="cursor-pointer transition-colors"
                    style={{
                      borderBottom: '1px solid var(--border)',
                      background: isSel ? 'var(--surface-2)' : 'transparent',
                      opacity: a.triage_state === 'muted' ? 0.6 : 1,
                    }}
                  >
                    <td className="py-2 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}>{shortTime(a.last_seen || a.timestamp)}</td>
                    <td className="py-2 pr-3 mono whitespace-nowrap" title={a.threat_class}>{a.short_class}</td>
                    <td className="py-2 pr-3 mono whitespace-nowrap">×{a.repeat_count || a.alert_count || 1}</td>
                    <td className="py-2 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-3)' }}>{fmtDuration(a.duration_s)}</td>
                    <td className="py-2 pr-3 whitespace-nowrap">
                      <span className="inline-flex items-center gap-1.5 mono text-[10.5px] uppercase">
                        <span className="w-1.5 h-1.5 rounded-full" style={{ background: severityColor(a.highest_severity || a.severity) }} />
                        {a.highest_severity || a.severity}
                      </span>
                    </td>
                    <td className="py-2 pr-3 mono whitespace-nowrap">{Number(a.confidence).toFixed(2)}</td>
                    <td className="py-2 pr-3 mono whitespace-nowrap" title={SENSOR_TIP}>{a.sensor_badge}</td>
                    <td className="py-2 pr-3 mono truncate max-w-[240px]" title={`${a.src_ip} → ${a.dst_ip}`}>{a.src_ip} → {a.dst_ip}</td>
                    <td className="py-2 pr-3 mono whitespace-nowrap" style={{ color: 'var(--text-2)' }}>{a.detector_id}</td>
                    <td className="py-2 mono whitespace-nowrap text-[11px]" style={{ color: 'var(--text-3)' }}>{a.triage_state || a.triage_status}</td>
                  </tr>
                )
              })}
              {incidents.length === 0 && (
                <tr>
                  <td colSpan={10} className="py-12 text-center text-[12px]" style={{ color: 'var(--text-3)' }}>
                    No incidents in this view match current filters.
                    {threatClassFilter && (
                      <button onClick={onClearThreatClass} className="dg-btn ml-2 px-2 py-0.5 text-[11px] cursor-pointer">
                        Clear class
                      </button>
                    )}
                    {search && (
                      <button onClick={onClearSearch} className="dg-btn ml-2 px-2 py-0.5 text-[11px] cursor-pointer">
                        Clear search
                      </button>
                    )}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Evidence, JSON & Mitigation Detail Expands ONLY on row click */}
      {selected && (
        <div className="grid grid-cols-1 lg:grid-cols-[1.35fr_1fr] gap-4">
          <div className="dg-panel p-4 space-y-3" style={{ border: '1px solid var(--border)' }}>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="text-[13px] font-semibold">Incident Evidence</span>
                <div className="inline-flex rounded p-0.5" style={{ background: 'var(--surface-2)' }}>
                  <button
                    onClick={() => setViewMode('fields')}
                    className="px-2 py-0.5 rounded text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                    style={{
                      background: viewMode === 'fields' ? 'var(--accent)' : 'transparent',
                      color: viewMode === 'fields' ? 'var(--accent-fg)' : 'var(--text-2)',
                    }}
                  >
                    <ListTree size={10} /> Fields
                  </button>
                  <button
                    onClick={() => setViewMode('json')}
                    className="px-2 py-0.5 rounded text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                    style={{
                      background: viewMode === 'json' ? 'var(--accent)' : 'transparent',
                      color: viewMode === 'json' ? 'var(--accent-fg)' : 'var(--text-2)',
                    }}
                  >
                    <Code2 size={10} /> JSON
                  </button>
                </div>
              </div>
              <div className="flex items-center gap-1">
                <button
                  onClick={async () => {
                    try {
                      await navigator.clipboard.writeText(fullJsonStr)
                      onCopy('Copied full alert JSON')
                    } catch {
                      onCopy('Copy unavailable')
                    }
                  }}
                  className="dg-btn px-2 py-1 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer"
                >
                  <Copy size={10} /> Copy
                </button>
                <button onClick={downloadAlertJson} className="dg-btn px-2 py-1 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer">
                  <Download size={10} /> .json
                </button>
                <button onClick={() => onFollowFlow(selected.flow_key || selected.flow_id)} className="dg-btn px-2 py-1 text-[10.5px] mono inline-flex items-center gap-1 cursor-pointer">
                  <GitCommitHorizontal size={11} /> Follow Flow
                </button>
                <button onClick={() => setSelected(null)} className="dg-btn p-1 cursor-pointer" aria-label="Close detail">
                  <X size={12} />
                </button>
              </div>
            </div>

            {selected.why_summary && (
              <div className="text-[12px] px-3 py-2 rounded-lg" style={{ background: 'var(--surface-2)', color: 'var(--text)' }}>
                {selected.why_summary}
              </div>
            )}

            {viewMode === 'fields' ? (
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-[260px] overflow-auto pr-0.5">
                <SchemaGroup
                  title="Identity & Routing"
                  rows={[
                    ['flow_id', selected.flow_id],
                    ['source', fmtHostPort(selected.src_ip, selected.src_port)],
                    ['destination', fmtHostPort(selected.dst_ip, selected.dst_port)],
                    ['source_id', selected.source_id || '—'],
                    ['sensors', selected.sensor_badge],
                  ]}
                />
                <SchemaGroup
                  title="Detection & Scoring"
                  rows={[
                    ['threat_class', selected.threat_class],
                    ['mitre_attack', selected.mitre_attack],
                    ['severity', selected.highest_severity || selected.severity],
                    ['confidence', `${Number(selected.confidence).toFixed(3)} (${selected.confidence_semantics || 'heuristic'})`],
                    ['detector', `${selected.detector_id} · ${selected.model_version || 'n/a'}`],
                    ['missing_fields', (selected.missing_fields || []).length ? (selected.missing_fields || []).join(', ') : 'none'],
                  ]}
                />
                <SchemaGroup
                  title="Deduplication & State"
                  rows={[
                    ['window', `${shortTime(selected.first_seen)} → ${shortTime(selected.last_seen)} (${fmtDuration(selected.duration_s)})`],
                    ['repeat_count', `×${selected.repeat_count || 1} (${selected.alert_count || 1} alerts)`],
                    ['policy_status', String(selected.policy_reason || selected.policy_status || 'active')],
                    ['triage_state', String(selected.triage_state || selected.triage_status || 'open')],
                  ]}
                />
                <SchemaGroup
                  title="Evidence Features"
                  rows={Object.entries(selected.evidence_features || {}).slice(0, 10).map(([k, v]) => [
                    k,
                    typeof v === 'object' ? JSON.stringify(v) : String(v ?? 'null'),
                  ])}
                />
              </div>
            ) : (
              <pre
                className="mono text-[10.5px] p-3 rounded-lg overflow-auto max-h-[260px]"
                style={{ background: 'var(--surface-2)' }}
              >
                {fullJsonStr}
              </pre>
            )}

            <div className="flex flex-wrap gap-1.5 pt-2" style={{ borderTop: '1px solid var(--border)' }}>
              <input
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Optional triage note (var/state/feedback.jsonl)…"
                className="dg-btn flex-1 min-w-[160px] px-2.5 py-1 text-[11px] outline-none"
              />
              {(['acknowledged', 'false_positive', 'escalated', 'open'] as const).map((lbl) => (
                <button
                  key={lbl}
                  onClick={async () => {
                    await onTriage(selected.incident_id || selected.id, lbl, note)
                    setNote('')
                    void reload()
                  }}
                  className="dg-btn px-2.5 py-1 text-[11px] cursor-pointer"
                >
                  {lbl === 'acknowledged' ? 'Ack' : lbl === 'false_positive' ? 'False Pos' : lbl === 'open' ? 'Reopen' : 'Escalate'}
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
                  void reload()
                }}
                className="dg-btn px-2.5 py-1 text-[11px] inline-flex items-center gap-1 cursor-pointer"
              >
                <EyeOff size={11} /> Mute
              </button>
            </div>
          </div>

          <div className="dg-panel p-4 space-y-3" style={{ border: '1px solid var(--border)' }}>
            <div className="flex items-center justify-between">
              <div className="text-[13px] font-semibold">Mitigation Rules (Advisory)</div>
              <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>executed: false</span>
            </div>
            <div className="flex flex-wrap gap-1.5">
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
            <pre className="mono text-[10.5px] p-3 rounded-lg overflow-auto max-h-48" style={{ background: 'var(--surface-2)' }}>
              {ruleText || '# No advisory rule for this alert'}
            </pre>
            <div className="flex flex-wrap items-center gap-2">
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
                <Download size={12} /> Download pack
              </a>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}

function SchemaGroup({ title, rows }: { title: string; rows: [string, string][] }) {
  return (
    <div className="rounded-lg overflow-hidden" style={{ background: 'var(--surface-2)' }}>
      <div className="px-2.5 py-1 text-[9.5px] uppercase tracking-wider font-medium" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
        {title}
      </div>
      {rows.map(([k, v]) => (
        <div key={k} className="flex items-center justify-between gap-2 px-2.5 py-1 text-[10.5px]" style={{ borderBottom: '1px solid var(--border)' }}>
          <span className="mono shrink-0" style={{ color: 'var(--text-3)' }} title={k === 'pair_interarrival_cv' ? 'Coefficient of Variation: std_dev / mean gap. Low CV (<0.2) indicates regular beaconing.' : undefined}>{k}</span>
          <span className="mono truncate max-w-[60%]" title={v}>{v}</span>
        </div>
      ))}
    </div>
  )
}
