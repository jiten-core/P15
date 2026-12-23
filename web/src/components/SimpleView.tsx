import { useState } from 'react'
import {
  Area,
  Bar,
  CartesianGrid,
  ComposedChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  Eye,
  EyeOff,
  HelpCircle,
  Lock,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react'
import { fmtDuration, fmtHostPort, severityColor, shortTime } from '../api'
import type { AlertItem, OverviewResponse } from '../types'

interface Props {
  data: OverviewResponse
  onTriage: (alertId: string, label: string) => Promise<void>
  onSwitchExpert: () => void
  onCopy: (msg: string) => void
}

const SIMPLE_NAMES: Record<string, string> = {
  ddos: 'Huge Traffic Flood',
  c2_beaconing: 'Repeat Check-In (Possible Spyware)',
  dga_dns_tunnelling: 'Strange Website Name Lookup',
  encrypted_session_anomaly: 'Unusual Encrypted Connection',
  reconnaissance: 'Door-Knocking Scan',
  data_exfiltration: 'Large Unexplained Upload',
}

const SIMPLE_DESC: Record<string, string> = {
  ddos: 'Way more traffic than normal hit your network in a short burst.',
  c2_beaconing: 'A device keeps checking in on a suspiciously regular timer.',
  dga_dns_tunnelling: 'A device asked for unusual, random-looking website names.',
  encrypted_session_anomaly: 'An encrypted connection showed unusual timing or handshake metadata.',
  reconnaissance: 'A device knocked on many ports or other devices in a row.',
  data_exfiltration: 'Much more data went out than came back in.',
}

export function SimpleView({ data, onTriage, onSwitchExpert, onCopy }: Props) {
  const [drawerItem, setDrawerItem] = useState<AlertItem | null>(null)
  const [blockItem, setBlockItem] = useState<AlertItem | null>(null)
  const [techOpen, setTechOpen] = useState(false)
  const [howOpen, setHowOpen] = useState(false)
  const [busyId, setBusyId] = useState<string | null>(null)

  const k = data.kpis
  const feed = data.consensus_feed || []
  const hasCritical = feed.some(
    (a) => (a.highest_severity || a.severity || '').toLowerCase() === 'critical'
  )
  const noiseHidden = (k.dedup_suppressed || 0) + (k.policy_muted || 0)

  // Clean monochrome rate area + subtle bottom vertical alert bars (zero floating confetti)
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
  const maxStack = Math.max(1, ...chartData.map((d) => d.critical + d.high + d.medium + d.low))

  const handleIgnore = async (item: AlertItem) => {
    const id = item.incident_id || item.id
    setBusyId(id)
    try {
      await onTriage(id, 'false_positive')
      if (drawerItem && (drawerItem.incident_id || drawerItem.id) === id) {
        setDrawerItem(null)
        setTechOpen(false)
      }
    } finally {
      setBusyId(null)
    }
  }

  const copyRule = async (item: AlertItem, fmt: 'nftables' | 'iptables' | 'suricata' | 'winfw') => {
    const m = item.advisory_mitigation
    if (!m) return
    const text = {
      nftables: m.suggested_nftables,
      iptables: m.suggested_iptables,
      suricata: m.suggested_suricata,
      winfw: m.suggested_windows_firewall,
    }[fmt]
    if (!text) return
    try {
      await navigator.clipboard.writeText(`# advisory_only: true | executed: false\n${text}`)
      onCopy(`Copied ${fmt} block guide (not auto-run)`)
    } catch {
      onCopy(`Could not copy ${fmt} rule`)
    }
  }

  const bannerTone =
    k.active_incidents === 0
      ? { border: 'rgba(16,185,129,0.45)', bg: 'rgba(16,185,129,0.08)', icon: <ShieldCheck size={24} style={{ color: '#10b981' }} /> }
      : hasCritical
      ? { border: 'rgba(239,68,68,0.5)', bg: 'rgba(239,68,68,0.09)', icon: <ShieldAlert size={24} style={{ color: 'var(--crit)' }} /> }
      : { border: 'rgba(245,158,11,0.45)', bg: 'rgba(245,158,11,0.08)', icon: <AlertTriangle size={24} style={{ color: 'var(--high)' }} /> }

  const bannerTitle =
    k.active_incidents === 0
      ? 'Your Network Looks Safe Right Now'
      : hasCritical
      ? `Urgent Check Needed — ${k.active_incidents} ${k.active_incidents === 1 ? 'Thing' : 'Things'} to Check`
      : `Your Network Looks Mostly Safe — ${k.active_incidents} ${k.active_incidents === 1 ? 'Thing' : 'Things'} to Check`

  return (
    <div className="space-y-5">
      {/* Friendly Status Banner */}
      <section
        className="rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4"
        style={{ background: bannerTone.bg, border: `1px solid ${bannerTone.border}` }}
      >
        <div className="flex items-start gap-3.5">
          <div className="mt-0.5 shrink-0">{bannerTone.icon}</div>
          <div>
            <h1 className="text-[19px] font-semibold tracking-tight leading-snug">{bannerTitle}</h1>
            <p className="text-[13px] mt-1" style={{ color: 'var(--text-2)' }}>
              We only watch traffic direction &amp; size. We never read messages, passwords, or private website contents.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={() => setHowOpen(true)}
            className="dg-btn px-3 py-1.5 text-[12px] inline-flex items-center gap-1.5 cursor-pointer"
          >
            <HelpCircle size={13} /> How it works
          </button>
          <button
            onClick={onSwitchExpert}
            className="dg-btn px-3 py-1.5 text-[12px] inline-flex items-center gap-1 cursor-pointer"
          >
            Expert View <ArrowRight size={13} />
          </button>
        </div>
      </section>

      {/* 4 Plain-English KPI Cards (100% Real Data) */}
      <section className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="dg-card p-4">
          <div className="text-[11.5px]" style={{ color: 'var(--text-3)' }}>Traffic Checked</div>
          <div className="text-[24px] font-semibold tabular-nums mt-1">{k.packets_seen.toLocaleString()}</div>
          <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>packets scanned (headers only)</div>
        </div>
        <div className="dg-card p-4">
          <div className="text-[11.5px]" style={{ color: 'var(--text-3)' }}>Privacy Kept</div>
          <div className="text-[24px] font-semibold tabular-nums mt-1">0 Payloads</div>
          <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>nothing decrypted or saved</div>
        </div>
        <div className="dg-card p-4">
          <div className="text-[11.5px]" style={{ color: 'var(--text-3)' }}>Needs Attention</div>
          <div className="text-[24px] font-semibold tabular-nums mt-1">{k.active_incidents}</div>
          <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>sorted by importance</div>
        </div>
        <div className="dg-card p-4">
          <div className="text-[11.5px]" style={{ color: 'var(--text-3)' }}>Harmless Noise Hidden</div>
          <div className="text-[24px] font-semibold tabular-nums mt-1">{noiseHidden.toLocaleString()}</div>
          <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>duplicates &amp; normal Wi-Fi muted</div>
        </div>
      </section>

      {/* Middle 2-Column Row: Live Network Activity (60%) + What We Found (40%) */}
      <section className="grid grid-cols-1 lg:grid-cols-[1.5fr_1fr] gap-4">
        <div className="dg-card p-4 flex flex-col">
          <div className="flex items-center justify-between mb-2">
            <div>
              <h2 className="text-[14px] font-semibold">Live Network Activity</h2>
              <p className="text-[11.5px]" style={{ color: 'var(--text-3)' }}>
                Packets per second flowing across your connection (bars along the bottom mark alerts)
              </p>
            </div>
            <span className="mono text-[11px]" style={{ color: 'var(--text-3)' }}>
              {k.throughput_eps.toLocaleString()} pkt/s
            </span>
          </div>
          <div className="h-[260px] w-full">
            {chartData.length === 0 ? (
              <div className="h-full flex items-center justify-center text-[12.5px]" style={{ color: 'var(--text-3)' }}>
                Waiting for network activity…
              </div>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <ComposedChart data={chartData} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <defs>
                    <linearGradient id="dgSimpleFill" x1="0" y1="0" x2="0" y2="1">
                      <stop offset="5%" stopColor="var(--text-2)" stopOpacity={0.22} />
                      <stop offset="95%" stopColor="var(--text-2)" stopOpacity={0.01} />
                    </linearGradient>
                  </defs>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" vertical={false} />
                  <XAxis dataKey="label" tick={{ fill: 'var(--text-3)', fontSize: 10 }} axisLine={false} tickLine={false} minTickGap={28} />
                  <YAxis yAxisId="rate" tick={{ fill: 'var(--text-3)', fontSize: 10 }} axisLine={false} tickLine={false} domain={[0, 'auto']} />
                  <YAxis yAxisId="alerts" orientation="right" hide domain={[0, maxStack * 4]} />
                  <Tooltip
                    contentStyle={{
                      background: 'var(--surface)',
                      border: '1px solid var(--border-strong)',
                      borderRadius: 8,
                      fontSize: 12,
                      color: 'var(--text)',
                    }}
                  />
                  <Area
                    yAxisId="rate"
                    type="monotone"
                    dataKey="rate"
                    name="Packets / sec"
                    stroke="var(--text)"
                    strokeWidth={1.75}
                    fill="url(#dgSimpleFill)"
                    isAnimationActive={false}
                  />
                  <Bar yAxisId="alerts" dataKey="critical" stackId="a" name="Urgent alerts" fill="var(--crit)" barSize={4} isAnimationActive={false} />
                  <Bar yAxisId="alerts" dataKey="high" stackId="a" name="High alerts" fill="var(--high)" barSize={4} isAnimationActive={false} />
                  <Bar yAxisId="alerts" dataKey="medium" stackId="a" name="Medium alerts" fill="var(--med)" barSize={4} isAnimationActive={false} />
                </ComposedChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        <div className="dg-card p-4 flex flex-col">
          <div className="flex items-center justify-between mb-3">
            <h2 className="text-[14px] font-semibold">What We Found</h2>
            <span className="mono text-[11px] px-2 py-0.5 rounded-full" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
              {feed.length} open
            </span>
          </div>

          {feed.length === 0 ? (
            <div className="flex-1 flex flex-col items-center justify-center text-center py-10 gap-2">
              <CheckCircle2 size={28} style={{ color: '#10b981' }} />
              <div className="text-[13.5px] font-medium">Nothing suspicious right now</div>
              <p className="text-[12px] max-w-[240px]" style={{ color: 'var(--text-3)' }}>
                Normal browsing, downloads, and Wi-Fi chatter are automatically filtered out.
              </p>
            </div>
          ) : (
            <div className="space-y-2.5 overflow-y-auto max-h-[260px] pr-1">
              {feed.slice(0, 8).map((item) => {
                const key = item.incident_id || item.id
                const friendly = SIMPLE_NAMES[item.threat_class] || item.threat_class
                const sev = item.highest_severity || item.severity
                return (
                  <div
                    key={key}
                    className="rounded-lg p-3 space-y-2"
                    style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 text-[12.5px] font-medium">
                          <span className="w-2 h-2 rounded-full shrink-0" style={{ background: severityColor(sev) }} />
                          <span className="truncate">{friendly}</span>
                        </div>
                        <p className="text-[11.5px] mt-1 leading-relaxed" style={{ color: 'var(--text-2)' }}>
                          {item.why_it_fired || SIMPLE_DESC[item.threat_class] || 'Unusual traffic pattern noticed.'}
                        </p>
                      </div>
                      <span className="mono text-[10px] shrink-0" style={{ color: 'var(--text-3)' }}>
                        {shortTime(item.last_seen || item.timestamp)}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        onClick={() => {
                          setDrawerItem(item)
                          setTechOpen(false)
                        }}
                        className="dg-btn px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        See Why
                      </button>
                      <button
                        disabled={busyId === key}
                        onClick={() => handleIgnore(item)}
                        className="dg-btn px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        Ignore
                      </button>
                      <button
                        onClick={() => setBlockItem(item)}
                        className="dg-btn px-2.5 py-1 text-[11px] font-medium cursor-pointer"
                      >
                        Block Guide
                      </button>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      </section>

      {/* Bottom Transparency Strip */}
      <section className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
        <div className="dg-card p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-[12.5px] font-semibold">
            <Eye size={14} style={{ color: '#10b981' }} /> What DiodeGuard CAN See
          </div>
          <p className="text-[12px] leading-relaxed" style={{ color: 'var(--text-2)' }}>
            Time · Device address (IP) · Speed &amp; size · Website domain names (DNS) · Encrypted handshake fingerprints
          </p>
        </div>
        <div className="dg-card p-4 space-y-1.5">
          <div className="flex items-center gap-2 text-[12.5px] font-semibold">
            <EyeOff size={14} style={{ color: 'var(--text-3)' }} /> What DiodeGuard NEVER Sees
          </div>
          <p className="text-[12px] leading-relaxed" style={{ color: 'var(--text-2)' }}>
            Passwords · Chat messages · Videos · Files · Decrypted HTTPS · Zero packets sent back
          </p>
        </div>
      </section>

      {/* Slide-over "See Why" Drawer */}
      {drawerItem && (
        <div
          className="fixed inset-0 z-40 flex justify-end"
          style={{ background: 'rgba(0,0,0,0.45)' }}
          onClick={() => {
            setDrawerItem(null)
            setTechOpen(false)
          }}
        >
          <aside
            className="dg-drawer w-full max-w-md h-full overflow-y-auto p-5 flex flex-col gap-4"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Plain-English alert explanation"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <div className="flex items-center gap-2 text-[15px] font-semibold">
                  <span className="w-2 h-2 rounded-full" style={{ background: severityColor(drawerItem.highest_severity || drawerItem.severity) }} />
                  {SIMPLE_NAMES[drawerItem.threat_class] || drawerItem.threat_class}
                </div>
                <div className="text-[11.5px] mt-0.5" style={{ color: 'var(--text-3)' }}>
                  Last seen {shortTime(drawerItem.last_seen || drawerItem.timestamp)} · lasted {fmtDuration(drawerItem.duration_s)}
                </div>
              </div>
              <button
                onClick={() => {
                  setDrawerItem(null)
                  setTechOpen(false)
                }}
                className="dg-btn p-1.5 cursor-pointer"
                aria-label="Close explanation drawer"
              >
                <X size={14} />
              </button>
            </div>

            <div className="rounded-lg p-3.5 space-y-2 text-[12.5px] leading-relaxed" style={{ background: 'var(--surface-2)' }}>
              <div><strong>Why we flagged it:</strong> {drawerItem.why_it_fired || SIMPLE_DESC[drawerItem.threat_class]}</div>
              <div><strong>Suggested next step:</strong> {drawerItem.suggested_next_step || 'If you recognize the app or device, click Ignore below.'}</div>
            </div>

            <div className="inline-flex items-center gap-1.5 text-[11px] mono px-2.5 py-1 rounded self-start" style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}>
              <Lock size={11} /> METADATA ONLY · NOT DECRYPTED
            </div>

            <div className="grid grid-cols-2 gap-2">
              <button
                disabled={busyId === (drawerItem.incident_id || drawerItem.id)}
                onClick={() => handleIgnore(drawerItem)}
                className="dg-btn py-2 text-[12px] font-medium cursor-pointer"
              >
                Ignore (False Alarm)
              </button>
              <button
                onClick={() => {
                  setBlockItem(drawerItem)
                  setDrawerItem(null)
                }}
                className="dg-btn-primary py-2 text-[12px] font-medium cursor-pointer"
              >
                Block Guide
              </button>
            </div>

            <div className="pt-2" style={{ borderTop: '1px solid var(--border)' }}>
              <button
                onClick={() => setTechOpen((o) => !o)}
                className="w-full flex items-center justify-between text-[12px] py-1 cursor-pointer"
                style={{ color: 'var(--text-3)' }}
              >
                <span>Technical details</span>
                {techOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
              </button>
              {techOpen && (
                <div className="mt-2 space-y-1 text-[11px] mono p-3 rounded-lg" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
                  <div>class: {drawerItem.threat_class}</div>
                  <div>flow: {fmtHostPort(drawerItem.src_ip, drawerItem.src_port)} → {fmtHostPort(drawerItem.dst_ip, drawerItem.dst_port)}</div>
                  <div>rule: {drawerItem.triggered_rule || 'n/a'}</div>
                  <div>sensors: {drawerItem.sensor_badge || 'DG'}</div>
                  <div>repeats: ×{drawerItem.repeat_count || 1}</div>
                </div>
              )}
            </div>
          </aside>
        </div>
      )}

      {/* Offline Advisory Block Guide Modal */}
      {blockItem && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ background: 'rgba(0,0,0,0.5)' }}
          onClick={() => setBlockItem(null)}
        >
          <div
            className="dg-card w-full max-w-lg p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="Advisory Block Guide"
          >
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-[15px] font-semibold">Block Guide (Advisory Only)</h3>
                <p className="text-[12px] mt-0.5" style={{ color: 'var(--text-3)' }}>
                  DiodeGuard is strictly read-only and <strong>never runs firewall rules automatically</strong>. Copy or download a rule to review on your router/firewall.
                </p>
              </div>
              <button onClick={() => setBlockItem(null)} className="dg-btn p-1.5 cursor-pointer" aria-label="Close block guide">
                <X size={14} />
              </button>
            </div>
            <div className="grid grid-cols-2 gap-2">
              {(['nftables', 'iptables', 'suricata', 'winfw'] as const).map((fmt) => (
                <div key={fmt} className="flex items-center gap-1">
                  <a
                    href={`/api/mitigation/pack/${fmt}`}
                    className="dg-btn flex-1 px-2.5 py-2 text-[12px] flex items-center justify-center gap-1.5 no-underline"
                  >
                    <Download size={12} />
                    {fmt === 'suricata' ? 'Suricata' : fmt === 'winfw' ? 'Windows FW' : fmt}
                  </a>
                  <button
                    onClick={() => copyRule(blockItem, fmt)}
                    className="dg-btn px-2.5 py-2 text-[12px] cursor-pointer"
                    title={`Copy ${fmt} rule`}
                    aria-label={`Copy ${fmt} rule`}
                  >
                    <Copy size={12} />
                  </button>
                </div>
              ))}
            </div>
            <div className="mono text-[10.5px] text-center" style={{ color: 'var(--text-3)' }}>
              advisory_only: true · executed: false · zero return path
            </div>
          </div>
        </div>
      )}

      {/* 3-Step "How It Works" Modal */}
      {howOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center p-4"
          style={{ background: 'rgba(0,0,0,0.5)' }}
          onClick={() => setHowOpen(false)}
        >
          <div
            className="dg-card w-full max-w-lg p-5 space-y-4"
            onClick={(e) => e.stopPropagation()}
            role="dialog"
            aria-label="How DiodeGuard works"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-[15px] font-semibold">How DiodeGuard Works</h3>
              <button onClick={() => setHowOpen(false)} className="dg-btn p-1.5 cursor-pointer" aria-label="Close modal">
                <X size={14} />
              </button>
            </div>
            <div className="space-y-3">
              {[
                ['1. Network Traffic', 'Your Wi-Fi or gateway sends a copy of packet headers (time, size, IP address, domain name).'],
                ['2. One-Way Read-Only Glass', 'Data only enters in one direction. DiodeGuard cannot send anything back, decrypt HTTPS, or store message contents.'],
                ['3. Plain-English Alerts', 'Six smart detectors spot floods, scans, strange DNS names, and check-ins — hiding normal Wi-Fi noise automatically.'],
              ].map(([title, body]) => (
                <div key={title} className="rounded-lg p-3" style={{ background: 'var(--surface-2)' }}>
                  <div className="text-[13px] font-semibold">{title}</div>
                  <div className="text-[12px] mt-0.5 leading-relaxed" style={{ color: 'var(--text-2)' }}>{body}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
