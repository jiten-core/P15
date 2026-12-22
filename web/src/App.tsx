import { useEffect, useRef, useState } from 'react'
import {
  ChevronDown,
  ChevronRight,
  Moon,
  Pause,
  Play,
  RotateCcw,
  Search,
  Shield,
  Sun,
  Upload,
} from 'lucide-react'
import { api } from './api'
import { AlertsTab } from './components/AlertsTab'
import { BenchmarkTab } from './components/BenchmarkTab'
import { CommandPalette } from './components/CommandPalette'
import { MLTab } from './components/MLTab'
import { MonitorTab } from './components/MonitorTab'
import { TrafficTab } from './components/TrafficTab'
import type { OverviewResponse, TabId } from './types'

const TABS: { id: TabId; label: string }[] = [
  { id: 'monitor', label: 'Monitor' },
  { id: 'alerts', label: 'Alerts & Evidence' },
  { id: 'traffic', label: 'Traffic & Captures' },
  { id: 'ml', label: 'AI / ML Lab' },
  { id: 'benchmark', label: 'Benchmark & Safety' },
]

export function App() {
  const [dark, setDark] = useState<boolean>(() => localStorage.getItem('dg-theme') !== 'light')
  const [tab, setTab] = useState<TabId>('monitor')
  const [overview, setOverview] = useState<OverviewResponse | null>(null)
  const [timeWindow, setTimeWindow] = useState('all')
  const [multiSensorOnly, setMultiSensorOnly] = useState(false)
  const [sevFilters, setSevFilters] = useState<string[]>([])
  const [search, setSearch] = useState('')
  const [cmdOpen, setCmdOpen] = useState(false)
  const [advOpen, setAdvOpen] = useState(false)
  const [followFlowKey, setFollowFlowKey] = useState<string | null>(null)
  const [toast, setToast] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const flash = (msg: string) => {
    setToast(msg)
    window.setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 2400)
  }

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    localStorage.setItem('dg-theme', dark ? 'dark' : 'light')
  }, [dark])

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((o) => !o)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // Initial load + live Server-Sent Events stream (loopback 127.0.0.1 only).
  useEffect(() => {
    let active = true
    api.overview(timeWindow, multiSensorOnly).then((ov) => {
      if (active) setOverview(ov)
    })
    const es = new EventSource(
      `/api/stream?time_window=${encodeURIComponent(timeWindow)}&multi_sensor_only=${multiSensorOnly}`
    )
    es.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data) as OverviewResponse
        if (active) setOverview(parsed)
      } catch {
        // ignore transient frame error
      }
    }
    return () => {
      active = false
      es.close()
    }
  }, [timeWindow, multiSensorOnly])

  const handleTriage = async (alertId: string, label: string, note = '') => {
    await api.triage(alertId, label, note)
    setOverview(await api.overview(timeWindow, multiSensorOnly))
    flash(`Saved locally: ${label.replace('_', ' ')}`)
  }

  const handleMutePattern = async (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => {
    await api.mutePattern({ kind, value, threat_class: threatClass || null })
    setOverview(await api.overview(timeWindow, multiSensorOnly))
    flash(`Muted ${kind}=${value} (reversible)`)
  }

  const handleFollowFlow = (flowKey: string) => {
    setFollowFlowKey(flowKey)
    setTab('traffic')
  }

  const toggleSev = (s: string) => {
    setSevFilters((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]))
  }

  // Quiet neutral when healthy; colored dot ONLY when degraded/warning.
  const statusDot = (st: string) => {
    if (st === 'warn') return 'var(--high)'
    if (st === 'error' || st === 'down') return 'var(--crit)'
    if (st === 'ok') return 'var(--text-3)'
    return 'var(--border-strong)'
  }

  return (
    <div className="min-h-screen flex flex-col" style={{ background: 'var(--bg)', color: 'var(--text)' }}>
      {/* Single Compact Top App Bar (no profile icon, no fake version badge) */}
      <header
        className="h-12 px-3 flex items-center justify-between gap-2 sticky top-0 z-30"
        style={{ background: 'var(--sidebar)', borderBottom: '1px solid var(--border)' }}
      >
        <div className="flex items-center gap-2 shrink-0">
          <Shield size={16} />
          <span className="text-[13.5px] font-semibold tracking-tight">DiodeGuard</span>
          <span
            className="mono text-[9.5px] px-1.5 py-0.5 rounded uppercase inline-flex items-center gap-1.5"
            style={{ background: 'var(--surface-2)', border: '1px solid var(--border)', color: 'var(--text-2)' }}
          >
            <span
              className={`w-1.5 h-1.5 rounded-full ${overview?.replay.running ? 'animate-pulse' : ''}`}
              style={{ background: overview?.replay.running ? 'var(--ok)' : 'var(--text-3)' }}
            />
            {overview?.source.mode || 'LIVE NETWORK'} · 1-WAY
          </span>
        </div>

        {/* Real Sensor Health Strip (quiet neutral when healthy) */}
        <div className="hidden xl:flex items-center gap-3 text-[10.5px] mono overflow-hidden" style={{ color: 'var(--text-2)' }}>
          {(overview?.sensors || []).slice(0, 5).map((s) => (
            <span key={s.name} className="inline-flex items-center gap-1.5 whitespace-nowrap">
              <span className="w-1.5 h-1.5 rounded-full" style={{ background: statusDot(s.status) }} />
              <strong style={{ color: s.status === 'warn' ? 'var(--high)' : 'var(--text-2)', fontWeight: 500 }}>{s.name}</strong>
              <span style={{ color: 'var(--text-3)' }}>{s.detail}</span>
            </span>
          ))}
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span
            className="hidden sm:inline-block mono text-[9.5px] px-2 py-1 rounded uppercase tracking-wider"
            style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}
          >
            PASSIVE · NO DECRYPT · READ-ONLY
          </span>
          <button
            onClick={() => setCmdOpen(true)}
            className="dg-btn px-2 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer"
            aria-label="Quick search"
          >
            <Search size={12} /> <span className="hidden md:inline mono text-[10px]" style={{ color: 'var(--text-3)' }}>⌘K</span>
          </button>
          <button
            onClick={() => setDark((d) => !d)}
            className="dg-btn w-8 h-7 flex items-center justify-center cursor-pointer"
            aria-label="Toggle theme"
          >
            {dark ? <Sun size={13} /> : <Moon size={13} />}
          </button>
        </div>
      </header>

      {overview && overview.source.mode !== 'LIVE NETWORK' && (
        <div
          className="px-3 py-1.5 text-[10.5px] flex flex-wrap items-center gap-x-2 gap-y-0.5"
          style={{ background: 'var(--surface-2)', borderBottom: '1px solid var(--border-strong)', color: 'var(--text-2)' }}
          role="note"
          aria-label="Non-live source disclosure"
        >
          <span className="mono uppercase tracking-wider text-[9.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', color: 'var(--high)' }}>
            Not live production
          </span>
          <span>
            <strong>{overview.source.id === 'upload' ? 'Uploaded capture metadata' : overview.source.mode === 'LAB CORPUS' ? 'Lab corpus replay' : 'Demo / local replay'}:</strong>{' '}
            {overview.source.label} ({overview.source.filename}) — local test data, not a live production network.
          </span>
          <span style={{ color: 'var(--text-3)' }}>
            Demo traffic, uploaded capture metadata, and ML simulation results are local artifacts · no production-accuracy claim.
          </span>
        </div>
      )}

      <div className="flex-1 flex min-h-0">
        {/* Compact Sidebar */}
        <aside
          className="w-52 shrink-0 flex flex-col justify-between p-2.5 hidden md:flex"
          style={{ background: 'var(--sidebar)', borderRight: '1px solid var(--border)' }}
        >
          <div className="space-y-3.5">
            <div>
              <div className="text-[10px] uppercase tracking-wider px-1.5 mb-1" style={{ color: 'var(--text-3)' }}>Source</div>
              <div className="space-y-0.5">
                {(overview?.sources || []).map((src) => {
                  const active = overview?.source.id === src.id
                  return (
                    <button
                      key={src.id}
                      onClick={async () => {
                        const res = await api.selectSource(src.id)
                        setOverview(res.overview)
                        setFollowFlowKey(null)
                        flash(`Loaded ${src.label}`)
                      }}
                      className="w-full text-left px-2 py-1.5 rounded text-[12px] cursor-pointer truncate"
                      style={{
                        background: active ? 'var(--surface-2)' : 'transparent',
                        border: active ? '1px solid var(--border-strong)' : '1px solid transparent',
                        color: active ? 'var(--text)' : 'var(--text-2)',
                        fontWeight: active ? 500 : 400,
                      }}
                    >
                      {src.label}
                    </button>
                  )
                })}
                <button
                  onClick={() => fileRef.current?.click()}
                  className="w-full text-left px-2 py-1.5 rounded text-[12px] flex items-center gap-1.5 cursor-pointer"
                  style={{ color: 'var(--text-2)' }}
                >
                  <Upload size={12} /> Upload PCAP
                </button>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".pcap,.pcapng,.cap"
                  className="hidden"
                  onChange={async (e) => {
                    const f = e.target.files?.[0]
                    if (f) {
                      const res = await api.uploadCapture(f)
                      setOverview(res.overview)
                      flash(`Uploaded ${f.name}`)
                    }
                  }}
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <button
                onClick={async () => {
                  try {
                    await api.replayControl('load_latest_spool')
                    flash('Loaded latest spool')
                  } catch {
                    flash('No spool capture found')
                  }
                  setOverview(await api.overview(timeWindow, multiSensorOnly))
                }}
                className="dg-btn-primary w-full py-1.5 text-[11.5px] cursor-pointer"
              >
                Load latest spool
              </button>
              <div className="grid grid-cols-2 gap-1.5">
                <button
                  onClick={async () => {
                    await api.replayControl(overview?.replay.running ? 'pause' : 'play')
                    setOverview(await api.overview(timeWindow, multiSensorOnly))
                  }}
                  className="dg-btn py-1.5 text-[11px] flex items-center justify-center gap-1 cursor-pointer"
                >
                  {overview?.replay.running ? <Pause size={11} /> : <Play size={11} />}
                  {overview?.replay.running ? 'Pause' : 'Play'}
                </button>
                <button
                  onClick={async () => {
                    await api.replayControl('reset')
                    setOverview(await api.overview(timeWindow, multiSensorOnly))
                  }}
                  className="dg-btn py-1.5 text-[11px] flex items-center justify-center gap-1 cursor-pointer"
                >
                  <RotateCcw size={11} /> Reset
                </button>
              </div>
              <button onClick={() => setAdvOpen((o) => !o)} className="flex items-center gap-1 text-[10.5px] px-1 cursor-pointer" style={{ color: 'var(--text-3)' }}>
                {advOpen ? <ChevronDown size={11} /> : <ChevronRight size={11} />} Advanced ({overview?.replay.index ?? 0}/{overview?.replay.total_events ?? 0})
              </button>
              {advOpen && (
                <div className="space-y-1.5">
                  <div className="grid grid-cols-2 gap-1.5">
                    <button onClick={async () => { await api.replayControl('step', 10); setOverview(await api.overview(timeWindow, multiSensorOnly)) }} className="dg-btn py-1 text-[10.5px] cursor-pointer">Step +10</button>
                    <button onClick={async () => { await api.replayControl('finish'); setOverview(await api.overview(timeWindow, multiSensorOnly)) }} className="dg-btn py-1 text-[10.5px] cursor-pointer">Finish</button>
                  </div>
                  <div>
                    <div className="text-[10px] uppercase tracking-wider px-1 mb-1" style={{ color: 'var(--text-3)' }}>Speed · Events/tick</div>
                    <div className="flex gap-1">
                      {[1, 4, 8, 16, 32].map((n) => {
                        const active = (overview?.replay.tick_events ?? 8) === n
                        return (
                          <button
                            key={n}
                            onClick={async () => {
                              await api.replayControl('set_speed', n)
                              setOverview(await api.overview(timeWindow, multiSensorOnly))
                              flash(`Replay speed: ${n} events/tick`)
                            }}
                            className={active ? 'dg-btn-primary flex-1 py-0.5 text-[10px] mono cursor-pointer' : 'dg-btn flex-1 py-0.5 text-[10px] mono cursor-pointer'}
                          >
                            {n}
                          </button>
                        )
                      })}
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="space-y-2 pt-2" style={{ borderTop: '1px solid var(--border)' }}>
              <div className="text-[10px] uppercase tracking-wider px-1" style={{ color: 'var(--text-3)' }}>Severity</div>
              <div className="flex flex-wrap gap-1">
                {['critical', 'high', 'medium', 'low'].map((s) => {
                  const on = sevFilters.includes(s)
                  return (
                    <button
                      key={s}
                      onClick={() => toggleSev(s)}
                      className={on ? 'dg-btn-primary px-2 py-0.5 text-[10.5px] capitalize cursor-pointer' : 'dg-btn px-2 py-0.5 text-[10.5px] capitalize cursor-pointer'}
                    >
                      {s}
                    </button>
                  )
                })}
              </div>
              <label className="flex items-center justify-between px-1 pt-1 text-[11.5px] cursor-pointer" style={{ color: 'var(--text-2)' }}>
                <span>Multi-sensor only</span>
                <input type="checkbox" checked={multiSensorOnly} onChange={(e) => setMultiSensorOnly(e.target.checked)} />
              </label>
              <div className="pt-1">
                <div className="text-[10px] uppercase tracking-wider px-1 mb-1" style={{ color: 'var(--text-3)' }}>Time Window</div>
                <select
                  value={timeWindow}
                  onChange={(e) => setTimeWindow(e.target.value)}
                  className="dg-btn w-full px-2 py-1 text-[11px] mono outline-none"
                  aria-label="Sidebar time window"
                >
                  <option value="all">All events</option>
                  <option value="15m">Last 15m</option>
                  <option value="5m">Last 5m</option>
                  <option value="1m">Last 1m</option>
                </select>
              </div>
            </div>
          </div>

          <div className="pt-2.5 text-[10.5px] mono" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-3)' }}>
            0 sockets · 0 payloads stored
          </div>
        </aside>

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 flex flex-col">
          {/* Tab Strip */}
          <nav className="px-4 flex items-center gap-4 overflow-x-auto" style={{ borderBottom: '1px solid var(--border)' }}>
            {TABS.map((t) => {
              const active = tab === t.id
              return (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className="py-2.5 text-[12.5px] whitespace-nowrap cursor-pointer"
                  style={{
                    color: active ? 'var(--text)' : 'var(--text-3)',
                    fontWeight: active ? 500 : 400,
                    borderBottom: active ? '2px solid var(--accent)' : '2px solid transparent',
                  }}
                >
                  {t.label}
                </button>
              )
            })}
          </nav>

          <div className="flex-1 p-3.5 max-w-[1440px] w-full mx-auto">
            {tab === 'monitor' && overview && (
              <MonitorTab
                data={overview}
                onTriage={handleTriage}
                onMutePattern={handleMutePattern}
                onFollowFlow={handleFollowFlow}
                onCopy={flash}
                timeWindow={timeWindow}
                onTimeWindow={setTimeWindow}
              />
            )}
            {tab === 'alerts' && (
              <AlertsTab
                severityFilter={sevFilters.join(',')}
                multiSensorOnly={multiSensorOnly}
                timeWindow={timeWindow}
                search={search}
                onClearSearch={() => setSearch('')}
                onTriage={handleTriage}
                onMutePattern={handleMutePattern}
                onFollowFlow={handleFollowFlow}
                onCopy={flash}
              />
            )}
            {tab === 'traffic' && (
              <TrafficTab
                initialFollowFlow={followFlowKey}
                onClearFollowFlow={() => setFollowFlowKey(null)}
              />
            )}
            {tab === 'ml' && <MLTab />}
            {tab === 'benchmark' && <BenchmarkTab />}
          </div>

          <footer className="px-4 py-2 text-[10.5px] mono" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-3)' }}>
            DiodeGuard · passive metadata-only monitor · 127.0.0.1 loopback · local metrics are not field accuracy claims.
          </footer>
        </main>
      </div>

      {toast && (
        <div
          className="fixed bottom-4 right-4 z-50 mono text-[11px] px-3 py-2 rounded shadow-lg"
          style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', color: 'var(--text)' }}
        >
          {toast}
        </div>
      )}

      <CommandPalette open={cmdOpen} onClose={() => setCmdOpen(false)} onNavigate={setTab} onSearch={setSearch} />
    </div>
  )
}
export default App
