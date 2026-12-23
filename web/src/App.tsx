import { useEffect, useRef, useState } from 'react'
import {
  AlertCircle,
  ChevronDown,
  ChevronRight,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
  Pause,
  Play,
  Radio,
  RotateCcw,
  Search,
  Shield,
  Sun,
  Upload,
  X,
} from 'lucide-react'
import { api } from './api'
import { AlertsTab } from './components/AlertsTab'
import { BenchmarkTab } from './components/BenchmarkTab'
import { CommandPalette } from './components/CommandPalette'
import { MLTab } from './components/MLTab'
import { MonitorTab } from './components/MonitorTab'
import { SimpleView } from './components/SimpleView'
import { TrafficTab } from './components/TrafficTab'
import type { OverviewResponse, TabId } from './types'

const TABS: { id: TabId; label: string }[] = [
  { id: 'monitor', label: 'Monitor' },
  { id: 'alerts', label: 'Alerts & Evidence' },
  { id: 'traffic', label: 'Traffic & Captures' },
  { id: 'ml', label: 'AI / ML Lab' },
  { id: 'benchmark', label: 'Benchmark & Safety' },
]

interface ToastState {
  msg: string
  undoLabel?: string
  onUndo?: () => Promise<void>
}

function readUrlState() {
  const sp = new URLSearchParams(window.location.search)
  const rawTab = sp.get('tab') as TabId | null
  const tab: TabId = rawTab && TABS.some((t) => t.id === rawTab) ? rawTab : 'monitor'
  const filter = sp.get('filter') || ''
  const source = sp.get('source') || ''
  const profile = sp.get('profile') || ''
  const windowParam = sp.get('window') || 'all'
  const rawView = sp.get('view')
  const viewParam: 'simple' | 'expert' | null = rawView === 'simple' || rawView === 'expert' ? rawView : null
  return { tab, filter, source, profile, windowParam, viewParam }
}

export function App() {
  const initUrl = readUrlState()
  const [dark, setDark] = useState<boolean>(() => localStorage.getItem('dg-theme') !== 'light')
  const [viewMode, setViewMode] = useState<'simple' | 'expert'>(() => {
    if (initUrl.viewParam) return initUrl.viewParam
    return localStorage.getItem('dg-view-mode') === 'simple' ? 'simple' : 'expert'
  })
  const [tab, setTab] = useState<TabId>(initUrl.tab)
  const [overview, setOverview] = useState<OverviewResponse | null>(null)
  const [timeWindow, setTimeWindow] = useState(initUrl.windowParam)
  const [multiSensorOnly, setMultiSensorOnly] = useState(false)
  const [sevFilters, setSevFilters] = useState<string[]>([])
  const [search, setSearch] = useState('')
  const [threatClassJump, setThreatClassJump] = useState<string>('')
  const [trafficFilterJump, setTrafficFilterJump] = useState<string>(initUrl.filter)
  const [followFlowKey, setFollowFlowKey] = useState<string | null>(null)
  const [cmdOpen, setCmdOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const [advOpen, setAdvOpen] = useState(false)
  const [moreSourcesOpen, setMoreSourcesOpen] = useState(false)
  const [sidebarOpen, setSidebarOpen] = useState<boolean>(() => window.innerWidth >= 1120)
  const [sensorMenuOpen, setSensorMenuOpen] = useState(false)
  const [sseState, setSseState] = useState<'live' | 'reconnecting' | 'paused'>('reconnecting')
  const [apiError, setApiError] = useState<string | null>(null)
  const [toast, setToast] = useState<ToastState | null>(null)
  const toastTimer = useRef<number | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  const initialSourceApplied = useRef(false)

  const flash = (msg: string, undo?: { label: string; fn: () => Promise<void> }) => {
    if (toastTimer.current) window.clearTimeout(toastTimer.current)
    setToast({ msg, undoLabel: undo?.label, onUndo: undo?.fn })
    toastTimer.current = window.setTimeout(() => setToast(null), undo ? 5000 : 2600)
  }

  useEffect(() => {
    document.documentElement.classList.toggle('dark', dark)
    localStorage.setItem('dg-theme', dark ? 'dark' : 'light')
  }, [dark])

  // Sync active view, tab, source, profile, traffic filter & time window to URL query params.
  useEffect(() => {
    localStorage.setItem('dg-view-mode', viewMode)
    const sp = new URLSearchParams(window.location.search)
    sp.set('view', viewMode)
    sp.set('tab', tab)
    if (overview?.source?.id && overview.source.id !== 'none') sp.set('source', overview.source.id)
    if (overview?.detection_profile) sp.set('profile', overview.detection_profile)
    if (trafficFilterJump) sp.set('filter', trafficFilterJump)
    else sp.delete('filter')
    if (timeWindow !== 'all') sp.set('window', timeWindow)
    else sp.delete('window')
    const next = `${window.location.pathname}?${sp.toString()}`
    if (next !== `${window.location.pathname}${window.location.search}`) {
      window.history.replaceState(null, '', next)
    }
  }, [viewMode, tab, overview?.source?.id, overview?.detection_profile, trafficFilterJump, timeWindow])

  // Handle browser back/forward
  useEffect(() => {
    const onPop = () => {
      const s = readUrlState()
      setTab(s.tab)
      setTrafficFilterJump(s.filter)
      setTimeWindow(s.windowParam)
    }
    window.addEventListener('popstate', onPop)
    return () => window.removeEventListener('popstate', onPop)
  }, [])

  // Global keyboard shortcuts (Cmd+K, '/' focus search/filter, Esc close menus)
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null
      const typing = target && (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT')
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault()
        setCmdOpen((o) => !o)
      } else if (e.key === '/' && !typing) {
        e.preventDefault()
        const filterEl = document.querySelector<HTMLInputElement>('input[aria-label="Display filter"]')
        if (filterEl) filterEl.focus()
        else setCmdOpen(true)
      } else if (e.key === '?' && !typing) {
        e.preventDefault()
        setHelpOpen((o) => !o)
      } else if (e.key === 'Escape') {
        setSensorMenuOpen(false)
        setCmdOpen(false)
        setHelpOpen(false)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // Initial load + optional URL ?source=... + live SSE stream
  useEffect(() => {
    let active = true
    const bootstrap = async () => {
      try {
        if (!initialSourceApplied.current && (initUrl.source || initUrl.profile)) {
          initialSourceApplied.current = true
          try {
            let latest: OverviewResponse | null = null
            if (initUrl.source) {
              latest = (await api.selectSource(initUrl.source)).overview
            }
            if (
              initUrl.profile === 'standard' ||
              initUrl.profile === 'balanced_live' ||
              initUrl.profile === 'public_high_noise'
            ) {
              latest = (await api.selectProfile(initUrl.profile)).overview
            }
            if (active && latest) setOverview(latest)
            setApiError(null)
            return
          } catch {
            // fall through to current overview
          }
        }
        initialSourceApplied.current = true
        const ov = await api.overview(timeWindow, multiSensorOnly)
        if (active) {
          setOverview(ov)
          setApiError(null)
        }
      } catch (err) {
        if (active) setApiError(`API error: ${err instanceof Error ? err.message : `Unable to reach ${window.location.host}`}`)
      }
    }
    bootstrap()

    const es = new EventSource(
      `/api/stream?time_window=${encodeURIComponent(timeWindow)}&multi_sensor_only=${multiSensorOnly}`
    )
    es.onopen = () => {
      if (active) setSseState('live')
    }
    es.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data) as OverviewResponse
        if (active) {
          setOverview(parsed)
          setSseState('live')
          setApiError(null)
        }
      } catch {
        // ignore malformed transient frame
      }
    }
    es.onerror = () => {
      if (active) setSseState('reconnecting')
    }
    return () => {
      active = false
      es.close()
    }
  }, [timeWindow, multiSensorOnly])

  const handleTriage = async (alertId: string, label: string, note = '') => {
    try {
      await api.triage(alertId, label, note)
      setOverview(await api.overview(timeWindow, multiSensorOnly))
      if (label === 'false_positive') {
        flash('Marked false positive', {
          label: 'Undo',
          fn: async () => {
            await api.triage(alertId, 'open', 'undone')
            setOverview(await api.overview(timeWindow, multiSensorOnly))
            flash('Reopened incident')
          },
        })
      } else {
        flash(`Saved: ${label.replace('_', ' ')}`)
      }
    } catch (err) {
      setApiError(`Triage failed: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const handleMutePattern = async (kind: 'cidr' | 'domain' | 'port' | 'ja4', value: string, threatClass?: string | null) => {
    try {
      const res = await api.mutePattern({ kind, value, threat_class: threatClass || null })
      const ruleId = res.rule?.id
      setOverview(await api.overview(timeWindow, multiSensorOnly))
      flash(`Muted ${kind}=${value}`, ruleId ? {
        label: 'Undo',
        fn: async () => {
          await api.deleteAllowlist(ruleId)
          setOverview(await api.overview(timeWindow, multiSensorOnly))
          flash(`Unmuted ${kind}=${value}`)
        },
      } : undefined)
    } catch (err) {
      setApiError(`Mute failed: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const handleSelectProfile = async (profile: 'standard' | 'balanced_live' | 'public_high_noise') => {
    try {
      const res = await api.selectProfile(profile)
      setOverview(res.overview)
      flash(`Profile: ${profile}`)
    } catch (err) {
      setApiError(`Profile error: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const handleTogglePublicPreset = async (enabled: boolean) => {
    try {
      const res = await api.togglePublicWifiPreset(enabled)
      setOverview(res.overview)
      flash(
        enabled ? 'Enabled Public Wi-Fi allowlist preset' : 'Removed Public Wi-Fi allowlist preset',
        {
          label: 'Undo',
          fn: async () => {
            const rev = await api.togglePublicWifiPreset(!enabled)
            setOverview(rev.overview)
            flash('Reverted Public Wi-Fi preset')
          },
        }
      )
    } catch (err) {
      setApiError(`Preset error: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const handleSelectSource = async (sourceId: string, label?: string) => {
    try {
      const res = await api.selectSource(sourceId)
      setOverview(res.overview)
      setFollowFlowKey(null)
      setApiError(null)
      if (label) flash(`Loaded ${label}`)
    } catch (err) {
      setApiError(`Source error: ${err instanceof Error ? err.message : String(err)}`)
    }
  }

  const handleFollowFlow = (flowKey: string) => {
    setFollowFlowKey(flowKey)
    setTab('traffic')
  }

  const handleJumpClass = (threatClass: string) => {
    setThreatClassJump(threatClass)
    setTab('alerts')
  }

  const handleJumpTrafficFilter = (expr: string) => {
    setTrafficFilterJump(expr)
    setTab('traffic')
  }

  const toggleSev = (s: string) => {
    setSevFilters((prev) => (prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]))
  }

  const sensors = overview?.sensors || []
  const degradedCount = sensors.filter((s) => s.status === 'warn' || s.status === 'error' || s.status === 'down').length
  const configuredSidecars = sensors.filter((s) => s.name !== 'disk' && s.status !== 'idle').length
  const sensorPillLabel =
    degradedCount > 0
      ? `${degradedCount} degraded`
      : configuredSidecars === 0
      ? 'Core Only'
      : 'Sensors OK'
  const replayActive = Boolean(overview?.replay.running || overview?.source.id === 'live_network')
  const statusDot = (st: string) => {
    if (st === 'warn') return 'var(--high)'
    if (st === 'error' || st === 'down') return 'var(--crit)'
    if (st === 'ok') return 'var(--text-3)'
    return 'var(--border-strong)'
  }

  return (
    <div className="min-h-screen flex flex-col" style={{ background: 'var(--bg)', color: 'var(--text)' }}>
      {/* Clean Single Top App Bar */}
      <header
        className="h-12 px-3.5 flex items-center justify-between gap-2 sticky top-0 z-30"
        style={{ background: 'var(--sidebar)', borderBottom: '1px solid var(--border)' }}
      >
        <div className="flex items-center gap-2 shrink-0">
          <button
            onClick={() => setSidebarOpen((o) => !o)}
            className="dg-btn w-7 h-7 flex items-center justify-center cursor-pointer"
            aria-label={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
            title={sidebarOpen ? 'Collapse sidebar' : 'Expand sidebar'}
          >
            {sidebarOpen ? <PanelLeftClose size={13} /> : <PanelLeftOpen size={13} />}
          </button>
          <Shield size={16} />
          <span className="text-[13.5px] font-semibold tracking-tight">DiodeGuard</span>
          <span
            className="mono text-[9.5px] px-1.5 py-0.5 rounded uppercase"
            style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}
          >
            {overview?.source.mode || 'IDLE'}
          </span>
          {/* Visible SSE Connection Pill (separate from replay playback state) */}
          <span
            className="hidden sm:inline-flex items-center gap-1 mono text-[9.5px] px-1.5 py-0.5 rounded"
            style={{ color: sseState === 'reconnecting' ? 'var(--high)' : 'var(--text-3)' }}
            title="Live connection to local API stream (127.0.0.1)"
          >
            <Radio size={10} className={sseState === 'reconnecting' ? 'animate-pulse' : ''} />
            {sseState === 'reconnecting' ? 'Reconnecting…' : 'SSE Live'}
          </span>
          {overview && !replayActive && overview.source.id !== 'none' && (
            <span
              className="hidden md:inline-flex items-center mono text-[9.5px] px-1.5 py-0.5 rounded"
              style={{ background: 'var(--surface-2)', color: 'var(--text-3)' }}
              title="Replay playback is paused (connection is still live)"
            >
              Paused
            </span>
          )}
        </div>

        {/* Right Header Controls: View Toggle · Single Sensor Pill · Single Time Window · Passive Pill · Cmd+K · Theme */}
        <div className="flex items-center gap-2 shrink-0">
          <div
            className="inline-flex items-center rounded-md p-0.5"
            style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}
            role="group"
            aria-label="Dashboard view mode"
          >
            <button
              onClick={() => setViewMode('simple')}
              className="px-2 py-0.5 text-[10.5px] font-medium rounded cursor-pointer transition-colors"
              style={{
                background: viewMode === 'simple' ? 'var(--accent)' : 'transparent',
                color: viewMode === 'simple' ? 'var(--accent-fg)' : 'var(--text-3)',
              }}
            >
              Simple View
            </button>
            <button
              onClick={() => setViewMode('expert')}
              className="px-2 py-0.5 text-[10.5px] font-medium rounded cursor-pointer transition-colors"
              style={{
                background: viewMode === 'expert' ? 'var(--accent)' : 'transparent',
                color: viewMode === 'expert' ? 'var(--accent-fg)' : 'var(--text-3)',
              }}
            >
              Expert View
            </button>
          </div>
          <div className="relative">
            <button
              onClick={() => setSensorMenuOpen((o) => !o)}
              className="dg-btn px-2 py-1 text-[10.5px] mono inline-flex items-center gap-1.5 cursor-pointer"
              aria-label="Sensor health details"
            >
              <span
                className="w-1.5 h-1.5 rounded-full"
                style={{ background: degradedCount > 0 ? 'var(--high)' : 'var(--text-3)' }}
              />
              {sensorPillLabel}
            </button>
            {sensorMenuOpen && (
              <div
                className="absolute right-0 top-full mt-1.5 w-64 rounded-lg p-2.5 z-40 shadow-xl space-y-1.5"
                style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)' }}
              >
                <div className="text-[10px] uppercase tracking-wider px-1" style={{ color: 'var(--text-3)' }}>
                  Passive Sidecar &amp; Local Health
                </div>
                {sensors.map((s) => (
                  <div key={s.name} className="flex items-center justify-between gap-2 px-1 py-1 text-[11px] mono">
                    <span className="inline-flex items-center gap-1.5">
                      <span className="w-1.5 h-1.5 rounded-full" style={{ background: statusDot(s.status) }} />
                      <span style={{ color: 'var(--text)' }}>{s.name}</span>
                    </span>
                    <span className="truncate max-w-[130px]" style={{ color: 'var(--text-3)' }} title={s.detail}>
                      {s.detail}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          <select
            value={timeWindow}
            onChange={(e) => setTimeWindow(e.target.value)}
            className="dg-btn px-2 py-1 text-[11px] mono outline-none cursor-pointer"
            aria-label="Time window"
          >
            <option value="all">All events</option>
            <option value="15m">Last 15m</option>
            <option value="5m">Last 5m</option>
            <option value="1m">Last 1m</option>
          </select>

          <span
            className="hidden xl:inline-block mono text-[9.5px] px-2 py-1 rounded uppercase tracking-wider"
            style={{ background: 'var(--surface-2)', color: 'var(--text-3)' }}
          >
            PASSIVE · NO DECRYPT · READ-ONLY
          </span>
          <button
            onClick={() => setCmdOpen(true)}
            className="dg-btn px-2 py-1 text-[11px] flex items-center gap-1.5 cursor-pointer"
            aria-label="Quick search"
            title="Quick search (⌘K or /)"
          >
            <Search size={12} /> <span className="hidden md:inline mono text-[10px]" style={{ color: 'var(--text-3)' }}>⌘K</span>
          </button>
          <button
            onClick={() => setDark((d) => !d)}
            className="dg-btn w-7 h-7 flex items-center justify-center cursor-pointer"
            aria-label="Toggle theme"
          >
            {dark ? <Sun size={13} /> : <Moon size={13} />}
          </button>
        </div>
      </header>

      {apiError && (
        <div
          className="px-4 py-1.5 flex items-center justify-between text-[11.5px] mono"
          style={{ background: 'var(--surface-2)', borderBottom: '1px solid var(--crit)', color: 'var(--crit)' }}
          role="alert"
        >
          <span className="inline-flex items-center gap-1.5"><AlertCircle size={13} /> {apiError}</span>
          <button onClick={() => setApiError(null)} className="cursor-pointer" aria-label="Dismiss error"><X size={13} /></button>
        </div>
      )}

      <div className="flex-1 flex min-h-0">
        {/* Collapsible Minimal Sidebar */}
        {sidebarOpen && (
          <aside
            className="w-48 shrink-0 flex flex-col justify-between p-2.5"
            style={{ background: 'var(--sidebar)', borderRight: '1px solid var(--border)' }}
          >
            <div className="space-y-4">
              <div>
                <div className="text-[10px] uppercase tracking-wider px-2 mb-1.5" style={{ color: 'var(--text-3)' }}>Source</div>
                <div className="space-y-0.5">
                  {(overview?.sources || [])
                    .filter((src) => src.id === 'live_network' || src.id === 'demo_fixture')
                    .map((src) => {
                      const active = overview?.source.id === src.id
                      const displayLabel = src.id === 'demo_fixture' ? 'Full 6-Class Demo' : src.label
                      return (
                        <button
                          key={src.id}
                          onClick={() => {
                            if (src.id === 'live_network' && timeWindow === 'all') setTimeWindow('1m')
                            else if (src.id === 'demo_fixture' && timeWindow !== 'all') setTimeWindow('all')
                            void handleSelectSource(src.id, displayLabel)
                          }}
                          className="w-full text-left px-2 py-1.5 rounded-md text-[12px] cursor-pointer truncate transition-colors"
                          style={{
                            background: active ? 'var(--surface-2)' : 'transparent',
                            color: active ? 'var(--text)' : 'var(--text-2)',
                            fontWeight: active ? 500 : 400,
                          }}
                        >
                          {displayLabel}
                        </button>
                      )
                    })}
                  <button
                    onClick={() => fileRef.current?.click()}
                    className="w-full text-left px-2 py-1.5 rounded-md text-[12px] flex items-center gap-1.5 cursor-pointer"
                    style={{ color: 'var(--text-2)' }}
                  >
                    <Upload size={12} /> Upload PCAP
                  </button>
                  {(overview?.sources || []).some((src) => src.id !== 'live_network' && src.id !== 'demo_fixture') && (
                    <button
                      onClick={() => setMoreSourcesOpen((o) => !o)}
                      className="w-full text-left px-2 py-1 text-[10.5px] flex items-center gap-1 cursor-pointer"
                      style={{ color: 'var(--text-3)' }}
                    >
                      {moreSourcesOpen ? <ChevronDown size={11} /> : <ChevronRight size={11} />} More sources
                    </button>
                  )}
                  {moreSourcesOpen &&
                    (overview?.sources || [])
                      .filter((src) => src.id !== 'live_network' && src.id !== 'demo_fixture')
                      .map((src) => {
                        const active = overview?.source.id === src.id
                        return (
                          <button
                            key={src.id}
                            onClick={() => void handleSelectSource(src.id, src.label)}
                            className="w-full text-left pl-4 pr-2 py-1 rounded-md text-[11.5px] cursor-pointer truncate transition-colors"
                            style={{
                              background: active ? 'var(--surface-2)' : 'transparent',
                              color: active ? 'var(--text)' : 'var(--text-3)',
                              fontWeight: active ? 500 : 400,
                            }}
                          >
                            {src.label}
                          </button>
                        )
                      })}
                  <input
                    ref={fileRef}
                    type="file"
                    accept=".pcap,.pcapng,.cap"
                    className="hidden"
                    onChange={async (e) => {
                      const f = e.target.files?.[0]
                      if (f) {
                        try {
                          const res = await api.uploadCapture(f)
                          setOverview(res.overview)
                          flash(`Uploaded ${f.name}`)
                        } catch (err) {
                          setApiError(`Upload failed: ${err instanceof Error ? err.message : String(err)}`)
                        }
                      }
                    }}
                  />
                </div>
              </div>

              <div className="space-y-1.5 px-0.5">
                <div className="grid grid-cols-2 gap-1.5">
                  <button
                    onClick={async () => {
                      await api.replayControl(overview?.replay.running ? 'pause' : 'play')
                      setOverview(await api.overview(timeWindow, multiSensorOnly))
                    }}
                    className="dg-btn-primary py-1.5 text-[11px] flex items-center justify-center gap-1 cursor-pointer"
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
                {overview?.sources.some((s) => s.id === 'live_spool') && (
                  <button
                    onClick={async () => {
                      try {
                        await api.replayControl('load_latest_spool')
                        setOverview(await api.overview(timeWindow, multiSensorOnly))
                        flash('Loaded latest spool capture')
                      } catch {
                        flash('No live spool capture found yet — start capture_spool.py or choose a sample source')
                      }
                    }}
                    className="dg-btn w-full py-1.5 text-[11px] cursor-pointer"
                    title="Data-diode mode: load the newest rotated .pcapng file dropped into var/spool/"
                  >
                    Load latest spool
                  </button>
                )}
                <button onClick={() => setAdvOpen((o) => !o)} className="flex items-center gap-1 text-[10.5px] px-1 pt-0.5 cursor-pointer" style={{ color: 'var(--text-3)' }}>
                  {advOpen ? <ChevronDown size={11} /> : <ChevronRight size={11} />} Advanced ({overview?.replay.index ?? 0}/{overview?.replay.total_events ?? 0})
                </button>
                {advOpen && (
                  <div className="space-y-1.5">
                    <div className="grid grid-cols-2 gap-1.5">
                      <button onClick={async () => { await api.replayControl('step', 10); setOverview(await api.overview(timeWindow, multiSensorOnly)) }} className="dg-btn py-1 text-[10.5px] cursor-pointer">Step +10</button>
                      <button onClick={async () => { await api.replayControl('finish'); setOverview(await api.overview(timeWindow, multiSensorOnly)) }} className="dg-btn py-1 text-[10.5px] cursor-pointer">Finish</button>
                    </div>
                  </div>
                )}
              </div>

              <div className="space-y-2 pt-3" style={{ borderTop: '1px solid var(--border)' }}>
                <div className="text-[10px] uppercase tracking-wider px-2" style={{ color: 'var(--text-3)' }}>Profile</div>
                <div className="flex flex-wrap gap-1 px-1" role="group" aria-label="Detection profile presets">
                  {([
                    ['balanced_live', 'Home Wi-Fi'],
                    ['public_high_noise', 'Public Wi-Fi'],
                    ['standard', 'Demo'],
                  ] as const).map(([val, lbl]) => {
                    const active = (overview?.detection_profile || overview?.sensitivity_profile || 'balanced_live') === val
                    return (
                      <button
                        key={val}
                        onClick={() => void handleSelectProfile(val)}
                        className={active ? 'dg-btn-primary px-2 py-1 text-[10.5px] cursor-pointer' : 'dg-btn px-2 py-1 text-[10.5px] cursor-pointer'}
                        title={`Switch detection profile to ${val}`}
                      >
                        {lbl}
                      </button>
                    )
                  })}
                </div>
                <label className="flex items-center justify-between px-2 pt-0.5 text-[11px] cursor-pointer" style={{ color: 'var(--text-2)' }}>
                  <span title="Audited, reversible allowlist for multicast, mDNS/SSDP/LLMNR, DHCP, NTP, and top CDN eTLD+1.">Public Wi-Fi preset</span>
                  <input
                    type="checkbox"
                    checked={Boolean(overview?.public_wifi_preset_enabled)}
                    onChange={(e) => void handleTogglePublicPreset(e.target.checked)}
                  />
                </label>
              </div>

              <div className="space-y-2 pt-3" style={{ borderTop: '1px solid var(--border)' }}>
                <div className="text-[10px] uppercase tracking-wider px-2" style={{ color: 'var(--text-3)' }}>Severity</div>
                <div className="flex flex-wrap gap-1 px-1">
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
                <label className="flex items-center justify-between px-2 pt-1 text-[11.5px] cursor-pointer" style={{ color: 'var(--text-2)' }}>
                  <span title="Filter to alerts corroborated by ≥2 passive sensors (e.g. DiodeGuard + Suricata)">Multi-sensor only</span>
                  <input type="checkbox" checked={multiSensorOnly} onChange={(e) => setMultiSensorOnly(e.target.checked)} />
                </label>
              </div>
            </div>

            <div className="pt-2.5 text-[10.5px] mono px-1" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-3)' }}>
              0 sockets · 0 payloads
            </div>
          </aside>
        )}

        {/* Main Workspace */}
        <main className="flex-1 min-w-0 flex flex-col">
          {viewMode === 'expert' && (
            <nav className="px-5 flex items-center gap-5 overflow-x-auto" style={{ borderBottom: '1px solid var(--border)' }}>
              {TABS.map((t) => {
                const active = tab === t.id
                return (
                  <button
                    key={t.id}
                    onClick={() => setTab(t.id)}
                    className="py-2.5 text-[12.5px] whitespace-nowrap cursor-pointer transition-colors"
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
          )}

          <div className="flex-1 px-5 py-4 max-w-[1440px] w-full mx-auto">
            {!overview ? (
              <div className="space-y-4">
                <div className="dg-skeleton h-16 w-full" />
                <div className="grid grid-cols-1 lg:grid-cols-[2.2fr_1fr] gap-4">
                  <div className="dg-skeleton h-[280px]" />
                  <div className="dg-skeleton h-[280px]" />
                </div>
              </div>
            ) : viewMode === 'simple' && overview.source.id !== 'none' ? (
              <SimpleView
                data={overview}
                onTriage={handleTriage}
                onSwitchExpert={() => setViewMode('expert')}
                onCopy={(msg) => flash(msg)}
              />
            ) : overview.source.id === 'none' && tab === 'monitor' ? (
              <div className="dg-card p-10 text-center space-y-4 my-6">
                <div className="text-[16px] font-semibold">No capture source loaded yet</div>
                <div className="text-[12.5px]" style={{ color: 'var(--text-3)' }}>
                  Choose a passive local source below to start streaming metadata (zero payloads stored).
                </div>
                <div className="flex flex-wrap justify-center gap-2.5 pt-1">
                  {overview.sources.some((s) => s.id === 'live_network') && (
                    <button onClick={() => handleSelectSource('live_network', 'Live Network')} className="dg-btn-primary px-4 py-2 text-[12.5px] cursor-pointer">
                      Start Live Capture
                    </button>
                  )}
                  {overview.sources.some((s) => s.id === 'live_spool') && (
                    <button onClick={() => handleSelectSource('live_spool', 'Live Spool')} className="dg-btn px-4 py-2 text-[12.5px] cursor-pointer">
                      Load Live Spool
                    </button>
                  )}
                  {overview.sources.some((s) => s.id === 'wire_demo') && (
                    <button onClick={() => handleSelectSource('wire_demo', 'Wire Demo')} className="dg-btn px-4 py-2 text-[12.5px] cursor-pointer">
                      Load Wire Demo
                    </button>
                  )}
                  {overview.sources.some((s) => s.id === 'heavy_corpus') && (
                    <button onClick={() => handleSelectSource('heavy_corpus', 'Heavy Lab Corpus')} className="dg-btn px-4 py-2 text-[12.5px] cursor-pointer">
                      Load Heavy Lab Corpus
                    </button>
                  )}
                  {overview.sources.some((s) => s.id === 'demo_fixture') && (
                    <button onClick={() => handleSelectSource('demo_fixture', 'Demo Fixture')} className="dg-btn px-4 py-2 text-[12.5px] cursor-pointer">
                      Load Demo Fixture
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <>
                {tab === 'monitor' && (
                  <MonitorTab
                    data={overview}
                    onTriage={handleTriage}
                    onMutePattern={handleMutePattern}
                    onFollowFlow={handleFollowFlow}
                    onJumpClass={handleJumpClass}
                    onJumpTrafficFilter={handleJumpTrafficFilter}
                    onResetTimeline={async () => {
                      await api.replayControl('reset')
                      setOverview(await api.overview(timeWindow, multiSensorOnly))
                      flash('Timeline cleared')
                    }}
                    onCopy={flash}
                  />
                )}
                {tab === 'alerts' && (
                  <AlertsTab
                    severityFilter={sevFilters.join(',')}
                    threatClassFilter={threatClassJump}
                    onClearThreatClass={() => setThreatClassJump('')}
                    multiSensorOnly={multiSensorOnly}
                    timeWindow={timeWindow}
                    search={search}
                    onClearSearch={() => setSearch('')}
                    onTriage={handleTriage}
                    onMutePattern={handleMutePattern}
                    onTogglePublicPreset={handleTogglePublicPreset}
                    onFollowFlow={handleFollowFlow}
                    onCopy={flash}
                  />
                )}
                {tab === 'traffic' && (
                  <TrafficTab
                    initialFollowFlow={followFlowKey}
                    onClearFollowFlow={() => setFollowFlowKey(null)}
                    initialFilter={trafficFilterJump}
                    onFilterChange={setTrafficFilterJump}
                  />
                )}
                {tab === 'ml' && <MLTab />}
                {tab === 'benchmark' && <BenchmarkTab />}
              </>
            )}
          </div>

          <footer className="px-5 py-2 text-[10.5px] mono" style={{ borderTop: '1px solid var(--border)', color: 'var(--text-3)' }}>
            DiodeGuard · passive metadata-only · 127.0.0.1 loopback · local metrics are not field accuracy claims.
          </footer>
        </main>
      </div>

      {toast && (
        <div
          className="fixed bottom-4 right-4 z-50 mono text-[11.5px] px-3.5 py-2 rounded-lg shadow-xl flex items-center gap-3"
          style={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', color: 'var(--text)' }}
        >
          <span>{toast.msg}</span>
          {toast.undoLabel && toast.onUndo && (
            <button
              onClick={async () => {
                const fn = toast.onUndo!
                setToast(null)
                await fn()
              }}
              className="dg-btn-primary px-2 py-0.5 text-[10.5px] cursor-pointer"
            >
              {toast.undoLabel}
            </button>
          )}
        </div>
      )}

      <CommandPalette
        open={cmdOpen}
        onClose={() => setCmdOpen(false)}
        onNavigate={setTab}
        onSearch={setSearch}
        onJumpTraffic={setTrafficFilterJump}
      />

      {helpOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" onClick={() => setHelpOpen(false)}>
          <div className="dg-card w-full max-w-md p-5 space-y-3 shadow-2xl" onClick={(e) => e.stopPropagation()} role="dialog" aria-label="Keyboard Shortcuts">
            <div className="flex items-center justify-between">
              <h3 className="text-[14px] font-semibold">Keyboard Shortcuts</h3>
              <button onClick={() => setHelpOpen(false)} className="dg-btn p-1 cursor-pointer" aria-label="Close shortcuts"><X size={13} /></button>
            </div>
            <div className="space-y-1.5 text-[12px]">
              {[
                ['⌘K / Ctrl+K', 'Open quick command palette'],
                ['/', 'Focus traffic filter or search'],
                ['j / k', 'Next / previous incident (opens drawer)'],
                ['a', 'Acknowledge selected incident'],
                ['x', 'Mark selected incident as False Positive'],
                ['e', 'Escalate selected incident'],
                ['m', 'Mute pattern (reversible allowlist)'],
                ['f', 'Follow Flow in Traffic & Captures'],
                ['?', 'Toggle this shortcuts guide'],
                ['Esc', 'Close active drawer or dialog'],
              ].map(([k, desc]) => (
                <div key={k} className="flex items-center justify-between py-1" style={{ borderBottom: '1px solid var(--border)' }}>
                  <span style={{ color: 'var(--text-2)' }}>{desc}</span>
                  <kbd className="mono text-[10.5px] px-1.5 py-0.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }}>{k}</kbd>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
export default App
