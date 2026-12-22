import type {
  AlertItem,
  AllowlistResponse,
  BenchmarkResponse,
  FlowStreamResponse,
  IncidentsResponse,
  MLResponse,
  OverviewResponse,
  TrafficResponse,
} from './types'

async function req<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init)
  if (!res.ok) {
    const txt = await res.text()
    throw new Error(txt || `${res.status} ${res.statusText}`)
  }
  return res.json() as Promise<T>
}

export const api = {
  overview: (timeWindow = 'all', multiSensorOnly = false) =>
    req<OverviewResponse>(`/api/overview?time_window=${encodeURIComponent(timeWindow)}&multi_sensor_only=${multiSensorOnly}`),
  alerts: (params: {
    severity?: string
    threat_class?: string
    multi_sensor_only?: boolean
    time_window?: string
    search?: string
  }) => {
    const qs = new URLSearchParams()
    if (params.severity) qs.set('severity', params.severity)
    if (params.threat_class) qs.set('threat_class', params.threat_class)
    if (params.multi_sensor_only) qs.set('multi_sensor_only', 'true')
    if (params.time_window) qs.set('time_window', params.time_window)
    if (params.search) qs.set('search', params.search)
    return req<{ total: number; count: number; alerts: AlertItem[] }>(`/api/alerts?${qs.toString()}`)
  },
  incidents: (params: {
    tab?: string
    severity?: string
    threat_class?: string
    multi_sensor_only?: boolean
    time_window?: string
    search?: string
  }) => {
    const qs = new URLSearchParams()
    if (params.tab) qs.set('tab', params.tab)
    if (params.severity) qs.set('severity', params.severity)
    if (params.threat_class) qs.set('threat_class', params.threat_class)
    if (params.multi_sensor_only) qs.set('multi_sensor_only', 'true')
    if (params.time_window) qs.set('time_window', params.time_window)
    if (params.search) qs.set('search', params.search)
    return req<IncidentsResponse>(`/api/incidents?${qs.toString()}`)
  },
  alertsExportUrl: (params: {
    severity?: string
    multi_sensor_only?: boolean
    time_window?: string
    search?: string
  }) => {
    const qs = new URLSearchParams()
    if (params.severity) qs.set('severity', params.severity)
    if (params.multi_sensor_only) qs.set('multi_sensor_only', 'true')
    if (params.time_window) qs.set('time_window', params.time_window)
    if (params.search) qs.set('search', params.search)
    return `/api/alerts/export/jsonl?${qs.toString()}`
  },
  allowlist: () => req<AllowlistResponse>('/api/allowlist'),
  mutePattern: (payload: { kind: 'cidr' | 'domain' | 'port' | 'ja4'; value: string; threat_class?: string | null; note?: string }) =>
    req<{ ok: boolean; rule: { id: string }; count: number; network_action_taken: boolean }>('/api/allowlist/mute', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  deleteAllowlist: (ruleId: string) =>
    req<{ ok: boolean; deleted_id: string; count: number }>(`/api/allowlist/${encodeURIComponent(ruleId)}`, {
      method: 'DELETE',
    }),
  traffic: (displayFilter = '', mode: 'packets' | 'flows' = 'packets', limit = 200) =>
    req<TrafficResponse>(
      `/api/traffic?filter=${encodeURIComponent(displayFilter)}&mode=${mode}&limit=${limit}`
    ),
  followFlow: (flowKey: string) =>
    req<FlowStreamResponse>(`/api/traffic/flow/${encodeURIComponent(flowKey)}`),
  ml: () => req<MLResponse>('/api/ml'),
  scoreML: () => req<MLResponse['last_scoring']>('/api/ml/score', { method: 'POST' }),
  benchmark: () => req<BenchmarkResponse>('/api/benchmark'),
  triage: (alertId: string, label: string, note = '') =>
    req<{ ok: boolean; network_action_taken: boolean }>('/api/triage', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ alert_id: alertId, label, note }),
    }),
  selectSource: (sourceId: string) =>
    req<{ ok: boolean; overview: OverviewResponse }>('/api/source/select', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ source_id: sourceId }),
    }),
  uploadCapture: async (file: File) => {
    const fd = new FormData()
    fd.append('file', file)
    return req<{ ok: boolean; overview: OverviewResponse }>('/api/source/upload', { method: 'POST', body: fd })
  },
  replayControl: (action: string, stepSize = 8) =>
    req<{ ok: boolean; running: boolean; index: number; total_events: number; finished: boolean }>('/api/replay/control', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action, step_size: stepSize }),
    }),
}

export function severityColor(sev: string): string {
  switch ((sev || '').toLowerCase()) {
    case 'critical': return 'var(--crit)'
    case 'high': return 'var(--high)'
    case 'medium': return 'var(--med)'
    default: return 'var(--text-3)'
  }
}

export function shortTime(ts?: string): string {
  if (!ts) return '—'
  if (ts.length >= 19 && ts.includes('T')) return ts.slice(11, 19)
  return ts.slice(-8)
}

export function fmtDuration(sec?: number): string {
  if (!sec || sec <= 0) return 'instant'
  if (sec < 60) return `${sec.toFixed(sec < 10 ? 1 : 0)}s`
  const m = Math.floor(sec / 60)
  const s = Math.round(sec % 60)
  return s > 0 ? `${m}m ${s}s` : `${m}m`
}
