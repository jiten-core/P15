import type { AlertItem, BenchmarkResponse, MLResponse, OverviewResponse, TrafficResponse } from './types'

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
  traffic: (displayFilter = '', limit = 200) =>
    req<TrafficResponse>(`/api/traffic?display_filter=${encodeURIComponent(displayFilter)}&limit=${limit}`),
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
