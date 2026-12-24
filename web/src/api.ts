import type {
  AlertItem,
  AllowlistResponse,
  BenchmarkResponse,
  FlowStreamResponse,
  IncidentsResponse,
  MLResponse,
  OverviewResponse,
  StorageResponse,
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
  togglePublicWifiPreset: (enabled: boolean) =>
    req<{ ok: boolean; public_wifi_preset_enabled: boolean; count: number; overview: OverviewResponse }>(
      '/api/allowlist/preset/public-wifi',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ enabled }),
      }
    ),
  selectProfile: (profile: 'standard' | 'balanced_live' | 'public_high_noise') =>
    req<{ ok: boolean; detection_profile: string; overview: OverviewResponse }>('/api/profile/select', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ profile }),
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
  storage: () => req<StorageResponse>('/api/storage'),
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
  getLLMConfig: () =>
    req<{
      enabled: boolean
      provider: string
      base_url: string
      model: string
      timeout: number
      api_key_set: boolean
      api_key_preview: string
      presets: Record<string, { label: string; base_url: string; model: string }>
      outside_core: boolean
      advisory_only: boolean
      payloads_sent: boolean
    }>('/api/llm/config'),
  saveLLMConfig: (payload: {
    enabled: boolean
    provider: string
    base_url: string
    model: string
    api_key?: string
    clear_key?: boolean
  }) =>
    req<{ ok: boolean; enabled: boolean; provider: string; base_url: string; model: string; api_key_set: boolean; api_key_preview: string }>(
      '/api/llm/config',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      }
    ),
  deleteLLMConfig: () => req<{ ok: boolean }>('/api/llm/config', { method: 'DELETE' }),
  testLLMConnection: () =>
    req<{ ok: boolean; reply: string; model: string; advisory_only: boolean }>('/api/llm/test', { method: 'POST' }),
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
  const total = Math.round(sec)
  const m = Math.floor(total / 60)
  const s = total % 60
  return s > 0 ? `${m}m ${s}s` : `${m}m`
}

export function fmtHostPort(host?: string | null, port?: number | null): string {
  const h = host || '?'
  const p = port !== null && port !== undefined ? String(port) : '-'
  if (h.includes(':') && !h.startsWith('[')) return `[${h}]:${p}`
  return `${h}:${p}`
}

export function buildFullAlertRecord(a: Record<string, unknown>): Record<string, unknown> {
  return {
    schema_version: a.schema_version ?? '1.0',
    timestamp: a.timestamp,
    first_seen: a.first_seen ?? a.timestamp,
    last_seen: a.last_seen ?? a.timestamp,
    duration_s: a.duration_s ?? 0,
    flow_id: a.flow_id,
    flow_key: a.flow_key,
    src_ip: a.src_ip,
    src_port: a.src_port,
    dst_ip: a.dst_ip,
    dst_port: a.dst_port,
    threat_class: a.threat_class,
    mitre_attack: a.mitre_attack,
    severity: a.highest_severity ?? a.severity,
    confidence: a.confidence,
    confidence_semantics: a.confidence_semantics ?? 'heuristic_score_uncalibrated',
    detector_id: a.detector_id,
    model_version: a.model_version ?? 'heuristics-v0.1',
    source_id: a.source_id,
    sensor_badge: a.sensor_badge,
    repeat_count: a.repeat_count ?? 1,
    deduplication_key: a.deduplication_key,
    deduplication_status: a.deduplication_status ?? 'new',
    triage_state: a.triage_state ?? a.triage_status ?? 'open',
    policy_status: a.policy_status ?? 'active',
    explanation: a.explanation,
    evidence_features: a.evidence_features ?? {},
    missing_fields: a.missing_fields ?? [],
    metadata_only: true,
    payload_decrypted: false,
    advisory_only: true,
    ...(a.prev_hash ? { prev_hash: a.prev_hash } : {}),
  }
}
