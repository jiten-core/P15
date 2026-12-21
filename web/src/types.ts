export type TabId = 'monitor' | 'alerts' | 'traffic' | 'ml' | 'benchmark'

export interface SourceInfo {
  id: string
  label: string
  mode: string
  path: string
  size_bytes: number
  filename: string
}

export interface SensorStatus {
  name: string
  status: 'ok' | 'warn' | 'idle' | 'off' | string
  detail: string
}

export interface ThreatCard {
  threat_class: string
  title: string
  mitre: string
  alerts: number
  severity: string
  metrics: [string, string][]
  spark_kind: 'area' | 'bars' | 'spikes' | 'dots' | string
  spark_points: number[]
}

export interface AlertItem {
  id: string
  feedback_key: string
  timestamp: string
  flow_id: string
  threat_class: string
  short_class: string
  mitre_attack: string
  severity: string
  confidence: number
  confidence_semantics?: string
  detector_id: string
  model_version?: string
  source_id?: string
  src_ip?: string
  dst_ip?: string
  src_port?: number | null
  dst_port?: number | null
  tls_fingerprint?: string | null
  tls_ja4?: string | null
  tls_ja3s?: string | null
  sensor_badge: string
  multi_sensor_confirmed: boolean
  policy_status?: string
  policy_reason?: string
  triage_status: string
  triage_note?: string
  deduplication_status?: string
  deduplication_key?: string
  explanation?: string
  evidence_features?: Record<string, unknown>
  metadata_only: boolean
  payload_decrypted: boolean
  advisory_mitigation?: {
    suggested_nftables: string
    suggested_iptables: string
    suggested_suricata: string
    suggested_windows_firewall: string
  }
}

export interface OverviewResponse {
  source: SourceInfo
  sources: SourceInfo[]
  replay: {
    running: boolean
    index: number
    total_events: number
    finished: boolean
    truncated: boolean
    adapter_format: string
    fixture_error: string | null
  }
  sensors: SensorStatus[]
  kpis: {
    throughput_eps: number
    mbps: number
    packets_seen: number
    parse_errors: number
    dropped_events: number
    active_alerts: number
    total_alerts: number
    multi_sensor_confirmed: number
    dedup_suppressed: number
    allowlist_rules: number
    policy_muted: number
    baseline_state: string
    p95_latency_ms: number | null
    p50_latency_ms: number | null
    tracked_keys: number
    max_keys: number
  }
  cascade: {
    stage1_evaluated?: number
    stage1_hits?: number
    ml_bypassed?: number
    stage2_escalated?: number
    ml_bypass_rate_pct?: number
    stage1_latency_ms_p50?: number | null
    stage1_latency_ms_p95?: number | null
  }
  timeline: {
    rate: { timestamp: string; epoch: number | null; events_per_second: number }[]
    alerts: { timestamp: string; epoch: number | null; severity: string; confidence: number; threat_class: string; flow_id: string }[]
  }
  threat_cards: ThreatCard[]
  selected_incident: AlertItem | null
  consensus_feed: AlertItem[]
  metadata_only: boolean
  payload_decrypted: boolean
  no_inline_enforcement: boolean
}

export interface PacketRow {
  index: number
  timestamp: string
  flow_id: string
  protocol: string
  src_ip: string
  src_port: number | null
  dst_ip: string
  dst_port: number | null
  bytes_out: number | null
  bytes_in: number | null
  packets: number | null
  query_name?: string | null
  tls_version?: string | null
  tls_ja4?: string | null
  tls_fingerprint?: string | null
  tls_ja3s?: string | null
  alerts: number
  dissection: {
    frame: Record<string, unknown>
    network: Record<string, unknown>
    transport: Record<string, unknown>
    application: Record<string, unknown>
    linked_alerts: AlertItem[]
  }
}

export interface TrafficResponse {
  format_label: string
  total_events: number
  matched_events: number
  display_filter: string
  summary: Record<string, unknown>
  top_destinations: Record<string, unknown>[]
  packets: PacketRow[]
  metadata_only: boolean
  payload_decrypted: boolean
  payload_bytes_stored: number
}

export interface MLResponse {
  bundle_dir: string
  bundle_present: boolean
  report: Record<string, unknown>
  dga_gbdt: Record<string, unknown> | null
  exfil_iforest: Record<string, unknown> | null
  cascade: Record<string, unknown>
  last_scoring: {
    records_scored: number
    records_flagged: number
    heuristic_overlap: number
    heuristic_flows: number
    confidence_semantics: string
    flagged_sample: Record<string, unknown>[]
  } | null
  production_accuracy_claim: boolean
  threat_order: string[]
}

export interface BenchmarkResponse {
  reports: Record<string, Record<string, unknown> | null>
  safety: Record<string, unknown>
  production_accuracy_claim: boolean
}
