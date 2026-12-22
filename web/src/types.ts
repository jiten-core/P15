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
  incident_id?: string
  feedback_key: string
  timestamp: string
  first_seen?: string
  last_seen?: string
  duration_s?: number
  repeat_count?: number
  alert_count?: number
  alert_ids?: string[]
  flow_id: string
  flow_key?: string
  threat_class: string
  short_class: string
  mitre_attack: string
  severity: string
  highest_severity?: string
  confidence: number
  confidence_semantics?: string
  detector_id: string
  model_version?: string
  source_id?: string
  src_ip?: string
  dst_ip?: string
  src_port?: number | null
  dst_port?: number | null
  query_name?: string | null
  tls_fingerprint?: string | null
  tls_ja4?: string | null
  tls_ja3s?: string | null
  sensor_badge: string
  sensor_sources?: string[]
  tool_agreement_count?: number
  multi_sensor_confirmed: boolean
  policy_status?: string
  policy_reason?: string | null
  muted_reason?: string | null
  muted_rule_id?: string | null
  triage_status: string
  triage_state?: string
  triage_note?: string
  deduplication_status?: string
  deduplication_key?: string
  explanation?: string
  triggered_rule?: string
  why_it_fired?: string
  suggested_next_step?: string
  why_summary?: string
  baseline_learning?: boolean
  risk_score?: number
  missing_fields?: string[]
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

export interface IncidentsResponse {
  tab: string
  tab_counts: {
    actionable: number
    baseline_learning?: number
    muted: number
    escalated: number
    all: number
  }
  count: number
  total_alerts: number
  incidents: AlertItem[]
  metadata_only: boolean
  payload_decrypted: boolean
}

export interface AllowlistRule {
  id: string
  kind: 'cidr' | 'domain' | 'port' | 'ja4' | string
  value: string
  threat_class?: string | null
  note?: string
  created_at?: string
}

export interface AllowlistResponse {
  path: string
  rules: AllowlistRule[]
  count: number
  public_wifi_preset_enabled?: boolean
  network_action_taken: boolean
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
    tick_events?: number
  }
  sensors: SensorStatus[]
  kpis: {
    throughput_eps: number
    mbps: number
    packets_seen: number
    parse_errors: number
    dropped_events: number
    active_alerts: number
    active_incidents?: number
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
  protocol_mix?: ProtocolHierarchyItem[]
  alerts_by_class?: { threat_class: string; label: string; count: number }[]
  detection_profile?: 'standard' | 'balanced_live' | 'public_high_noise' | string
  sensitivity_profile?: string
  public_wifi_preset_enabled?: boolean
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
  flow_key?: string
  protocol: string
  src_ip: string
  src_port: number | null
  dst_ip: string
  dst_port: number | null
  bytes_out: number | null
  bytes_in: number | null
  packets: number | null
  delta_t_ms?: number
  duration_ms?: number | null
  tcp_flags?: string | null
  syn_ratio?: number | null
  query_name?: string | null
  record_type?: string | null
  tls_version?: string | null
  tls_sni?: string | null
  tls_ja4?: string | null
  tls_fingerprint?: string | null
  tls_ja3s?: string | null
  alerts: number
  row_tag?: 'alert' | 'rare' | 'tls' | 'quic' | 'dns' | 'syn' | 'plain' | string
  info_summary?: string
  packet_sizes?: number[]
  dissection: {
    frame: Record<string, unknown>
    network: Record<string, unknown>
    transport: Record<string, unknown>
    application: Record<string, unknown>
    linked_alerts: AlertItem[]
  }
}

export interface ProtocolHierarchyItem {
  protocol: string
  count: number
  pct: number
}

export interface ConversationItem {
  flow_key: string
  src_ip: string
  dst_ip: string
  src_port: number | null
  dst_port: number | null
  protocol: string
  packets: number
  bytes_out: number
  bytes_in: number
  alerts: number
}

export interface TrafficRatePoint {
  timestamp: string
  epoch: number
  events: number
  events_per_second: number
  bytes_out: number | null
  bytes_in: number | null
}

export interface TrafficDnsPoint {
  timestamp: string | null
  flow_id: string | null
  query_length: number
  query_entropy: number | null
}

export interface TrafficFanoutPoint {
  timestamp: string
  src_ip: string
  unique_hosts: number
  unique_ports: number
}

export interface TrafficBeaconPoint {
  timestamp: string
  pair: string
  interarrival_mean_s: number
  interarrival_cv: number
}

export interface TrafficAnalytics {
  note: string
  max_points: number
  span_seconds: number
  bucket_seconds: number
  rate_trend: TrafficRatePoint[]
  dns_trend: TrafficDnsPoint[]
  dns_stats: {
    events: number
    max_query_length: number | null
    max_query_entropy: number | null
  }
  fanout: TrafficFanoutPoint[]
  fanout_stats: {
    max_unique_hosts: number
    max_unique_ports: number
  }
  beacon_intervals: TrafficBeaconPoint[]
}

export interface TrafficResponse {
  mode?: 'packets' | 'flows' | string
  format_label: string
  total_events: number
  matched_events: number
  display_filter: string
  filter_valid?: boolean
  filter_error?: string | null
  filter_hints?: string[]
  protocol_hierarchy?: ProtocolHierarchyItem[]
  top_conversations?: ConversationItem[]
  summary: Record<string, unknown>
  top_destinations: Record<string, unknown>[]
  analytics?: TrafficAnalytics
  packets: PacketRow[]
  metadata_only: boolean
  payload_decrypted: boolean
  payload_bytes_stored: number
}

export interface FlowStreamResponse {
  flow_key: string
  packet_count: number
  total_bytes_out: number
  total_bytes_in: number
  packet_sizes: number[]
  stream: {
    seq: number
    timestamp: string
    flow_id: string
    src_ip: string
    src_port: number | null
    dst_ip: string
    dst_port: number | null
    protocol: string
    tcp_flags?: string | null
    bytes_out: number | null
    bytes_in: number | null
    delta_t_ms: number
    tls_ja4?: string | null
    tls_version?: string | null
    query_name?: string | null
    info_summary?: string
    alerts: number
  }[]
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

export interface StorageItem {
  label: string
  kind: 'file' | 'dir' | string
  path: string
  exists: boolean
  files: number
  size_bytes: number
  purpose: string
}

export interface StorageResponse {
  root: string
  local_only: boolean
  payload_bytes_stored: number
  items: StorageItem[]
}
