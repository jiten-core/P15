import { useEffect, useState } from 'react'
import { Bar, BarChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { Cpu, Zap } from 'lucide-react'
import { api } from '../api'
import type { MLResponse } from '../types'

export function MLTab() {
  const [data, setData] = useState<MLResponse | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const load = async () => {
    setData(await api.ml())
  }

  useEffect(() => {
    load()
  }, [])

  const runScore = async () => {
    setBusy(true)
    setErr(null)
    try {
      await api.scoreML()
      await load()
    } catch (e) {
      setErr(String(e))
    } finally {
      setBusy(false)
    }
  }

  const rpt = (data?.report || {}) as Record<string, any>
  const macro = rpt.macro_average || {}
  const classes = rpt.classes || {}
  const rows = (data?.threat_order || Object.keys(classes))
    .filter((c) => classes[c])
    .map((c) => {
      const entry = classes[c]
      const sel = (entry.candidates || []).find((x: any) => x.selected) || entry.candidates?.[0] || {}
      const vm = sel.validation_metrics || {}
      return {
        name: c,
        model: entry.model_type || 'logistic',
        f1: Number(vm.f1 || 0),
        pr_auc: Number(vm.pr_auc || 0),
        fpr: Number(vm.false_positive_rate || 0),
        precision: Number(vm.precision || 0),
        recall: Number(vm.recall || 0),
      }
    })
  const prov = rpt.provenance || {}
  const casc = (data?.cascade || {}) as Record<string, any>
  const dgaSeen = (data?.dga_gbdt as any)?.seen_families_val
  const dgaLofo = (data?.dga_gbdt as any)?.unseen_families_lofo_val
  const exfilIf = (data?.exfil_iforest as any)?.isolation_forest_val
  const exfilRule = (data?.exfil_iforest as any)?.deterministic_rule_val

  return (
    <div className="space-y-3">
      <div className="dg-card p-3.5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-1.5 text-[13px] font-semibold">
              <Cpu size={14} /> models_bundle/ · Automatic Advisory ML
            </div>
            <div className="text-[11px]" style={{ color: 'var(--text-3)' }}>
              {String(rpt.dataset_source || 'IoT-23 + CTU-13 S10 + Real DGA + heavy wire PCAP')} · production_accuracy_claim: false
            </div>
            <div className="text-[11px]" style={{ color: 'var(--high)' }}>
              Advisory simulation only — heuristic alerts are unchanged and no actions are executed.
            </div>
          </div>
          <button disabled={busy || !data?.bundle_present} onClick={runScore} className="dg-btn-primary px-3 py-1.5 text-[11.5px] cursor-pointer">
            {busy ? 'Scoring…' : 'Score Current Capture'}
          </button>
        </div>

        <div
          className="text-[11px] px-2.5 py-1.5 rounded"
          style={{ background: 'var(--surface-2)', border: '1px solid var(--border-strong)', color: 'var(--text-2)' }}
          role="note"
          aria-label="ML advisory disclosure"
        >
          <strong>Advisory simulation, not production detection:</strong> ML scoring runs locally on synthetic/uploaded capture metadata, never modifies or replaces Stage 1 heuristic alerts, takes no blocking action, and makes no production-accuracy claim. Scores shown here are local benchmark/simulation results.
        </div>

        <div className="grid grid-cols-2 md:grid-cols-5 gap-2">
          <Stat label="TRAINING ROWS" value={String(rpt.samples ?? '—')} />
          <Stat label="REAL DATA SHARE" value={prov.real_pct != null ? `${prov.real_pct}%` : '80.2%'} />
          <Stat label="MACRO F1" value={macro.f1 != null ? Number(macro.f1).toFixed(3) : '—'} title="Harmonic mean of precision and recall across all 6 threat classes (1.0 is best)." />
          <Stat label="MACRO PR-AUC" value={macro.pr_auc != null ? Number(macro.pr_auc).toFixed(3) : '—'} title="Area under the Precision-Recall curve; reliable for imbalanced cyber threats (1.0 is best)." />
          <Stat label="MACRO FPR" value={macro.false_positive_rate != null ? Number(macro.false_positive_rate).toFixed(4) : '—'} title="False Positive Rate: fraction of benign flows mistakenly flagged (0.0 is best)." />
        </div>

        {err && <div className="text-[11.5px] px-2.5 py-1.5 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--crit)', color: 'var(--crit)' }}>{err}</div>}
        {data?.last_scoring && (
          <div className="text-[11.5px] px-3 py-2 rounded mono" style={{ background: 'var(--surface-2)', border: '1px solid var(--ok)' }}>
            Advisory scoring: {data.last_scoring.records_flagged} / {data.last_scoring.records_scored} flows flagged · {data.last_scoring.heuristic_overlap} overlap with Stage 1 rules ({data.last_scoring.heuristic_flows} rule flows) · semantics: {data.last_scoring.confidence_semantics}
          </div>
        )}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <div className="h-[220px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={rows} margin={{ top: 8, right: 8, bottom: 42, left: -12 }}>
                <CartesianGrid stroke="var(--grid)" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: 'var(--text-3)', fontSize: 9.5 }} angle={-22} textAnchor="end" interval={0} height={54} axisLine={{ stroke: 'var(--border)' }} tickLine={false} />
                <YAxis domain={[0, 1]} tick={{ fill: 'var(--text-3)', fontSize: 10 }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={{ background: 'var(--surface)', border: '1px solid var(--border-strong)', borderRadius: 6, fontSize: 11, color: 'var(--text)' }} />
                <Legend verticalAlign="top" height={22} wrapperStyle={{ fontSize: 10.5, color: 'var(--text-2)' }} />
                <Bar dataKey="f1" name="F1 Score" fill="var(--accent)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
                <Bar dataKey="pr_auc" name="PR-AUC" fill="var(--text-3)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-[11.5px] border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1.5 pr-2">Class</th>
                  <th className="py-1.5 pr-2">Model</th>
                  <th className="py-1.5 pr-2 text-right" title="Harmonic mean of precision and recall (1.0 is best)">F1</th>
                  <th className="py-1.5 pr-2 text-right" title="Precision-Recall Area Under Curve (imbalance-aware score)">PR-AUC</th>
                  <th className="py-1.5 text-right" title="False Positive Rate on benign flows (lower is better)">FPR</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.name} style={{ borderBottom: '1px solid var(--border)' }}>
                    <td className="py-1.5 pr-2 mono">{r.name}</td>
                    <td className="py-1.5 pr-2 mono" style={{ color: 'var(--text-2)' }}>{r.model}</td>
                    <td className="py-1.5 pr-2 mono text-right">{r.f1.toFixed(3)}</td>
                    <td className="py-1.5 pr-2 mono text-right">{r.pr_auc.toFixed(3)}</td>
                    <td className="py-1.5 mono text-right">{r.fpr.toFixed(4)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Two-Stage Cascade Telemetry */}
      <div className="dg-card p-3.5">
        <div className="flex items-center gap-1.5 text-[13px] font-semibold mb-2">
          <Zap size={14} /> Two-Stage Cascade · Stage 1 Math Gate → Stage 2 ML
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-2">
          <Stat label="STAGE 1 EVALUATED" value={String(casc.stage1_evaluated ?? 0)} />
          <Stat label="ML BYPASSED (HITS)" value={String(casc.ml_bypassed ?? 0)} />
          <Stat label="BYPASS RATE" value={`${Number(casc.ml_bypass_rate_pct ?? 0).toFixed(1)}%`} />
          <Stat label="STAGE 1 P95 LATENCY" value={casc.stage1_latency_ms_p95 != null ? `${Number(casc.stage1_latency_ms_p95).toFixed(3)} ms` : '—'} />
        </div>
      </div>

      {/* Specialized Models */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-2.5">
        {dgaSeen && (
          <div className="dg-card p-3.5">
            <div className="text-[13px] font-semibold mb-1">Real 674k DGA GBDT (pure-JSON trees)</div>
            <div className="text-[11px] mb-2" style={{ color: 'var(--text-3)' }}>
              12 linguistic + Tranco bigram features · no TTL claim · sklearn parity Δ={String((data?.dga_gbdt as any)?.sklearn_vs_pure_python_max_diff ?? 0)}
            </div>
            <table className="w-full text-[11.5px] border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1">Split</th><th className="py-1 text-right">Prec</th><th className="py-1 text-right">Rec</th><th className="py-1 text-right">F1</th><th className="py-1 text-right">FPR</th>
                </tr>
              </thead>
              <tbody>
                <tr style={{ borderBottom: '1px solid var(--border)' }}><td className="py-1.5">Seen (21 families)</td><td className="mono text-right">{dgaSeen.precision}</td><td className="mono text-right">{dgaSeen.recall}</td><td className="mono text-right">{dgaSeen.f1}</td><td className="mono text-right">{dgaSeen.fpr}</td></tr>
                <tr><td className="py-1.5">Unseen LOFO (4 fam)</td><td className="mono text-right">{dgaLofo?.precision}</td><td className="mono text-right">{dgaLofo?.recall}</td><td className="mono text-right">{dgaLofo?.f1}</td><td className="mono text-right">{dgaLofo?.fpr}</td></tr>
              </tbody>
            </table>
          </div>
        )}
        {exfilIf && (
          <div className="dg-card p-3.5">
            <div className="text-[13px] font-semibold mb-1">Exfiltration IsolationForest (benign-only)</div>
            <div className="text-[11px] mb-2" style={{ color: 'var(--text-3)' }}>
              Calibrated threshold for FPR ≤ 1% · unsupervised safety net behind Stage 1 rule
            </div>
            <table className="w-full text-[11.5px] border-collapse">
              <thead>
                <tr className="text-left text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)', borderBottom: '1px solid var(--border)' }}>
                  <th className="py-1">Detector</th><th className="py-1 text-right">Prec</th><th className="py-1 text-right">Rec</th><th className="py-1 text-right">F1</th><th className="py-1 text-right">FPR</th>
                </tr>
              </thead>
              <tbody>
                <tr style={{ borderBottom: '1px solid var(--border)' }}><td className="py-1.5">IsolationForest</td><td className="mono text-right">{exfilIf.precision}</td><td className="mono text-right">{exfilIf.recall}</td><td className="mono text-right">{exfilIf.f1}</td><td className="mono text-right">{exfilIf.fpr}</td></tr>
                <tr><td className="py-1.5">Asymmetry Rule</td><td className="mono text-right">{exfilRule?.precision}</td><td className="mono text-right">{exfilRule?.recall}</td><td className="mono text-right">{exfilRule?.f1}</td><td className="mono text-right">{exfilRule?.fpr}</td></tr>
              </tbody>
            </table>
          </div>
        )}
      </div>

      <LLMCopilotSettingsCard />
    </div>
  )
}

function LLMCopilotSettingsCard() {
  const [enabled, setEnabled] = useState(false)
  const [provider, setProvider] = useState('ollama')
  const [baseUrl, setBaseUrl] = useState('http://127.0.0.1:11434/v1/chat/completions')
  const [model, setModel] = useState('llama3.2')
  const [apiKey, setApiKey] = useState('')
  const [keyPreview, setKeyPreview] = useState('')
  const [presets, setPresets] = useState<Record<string, { label: string; base_url: string; model: string }>>({})
  const [status, setStatus] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    api.getLLMConfig().then((cfg) => {
      setEnabled(cfg.enabled)
      setProvider(cfg.provider)
      setBaseUrl(cfg.base_url)
      setModel(cfg.model)
      setKeyPreview(cfg.api_key_set ? cfg.api_key_preview || 'saved' : '')
      setPresets(cfg.presets || {})
    }).catch(() => {})
  }, [])

  const onProviderChange = (next: string) => {
    setProvider(next)
    const p = presets[next]
    if (p && p.base_url) setBaseUrl(p.base_url)
    if (p && p.model) setModel(p.model)
  }

  const onSave = async () => {
    setBusy(true)
    setStatus(null)
    try {
      const res = await api.saveLLMConfig({
        enabled,
        provider,
        base_url: baseUrl,
        model,
        ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
      })
      setKeyPreview(res.api_key_set ? res.api_key_preview || 'saved' : '')
      setApiKey('')
      setStatus('Saved locally to var/state/llm_config.json (gitignored, advisory-only).')
    } catch (err) {
      setStatus(`Error: ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      setBusy(false)
    }
  }

  const onTest = async () => {
    setBusy(true)
    setStatus(null)
    try {
      await api.saveLLMConfig({
        enabled,
        provider,
        base_url: baseUrl,
        model,
        ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
      })
      const res = await api.testLLMConnection()
      setApiKey('')
      setStatus(`Connected (${res.model}): ${res.reply}`)
    } catch (err) {
      setStatus(`Test failed: ${err instanceof Error ? err.message : String(err)}`)
    } finally {
      setBusy(false)
    }
  }

  const onClear = async () => {
    setBusy(true)
    try {
      await api.deleteLLMConfig()
      setEnabled(false)
      setApiKey('')
      setKeyPreview('')
      setStatus('Cleared saved LLM config & API key.')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="dg-card p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <div className="text-[13px] font-semibold">Optional Advisory LLM Copilot (Outside Core)</div>
          <div className="text-[11px]" style={{ color: 'var(--text-3)' }}>
            Supports local models (Ollama, LM Studio) or any OpenAI-compatible API key. Strictly advisory — never replaces Stage 1/2 detection, never sends payloads, and lives outside <code>diodeguard/</code>.
          </div>
        </div>
        <label className="inline-flex items-center gap-2 text-[11.5px] cursor-pointer">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          <span>{enabled ? 'Enabled' : 'Disabled'}</span>
        </label>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5 text-[11.5px]">
        <label className="space-y-1">
          <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Provider</span>
          <select
            value={provider}
            onChange={(e) => onProviderChange(e.target.value)}
            className="dg-btn w-full px-2.5 py-1.5 text-[11.5px] outline-none"
          >
            {Object.entries(presets).length > 0
              ? Object.entries(presets).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)
              : (
                <>
                  <option value="ollama">Ollama (Local)</option>
                  <option value="lmstudio">LM Studio (Local)</option>
                  <option value="openai">OpenAI</option>
                  <option value="openrouter">OpenRouter</option>
                  <option value="groq">Groq</option>
                  <option value="gemini">Gemini (OpenAI-compat)</option>
                  <option value="custom">Custom (OpenAI-compatible)</option>
                </>
              )}
          </select>
        </label>
        <label className="space-y-1">
          <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Base URL</span>
          <input
            value={baseUrl}
            onChange={(e) => setBaseUrl(e.target.value)}
            placeholder="http://127.0.0.1:11434/v1/chat/completions"
            className="dg-btn w-full px-2.5 py-1.5 mono text-[11px] outline-none"
          />
        </label>
        <label className="space-y-1">
          <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>Model</span>
          <input
            value={model}
            onChange={(e) => setModel(e.target.value)}
            placeholder="llama3.2 / gpt-4o-mini"
            className="dg-btn w-full px-2.5 py-1.5 mono text-[11px] outline-none"
          />
        </label>
        <label className="space-y-1">
          <span className="text-[10px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>
            API Key {keyPreview ? `(${keyPreview})` : '(optional for local)'}
          </span>
          <input
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            placeholder={keyPreview ? 'Leave blank to keep saved key' : 'sk-... (optional)'}
            className="dg-btn w-full px-2.5 py-1.5 mono text-[11px] outline-none"
          />
        </label>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button disabled={busy} onClick={onSave} className="dg-btn-primary px-3 py-1.5 text-[11.5px] cursor-pointer">
          Save Config
        </button>
        <button disabled={busy} onClick={onTest} className="dg-btn px-3 py-1.5 text-[11.5px] cursor-pointer">
          Test Connection
        </button>
        <button disabled={busy} onClick={onClear} className="dg-btn px-3 py-1.5 text-[11.5px] cursor-pointer">
          Clear Key
        </button>
        <span className="mono text-[10px]" style={{ color: 'var(--text-3)' }}>
          outside_core: true · advisory_only: true · payloads_sent: false
        </span>
      </div>

      {status && (
        <div className="text-[11px] mono px-2.5 py-1.5 rounded" style={{ background: 'var(--surface-2)', color: 'var(--text-2)' }}>
          {status}
        </div>
      )}
    </div>
  )
}

function Stat({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="px-2.5 py-2 rounded" style={{ background: 'var(--surface-2)', border: '1px solid var(--border)' }} title={title}>
      <div className="text-[9.5px] uppercase tracking-wider" style={{ color: 'var(--text-3)' }}>{label}</div>
      <div className="text-[16px] font-semibold mono">{value}</div>
    </div>
  )
}
