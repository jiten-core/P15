import { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import type { TabId } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  onNavigate: (tab: TabId) => void
  onSearch: (q: string) => void
  onJumpTraffic?: (expr: string) => void
}

const ITEMS: { label: string; hint: string; tab: TabId; query?: string }[] = [
  { label: 'Go to Monitor', hint: 'Overview & live timeline', tab: 'monitor' },
  { label: 'Go to Alerts & Evidence', hint: 'Correlated feed & mitigation packs', tab: 'alerts' },
  { label: 'Go to Traffic & Captures', hint: 'Wireshark-style metadata explorer', tab: 'traffic' },
  { label: 'Go to AI / ML Lab', hint: 'Shipped ML bundle, GBDT & cascade', tab: 'ml' },
  { label: 'Go to Benchmark & Safety', hint: 'MAWI 2025, safety contract', tab: 'benchmark' },
  { label: 'Filter alerts: ddos', hint: 'DDoS Flood · T1498', tab: 'alerts', query: 'ddos' },
  { label: 'Filter alerts: c2_beaconing', hint: 'C2 Beaconing · T1071', tab: 'alerts', query: 'c2_beaconing' },
  { label: 'Filter alerts: dga_dns_tunnelling', hint: 'DGA / DNS Tunnel · T1568.002', tab: 'alerts', query: 'dga_dns_tunnelling' },
  { label: 'Filter alerts: encrypted_session_anomaly', hint: 'Encrypted TLS Anomaly · T1573', tab: 'alerts', query: 'encrypted_session_anomaly' },
  { label: 'Filter alerts: reconnaissance', hint: 'Port / Host Scan · T1046', tab: 'alerts', query: 'reconnaissance' },
  { label: 'Filter alerts: data_exfiltration', hint: 'Data Exfiltration · T1048', tab: 'alerts', query: 'data_exfiltration' },
]

export function CommandPalette({ open, onClose, onNavigate, onSearch, onJumpTraffic }: Props) {
  const [q, setQ] = useState('')
  const [activeIdx, setActiveIdx] = useState(0)

  useEffect(() => {
    if (open) {
      setQ('')
      setActiveIdx(0)
    }
  }, [open])

  if (!open) return null
  const low = q.toLowerCase().trim()
  const matches = ITEMS.filter(
    (i) => i.label.toLowerCase().includes(low) || i.hint.toLowerCase().includes(low)
  )
  const clampedIdx = Math.min(activeIdx, Math.max(0, matches.length - 1))

  const activate = (item: (typeof ITEMS)[number]) => {
    if (item.query !== undefined) onSearch(item.query)
    onNavigate(item.tab)
    onClose()
  }

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-24 bg-black/60" onClick={onClose}>
      <div className="dg-card w-full max-w-lg overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2 px-3 py-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
          <Search size={14} style={{ color: 'var(--text-3)' }} />
          <input
            autoFocus
            value={q}
            onChange={(e) => {
              setQ(e.target.value)
              setActiveIdx(0)
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') {
                onClose()
              } else if (e.key === 'ArrowDown') {
                e.preventDefault()
                setActiveIdx((i) => Math.min(matches.length - 1, i + 1))
              } else if (e.key === 'ArrowUp') {
                e.preventDefault()
                setActiveIdx((i) => Math.max(0, i - 1))
              } else if (e.key === 'Enter') {
                e.preventDefault()
                if (matches[clampedIdx]) {
                  activate(matches[clampedIdx])
                } else if (q.trim()) {
                  onSearch(q.trim())
                  onNavigate('alerts')
                  onClose()
                }
              }
            }}
            placeholder="Jump to tab, threat class, or search alerts / IPs…"
            className="flex-1 bg-transparent text-[13px] outline-none"
          />
          <kbd className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ border: '1px solid var(--border)', color: 'var(--text-3)' }}>ESC</kbd>
        </div>
        <div className="max-h-72 overflow-auto py-1">
          {matches.map((item, idx) => (
            <button
              key={item.label}
              onClick={() => activate(item)}
              onMouseEnter={() => setActiveIdx(idx)}
              className="w-full px-3 py-2 text-left flex items-center justify-between cursor-pointer"
              style={{
                borderBottom: '1px solid var(--border)',
                background: idx === clampedIdx ? 'var(--surface-2)' : 'transparent',
              }}
            >
              <span className="text-[12.5px] font-medium">{item.label}</span>
              <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>{item.hint}</span>
            </button>
          ))}
          {low && onJumpTraffic && (
            <button
              onClick={() => {
                onJumpTraffic(q.trim())
                onNavigate('traffic')
                onClose()
              }}
              className="w-full px-3 py-2 text-left flex items-center justify-between cursor-pointer"
              style={{ borderBottom: '1px solid var(--border)', color: 'var(--text-2)' }}
            >
              <span className="text-[12.5px]">Filter Traffic by &ldquo;{q.trim()}&rdquo;</span>
              <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>Traffic &amp; Captures</span>
            </button>
          )}
          {matches.length === 0 && !low && (
            <div className="px-3 py-4 text-[12px] text-center" style={{ color: 'var(--text-3)' }}>
              No matching commands.
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
