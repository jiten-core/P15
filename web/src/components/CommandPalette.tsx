import { useEffect, useState } from 'react'
import { Search } from 'lucide-react'
import type { TabId } from '../types'

interface Props {
  open: boolean
  onClose: () => void
  onNavigate: (tab: TabId) => void
  onSearch: (q: string) => void
}

const ITEMS: { label: string; hint: string; tab: TabId; query?: string }[] = [
  { label: 'Go to Monitor', hint: 'Overview & live timeline', tab: 'monitor' },
  { label: 'Go to Alerts & Evidence', hint: 'Correlated feed & mitigation packs', tab: 'alerts' },
  { label: 'Go to Traffic & Captures', hint: 'Wireshark-style metadata explorer', tab: 'traffic' },
  { label: 'Go to AI / ML Lab', hint: 'models_bundle/, GBDT, IForest, cascade', tab: 'ml' },
  { label: 'Go to Benchmark & Safety', hint: 'MAWI 2025, safety contract', tab: 'benchmark' },
  { label: 'Filter alerts: ddos', hint: 'Jump to Alerts & filter ddos', tab: 'alerts', query: 'ddos' },
  { label: 'Filter alerts: c2_beaconing', hint: 'Jump to Alerts & filter C2', tab: 'alerts', query: 'c2_beaconing' },
  { label: 'Filter alerts: dga_dns', hint: 'Jump to Alerts & filter DNS', tab: 'alerts', query: 'dga' },
]

export function CommandPalette({ open, onClose, onNavigate, onSearch }: Props) {
  const [q, setQ] = useState('')

  useEffect(() => {
    if (open) setQ('')
  }, [open])

  if (!open) return null
  const matches = ITEMS.filter((i) => i.label.toLowerCase().includes(q.toLowerCase()) || i.hint.toLowerCase().includes(q.toLowerCase()))

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center pt-24 bg-black/60" onClick={onClose}>
      <div className="dg-card w-full max-w-lg overflow-hidden shadow-2xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center gap-2 px-3 py-2.5" style={{ borderBottom: '1px solid var(--border)' }}>
          <Search size={14} style={{ color: 'var(--text-3)' }} />
          <input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Escape') onClose()
              if (e.key === 'Enter' && q.trim()) {
                onSearch(q.trim())
                onNavigate('alerts')
                onClose()
              }
            }}
            placeholder="Jump to tab or search alerts…"
            className="flex-1 bg-transparent text-[13px] outline-none"
          />
          <kbd className="mono text-[10px] px-1.5 py-0.5 rounded" style={{ border: '1px solid var(--border)', color: 'var(--text-3)' }}>ESC</kbd>
        </div>
        <div className="max-h-72 overflow-auto py-1">
          {matches.map((item) => (
            <button
              key={item.label}
              onClick={() => {
                if (item.query !== undefined) onSearch(item.query)
                onNavigate(item.tab)
                onClose()
              }}
              className="w-full px-3 py-2 text-left flex items-center justify-between hover:opacity-90 cursor-pointer"
              style={{ borderBottom: '1px solid var(--border)' }}
            >
              <span className="text-[12.5px] font-medium">{item.label}</span>
              <span className="text-[11px]" style={{ color: 'var(--text-3)' }}>{item.hint}</span>
            </button>
          ))}
        </div>
      </div>
    </div>
  )
}
