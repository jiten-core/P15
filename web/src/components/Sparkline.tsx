export function Sparkline({ points, kind }: { points: number[]; kind?: string }) {
  const vals = points && points.length ? points : [0, 0, 0, 0, 0, 0]
  const max = Math.max(...vals, 1)
  const w = 136
  const h = 28

  if (kind === 'bars' || kind === 'spikes') {
    const step = w / Math.max(vals.length, 1)
    return (
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-7" aria-hidden="true">
        {vals.map((v, i) => {
          const bh = Math.max(1.5, (v / max) * (h - 4))
          return (
            <rect
              key={i}
              x={i * step + 1}
              y={h - bh}
              width={Math.max(2, step - 2.5)}
              height={bh}
              rx={1}
              fill="var(--chart-line)"
              opacity={v > 0 ? 0.85 : 0.25}
            />
          )
        })}
      </svg>
    )
  }

  if (kind === 'dots') {
    const step = w / Math.max(vals.length - 1, 1)
    return (
      <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-7" aria-hidden="true">
        <line x1={0} y1={h - 2} x2={w} y2={h - 2} stroke="var(--border)" strokeWidth={1} />
        {vals.map((v, i) => {
          const cy = h - 4 - (v / max) * (h - 9)
          return <circle key={i} cx={i * step} cy={cy} r={v > 0 ? 2.6 : 1.5} fill="var(--chart-line)" opacity={v > 0 ? 0.9 : 0.3} />
        })}
      </svg>
    )
  }

  const step = w / Math.max(vals.length - 1, 1)
  const coords = vals.map((v, i) => `${(i * step).toFixed(1)},${(h - 3 - (v / max) * (h - 7)).toFixed(1)}`)
  const d = `M ${coords.join(' L ')}`
  const area = `${d} L ${w},${h} L 0,${h} Z`
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-7" aria-hidden="true">
      <path d={area} fill="var(--chart-fill)" />
      <path d={d} fill="none" stroke="var(--chart-line)" strokeWidth={1.5} strokeLinejoin="round" />
    </svg>
  )
}
