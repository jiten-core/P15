# DiodeGuard `v2.10.1` Screenshots (`LIVE NETWORK`, Light & Dark, `1440×900`)

All 12 UI screenshots were captured live from `http://127.0.0.1:8000` strictly in **`LIVE NETWORK`** mode (`tshark://iface-4` on real Wi-Fi, `SSE Live`, `0` console errors, `0` HTTP 4xx/5xx, `0` payload bytes stored).

## Matched Light & Dark Pairs (`1440×900`)

| # | Screen | Light Mode | Dark Mode | What It Shows |
|---|---|---|---|---|
| 1 | **Monitor** | `monitor_light.png` | `monitor_dark.png` | Real Wi-Fi streaming (`15,466`–`16,146` packets, `0` errors, `0` false alerts, `0.27 ms` p95 latency, `balanced_live`) |
| 2 | **Alerts & Evidence** | `alerts_light.png` | `alerts_dark.png` | Live grouped `ddos` alert (`HIGH`, `0.97`, `DG`, `ddos.rolling_window`), 5 tabs, reversible allowlist |
| 3 | **Traffic & Captures** | `traffic_light.png` | `traffic_dark.png` | Live IPv6 Wi-Fi metadata (`2,000` buffered packets: `QUIC 53.9%`, `TCP 40.8%`, `TLS 5.2%`, `ICMPV6 0.1%`, `0` payload bytes) |
| 4 | **AI / ML Lab** | `ml_lab_light.png` | `ml_lab_dark.png` | `11,596` rows, `83.44%` real, Macro F1 `0.901`, PR-AUC `0.881`, FPR `0.0046`, `production_accuracy_claim: false` |
| 5 | **Optional Advisory LLM Copilot** | `llm_copilot_light.png` | `llm_copilot_dark.png` | Local/BYO-key LLM settings (`Ollama`, `LM Studio`, `OpenAI`, `OpenRouter`, `Groq`, `Gemini`, `Custom`) strictly outside `diodeguard/` |
| 6 | **Benchmark & Safety** | `benchmark_safety_light.png` | `benchmark_safety_dark.png` | Measured benchmarks, verification matrix, and 100% local on-disk storage paths |

## Slide Diagram
- `07_architecture_slide_16x9.jpg` — 16:9 Unidirectional Passive SOC Architecture diagram
