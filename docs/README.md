# DiodeGuard Documentation Index

Quick guide to every document in `docs/`. Return to the main [README](../README.md).

## Core (Start Here)
| Document | What It Covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | One-way data diode boundary, streaming pipeline, adapters, and React + FastAPI SOC architecture |
| [CONSTRAINTS.md](CONSTRAINTS.md) | 1-page P15 constraint compliance audit mapped directly to code and pytest evidence |
| [MODEL_CARD.md](MODEL_CARD.md) | Datasets (`11,596` rows, `83.44%` real), domain-invariant features, per-class metrics, and `production_accuracy_claim: false` |
| [HIGH_SPEED_INGEST.md](HIGH_SPEED_INGEST.md) | 1 Gbps+ upstream Zeek/Suricata + 5-tuple hash-sharded worker architecture |
| [SECURITY_REVIEW.md](SECURITY_REVIEW.md) | Threat model, 46/46 zero-network AST safety boundary, loopback API review |

## Labs & Deep Reference
| Document | What It Covers |
|---|---|
| [PROBLEM_STATEMENT.md](PROBLEM_STATEMENT.md) | Full requirement-by-requirement mapping to the P15 problem statement |
| [OPERATIONS.md](OPERATIONS.md) | Preflight, worker runtime, retention, signing, health endpoint, and service deployment |
| [TAD.md](TAD.md) | Deep Technical Architecture Document (schemas, windows, failure modes, verification) |
| [VM_LAB_GUIDE.md](VM_LAB_GUIDE.md) | Safe isolated no-internet WSL2 / VM multi-host lab reproduction guide |

## Assets & Sample Configs
- [screenshots/](screenshots/) — UI screenshots and architecture slide
- [runtime_config.example.json](runtime_config.example.json) — single-worker sample config
- [runtime_config.sharded.example.json](runtime_config.sharded.example.json) — sharded multi-worker sample config
