from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def _load(rel: str, name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_build_tranco_baseline_from_zip(tmp_path: Path) -> None:
    mod = _load("scripts/build_tranco_baseline.py", "build_tranco_baseline")
    zp = tmp_path / "top-1m.csv.zip"
    with zipfile.ZipFile(zp, "w") as zf:
        zf.writestr("top-1m.csv", "1,google.com\n2,cloudflare.com\n3,github.com\n")
    out = tmp_path / "tranco_ngram.json"
    res = mod.build_tranco_baseline(zp, out, top_n=10, allowlist_n=2)
    assert res["domains_indexed"] == 3
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["top_allowlist"] == ["google.com", "cloudflare.com"]
    assert data["bigrams"]


def test_build_ja3_intel_parses_real_csv_format(tmp_path: Path) -> None:
    mod = _load("scripts/build_ja3_intel.py", "build_ja3_intel")
    ja3_csv = tmp_path / "ja3.csv"
    ja3_csv.write_text(
        "# comment\n"
        "b386946a5a44d1ddcc843bc75336dfce,2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
        "not_a_hash,2020-01-01,2020-01-02,Bad\n",
        encoding="utf-8",
    )
    out = tmp_path / "ja3.json"
    res = mod.build_ja3_intel(ja3_csv, out)
    assert res["ja3_count"] == 1
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["ja3"]["b386946a5a44d1ddcc843bc75336dfce"]["reason"] == "Dridex"


def test_ingest_pcap_strips_identity_fields(tmp_path: Path) -> None:
    mod = _load("scripts/ingest_cic_pcap.py", "ingest_cic_pcap")
    out = tmp_path / "ingested.jsonl"
    res = mod.ingest_pcap(
        ROOT / "data" / "wire_demo.pcap",
        out,
        threat_class="benign",
        source_name="wire-demo-test",
        max_packets=0,
        max_records=10,
    )
    assert res["records"] > 0
    for line in out.read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        assert "src_ip" not in rec
        assert "dst_ip" not in rec
        assert "flow_id" not in rec
        assert rec["raw_pipeline_parity"] is True
        assert rec["source_dataset"] == "wire-demo-test"


def test_build_real_bundle_provenance_accounting() -> None:
    mod = _load("scripts/build_real_bundle.py", "build_real_bundle")
    prov = mod.compute_provenance(
        [
            {"source_dataset": "IoT-23"},
            {"source_dataset": "CTU-13-S10"},
            {"source_dataset": "cic-ddos2019-ntp"},
            {"source_dataset": "heavy_wire_corpus"},
        ]
    )
    assert prov["real_rows"] == 3
    assert prov["synthetic_rows"] == 1
    assert prov["real_pct"] == 75.0
