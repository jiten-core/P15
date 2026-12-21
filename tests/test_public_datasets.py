from __future__ import annotations

import importlib.util
import json
from pathlib import Path


def _load(name: str):
    path = Path(__file__).resolve().parents[1] / "scripts" / name
    spec = importlib.util.spec_from_file_location(name.replace(".py", ""), path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_fetch_datasets_catalog_has_top_tier_entries():
    mod = _load("fetch_datasets.py")
    assert {"iot23-34-1-zeek", "unsw-nb15", "cic-ids2017", "ctu-13", "mawi"}.issubset(mod.DATASET_CATALOG.keys())


def test_import_unsw_cic_and_iot23_samples(tmp_path):
    mod = _load("import_public_dataset.py")

    unsw = tmp_path / "unsw.csv"
    unsw.write_text(
        "id,dur,proto,service,spkts,dpkts,sbytes,dbytes,attack_cat,label\n"
        "1,0.5,tcp,http,10,8,1200,900,Normal,0\n"
        "2,0.1,tcp,-,50,0,3000,0,DoS,1\n",
        encoding="utf-8",
    )
    out1 = tmp_path / "unsw.jsonl"
    s1 = mod.import_dataset(unsw, out1, fmt="unsw-nb15")
    assert s1["records"] == 2
    assert s1["class_distribution"] == {"benign": 1, "ddos": 1}

    cic = tmp_path / "cic.csv"
    cic.write_text(
        " Destination Port, Flow Duration, Total Fwd Packets, Total Backward Packets,"
        "Total Length of Fwd Packets, Total Length of Bwd Packets, SYN Flag Count, Label\n"
        "443,500000,5,5,1000,2000,0,BENIGN\n"
        "80,100000,200,0,12000,0,200,DDoS\n"
        "22,50000,10,0,600,0,10,PortScan\n",
        encoding="utf-8",
    )
    out2 = tmp_path / "cic.jsonl"
    s2 = mod.import_dataset(cic, out2, fmt="cic-ids")
    assert s2["records"] == 3
    assert s2["class_distribution"] == {"benign": 1, "ddos": 1, "reconnaissance": 1}

    iot = tmp_path / "conn.log.labeled"
    iot.write_text(
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tduration\torig_bytes\tresp_bytes\tconn_state\torig_pkts\tresp_pkts\tlabel\tdetailed-label\n"
        "1545403816.962\tC1\t192.168.1.195\t41040\t185.244.25.235\t80\ttcp\t3.1\t100\t200\tSF\t5\t5\tMalicious\tDDoS\n"
        "1545403817.100\tC2\t192.168.1.195\t51234\t8.8.8.8\t53\tudp\t0.02\t60\t120\tSF\t1\t1\tBenign\t-\n",
        encoding="utf-8",
    )
    out3 = tmp_path / "iot.jsonl"
    s3 = mod.import_dataset(iot, out3, fmt="iot23-zeek")
    assert s3["records"] == 2
    rows = [json.loads(line) for line in out3.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["threat_class"] == "ddos"
    assert rows[1]["threat_class"] == "benign"
