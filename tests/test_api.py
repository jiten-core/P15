from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

from api.server import create_app


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app()
    app.state.dg.feedback_path = tmp_path / "feedback.jsonl"
    app.state.dg.allowlist_path = tmp_path / "allowlist.json"
    app.state.dg.legacy_allowlist_path = tmp_path / "legacy_allowlist.json"
    return TestClient(app)


def test_health_and_safety_enforce_loopback_passive_boundary(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r_h = client.get("/api/health")
    assert r_h.status_code == 200
    h = r_h.json()
    assert h["bind"] == "127.0.0.1"
    assert h["sensors"] and all(s.get("name") and s.get("detail") for s in h["sensors"])
    assert h["safety"]["passive_only"] is True
    assert h["safety"]["no_decryption"] is True
    assert h["safety"]["no_inline_enforcement"] is True

    r_s = client.get("/api/safety")
    assert r_s.status_code == 200
    s = r_s.json()
    assert s["bind_host"] == "127.0.0.1"
    assert s["payload_bytes_stored"] == 0
    assert s["no_inline_enforcement"] is True


def test_overview_alerts_and_traffic_never_expose_payload_fields(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ov = client.get("/api/overview").json()
    assert ov["metadata_only"] is True
    assert ov["payload_decrypted"] is False
    assert ov["no_inline_enforcement"] is True
    assert len(ov["threat_cards"]) == 6

    al = client.get("/api/alerts").json()
    assert al["metadata_only"] is True
    assert al["payload_decrypted"] is False
    for a in al["alerts"]:
        for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
            assert forbidden not in a

    tr = client.get("/api/traffic", params={"display_filter": "quic"}).json()
    assert tr["metadata_only"] is True
    assert tr["payload_bytes_stored"] == 0
    for p in tr["packets"]:
        for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
            assert forbidden not in p


def test_mitigation_pack_is_advisory_only(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    for fmt in ("nftables", "iptables", "suricata", "winfw"):
        r = client.get(f"/api/mitigation/pack/{fmt}")
        assert r.status_code == 200
        assert r.headers["x-diodeguard-advisory-only"] == "true"
        assert r.headers["x-diodeguard-executed"] == "false"
        assert "advisory_only: true" in r.text


def test_triage_persists_locally_without_network_action(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    alerts = client.get("/api/alerts").json()["alerts"]
    if not alerts:
        return
    target_id = alerts[0]["id"]
    r = client.post(
        "/api/triage",
        json={"alert_id": target_id, "label": "acknowledged", "note": "api test"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["network_action_taken"] is False
    assert (tmp_path / "feedback.jsonl").is_file()

    after = client.get("/api/alerts").json()["alerts"]
    matched = [a for a in after if a["id"] == target_id]
    assert matched and matched[0]["triage_status"] == "acknowledged"


def test_triage_accepts_stable_incident_id(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    body = client.get("/api/incidents", params={"tab": "all"}).json()
    if not body["incidents"]:
        return
    inc = body["incidents"][0]
    r = client.post(
        "/api/triage",
        json={"alert_id": inc["incident_id"], "label": "escalated", "note": "incident id test"},
    )
    assert r.status_code == 200
    assert r.json()["network_action_taken"] is False
    after = client.get("/api/incidents", params={"tab": "escalated"}).json()
    assert any(i["incident_id"] == inc["incident_id"] for i in after["incidents"])


def test_replay_control_and_ml_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.post("/api/replay/control", json={"action": "reset"}).json()["index"] == 0
    assert client.post("/api/replay/control", json={"action": "step", "step_size": 10}).json()["index"] == 10
    speed = client.post("/api/replay/control", json={"action": "set_speed", "step_size": 16}).json()
    assert speed["ok"] is True
    assert speed["tick_events"] == 16
    assert client.get("/api/overview").json()["replay"]["tick_events"] == 16
    assert client.post("/api/replay/control", json={"action": "set_speed", "step_size": 8}).json()["tick_events"] == 8
    assert client.post("/api/replay/control", json={"action": "finish"}).json()["finished"] is True

    ml = client.get("/api/ml").json()
    assert ml["production_accuracy_claim"] is False
    assert ml["bundle_present"] is True

    bm = client.get("/api/benchmark").json()
    assert bm["production_accuracy_claim"] is False
    assert bm["safety"]["no_inline_enforcement"] is True


def test_grouped_incidents_and_allowlist_mute_unmute_reversal(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r_inc = client.get("/api/incidents", params={"tab": "all"})
    assert r_inc.status_code == 200
    body = r_inc.json()
    assert body["metadata_only"] is True
    assert body["payload_decrypted"] is False
    assert set(body["tab_counts"].keys()) == {"actionable", "baseline_learning", "muted", "escalated", "all"}
    if not body["incidents"]:
        return

    first = body["incidents"][0]
    src_ip = first["src_ip"]
    assert src_ip

    # Mute pattern via allowlist endpoint -> persisted locally and tags incident muted
    r_mute = client.post(
        "/api/allowlist/mute",
        json={"kind": "cidr", "value": src_ip, "threat_class": first["threat_class"], "note": "test mute"},
    )
    assert r_mute.status_code == 200
    rule_id = r_mute.json()["rule"]["id"]
    assert r_mute.json()["network_action_taken"] is False
    assert (tmp_path / "allowlist.json").is_file()

    muted_tab = client.get("/api/incidents", params={"tab": "muted"}).json()
    assert any(i["incident_id"] == first["incident_id"] and i["triage_state"] == "muted" for i in muted_tab["incidents"])

    # List & undo/delete allowlist rule -> reverses cleanly
    al_list = client.get("/api/allowlist").json()
    assert any(r["id"] == rule_id for r in al_list["rules"])
    r_del = client.delete(f"/api/allowlist/{rule_id}")
    assert r_del.status_code == 200
    after_muted = client.get("/api/incidents", params={"tab": "muted"}).json()
    assert not any(i["incident_id"] == first["incident_id"] and i["triage_state"] == "muted" for i in after_muted["incidents"])

    # Alert detail & filtered JSONL export
    detail = client.get(f"/api/alerts/{first['id']}")
    assert detail.status_code == 200
    assert detail.json()["metadata_only"] is True
    exp = client.get("/api/alerts/export/jsonl")
    assert exp.status_code == 200
    assert exp.headers["x-diodeguard-metadata-only"] == "true"


def test_traffic_flows_packets_validation_and_follow_flow(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    # Explicitly load wire_demo for deterministic DNS/TLS/QUIC analytics assertions
    # (default startup now honestly prefers real live_spool when present).
    client.post("/api/source/select", json={"source_id": "wire_demo"})
    # Invalid filter returns filter_valid=False with helpful error
    bad = client.get("/api/traffic", params={"filter": "unknown_field == 123"}).json()
    assert bad["filter_valid"] is False
    assert bad["filter_error"]

    # Validate-only mode
    val = client.get("/api/traffic", params={"filter": "tcp.dstport == 443", "validate_only": True}).json()
    assert val["filter_valid"] is True
    assert val["filter_hints"]

    # Raw packets mode with Δt ms, protocol_hierarchy, top_conversations
    pkts = client.get("/api/traffic", params={"mode": "packets"}).json()
    assert pkts["mode"] == "packets"
    assert pkts["payload_bytes_stored"] == 0
    assert isinstance(pkts["protocol_hierarchy"], list)
    assert isinstance(pkts["top_conversations"], list)
    assert pkts["packets"]
    row = pkts["packets"][0]
    assert "delta_t_ms" in row
    assert row["row_tag"] in {"alert", "rare", "tls", "quic", "dns", "syn", "plain"}
    for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
        assert forbidden not in row

    # Aggregated 5-tuple flows mode
    flows = client.get("/api/traffic", params={"mode": "flows"}).json()
    assert flows["mode"] == "flows"
    assert flows["payload_bytes_stored"] == 0

    # Follow Flow metadata stream (zero payload)
    fk = row["flow_key"]
    ff = client.get(f"/api/traffic/flow/{fk}")
    assert ff.status_code == 200
    ff_body = ff.json()
    assert ff_body["metadata_only"] is True
    assert ff_body["payload_bytes_stored"] == 0
    assert ff_body["packet_count"] >= 1
    assert isinstance(ff_body["packet_sizes"], list)

    # Metadata-only trend analytics for TAD §8 traffic views
    analytics = pkts["analytics"]
    assert analytics["note"]
    assert isinstance(analytics["rate_trend"], list)
    assert isinstance(analytics["dns_trend"], list)
    assert isinstance(analytics["fanout"], list)
    assert isinstance(analytics["beacon_intervals"], list)
    assert analytics["dns_stats"]["events"] >= 1
    for series in ("rate_trend", "dns_trend", "fanout", "beacon_intervals"):
        for point in analytics[series]:
            for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
                assert forbidden not in point


def test_storage_layout_lists_local_folders_and_zero_payloads(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r = client.get("/api/storage")
    assert r.status_code == 200
    body = r.json()
    assert body["local_only"] is True
    assert body["payload_bytes_stored"] == 0
    labels = {i["label"] for i in body["items"]}
    assert {"Triage Feedback", "Allowlist Rules", "Live Alert Log (SHA-256)", "Uploaded Captures", "Saved Exports"} <= labels


def test_overview_includes_protocol_mix_alerts_by_class_and_balanced_live(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ov = client.get("/api/overview").json()
    assert isinstance(ov["protocol_mix"], list)
    assert isinstance(ov["alerts_by_class"], list)
    assert len(ov["alerts_by_class"]) == 6
    if ov["source"]["id"] == "live_spool":
        assert ov["sensitivity_profile"] == "balanced_live"
        if ov["source"]["filename"] == "live_wifi.pcapng":
            assert ov["kpis"]["active_alerts"] == 0
        elif ov["source"]["filename"] == "loopback_lab.pcapng":
            assert ov["kpis"]["active_alerts"] >= 1
    live_wifi = Path("var/spool/live_wifi.pcapng")
    if live_wifi.is_file():
        r = client.post("/api/source/upload", files={"file": ("live_wifi.pcapng", live_wifi.read_bytes(), "application/octet-stream")})
        assert r.status_code == 200
        wifi_ov = r.json()["overview"]
        assert wifi_ov["sensitivity_profile"] == "balanced_live"
        assert wifi_ov["kpis"]["active_alerts"] == 0


def test_profile_switcher_and_public_wifi_preset_and_ranking(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    # Switch source to wire_demo and check profile switching
    assert client.post("/api/source/select", json={"source_id": "wire_demo"}).status_code == 200
    r_pub = client.post("/api/profile/select", json={"profile": "public_high_noise"})
    assert r_pub.status_code == 200
    assert r_pub.json()["detection_profile"] == "public_high_noise"
    r_std = client.post("/api/profile/select", json={"profile": "standard"})
    assert r_std.status_code == 200
    assert r_std.json()["detection_profile"] == "standard"

    # Toggle Public Wi-Fi preset on/off cleanly without removing user rules
    assert client.post("/api/allowlist/mute", json={"kind": "domain", "value": "internal.example"}).status_code == 200
    r_on = client.post("/api/allowlist/preset/public-wifi", json={"enabled": True})
    assert r_on.status_code == 200
    assert r_on.json()["public_wifi_preset_enabled"] is True
    assert r_on.json()["network_action_taken"] is False
    assert r_on.json()["count"] >= 10
    r_off = client.post("/api/allowlist/preset/public-wifi", json={"enabled": False})
    assert r_off.status_code == 200
    assert r_off.json()["public_wifi_preset_enabled"] is False
    assert r_off.json()["count"] == 1

    # Incidents expose baseline_learning tab count & risk_score ranking fields
    inc = client.get("/api/incidents?tab=all").json()
    assert "baseline_learning" in inc["tab_counts"]
    if inc["incidents"]:
        first = inc["incidents"][0]
        assert "risk_score" in first and "why_it_fired" in first and "suggested_next_step" in first
        assert "triggered_rule" in first


def test_ml_score_refuses_when_no_source_loaded(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    dg = client.app.state.dg  # type: ignore[attr-defined]
    dg.active_source = {"id": "none", "label": "No Source Loaded", "mode": "IDLE", "path": "", "size_bytes": 0, "filename": ""}
    r = client.post("/api/ml/score")
    assert r.status_code == 400
    assert "No capture source loaded" in r.json()["detail"]


def test_false_positive_removes_incident_from_overview_and_undo_restores(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.post("/api/source/select", json={"source_id": "wire_demo"}).status_code == 200
    before = client.get("/api/overview").json()
    feed_before = before["consensus_feed"]
    assert len(feed_before) >= 1
    target = feed_before[0]
    inc_id = target["incident_id"]
    active_before = before["kpis"]["active_incidents"]

    res = client.post("/api/triage", json={"alert_id": inc_id, "label": "false_positive"})
    assert res.status_code == 200

    after = client.get("/api/overview").json()
    assert inc_id not in {i["incident_id"] for i in after["consensus_feed"]}
    assert after["kpis"]["active_incidents"] == active_before - 1

    # Undo (reopen) puts it right back.
    undo = client.post("/api/triage", json={"alert_id": inc_id, "label": "open", "note": "undone"})
    assert undo.status_code == 200
    restored = client.get("/api/overview").json()
    assert inc_id in {i["incident_id"] for i in restored["consensus_feed"]}
    assert restored["kpis"]["active_incidents"] == active_before


def test_read_real_sensor_status_parses_health_json(tmp_path: Path) -> None:
    import json
    from dashboard.logic import read_real_sensor_status

    health_dir = tmp_path / "var" / "state"
    health_dir.mkdir(parents=True)
    health_path = health_dir / "health.json"

    # Valid health.json with dropped_events=None
    health_path.write_text(
        json.dumps({"degraded": False, "metrics": {"pipeline": {"dropped_events": None}}}),
        encoding="utf-8",
    )
    items = read_real_sensor_status(tmp_path)
    worker = next(i for i in items if i["label"] == "worker")
    assert worker["value"] == "0 dropped"
    assert worker["tone"] == "ok"

    # Empty mid-write file
    health_path.write_text("", encoding="utf-8")
    worker_empty = next(i for i in read_real_sensor_status(tmp_path) if i["label"] == "worker")
    assert worker_empty["value"] == "starting"

    # Corrupt/partial JSON mid-write
    health_path.write_text("{partial", encoding="utf-8")
    worker_partial = next(i for i in read_real_sensor_status(tmp_path) if i["label"] == "worker")
    assert worker_partial["value"] == "idle"


def test_llm_config_masks_api_key_and_validates_url(tmp_path: Path, monkeypatch) -> None:
    import api.copilot_client as cc

    monkeypatch.setattr(cc, "DEFAULT_CONFIG_PATH", tmp_path / "llm_config.json")
    client = _make_client(tmp_path)

    # Reject non-http(s) base_url
    bad = client.post("/api/llm/config", json={"enabled": True, "provider": "custom", "base_url": "ftp://bad", "model": "m"})
    assert bad.status_code == 400

    # Save real-looking key; response and GET must NEVER return raw key
    saved = client.post(
        "/api/llm/config",
        json={
            "enabled": True,
            "provider": "openai",
            "base_url": "https://api.openai.com/v1/chat/completions",
            "model": "gpt-4o-mini",
            "api_key": "sk-testsecretkey1234",
        },
    )
    assert saved.status_code == 200
    body = saved.json()
    assert body["api_key_set"] is True
    assert "sk-testsecretkey1234" not in str(body)
    assert body["api_key_preview"] == "sk-...1234"
    assert body["outside_core"] is True
    assert body["advisory_only"] is True
    assert body["payloads_sent"] is False

    got = client.get("/api/llm/config").json()
    assert got["api_key_set"] is True
    assert "sk-testsecretkey1234" not in str(got)

    cleared = client.delete("/api/llm/config")
    assert cleared.status_code == 200
    assert client.get("/api/llm/config").json()["api_key_set"] is False
