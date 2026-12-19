import json
from diodeguard.pipeline import StreamPipeline

def test_pipeline_requires_identifiers():
    p = StreamPipeline()
    try: p.process({"timestamp":"2026-01-01T00:00:00Z"})
    except ValueError: return
    assert False, "expected validation error"

def test_alert_schema_is_stable():
    p = StreamPipeline()
    event = {"timestamp":"2026-01-01T00:00:00Z","flow_id":"f1","src_ip":"198.51.100.1","dst_ip":"203.0.113.1","dst_port":443,"bytes_out":200000,"bytes_in":100,"event_type":"flow"}
    alerts = p.process(event)
    assert alerts
    assert {"timestamp","flow_id","threat_class","confidence","severity","evidence_features","model_version","explanation"} <= set(alerts[0])
    assert 0 <= alerts[0]["confidence"] <= 1
