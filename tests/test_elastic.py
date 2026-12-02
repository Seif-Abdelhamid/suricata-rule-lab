import json

import pytest

from ruleslab.elastic import _call, load_alerts


def _eve(dirpath, events):
    dirpath.mkdir(parents=True)
    (dirpath / "eve.json").write_text("\n".join(json.dumps(e) for e in events) + "\n")


def test_load_alerts_tags_scenario_and_keeps_only_alerts(tmp_path):
    alert = {
        "timestamp": "2026-09-21T10:00:00.000000+0000",
        "event_type": "alert",
        "src_ip": "10.10.0.15",
        "dest_ip": "10.10.0.53",
        "proto": "UDP",
        "app_proto": "dns",
        "alert": {"signature_id": 9000002, "signature": "LAB DNS", "category": "policy", "severity": 1, "rev": 1},
    }
    _eve(tmp_path / "suricata" / "dns_tunnel", [alert, {"event_type": "stats"}])
    _eve(tmp_path / "suricata" / "web_browsing", [{"event_type": "flow"}])
    docs = load_alerts(tmp_path)
    assert len(docs) == 1
    assert docs[0]["scenario"] == "dns_tunnel" and docs[0]["alert"]["signature_id"] == 9000002
    assert "rev" not in docs[0]["alert"]


def test_helper_refuses_non_local_urls():
    with pytest.raises(ValueError):
        _call("https://example.com/_bulk")
