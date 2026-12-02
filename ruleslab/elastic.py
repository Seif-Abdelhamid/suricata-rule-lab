"""Ship the lab's Suricata alerts to a local Elasticsearch and build a Kibana dashboard.

  python -m ruleslab.elastic [--es http://127.0.0.1:9200] [--kibana http://127.0.0.1:5601] [--out lab-out]

Reads every eve.json written by `python -m ruleslab --out <dir>`, tags each alert with the
scenario it came from, bulk-indexes them into `suricata-lab-alerts`, then creates a Kibana
data view and a dashboard (alerts over time, alerts by rule, alerts by scenario, an alert
table). Uses only the standard library and talks only to localhost.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

INDEX = "suricata-lab-alerts"
DATA_VIEW_ID = "suricata-lab-alerts"
DASHBOARD_ID = "suricata-lab-dashboard"

MAPPING = {
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "scenario": {"type": "keyword"},
            "src_ip": {"type": "ip"},
            "dest_ip": {"type": "ip"},
            "src_port": {"type": "integer"},
            "dest_port": {"type": "integer"},
            "proto": {"type": "keyword"},
            "app_proto": {"type": "keyword"},
            "alert": {
                "properties": {
                    "signature_id": {"type": "integer"},
                    "signature": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "severity": {"type": "integer"},
                }
            },
        }
    }
}


def _call(url: str, method: str = "GET", body: bytes | None = None, headers: dict | None = None) -> dict:
    if not url.startswith(("http://127.0.0.1", "http://localhost")):
        raise ValueError("this helper only talks to localhost")
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})  # noqa: S310
    with urllib.request.urlopen(req, timeout=60) as r:  # noqa: S310  # nosec B310 - localhost only, checked above
        raw = r.read()
    return json.loads(raw) if raw else {}


def load_alerts(outdir: Path) -> list[dict]:
    """Collect alerts from <out>/suricata/<scenario>/eve.json, tagged with the scenario."""
    docs = []
    for eve in sorted((outdir / "suricata").glob("*/eve.json")):
        for line in eve.read_text().splitlines():
            if not line.strip():
                continue
            e = json.loads(line)
            if e.get("event_type") != "alert":
                continue
            docs.append(
                {
                    "@timestamp": e["timestamp"],
                    "scenario": eve.parent.name,
                    "src_ip": e.get("src_ip"),
                    "dest_ip": e.get("dest_ip"),
                    "src_port": e.get("src_port"),
                    "dest_port": e.get("dest_port"),
                    "proto": e.get("proto"),
                    "app_proto": e.get("app_proto"),
                    "alert": {k: e["alert"].get(k) for k in ("signature_id", "signature", "category", "severity")},
                }
            )
    return docs


def index_alerts(es: str, docs: list[dict]) -> int:
    """(Re)create the index and bulk-load the alerts. Returns the indexed count."""
    try:
        _call(f"{es}/{INDEX}", "DELETE")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:  # 404 = index doesn't exist yet, which is fine
            raise
    _call(f"{es}/{INDEX}", "PUT", json.dumps(MAPPING).encode(), {"Content-Type": "application/json"})
    lines = "".join(json.dumps({"index": {"_index": INDEX}}) + "\n" + json.dumps(d) + "\n" for d in docs)
    res = _call(f"{es}/_bulk?refresh=true", "POST", lines.encode(), {"Content-Type": "application/x-ndjson"})
    if res.get("errors"):
        raise RuntimeError("bulk indexing reported errors")
    return len(res.get("items", []))


def _lens(title: str, vis_type: str, x_field: str | None, x_kind: str, split: str | None = None) -> dict:
    """A minimal Lens panel (bar/donut/table) over the alerts data view."""
    layer = "layer1"
    cols: dict = {}
    order = []
    if x_field:
        if x_kind == "date":
            cols["x"] = {
                "label": "@timestamp",
                "dataType": "date",
                "operationType": "date_histogram",
                "sourceField": x_field,
                "isBucketed": True,
                "params": {"interval": "auto"},
            }
        else:
            cols["x"] = {
                "label": x_field,
                "dataType": "string",
                "operationType": "terms",
                "sourceField": x_field,
                "isBucketed": True,
                "params": {"size": 10, "orderBy": {"type": "column", "columnId": "y"}, "orderDirection": "desc"},
            }
        order.append("x")
    if split:
        cols["s"] = {
            "label": split,
            "dataType": "string",
            "operationType": "terms",
            "sourceField": split,
            "isBucketed": True,
            "params": {"size": 10, "orderBy": {"type": "column", "columnId": "y"}, "orderDirection": "desc"},
        }
        order.append("s")
    cols["y"] = {
        "label": "Alerts",
        "dataType": "number",
        "operationType": "count",
        "sourceField": "___records___",
        "isBucketed": False,
    }
    order.append("y")
    if vis_type == "lnsPie":
        visualization = {
            "shape": "donut",
            "layers": [
                {
                    "layerId": layer,
                    "primaryGroups": ["x"],
                    "metrics": ["y"],
                    "layerType": "data",
                    "numberDisplay": "value",
                    "categoryDisplay": "default",
                    "legendDisplay": "show",
                }
            ],
        }
    elif vis_type == "lnsDatatable":
        visualization = {"layerId": layer, "layerType": "data", "columns": [{"columnId": c} for c in order]}
    else:
        visualization = {
            "preferredSeriesType": "bar_stacked",
            "legend": {"isVisible": True, "position": "right"},
            "layers": [
                {
                    "layerId": layer,
                    "seriesType": "bar_stacked",
                    "xAccessor": "x",
                    "accessors": ["y"],
                    **({"splitAccessor": "s"} if split else {}),
                    "layerType": "data",
                }
            ],
        }
    return {
        "title": title,
        "visualizationType": vis_type,
        "references": [{"type": "index-pattern", "id": DATA_VIEW_ID, "name": f"indexpattern-datasource-layer-{layer}"}],
        "state": {
            "visualization": visualization,
            "query": {"query": "", "language": "kuery"},
            "filters": [],
            "datasourceStates": {"formBased": {"layers": {layer: {"columns": cols, "columnOrder": order}}}},
        },
    }


def build_dashboard(kibana: str) -> str:
    """Create (or overwrite) the data view and dashboard; return the dashboard URL."""
    hdr = {"Content-Type": "application/json", "kbn-xsrf": "true"}
    objs = [
        {
            "type": "index-pattern",
            "id": DATA_VIEW_ID,
            "attributes": {"title": INDEX, "name": "Suricata lab alerts", "timeFieldName": "@timestamp"},
        },
    ]
    panels_def = [
        ("Alerts over time by rule", "lnsXY", "@timestamp", "date", "alert.signature"),
        ("Alerts by rule", "lnsPie", "alert.signature", "terms", None),
        ("Alerts by scenario", "lnsXY", "scenario", "terms", "alert.signature"),
        ("Alert sources", "lnsDatatable", "src_ip", "terms", "alert.signature"),
    ]
    panels, refs = [], []
    for i, (title, vt, xf, xk, split) in enumerate(panels_def):
        pid = f"p{i}"
        lens = _lens(title, vt, xf, xk, split)
        objs.append(
            {
                "type": "lens",
                "id": f"suricata-lab-{pid}",
                "attributes": {k: lens[k] for k in ("title", "visualizationType", "state")},
                "references": lens["references"],
            }
        )
        panels.append(
            {
                "panelIndex": pid,
                "gridData": {"x": (i % 2) * 24, "y": (i // 2) * 15, "w": 24, "h": 15, "i": pid},
                "type": "lens",
                "panelRefName": f"panel_{pid}",
                "embeddableConfig": {},
            }
        )
        refs.append({"type": "lens", "id": f"suricata-lab-{pid}", "name": f"panel_{pid}"})
    objs.append(
        {
            "type": "dashboard",
            "id": DASHBOARD_ID,
            "attributes": {
                "title": "Suricata rule lab: alerts",
                "panelsJSON": json.dumps(panels),
                "timeRestore": True,
                "timeFrom": "2026-09-21T00:00:00Z",
                "timeTo": "2026-09-24T00:00:00Z",
                "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})},
            },
            "references": refs,
        }
    )
    _call(f"{kibana}/api/saved_objects/_bulk_create?overwrite=true", "POST", json.dumps(objs).encode(), hdr)
    return f"{kibana}/app/dashboards#/view/{DASHBOARD_ID}"


def main(argv: list[str] | None = None) -> int:
    """Index the alerts and build the dashboard."""
    ap = argparse.ArgumentParser(prog="ruleslab.elastic")
    ap.add_argument("--es", default="http://127.0.0.1:9200")
    ap.add_argument("--kibana", default="http://127.0.0.1:5601")
    ap.add_argument("--out", type=Path, default=Path("lab-out"))
    a = ap.parse_args(argv)
    docs = load_alerts(a.out)
    if not docs:
        print("no alerts found; run `python -m ruleslab --out <dir>` first", file=sys.stderr)
        return 1
    n = index_alerts(a.es, docs)
    print(f"indexed {n} alerts into {INDEX}")
    print("dashboard:", build_dashboard(a.kibana))
    return 0


if __name__ == "__main__":
    sys.exit(main())
