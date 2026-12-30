#!/usr/bin/env python3
"""Build an HTML dashboard from Suricata alerts (no extra libraries needed)."""
import html
import json
from collections import Counter
from datetime import datetime

EVE = "/var/log/suricata/eve.json"
OUT = "dashboard/alerts_dashboard.html"

by_sig, by_src, by_hour = Counter(), Counter(), Counter()
total = 0
with open(EVE, "r", errors="ignore") as f:
    for line in f:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if event.get("event_type") != "alert":
            continue
        total += 1
        by_sig[event["alert"].get("signature", "unknown")] += 1
        by_src[event.get("src_ip", "?")] += 1
        by_hour[event.get("timestamp", "")[:13].replace("T", " ") + ":00"] += 1

if total == 0:
    raise SystemExit("No alerts found in eve.json")


def chart(title, items, mark_local=False):
    top = max((c for _, c in items), default=1)
    rows = ""
    for name, count in items:
        width = max(2, int(count / top * 100))
        cls = "bar local" if mark_local and name.startswith("LOCAL") else "bar"
        rows += (
            '<div class="row"><span class="label">' + html.escape(name) + "</span>"
            '<div class="track"><div class="' + cls + '" style="width:' + str(width) + '%"></div></div>'
            '<span class="count">' + str(count) + "</span></div>"
        )
    return "<h2>" + title + "</h2>" + rows


page = """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Suricata Alert Dashboard</title>
<style>
body{background:#10192b;color:#e8eefc;font-family:Arial,sans-serif;max-width:980px;margin:24px auto;padding:0 16px}
h1{margin-bottom:4px} h2{margin-top:34px;border-bottom:1px solid #2c3a5a;padding-bottom:6px}
.sub{color:#9fb0d3}
.row{display:flex;align-items:center;gap:10px;margin:7px 0}
.label{width:360px;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.track{flex:1;background:#1c2944;border-radius:4px}
.bar{background:#3b82f6;height:18px;border-radius:4px}
.bar.local{background:#ef4444}
.count{width:40px;text-align:right;font-weight:bold}
.big{font-size:34px;font-weight:bold;color:#fbbf24}
</style></head><body>
<h1>Suricata Alert Dashboard</h1>
<div class="sub">Generated GENERATED | Network: 10.0.2.0/24 | Red bars = my custom rules</div>
<p class="big">TOTAL alerts</p>
CHART1
CHART2
CHART3
</body></html>"""

page = page.replace("GENERATED", datetime.now().strftime("%Y-%m-%d %H:%M"))
page = page.replace("TOTAL", str(total))
page = page.replace("CHART1", chart("Top alert types", by_sig.most_common(8), True))
page = page.replace("CHART2", chart("Alerts over time (per hour)", sorted(by_hour.items())[-12:]))
page = page.replace("CHART3", chart("Top source IP addresses", by_src.most_common(8)))

with open(OUT, "w") as f:
    f.write(page)
print("Saved " + OUT + " with " + str(total) + " alerts")
