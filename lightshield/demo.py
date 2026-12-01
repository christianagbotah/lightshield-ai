"""Generate a standalone, offline, read-only HTML demonstration."""
import html
import json
from pathlib import Path
from lightshield.core import analyze, scenario, verify_chain

def render(report):
    h = html.escape
    alerts = "".join(
        f'<article class="alert"><span class="severity {h(a["severity"].lower())}">{h(a["severity"])}</span>'
        f'<h3>{h(a["rule"].replace("_"," ").title())}</h3><p>{h(a["reason"])}</p>'
        f'<p class="muted">{h(", ".join(a["institutions"]))} · {h(a["subject"])}</p>'
        f'<details><summary>Review evidence and recommendation</summary><p>{h(a["recommended_action"])}</p>'
        f'<p>Evidence: {h(", ".join(a["event_ids"]))}</p><p>Status: {h(a["status"])}</p></details></article>'
        for a in report["alerts"])
    events = "".join(f'<tr><td>{h(e["id"])}</td><td>{h(e["timestamp"][11:19])} UTC</td><td>{h(e["institution"])}</td><td>{h(e["kind"])}</td><td>{h(e["subject"])}</td><td>₵{e["amount_minor"] / 100:,.2f}</td></tr>' for e in report["events"])
    verified = verify_chain(report["evidence"], report["head"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><title>LightShield AI | Command</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#0a1220;color:#e7eef8;font:15px/1.55 system-ui,sans-serif}}header{{border-bottom:1px solid #26384d;background:#111e30;padding:22px max(5vw,20px);display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}}h1,h2,h3,p{{margin:0 0 10px}}h1{{font-size:24px;letter-spacing:-.04em}}h2{{font-size:20px}}h3{{font-size:17px;margin-top:9px}}.gold{{color:#e4c27b}}.muted{{color:#a9b8cd}}.tag{{background:#25354a;border:1px solid #41536a;padding:6px 11px;border-radius:20px;font-size:12px}}main{{max-width:1280px;margin:auto;padding:30px 20px 50px}}.notice{{border-left:3px solid #e4c27b;padding:12px 16px;background:#172337;margin:18px 0 24px}}.metrics,.alerts{{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:14px;margin-bottom:26px}}.metric,.alert,.panel{{background:#121f30;border:1px solid #293b51;border-radius:13px;padding:20px}}.number{{font-size:32px;font-weight:700;letter-spacing:-.04em}}.severity{{font-size:11px;letter-spacing:.08em;font-weight:700;border-radius:5px;padding:4px 8px}}.critical{{background:#552b38;color:#ffbdc4}}.high{{background:#493822;color:#ffd28c}}summary{{cursor:pointer;color:#e4c27b}}details p{{margin-top:10px}}.tablewrap{{overflow:auto}}table{{border-collapse:collapse;width:100%;white-space:nowrap}}td,th{{padding:12px;text-align:left;border-bottom:1px solid #2a3b50}}th{{font-size:12px;color:#a9b8cd}}code{{overflow-wrap:anywhere;color:#a9b8cd}}.panel{{margin-bottom:20px}}footer{{color:#a9b8cd;font-size:12px}}@media(max-width:600px){{main{{padding:20px 14px}}.metric,.alert,.panel{{padding:15px}}}}
</style></head><body><header><div><h1><span class="gold">◈ LIGHTSHIELD</span> AI</h1><div class="muted">Financial cyber defence · Lightworld Technologies Ltd.</div></div><span class="tag">DEVELOPMENT LAB · OFFLINE</span></header><main><h2>Financial security command centre</h2><p class="muted">Cross-institution correlation & forensic review</p><div class="notice"><strong>Simulated scenario.</strong> No real banking data, external connections, live attacks, or automatic account freezes. All alerts require review.</div><section class="metrics"><div class="metric"><div class="muted">Simulated institutions</div><div class="number">{len(report["institutions"])}</div></div><div class="metric"><div class="muted">Events processed</div><div class="number">{len(report["events"])}</div></div><div class="metric"><div class="muted">Alerts for review</div><div class="number">{len(report["alerts"])}</div></div><div class="metric"><div class="muted">Evidence chain check</div><div class="number gold">{'PASS' if verified else 'FAIL'}</div></div></section><h2>Prioritised security alerts</h2><section class="alerts">{alerts}</section><section class="panel"><h2>Event timeline</h2><div class="tablewrap"><table><thead><tr><th>Evidence ID</th><th>Time</th><th>Institution</th><th>Event</th><th>Subject</th><th>Amount</th></tr></thead><tbody>{events}</tbody></table></div></section><section class="panel"><h2>Forensic integrity</h2><p>SHA-256 linked evidence records, checked against the generated head. This is not a signed or independently anchored evidence vault.</p><code>{h(report["head"])}</code></section><footer>LightShield AI v0.1 · Rules-based prototype, not a production SOC or validated machine-learning model.</footer></main></body></html>"""

def main():
    report = analyze(scenario())
    target = Path("build")
    target.mkdir(exist_ok=True)
    (target / "index.html").write_text(render(report), encoding="utf-8")
    (target / "report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"{len(report['events'])} events; {len(report['alerts'])} alerts; chain verified: {verify_chain(report['evidence'], report['head'])}")

if __name__ == "__main__":
    main()
