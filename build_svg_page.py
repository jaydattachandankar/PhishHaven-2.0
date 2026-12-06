import json

with open("frontend/dist/benchmark_results.json", "r", encoding="utf-8") as f:
    data = json.load(f)

models = data["models"]
colors = ["#38bdf8", "#10b981", "#f59e0b", "#a855f7"]

# Build static SVG ROC curve directly in Python
W, H, P = 480, 240, 32
svg_lines = [f'<svg viewBox="0 0 {W} {H}" style="width:100%;background:#0f172a;border-radius:8px;">']
for g in range(5):
    x = P + g * (W - 2 * P) / 4
    y = P + g * (H - 2 * P) / 4
    svg_lines.append(f'<line x1="{x}" y1="{P}" x2="{x}" y2="{H-P}" stroke="#1e293b" />')
    svg_lines.append(f'<line x1="{P}" y1="{y}" x2="{W-P}" y2="{y}" stroke="#1e293b" />')

svg_lines.append(f'<line x1="{P}" y1="{H-P}" x2="{W-P}" y2="{P}" stroke="#64748b" stroke-dasharray="5,5" />')

legend_items = []
for i, m in enumerate(models):
    col = colors[i % len(colors)]
    pts = " ".join(f"{P + p['fpr']*(W-2*P):.1f},{H - P - p['tpr']*(H-2*P):.1f}" for p in m["roc_curve"])
    svg_lines.append(f'<polyline fill="none" stroke="{col}" stroke-width="2.5" points="{pts}" />')
    legend_items.append(f'<span style="margin-right:14px;"><b style="color:{col};">━━</b> {m["model_name"]} (AUC={m["roc_auc"]})</span>')

svg_lines.append(f'<text x="{W/2}" y="{H-6}" fill="#94a3b8" font-size="11" text-anchor="middle">False Positive Rate (0.0 to 1.0)</text>')
svg_lines.append(f'<text x="10" y="18" fill="#94a3b8" font-size="11">TPR 1.0</text></svg>')
roc_svg = "\n".join(svg_lines)
legend_html = "".join(legend_items)

# Top model metrics
top = models[0]
cm = top["confusion_matrix"]
rt = top["risk_tiers"]

rows_html = ""
for m in models:
    rows_html += f"""
    <tr>
      <td><strong>{m['model_name']}</strong></td>
      <td>{m['test_urls']:,}</td>
      <td>{m['accuracy']}%</td>
      <td>{m['precision']}%</td>
      <td>{m['recall']}%</td>
      <td>{m['f1_score']}%</td>
      <td><strong style="color:#38bdf8;">{m['roc_auc']}</strong></td>
    </tr>"""

html = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>PhishHaven 2.0 — 1,00,000 URL Evaluation &amp; ROC Report</title>
  <style>
    body {{ font-family: 'Segoe UI', sans-serif; background: #0b1120; color: #e2e8f0; padding: 24px; max-width: 1150px; margin: auto; }}
    .hdr {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 20px; }}
    .btn {{ background: #10b981; color: #052e16; padding: 10px 16px; border-radius: 8px; text-decoration: none; font-weight: 700; }}
    .grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 14px; margin-bottom: 20px; }}
    .card {{ background: #111827; border: 1px solid #1f2937; border-radius: 12px; padding: 16px; }}
    .val {{ font-size: 26px; font-weight: 700; color: #38bdf8; margin-top: 6px; }}
    .panels {{ display: grid; grid-template-columns: 1.3fr 1fr; gap: 18px; margin-bottom: 20px; }}
    table {{ width: 100%; border-collapse: collapse; }}
    th, td {{ padding: 12px; border-bottom: 1px solid #1f2937; text-align: left; }}
    th {{ background: #1e293b; color: #94a3b8; font-size: 13px; }}
    .cm {{ display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }}
    .box {{ background: #1e293b; padding: 12px; border-radius: 8px; text-align: center; }}
  </style>
</head>
<body>
  <div class="hdr">
    <div>
      <h2 style="margin:0;color:#38bdf8;">PhishHaven 2.0 — 1,00,000 URL Evaluation &amp; ROC Report</h2>
      <small>Tested on 1,00,000 Unseen URLs (50,000 Valid + 50,000 Phishing)</small>
    </div>
    <a href="/" class="btn">← Back to Scanner</a>
  </div>

  <div class="grid">
    <div class="card"><small>Accuracy ({top['model_name']})</small><div class="val">{top['accuracy']}%</div></div>
    <div class="card"><small>Precision</small><div class="val">{top['precision']}%</div></div>
    <div class="card"><small>Recall</small><div class="val">{top['recall']}%</div></div>
    <div class="card"><small>F1-Score</small><div class="val">{top['f1_score']}%</div></div>
    <div class="card"><small>ROC-AUC</small><div class="val">{top['roc_auc']}</div></div>
  </div>

  <div class="panels">
    <div class="card">
      <h3 style="margin-top:0;">ROC Curve (TPR vs FPR)</h3>
      {roc_svg}
      <div style="margin-top:10px;font-size:12px;">{legend_html}</div>
    </div>
    <div class="card">
      <h3 style="margin-top:0;">Confusion Matrix ({top['model_name']})</h3>
      <div class="cm">
        <div class="box">True Valid (TN)<br><b>{cm['tn']:,}</b></div>
        <div class="box">False Alarm (FP)<br><b style="color:#f59e0b;">{cm['fp']:,}</b></div>
        <div class="box">Missed Phishing (FN)<br><b style="color:#ef4444;">{cm['fn']:,}</b></div>
        <div class="box">Caught Phishing (TP)<br><b style="color:#10b981;">{cm['tp']:,}</b></div>
      </div>
      <p style="margin-top:16px;font-size:14px;">
        <b>Risk Split (1,00,000 URLs):</b><br>
        Safe (&lt;30%): <b>{rt['safe']:,}</b> | Unsafe (30–70%): <b>{rt['suspicious']:,}</b> | Phishing (&gt;70%): <b>{rt['phishing']:,}</b>
      </p>
    </div>
  </div>

  <div class="card">
    <h3 style="margin-top:0;">Algorithm Comparison Table (1,00,000 Unseen Test URLs)</h3>
    <table>
      <thead>
        <tr><th>Algorithm</th><th>Tested URLs</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th><th>ROC-AUC</th></tr>
      </thead>
      <tbody>{rows_html}</tbody>
    </table>
  </div>
</body>
</html>"""

with open("frontend/dist/benchmark.html", "w", encoding="utf-8") as f:
    f.write(html)
print("STATIC_PAGE_BUILT!")
