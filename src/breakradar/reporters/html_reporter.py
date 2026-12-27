"""Self-contained interactive HTML Radar Dashboard generator (zero external CDN dependencies)."""

from __future__ import annotations

import html
import json

from breakradar.models import BriefingReport


def render_html_dashboard(report: BriefingReport) -> str:
    """Generate a single-file interactive HTML dashboard ready for local viewing or GitHub Pages."""
    payload_json = json.dumps(report.to_dict(), ensure_ascii=False).replace("</", "<\\/")
    title_esc = html.escape(f"BreakRadar — {report.repo_name}")
    repo_esc = html.escape(report.repo_name)
    profile_esc = html.escape(report.profile_name)
    gen_esc = html.escape(report.generated_at[:19].replace("T", " ") + " UTC")
    summary_esc = html.escape(report.executive_summary)

    return f"""<!DOCTYPE html>
<html lang="{html.escape(report.language)}">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>{title_esc}</title>
  <style>
    :root {{
      --bg: #0b1020;
      --surface: #121932;
      --surface-2: #192344;
      --border: #273561;
      --text: #e8eefc;
      --muted: #93a3c8;
      --accent: #38bdf8;
      --crit: #f43f5e;
      --high: #fb923c;
      --med: #facc15;
      --low: #60a5fa;
      --ok: #34d399;
      --hit: #c084fc;
      --code-bg: #070b16;
    }}
    body.light {{
      --bg: #f6f8fc;
      --surface: #ffffff;
      --surface-2: #f0f4fb;
      --border: #d9e2f2;
      --text: #0f172a;
      --muted: #475569;
      --accent: #0284c7;
      --crit: #e11d48;
      --high: #ea580c;
      --med: #ca8a04;
      --low: #2563eb;
      --ok: #059669;
      --hit: #7c3aed;
      --code-bg: #f1f5f9;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.55;
    }}
    .wrap {{ max-width: 1120px; margin: 0 auto; padding: 28px 20px 64px; }}
    header {{
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
      gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border);
    }}
    .brand {{ display: flex; align-items: center; gap: 12px; }}
    .radar-dot {{
      width: 14px; height: 14px; border-radius: 50%; background: var(--accent);
      box-shadow: 0 0 0 6px rgba(56, 189, 248, 0.18);
    }}
    h1 {{ margin: 0; font-size: 1.55rem; letter-spacing: -0.02em; }}
    .meta {{ color: var(--muted); font-size: 0.88rem; margin-top: 4px; }}
    .btn {{
      background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
      padding: 8px 14px; border-radius: 8px; cursor: pointer; font-size: 0.85rem;
    }}
    .btn:hover {{ border-color: var(--accent); }}
    .summary-box {{
      margin: 20px 0; padding: 16px 20px; border-radius: 12px;
      background: var(--surface); border: 1px solid var(--border);
      border-left: 4px solid var(--accent); font-size: 0.98rem;
    }}
    .kpis {{
      display: grid; grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
      gap: 12px; margin: 18px 0 24px;
    }}
    .kpi {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 14px 16px;
    }}
    .kpi-label {{ font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }}
    .kpi-val {{ font-size: 1.65rem; font-weight: 700; margin-top: 4px; }}
    .controls {{
      display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 18px;
    }}
    .search {{
      flex: 1 1 240px; padding: 9px 14px; border-radius: 9px;
      border: 1px solid var(--border); background: var(--surface); color: var(--text);
      font-size: 0.9rem;
    }}
    .pill {{
      padding: 6px 12px; border-radius: 999px; border: 1px solid var(--border);
      background: var(--surface); color: var(--muted); cursor: pointer; font-size: 0.82rem;
    }}
    .pill.active {{ background: var(--accent); color: #041221; border-color: var(--accent); font-weight: 600; }}
    .signal-card {{
      background: var(--surface); border: 1px solid var(--border);
      border-radius: 14px; padding: 18px 20px; margin-bottom: 14px;
      transition: border-color 0.15s ease;
    }}
    .signal-card:hover {{ border-color: var(--accent); }}
    .card-top {{ display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; align-items: center; }}
    .badges {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
    .badge {{
      display: inline-block; padding: 3px 9px; border-radius: 6px;
      font-size: 0.74rem; font-weight: 700; text-transform: uppercase; letter-spacing: 0.03em;
    }}
    .sev-critical {{ background: rgba(244,63,94,0.18); color: var(--crit); border: 1px solid rgba(244,63,94,0.4); }}
    .sev-high {{ background: rgba(251,146,60,0.18); color: var(--high); border: 1px solid rgba(251,146,60,0.4); }}
    .sev-medium {{ background: rgba(250,204,21,0.16); color: var(--med); border: 1px solid rgba(250,204,21,0.35); }}
    .sev-low, .sev-info {{ background: rgba(96,165,250,0.15); color: var(--low); border: 1px solid rgba(96,165,250,0.35); }}
    .badge-hit {{ background: rgba(192,132,252,0.18); color: var(--hit); border: 1px solid rgba(192,132,252,0.45); }}
    .badge-cat {{ background: var(--surface-2); color: var(--muted); border: 1px solid var(--border); }}
    .badge-new {{ background: rgba(56,189,248,0.16); color: var(--accent); border: 1px solid rgba(56,189,248,0.4); }}
    .score-chip {{ font-weight: 700; font-size: 0.92rem; color: var(--text); }}
    .card-title {{ margin: 10px 0 6px; font-size: 1.08rem; font-weight: 650; }}
    .card-desc {{ margin: 0 0 12px; color: var(--muted); font-size: 0.93rem; }}
    .ev-list {{ display: grid; gap: 8px; margin-top: 10px; }}
    .ev-item {{
      background: var(--code-bg); border: 1px solid var(--border);
      border-radius: 9px; padding: 10px 12px; font-size: 0.84rem;
    }}
    .ev-loc {{ color: var(--accent); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 600; }}
    .ev-reason {{ color: var(--muted); font-size: 0.81rem; margin: 3px 0 6px; }}
    pre {{
      margin: 0; overflow-x: auto; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 0.82rem; color: var(--text);
    }}
    .action-row {{
      margin-top: 12px; padding-top: 10px; border-top: 1px dashed var(--border);
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px;
      font-size: 0.85rem;
    }}
    .cmd-code {{
      background: var(--code-bg); padding: 5px 10px; border-radius: 6px;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace; color: var(--ok);
    }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    details.safe-drawer {{
      margin-top: 26px; background: var(--surface); border: 1px solid var(--border);
      border-radius: 12px; padding: 14px 18px;
    }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 12px; font-size: 0.86rem; }}
    th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); }}
    th {{ color: var(--muted); font-weight: 600; }}
    .empty {{ text-align: center; padding: 40px 20px; color: var(--muted); }}
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <div class="brand">
          <span class="radar-dot"></span>
          <h1>BreakRadar — {repo_esc}</h1>
        </div>
        <div class="meta">Profile: <strong>{profile_esc}</strong> · Generated: {gen_esc} · Files: {report.files_scanned} · Callsites: {report.total_callsites}</div>
      </div>
      <button class="btn" id="themeBtn" type="button">Toggle Light / Dark</button>
    </header>

    <div class="summary-box">{summary_esc}</div>

    <div class="kpis" id="kpiGrid"></div>

    <div class="controls">
      <input class="search" id="searchInput" type="search" placeholder="Filter by package, file path, symbol, CVE, or model ID..." />
      <button class="pill active" data-filter="all">All</button>
      <button class="pill" data-filter="verified">★ Verified Hits</button>
      <button class="pill" data-filter="breaking_change">💥 Breaking</button>
      <button class="pill" data-filter="security_cve">🛡️ Security</button>
      <button class="pill" data-filter="sunset_eol">⏳ Sunsets</button>
      <button class="pill" data-filter="license_drift">⚖️ License</button>
      <button class="pill" data-filter="maintainer_risk">🏚️ Maintainer</button>
    </div>

    <div id="signalList"></div>

    <details class="safe-drawer" id="safeDrawer">
      <summary style="cursor:pointer;font-weight:600;color:var(--ok);">✅ Safe No-Op Upgrades (<span id="safeCount">0</span>) — click to inspect</summary>
      <div id="safeTable"></div>
    </details>
  </div>

  <script>
    const REPORT = {payload_json};
    let activeFilter = 'all';

    function esc(s) {{
      return String(s ?? '').replace(/[&<>"']/g, c => ({{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}}[c]));
    }}

    function renderKPIs() {{
      const st = REPORT.stats || {{}};
      const sev = st.by_severity || {{}};
      const items = [
        ['Critical', sev.critical || 0, 'var(--crit)'],
        ['High', sev.high || 0, 'var(--high)'],
        ['Verified Hits', st.verified_hits || 0, 'var(--hit)'],
        ['Sunsets / EOL', st.upcoming_sunsets || 0, 'var(--med)'],
        ['Safe Upgrades', (REPORT.safe_upgrades || []).length, 'var(--ok)'],
        ['Max Risk Score', (REPORT.max_score || 0).toFixed(1) + ' / 10', 'var(--accent)'],
      ];
      document.getElementById('kpiGrid').innerHTML = items.map(([lbl, val, col]) =>
        `<div class="kpi"><div class="kpi-label">${{esc(lbl)}}</div><div class="kpi-val" style="color:${{col}}">${{esc(val)}}</div></div>`
      ).join('');
    }}

    function renderSignals() {{
      const q = (document.getElementById('searchInput').value || '').toLowerCase().trim();
      const filtered = (REPORT.signals || []).filter(sig => {{
        if (activeFilter === 'verified' && sig.impact_level !== 'verified_hit') return false;
        if (activeFilter !== 'all' && activeFilter !== 'verified' && sig.category !== activeFilter) return false;
        if (!q) return true;
        const blob = [sig.package, sig.title, sig.summary, sig.ai_summary, sig.ecosystem, sig.category,
          ...(sig.evidence || []).map(e => e.file + ' ' + e.symbol + ' ' + e.snippet)].join(' ').toLowerCase();
        return blob.includes(q);
      }});

      const container = document.getElementById('signalList');
      if (!filtered.length) {{
        container.innerHTML = `<div class="empty">No signals match the current filter.</div>`;
        return;
      }}

      container.innerHTML = filtered.map(sig => {{
        const evHtml = (sig.evidence || []).slice(0, 6).map(e => `
          <div class="ev-item">
            <div class="ev-loc">${{esc(e.file)}}:${{esc(e.line)}} · <span>${{esc(e.symbol)}}</span></div>
            <div class="ev-reason">${{esc(e.reason)}}</div>
            <pre>${{esc(e.snippet)}}</pre>
          </div>
        `).join('');

        const diffHtml = sig.ai_migration_diff ? `
          <div class="ev-item" style="margin-top:8px;">
            <div class="ev-loc">Suggested Migration Diff</div>
            <pre>${{esc(sig.ai_migration_diff)}}</pre>
          </div>` : '';

        const cmd = (sig.migration_steps && sig.migration_steps[0]) ? sig.migration_steps[0] : '';
        const link = sig.source_url ? `<a href="${{esc(sig.source_url)}}" target="_blank" rel="noopener">View Upstream Reference ↗</a>` : '';
        return `
          <article class="signal-card">
            <div class="card-top">
              <div class="badges">
                <span class="badge sev-${{esc(sig.severity)}}">${{esc(sig.severity)}}</span>
                <span class="badge badge-cat">${{esc(sig.ecosystem)}} · ${{esc(sig.category)}}</span>
                ${{sig.impact_level === 'verified_hit' ? '<span class="badge badge-hit">★ Verified Callsite Hit</span>' : ''}}
                ${{sig.is_new_since_last_run ? '<span class="badge badge-new">NEW</span>' : ''}}
                ${{sig.deadline_date ? `<span class="badge badge-cat">Due ${{esc(sig.deadline_date)}}</span>` : ''}}
              </div>
              <div class="score-chip">${{Number(sig.score).toFixed(1)}} / 10</div>
            </div>
            <h3 class="card-title">${{esc(sig.title)}}</h3>
            <p class="card-desc">${{esc(sig.ai_summary || sig.summary)}}</p>
            <div class="ev-list">${{evHtml}}${{diffHtml}}</div>
            <div class="action-row">
              ${{cmd ? `<span class="cmd-code">${{esc(cmd)}}</span>` : '<span></span>'}}
              ${{link}}
            </div>
          </article>
        `;
      }}).join('');
    }}

    function renderSafeUpgrades() {{
      const rows = REPORT.safe_upgrades || [];
      document.getElementById('safeCount').textContent = rows.length;
      if (!rows.length) {{
        document.getElementById('safeTable').innerHTML = '<p style="color:var(--muted)">None recorded in this scan.</p>';
        return;
      }}
      document.getElementById('safeTable').innerHTML = `
        <table>
          <thead><tr><th>Package</th><th>Ecosystem</th><th>Current</th><th>Latest</th><th>Jump</th><th>Callsites</th></tr></thead>
          <tbody>${{rows.map(u => `<tr><td><code>${{esc(u.package)}}</code></td><td>${{esc(u.ecosystem)}}</td><td>${{esc(u.current_version)}}</td><td>${{esc(u.latest_version)}}</td><td>${{esc(u.jump)}}</td><td>${{esc(u.callsites_count)}}</td></tr>`).join('')}}</tbody>
        </table>
      `;
    }}

    document.querySelectorAll('.pill').forEach(btn => {{
      btn.addEventListener('click', () => {{
        document.querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
        btn.classList.add('active');
        activeFilter = btn.dataset.filter;
        renderSignals();
      }});
    }});
    document.getElementById('searchInput').addEventListener('input', renderSignals);
    document.getElementById('themeBtn').addEventListener('click', () => document.body.classList.toggle('light'));

    renderKPIs();
    renderSignals();
    renderSafeUpgrades();
  </script>
</body>
</html>
"""
