#!/usr/bin/env python3
"""Antigravity-inspired VirusTotal local workspace UI for MalBox SHA-256 reports.

Pure Python 3 stdlib server reading extracted evidence folders read-only
(default: /home/kali/malbox-evidence). Preserves exact VirusTotal file tab and
section ordering while using an understated, crisp desktop studio workspace UI.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

CLIENT_DIR = Path(__file__).resolve().parent
if str(CLIENT_DIR) not in sys.path:
    sys.path.insert(0, str(CLIENT_DIR))

from vt_report import (  # noqa: E402
    DEFAULT_EVIDENCE_DIR,
    build_vt_sha256_report,
    list_evidence_jobs,
    render_vt_report_markdown,
)

VALID_TABS = ("detection", "details", "relations", "behavior", "community")


def _esc(val: Any) -> str:
    if val is None or val == "":
        return '<span class="muted">unverified</span>'
    return html.escape(str(val), quote=True)


def _esc_blank(val: Any) -> str:
    if val is None or val == "":
        return '<span class="muted">—</span>'
    return html.escape(str(val), quote=True)


def _safe_json_for_script(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=True).replace("</", "<\\/")


def _fmt_bytes(num: Any) -> str:
    if not isinstance(num, (int, float)):
        return "unverified"
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit} ({int(num):,} B)"
        val /= 1024.0
    return f"{num} B"


def _status_dot(status: str) -> str:
    s = str(status).lower()
    if s in ("completed", "yara_family_rule", "corroborated_static_and_dynamic", "not_likely_packed"):
        cls = "dot-ok"
    elif s in ("failed", "likely_packed", "confirmed_indicator_pattern", "confirmed_c2_indicator_pattern", "confirmed_crypto_or_config_decryption"):
        cls = "dot-bad"
    elif s in ("partial", "pending", "possibly_packed_or_encrypted_sections", "suspicious_malicious_logic"):
        cls = "dot-warn"
    else:
        cls = "dot-muted"
    return f'<span class="dot {cls}"></span>'


_CSS = """
:root {
  --bg: #0b0e14;
  --rail: #0f131b;
  --surface: #131822;
  --surface-2: #191f2c;
  --surface-hover: #1e2536;
  --border: rgba(255, 255, 255, 0.08);
  --border-strong: rgba(255, 255, 255, 0.14);
  --text: #e6ebf5;
  --text-2: #9ba5b8;
  --text-3: #636e82;
  --accent: #7aa2f7;
  --accent-dim: rgba(122, 162, 247, 0.12);
  --ok: #34d399;
  --warn: #fbbf24;
  --bad: #f87171;
  --canvas-dot: rgba(255, 255, 255, 0.07);
  --code-bg: #090c11;
}
[data-theme="light"] {
  --bg: #f6f7f9;
  --rail: #fbfbfc;
  --surface: #ffffff;
  --surface-2: #f2f4f8;
  --surface-hover: #eaeef5;
  --border: rgba(15, 23, 42, 0.09);
  --border-strong: rgba(15, 23, 42, 0.16);
  --text: #111827;
  --text-2: #4b5563;
  --text-3: #9ca3af;
  --accent: #1d4ed8;
  --accent-dim: rgba(29, 78, 216, 0.08);
  --ok: #10b981;
  --warn: #d97706;
  --bad: #dc2626;
  --canvas-dot: rgba(15, 23, 42, 0.09);
  --code-bg: #f8fafc;
}
* { box-sizing: border-box; }
html, body { height: 100%; }
body {
  margin: 0;
  font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  font-size: 13px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre, .mono {
  font-family: "JetBrains Mono", "SF Mono", "Fira Code", Consolas, monospace;
  font-variant-numeric: tabular-nums;
}
code { font-size: 12px; color: var(--text); }
.muted { color: var(--text-3); }

/* Shell */
.topbar {
  position: sticky;
  top: 0;
  z-index: 40;
  height: 48px;
  background: var(--rail);
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 16px;
  padding: 0 18px;
  backdrop-filter: blur(8px);
}
.brand-group { display: flex; align-items: center; gap: 10px; min-width: 0; }
.brand {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  font-size: 13.5px;
  color: var(--text);
  letter-spacing: -0.01em;
}
.crumb-sep { color: var(--text-3); }
.crumb {
  font-size: 12px;
  color: var(--text-2);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: 280px;
}
.cmd-search {
  flex: 1;
  max-width: 460px;
  display: flex;
  align-items: center;
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 0 10px;
  height: 30px;
  gap: 8px;
}
.cmd-search:focus-within { border-color: var(--accent); }
.cmd-search input {
  flex: 1;
  background: transparent;
  border: 0;
  outline: 0;
  color: var(--text);
  font-size: 12.5px;
}
.kbd {
  font-size: 11px;
  color: var(--text-3);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 0 5px;
  line-height: 1.5;
}
.top-actions { display: flex; align-items: center; gap: 8px; }
.btn {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  height: 28px;
  padding: 0 10px;
  border-radius: 6px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text-2);
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.btn:hover { background: var(--surface-hover); color: var(--text); text-decoration: none; border-color: var(--border-strong); }
.btn.active { background: var(--accent-dim); color: var(--accent); border-color: var(--accent); }

.app-layout {
  display: grid;
  grid-template-columns: 256px 1fr;
  min-height: calc(100vh - 48px);
}
.sidebar {
  background: var(--rail);
  border-right: 1px solid var(--border);
  padding: 14px 10px;
  display: flex;
  flex-direction: column;
  gap: 18px;
}
.rail-heading {
  font-size: 11px;
  font-weight: 600;
  text-transform: uppercase;
  letter-spacing: 0.06em;
  color: var(--text-3);
  padding: 0 8px 6px;
}
.job-item {
  display: flex;
  flex-direction: column;
  gap: 2px;
  padding: 7px 9px;
  border-radius: 6px;
  color: var(--text-2);
  border: 1px solid transparent;
  margin-bottom: 2px;
}
.job-item:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }
.job-item.active {
  background: var(--surface-2);
  border-color: var(--border-strong);
  color: var(--text);
}
.job-row-1 { display: flex; align-items: center; justify-content: space-between; gap: 6px; font-weight: 500; font-size: 12.5px; }
.job-row-2 { font-size: 11px; color: var(--text-3); display: flex; justify-content: space-between; }

.outline-link {
  display: block;
  padding: 4px 8px;
  border-radius: 5px;
  font-size: 12px;
  color: var(--text-2);
}
.outline-link:hover { background: var(--surface-2); color: var(--text); text-decoration: none; }

.workspace {
  padding: 20px 28px 48px;
  min-width: 0;
}
.workspace-inner { max-width: 1160px; margin: 0 auto; }
@media (max-width: 960px) {
  .app-layout { grid-template-columns: 1fr; }
  .sidebar { display: none; }
  .workspace { padding: 16px; }
}

/* Status dots & clean tags */
.dot { display: inline-block; width: 7px; height: 7px; border-radius: 50%; flex-shrink: 0; }
.dot-ok { background: var(--ok); }
.dot-warn { background: var(--warn); }
.dot-bad { background: var(--bad); }
.dot-muted { background: var(--text-3); }
.chip {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  padding: 1px 7px;
  border-radius: 4px;
  border: 1px solid var(--border);
  background: var(--surface-2);
  font-size: 11.5px;
  color: var(--text-2);
  font-family: "JetBrains Mono", Consolas, monospace;
}

/* VT Summary Header */
.vt-header {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 16px 20px;
  display: grid;
  grid-template-columns: 124px 1fr;
  gap: 22px;
  align-items: center;
  margin-bottom: 16px;
}
@media (max-width: 680px) { .vt-header { grid-template-columns: 1fr; } }
.donut-box { display: flex; flex-direction: column; align-items: center; gap: 4px; }
.donut-svg { width: 92px; height: 92px; }
.donut-sub { font-size: 11px; color: var(--text-3); text-align: center; }

.file-title-row {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  flex-wrap: wrap;
}
.file-title { font-size: 16.5px; font-weight: 600; letter-spacing: -0.01em; }
.sha-line {
  display: flex;
  align-items: center;
  gap: 8px;
  margin-top: 3px;
  flex-wrap: wrap;
}
.sha-code {
  font-family: "JetBrains Mono", Consolas, monospace;
  font-size: 12px;
  color: var(--text-2);
  word-break: break-all;
}
.copy-btn {
  border: 1px solid var(--border);
  background: transparent;
  color: var(--text-3);
  border-radius: 4px;
  padding: 1px 6px;
  font-size: 11px;
  cursor: pointer;
}
.copy-btn:hover { color: var(--text); border-color: var(--border-strong); }

.meta-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px 18px;
  margin-top: 12px;
  padding-top: 12px;
  border-top: 1px solid var(--border);
}
.meta-k { font-size: 11px; color: var(--text-3); text-transform: uppercase; letter-spacing: 0.04em; }
.meta-v { font-size: 12.5px; font-weight: 500; margin-top: 2px; display: flex; align-items: center; gap: 6px; }
.tag-row { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }

/* VT Tabs */
.vt-tabs {
  display: flex;
  gap: 2px;
  border-bottom: 1px solid var(--border);
  margin-bottom: 18px;
  overflow-x: auto;
}
.vt-tab {
  display: inline-flex;
  align-items: center;
  gap: 7px;
  padding: 9px 14px;
  font-size: 12.5px;
  font-weight: 500;
  color: var(--text-2);
  border-bottom: 2px solid transparent;
  white-space: nowrap;
}
.vt-tab:hover { color: var(--text); text-decoration: none; }
.vt-tab.active { color: var(--text); border-bottom-color: var(--accent); }
.tab-cnt { font-size: 11px; font-family: monospace; color: var(--text-3); background: var(--surface-2); padding: 0 5px; border-radius: 4px; }

/* Panels & Tables */
.panel {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: 8px;
  margin-bottom: 14px;
  overflow: hidden;
}
.panel-head {
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 10px;
  background: var(--rail);
}
.panel-title { font-size: 12.5px; font-weight: 600; color: var(--text); letter-spacing: -0.01em; }
.panel-note { font-size: 11.5px; color: var(--text-3); }
.panel-body { padding: 14px 16px; }
.panel-body.flush { padding: 0; }

.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(380px, 1fr)); gap: 14px; }

table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { padding: 8px 14px; text-align: left; border-bottom: 1px solid var(--border); vertical-align: top; }
tr:last-child td { border-bottom: 0; }
th { font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.04em; color: var(--text-3); background: var(--rail); }
tbody tr:hover td { background: var(--surface-2); }

.kv-table th { width: 190px; background: transparent; color: var(--text-3); text-transform: none; font-weight: 500; font-size: 12px; }
.kv-table td { font-size: 12.5px; word-break: break-word; }

.bar-track { display: inline-block; width: 76px; height: 4px; background: var(--surface-2); border-radius: 2px; vertical-align: middle; margin-right: 8px; overflow: hidden; }
.bar-val { height: 100%; background: var(--accent); }
.bar-val.high { background: var(--bad); }
.bar-val.med { background: var(--warn); }

.quiet-banner {
  padding: 10px 14px;
  border: 1px solid var(--border);
  border-left: 3px solid var(--text-3);
  border-radius: 6px;
  background: var(--surface-2);
  color: var(--text-2);
  font-size: 12.5px;
}
.quiet-banner.warn { border-left-color: var(--warn); }

.code-viewer {
  background: var(--code-bg);
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px;
  font-family: "JetBrains Mono", Consolas, monospace;
  font-size: 11.5px;
  line-height: 1.55;
  color: var(--text-2);
  overflow: auto;
  max-height: 360px;
  white-space: pre;
  margin: 0;
}

/* Split IDE pane for Ghidra ASM + Decompiled C */
.split-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-top: 8px; }
@media (max-width: 900px) { .split-grid { grid-template-columns: 1fr; } }
.split-pane-lbl { font-size: 11px; font-weight: 600; color: var(--text-3); margin-bottom: 4px; text-transform: uppercase; letter-spacing: 0.04em; }

/* Relations Graph Canvas */
.graph-wrap { display: grid; grid-template-columns: 1fr 296px; min-height: 470px; }
@media (max-width: 920px) { .graph-wrap { grid-template-columns: 1fr; } }
.graph-canvas {
  position: relative;
  background-color: var(--code-bg);
  background-image: radial-gradient(var(--canvas-dot) 1px, transparent 1px);
  background-size: 20px 20px;
  overflow: hidden;
  min-height: 470px;
}
.graph-toolbar {
  position: absolute;
  top: 10px;
  left: 10px;
  z-index: 5;
  display: flex;
  flex-wrap: wrap;
  gap: 4px;
}
.graph-inspector {
  border-left: 1px solid var(--border);
  background: var(--rail);
  padding: 14px;
  overflow-y: auto;
  max-height: 470px;
  font-size: 12px;
}

.filter-input {
  height: 26px;
  padding: 0 8px;
  border-radius: 5px;
  border: 1px solid var(--border);
  background: var(--surface);
  color: var(--text);
  font-size: 12px;
  outline: 0;
}
.filter-input:focus { border-color: var(--accent); }

details summary { cursor: pointer; font-size: 12.5px; font-weight: 500; color: var(--text); padding: 4px 0; }
details summary:hover { color: var(--accent); }
"""

_COMMON_JS = """
(function() {
  const root = document.documentElement;
  const saved = localStorage.getItem('malbox-theme') || 'dark';
  if (saved === 'light') root.setAttribute('data-theme', 'light');
  window.toggleTheme = function() {
    const next = root.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
    if (next === 'light') root.setAttribute('data-theme', 'light');
    else root.removeAttribute('data-theme');
    localStorage.setItem('malbox-theme', next);
  };
  window.copyText = function(text, btn) {
    if (navigator.clipboard) navigator.clipboard.writeText(text);
    const old = btn.textContent;
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = old; }, 1200);
  };
  window.filterTable = function(inputId, containerId) {
    const q = (document.getElementById(inputId).value || '').toLowerCase();
    document.querySelectorAll('#' + containerId + ' tbody tr').forEach(tr => {
      tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
    });
  };
  document.addEventListener('keydown', e => {
    if (e.key === '/' && document.activeElement.tagName !== 'INPUT') {
      e.preventDefault();
      const s = document.getElementById('global-search');
      if (s) s.focus();
    }
  });
})();
"""


def _app_shell(
    *,
    title: str,
    breadcrumb: str,
    evidence_dir: Path,
    jobs: list[dict[str, Any]],
    active_job_id: str | None,
    active_tab: str,
    outline_items: list[tuple[str, str]],
    search_query: str,
    top_actions_html: str,
    main_html: str,
) -> str:
    rail_jobs = []
    for j in jobs:
        sha = j["sha256"] or j["job_id"]
        is_act = j["job_id"] == active_job_id
        tab_target = active_tab if active_tab in VALID_TABS else "relations"
        href = f"/gui/file/{quote(sha)}/{tab_target}?job_id={quote(j['job_id'])}"
        rail_jobs.append(
            f"""<a class="job-item {'active' if is_act else ''}" href="{href}">
              <span class="job-row-1"><span>{_status_dot(j['final_status'])} {html.escape(j['filename'])}</span></span>
              <span class="job-row-2"><span class="mono">{html.escape(j['job_id'][:15])}</span><span>{html.escape(sha[:8])}</span></span>
            </a>"""
        )

    outline_html = "".join(
        f'<a class="outline-link" href="#{html.escape(anchor)}">{html.escape(lbl)}</a>'
        for anchor, lbl in outline_items
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} · MalBox</title>
  <style>{_CSS}</style>
</head>
<body>
  <header class="topbar">
    <div class="brand-group">
      <a href="/" class="brand">
        <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2L2 7l10 5 10-5-10-5z"/><path d="M2 17l10 5 10-5"/><path d="M2 12l10 5 10-5"/></svg>
        MalBox
      </a>
      <span class="crumb-sep">/</span>
      <span class="crumb mono">{html.escape(breadcrumb)}</span>
    </div>
    <form class="cmd-search" action="/" method="get">
      <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" style="color:var(--text-3);"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>
      <input id="global-search" type="text" name="q" value="{html.escape(search_query, quote=True)}" placeholder="Lookup SHA-256, job ID, filename..." />
      <span class="kbd">/</span>
    </form>
    <div class="top-actions">
      {top_actions_html}
      <button type="button" class="btn" onclick="toggleTheme()">Theme</button>
    </div>
  </header>

  <div class="app-layout">
    <aside class="sidebar">
      <div>
        <div class="rail-heading">Artifacts ({len(jobs)})</div>
        {''.join(rail_jobs) or '<div class="muted" style="padding:8px;">No evidence folders</div>'}
      </div>
      {f'<div><div class="rail-heading">Sections</div>{outline_html}</div>' if outline_items else ''}
      <div style="margin-top:auto;padding:8px;font-size:11px;color:var(--text-3);border-top:1px solid var(--border);">
        Source:<br><code style="font-size:11px;color:var(--text-2);">{html.escape(str(evidence_dir))}</code>
      </div>
    </aside>
    <main class="workspace">
      <div class="workspace-inner">{main_html}</div>
    </main>
  </div>
  <script>{_COMMON_JS}</script>
</body>
</html>"""


def _render_index(jobs: list[dict[str, Any]], query: str, evidence_dir: Path) -> str:
    q = query.strip().lower()
    filtered = [
        j for j in jobs
        if not q or q in j["sha256"] or q in j["job_id"].lower() or q in j["filename"].lower()
    ]
    rows = []
    for j in filtered:
        sha = j["sha256"] or j["job_id"]
        qp = f"?job_id={quote(j['job_id'])}"
        rows.append(
            f"""<tr>
              <td><a href="/gui/file/{quote(sha)}/relations{qp}"><strong>{html.escape(j['filename'])}</strong></a></td>
              <td class="mono">{html.escape(j['job_id'])}</td>
              <td><a class="mono" href="/gui/file/{quote(sha)}/relations{qp}">{html.escape(sha)}</a></td>
              <td>{_esc(j['file_type'])}</td>
              <td><span style="display:inline-flex;align-items:center;gap:6px;">{_status_dot(j['final_status'])} {html.escape(str(j['final_status']))}</span></td>
              <td style="white-space:nowrap;">
                <a class="chip" href="/gui/file/{quote(sha)}/detection{qp}">Detection</a>
                <a class="chip" href="/gui/file/{quote(sha)}/details{qp}">Details</a>
                <a class="chip" href="/gui/file/{quote(sha)}/relations{qp}">Relations</a>
                <a class="chip" href="/gui/file/{quote(sha)}/behavior{qp}">Behavior</a>
              </td>
            </tr>"""
        )

    main_html = f"""
    <div class="panel">
      <div class="panel-head">
        <span class="panel-title">Evidence Index ({len(filtered)})</span>
        <span class="panel-note">Offline Read-Only · VirusTotal-Aligned Schema</span>
      </div>
      <div class="panel-body flush" style="overflow-x:auto;">
        <table>
          <thead><tr><th>Sample</th><th>Job ID</th><th>SHA-256</th><th>Type</th><th>Status</th><th>Inspect</th></tr></thead>
          <tbody>{''.join(rows) or '<tr><td colspan="6" class="muted">No matching jobs.</td></tr>'}</tbody>
        </table>
      </div>
    </div>"""
    return _app_shell(
        title="Evidence Index",
        breadcrumb="evidence",
        evidence_dir=evidence_dir,
        jobs=jobs,
        active_job_id=None,
        active_tab="relations",
        outline_items=[],
        search_query=query,
        top_actions_html="",
        main_html=main_html,
    )


def _render_file_header(vt: dict[str, Any], active_tab: str, sibling_jobs: list[dict[str, Any]]) -> str:
    sha = vt["sha256"] or vt["job_id"]
    hdr = vt["header"]
    sigs = hdr["local_signal_counts"]
    capa_cnt = sigs["capa_capabilities"]
    high_sigs = (
        sigs["yara_non_header_hits"]
        + (1 if sigs["persistence_registry_hits"] > 0 else 0)
        + (1 if sigs["external_dns_queries"] > 0 else 0)
        + (1 if hdr["popular_threat_label"] != "unverified" else 0)
    )
    ring_color = "var(--bad)" if high_sigs >= 2 else ("var(--warn)" if capa_cnt > 0 else "var(--accent)")
    dash = min(238, max(24, int((min(capa_cnt, 50) / 50.0) * 238))) if capa_cnt else 0
    qp = f"?job_id={quote(vt['job_id'])}"

    sibling_sel = ""
    if len(sibling_jobs) > 1:
        opts = "".join(
            f'<option value="{html.escape(j["job_id"])}" {"selected" if j["job_id"] == vt["job_id"] else ""}>{html.escape(j["job_id"])} ({html.escape(j["final_status"])})</option>'
            for j in sibling_jobs
        )
        sibling_sel = f'<form method="get" style="display:inline;"><select name="job_id" onchange="this.form.submit()" class="filter-input">{opts}</select></form>'

    rel = vt["relations"]
    beh = vt["behavior"]
    det = vt["detection"]
    pe = vt["details"]["pe_info"]
    tab_counts = {
        "detection": len(det["crowdsourced_yara_rules"]),
        "details": len(pe["sections"]),
        "relations": rel["behavioral_graph"].get("node_count", 0),
        "behavior": len(beh["capabilities_capa"]),
        "community": len(vt["community"]["family_attribution"].get("candidates") or []),
    }
    tabs_html = "".join(
        f'<a class="vt-tab {"active" if t == active_tab else ""}" href="/gui/file/{quote(sha)}/{t}{qp}">{t.upper()} <span class="tab-cnt">{tab_counts[t]}</span></a>'
        for t in VALID_TABS
    )
    tags_html = "".join(f'<span class="chip">{html.escape(t)}</span>' for t in hdr["tags"])

    return f"""
    <section class="vt-header">
      <div class="donut-box">
        <svg class="donut-svg" viewBox="0 0 100 100">
          <circle cx="50" cy="50" r="38" fill="none" stroke="var(--surface-2)" stroke-width="5"/>
          <circle cx="50" cy="50" r="38" fill="none" stroke="{ring_color}" stroke-width="5" stroke-dasharray="{dash} 240" stroke-linecap="round" transform="rotate(-90 50 50)"/>
          <text x="50" y="48" text-anchor="middle" fill="var(--text)" font-size="20" font-weight="600" font-family="monospace">{capa_cnt}</text>
          <text x="50" y="62" text-anchor="middle" fill="var(--text-3)" font-size="8.5" letter-spacing="0.6">CAPA / {high_sigs} SIG</text>
        </svg>
        <div class="donut-sub">Cloud AV: unverified</div>
      </div>

      <div>
        <div class="file-title-row">
          <div class="file-title">{html.escape(hdr['filename'] or 'Unknown Sample')}</div>
          <div>{sibling_sel}</div>
        </div>
        <div class="sha-line">
          <span class="sha-code">{html.escape(sha)}</span>
          <button type="button" class="copy-btn" onclick="copyText('{html.escape(sha, quote=True)}', this)">Copy</button>
        </div>
        <div class="meta-strip">
          <div>
            <div class="meta-k">Family (Code/YARA)</div>
            <div class="meta-v">{_status_dot('failed' if hdr['popular_threat_label'] != 'unverified' else 'muted')} {html.escape(str(hdr['popular_threat_label']))}</div>
          </div>
          <div>
            <div class="meta-k">Packing Heuristic</div>
            <div class="meta-v">{_status_dot(hdr['packing_verdict'])} {html.escape(str(hdr['packing_verdict']))}</div>
          </div>
          <div>
            <div class="meta-k">Size / Format</div>
            <div class="meta-v">{_fmt_bytes(hdr['size_bytes'])}</div>
          </div>
          <div>
            <div class="meta-k">Sandbox Status</div>
            <div class="meta-v">{_status_dot(hdr['sandbox_final_status'])} {html.escape(str(hdr['sandbox_final_status']))} · {html.escape(vt['job_id'][:15])}</div>
          </div>
        </div>
        <div class="tag-row">{tags_html}</div>
      </div>
    </section>
    <nav class="vt-tabs">{tabs_html}</nav>"""


def _render_detection(vt: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    det = vt["detection"]
    local_rows = "".join(
        f"<tr><td><strong>{html.escape(e['engine'])}</strong></td><td>{_status_dot(e['status'])} {html.escape(str(e['status']))}</td><td>{_esc(e['result'])}</td></tr>"
        for e in det["local_engines"]
    )
    sb = det["sandbox_verdicts"]
    col_rows = "".join(
        f"<tr><td class='mono'>{html.escape(k)}</td><td>{_status_dot(v)} {html.escape(str(v))}</td></tr>"
        for k, v in sb["collector_statuses"].items()
    )
    yara_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(m.get('rule')))}</td><td>{_esc((m.get('meta') or {}).get('family'))}</td><td>{_esc((m.get('meta') or {}).get('severity'))}</td><td>{_esc((m.get('meta') or {}).get('description'))}</td></tr>"
        for m in det["crowdsourced_yara_rules"]
    ) or '<tr><td colspan="4" class="muted">No YARA rules matched.</td></tr>'

    html_out = f"""
    <div id="sec-vendors" class="panel">
      <div class="panel-head"><span class="panel-title">Security Vendors' Analysis</span><span class="chip">unverified</span></div>
      <div class="panel-body">
        <div class="quiet-banner">{html.escape(det['security_vendors_analysis']['reason'])} External AV scores are explicitly left <strong>unverified</strong>.</div>
      </div>
    </div>
    <div class="grid-2">
      <div id="sec-local" class="panel">
        <div class="panel-head"><span class="panel-title">Local Static &amp; Signature Engines</span></div>
        <div class="panel-body flush"><table><thead><tr><th>Engine</th><th>State</th><th>Output</th></tr></thead><tbody>{local_rows}</tbody></table></div>
      </div>
      <div id="sec-sandbox" class="panel">
        <div class="panel-head"><span class="panel-title">Sandbox Collectors</span><span class="panel-note">{html.escape(str(sb['sandbox_name']))}</span></div>
        <div class="panel-body flush"><table><thead><tr><th>Collector</th><th>Status</th></tr></thead><tbody>{col_rows or '<tr><td colspan="2" class="muted">unverified</td></tr>'}</tbody></table></div>
      </div>
    </div>
    <div id="sec-yara" class="panel">
      <div class="panel-head"><span class="panel-title">Local YARA Rules ({len(det['crowdsourced_yara_rules'])})</span><span class="panel-note">Sigma: {_esc(det['sigma_rules'])}</span></div>
      <div class="panel-body flush"><table><thead><tr><th>Rule</th><th>Family Meta</th><th>Severity</th><th>Description</th></tr></thead><tbody>{yara_rows}</tbody></table></div>
    </div>"""
    return html_out, [("sec-vendors", "Security Vendors"), ("sec-local", "Local Engines"), ("sec-sandbox", "Sandbox Collectors"), ("sec-yara", "YARA Rules")]


def _render_details(vt: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    d = vt["details"]
    bp = d["basic_properties"]
    pack = bp["packing_assessment"]
    hist = d["history"]
    pe = d["pe_info"]
    gh = d["ghidra_inspection"]
    st = d["strings_summary"]

    sec_rows = []
    for s in pe["sections"]:
        ent = float(s.get("entropy") or 0.0)
        pct = min(100, max(0, int((ent / 8.0) * 100)))
        bcls = "high" if ent >= 7.0 else ("med" if ent >= 6.4 else "")
        sec_rows.append(
            f"<tr><td class='mono'>{html.escape(str(s.get('name')))}</td><td class='mono'>{html.escape(str(s.get('virtual_address')))}</td><td>{html.escape(str(s.get('virtual_size')))}</td><td>{html.escape(str(s.get('raw_size')))}</td><td><span class='bar-track'><span class='bar-val {bcls}' style='width:{pct}%'></span></span><code>{ent:.4f}</code></td><td class='mono'>{html.escape(str(s.get('characteristics')))}</td></tr>"
        )

    imp_blocks = []
    for dll in pe["imported_dlls"]:
        fns = dll.get("functions") or []
        fn_str = ", ".join(f.get("name", "") for f in fns if f.get("name"))
        imp_blocks.append(f"<details><summary class='mono'>{html.escape(str(dll.get('dll')))} ({len(fns)})</summary><div class='mono' style='padding:6px 0 8px;color:var(--text-2);font-size:12px;'>{html.escape(fn_str)}</div></details>")

    pack_notes = "".join(f"<li>{html.escape(i)}</li>" for i in (pack.get("indicators") or [])) or "<li class='muted'>None</li>"

    # Ghidra split-pane ASM + C viewer
    code_pairs = gh.get("code_pairs") or []
    if code_pairs:
        pair_blocks = []
        for idx, cp in enumerate(code_pairs):
            ev_txt = " · ".join(cp.get("evidence") or []) or "No flagged pattern"
            open_attr = " open" if idx < 2 else ""
            pair_blocks.append(
                f"""<details{open_attr} style="border-bottom:1px solid var(--border);padding:8px 0;">
                  <summary class="mono" style="display:flex;justify-content:space-between;align-items:center;">
                    <span>{_status_dot(cp['verdict'])} {html.escape(str(cp['name']))} @ {html.escape(str(cp['entry']))}</span>
                    <span class="chip">C2={html.escape(str(cp['c2']))} · Crypto={html.escape(str(cp['crypto']))}</span>
                  </summary>
                  <div style="font-size:12px;color:var(--text-2);margin:6px 0;">{html.escape(ev_txt)}</div>
                  <div class="split-grid">
                    <div>
                      <div class="split-pane-lbl">Assembly (disassembly.txt)</div>
                      <pre class="code-viewer">{html.escape(cp.get('asm') or 'Unavailable')}</pre>
                    </div>
                    <div>
                      <div class="split-pane-lbl">Decompiled C ({html.escape(str(cp.get('c_file') or 'none'))})</div>
                      <pre class="code-viewer">{html.escape(cp.get('c_code') or 'Not decompiled / unavailable')}</pre>
                    </div>
                  </div>
                </details>"""
            )
        gh_body = "".join(pair_blocks)
    elif gh["function_analysis"].get("available"):
        gh_body = f"<div class='panel-note'>Analyzed {gh['function_analysis'].get('analyzed_function_count', 0)} functions (no ASM/C preview blocks cached).</div>"
    else:
        gh_body = f"<div class='quiet-banner warn'>Ghidra status: <code>{html.escape(str(gh['status']))}</code> ({html.escape(str(gh['export_assessment']))}) — {_esc(gh.get('log_error'))}</div>"

    str_lines = st["preview"]
    str_rows = "".join(f"<tr><td class='mono' style='color:var(--text-3);width:48px;'>{i+1}</td><td class='mono'>{html.escape(line)}</td></tr>" for i, line in enumerate(str_lines))

    html_out = f"""
    <div class="grid-2">
      <div id="sec-basic" class="panel">
        <div class="panel-head"><span class="panel-title">Basic Properties</span></div>
        <div class="panel-body flush">
          <table class="kv-table"><tbody>
            <tr><th>MD5</th><td class="mono">{_esc(bp['md5'])}</td></tr>
            <tr><th>SHA-1</th><td class="mono">{_esc(bp['sha1'])}</td></tr>
            <tr><th>SHA-256</th><td class="mono">{_esc(bp['sha256'])}</td></tr>
            <tr><th>SSDEEP / TLSH</th><td class="mono">{_esc(bp['ssdeep'])} / {_esc(bp['tlsh'])}</td></tr>
            <tr><th>File Type / Magic</th><td>{_esc(bp['file_type'])} ({_esc(bp['magic'])})</td></tr>
            <tr><th>File Size</th><td>{_fmt_bytes(bp['file_size'])}</td></tr>
            <tr><th>Entropy &amp; Packing</th><td><code style="margin-right:8px;">{html.escape(str(bp['entropy']))}</code> {_status_dot(str(pack.get('verdict')))} <strong>{html.escape(str(pack.get('verdict')))}</strong><ul style="margin:6px 0 0 16px;padding:0;color:var(--text-2);font-size:12px;">{pack_notes}</ul></td></tr>
          </tbody></table>
        </div>
      </div>
      <div id="sec-history" class="panel">
        <div class="panel-head"><span class="panel-title">History, Names &amp; Signature</span></div>
        <div class="panel-body flush">
          <table class="kv-table"><tbody>
            <tr><th>Job ID</th><td class="mono">{html.escape(str(hist['job_id']))}</td></tr>
            <tr><th>Analysis Start (UTC)</th><td class="mono">{_esc(hist['first_submission_in_lab'])}</td></tr>
            <tr><th>Dynamic Window</th><td class="mono">{_esc(hist['dynamic_started_at'])} &rarr; {_esc(hist['dynamic_completed_at'])}</td></tr>
            <tr><th>Observed Duration</th><td>{html.escape(str(hist['actual_observation_seconds']))}s (configured: {html.escape(str(hist['configured_observation_seconds']))}s)</td></tr>
            <tr><th>Target OS</th><td>{_esc(hist['target_os'])}</td></tr>
            <tr><th>Names</th><td class="mono">{', '.join(html.escape(n) for n in d['names']) or '<span class="muted">—</span>'}</td></tr>
            <tr><th>Signature Info</th><td>{'Unsigned (no Authenticode directory)' if isinstance(d['signature_info'], dict) and not d['signature_info'].get('has_authenticode_directory') else _esc(d['signature_info'])}</td></tr>
          </tbody></table>
        </div>
      </div>
    </div>

    <div id="sec-pe" class="panel">
      <div class="panel-head"><span class="panel-title">Portable Executable Info</span><span class="panel-note">{_esc(pe['architecture'])} · Entry {html.escape(str(pe['entry_point_rva']))} · Base {html.escape(str(pe['image_base']))} · Compiled {html.escape(str(pe['compilation_timestamp_utc']))}</span></div>
      <div class="panel-body flush">
        <table><thead><tr><th>Section</th><th>VirtAddr</th><th>VirtSize</th><th>RawSize</th><th>Entropy</th><th>Characteristics</th></tr></thead><tbody>{''.join(sec_rows) or '<tr><td colspan="6" class="muted">Not a PE or unverified</td></tr>'}</tbody></table>
      </div>
      <div class="panel-body" style="border-top:1px solid var(--border);">
        <div class="panel-title" style="margin-bottom:8px;">Imported Libraries ({len(pe['imported_dlls'])}) &amp; Exports ({len(pe['exports'])})</div>
        {''.join(imp_blocks) or '<div class="muted">No imports recorded.</div>'}
      </div>
    </div>

    <div id="sec-ghidra" class="panel">
      <div class="panel-head"><span class="panel-title">Ghidra Assembly &amp; Decompiled C Explorer</span><span class="panel-note">Total functions: {html.escape(str(gh['function_count']))} · {html.escape(str(gh['export_assessment']))}</span></div>
      <div class="panel-body">{gh_body}</div>
    </div>

    <div id="sec-strings" class="panel">
      <div class="panel-head">
        <span class="panel-title">Strings ({html.escape(str(st['source']))}, total={html.escape(str(st['count']))})</span>
        <input id="str-filter" class="filter-input" placeholder="Filter preview strings..." oninput="filterTable('str-filter', 'strings-tbl')" />
      </div>
      <div class="panel-body flush" style="max-height:320px;overflow:auto;">
        <table id="strings-tbl"><tbody>{str_rows or '<tr><td class="muted">None</td></tr>'}</tbody></table>
      </div>
    </div>"""
    return html_out, [("sec-basic", "Basic Properties"), ("sec-history", "History & Signature"), ("sec-pe", "PE Info"), ("sec-ghidra", "Ghidra ASM + C"), ("sec-strings", "Strings")]


def _render_relations(vt: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    rel = vt["relations"]
    bg = rel["behavioral_graph"]
    doms = rel["contacted_domains"]
    ips = rel["contacted_ips"]

    dom_rows = []
    for q in doms["external_queries"]:
        dom_rows.append(f"<tr><td class='mono'><strong>{html.escape(str(q.get('query_name')))}</strong></td><td>{_status_dot('failed')} external_query</td><td class='mono'>{html.escape(str(q.get('process_name')))} ({html.escape(str(q.get('pid')))})</td><td class='mono'>{html.escape(str(q.get('query_results')))} (status {html.escape(str(q.get('query_status')))})</td></tr>")
    for q in doms["local_hostname_lookups"]:
        dom_rows.append(f"<tr><td class='mono'>{html.escape(str(q.get('query_name')))}</td><td>{_status_dot('muted')} local_hostname</td><td class='mono'>{html.escape(str(q.get('process_name')))} ({html.escape(str(q.get('pid')))})</td><td class='mono'>{html.escape(str(q.get('query_results')))}</td></tr>")
    for sd in doms["static_candidates"]:
        dom_rows.append(f"<tr><td class='mono'>{html.escape(str(sd))}</td><td>{_status_dot('partial')} static_candidate</td><td>—</td><td class='muted'>Strings</td></tr>")

    ip_rows = []
    for c in ips["sample_attributed"] + ips["unattributed"]:
        cls = c.get("classification", "unattributed_traffic")
        ip_rows.append(f"<tr><td class='mono'>{html.escape(str(c.get('dst_ip')))}:{html.escape(str(c.get('dst_port')))}</td><td class='mono'>{html.escape(str(c.get('protocol')))}</td><td>{html.escape(str(cls))}</td><td class='mono'>PID {html.escape(str(c.get('pid')))}</td></tr>")
    for si in ips["static_candidates"]:
        ip_rows.append(f"<tr><td class='mono'>{html.escape(str(si))}</td><td>—</td><td>static_candidate</td><td>Strings</td></tr>")

    drop_rows = "".join(
        f"<tr><td class='mono'><strong>{html.escape(str(df.get('filename')))}</strong></td><td class='mono'>{html.escape(str(df.get('path')))}</td><td>{_fmt_bytes(df.get('size_bytes'))}</td><td class='mono'>{_esc(df.get('sha256'))}</td></tr>"
        for df in rel["dropped_files"]
    ) or '<tr><td colspan="4" class="muted">None recorded.</td></tr>'

    reg_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(r.get('operation')))}</td><td class='mono'>{html.escape(str(r.get('target_object')))}</td><td class='mono'>{html.escape(str(r.get('details')))}</td><td class='mono'>PID {html.escape(str(r.get('pid')))}</td></tr>"
        for r in rel["persistence_registry_keys"]
    ) or '<tr><td colspan="4" class="muted">None observed.</td></tr>'

    graph_json = _safe_json_for_script({"nodes": bg.get("nodes", []), "edges": bg.get("edges", [])})
    excl = bg.get("excluded_noise") or {}

    html_out = f"""
    <div id="sec-graph" class="panel">
      <div class="panel-head">
        <span class="panel-title">Relations Graph ({bg.get('node_count', 0)} nodes, {bg.get('edge_count', 0)} edges)</span>
        <span class="panel-note">Excluded noise: {html.escape(str(excl.get('filtered_network_control_and_os_events', 0)))} control/OS net · {html.escape(str(excl.get('filtered_registry_noise_events', 0)))} Tcpip/OS registry</span>
      </div>
      <div class="graph-wrap">
        <div class="graph-canvas">
          <div class="graph-toolbar">
            <button type="button" class="btn" onclick="agZoom(1.15)">+</button>
            <button type="button" class="btn" onclick="agZoom(0.87)">-</button>
            <button type="button" class="btn" onclick="agReset()">Reset</button>
            <button type="button" class="btn active" data-filter="all" onclick="agFilter('all', this)">All</button>
            <button type="button" class="btn" data-filter="network" onclick="agFilter('network', this)">Network</button>
            <button type="button" class="btn" data-filter="files" onclick="agFilter('files', this)">Files</button>
            <button type="button" class="btn" data-filter="registry" onclick="agFilter('registry', this)">Registry</button>
            <button type="button" class="btn" data-filter="ghidra" onclick="agFilter('ghidra', this)">Ghidra</button>
          </div>
          <svg id="ag-graph" width="100%" height="470" viewBox="-460 -250 920 500" style="cursor:grab;display:block;"></svg>
        </div>
        <aside class="graph-inspector" id="ag-inspector">
          <div class="rail-heading" style="padding:0 0 8px;">Inspector</div>
          <div class="muted">Click any node in the graph canvas to inspect its forensic attributes.</div>
        </aside>
      </div>
    </div>

    <div id="sec-domains" class="panel">
      <div class="panel-head"><span class="panel-title">Contacted Domains ({len(dom_rows)})</span></div>
      <div class="panel-body flush"><table><thead><tr><th>Domain / Host</th><th>Classification</th><th>Process</th><th>Resolution</th></tr></thead><tbody>{''.join(dom_rows) or '<tr><td colspan="4" class="muted">None observed</td></tr>'}</tbody></table></div>
    </div>

    <div class="grid-2">
      <div id="sec-ips" class="panel">
        <div class="panel-head"><span class="panel-title">Contacted IP Addresses ({len(ip_rows)})</span><span class="panel-note">Excluded control: {ips['excluded_control_traffic_count']} · bg: {ips['excluded_os_background_count']}</span></div>
        <div class="panel-body flush"><table><thead><tr><th>Endpoint</th><th>Proto</th><th>Class</th><th>PID</th></tr></thead><tbody>{''.join(ip_rows) or '<tr><td colspan="4" class="muted">No sample-attributed remote connections (isolated Net 2).</td></tr>'}</tbody></table></div>
      </div>
      <div id="sec-urls" class="panel">
        <div class="panel-head"><span class="panel-title">Contacted URLs &amp; File Parents</span></div>
        <div class="panel-body flush">
          <table class="kv-table"><tbody>
            <tr><th>URLs</th><td class="mono">{', '.join(html.escape(u) for u in rel['contacted_urls']) or '<span class="muted">unverified / none observed</span>'}</td></tr>
            <tr><th>Execution Parents</th><td>{_esc(rel['execution_parents'])}</td></tr>
            <tr><th>Bundled Files</th><td>{_esc(rel['bundled_files'])}</td></tr>
          </tbody></table>
        </div>
      </div>
    </div>

    <div id="sec-dropped" class="panel">
      <div class="panel-head"><span class="panel-title">Dropped Files ({len(rel['dropped_files'])})</span></div>
      <div class="panel-body flush"><table><thead><tr><th>Name</th><th>Sandbox Path</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>{drop_rows}</tbody></table></div>
    </div>

    <div id="sec-registry" class="panel">
      <div class="panel-head"><span class="panel-title">Modified Persistence Registry Keys ({len(rel['persistence_registry_keys'])})</span><span class="chip">OS/Tcpip noise filtered: {rel['registry_noise_filtered_count']}</span></div>
      <div class="panel-body flush"><table><thead><tr><th>Op</th><th>Target Object</th><th>Value Data</th><th>PID</th></tr></thead><tbody>{reg_rows}</tbody></table></div>
    </div>

    <script>
    (function() {{
      const GRAPH = {graph_json};
      const svg = document.getElementById('ag-graph');
      const insp = document.getElementById('ag-inspector');
      const ACCENTS = {{
        sample: '#7aa2f7', family: '#f87171', process: '#34d399', ghidra_function: '#38bdf8',
        yara_rule: '#fb7185', capability_group: '#818cf8', domain: '#fbbf24',
        network_endpoint: '#fb923c', static_url: '#f59e0b', dropped_file: '#a78bfa',
        registry_persistence: '#f43f5e', memory_dump: '#94a3b8'
      }};
      const LABELS = {{
        sample: 'SAMPLE', family: 'FAMILY', process: 'PROCESS', ghidra_function: 'GHIDRA',
        yara_rule: 'YARA', capability_group: 'CAPA', domain: 'DNS', network_endpoint: 'IP',
        static_url: 'URL', dropped_file: 'FILE', registry_persistence: 'REGISTRY', memory_dump: 'MEM'
      }};
      const nodes = GRAPH.nodes || [];
      const edges = GRAPH.edges || [];
      const pos = {{}};
      const center = nodes.find(n => n.type === 'sample') || nodes[0];
      const rest = nodes.filter(n => n !== center);
      if (center) pos[center.id] = {{ x: 0, y: 0 }};
      rest.forEach((n, idx) => {{
        const ring = (n.type === 'process' || n.type === 'family') ? 148 : 245 + (idx % 2) * 58;
        const angle = (2 * Math.PI * idx) / (rest.length || 1) - Math.PI / 2;
        pos[n.id] = {{ x: Math.cos(angle) * ring * 1.32, y: Math.sin(angle) * ring * 0.92 }};
      }});

      let vb = {{ x: -460, y: -250, w: 920, h: 500 }};
      function applyVB() {{ svg.setAttribute('viewBox', `${{vb.x}} ${{vb.y}} ${{vb.w}} ${{vb.h}}`); }}
      window.agZoom = f => {{ const nw = vb.w / f, nh = vb.h / f; vb.x += (vb.w - nw)/2; vb.y += (vb.h - nh)/2; vb.w = nw; vb.h = nh; applyVB(); }};
      window.agReset = () => {{ vb = {{ x: -460, y: -250, w: 920, h: 500 }}; applyVB(); }};

      function matchesGroup(type, grp) {{
        if (grp === 'all' || type === 'sample') return true;
        if (grp === 'network') return type === 'domain' || type === 'network_endpoint' || type === 'static_url' || type === 'process';
        if (grp === 'files') return type === 'dropped_file' || type === 'process';
        if (grp === 'registry') return type === 'registry_persistence' || type === 'process';
        if (grp === 'ghidra') return type === 'ghidra_function' || type === 'family';
        return true;
      }}
      function escJs(v) {{ return String(v).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); }}

      let activeFilter = 'all';
      window.agFilter = (grp, btn) => {{
        activeFilter = grp;
        document.querySelectorAll('[data-filter]').forEach(b => b.classList.toggle('active', b === btn));
        render();
      }};

      let dragging = false, start = null;
      svg.addEventListener('mousedown', e => {{ if (e.target === svg) {{ dragging = true; start = {{ x: e.clientX, y: e.clientY }}; }} }});
      window.addEventListener('mousemove', e => {{
        if (!dragging || !start) return;
        const sc = vb.w / (svg.clientWidth || 920);
        vb.x -= (e.clientX - start.x) * sc;
        vb.y -= (e.clientY - start.y) * sc;
        start = {{ x: e.clientX, y: e.clientY }};
        applyVB();
      }});
      window.addEventListener('mouseup', () => {{ dragging = false; }});

      function render() {{
        svg.innerHTML = '';
        const ns = 'http://www.w3.org/2000/svg';
        const visibleIds = new Set(nodes.filter(n => matchesGroup(n.type, activeFilter)).map(n => n.id));
        edges.forEach(ed => {{
          if (!visibleIds.has(ed.source) || !visibleIds.has(ed.target)) return;
          const s = pos[ed.source], t = pos[ed.target];
          if (!s || !t) return;
          const mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
          const path = document.createElementNS(ns, 'path');
          path.setAttribute('d', `M ${{s.x}} ${{s.y}} Q ${{mx}} ${{s.y}} ${{t.x}} ${{t.y}}`);
          path.setAttribute('fill', 'none');
          path.setAttribute('stroke', ed.attribution === 'static_unverified' ? 'var(--text-3)' : 'var(--border-strong)');
          path.setAttribute('stroke-width', '1.3');
          if (ed.attribution === 'static_unverified') path.setAttribute('stroke-dasharray', '4 3');
          svg.appendChild(path);

          const lbl = document.createElementNS(ns, 'text');
          lbl.setAttribute('x', (s.x + mx) / 2); lbl.setAttribute('y', (s.y + my) / 2 - 4);
          lbl.setAttribute('fill', 'var(--text-3)'); lbl.setAttribute('font-size', '8.5'); lbl.setAttribute('font-family', 'monospace');
          lbl.setAttribute('text-anchor', 'middle');
          lbl.textContent = ed.relation;
          svg.appendChild(lbl);
        }});

        nodes.forEach(n => {{
          if (!visibleIds.has(n.id)) return;
          const p = pos[n.id]; if (!p) return;
          const g = document.createElementNS(ns, 'g');
          g.style.cursor = 'pointer';
          const w = n.type === 'sample' ? 168 : 148;
          const h = 36;
          const rect = document.createElementNS(ns, 'rect');
          rect.setAttribute('x', p.x - w/2); rect.setAttribute('y', p.y - h/2);
          rect.setAttribute('width', w); rect.setAttribute('height', h); rect.setAttribute('rx', '6');
          rect.setAttribute('fill', 'var(--surface)');
          rect.setAttribute('stroke', ACCENTS[n.type] || '#7aa2f7');
          rect.setAttribute('stroke-width', n.type === 'sample' ? '1.8' : '1.1');

          const stripe = document.createElementNS(ns, 'rect');
          stripe.setAttribute('x', p.x - w/2); stripe.setAttribute('y', p.y - h/2);
          stripe.setAttribute('width', '4'); stripe.setAttribute('height', h); stripe.setAttribute('rx', '2');
          stripe.setAttribute('fill', ACCENTS[n.type] || '#7aa2f7');

          const kTxt = document.createElementNS(ns, 'text');
          kTxt.setAttribute('x', p.x - w/2 + 11); kTxt.setAttribute('y', p.y - 4);
          kTxt.setAttribute('fill', ACCENTS[n.type] || '#7aa2f7');
          kTxt.setAttribute('font-size', '8.5'); kTxt.setAttribute('font-family', 'monospace'); kTxt.setAttribute('font-weight', '600');
          kTxt.textContent = LABELS[n.type] || n.type;

          const vTxt = document.createElementNS(ns, 'text');
          vTxt.setAttribute('x', p.x - w/2 + 11); vTxt.setAttribute('y', p.y + 10);
          vTxt.setAttribute('fill', 'var(--text)');
          vTxt.setAttribute('font-size', '10.5');
          const lbl = String(n.label || n.id);
          vTxt.textContent = lbl.length > 21 ? lbl.slice(0, 19) + '…' : lbl;

          g.appendChild(rect); g.appendChild(stripe); g.appendChild(kTxt); g.appendChild(vTxt);
          g.addEventListener('click', () => {{
            const rows = Object.entries(n).map(([k, v]) => `<tr><th style="background:transparent;padding:4px 0;">${{escJs(k)}}</th><td class="mono" style="padding:4px 0 4px 8px;word-break:break-all;">${{escJs(typeof v === 'object' ? JSON.stringify(v) : v)}}</td></tr>`).join('');
            insp.innerHTML = `<div class="rail-heading" style="padding:0 0 8px;">${{escJs(n.type)}}</div><table><tbody>${{rows}}</tbody></table>`;
          }});
          svg.appendChild(g);
        }});
      }}
      render();
    }})();
    </script>"""
    return html_out, [("sec-graph", "Relations Graph"), ("sec-domains", "Contacted Domains"), ("sec-ips", "IP Addresses"), ("sec-urls", "URLs & Parents"), ("sec-dropped", "Dropped Files"), ("sec-registry", "Persistence Registry")]


def _render_behavior(vt: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    beh = vt["behavior"]
    att = beh["mitre_attack"]
    bg = vt["relations"]["behavioral_graph"]

    att_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(m.get('technique_id')))}</td><td><strong>{html.escape(str(m.get('technique_name')))}</strong></td><td>{html.escape(str(m.get('tactic')))}</td><td>{html.escape(str(m.get('observation_type')))}</td><td>{html.escape(str(m.get('confidence')))}</td><td style='font-size:12px;'>{html.escape('; '.join(m.get('evidence_references') or []))}</td></tr>"
        for m in (att.get("mappings") or [])
    ) or '<tr><td colspan="6" class="muted">No ATT&amp;CK techniques mapped.</td></tr>'

    capa_rows = "".join(
        f"<tr><td>{html.escape(str(c['name']))}</td><td class='mono' style='color:var(--text-2);'>{html.escape(str(c['namespace']))}</td></tr>"
        for c in beh["capabilities_capa"][:100]
    ) or '<tr><td colspan="2" class="muted">No CAPA capabilities available.</td></tr>'

    proc_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(p.get('pid')))}</td><td class='mono'>{html.escape(str(p.get('ppid')))}</td><td><strong>{html.escape(str(p.get('name')))}</strong></td><td class='mono'>{html.escape(str(p.get('command_line')))}</td></tr>"
        for p in beh["processes"]
    ) or '<tr><td colspan="4" class="muted">No process execution recorded.</td></tr>'

    reg_rows = "".join(
        f"<tr><td class='mono'>{html.escape(str(r.get('source')))}</td><td class='mono'>{html.escape(str(r.get('operation')))}</td><td class='mono'>{html.escape(str(r.get('target_object')))}</td><td class='mono'>{_esc_blank(r.get('details'))}</td></tr>"
        for r in beh["registry_changes_preview"][:80]
    ) or '<tr><td colspan="4" class="muted">No non-noise registry events recorded.</td></tr>'

    html_out = f"""
    <div id="sec-flow" class="panel">
      <div class="panel-head"><span class="panel-title">Behavioral Graph Flowchart</span><span class="panel-note">{bg.get('node_count', 0)} nodes / {bg.get('edge_count', 0)} edges</span></div>
      <div class="panel-body"><pre class="code-viewer">{html.escape(str(bg.get('mermaid_flowchart') or ''))}</pre></div>
    </div>
    <div id="sec-attack" class="panel">
      <div class="panel-head"><span class="panel-title">MITRE ATT&amp;CK Tactics &amp; Techniques ({att.get('technique_count', 0)})</span></div>
      <div class="panel-body flush"><table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Type</th><th>Conf</th><th>Evidence References</th></tr></thead><tbody>{att_rows}</tbody></table></div>
    </div>
    <div class="grid-2">
      <div id="sec-capa" class="panel">
        <div class="panel-head">
          <span class="panel-title">CAPA Capabilities ({len(beh['capabilities_capa'])})</span>
          <input id="capa-filter" class="filter-input" placeholder="Filter CAPA..." oninput="filterTable('capa-filter', 'capa-tbl')" />
        </div>
        <div class="panel-body flush" style="max-height:340px;overflow:auto;"><table id="capa-tbl"><thead><tr><th>Rule</th><th>Namespace</th></tr></thead><tbody>{capa_rows}</tbody></table></div>
      </div>
      <div id="sec-proc" class="panel">
        <div class="panel-head"><span class="panel-title">Process Tree (Root PID: {_esc(beh['root_sample_pid'])})</span><span class="panel-note">RAM Peak {html.escape(str(beh['memory']['peak_system_memory_used_percent']))}% · Dumps {html.escape(str(beh['memory']['process_dump_count']))}</span></div>
        <div class="panel-body flush"><table><thead><tr><th>PID</th><th>PPID</th><th>Name</th><th>Command Line</th></tr></thead><tbody>{proc_rows}</tbody></table></div>
      </div>
    </div>
    <div id="sec-reg" class="panel">
      <div class="panel-head"><span class="panel-title">Registry Actions (Filtered {beh['registry_changes_filtered_count']} / Raw {beh['registry_raw_count']})</span><span class="chip">Noise filtered: {beh['registry_noise_filtered_count']}</span></div>
      <div class="panel-body flush" style="max-height:360px;overflow:auto;"><table><thead><tr><th>Source</th><th>Operation</th><th>Target</th><th>Details</th></tr></thead><tbody>{reg_rows}</tbody></table></div>
    </div>
    <div id="sec-sync" class="panel">
      <div class="panel-head"><span class="panel-title">Synchronization, Mutexes &amp; Services</span></div>
      <div class="panel-body flush"><table class="kv-table"><tbody><tr><th>Mutexes</th><td>{_esc(beh['mutexes'])}</td></tr><tr><th>Services</th><td>{_esc(beh['services_opened_or_created'])}</td></tr></tbody></table></div>
    </div>"""
    return html_out, [("sec-flow", "Behavioral Flow"), ("sec-attack", "MITRE ATT&CK"), ("sec-capa", "CAPA"), ("sec-proc", "Processes & Memory"), ("sec-reg", "Registry Actions"), ("sec-sync", "Mutexes & Services")]


def _render_community(vt: dict[str, Any]) -> tuple[str, list[tuple[str, str]]]:
    comm = vt["community"]
    fam = comm["family_attribution"]
    gh_fn = comm["ghidra_c2_and_crypto_conclusions"]

    fam_rows = []
    for c in fam.get("candidates") or []:
        for ev in c.get("matched_evidence") or []:
            fam_rows.append(f"<li><strong class='mono'>[{html.escape(str(c['family']))}]</strong> {html.escape(ev)}</li>")

    if gh_fn.get("available"):
        c2_li = "".join(f"<li><code style='margin-right:6px;'>{html.escape(str(f['name']))}@{html.escape(str(f['entry']))}</code> {html.escape(str(f['status']))}</li>" for f in (gh_fn.get("c2_candidate_functions") or []))
        cry_li = "".join(f"<li><code style='margin-right:6px;'>{html.escape(str(f['name']))}@{html.escape(str(f['entry']))}</code> {html.escape(str(f['status']))}</li>" for f in (gh_fn.get("config_encryption_candidate_functions") or []))
        gh_html = f"<div><strong>C2 Candidates:</strong><ul>{c2_li or '<li class=muted>None</li>'}</ul><strong>Config Encryption Candidates:</strong><ul>{cry_li or '<li class=muted>None</li>'}</ul></div>"
    else:
        gh_html = f"<div class='quiet-banner warn'>Ghidra C2/crypto conclusions unavailable: {_esc(gh_fn.get('reason'))}</div>"

    html_out = f"""
    <div class="grid-2">
      <div id="sec-family" class="panel">
        <div class="panel-head"><span class="panel-title">Code-Based Family Attribution</span><span class="chip">{html.escape(str(fam.get('source')))}</span></div>
        <div class="panel-body">
          <div style="margin-bottom:8px;"><strong>{_esc(fam.get('detected_family'))}</strong> · {html.escape(str(fam.get('family_category')))} (conf={html.escape(str(fam.get('confidence')))})</div>
          <div class="panel-note" style="margin-bottom:8px;">{html.escape(str(fam.get('limitation')))}</div>
          <ul style="margin:0;padding-left:18px;">{''.join(fam_rows) or '<li class="muted">No specific family signature matched.</li>'}</ul>
        </div>
      </div>
      <div id="sec-ghconclusion" class="panel">
        <div class="panel-head"><span class="panel-title">Ghidra Function Conclusions</span></div>
        <div class="panel-body">{gh_html}</div>
      </div>
    </div>
    <div id="sec-raw" class="panel">
      <div class="panel-head"><span class="panel-title">Raw report.md &amp; logs/errors.log</span><span class="panel-note">Cloud VT Votes: {_esc(comm['crowdsourced_comments'])}</span></div>
      <div class="panel-body">
        <details open><summary>report.md</summary><pre class="code-viewer" style="margin-top:8px;">{html.escape(comm['malbox_report_markdown'] or 'Unavailable')}</pre></details>
        <details style="margin-top:10px;"><summary>logs/errors.log</summary><pre class="code-viewer" style="margin-top:8px;">{html.escape(comm['errors_log'] or 'No errors recorded.')}</pre></details>
      </div>
    </div>"""
    return html_out, [("sec-family", "Family Attribution"), ("sec-ghconclusion", "Ghidra Conclusions"), ("sec-raw", "Raw Report & Logs")]


def render_vt_file_page(
    vt: dict[str, Any],
    tab: str,
    sibling_jobs: list[dict[str, Any]],
    all_jobs: list[dict[str, Any]],
    evidence_dir: Path,
) -> str:
    header_html = _render_file_header(vt, tab, sibling_jobs)
    if tab == "detection":
        tab_html, outline = _render_detection(vt)
    elif tab == "details":
        tab_html, outline = _render_details(vt)
    elif tab == "relations":
        tab_html, outline = _render_relations(vt)
    elif tab == "behavior":
        tab_html, outline = _render_behavior(vt)
    else:
        tab_html, outline = _render_community(vt)

    sha = vt["sha256"] or vt["job_id"]
    qp = f"?job_id={quote(vt['job_id'])}"
    actions = f'<a class="btn" href="/api/file/{quote(sha)}{qp}">JSON</a><a class="btn" href="/api/file/{quote(sha)}/report.md{qp}">Markdown</a>'
    return _app_shell(
        title=f"{sha[:12]} · {tab.title()}",
        breadcrumb=f"{vt['header']['filename'] or sha[:12]} · {tab}",
        evidence_dir=evidence_dir,
        jobs=all_jobs,
        active_job_id=vt["job_id"],
        active_tab=tab,
        outline_items=outline,
        search_query=vt["sha256"],
        top_actions_html=actions,
        main_html=header_html + tab_html,
    )


def resolve_job_for_sha(evidence_dir: Path, sha_or_id: str, requested_job_id: str | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]], list[dict[str, Any]]]:
    jobs = list_evidence_jobs(evidence_dir)
    needle = sha_or_id.strip().lower()
    siblings = [j for j in jobs if j["sha256"] == needle or j["job_id"].lower() == needle]
    if not siblings:
        return None, [], jobs
    if requested_job_id:
        for j in siblings:
            if j["job_id"] == requested_job_id:
                return j, siblings, jobs
    return siblings[0], siblings, jobs


class MalboxReportHandler(BaseHTTPRequestHandler):
    evidence_dir: Path = DEFAULT_EVIDENCE_DIR

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_html(self, body: str, status: int = HTTPStatus.OK) -> None:
        raw = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _send_bytes(self, data: bytes, content_type: str, status: int = HTTPStatus.OK, filename: str | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if filename:
            self.send_header("Content-Disposition", f'inline; filename="{filename}"')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query)
        req_job = qs.get("job_id", [None])[0]

        if path == "/":
            query = qs.get("q", [""])[0]
            jobs = list_evidence_jobs(self.evidence_dir)
            self._send_html(_render_index(jobs, query, self.evidence_dir))
            return

        if path.startswith("/api/file/"):
            parts = [p for p in path[len("/api/file/"):].split("/") if p]
            if not parts:
                self._send_bytes(b'{"error":"missing sha256"}', "application/json", HTTPStatus.BAD_REQUEST)
                return
            job_entry, _, _ = resolve_job_for_sha(self.evidence_dir, parts[0], req_job)
            if not job_entry:
                self._send_bytes(b'{"error":"not found"}', "application/json", HTTPStatus.NOT_FOUND)
                return
            vt = build_vt_sha256_report(Path(job_entry["path"]))
            if len(parts) == 2 and parts[1] == "report.md":
                md_bytes = render_vt_report_markdown(vt).encode("utf-8")
                self._send_bytes(md_bytes, "text/markdown; charset=utf-8", filename=f"{vt['sha256'] or vt['job_id']}.md")
                return
            self._send_bytes(json.dumps(vt, indent=2).encode("utf-8"), "application/json; charset=utf-8")
            return

        if path.startswith("/gui/file/"):
            parts = [p for p in path[len("/gui/file/"):].split("/") if p]
            if not parts:
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/")
                self.end_headers()
                return
            sha_part = parts[0]
            tab = parts[1].lower() if len(parts) > 1 else "detection"
            if tab not in VALID_TABS:
                tab = "detection"
            job_entry, siblings, all_jobs = resolve_job_for_sha(self.evidence_dir, sha_part, req_job)
            if not job_entry:
                not_found = _app_shell(
                    title="Not Found",
                    breadcrumb="not found",
                    evidence_dir=self.evidence_dir,
                    jobs=all_jobs,
                    active_job_id=None,
                    active_tab="relations",
                    outline_items=[],
                    search_query=sha_part,
                    top_actions_html="",
                    main_html=f'<div class="panel"><div class="panel-body"><strong>SHA-256 not found:</strong> <code>{html.escape(sha_part)}</code><br><br><a href="/">Back to Evidence Index</a></div></div>',
                )
                self._send_html(not_found, HTTPStatus.NOT_FOUND)
                return
            vt = build_vt_sha256_report(Path(job_entry["path"]))
            self._send_html(render_vt_file_page(vt, tab, siblings, all_jobs, self.evidence_dir))
            return

        jobs = list_evidence_jobs(self.evidence_dir)
        self._send_html(
            _app_shell(
                title="404",
                breadcrumb="404",
                evidence_dir=self.evidence_dir,
                jobs=jobs,
                active_job_id=None,
                active_tab="relations",
                outline_items=[],
                search_query="",
                top_actions_html="",
                main_html='<div class="panel"><div class="panel-body">Page not found. <a href="/">Return to index</a>.</div></div>',
            ),
            HTTPStatus.NOT_FOUND,
        )


def create_server(host: str = "127.0.0.1", port: int = 8050, evidence_dir: Path = DEFAULT_EVIDENCE_DIR) -> ThreadingHTTPServer:
    class ConfiguredHandler(MalboxReportHandler):
        pass

    ConfiguredHandler.evidence_dir = evidence_dir.resolve()
    return ThreadingHTTPServer((host, port), ConfiguredHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Start Antigravity-inspired VirusTotal localhost evidence viewer.")
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR, help="Evidence folder (default: /home/kali/malbox-evidence)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8050, help="Listen port (default: 8050)")
    args = parser.parse_args()

    srv = create_server(host=args.host, port=args.port, evidence_dir=args.evidence_dir)
    print(f"[MALBOX-WEB] Serving VirusTotal-aligned SHA-256 reports at http://{args.host}:{args.port}/")
    print(f"[MALBOX-WEB] Evidence source: {args.evidence_dir.resolve()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[MALBOX-WEB] Shutting down...")
        srv.server_close()


if __name__ == "__main__":
    main()
