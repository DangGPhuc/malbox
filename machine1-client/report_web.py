#!/usr/bin/env python3
"""Simple unauthenticated localhost VirusTotal-style web UI for MalBox evidence.

Reads extracted job folders (default: /home/kali/malbox-evidence) read-only using
only Python 3 standard library modules. Renders VirusTotal-ordered SHA-256 views:
  - /gui/file/<sha256>/detection
  - /gui/file/<sha256>/details
  - /gui/file/<sha256>/relations   (with interactive node graph + exact VT tables)
  - /gui/file/<sha256>/behavior
  - /gui/file/<sha256>/community
  - /api/file/<sha256>             (JSON report)
  - /api/file/<sha256>/report.md   (Markdown report)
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
            return f"{int(val)} B ({num} bytes)" if unit == "B" else f"{val:.2f} {unit} ({int(num)} bytes)"
        val /= 1024.0
    return f"{num} B"


_CSS = """
:root {
  --bg: #f4f6fb;
  --card: #ffffff;
  --border: #dfe4ef;
  --text: #1c2434;
  --muted: #64748b;
  --vt-blue: #165df5;
  --vt-navy: #0e172a;
  --vt-nav2: #162038;
  --danger: #dc2626;
  --warn: #d97706;
  --ok: #15803d;
  --pill-bg: #eef2ff;
  --pill-fg: #1e40af;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
  background: var(--bg);
  color: var(--text);
  font-size: 14px;
  line-height: 1.5;
}
a { color: var(--vt-blue); text-decoration: none; }
a:hover { text-decoration: underline; }
code, pre {
  font-family: "JetBrains Mono", "Fira Code", Consolas, monospace;
  font-size: 12.5px;
}
.topbar {
  background: var(--vt-navy);
  color: #fff;
  padding: 12px 24px;
  display: flex;
  align-items: center;
  gap: 20px;
  flex-wrap: wrap;
  border-bottom: 1px solid #1e293b;
}
.brand {
  display: flex;
  align-items: center;
  gap: 10px;
  font-weight: 700;
  font-size: 17px;
  color: #fff;
  letter-spacing: 0.3px;
}
.brand-badge {
  background: var(--vt-blue);
  color: #fff;
  padding: 2px 8px;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 700;
}
.search-form {
  flex: 1;
  min-width: 260px;
  max-width: 680px;
  display: flex;
  gap: 8px;
}
.search-form input {
  flex: 1;
  padding: 8px 12px;
  border-radius: 6px;
  border: 1px solid #334155;
  background: #1e293b;
  color: #f8fafc;
  font-size: 13px;
}
.search-form button {
  padding: 8px 14px;
  border-radius: 6px;
  border: 0;
  background: var(--vt-blue);
  color: #fff;
  font-weight: 600;
  cursor: pointer;
}
.top-meta { font-size: 12px; color: #94a3b8; }
.container {
  max-width: 1280px;
  margin: 20px auto;
  padding: 0 20px 40px;
}
.card {
  background: var(--card);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 18px 20px;
  margin-bottom: 16px;
  box-shadow: 0 1px 2px rgba(15, 23, 42, 0.04);
}
.summary-card {
  display: grid;
  grid-template-columns: 160px 1fr;
  gap: 22px;
  align-items: center;
}
@media (max-width: 780px) {
  .summary-card { grid-template-columns: 1fr; }
}
.score-ring {
  width: 132px;
  height: 132px;
  border-radius: 50%;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  border: 8px solid var(--vt-blue);
  background: #f8faff;
  text-align: center;
}
.score-ring.danger { border-color: var(--danger); background: #fef2f2; }
.score-ring.warn { border-color: var(--warn); background: #fffbeb; }
.score-num { font-size: 26px; font-weight: 800; line-height: 1.1; }
.score-lbl { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.4px; }
.hash-line {
  font-family: monospace;
  font-size: 14px;
  font-weight: 600;
  word-break: break-all;
  color: var(--vt-navy);
}
.kv-strip {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 10px 18px;
  margin-top: 10px;
  padding-top: 10px;
  border-top: 1px solid var(--border);
}
.kv-item .k { font-size: 11px; text-transform: uppercase; color: var(--muted); letter-spacing: 0.4px; }
.kv-item .v { font-size: 13px; font-weight: 600; margin-top: 2px; word-break: break-word; }
.tags { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 10px; }
.pill {
  display: inline-block;
  padding: 2px 9px;
  border-radius: 999px;
  font-size: 11.5px;
  font-weight: 600;
  background: var(--pill-bg);
  color: var(--pill-fg);
}
.pill.red { background: #fee2e2; color: #b91c1c; }
.pill.amber { background: #fef3c7; color: #b45309; }
.pill.green { background: #dcfce7; color: #166534; }
.pill.gray { background: #f1f5f9; color: #475569; }
.tabs {
  display: flex;
  gap: 4px;
  border-bottom: 2px solid var(--border);
  margin-bottom: 18px;
  overflow-x: auto;
  background: var(--card);
  border-radius: 8px 8px 0 0;
  padding: 0 12px;
}
.tab {
  padding: 12px 18px;
  font-weight: 600;
  font-size: 13px;
  text-transform: uppercase;
  letter-spacing: 0.5px;
  color: var(--muted);
  border-bottom: 3px solid transparent;
  margin-bottom: -2px;
  white-space: nowrap;
}
.tab.active {
  color: var(--vt-blue);
  border-bottom-color: var(--vt-blue);
}
.section-title {
  margin: 0 0 12px;
  font-size: 15px;
  font-weight: 700;
  color: var(--vt-navy);
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 10px;
}
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { padding: 8px 10px; text-align: left; border-bottom: 1px solid #eef2f7; vertical-align: top; }
th { font-size: 11.5px; text-transform: uppercase; color: var(--muted); background: #f8fafc; font-weight: 700; }
tr:hover td { background: #fafcff; }
.muted { color: var(--muted); font-style: italic; }
.bar-wrap { width: 110px; height: 8px; background: #e2e8f0; border-radius: 4px; overflow: hidden; display: inline-block; vertical-align: middle; margin-right: 6px; }
.bar-fill { height: 100%; background: var(--vt-blue); }
.bar-fill.high { background: var(--danger); }
.bar-fill.med { background: var(--warn); }
.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(360px, 1fr)); gap: 16px; }
.graph-shell {
  display: grid;
  grid-template-columns: 1fr 310px;
  gap: 14px;
}
@media (max-width: 960px) { .graph-shell { grid-template-columns: 1fr; } }
.graph-canvas-wrap {
  border: 1px solid var(--border);
  border-radius: 6px;
  background: #0f172a;
  position: relative;
  min-height: 460px;
  overflow: hidden;
}
.graph-controls {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  margin-bottom: 10px;
  align-items: center;
}
.graph-btn {
  padding: 4px 10px;
  border: 1px solid var(--border);
  background: #fff;
  border-radius: 5px;
  font-size: 12px;
  cursor: pointer;
  color: var(--text);
}
.graph-btn.active { background: var(--vt-blue); color: #fff; border-color: var(--vt-blue); }
.inspector {
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 12px;
  background: #f8fafc;
  font-size: 12.5px;
  max-height: 460px;
  overflow-y: auto;
}
pre.code-box {
  background: #0f172a;
  color: #e2e8f0;
  padding: 12px;
  border-radius: 6px;
  overflow-x: auto;
  max-height: 360px;
  white-space: pre-wrap;
}
details summary { cursor: pointer; font-weight: 600; color: var(--vt-blue); padding: 4px 0; }
.notice {
  background: #eff6ff;
  border-left: 4px solid var(--vt-blue);
  padding: 10px 14px;
  border-radius: 4px;
  margin-bottom: 14px;
  font-size: 13px;
}
.notice.warn { background: #fffbeb; border-left-color: var(--warn); }
"""


def _page_shell(
    *,
    title: str,
    evidence_dir: Path,
    search_query: str = "",
    body_html: str,
) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} — MalBox Local Threat Report</title>
  <style>{_CSS}</style>
</head>
<body>
  <header class="topbar">
    <a href="/" class="brand">
      <svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#60a5fa" stroke-width="2.2"><polygon points="12 2 22 8.5 22 15.5 12 22 2 15.5 2 8.5 12 2"></polygon><polyline points="7 12 12 15 17 12"></polyline></svg>
      MALBOX <span class="brand-badge">VT-STYLE LOCAL</span>
    </a>
    <form class="search-form" action="/" method="get">
      <input type="text" name="q" value="{html.escape(search_query, quote=True)}" placeholder="Search by SHA-256, job ID, filename, or family..." />
      <button type="submit">Lookup</button>
    </form>
    <div class="top-meta">Source: <code>{html.escape(str(evidence_dir))}</code> (Offline Read-Only)</div>
  </header>
  <main class="container">
    {body_html}
  </main>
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
        st = str(j["final_status"])
        pill_cls = "green" if st == "completed" else ("amber" if st == "partial" else "red")
        rows.append(
            f"""<tr>
              <td><code>{html.escape(j['job_id'])}</code></td>
              <td><strong>{html.escape(j['filename'])}</strong></td>
              <td><code><a href="/gui/file/{quote(sha)}/relations{qp}">{html.escape(sha)}</a></code></td>
              <td>{_esc(j['file_type'])}</td>
              <td><span class="pill {pill_cls}">{html.escape(st)}</span></td>
              <td style="white-space:nowrap;">
                <a class="pill" href="/gui/file/{quote(sha)}/detection{qp}">Detection</a>
                <a class="pill" href="/gui/file/{quote(sha)}/details{qp}">Details</a>
                <a class="pill" href="/gui/file/{quote(sha)}/relations{qp}">Relations</a>
                <a class="pill" href="/gui/file/{quote(sha)}/behavior{qp}">Behavior</a>
                <a class="pill" href="/gui/file/{quote(sha)}/community{qp}">Community</a>
              </td>
            </tr>"""
        )

    table_body = "".join(rows) or '<tr><td colspan="6" class="muted">No matching evidence folders found.</td></tr>'
    body = f"""
    <div class="card">
      <div class="section-title">
        <span>Evidence Repository Index ({len(filtered)} job{'' if len(filtered)==1 else 's'})</span>
        <span class="muted">Offline SHA-256 Investigation Portal</span>
      </div>
      <div class="notice">
        Select any SHA-256 below to open the VirusTotal-ordered report tabs (<code>Detection</code>, <code>Details</code>, <code>Relations</code>, <code>Behavior</code>, <code>Community</code>).
        External AV cloud lookups are marked <strong>unverified</strong> because MalBox operates in an isolated offline lab.
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr><th>Job ID</th><th>Sample Name</th><th>SHA-256</th><th>File Type</th><th>Sandbox Status</th><th>VT Tabs</th></tr>
          </thead>
          <tbody>{table_body}</tbody>
        </table>
      </div>
    </div>"""
    return _page_shell(title="Evidence Index", evidence_dir=evidence_dir, search_query=query, body_html=body)


def _render_file_header_and_tabs(vt: dict[str, Any], active_tab: str, sibling_jobs: list[dict[str, Any]]) -> str:
    sha = vt["sha256"] or vt["job_id"]
    hdr = vt["header"]
    sigs = hdr["local_signal_counts"]
    total_signals = (
        sigs["yara_non_header_hits"]
        + (1 if sigs["persistence_registry_hits"] > 0 else 0)
        + (1 if sigs["external_dns_queries"] > 0 else 0)
        + (1 if hdr["popular_threat_label"] != "unverified" else 0)
    )
    ring_cls = "danger" if (sigs["yara_non_header_hits"] > 0 or hdr["popular_threat_label"] != "unverified") else ("warn" if sigs["capa_capabilities"] > 0 else "")
    job_qp = f"?job_id={quote(vt['job_id'])}"

    job_selector = ""
    if len(sibling_jobs) > 1:
        opts = "".join(
            f'<option value="{html.escape(j["job_id"])}" {"selected" if j["job_id"] == vt["job_id"] else ""}>{html.escape(j["job_id"])} ({html.escape(j["final_status"])})</option>'
            for j in sibling_jobs
        )
        job_selector = (
            f'<form method="get" style="display:inline-block;margin-left:12px;">'
            f'<select name="job_id" onchange="this.form.submit()" style="padding:3px 6px;border-radius:4px;border:1px solid #cbd5e1;">{opts}</select></form>'
        )

    tag_pills = "".join(
        f'<span class="pill {"red" if t.startswith("family:") or "persistence" in t or "packed" in t else ""}">{html.escape(t)}</span>'
        for t in hdr["tags"]
    )
    tab_links = "".join(
        f'<a class="tab {"active" if t == active_tab else ""}" href="/gui/file/{quote(sha)}/{t}{job_qp}">{t.upper()}</a>'
        for t in VALID_TABS
    )
    fam_badge = (
        f'<span class="pill red">Family: {html.escape(hdr["popular_threat_label"])}</span>'
        if hdr["popular_threat_label"] != "unverified"
        else f'<span class="pill gray">{html.escape(hdr["family_category"])}</span>'
    )
    pack_v = hdr["packing_verdict"]
    pack_cls = "red" if pack_v == "likely_packed" else ("amber" if "possibly" in pack_v else "green")

    return f"""
    <div class="card summary-card">
      <div>
        <div class="score-ring {ring_cls}">
          <div class="score-num">{sigs['capa_capabilities']}</div>
          <div class="score-lbl">CAPA Rules</div>
          <div style="font-size:11px;margin-top:3px;color:#475569;">{total_signals} High Signal{'' if total_signals==1 else 's'}</div>
        </div>
        <div style="text-align:center;margin-top:8px;font-size:11px;" class="muted">Cloud AV: unverified</div>
      </div>
      <div>
        <div style="display:flex;justify-content:space-between;align-items:flex-start;gap:12px;flex-wrap:wrap;">
          <div>
            <div style="font-size:18px;font-weight:700;">{html.escape(hdr['filename'] or 'Unknown Sample')} {job_selector}</div>
            <div class="hash-line">{html.escape(sha)}</div>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;">
            <a class="pill" href="/api/file/{quote(sha)}{job_qp}">Export JSON</a>
            <a class="pill" href="/api/file/{quote(sha)}/report.md{job_qp}">Export Markdown</a>
          </div>
        </div>
        <div class="tags">
          {fam_badge}
          <span class="pill {pack_cls}">Packing: {html.escape(pack_v)}</span>
          <span class="pill {'green' if hdr['sandbox_final_status']=='completed' else 'amber'}">Job: {html.escape(hdr['sandbox_final_status'])}</span>
          {tag_pills}
        </div>
        <div class="kv-strip">
          <div class="kv-item"><div class="k">Size</div><div class="v">{_fmt_bytes(hdr['size_bytes'])}</div></div>
          <div class="kv-item"><div class="k">File Type</div><div class="v">{_esc(hdr['file_type'])}</div></div>
          <div class="kv-item"><div class="k">Target Sandbox OS</div><div class="v">{_esc(hdr['windows_target'])}</div></div>
          <div class="kv-item"><div class="k">External AV Engines</div><div class="v"><span class="muted">unverified (offline)</span></div></div>
        </div>
      </div>
    </div>
    <nav class="tabs">{tab_links}</nav>"""


def _render_detection_tab(vt: dict[str, Any]) -> str:
    det = vt["detection"]
    local_rows = "".join(
        f"""<tr>
          <td><strong>{html.escape(e['engine'])}</strong></td>
          <td><span class="pill {'green' if e['status'] in ('completed','yara_family_rule','corroborated_static_and_dynamic') else 'amber'}">{html.escape(str(e['status']))}</span></td>
          <td>{_esc(e['result'])}</td>
        </tr>"""
        for e in det["local_engines"]
    )
    sb = det["sandbox_verdicts"]
    col_rows = "".join(
        f"""<tr><td><code>{html.escape(k)}</code></td><td><span class="pill {'green' if v=='completed' else ('red' if v=='failed' else 'amber')}">{html.escape(str(v))}</span></td></tr>"""
        for k, v in sb["collector_statuses"].items()
    )
    yara_rows = "".join(
        f"""<tr>
          <td><code>{html.escape(str(m.get('rule')))}</code></td>
          <td>{_esc((m.get('meta') or {}).get('family'))}</td>
          <td>{_esc((m.get('meta') or {}).get('severity'))}</td>
          <td>{_esc((m.get('meta') or {}).get('description'))}</td>
        </tr>"""
        for m in det["crowdsourced_yara_rules"]
    ) or '<tr><td colspan="4" class="muted">No YARA rules matched.</td></tr>'

    return f"""
    <div class="card">
      <div class="section-title"><span>1. Security Vendors' Analysis (External Cloud AV)</span><span class="pill amber">unverified</span></div>
      <div class="notice warn">{html.escape(det['security_vendors_analysis']['reason'])} External AV vendor scores are left <strong>unverified</strong> rather than fabricated.</div>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="section-title"><span>2. Local MalBox Static &amp; Signature Engines</span></div>
        <table><thead><tr><th>Engine</th><th>Status</th><th>Result</th></tr></thead><tbody>{local_rows}</tbody></table>
      </div>
      <div class="card">
        <div class="section-title"><span>3. Sandboxes' Detections &amp; Collector Coverage</span><span class="pill">{html.escape(str(sb['final_status']))}</span></div>
        <table><thead><tr><th>Collector</th><th>Status</th></tr></thead><tbody>{col_rows or '<tr><td colspan="2" class="muted">unverified</td></tr>'}</tbody></table>
      </div>
    </div>
    <div class="card">
      <div class="section-title"><span>4. Local YARA &amp; Signature Rules ({len(det['crowdsourced_yara_rules'])})</span><span>Sigma Rules: {_esc(det['sigma_rules'])}</span></div>
      <table><thead><tr><th>Rule Name</th><th>Family Meta</th><th>Severity</th><th>Description</th></tr></thead><tbody>{yara_rows}</tbody></table>
    </div>"""


def _render_details_tab(vt: dict[str, Any]) -> str:
    d = vt["details"]
    bp = d["basic_properties"]
    pack = bp["packing_assessment"]
    hist = d["history"]
    pe = d["pe_info"]
    gh = d["ghidra_inspection"]
    st = d["strings_summary"]

    sec_rows = []
    for s in pe["sections"]:
        ent = s.get("entropy") or 0
        pct = min(100, max(0, int((float(ent) / 8.0) * 100)))
        bcls = "high" if float(ent) >= 7.0 else ("med" if float(ent) >= 6.4 else "")
        sec_rows.append(
            f"""<tr>
              <td><code>{html.escape(str(s.get('name')))}</code></td>
              <td><code>{html.escape(str(s.get('virtual_address')))}</code></td>
              <td>{html.escape(str(s.get('virtual_size')))}</td>
              <td>{html.escape(str(s.get('raw_size')))}</td>
              <td><span class="bar-wrap"><span class="bar-fill {bcls}" style="width:{pct}%"></span></span><code>{ent}</code></td>
              <td><code>{html.escape(str(s.get('characteristics')))}</code></td>
            </tr>"""
        )

    imp_blocks = []
    for dll in pe["imported_dlls"]:
        fns = ", ".join(f.get("name", "") for f in (dll.get("functions") or []) if f.get("name"))
        imp_blocks.append(f"<details><summary>{html.escape(str(dll.get('dll')))} ({len(dll.get('functions') or [])})</summary><div style='padding:6px 0;font-family:monospace;font-size:12px;'>{html.escape(fns)}</div></details>")

    pack_inds = "".join(f"<li>{html.escape(i)}</li>" for i in (pack.get("indicators") or [])) or "<li class='muted'>None</li>"
    gh_fns = ""
    if gh["function_analysis"].get("available"):
        fn_rows = "".join(
            f"<tr><td><code>{html.escape(str(f['name']))}</code></td><td><code>{html.escape(str(f['entry']))}</code></td><td>{html.escape(str(f['malicious_logic_verdict']))}</td><td>{html.escape(str(f['c2_communication']))}</td><td>{html.escape(str(f['config_or_payload_encryption']))}</td><td>{html.escape('; '.join(f.get('evidence') or []))}</td></tr>"
            for f in (gh["function_analysis"].get("functions") or [])[:25]
        )
        decomp_blocks = "".join(
            f"<details><summary>{html.escape(str(dp['file']))}</summary><pre class='code-box'>{html.escape(str(dp['snippet']))}</pre></details>"
            for dp in (gh.get("decompiled_previews") or [])
        )
        gh_fns = (
            f"<table><thead><tr><th>Function</th><th>Entry</th><th>Verdict</th><th>C2</th><th>Config Crypto</th><th>ASM/C Evidence</th></tr></thead><tbody>{fn_rows}</tbody></table>"
            + (f"<h4 style='margin:14px 0 6px;'>Decompiled C Previews</h4>{decomp_blocks}" if decomp_blocks else "")
        )
    else:
        gh_fns = f'<div class="notice warn"><strong>Ghidra Reverse Engineering:</strong> <code>{html.escape(str(gh["status"]))}</code> ({html.escape(str(gh["export_assessment"]))})<br>Reason: {_esc(gh.get("log_error"))}</div>'

    return f"""
    <div class="grid-2">
      <div class="card">
        <div class="section-title"><span>1. Basic Properties</span></div>
        <table><tbody>
          <tr><th>MD5</th><td><code>{_esc(bp['md5'])}</code></td></tr>
          <tr><th>SHA-1</th><td><code>{_esc(bp['sha1'])}</code></td></tr>
          <tr><th>SHA-256</th><td><code>{_esc(bp['sha256'])}</code></td></tr>
          <tr><th>SSDEEP / TLSH</th><td>{_esc(bp['ssdeep'])} / {_esc(bp['tlsh'])}</td></tr>
          <tr><th>File Type / Magic</th><td>{_esc(bp['file_type'])} ({_esc(bp['magic'])})</td></tr>
          <tr><th>File Size</th><td>{_fmt_bytes(bp['file_size'])}</td></tr>
          <tr><th>Whole-File Entropy</th><td><code>{html.escape(str(bp['entropy']))}</code></td></tr>
          <tr><th>Packing Assessment</th><td><span class="pill {'red' if pack.get('packed_suspected') else 'green'}">{html.escape(str(pack.get('verdict')))}</span> ({html.escape(str(pack.get('recommendation')))})<ul>{pack_inds}</ul></td></tr>
        </tbody></table>
      </div>
      <div class="card">
        <div class="section-title"><span>2. History &amp; Names &amp; Signature</span></div>
        <table><tbody>
          <tr><th>Job ID</th><td><code>{html.escape(str(hist['job_id']))}</code></td></tr>
          <tr><th>Analysis Start (UTC)</th><td><code>{_esc(hist['first_submission_in_lab'])}</code></td></tr>
          <tr><th>Dynamic Window (UTC)</th><td><code>{_esc(hist['dynamic_started_at'])}</code> &rarr; <code>{_esc(hist['dynamic_completed_at'])}</code></td></tr>
          <tr><th>Observed Duration</th><td>{html.escape(str(hist['actual_observation_seconds']))}s (configured: {html.escape(str(hist['configured_observation_seconds']))}s)</td></tr>
          <tr><th>Target OS</th><td>{_esc(hist['target_os'])}</td></tr>
          <tr><th>Submitted Names</th><td>{', '.join(html.escape(n) for n in d['names']) or '<span class="muted">—</span>'}</td></tr>
          <tr><th>Signature Info</th><td>{'Unsigned (no Authenticode directory)' if isinstance(d['signature_info'], dict) and not d['signature_info'].get('has_authenticode_directory') else _esc(d['signature_info'])}</td></tr>
        </tbody></table>
      </div>
    </div>
    <div class="card">
      <div class="section-title"><span>3. Portable Executable (PE) Header, Sections &amp; Imports</span></div>
      <div class="kv-strip" style="margin-top:0;padding-top:0;border-top:0;margin-bottom:14px;">
        <div class="kv-item"><div class="k">Architecture</div><div class="v">{_esc(pe['architecture'])}</div></div>
        <div class="kv-item"><div class="k">Compilation Time</div><div class="v">{_esc(pe['compilation_timestamp_utc'])}</div></div>
        <div class="kv-item"><div class="k">Entry Point</div><div class="v"><code>{_esc(pe['entry_point_rva'])}</code></div></div>
        <div class="kv-item"><div class="k">Image Base</div><div class="v"><code>{_esc(pe['image_base'])}</code></div></div>
      </div>
      <table><thead><tr><th>Section</th><th>VirtAddr</th><th>VirtSize</th><th>RawSize</th><th>Entropy</th><th>Characteristics</th></tr></thead><tbody>{''.join(sec_rows) or '<tr><td colspan="6" class="muted">Not a PE or unverified</td></tr>'}</tbody></table>
      <h4 style="margin:14px 0 6px;">Imported DLLs ({len(pe['imported_dlls'])}) &amp; Exports ({len(pe['exports'])})</h4>
      {''.join(imp_blocks) or '<div class="muted">No imports recorded.</div>'}
    </div>
    <div class="card">
      <div class="section-title"><span>4. Ghidra Headless Assembly &amp; Decompiled C Inspection</span></div>
      {gh_fns}
    </div>
    <div class="card">
      <div class="section-title"><span>5. Strings Preview ({html.escape(str(st['source']))}, total={html.escape(str(st['count']))})</span></div>
      <pre class="code-box">{html.escape(chr(10).join(st['preview']))}</pre>
    </div>"""


def _render_relations_tab(vt: dict[str, Any]) -> str:
    rel = vt["relations"]
    bg = rel["behavioral_graph"]
    doms = rel["contacted_domains"]
    ips = rel["contacted_ips"]

    dom_rows = []
    for q in doms["external_queries"]:
        dom_rows.append(f"<tr><td><strong><code>{html.escape(str(q.get('query_name')))}</code></strong></td><td><span class='pill red'>external_query</span></td><td>{html.escape(str(q.get('process_name')))} (PID {html.escape(str(q.get('pid')))})</td><td><code>{html.escape(str(q.get('query_results')))}</code> (status {html.escape(str(q.get('query_status')))})</td></tr>")
    for q in doms["local_hostname_lookups"]:
        dom_rows.append(f"<tr><td><code>{html.escape(str(q.get('query_name')))}</code></td><td><span class='pill gray'>local_hostname_lookup</span></td><td>{html.escape(str(q.get('process_name')))} (PID {html.escape(str(q.get('pid')))})</td><td><code>{html.escape(str(q.get('query_results')))}</code></td></tr>")
    for sd in doms["static_candidates"]:
        dom_rows.append(f"<tr><td><code>{html.escape(str(sd))}</code></td><td><span class='pill amber'>static_candidate</span></td><td>—</td><td class='muted'>String extraction only</td></tr>")

    ip_rows = []
    for c in ips["sample_attributed"] + ips["unattributed"]:
        cls = c.get("classification", "unattributed_traffic")
        ip_rows.append(f"<tr><td><code>{html.escape(str(c.get('dst_ip')))}:{html.escape(str(c.get('dst_port')))}</code></td><td><code>{html.escape(str(c.get('protocol')))}</code></td><td><span class='pill'>{html.escape(str(cls))}</span></td><td>PID {html.escape(str(c.get('pid')))}</td></tr>")
    for si in ips["static_candidates"]:
        ip_rows.append(f"<tr><td><code>{html.escape(str(si))}</code></td><td>—</td><td><span class='pill amber'>static_candidate</span></td><td>String extraction</td></tr>")

    drop_rows = "".join(
        f"<tr><td><strong>{html.escape(str(df.get('filename')))}</strong></td><td><code>{html.escape(str(df.get('path')))}</code></td><td>{_fmt_bytes(df.get('size_bytes'))}</td><td><code>{_esc(df.get('sha256'))}</code></td></tr>"
        for df in rel["dropped_files"]
    ) or '<tr><td colspan="4" class="muted">No dropped file metadata recorded.</td></tr>'

    reg_rows = "".join(
        f"<tr><td><code>{html.escape(str(r.get('operation')))}</code></td><td><code>{html.escape(str(r.get('target_object')))}</code></td><td><code>{html.escape(str(r.get('details')))}</code></td><td>PID {html.escape(str(r.get('pid')))}</td></tr>"
        for r in rel["persistence_registry_keys"]
    ) or '<tr><td colspan="4" class="muted">No persistence registry keys observed.</td></tr>'

    graph_json = _safe_json_for_script({"nodes": bg.get("nodes", []), "edges": bg.get("edges", [])})
    excl = bg.get("excluded_noise") or {}

    return f"""
    <div class="card">
      <div class="section-title">
        <span>1. Behavioral &amp; Relations Graph ({bg.get('node_count', 0)} nodes, {bg.get('edge_count', 0)} edges)</span>
        <span class="muted">Click any node to inspect details &bull; Control/Tcpip OS noise excluded ({html.escape(str(excl.get('filtered_network_control_and_os_events', 0)))} net, {html.escape(str(excl.get('filtered_registry_noise_events', 0)))} reg)</span>
      </div>
      <div class="graph-controls" id="graph-controls">
        <button class="graph-btn" type="button" onclick="vtGraphZoom(1.15)">Zoom +</button>
        <button class="graph-btn" type="button" onclick="vtGraphZoom(0.87)">Zoom -</button>
        <button class="graph-btn" type="button" onclick="vtGraphReset()">Reset View</button>
        <span style="margin-left:8px;font-size:12px;" class="muted">Legend:</span>
        <span class="pill" style="background:#1d4ed8;color:#fff;">Sample</span>
        <span class="pill" style="background:#dc2626;color:#fff;">Family / Persistence / YARA</span>
        <span class="pill" style="background:#059669;color:#fff;">Process / Ghidra</span>
        <span class="pill" style="background:#d97706;color:#fff;">Domain / IP</span>
        <span class="pill" style="background:#7c3aed;color:#fff;">Dropped File</span>
      </div>
      <div class="graph-shell">
        <div class="graph-canvas-wrap">
          <svg id="vt-graph-svg" width="100%" height="460" viewBox="-460 -250 920 500" style="cursor:grab;"></svg>
        </div>
        <aside class="inspector" id="node-inspector">
          <strong>Node Inspector</strong>
          <p class="muted" style="margin-top:6px;">Click a node in the graph to view its SHA-256, command line, domain status, dropped file path, or registry target value.</p>
        </aside>
      </div>
    </div>

    <div class="card">
      <div class="section-title"><span>2. Contacted Domains ({len(dom_rows)})</span></div>
      <table><thead><tr><th>Domain / Host</th><th>Classification</th><th>Process</th><th>Resolution / Status</th></tr></thead><tbody>{''.join(dom_rows) or '<tr><td colspan="4" class="muted">None observed</td></tr>'}</tbody></table>
    </div>

    <div class="grid-2">
      <div class="card">
        <div class="section-title"><span>3. Contacted IP Addresses ({len(ip_rows)})</span></div>
        <div style="font-size:12px;margin-bottom:8px;" class="muted">Excluded MalBox Gateway/control traffic: {ips['excluded_control_traffic_count']} &bull; Excluded Windows background: {ips['excluded_os_background_count']}</div>
        <table><thead><tr><th>Endpoint</th><th>Proto</th><th>Classification</th><th>Attribution</th></tr></thead><tbody>{''.join(ip_rows) or '<tr><td colspan="4" class="muted">No sample-attributed remote IP connections observed (isolated Net 2).</td></tr>'}</tbody></table>
      </div>
      <div class="card">
        <div class="section-title"><span>4. Contacted URLs &amp; Parent/Bundled Relations</span></div>
        <table><tbody>
          <tr><th>Observed / Static URLs</th><td>{', '.join(html.escape(u) for u in rel['contacted_urls']) or '<span class="muted">None observed (HTTP payload URLs unverified when host unreachable)</span>'}</td></tr>
          <tr><th>Execution Parents</th><td>{_esc(rel['execution_parents'])}</td></tr>
          <tr><th>Bundled Files</th><td>{_esc(rel['bundled_files'])}</td></tr>
        </tbody></table>
      </div>
    </div>

    <div class="card">
      <div class="section-title"><span>5. Dropped Files ({len(rel['dropped_files'])})</span></div>
      <table><thead><tr><th>Filename</th><th>Sandbox Path</th><th>Size</th><th>SHA-256</th></tr></thead><tbody>{drop_rows}</tbody></table>
    </div>

    <div class="card">
      <div class="section-title"><span>6. Modified Persistence Registry Keys ({len(rel['persistence_registry_keys'])})</span><span class="pill green">Noise filtered: {rel['registry_noise_filtered_count']} OS/Tcpip lookups</span></div>
      <table><thead><tr><th>Operation</th><th>Target Key / Value</th><th>Data</th><th>Attribution</th></tr></thead><tbody>{reg_rows}</tbody></table>
    </div>

    <script>
    (function() {{
      const GRAPH = {graph_json};
      const svg = document.getElementById("vt-graph-svg");
      const inspector = document.getElementById("node-inspector");
      const COLORS = {{
        sample: "#2563eb",
        family: "#dc2626",
        process: "#059669",
        ghidra_function: "#0d9488",
        yara_rule: "#b91c1c",
        capability_group: "#4f46e5",
        domain: "#d97706",
        network_endpoint: "#ea580c",
        static_url: "#f59e0b",
        dropped_file: "#7c3aed",
        registry_persistence: "#e11d48",
        memory_dump: "#64748b"
      }};
      const nodes = GRAPH.nodes || [];
      const edges = GRAPH.edges || [];
      const pos = {{}};
      const sampleNode = nodes.find(n => n.type === "sample") || nodes[0];
      const others = nodes.filter(n => n !== sampleNode);
      if (sampleNode) pos[sampleNode.id] = {{ x: 0, y: 0 }};

      // Group around rings cleanly without overlapping
      const count = others.length || 1;
      others.forEach((n, idx) => {{
        const ring = n.type === "process" || n.type === "family" ? 135 : 230 + (idx % 2) * 55;
        const angle = (2 * Math.PI * idx) / count - Math.PI / 2;
        pos[n.id] = {{ x: Math.cos(angle) * ring * 1.35, y: Math.sin(angle) * ring * 0.9 }};
      }});

      let vb = {{ x: -460, y: -250, w: 920, h: 500 }};
      function applyVB() {{ svg.setAttribute("viewBox", `${{vb.x}} ${{vb.y}} ${{vb.w}} ${{vb.h}}`); }}
      window.vtGraphZoom = function(factor) {{
        const nw = vb.w / factor, nh = vb.h / factor;
        vb.x += (vb.w - nw) / 2; vb.y += (vb.h - nh) / 2; vb.w = nw; vb.h = nh; applyVB();
      }};
      window.vtGraphReset = function() {{ vb = {{ x: -460, y: -250, w: 920, h: 500 }}; applyVB(); }};

      let dragging = false, startPt = null;
      svg.addEventListener("mousedown", e => {{ if (e.target === svg) {{ dragging = true; startPt = {{ x: e.clientX, y: e.clientY }}; }} }});
      window.addEventListener("mousemove", e => {{
        if (!dragging || !startPt) return;
        const scale = vb.w / svg.clientWidth;
        vb.x -= (e.clientX - startPt.x) * scale;
        vb.y -= (e.clientY - startPt.y) * scale;
        startPt = {{ x: e.clientX, y: e.clientY }};
        applyVB();
      }});
      window.addEventListener("mouseup", () => {{ dragging = false; }});

      function escHtml(val) {{
        return String(val).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      }}

      const ns = "http://www.w3.org/2000/svg";
      edges.forEach(ed => {{
        const s = pos[ed.source], t = pos[ed.target];
        if (!s || !t) return;
        const line = document.createElementNS(ns, "line");
        line.setAttribute("x1", s.x); line.setAttribute("y1", s.y);
        line.setAttribute("x2", t.x); line.setAttribute("y2", t.y);
        line.setAttribute("stroke", ed.attribution === "static_unverified" ? "#94a3b8" : "#475569");
        line.setAttribute("stroke-width", "1.6");
        if (ed.attribution === "static_unverified") line.setAttribute("stroke-dasharray", "4 4");
        svg.appendChild(line);

        const mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
        const lbl = document.createElementNS(ns, "text");
        lbl.setAttribute("x", mx); lbl.setAttribute("y", my - 4);
        lbl.setAttribute("fill", "#94a3b8");
        lbl.setAttribute("font-size", "9.5");
        lbl.setAttribute("text-anchor", "middle");
        lbl.textContent = ed.relation;
        svg.appendChild(lbl);
      }});

      nodes.forEach(n => {{
        const p = pos[n.id]; if (!p) return;
        const g = document.createElementNS(ns, "g");
        g.style.cursor = "pointer";
        const c = document.createElementNS(ns, "circle");
        c.setAttribute("cx", p.x); c.setAttribute("cy", p.y);
        c.setAttribute("r", n.type === "sample" ? "24" : "16");
        c.setAttribute("fill", COLORS[n.type] || "#3b82f6");
        c.setAttribute("stroke", "#f8fafc"); c.setAttribute("stroke-width", "2");
        const txt = document.createElementNS(ns, "text");
        txt.setAttribute("x", p.x); txt.setAttribute("y", p.y + (n.type === "sample" ? 38 : 30));
        txt.setAttribute("fill", "#e2e8f0");
        txt.setAttribute("font-size", "11");
        txt.setAttribute("text-anchor", "middle");
        const shortLbl = String(n.label || n.id);
        txt.textContent = shortLbl.length > 26 ? shortLbl.slice(0, 23) + "..." : shortLbl;
        g.appendChild(c); g.appendChild(txt);
        g.addEventListener("click", () => {{
          const cleanEntries = Object.entries(n).map(([k, v]) => `<tr><th>${{escHtml(k)}}</th><td><code>${{escHtml(typeof v === 'object' ? JSON.stringify(v) : v)}}</code></td></tr>`).join("");
          inspector.innerHTML = `<strong>${{escHtml(n.type)}}</strong><table style="margin-top:8px;"><tbody>${{cleanEntries}}</tbody></table>`;
        }});
        svg.appendChild(g);
      }});
    }})();
    </script>"""


def _render_behavior_tab(vt: dict[str, Any]) -> str:
    beh = vt["behavior"]
    att = beh["mitre_attack"]
    rel = vt["relations"]
    bg = rel["behavioral_graph"]

    att_rows = "".join(
        f"""<tr>
          <td><code>{html.escape(str(m.get('technique_id')))}</code></td>
          <td><strong>{html.escape(str(m.get('technique_name')))}</strong></td>
          <td>{html.escape(str(m.get('tactic')))}</td>
          <td><span class="pill">{html.escape(str(m.get('observation_type')))}</span></td>
          <td>{html.escape(str(m.get('confidence')))}</td>
          <td style="font-size:12px;">{html.escape('; '.join(m.get('evidence_references') or []))}</td>
        </tr>"""
        for m in (att.get("mappings") or [])
    ) or '<tr><td colspan="6" class="muted">No ATT&amp;CK techniques mapped.</td></tr>'

    capa_rows = "".join(
        f"<tr><td><strong>{html.escape(str(c['name']))}</strong></td><td><code>{html.escape(str(c['namespace']))}</code></td></tr>"
        for c in beh["capabilities_capa"][:80]
    ) or '<tr><td colspan="2" class="muted">No CAPA rules matched or CAPA unavailable.</td></tr>'

    proc_rows = "".join(
        f"<tr><td><code>{html.escape(str(p.get('pid')))}</code></td><td><code>{html.escape(str(p.get('ppid')))}</code></td><td><strong>{html.escape(str(p.get('name')))}</strong></td><td><code>{html.escape(str(p.get('command_line')))}</code></td></tr>"
        for p in beh["processes"]
    ) or '<tr><td colspan="4" class="muted">No process execution recorded.</td></tr>'

    reg_rows = "".join(
        f"<tr><td><code>{html.escape(str(r.get('source')))}</code></td><td><code>{html.escape(str(r.get('operation')))}</code></td><td><code>{html.escape(str(r.get('target_object')))}</code></td><td><code>{_esc_blank(r.get('details'))}</code></td></tr>"
        for r in beh["registry_changes_preview"][:60]
    ) or '<tr><td colspan="4" class="muted">No non-noise registry events recorded.</td></tr>'

    return f"""
    <div class="card">
      <div class="section-title"><span>1. Behavioral Graph Summary (Mermaid Specification)</span><span class="pill">{bg.get('node_count', 0)} nodes / {bg.get('edge_count', 0)} edges</span></div>
      <pre class="code-box">{html.escape(str(bg.get('mermaid_flowchart') or ''))}</pre>
    </div>
    <div class="card">
      <div class="section-title"><span>2. MITRE ATT&amp;CK Tactics &amp; Techniques ({att.get('technique_count', 0)})</span></div>
      <table><thead><tr><th>ID</th><th>Technique</th><th>Tactic</th><th>Observation Type</th><th>Confidence</th><th>Evidence References</th></tr></thead><tbody>{att_rows}</tbody></table>
    </div>
    <div class="grid-2">
      <div class="card">
        <div class="section-title"><span>3. Capabilities (CAPA — {len(beh['capabilities_capa'])})</span></div>
        <div style="max-height:320px;overflow-y:auto;"><table><thead><tr><th>Capability</th><th>Namespace</th></tr></thead><tbody>{capa_rows}</tbody></table></div>
      </div>
      <div class="card">
        <div class="section-title"><span>4. Process Tree (Root PID: {_esc(beh['root_sample_pid'])}) &amp; Memory</span></div>
        <table><thead><tr><th>PID</th><th>PPID</th><th>Name</th><th>Command Line</th></tr></thead><tbody>{proc_rows}</tbody></table>
        <div class="kv-strip">
          <div class="kv-item"><div class="k">RAM Samples / Peak</div><div class="v">{html.escape(str(beh['memory']['ram_sample_count']))} / {html.escape(str(beh['memory']['peak_system_memory_used_percent']))}%</div></div>
          <div class="kv-item"><div class="k">Process Dumps</div><div class="v">{html.escape(str(beh['memory']['process_dump_count']))}</div></div>
          <div class="kv-item"><div class="k">Full Memory Status</div><div class="v">{html.escape(str(beh['memory']['full_memory_status']))}</div></div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="section-title">
        <span>5. Registry Actions (Filtered: {beh['registry_changes_filtered_count']} / Raw: {beh['registry_raw_count']})</span>
        <span class="pill green">Excluded OS/Tcpip noise: {beh['registry_noise_filtered_count']}</span>
      </div>
      <div style="font-size:12px;margin-bottom:8px;" class="muted">Filter breakdown: <code>{html.escape(json.dumps(beh['registry_noise_filter_summary']))}</code></div>
      <div style="max-height:360px;overflow-y:auto;"><table><thead><tr><th>Source</th><th>Operation</th><th>Target Object</th><th>Details</th></tr></thead><tbody>{reg_rows}</tbody></table></div>
    </div>
    <div class="card">
      <div class="section-title"><span>6. Mutexes &amp; Services</span></div>
      <table><tbody>
        <tr><th>Mutexes</th><td>{_esc(beh['mutexes'])}</td></tr>
        <tr><th>Services</th><td>{_esc(beh['services_opened_or_created'])}</td></tr>
      </tbody></table>
    </div>"""


def _render_community_tab(vt: dict[str, Any]) -> str:
    comm = vt["community"]
    fam = comm["family_attribution"]
    gh_fn = comm["ghidra_c2_and_crypto_conclusions"]

    ev_items = []
    for cand in fam.get("candidates") or []:
        ev_items.extend(f"<li><strong>[{html.escape(str(cand['family']))}]</strong> {html.escape(e)}</li>" for e in (cand.get("matched_evidence") or []))

    gh_html = '<div class="notice warn">Ghidra C2/config-encryption conclusions unavailable for this job.</div>'
    if gh_fn.get("available"):
        c2_rows = "".join(f"<li><code>{html.escape(str(f['name']))}@{html.escape(str(f['entry']))}</code> — {html.escape(str(f['status']))} ({html.escape('; '.join(f.get('evidence') or []))})</li>" for f in (gh_fn.get("c2_candidate_functions") or []))
        cry_rows = "".join(f"<li><code>{html.escape(str(f['name']))}@{html.escape(str(f['entry']))}</code> — {html.escape(str(f['status']))} ({html.escape('; '.join(f.get('evidence') or []))})</li>" for f in (gh_fn.get("config_encryption_candidate_functions") or []))
        gh_html = f"<p><strong>C2 Candidates:</strong></p><ul>{c2_rows or '<li class=muted>None</li>'}</ul><p><strong>Config Encryption Candidates:</strong></p><ul>{cry_rows or '<li class=muted>None</li>'}</ul>"

    return f"""
    <div class="grid-2">
      <div class="card">
        <div class="section-title"><span>1. Code-Based Malware Family Attribution</span><span class="pill">{html.escape(str(fam.get('source')))}</span></div>
        <p><strong>Detected Family:</strong> <code>{_esc(fam.get('detected_family'))}</code> &bull; <strong>Category:</strong> {html.escape(str(fam.get('family_category')))} &bull; <strong>Confidence:</strong> {html.escape(str(fam.get('confidence')))}</p>
        <p class="muted">{html.escape(str(fam.get('limitation')))}</p>
        <ul>{''.join(ev_items) or '<li class="muted">No specific family signature matched.</li>'}</ul>
      </div>
      <div class="card">
        <div class="section-title"><span>2. Ghidra Function-Level C2 &amp; Encryption Conclusions</span></div>
        {gh_html}
      </div>
    </div>
    <div class="card">
      <div class="section-title"><span>3. Raw MalBox Report Markdown &amp; Error Log</span><span>Crowdsourced VT Votes: {_esc(comm['crowdsourced_comments'])}</span></div>
      <details open><summary>report.md</summary><pre class="code-box">{html.escape(comm['malbox_report_markdown'] or 'No report.md available')}</pre></details>
      <details><summary>logs/errors.log</summary><pre class="code-box">{html.escape(comm['errors_log'] or 'No errors recorded.')}</pre></details>
    </div>"""


def render_vt_file_page(vt: dict[str, Any], tab: str, sibling_jobs: list[dict[str, Any]], evidence_dir: Path) -> str:
    header_html = _render_file_header_and_tabs(vt, tab, sibling_jobs)
    if tab == "detection":
        tab_html = _render_detection_tab(vt)
    elif tab == "details":
        tab_html = _render_details_tab(vt)
    elif tab == "relations":
        tab_html = _render_relations_tab(vt)
    elif tab == "behavior":
        tab_html = _render_behavior_tab(vt)
    else:
        tab_html = _render_community_tab(vt)

    title = f"{vt['sha256'][:12]} ({tab.title()})"
    return _page_shell(
        title=title,
        evidence_dir=evidence_dir,
        search_query=vt["sha256"],
        body_html=header_html + tab_html,
    )


def resolve_job_for_sha(evidence_dir: Path, sha_or_id: str, requested_job_id: str | None = None) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    jobs = list_evidence_jobs(evidence_dir)
    needle = sha_or_id.strip().lower()
    siblings = [j for j in jobs if j["sha256"] == needle or j["job_id"].lower() == needle]
    if not siblings:
        return None, []
    if requested_job_id:
        for j in siblings:
            if j["job_id"] == requested_job_id:
                return j, siblings
    return siblings[0], siblings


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
            rest = path[len("/api/file/"):]
            parts = [p for p in rest.split("/") if p]
            if not parts:
                self._send_bytes(b'{"error":"missing sha256"}', "application/json", HTTPStatus.BAD_REQUEST)
                return
            sha_part = parts[0]
            job_entry, _ = resolve_job_for_sha(self.evidence_dir, sha_part, req_job)
            if not job_entry:
                self._send_bytes(b'{"error":"not found"}', "application/json", HTTPStatus.NOT_FOUND)
                return
            vt = build_vt_sha256_report(Path(job_entry["path"]))
            if len(parts) == 2 and parts[1] == "report.md":
                md_bytes = render_vt_report_markdown(vt).encode("utf-8")
                self._send_bytes(md_bytes, "text/markdown; charset=utf-8", filename=f"{vt['sha256'] or vt['job_id']}.md")
                return
            json_bytes = json.dumps(vt, indent=2).encode("utf-8")
            self._send_bytes(json_bytes, "application/json; charset=utf-8")
            return

        if path.startswith("/gui/file/"):
            rest = path[len("/gui/file/"):]
            parts = [p for p in rest.split("/") if p]
            if not parts:
                self.send_response(HTTPStatus.FOUND)
                self.send_header("Location", "/")
                self.end_headers()
                return
            sha_part = parts[0]
            tab = parts[1].lower() if len(parts) > 1 else "detection"
            if tab not in VALID_TABS:
                tab = "detection"
            job_entry, siblings = resolve_job_for_sha(self.evidence_dir, sha_part, req_job)
            if not job_entry:
                not_found_html = _page_shell(
                    title="SHA-256 Not Found",
                    evidence_dir=self.evidence_dir,
                    search_query=sha_part,
                    body_html=f'<div class="card"><h3>SHA-256 not found in local evidence</h3><p>No bundle matched <code>{html.escape(sha_part)}</code> under <code>{html.escape(str(self.evidence_dir))}</code>.</p><a href="/">Back to Index</a></div>',
                )
                self._send_html(not_found_html, HTTPStatus.NOT_FOUND)
                return
            vt = build_vt_sha256_report(Path(job_entry["path"]))
            self._send_html(render_vt_file_page(vt, tab, siblings, self.evidence_dir))
            return

        self._send_html(
            _page_shell(
                title="Not Found",
                evidence_dir=self.evidence_dir,
                body_html='<div class="card"><h3>Page not found</h3><a href="/">Back to Evidence Index</a></div>',
            ),
            HTTPStatus.NOT_FOUND,
        )


def create_server(host: str = "127.0.0.1", port: int = 8050, evidence_dir: Path = DEFAULT_EVIDENCE_DIR) -> ThreadingHTTPServer:
    class ConfiguredHandler(MalboxReportHandler):
        pass

    ConfiguredHandler.evidence_dir = evidence_dir.resolve()
    return ThreadingHTTPServer((host, port), ConfiguredHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Start simple unauthenticated VirusTotal-style localhost report viewer.")
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR, help="Evidence folder (default: /home/kali/malbox-evidence)")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8050, help="Listen port (default: 8050)")
    args = parser.parse_args()

    srv = create_server(host=args.host, port=args.port, evidence_dir=args.evidence_dir)
    print(f"[MALBOX-WEB] Serving VirusTotal-style SHA-256 reports at http://{args.host}:{args.port}/")
    print(f"[MALBOX-WEB] Reading evidence from: {args.evidence_dir.resolve()}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[MALBOX-WEB] Shutting down...")
        srv.server_close()


if __name__ == "__main__":
    main()
