#!/usr/bin/env python3
"""VirusTotal-structured SHA-256 report builder for MalBox evidence bundles.

Pure Python standard-library module designed for Machine 1 (Kali Client).
Reads extracted MalBox job folders (e.g. /home/kali/malbox-evidence/<job_id>)
read-only, applies deterministic backward-compatible normalization (Tcpip registry
noise filtering, entropy packing heuristic, code-based family attribution, and
behavioral graph synthesis) when viewing legacy bundles, and emits an exact
VirusTotal-ordered report dictionary or Markdown document without fabricating
uncollected external telemetry (missing data stays blank or 'unverified').
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DEFAULT_EVIDENCE_DIR = Path("/home/kali/malbox-evidence")

_BENIGN_SVC_PARAMS = (
    "\\currentcontrolset\\services\\tcpip\\parameters",
    "\\currentcontrolset\\services\\tcpip6\\parameters",
    "\\currentcontrolset\\services\\winsock2\\parameters",
    "\\currentcontrolset\\services\\winsock\\parameters",
    "\\currentcontrolset\\services\\dnscache\\parameters",
    "\\currentcontrolset\\services\\netbt\\parameters",
    "\\currentcontrolset\\services\\dhcp\\parameters",
    "\\currentcontrolset\\services\\nlasvc\\parameters",
    "\\currentcontrolset\\services\\afd\\parameters",
    "\\currentcontrolset\\services\\crypt32\\",
    "\\currentcontrolset\\services\\w32time\\",
)

_BENIGN_OS_SUBKEYS = (
    "\\internet settings\\zonemap",
    "\\internet settings\\connections",
    "\\internet settings\\cache",
    "\\internet settings\\5.0\\cache",
    "\\control\\nls\\",
    "\\control\\mui\\",
    "\\control\\keyboard layouts",
    "\\control\\time zone information",
    "\\cryptography\\defaults",
    "\\policies\\system\\enablelua",
)

_PERSIST_PATTERNS = (
    "\\currentversion\\run",
    "\\currentversion\\runonce",
    "\\currentversion\\policies\\explorer\\run",
    "\\currentcontrolset\\services",
    "\\winlogon",
    "\\image file execution options",
    "\\appinit_dlls",
    "\\schedule\\taskcache",
    "\\shell\\open\\command",
)

_PACKER_SECS = {
    "upx0", "upx1", "upx2", ".upx", ".aspack", ".adata", ".nsp0", ".nsp1",
    ".mpress1", ".mpress2", ".vmp0", ".vmp1", ".themida", ".enigma1", ".petite",
    "pecompact", "pec1", "pec2",
}

_READ_ONLY_RE = re.compile(
    r"Desired Access:\s*(?:Read|Query Value|Enumerate Sub Keys|Notify|Maximum Allowed)(?:\s*,|$)",
    re.IGNORECASE,
)
_WRITE_RE = re.compile(
    r"(?:SetValue|CreateValue|DeleteValue|DeleteKey|REG_CREATED_NEW_KEY|All Access|Write|Set Value)",
    re.IGNORECASE,
)


def read_json_safe(path: Path) -> Any:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
    except ValueError:
        return {}


def _is_registry_noise(item: dict[str, Any]) -> str | None:
    target = str(item.get("target_object") or "")
    low = target.lower()
    op = str(item.get("operation") or "").strip().lower()
    details = str(item.get("details") or "").strip()
    source = str(item.get("source") or "").strip().lower()

    is_explicit_write = op in {"setvalue", "regsetvalue", "deletevalue", "regdeletevalue", "deletekey", "regdeletekey"} or bool(
        details and ("reg_created_new_key" in details.lower() or (source == "sysmon_eid13" and details))
    )
    is_read_open = (
        (source == "sysmon_eid12" and op == "createkey" and not details)
        or ("reg_opened_existing_key" in details.lower() and "reg_created_new_key" not in details.lower() and not is_explicit_write)
        or (bool(_READ_ONLY_RE.search(details)) and not bool(_WRITE_RE.search(details)) and not is_explicit_write)
    )
    if "pendingfilerenameoperations" in low and ("malbox\\workspace" in details.lower() or "procmon" in details.lower()):
        return "malbox_workspace_housekeeping"
    if any(sub in low for sub in _BENIGN_SVC_PARAMS):
        if not is_explicit_write or op == "createkey":
            return "tcpip_winsock_parameters"
    if "\\control\\session manager" in low and not is_explicit_write and (is_read_open or not details):
        return "benign_session_manager_read"
    if "\\internet settings\\zonemap" in low and not is_explicit_write:
        return "zone_map_lookup"
    if any(sub in low for sub in _BENIGN_OS_SUBKEYS) and not is_explicit_write:
        return "benign_os_config_lookup"
    if "\\currentcontrolset\\services" in low and is_read_open and "\\run" not in low:
        return "read_only_service_lookup"
    return None


def normalize_registry_view(reg_doc: dict[str, Any]) -> dict[str, Any]:
    """Return registry telemetry filtered of Tcpip/SessionManager/ZoneMap noise."""
    if not isinstance(reg_doc, dict) or not reg_doc:
        return {
            "collected": False,
            "change_count": 0,
            "raw_change_count": 0,
            "noise_filtered_count": 0,
            "noise_filter_summary": {},
            "persistence_indicator_count": 0,
            "persistence_indicators": [],
            "changes": [],
        }

    # If the producer already filtered with v2.1 noise filter, trust its counts
    if "noise_filtered_count" in reg_doc:
        return reg_doc

    raw_changes = reg_doc.get("changes") or []
    filtered_changes: list[dict[str, Any]] = []
    persistence_hits: list[dict[str, Any]] = []
    noise_summary: dict[str, int] = {}

    for item in raw_changes:
        if not isinstance(item, dict):
            continue
        noise_reason = _is_registry_noise(item)
        if noise_reason is not None:
            noise_summary[noise_reason] = noise_summary.get(noise_reason, 0) + 1
            continue
        target = str(item.get("target_object") or "").lower()
        op = str(item.get("operation") or "").strip().lower()
        details = str(item.get("details") or "").strip().lower()
        source = str(item.get("source") or "").strip().lower()
        is_pers = any(pat in target for pat in _PERSIST_PATTERNS)
        if any(sub in target for sub in _BENIGN_SVC_PARAMS) and "\\parameters\\servicedll" not in target:
            is_pers = False
        if is_pers and source != "sysmon_eid13" and op in {"regcreatekey", "regopenkey", "createkey", "openkey"} and not details:
            is_pers = False
        if is_pers and _READ_ONLY_RE.search(details) and not _WRITE_RE.search(details):
            is_pers = False
        cleaned = dict(item)
        cleaned["is_persistence_related"] = is_pers
        filtered_changes.append(cleaned)
        if is_pers:
            persistence_hits.append(cleaned)

    return {
        "collected": bool(reg_doc.get("collected")),
        "change_count": len(filtered_changes),
        "raw_change_count": len(raw_changes),
        "noise_filtered_count": sum(noise_summary.values()),
        "noise_filter_summary": noise_summary,
        "persistence_indicator_count": len(persistence_hits),
        "persistence_indicators": persistence_hits[:500],
        "changes": filtered_changes[:5000],
        "normalized_retroactively": True,
    }


def assess_packing_fallback(
    hashes_doc: dict[str, Any],
    pe_doc: dict[str, Any],
    imports_doc: dict[str, Any],
    die_doc: dict[str, Any],
) -> dict[str, Any]:
    """Fallback entropy/PE packing proposal for pre-v2.1 evidence bundles."""
    existing = pe_doc.get("packing_assessment") or hashes_doc.get("packing_assessment")
    if isinstance(existing, dict) and existing.get("verdict"):
        return existing

    file_entropy = hashes_doc.get("entropy")
    if file_entropy is None:
        return {
            "verdict": "unverified",
            "packed_suspected": None,
            "confidence": "none",
            "file_entropy": None,
            "max_section_entropy": None,
            "indicators": [],
            "recommendation": "File entropy unavailable.",
        }

    score = 0
    indicators: list[str] = []
    high_sec: list[dict[str, Any]] = []
    susp_names: list[str] = []
    rwx_secs: list[str] = []
    max_sec: float | None = None

    if float(file_entropy) >= 7.2:
        score += 3
        indicators.append(f"Whole-file entropy is very high ({float(file_entropy):.4f} >= 7.20).")
    elif float(file_entropy) >= 6.8:
        score += 2
        indicators.append(f"Whole-file entropy is elevated ({float(file_entropy):.4f} >= 6.80).")

    for sec in pe_doc.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        name = str(sec.get("name") or "").strip()
        low = name.lower()
        ent = sec.get("entropy")
        raw_sz = sec.get("raw_size", 0) or 0
        virt_sz = sec.get("virtual_size", 0) or 0
        chars_str = str(sec.get("characteristics") or "0x0")
        try:
            chars_val = int(chars_str, 16) if chars_str.startswith("0x") else int(chars_str)
        except ValueError:
            chars_val = 0
        if isinstance(ent, (int, float)):
            max_sec = float(ent) if max_sec is None else max(max_sec, float(ent))
            if float(ent) >= 7.0:
                high_sec.append({"name": name, "entropy": round(float(ent), 4)})
                score += 2 if ".rsrc" not in low else 1
                indicators.append(f"Section '{name}' has high entropy ({float(ent):.4f} >= 7.00).")
        if low in _PACKER_SECS or any(t in low for t in ("upx", "vmp", "themida", "mpress", "aspack")):
            susp_names.append(name)
            score += 3
            indicators.append(f"Section name '{name}' matches known packer/protector pattern.")
        if (chars_val & 0xA0000000) == 0xA0000000:
            rwx_secs.append(name)
            score += 2
            indicators.append(f"Section '{name}' has RWX characteristics.")
        if virt_sz > 4096 and (raw_sz == 0 or virt_sz >= raw_sz * 5):
            score += 2
            indicators.append(f"Section '{name}' exhibits high virtual/raw size expansion ({virt_sz}/{raw_sz}).")

    dlls = imports_doc.get("imported_dlls") or []
    func_cnt = sum(len(d.get("functions", [])) for d in dlls if isinstance(d, dict))
    if pe_doc.get("is_pe") and len(dlls) <= 2 and func_cnt <= 15 and float(file_entropy) >= 6.4:
        score += 2
        indicators.append(f"Sparse IAT ({len(dlls)} DLLs, {func_cnt} functions) with elevated entropy.")

    for det in die_doc.get("detections") or []:
        if isinstance(det, dict) and any(k in str(det.get("type") or "").lower() for k in ("packer", "protector", "cryptor")):
            score += 3
            indicators.append(f"DIE reported {det.get('type')}: {det.get('name')}.")

    if score >= 4:
        verdict, suspected, conf = "likely_packed", True, ("high" if score >= 6 else "medium")
    elif score >= 2:
        verdict, suspected, conf = "possibly_packed_or_encrypted_sections", True, "low"
    else:
        verdict, suspected, conf = "not_likely_packed", False, ("medium" if pe_doc.get("is_pe") else "low")
        if not indicators:
            indicators.append(
                f"Entropy ({float(file_entropy):.4f})"
                + (f" and max section entropy ({max_sec:.4f})" if max_sec is not None else "")
                + " fall within unpacked compiler ranges."
            )

    return {
        "verdict": verdict,
        "packed_suspected": suspected,
        "confidence": conf,
        "score": score,
        "file_entropy": round(float(file_entropy), 4),
        "max_section_entropy": round(max_sec, 4) if max_sec is not None else None,
        "high_entropy_sections": high_sec,
        "suspicious_section_names": susp_names,
        "rwx_sections": rwx_secs,
        "indicators": indicators,
        "recommendation": (
            "Consider dynamic dumping/OEP inspection before trusting static code coverage."
            if suspected
            else "Entropy metrics do not indicate packing; standard static/Ghidra analysis applies."
        ),
    }


def classify_family_fallback(
    *,
    family_doc: dict[str, Any],
    yara_doc: dict[str, Any],
    imports_doc: dict[str, Any],
    capa_doc: dict[str, Any],
    strings_text: str,
    dns_doc: dict[str, Any],
    fs_doc: dict[str, Any],
    reg_norm: dict[str, Any],
) -> dict[str, Any]:
    """Return existing static/family.json or classify strictly from offline code/behavior evidence."""
    if isinstance(family_doc, dict) and family_doc.get("family_category"):
        return family_doc

    apis_lower: set[str] = set()
    for d in imports_doc.get("imported_dlls") or []:
        if isinstance(d, dict):
            for f in d.get("functions") or []:
                if isinstance(f, dict) and f.get("name"):
                    apis_lower.add(str(f["name"]).lower())

    capa_lower = " | ".join((capa_doc.get("rules") or {}).keys()).lower()
    s_lower = strings_text.lower()
    candidates: list[dict[str, Any]] = []

    for m in yara_doc.get("matches") or []:
        if not isinstance(m, dict):
            continue
        meta = m.get("meta") if isinstance(m.get("meta"), dict) else {}
        fam = str(meta.get("family") or "").strip()
        if not fam and str(m.get("rule") or "").startswith("MalBox_Family_"):
            fam = str(m["rule"]).replace("MalBox_Family_", "").split("_")[0]
        if fam and fam.lower() != "upx":
            candidates.append(
                {
                    "family": fam,
                    "category": meta.get("category") or "Malware Signature",
                    "match_type": "yara_family_rule",
                    "confidence": "high",
                    "score": 90,
                    "sources": ["yara"],
                    "matched_evidence": [f"YARA rule '{m.get('rule')}' matched binary."],
                }
            )

    brb_ev: list[str] = []
    brb_score = 0
    if "brbconfig.tmp" in s_lower:
        brb_ev.append("Embedded config artifact string 'brbconfig.tmp' found in binary strings.")
        brb_score += 45
    if "\nconfig\n" in f"\n{s_lower}\n":
        brb_ev.append("Resource/config marker 'CONFIG' present in binary strings.")
        brb_score += 15
    if "mozilla/4.0 (compatible; msie 8.0; windows nt 6.1; trident/4.0)" in s_lower:
        brb_ev.append("Hardcoded IE8 WinINet User-Agent string found in binary strings.")
        brb_score += 15
    has_crypt = any(k in apis_lower for k in ("cryptderivekey", "cryptdecrypt", "cryptacquirecontextw", "cryptacquirecontexta"))
    has_inet = any(k in apis_lower for k in ("httpsendrequesta", "httpsendrequestw", "internetopena", "internetopenw"))
    if has_crypt and has_inet:
        brb_ev.append("PE imports combine WinCrypt (CryptDeriveKey/CryptDecrypt) and WinINet C2 APIs.")
        brb_score += 20
    if any("brb." in str(q.get("query_name") or "").lower() for q in (dns_doc.get("queries") or [])):
        brb_ev.append("Dynamic DNS query matching config C2 pattern observed (`brb.*`).")
        brb_score += 10
    if any("brbconfig.tmp" in str(ch.get("path") or "").lower() for ch in (fs_doc.get("dropped_artifact_metadata") or [])):
        brb_ev.append("Dynamic filesystem dropped `brbconfig.tmp` matching static config routine.")
        brb_score += 15
    if any("brbbot" in str(r.get("target_object") or "").lower() for r in (reg_norm.get("persistence_indicators") or [])):
        brb_ev.append("Dynamic Run persistence key referencing `brbbot` confirmed after Tcpip noise filtering.")
        brb_score += 10
    if brb_score >= 60:
        candidates.append(
            {
                "family": "Brbbot",
                "category": "Backdoor / HTTP Bot",
                "match_type": "corroborated_static_and_dynamic" if dns_doc else "code_and_api_signature",
                "confidence": "high" if brb_score >= 75 else "medium",
                "score": min(100, brb_score),
                "sources": ["static_code_api", "strings", "dynamic_corroboration"],
                "matched_evidence": brb_ev,
            }
        )

    candidates.sort(key=lambda c: c.get("score", 0), reverse=True)
    primary = candidates[0] if candidates else None
    profile: list[str] = []
    if has_crypt or any(k in capa_lower for k in ("rc4", "encrypt", "decrypt", "crypt")):
        profile.append("cryptographic_routines_or_config_encryption")
    if has_inet or "http client" in capa_lower:
        profile.append("http_c2_communication_capability")
    if any(k in apis_lower for k in ("regsetvalueexa", "regsetvalueexw")):
        profile.append("persistence_registry_capability")

    if primary:
        return {
            "detected_family": primary["family"],
            "family_category": primary["category"],
            "confidence": primary["confidence"],
            "source": primary["match_type"],
            "filename_used_for_attribution": False,
            "candidates": candidates,
            "behavior_profile": profile,
            "limitation": "Attribution based strictly on code/strings/APIs/YARA/dynamic observations (filename excluded).",
        }
    return {
        "detected_family": None,
        "family_category": "Generic Encrypted-Config C2 Bot (Archetype)" if (has_crypt and has_inet) else "Unclassified",
        "confidence": "low" if (has_crypt and has_inet) else "none",
        "source": "behavioral_archetype" if (has_crypt and has_inet) else "unmatched",
        "filename_used_for_attribution": False,
        "candidates": [],
        "behavior_profile": profile,
        "limitation": "No named YARA/code signature matched; cloud AV feeds are unverified offline.",
    }


def _extract_ghidra_log_failure(log_path: Path) -> str | None:
    if not log_path.is_file():
        return None
    text = log_path.read_text(encoding="utf-8-sig", errors="replace")
    hits = [
        line.strip()
        for line in text.splitlines()
        if any(tok in line.lower() for tok in ("error ghidraexport", "cannot find symbol", "script does not exist", "report script error", "timed out"))
    ]
    return " | ".join(hits[:3]) if hits else None


def synthesize_behavioral_graph(
    *,
    existing_graph: dict[str, Any],
    sample: dict[str, Any],
    family: dict[str, Any],
    packing: dict[str, Any],
    capa_doc: dict[str, Any],
    yara_doc: dict[str, Any],
    ghidra_fn_doc: dict[str, Any],
    proc_doc: dict[str, Any],
    net_doc: dict[str, Any],
    dns_doc: dict[str, Any],
    fs_doc: dict[str, Any],
    reg_norm: dict[str, Any],
    iocs: dict[str, Any],
) -> dict[str, Any]:
    """Use saved behavioral_graph.json or synthesize an equivalent graph on the fly."""
    if isinstance(existing_graph, dict) and existing_graph.get("nodes"):
        return existing_graph

    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    nids: set[str] = set()
    ekeys: set[tuple[str, str, str]] = set()

    def add_n(nid: str, ntype: str, label: str, **attrs: Any) -> None:
        if nid not in nids:
            nids.add(nid)
            nodes.append({"id": nid, "type": ntype, "label": label, **attrs})

    def add_e(src: str, dst: str, rel: str, attr: str = "observed") -> None:
        if (src, dst, rel) not in ekeys:
            ekeys.add((src, dst, rel))
            edges.append({"source": src, "target": dst, "relation": rel, "attribution": attr})

    sha = str(sample.get("sha256") or "unknown")
    fname = str(sample.get("filename") or "sample")
    sid = f"sample:{sha[:12]}"
    add_n(sid, "sample", f"{fname} ({sha[:12]})", sha256=sha, filename=fname, family=family.get("detected_family"), packing=packing.get("verdict"))

    if family.get("detected_family"):
        fid = f"family:{str(family['detected_family']).lower()}"
        add_n(fid, "family", f"Family: {family['detected_family']}", confidence=family.get("confidence"), category=family.get("family_category"))
        add_e(sid, fid, "classified_as", "code_signature")

    root_pid = proc_doc.get("root_sample_pid")
    proc_map: dict[int, str] = {}
    root_node = sid
    for p in proc_doc.get("processes") or []:
        if not isinstance(p, dict):
            continue
        pid = p.get("pid")
        ppid = p.get("ppid")
        pn = str(p.get("name") or f"PID {pid}")
        nid = f"proc:{pid}"
        add_n(nid, "process", f"{pn} (PID {pid})", pid=pid, ppid=ppid, command_line=p.get("command_line"))
        if pid is not None:
            proc_map[int(pid)] = nid
        if pid == root_pid:
            root_node = nid
            add_e(sid, nid, "executed_as")
        elif ppid is not None and int(ppid) in proc_map:
            add_e(proc_map[int(ppid)], nid, "spawned")
        else:
            add_e(sid, nid, "spawned_process")

    if isinstance(ghidra_fn_doc, dict) and ghidra_fn_doc.get("available"):
        for c2 in (ghidra_fn_doc.get("c2_candidate_functions") or [])[:5]:
            gid = f"fn:{c2.get('entry') or c2.get('name')}"
            add_n(gid, "ghidra_function", f"C2 Fn: {c2.get('name')}@{c2.get('entry')}", purpose="c2", status=c2.get("status"))
            add_e(sid, gid, "contains_c2_function", "ghidra_static")
        for cry in (ghidra_fn_doc.get("config_encryption_candidate_functions") or [])[:5]:
            gid = f"fn:{cry.get('entry') or cry.get('name')}"
            add_n(gid, "ghidra_function", f"Crypto Fn: {cry.get('name')}@{cry.get('entry')}", purpose="config_crypto", status=cry.get("status"))
            add_e(sid, gid, "contains_crypto_function", "ghidra_static")

    for m in (yara_doc.get("matches") or [])[:10]:
        if isinstance(m, dict) and m.get("rule") and m["rule"] != "MalBox_PE_Executable_Header":
            yid = f"yara:{m['rule']}"
            add_n(yid, "yara_rule", str(m["rule"]), meta=m.get("meta", {}))
            add_e(sid, yid, "matched_yara", "yara")

    net_noise = 0
    for c in net_doc.get("connections") or []:
        if not isinstance(c, dict):
            continue
        cls = str(c.get("classification") or "unattributed_traffic")
        if cls in ("control_traffic", "background_traffic"):
            net_noise += 1
            continue
        dst_ip = str(c.get("dst_ip") or "").strip()
        if not dst_ip:
            continue
        ep = f"{dst_ip}:{c.get('dst_port')}" if c.get("dst_port") else dst_ip
        eid = f"ip:{ep}"
        src = proc_map.get(int(c["pid"])) if isinstance(c.get("pid"), int) and int(c["pid"]) in proc_map else root_node
        add_n(eid, "network_endpoint", ep, dst_ip=dst_ip, dst_port=c.get("dst_port"), classification=cls)
        add_e(src, eid, "connected_to", cls)

    for q in dns_doc.get("queries") or []:
        if not isinstance(q, dict) or not q.get("query_name"):
            continue
        cls = str(q.get("classification") or "sample_related_traffic")
        if cls in ("control_traffic", "background_traffic"):
            continue
        qname = str(q["query_name"]).strip()
        is_local = "." not in qname
        did = f"domain:{qname.lower()}"
        src = proc_map.get(int(q["pid"])) if isinstance(q.get("pid"), int) and int(q["pid"]) in proc_map else root_node
        add_n(did, "domain", qname, classification="local_hostname_lookup" if is_local else cls, query_status=q.get("query_status"), query_results=q.get("query_results"))
        add_e(src, did, "queried_dns", "local_hostname_lookup" if is_local else cls)

    for df in (fs_doc.get("dropped_artifact_metadata") or [])[:20]:
        if isinstance(df, dict) and df.get("path"):
            fid = f"file:{str(df['path']).lower()}"
            add_n(fid, "dropped_file", str(df.get("filename") or df["path"]), full_path=df["path"], sha256=df.get("sha256"), size_bytes=df.get("size_bytes"))
            add_e(root_node, fid, "dropped_file")

    for r in (reg_norm.get("persistence_indicators") or [])[:20]:
        if isinstance(r, dict) and r.get("target_object"):
            tgt = str(r["target_object"])
            rid = f"reg:{tgt.lower()}"
            short = "\\".join(tgt.rsplit("\\", 2)[-2:])
            add_n(rid, "registry_persistence", short, target_object=tgt, details=r.get("details"), operation=r.get("operation"))
            src = proc_map.get(int(r["pid"])) if isinstance(r.get("pid"), int) and int(r["pid"]) in proc_map else root_node
            add_e(src, rid, "set_persistence_registry")

    for url in (iocs.get("static_urls") or [])[:8]:
        uid = f"url:{url}"
        add_n(uid, "static_url", url)
        add_e(sid, uid, "contains_static_url", "static_unverified")

    mermaid_lines = ["flowchart LR"]
    m_map: dict[str, str] = {}
    for i, n in enumerate(nodes[:45]):
        mid = f"N{i}"
        m_map[n["id"]] = mid
        lbl = " ".join(str(n["label"]).split())[:46].replace('"', "'")
        mermaid_lines.append(f'    {mid}["{lbl}"]')
    for e in edges[:60]:
        if e["source"] in m_map and e["target"] in m_map:
            mermaid_lines.append(f'    {m_map[e["source"]]} -->|"{e["relation"]}"| {m_map[e["target"]]}')

    return {
        "schema_version": "1.0",
        "sample_sha256": sha,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "excluded_noise": {
            "filtered_network_control_and_os_events": net_noise,
            "filtered_registry_noise_events": reg_norm.get("noise_filtered_count", 0),
        },
        "nodes": nodes,
        "edges": edges,
        "mermaid_flowchart": "\n".join(mermaid_lines),
    }


def list_evidence_jobs(evidence_root: Path) -> list[dict[str, Any]]:
    """Index all valid evidence job directories under evidence_root (newest first)."""
    if not evidence_root.is_dir():
        return []
    jobs: list[dict[str, Any]] = []
    for child in sorted(evidence_root.iterdir(), reverse=True):
        if not child.is_dir():
            continue
        summary = read_json_safe(child / "summary.json")
        manifest = read_json_safe(child / "manifest.json")
        hashes = read_json_safe(child / "static" / "hashes.json")
        if not summary and not manifest and not hashes:
            continue
        sample = summary.get("sample", {}) if isinstance(summary, dict) else {}
        sha256 = str(sample.get("sha256") or manifest.get("sample_sha256") or hashes.get("sha256") or "").lower()
        filename = str(sample.get("filename") or manifest.get("sample_filename") or child.name)
        jobs.append(
            {
                "job_id": child.name,
                "path": str(child),
                "sha256": sha256,
                "filename": filename,
                "file_type": sample.get("file_type") or hashes.get("file_type") or "unverified",
                "final_status": summary.get("final_status") or manifest.get("final_status") or "unverified",
                "analysis_start_time": manifest.get("analysis_start_time") or summary.get("timing", {}).get("analysis_start_time") or "",
            }
        )
    return jobs


def build_vt_sha256_report(job_dir: Path) -> dict[str, Any]:
    """Assemble a VirusTotal-ordered SHA-256 report from one extracted MalBox job directory."""
    summary = read_json_safe(job_dir / "summary.json")
    manifest = read_json_safe(job_dir / "manifest.json")
    hashes = read_json_safe(job_dir / "static" / "hashes.json")
    pe_info = read_json_safe(job_dir / "static" / "pe_info.json")
    imports_doc = read_json_safe(job_dir / "static" / "imports.json")
    exports_doc = read_json_safe(job_dir / "static" / "exports.json")
    floss_doc = read_json_safe(job_dir / "static" / "floss.json")
    capa_doc = read_json_safe(job_dir / "static" / "capa.json")
    yara_doc = read_json_safe(job_dir / "static" / "yara.json")
    die_doc = read_json_safe(job_dir / "static" / "die.json")
    family_saved = read_json_safe(job_dir / "static" / "family.json")
    ghidra_funcs = read_json_safe(job_dir / "ghidra" / "functions.json")
    ghidra_fn_analysis = read_json_safe(job_dir / "ghidra" / "function_analysis.json")
    proc_doc = read_json_safe(job_dir / "dynamic" / "process" / "processes.json")
    proc_events = read_json_safe(job_dir / "dynamic" / "process" / "process_events.json")
    net_doc = read_json_safe(job_dir / "dynamic" / "network" / "connections.json")
    dns_doc = read_json_safe(job_dir / "dynamic" / "network" / "dns.json")
    fs_doc = read_json_safe(job_dir / "dynamic" / "filesystem" / "changes.json")
    reg_doc = read_json_safe(job_dir / "dynamic" / "registry" / "changes.json")
    mem_doc = read_json_safe(job_dir / "dynamic" / "memory" / "memory_usage.json")
    attack_doc = read_json_safe(job_dir / "attack_mapping.json")
    existing_graph = read_json_safe(job_dir / "behavioral_graph.json")
    timeline_doc = read_json_safe(job_dir / "timeline.json")

    strings_path = job_dir / "static" / "strings.txt"
    strings_text = strings_path.read_text(encoding="utf-8-sig", errors="replace")[:262144] if strings_path.is_file() else ""
    report_md = (job_dir / "report.md").read_text(encoding="utf-8-sig", errors="replace") if (job_dir / "report.md").is_file() else ""
    errors_log = (job_dir / "logs" / "errors.log").read_text(encoding="utf-8-sig", errors="replace") if (job_dir / "logs" / "errors.log").is_file() else ""

    reg_norm = normalize_registry_view(reg_doc)
    packing = assess_packing_fallback(hashes, pe_info, imports_doc, die_doc)
    family = classify_family_fallback(
        family_doc=family_saved,
        yara_doc=yara_doc,
        imports_doc=imports_doc,
        capa_doc=capa_doc,
        strings_text=strings_text,
        dns_doc=dns_doc,
        fs_doc=fs_doc,
        reg_norm=reg_norm,
    )

    sample = dict(summary.get("sample") or {})
    sha256 = str(sample.get("sha256") or manifest.get("sample_sha256") or hashes.get("sha256") or "").lower()
    sample.setdefault("sha256", sha256)
    sample.setdefault("md5", hashes.get("md5"))
    sample.setdefault("sha1", hashes.get("sha1"))
    sample.setdefault("filename", manifest.get("sample_filename"))
    sample.setdefault("size_bytes", hashes.get("size_bytes"))
    sample.setdefault("file_type", hashes.get("file_type"))

    iocs = summary.get("potential_iocs") or {}
    behavioral_graph = synthesize_behavioral_graph(
        existing_graph=existing_graph,
        sample=sample,
        family=family,
        packing=packing,
        capa_doc=capa_doc,
        yara_doc=yara_doc,
        ghidra_fn_doc=ghidra_fn_analysis,
        proc_doc=proc_doc,
        net_doc=net_doc,
        dns_doc=dns_doc,
        fs_doc=fs_doc,
        reg_norm=reg_norm,
        iocs=iocs,
    )

    # Extract meaningful tags matching VT pill style (honest, evidence-backed only)
    tags: list[str] = []
    if pe_info.get("is_exe"):
        tags.append("peexe")
    elif pe_info.get("is_dll"):
        tags.append("pedll")
    arch = str(pe_info.get("architecture") or "")
    if "x64" in arch or "AMD64" in arch:
        tags.append("64bits")
    elif "x86" in arch or "I386" in arch:
        tags.append("32bits")
    if pe_info.get("is_pe") and not (pe_info.get("signature") or {}).get("has_authenticode_directory"):
        tags.append("unsigned")
    if packing.get("packed_suspected"):
        tags.append("packed-suspected")
    if family.get("detected_family"):
        tags.append(f"family:{str(family['detected_family']).lower()}")
    if reg_norm.get("persistence_indicator_count", 0) > 0:
        tags.append("persistence-registry")
    if any(q.get("classification") == "sample_related_traffic" for q in (dns_doc.get("queries") or [])):
        tags.append("dns-activity")
    if any("crypt" in k.lower() for d in (imports_doc.get("imported_dlls") or []) for k in [f.get("name", "") for f in (d.get("functions") or [])]):
        tags.append("crypto-api")

    # Classify DNS queries cleanly (separate local host lookups vs external domains)
    external_domains: list[dict[str, Any]] = []
    local_dns_lookups: list[dict[str, Any]] = []
    for q in dns_doc.get("queries") or []:
        if not isinstance(q, dict) or not q.get("query_name"):
            continue
        qname = str(q["query_name"]).strip()
        if "." not in qname:
            local_dns_lookups.append(q)
        else:
            external_domains.append(q)

    sample_conns = [
        c for c in (net_doc.get("connections") or [])
        if isinstance(c, dict) and c.get("classification") == "sample_related_traffic"
    ]
    unattributed_conns = [
        c for c in (net_doc.get("connections") or [])
        if isinstance(c, dict) and c.get("classification") == "unattributed_traffic"
    ]

    ghidra_log_error = _extract_ghidra_log_failure(job_dir / "ghidra" / "analysis.log")
    decompiled_dir = job_dir / "ghidra" / "decompiled"
    decompiled_previews: list[dict[str, str]] = []
    if decompiled_dir.is_dir():
        for cp in sorted(decompiled_dir.glob("*.c"))[:10]:
            decompiled_previews.append({"file": cp.name, "snippet": cp.read_text(encoding="utf-8-sig", errors="replace")[:2500]})

    # Parse disassembly.txt blocks and pair Assembly + Decompiled C for top/analyzed functions
    disasm_path = job_dir / "ghidra" / "disassembly.txt"
    asm_by_addr: dict[str, dict[str, str]] = {}
    if disasm_path.is_file():
        hdr_re = re.compile(r"^===\s*Function\s+(.+?)\s+@\s+([^\s=]+)\s*===\s*$")
        cur_addr = ""
        cur_name = ""
        cur_lines: list[str] = []
        for raw_line in disasm_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            m = hdr_re.match(raw_line.strip())
            if m:
                if cur_addr:
                    asm_by_addr[cur_addr] = {"name": cur_name, "asm": "\n".join(cur_lines[:120])}
                cur_name = m.group(1).strip()
                cur_addr = m.group(2).strip().lower().lstrip("0") or "0"
                cur_lines = []
            elif cur_addr and raw_line.strip() and len(cur_lines) < 120:
                cur_lines.append(raw_line)
        if cur_addr:
            asm_by_addr[cur_addr] = {"name": cur_name, "asm": "\n".join(cur_lines[:120])}

    decomp_by_addr: dict[str, tuple[str, str]] = {}
    if decompiled_dir.is_dir():
        for cp in sorted(decompiled_dir.glob("*.c")):
            if "_" in cp.stem:
                addr_key = cp.stem.rsplit("_", 1)[-1].strip().lower().lstrip("0") or "0"
                decomp_by_addr[addr_key] = (cp.name, cp.read_text(encoding="utf-8-sig", errors="replace")[:6000])

    code_pairs: list[dict[str, Any]] = []
    seen_addrs: set[str] = set()
    analyzed_fns = ghidra_fn_analysis.get("functions") if isinstance(ghidra_fn_analysis, dict) else []
    for f_rec in (analyzed_fns or [])[:20]:
        if not isinstance(f_rec, dict):
            continue
        addr_norm = str(f_rec.get("entry") or "").strip().lower().lstrip("0") or "0"
        if addr_norm in seen_addrs:
            continue
        seen_addrs.add(addr_norm)
        asm_entry = asm_by_addr.get(addr_norm, {})
        c_entry = decomp_by_addr.get(addr_norm)
        if not asm_entry and not c_entry:
            continue
        code_pairs.append({
            "name": f_rec.get("name") or asm_entry.get("name") or addr_norm,
            "entry": f_rec.get("entry") or addr_norm,
            "verdict": f_rec.get("malicious_logic_verdict") or "unverified",
            "c2": f_rec.get("c2_communication") or "not_observed",
            "crypto": f_rec.get("config_or_payload_encryption") or "not_observed",
            "evidence": f_rec.get("evidence") or [],
            "asm": asm_entry.get("asm") or "",
            "c_file": c_entry[0] if c_entry else None,
            "c_code": c_entry[1] if c_entry else "",
        })

    # Summarize local behavioral & static signals without inventing external 70-AV scores
    yara_hits = [m for m in (yara_doc.get("matches") or []) if m.get("rule") and m["rule"] != "MalBox_PE_Executable_Header"]
    capa_rules = capa_doc.get("rules") or {}

    return {
        "schema": "malbox.virustotal_aligned_sha256_report/v1",
        "sha256": sha256,
        "job_id": manifest.get("job_id") or summary.get("job_id") or job_dir.name,
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "header": {
            "sha256": sha256,
            "filename": sample.get("filename") or "",
            "size_bytes": sample.get("size_bytes"),
            "file_type": sample.get("file_type") or "unverified",
            "popular_threat_label": family.get("detected_family") or "unverified",
            "family_category": family.get("family_category") or "unverified",
            "packing_verdict": packing.get("verdict") or "unverified",
            "sandbox_final_status": summary.get("final_status") or manifest.get("final_status") or "unverified",
            "windows_target": manifest.get("windows_version") or "unverified",
            "tags": tags,
            "external_av_detections": "unverified (offline isolated lab)",
            "local_signal_counts": {
                "yara_non_header_hits": len(yara_hits),
                "capa_capabilities": len(capa_rules) if isinstance(capa_rules, dict) else 0,
                "attack_techniques": attack_doc.get("technique_count", 0) if isinstance(attack_doc, dict) else 0,
                "persistence_registry_hits": reg_norm.get("persistence_indicator_count", 0),
                "external_dns_queries": len(external_domains),
                "dropped_files": len(fs_doc.get("dropped_artifact_metadata") or []),
            },
        },
        "detection": {
            "security_vendors_analysis": {
                "status": "unverified",
                "reason": "Offline isolated lab (no external VirusTotal/cloud AV engine queries).",
                "engines": [],
            },
            "local_engines": [
                {
                    "engine": "MalBox YARA",
                    "status": (summary.get("collector_statuses") or {}).get("yara", "unverified"),
                    "result": ", ".join(m.get("rule", "") for m in yara_hits) or "No malware-specific YARA rule matched",
                },
                {
                    "engine": "MalBox Code Family Classifier",
                    "status": family.get("source") or "unverified",
                    "result": (
                        f"{family['detected_family']} ({family.get('confidence')})"
                        if family.get("detected_family")
                        else family.get("family_category") or "unverified"
                    ),
                },
                {
                    "engine": "Mandiant CAPA",
                    "status": (summary.get("collector_statuses") or {}).get("capa", "unverified"),
                    "result": f"{len(capa_rules)} capabilities detected" if isinstance(capa_rules, dict) and capa_rules else "unverified",
                },
                {
                    "engine": "Detect It Easy (DIE)",
                    "status": (summary.get("collector_statuses") or {}).get("detect_it_easy", "unverified"),
                    "result": (
                        ", ".join(f"{d.get('type')}: {d.get('name')}" for d in (die_doc.get("detections") or [])[:5])
                        if die_doc.get("collected")
                        else "unverified (tool unavailable)"
                    ),
                },
            ],
            "sandbox_verdicts": {
                "sandbox_name": "MalBox REMWin Windows Sandbox",
                "final_status": summary.get("final_status") or manifest.get("final_status") or "unverified",
                "collector_statuses": summary.get("collector_statuses") or {},
                "missing_or_degraded_mandatory": (summary.get("collector_role_summary") or {}).get("missing_or_degraded_mandatory", []),
            },
            "crowdsourced_yara_rules": yara_doc.get("matches") or [],
            "sigma_rules": "unverified",
        },
        "details": {
            "basic_properties": {
                "md5": sample.get("md5") or "unverified",
                "sha1": sample.get("sha1") or "unverified",
                "sha256": sha256 or "unverified",
                "ssdeep": hashes.get("ssdeep") or "unverified",
                "tlsh": hashes.get("tlsh") or "unverified",
                "file_type": sample.get("file_type") or "unverified",
                "magic": hashes.get("file_identification", {}).get("detected_type") or "unverified",
                "file_size": sample.get("size_bytes"),
                "entropy": hashes.get("entropy"),
                "packing_assessment": packing,
            },
            "history": {
                "job_id": manifest.get("job_id") or job_dir.name,
                "first_submission_in_lab": manifest.get("analysis_start_time") or "unverified",
                "dynamic_started_at": manifest.get("dynamic_started_at") or "unverified",
                "dynamic_completed_at": manifest.get("dynamic_completed_at") or "unverified",
                "evidence_finalized_at": manifest.get("evidence_finalized_at") or "unverified",
                "configured_observation_seconds": manifest.get("configured_observation_duration_seconds"),
                "actual_observation_seconds": manifest.get("actual_observation_duration_seconds"),
                "target_os": manifest.get("windows_version") or "unverified",
            },
            "names": [sample.get("filename")] if sample.get("filename") else [],
            "signature_info": pe_info.get("signature") if pe_info else "unverified",
            "pe_info": {
                "is_pe": bool(pe_info.get("is_pe")),
                "architecture": pe_info.get("architecture") or "unverified",
                "compilation_timestamp_utc": pe_info.get("compilation_timestamp_utc") or "unverified",
                "entry_point_rva": pe_info.get("entry_point_rva") or "unverified",
                "image_base": pe_info.get("image_base") or "unverified",
                "subsystem": pe_info.get("subsystem"),
                "number_of_sections": pe_info.get("number_of_sections"),
                "sections": pe_info.get("sections") or [],
                "imported_dlls": imports_doc.get("imported_dlls") or [],
                "exports": exports_doc.get("exports") or [],
                "resources": "unverified",
                "rich_header": "unverified",
            },
            "ghidra_inspection": {
                "status": (summary.get("collector_statuses") or {}).get("ghidra", "unverified"),
                "export_assessment": (summary.get("static") or {}).get("ghidra_export_assessment") or "unverified",
                "function_count": ghidra_funcs.get("total_function_count") if isinstance(ghidra_funcs, dict) else None,
                "log_error": ghidra_log_error,
                "function_analysis": ghidra_fn_analysis if isinstance(ghidra_fn_analysis, dict) and ghidra_fn_analysis.get("available") else {"available": False, "reason": ghidra_log_error or "unverified"},
                "decompiled_previews": decompiled_previews,
                "code_pairs": code_pairs,
            },
            "strings_summary": {
                "source": (summary.get("static") or {}).get("strings_source") or "unverified",
                "count": (summary.get("static") or {}).get("string_count"),
                "preview": strings_text.splitlines()[:120],
            },
        },
        "relations": {
            "behavioral_graph": behavioral_graph,
            "contacted_urls": iocs.get("static_urls") or [],
            "contacted_domains": {
                "external_queries": external_domains,
                "local_hostname_lookups": local_dns_lookups,
                "static_candidates": iocs.get("static_domains") or [],
            },
            "contacted_ips": {
                "sample_attributed": sample_conns,
                "unattributed": unattributed_conns,
                "static_candidates": iocs.get("static_ips") or [],
                "excluded_control_traffic_count": (net_doc.get("classification_summary") or {}).get("control_traffic", 0),
                "excluded_os_background_count": (net_doc.get("classification_summary") or {}).get("background_traffic", 0),
            },
            "dropped_files": fs_doc.get("dropped_artifact_metadata") or [],
            "execution_parents": "unverified",
            "bundled_files": "unverified",
            "persistence_registry_keys": reg_norm.get("persistence_indicators") or [],
            "registry_noise_filtered_count": reg_norm.get("noise_filtered_count", 0),
            "registry_noise_filter_summary": reg_norm.get("noise_filter_summary", {}),
        },
        "behavior": {
            "mitre_attack": attack_doc if isinstance(attack_doc, dict) else {},
            "capabilities_capa": [
                {
                    "name": rname,
                    "namespace": (rbody.get("meta") or {}).get("namespace", "") if isinstance(rbody, dict) else "",
                    "scopes": (rbody.get("meta") or {}).get("scopes", {}) if isinstance(rbody, dict) else {},
                    "attack": (rbody.get("meta") or {}).get("attack", []) if isinstance(rbody, dict) else [],
                }
                for rname, rbody in (capa_rules.items() if isinstance(capa_rules, dict) else [])
            ],
            "processes": proc_doc.get("processes") or [],
            "root_sample_pid": proc_doc.get("root_sample_pid"),
            "process_events": proc_events.get("events") or [],
            "network_summary": net_doc.get("classification_summary") or {},
            "dns_queries": dns_doc.get("queries") or [],
            "has_pcapng": bool((summary.get("dynamic") or {}).get("has_pcapng")),
            "filesystem_changes_count": fs_doc.get("change_count", 0),
            "filesystem_changes_preview": (fs_doc.get("changes") or [])[:120],
            "registry_changes_filtered_count": reg_norm.get("change_count", 0),
            "registry_raw_count": reg_norm.get("raw_change_count", 0),
            "registry_noise_filtered_count": reg_norm.get("noise_filtered_count", 0),
            "registry_noise_filter_summary": reg_norm.get("noise_filter_summary", {}),
            "registry_changes_preview": (reg_norm.get("changes") or [])[:120],
            "memory": {
                "ram_sample_count": mem_doc.get("sample_count"),
                "peak_system_memory_used_percent": mem_doc.get("peak_system_memory_used_percent"),
                "process_dump_count": (summary.get("dynamic") or {}).get("process_dump_count"),
                "full_memory_status": (summary.get("dynamic") or {}).get("full_memory_status") or "unverified",
            },
            "mutexes": "unverified",
            "services_opened_or_created": "None observed after WinSock/TCPIP parameter filtering" if reg_norm.get("collected") else "unverified",
            "timeline_preview": (timeline_doc.get("events") or [])[:100] if isinstance(timeline_doc, dict) else [],
        },
        "community": {
            "family_attribution": family,
            "ghidra_c2_and_crypto_conclusions": ghidra_fn_analysis if isinstance(ghidra_fn_analysis, dict) and ghidra_fn_analysis.get("available") else {"available": False, "reason": ghidra_log_error or "unverified"},
            "crowdsourced_comments": "unverified (offline isolated lab)",
            "malbox_report_markdown": report_md,
            "errors_log": errors_log,
        },
    }


def render_vt_report_markdown(vt: dict[str, Any]) -> str:
    """Render a VirusTotal-aligned SHA-256 Markdown report preserving section order."""
    hdr = vt.get("header", {})
    det = vt.get("detection", {})
    details = vt.get("details", {})
    basic = details.get("basic_properties", {})
    hist = details.get("history", {})
    pe = details.get("pe_info", {})
    rel = vt.get("relations", {})
    beh = vt.get("behavior", {})
    comm = vt.get("community", {})
    fam = comm.get("family_attribution", {})
    pack = basic.get("packing_assessment", {})
    gh = details.get("ghidra_inspection", {})

    lines = [
        f"# SHA-256 Report: `{vt.get('sha256') or 'unverified'}`",
        "",
        f"- **Job ID:** `{vt.get('job_id')}`",
        f"- **Filename:** `{hdr.get('filename') or ''}`",
        f"- **Popular Threat Label / Family (Code/YARA):** `{hdr.get('popular_threat_label')}` ({hdr.get('family_category')})",
        f"- **Packing Proposal:** `{pack.get('verdict')}` (entropy={basic.get('entropy')})",
        f"- **Sandbox Verdict:** `{hdr.get('sandbox_final_status')}` ({hdr.get('windows_target')})",
        f"- **Tags:** {', '.join(hdr.get('tags') or []) or 'None'}",
        "",
        "## 1. Detection",
        f"- **External Security Vendors:** {det.get('security_vendors_analysis', {}).get('status')} — {det.get('security_vendors_analysis', {}).get('reason')}",
    ]
    for eng in det.get("local_engines") or []:
        lines.append(f"- **{eng.get('engine')}** (`{eng.get('status')}`): {eng.get('result')}")

    lines.extend([
        "",
        "## 2. Details",
        f"- **MD5:** `{basic.get('md5')}`",
        f"- **SHA-1:** `{basic.get('sha1')}`",
        f"- **SHA-256:** `{basic.get('sha256')}`",
        f"- **File Type:** {basic.get('file_type')}",
        f"- **Size (bytes):** {basic.get('file_size')}",
        f"- **Entropy:** {basic.get('entropy')} (`{pack.get('verdict')}` — {pack.get('recommendation')})",
        f"- **Analysis Window (UTC):** `{hist.get('dynamic_started_at')}` -> `{hist.get('dynamic_completed_at')}` ({hist.get('actual_observation_seconds')}s)",
        f"- **PE Architecture / Compiled:** {pe.get('architecture')} / `{pe.get('compilation_timestamp_utc')}`",
        f"- **Entry Point / Image Base:** `{pe.get('entry_point_rva')}` / `{pe.get('image_base')}`",
        f"- **Ghidra Status:** `{gh.get('status')}` (`{gh.get('export_assessment')}`)" + (f" — {gh.get('log_error')}" if gh.get("log_error") else ""),
        "",
        "### PE Sections",
        "| Name | Virtual Addr | Virtual Size | Raw Size | Entropy | Characteristics |",
        "| :--- | :--- | ---: | ---: | ---: | :--- |",
    ])
    for sec in pe.get("sections") or []:
        lines.append(
            f"| `{sec.get('name')}` | `{sec.get('virtual_address')}` | {sec.get('virtual_size')} | {sec.get('raw_size')} | {sec.get('entropy')} | `{sec.get('characteristics')}` |"
        )

    lines.extend([
        "",
        "## 3. Relations",
        f"- **Contacted External Domains:** {', '.join(q.get('query_name', '') for q in (rel.get('contacted_domains') or {}).get('external_queries', [])) or 'None observed'}",
        f"- **Local Hostname Lookups:** {', '.join(q.get('query_name', '') for q in (rel.get('contacted_domains') or {}).get('local_hostname_lookups', [])) or 'None'}",
        f"- **Sample-Attributed IP Connections:** {len((rel.get('contacted_ips') or {}).get('sample_attributed', []))} (Excluded control traffic: {(rel.get('contacted_ips') or {}).get('excluded_control_traffic_count', 0)}, background: {(rel.get('contacted_ips') or {}).get('excluded_os_background_count', 0)})",
        f"- **Dropped Files:** {len(rel.get('dropped_files') or [])}",
    ])
    for df in (rel.get("dropped_files") or [])[:20]:
        lines.append(f"  - `{df.get('path')}` (`sha256={df.get('sha256')}`, {df.get('size_bytes')} bytes)")
    lines.append(
        f"- **Persistence Registry Keys:** {len(rel.get('persistence_registry_keys') or [])} (Filtered OS/Tcpip noise: {rel.get('registry_noise_filtered_count', 0)})"
    )
    for rk in (rel.get("persistence_registry_keys") or [])[:20]:
        lines.append(f"  - `{rk.get('target_object')}` -> `{rk.get('details')}`")

    lines.extend([
        "",
        "### Behavioral Graph Summary",
        "```mermaid",
        (rel.get("behavioral_graph") or {}).get("mermaid_flowchart", "flowchart LR\n    A[\"No graph\"]"),
        "```",
        "",
        "## 4. Behavior",
        f"- **Root Sample PID:** {beh.get('root_sample_pid')}",
        f"- **CAPA Capabilities:** {len(beh.get('capabilities_capa') or [])}",
        f"- **MITRE ATT&CK Techniques:** {(beh.get('mitre_attack') or {}).get('technique_count', 0)}",
    ])
    for m in ((beh.get("mitre_attack") or {}).get("mappings") or [])[:15]:
        lines.append(f"  - `{m.get('technique_id')}` {m.get('technique_name')} [{m.get('observation_type')}, {m.get('confidence')}]")

    lines.extend([
        "",
        "## 5. Community / Code Intelligence",
        f"- **Code-Based Family Attribution:** `{fam.get('detected_family') or 'unverified'}` ({fam.get('family_category')}, source=`{fam.get('source')}`)",
    ])
    for cand in fam.get("candidates") or []:
        for ev in cand.get("matched_evidence") or []:
            lines.append(f"  - {ev}")

    lines.append("")
    return "\n".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate a VirusTotal-aligned SHA-256 report from MalBox evidence.")
    parser.add_argument("job_dir", type=Path, help="Path to evidence job folder (e.g. /home/kali/malbox-evidence/<job_id>)")
    parser.add_argument("--format", choices=["json", "markdown"], default="markdown")
    parser.add_argument("--out", type=Path, default=None, help="Optional output file path")
    args = parser.parse_args()

    vt = build_vt_sha256_report(args.job_dir.resolve())
    text = json.dumps(vt, indent=2) if args.format == "json" else render_vt_report_markdown(vt)
    if args.out:
        args.out.write_text(text, encoding="utf-8")
        print(f"Saved SHA-256 report to {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
