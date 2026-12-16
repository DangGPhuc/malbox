"""Behavioral graph builder and Mermaid diagram generator for MalBox evidence."""

from __future__ import annotations

import re
from typing import Any


def _mermaid_id(raw: str, prefix: str = "n") -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_]", "_", raw)
    return f"{prefix}_{cleaned[:24]}" if cleaned else f"{prefix}_item"


def _escape_mermaid_label(text: str, max_len: int = 48) -> str:
    compact = " ".join(str(text or "").split())
    if len(compact) > max_len:
        compact = compact[: max_len - 3] + "..."
    return compact.replace('"', "'").replace("[", "(").replace("]", ")")


def build_behavioral_graph(
    *,
    sample_doc: dict[str, Any],
    family_doc: dict[str, Any] | None = None,
    packing_doc: dict[str, Any] | None = None,
    capa_doc: dict[str, Any] | None = None,
    yara_doc: dict[str, Any] | None = None,
    ghidra_analysis_doc: dict[str, Any] | None = None,
    proc_doc: dict[str, Any] | None = None,
    net_doc: dict[str, Any] | None = None,
    dns_doc: dict[str, Any] | None = None,
    fs_doc: dict[str, Any] | None = None,
    reg_doc: dict[str, Any] | None = None,
    mem_doc: dict[str, Any] | None = None,
    static_iocs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build structured nodes/edges and Mermaid flowchart summarizing observed sample behavior."""
    nodes: list[dict[str, Any]] = []
    edges: list[dict[str, Any]] = []
    node_ids: set[str] = set()
    edge_keys: set[tuple[str, str, str]] = set()

    def add_node(node_id: str, node_type: str, label: str, **attrs: Any) -> str:
        if node_id not in node_ids:
            node_ids.add(node_id)
            nodes.append({"id": node_id, "type": node_type, "label": label, **attrs})
        return node_id

    def add_edge(src: str, dst: str, relation: str, attribution: str = "observed", **attrs: Any) -> None:
        key = (src, dst, relation)
        if key not in edge_keys:
            edge_keys.add(key)
            edges.append({"source": src, "target": dst, "relation": relation, "attribution": attribution, **attrs})

    sha256 = str(sample_doc.get("sha256") or "unknown")
    filename = str(sample_doc.get("filename") or "sample")
    sample_id = f"sample:{sha256[:12]}"
    fam_name = (family_doc or {}).get("detected_family")
    pack_verdict = (packing_doc or {}).get("verdict")
    add_node(
        sample_id,
        "sample",
        f"{filename} ({sha256[:12]})",
        sha256=sha256,
        filename=filename,
        family=fam_name,
        packing_verdict=pack_verdict,
    )

    # Family classification node
    if fam_name:
        fam_id = f"family:{fam_name.lower()}"
        add_node(
            fam_id,
            "family",
            f"Family: {fam_name}",
            confidence=(family_doc or {}).get("confidence"),
            category=(family_doc or {}).get("family_category"),
        )
        add_edge(sample_id, fam_id, "classified_as", attribution="code_signature")

    # Root + observed processes
    root_pid = (proc_doc or {}).get("root_sample_pid")
    proc_map: dict[int, str] = {}
    root_node_id = sample_id
    for proc in (proc_doc or {}).get("processes") or (proc_doc or {}).get("observed_processes") or []:
        if not isinstance(proc, dict):
            continue
        pid = proc.get("pid")
        ppid = proc.get("ppid")
        pname = str(proc.get("name") or proc.get("executable") or f"PID {pid}")
        nid = f"proc:{pid}"
        add_node(nid, "process", f"{pname} (PID {pid})", pid=pid, ppid=ppid, name=pname)
        if pid is not None:
            proc_map[int(pid)] = nid
        if root_pid is not None and pid == root_pid:
            root_node_id = nid
            add_edge(sample_id, nid, "executed_as")
        elif ppid is not None and int(ppid) in proc_map:
            add_edge(proc_map[int(ppid)], nid, "spawned")
        else:
            add_edge(sample_id, nid, "spawned_tracked_process")

    # Ghidra C2 & config-encryption functions
    if isinstance(ghidra_analysis_doc, dict) and ghidra_analysis_doc.get("available"):
        for c2fn in (ghidra_analysis_doc.get("c2_candidate_functions") or [])[:6]:
            fn_id = f"fn:{c2fn.get('entry') or c2fn.get('name')}"
            add_node(
                fn_id,
                "ghidra_function",
                f"{c2fn.get('name')} @ {c2fn.get('entry')}",
                purpose="c2_communication",
                status=c2fn.get("status"),
            )
            add_edge(sample_id, fn_id, "contains_c2_function", attribution="static_reverse_engineering")
        for cryfn in (ghidra_analysis_doc.get("config_encryption_candidate_functions") or [])[:6]:
            fn_id = f"fn:{cryfn.get('entry') or cryfn.get('name')}"
            add_node(
                fn_id,
                "ghidra_function",
                f"{cryfn.get('name')} @ {cryfn.get('entry')}",
                purpose="config_encryption",
                status=cryfn.get("status"),
            )
            add_edge(sample_id, fn_id, "contains_crypto_function", attribution="static_reverse_engineering")

    # YARA rules
    for m in ((yara_doc or {}).get("matches") or [])[:12]:
        if not isinstance(m, dict) or not m.get("rule"):
            continue
        rname = str(m["rule"])
        if rname == "MalBox_PE_Executable_Header":
            continue
        rid = f"yara:{rname}"
        add_node(rid, "yara_rule", rname, meta=m.get("meta", {}))
        add_edge(sample_id, rid, "matched_yara", attribution="static_signature")

    # CAPA top capability categories (grouped cleanly by namespace)
    if isinstance(capa_doc, dict) and isinstance(capa_doc.get("rules"), dict):
        ns_groups: dict[str, int] = {}
        for rname, rdata in capa_doc["rules"].items():
            meta = rdata.get("meta", {}) if isinstance(rdata, dict) else {}
            ns = str(meta.get("namespace") or "capability").split("/", 1)[0]
            ns_groups[ns] = ns_groups.get(ns, 0) + 1
        for ns, cnt in sorted(ns_groups.items(), key=lambda x: x[1], reverse=True)[:8]:
            cid = f"capa:{ns}"
            add_node(cid, "capability_group", f"CAPA: {ns} ({cnt})", count=cnt)
            add_edge(sample_id, cid, "exhibits_capability", attribution="static_capa")

    # DNS queries (strictly sample-related vs unattributed)
    dns_noise_skipped = 0
    for q in (dns_doc or {}).get("queries") or []:
        if not isinstance(q, dict) or not q.get("query_name"):
            continue
        cls = str(q.get("classification") or "sample_related_traffic")
        if cls in ("control_traffic", "background_traffic"):
            dns_noise_skipped += 1
            continue
        qname = str(q["query_name"]).strip()
        pid = q.get("pid")
        src = proc_map.get(int(pid)) if isinstance(pid, int) and pid in proc_map else root_node_id
        did = f"domain:{qname.lower()}"
        add_node(did, "domain", qname, classification=cls)
        add_edge(src, did, "queried_dns", attribution=cls)

    # Network connections (strictly exclude control_traffic & background_traffic!)
    net_noise_skipped = 0
    for conn in (net_doc or {}).get("connections") or []:
        if not isinstance(conn, dict):
            continue
        cls = str(conn.get("classification") or "unattributed_traffic")
        if cls in ("control_traffic", "background_traffic"):
            net_noise_skipped += 1
            continue
        dst_ip = str(conn.get("dst_ip") or "").strip()
        dst_port = conn.get("dst_port")
        if not dst_ip:
            continue
        endpoint = f"{dst_ip}:{dst_port}" if dst_port else dst_ip
        pid = conn.get("pid")
        src = proc_map.get(int(pid)) if isinstance(pid, int) and pid in proc_map else root_node_id
        ip_id = f"ip:{endpoint}"
        add_node(ip_id, "network_endpoint", endpoint, dst_ip=dst_ip, dst_port=dst_port, classification=cls)
        add_edge(src, ip_id, "connected_to", attribution=cls)

    # Static IOC candidates (when not already dynamically contacted)
    for url in ((static_iocs or {}).get("urls") or [])[:10]:
        uid = f"url:{url}"
        add_node(uid, "static_url", url)
        add_edge(sample_id, uid, "contains_static_url", attribution="static_unverified")
    for dom in ((static_iocs or {}).get("domains") or [])[:10]:
        did = f"domain:{dom.lower()}"
        add_node(did, "domain", dom, classification="static_unverified")
        add_edge(sample_id, did, "contains_static_domain", attribution="static_unverified")

    # Dropped / modified files
    fs_dropped = (fs_doc or {}).get("dropped_artifact_metadata") or (fs_doc or {}).get("dropped_artifacts") or []
    for df in fs_dropped[:25]:
        if not isinstance(df, dict) or not df.get("path"):
            continue
        fpath = str(df["path"])
        fid = f"file:{fpath.lower()}"
        short = df.get("filename") or fpath.rsplit("\\", 1)[-1] or fpath
        add_node(fid, "dropped_file", short, full_path=fpath, sha256=df.get("sha256"), size_bytes=df.get("size_bytes"), md5=df.get("md5"))
        add_edge(root_node_id, fid, "dropped_file")

    # Persistence registry keys (filtered!)
    for reg in ((reg_doc or {}).get("persistence_indicators") or [])[:25]:
        if not isinstance(reg, dict) or not reg.get("target_object"):
            continue
        target = str(reg["target_object"])
        rid = f"reg:{target.lower()}"
        short = target.rsplit("\\", 2)[-2:]
        label = "\\".join(short) if short else target
        add_node(rid, "registry_persistence", label, target_object=target, details=reg.get("details"), operation=reg.get("operation"))
        pid = reg.get("pid")
        src = proc_map.get(int(pid)) if isinstance(pid, int) and pid in proc_map else root_node_id
        add_edge(src, rid, "set_persistence_registry")

    # Memory dumps (if present)
    for dump in ((mem_doc or {}).get("dumps") or [])[:5]:
        if not isinstance(dump, dict):
            continue
        dfile = str(dump.get("file") or f"pid_{dump.get('pid')}.dmp")
        mid = f"mem:{dfile}"
        add_node(mid, "memory_dump", dfile, pid=dump.get("pid"))
        src = proc_map.get(int(dump["pid"])) if isinstance(dump.get("pid"), int) and dump["pid"] in proc_map else root_node_id
        add_edge(src, mid, "dumped_memory")

    # Generate concise Mermaid flowchart
    mermaid_lines = ["flowchart LR"]
    m_map: dict[str, str] = {}
    for idx, node in enumerate(nodes[:45]):
        mid = _mermaid_id(f"{idx}_{node['type']}", prefix="N")
        m_map[node["id"]] = mid
        lbl = _escape_mermaid_label(node["label"])
        ntype = node["type"]
        if ntype == "sample":
            mermaid_lines.append(f'    {mid}(["Sample: {lbl}"])')
        elif ntype in ("domain", "network_endpoint", "static_url"):
            mermaid_lines.append(f'    {mid}{{"{lbl}"}}')
        elif ntype in ("registry_persistence", "ghidra_function", "family"):
            mermaid_lines.append(f'    {mid}["{lbl}"]')
        else:
            mermaid_lines.append(f'    {mid}["{lbl}"]')

    for edge in edges[:60]:
        s_mid = m_map.get(edge["source"])
        d_mid = m_map.get(edge["target"])
        if s_mid and d_mid:
            mermaid_lines.append(f'    {s_mid} -->|"{edge["relation"]}"| {d_mid}')

    counts_by_type: dict[str, int] = {}
    for n in nodes:
        t = n["type"]
        counts_by_type[t] = counts_by_type.get(t, 0) + 1

    return {
        "schema_version": "1.0",
        "sample_sha256": sha256,
        "node_count": len(nodes),
        "edge_count": len(edges),
        "node_counts_by_type": counts_by_type,
        "excluded_noise": {
            "filtered_network_control_and_os_events": net_noise_skipped,
            "filtered_dns_control_and_os_events": dns_noise_skipped,
            "filtered_registry_noise_events": (reg_doc or {}).get("noise_filtered_count", 0),
        },
        "nodes": nodes,
        "edges": edges,
        "mermaid_flowchart": "\n".join(mermaid_lines),
    }
