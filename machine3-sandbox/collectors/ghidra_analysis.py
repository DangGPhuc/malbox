"""Ghidra Headless Analyzer integration for automated static reverse engineering."""

from __future__ import annotations

import importlib.util
import json
import logging
import re
import shutil
from pathlib import Path
from typing import Any

from collectors.common import (
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_PARTIAL,
    STATUS_SKIPPED,
    STATUS_UNAVAILABLE,
    CollectorResult,
    resolve_path,
    resolve_tool_path,
    run_subprocess_safe,
    write_json,
)

NON_BINARY_FORMAT_FAMILIES = {
    "script_or_text",
    "pdf",
    "ooxml",
    "ole2",
    "zip",
    "jar",
    "lnk",
    "rtf",
}

_LOG_FAILURE_RE = re.compile(
    r"(?:unable to compile|script does not exist|reported errors|exception occurred|error: cannot find symbol|report script error|ghidra\.app\.script\.ghidrascript(?:load)?exception)",
    re.IGNORECASE,
)


def inspect_ghidra_mcp_status(
    ghidra_mcp_dir: Path | None,
    headless_bin: Path | None,
) -> dict[str, Any]:
    """Check GhidraMCP clone, bridge script, plugin extension, Python deps, and runtime state."""
    repo_cloned = bool(
        ghidra_mcp_dir
        and ghidra_mcp_dir.is_dir()
        and ((ghidra_mcp_dir / ".git").exists() or (ghidra_mcp_dir / "bridge_mcp_ghidra.py").is_file())
    )
    bridge_script = bool(ghidra_mcp_dir and (ghidra_mcp_dir / "bridge_mcp_ghidra.py").is_file())
    plugin_in_repo = False
    if ghidra_mcp_dir and ghidra_mcp_dir.is_dir():
        plugin_in_repo = bool(
            list(ghidra_mcp_dir.glob("*.zip"))
            or list(ghidra_mcp_dir.glob("target/*.zip"))
            or (ghidra_mcp_dir / "src").is_dir()
        )

    plugin_installed_in_ghidra = False
    extension_search_paths: list[Path] = []
    if headless_bin:
        ghidra_home = headless_bin.parent.parent
        extension_search_paths.append(ghidra_home / "Ghidra" / "Extensions")
    user_ghidra_dir = Path.home() / ".ghidra"
    if user_ghidra_dir.is_dir():
        for sub in user_ghidra_dir.iterdir():
            if sub.is_dir() and (sub / "Extensions").is_dir():
                extension_search_paths.append(sub / "Extensions")

    for ext_dir in extension_search_paths:
        if ext_dir.is_dir() and any("ghidramcp" in p.name.lower() for p in ext_dir.iterdir()):
            plugin_installed_in_ghidra = True
            break

    deps_installed = (
        importlib.util.find_spec("mcp") is not None
        and importlib.util.find_spec("requests") is not None
    )

    return {
        "repo_cloned": repo_cloned,
        "bridge_script_present": bridge_script,
        "plugin_source_or_zip_in_repo": plugin_in_repo,
        "plugin_installed_in_ghidra_extensions": plugin_installed_in_ghidra,
        "bridge_python_deps_available": deps_installed,
        "runtime_verified": False,
        "note": (
            "GhidraMCP requires manual Ghidra GUI plugin installation and an active Ghidra GUI HTTP server; "
            "offline headless pipeline never starts or runtime-verifies GhidraMCP."
        ),
    }


def _parse_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        return None
    return val


def _assess_ghidra_consistency(
    total_func_count: int,
    exported_func_count: int,
    func_list_len: int,
    non_ext_count: int,
    decomp_candidates: int,
    decomp_ok: bool,
    decomp_failed: int,
    declared_decomp_count: int | None,
    declared_disasm_count: int | None,
    disassembly_txt: Path,
    decompiled_file_count: int,
) -> tuple[str | None, str | None]:
    """Validate Ghidra export metadata counts against generated artifacts.

    Returns (failure_reason, assessment_override) where failure_reason marks fatal
    contradictions ('failed_export') and assessment_override handles partial/missing
    artifacts ('partial_export').
    """
    if exported_func_count > total_func_count or exported_func_count != func_list_len:
        return (
            f"Contradictory Ghidra function export counts (exported={exported_func_count}, total={total_func_count}, list_len={func_list_len}).",
            "failed_export",
        )
    if non_ext_count > total_func_count or decomp_candidates > non_ext_count:
        return (
            f"Contradictory Ghidra function classification counts (total={total_func_count}, non_external={non_ext_count}, decompilable={decomp_candidates}).",
            "failed_export",
        )
    if total_func_count > 0 and func_list_len == 0:
        return (
            f"Contradictory Ghidra export: total_function_count={total_func_count} but functions list is empty.",
            "failed_export",
        )
    if declared_disasm_count is not None and declared_disasm_count > non_ext_count:
        return (
            f"Contradictory Ghidra disassembly count ({declared_disasm_count} > non_external={non_ext_count}).",
            "failed_export",
        )
    if declared_decomp_count is not None and declared_decomp_count > decomp_candidates:
        return (
            f"Contradictory Ghidra decompiled count ({declared_decomp_count} > decompilable={decomp_candidates}).",
            "failed_export",
        )
    if decomp_candidates == 0 and (decompiled_file_count > 0 or (declared_decomp_count or 0) > 0 or decomp_failed > 0):
        return (
            "Contradictory Ghidra metadata: decompilable_candidate_count=0 alongside decompiled output or failure counts.",
            "failed_export",
        )
    return None, None


_ASM_FUNC_HEADER_RE = re.compile(r"^===\s*Function\s+(.+?)\s+@\s+([^\s=]+)\s*===\s*$")
_ASM_CALL_RE = re.compile(r"\bCALL\b\s+([^\s;,]+)", re.IGNORECASE)
_ASM_BITWISE_RE = re.compile(r"^\s*[0-9a-fA-Fx]+\s+(XOR|ROL|ROR|SHL|SHR|SAR)\b(.*)$", re.IGNORECASE)
_C_STR_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.){3,120})"')
_C_CALL_NAME_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{2,64})\s*\(")

_C2_API_TOKENS = (
    "internetopen", "internetconnect", "httpopenrequest", "httpsendrequest", "httpqueryinfo",
    "internetreadfile", "winhttpopen", "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest",
    "urldownloadtofile", "wsastartup", "wsaconnect", "wsasend", "wsarecv",
    "getaddrinfo", "gethostbyname", "dnsquery", "socket", "connect", "send", "recv",
)
_CRYPTO_API_TOKENS = (
    "cryptacquirecontext", "cryptcreatehash", "crypthashdata", "cryptderivekey", "cryptdecrypt",
    "cryptencrypt", "cryptimportkey", "cryptgenrandom", "bcryptopenalgorithmprovider",
    "bcryptdecrypt", "bcryptencrypt", "bcryptcreatehash", "rtlcompressbuffer", "rtldecompressbuffer",
)
_CONFIG_RES_TOKENS = ("findresource", "loadresource", "lockresource", "sizeofresource", "getmodulefilename", "gettemppath")
_PERSIST_EVASION_TOKENS = (
    "regcreatekey", "regsetvalue", "createservice", "startservice",
    "virtualallocex", "writeprocessmemory", "createremotethread", "ntcreatethreadex",
    "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
)
_EXEC_TOKENS = ("createprocess", "winexec", "shellexecute")
_CRT_SKIP_PREFIXES = ("_crt", "__crt", "__security", "_rtc_", "_guard_", "__tmaincrt", "__scrt", "_lock", "fid_conflict")


def _normalize_hex_addr(raw: str | None) -> str:
    txt = str(raw or "").strip().lower()
    if txt.startswith("0x"):
        txt = txt[2:]
    stripped = txt.lstrip("0")
    return stripped or ("0" if txt else "")


def parse_disassembly_blocks(disassembly_path: Path, max_lines_per_func: int = 200) -> list[dict[str, Any]]:
    """Parse GhidraExport disassembly.txt into per-function assembly blocks."""
    if not disassembly_path.is_file():
        return []
    blocks: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None

    for raw_line in disassembly_path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        m = _ASM_FUNC_HEADER_RE.match(raw_line.strip())
        if m:
            if current is not None:
                blocks.append(current)
            current = {
                "name": m.group(1).strip(),
                "entry": m.group(2).strip(),
                "norm_entry": _normalize_hex_addr(m.group(2)),
                "lines": [],
                "call_targets": [],
                "bitwise_crypto_ops": [],
                "self_zeroing_ops": 0,
            }
            continue
        if current is None:
            continue
        if len(current["lines"]) < max_lines_per_func and raw_line.strip():
            current["lines"].append(raw_line)
        call_m = _ASM_CALL_RE.search(raw_line)
        if call_m:
            tgt = call_m.group(1).strip()
            if tgt and tgt not in current["call_targets"]:
                current["call_targets"].append(tgt)
        bit_m = _ASM_BITWISE_RE.match(raw_line)
        if bit_m:
            mnemonic = bit_m.group(1).upper()
            operands = bit_m.group(2).strip()
            parts = [p.strip().lower() for p in operands.split(",", 1)]
            # Ignore standard compiler zero-initialization (e.g. XOR EAX, EAX)
            if mnemonic == "XOR" and len(parts) == 2 and parts[0] == parts[1]:
                current["self_zeroing_ops"] += 1
            else:
                current["bitwise_crypto_ops"].append(f"{mnemonic} {operands}".strip())

    if current is not None:
        blocks.append(current)
    return blocks


def _map_decompiled_files(decompiled_dir: Path, functions: list[dict[str, Any]]) -> dict[str, Path]:
    """Map decompiled C files by normalized entry address and lowercase function name."""
    by_key: dict[str, Path] = {}
    if not decompiled_dir.is_dir():
        return by_key
    c_files = sorted(decompiled_dir.glob("*.c"))
    for c_path in c_files:
        stem = c_path.stem
        by_key[f"stem:{stem.lower()}"] = c_path
        if "_" in stem:
            tail = stem.rsplit("_", 1)[-1]
            norm_tail = _normalize_hex_addr(tail)
            if norm_tail:
                by_key[f"addr:{norm_tail}"] = c_path
    for fn in functions:
        if not isinstance(fn, dict):
            continue
        entry = _normalize_hex_addr(fn.get("entry"))
        name = str(fn.get("name") or "").strip().lower()
        explicit = str(fn.get("decompiled_file") or "").strip()
        if explicit and (decompiled_dir / explicit).is_file():
            if entry:
                by_key[f"addr:{entry}"] = decompiled_dir / explicit
            if name:
                by_key[f"name:{name}"] = decompiled_dir / explicit
    return by_key


def _match_tokens(names: set[str], tokens: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    for raw in sorted(names):
        low = raw.lower()
        if any(tok in low for tok in tokens):
            hits.append(raw)
    return hits


def analyze_exported_functions(
    ghidra_dir: Path,
    capa_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Cross-analyze Ghidra assembly, decompiled C, called APIs, and CAPA for C2/crypto/malicious evidence."""
    funcs_path = ghidra_dir / "functions.json"
    disasm_path = ghidra_dir / "disassembly.txt"
    decompiled_dir = ghidra_dir / "decompiled"

    if not funcs_path.is_file():
        return {
            "schema_version": "1.0",
            "available": False,
            "reason": "functions.json not present in ghidra/ directory.",
            "analyzed_function_count": 0,
            "c2_candidate_functions": [],
            "config_encryption_candidate_functions": [],
            "persistence_or_evasion_candidate_functions": [],
            "functions": [],
        }

    try:
        funcs_doc = json.loads(funcs_path.read_text(encoding="utf-8-sig", errors="replace"))
    except ValueError as exc:
        return {
            "schema_version": "1.0",
            "available": False,
            "reason": f"Invalid JSON in functions.json: {exc}",
            "analyzed_function_count": 0,
            "c2_candidate_functions": [],
            "config_encryption_candidate_functions": [],
            "persistence_or_evasion_candidate_functions": [],
            "functions": [],
        }

    func_list = funcs_doc.get("functions", []) if isinstance(funcs_doc, dict) else []
    asm_blocks = parse_disassembly_blocks(disasm_path)
    asm_by_addr = {blk["norm_entry"]: blk for blk in asm_blocks if blk.get("norm_entry")}
    asm_by_name = {blk["name"].lower(): blk for blk in asm_blocks if blk.get("name")}
    decomp_map = _map_decompiled_files(decompiled_dir, func_list)

    # Index optional CAPA matches by function virtual address when available
    capa_by_addr: dict[str, list[str]] = {}
    if isinstance(capa_doc, dict) and isinstance(capa_doc.get("rules"), dict):
        for rname, rbody in capa_doc["rules"].items():
            if not isinstance(rbody, dict):
                continue
            for m_entry in rbody.get("matches") or []:
                if isinstance(m_entry, (list, tuple)) and len(m_entry) >= 1 and isinstance(m_entry[0], dict):
                    val = m_entry[0].get("value")
                    if isinstance(val, int):
                        capa_by_addr.setdefault(format(val, "x"), []).append(str(rname))

    analyzed: list[dict[str, Any]] = []
    c2_candidates: list[dict[str, Any]] = []
    crypto_candidates: list[dict[str, Any]] = []
    persist_candidates: list[dict[str, Any]] = []

    for fn in func_list:
        if not isinstance(fn, dict) or fn.get("is_external") or fn.get("is_thunk"):
            continue
        fname = str(fn.get("name") or "")
        entry = str(fn.get("entry") or "")
        norm_entry = _normalize_hex_addr(entry)
        size = int(fn.get("size") or 0)

        asm_blk = asm_by_addr.get(norm_entry) or asm_by_name.get(fname.lower())
        c_path = decomp_map.get(f"addr:{norm_entry}") or decomp_map.get(f"name:{fname.lower()}")
        if c_path is None:
            safe_prefix = re.sub(r"[^A-Za-z0-9_.-]", "_", fname).lower()
            for k, p in decomp_map.items():
                if k.startswith(f"stem:{safe_prefix}_"):
                    c_path = p
                    break

        c_text = ""
        if c_path and c_path.is_file():
            c_text = c_path.read_text(encoding="utf-8-sig", errors="replace")[:16000]

        called_raw = {str(x) for x in (fn.get("called_functions") or []) if x}
        if asm_blk:
            for tgt in asm_blk.get("call_targets", []):
                called_raw.add(str(tgt))
        if c_text:
            for m in _C_CALL_NAME_RE.finditer(c_text):
                cand = m.group(1)
                if cand not in {"if", "while", "for", "switch", "return", "sizeof"}:
                    called_raw.add(cand)

        c2_apis = _match_tokens(called_raw, _C2_API_TOKENS)
        crypto_apis = _match_tokens(called_raw, _CRYPTO_API_TOKENS)
        cfg_res_apis = _match_tokens(called_raw, _CONFIG_RES_TOKENS)
        persist_apis = _match_tokens(called_raw, _PERSIST_EVASION_TOKENS)
        exec_apis = _match_tokens(called_raw, _EXEC_TOKENS)

        c_strings = _C_STR_LITERAL_RE.findall(c_text) if c_text else []
        interesting_c_strings = [
            s for s in c_strings
            if any(
                tok in s.lower()
                for tok in ("http", "mozilla", "user-agent", "config", ".tmp", "run", "cmd", "powershell", ".exe", "get ", "post ", "://")
            )
        ]

        asm_bit_ops = list(asm_blk.get("bitwise_crypto_ops", [])) if asm_blk else []
        has_c_xor_loop = bool(c_text and ("^" in c_text) and ("while" in c_text or "for" in c_text or "do {" in c_text))
        has_rc4_loop_c = bool(
            c_text
            and ("^" in c_text)
            and any(tok in c_text.lower() for tok in ("& 0xff", "% 0x100", "% 256", "256", "0x100"))
        )
        capa_hits = capa_by_addr.get(norm_entry, [])

        is_crt_stub = any(fname.lower().startswith(p) for p in _CRT_SKIP_PREFIXES) and not (
            c2_apis or crypto_apis or persist_apis or exec_apis or interesting_c_strings
        )

        # Evaluate purpose axes strictly from observed code evidence
        purpose_tags: list[str] = []
        evidence: list[str] = []

        # Axis 1: C2 communication
        if c2_apis and (interesting_c_strings or exec_apis or len(c2_apis) >= 2):
            c2_status = "confirmed_c2_indicator_pattern"
            purpose_tags.append("c2_communication")
            evidence.append(f"Called C2/network APIs in ASM/C: {', '.join(c2_apis[:8])}.")
            if interesting_c_strings:
                evidence.append(f"C/string constants linked to HTTP/C2: {', '.join(interesting_c_strings[:4])}.")
            if exec_apis:
                evidence.append(f"Process launch APIs co-located for potential command dispatch: {', '.join(exec_apis[:4])}.")
        elif c2_apis:
            c2_status = "possible_network_or_c2_helper"
            purpose_tags.append("c2_communication")
            evidence.append(f"Invokes network APIs ({', '.join(c2_apis[:6])}) without inline URL/C2 strings in this block.")
        else:
            c2_status = "not_observed"

        # Axis 2: Config or payload encryption
        if crypto_apis and (cfg_res_apis or interesting_c_strings or has_c_xor_loop or asm_bit_ops):
            crypto_status = "confirmed_crypto_or_config_decryption"
            purpose_tags.append("config_or_payload_encryption")
            evidence.append(f"Crypto/hash APIs observed: {', '.join(crypto_apis[:8])}.")
            if cfg_res_apis:
                evidence.append(f"Resource/config file APIs co-located: {', '.join(cfg_res_apis[:5])}.")
            if interesting_c_strings:
                evidence.append(f"Config-related string references: {', '.join(interesting_c_strings[:4])}.")
        elif has_rc4_loop_c or (has_c_xor_loop and len(asm_bit_ops) >= 2):
            crypto_status = "confirmed_inline_cipher_or_xor_loop"
            purpose_tags.append("config_or_payload_encryption")
            evidence.append(
                f"Decompiled C contains bitwise XOR loop corroborated by {len(asm_bit_ops)} non-zeroing ASM bitwise ops ({', '.join(asm_bit_ops[:4])})."
            )
        elif crypto_apis or (has_c_xor_loop and len(asm_bit_ops) >= 1) or len(asm_bit_ops) >= 4:
            crypto_status = "possible_crypto_or_obfuscation"
            purpose_tags.append("config_or_payload_encryption")
            if crypto_apis:
                evidence.append(f"Invokes crypto API(s): {', '.join(crypto_apis[:6])}.")
            if asm_bit_ops:
                evidence.append(f"Non-zeroing ASM bitwise instructions ({len(asm_bit_ops)}): {', '.join(asm_bit_ops[:5])}.")
        else:
            crypto_status = "not_observed"

        # Axis 3: Persistence / Evasion / Execution
        if persist_apis or exec_apis:
            persist_status = "observed_persistence_or_execution_apis"
            if persist_apis:
                purpose_tags.append("persistence_or_evasion")
                evidence.append(f"Persistence/evasion APIs: {', '.join(persist_apis[:6])}.")
            if exec_apis and "c2_communication" not in purpose_tags:
                purpose_tags.append("process_execution")
                evidence.append(f"Execution APIs: {', '.join(exec_apis[:4])}.")
        else:
            persist_status = "not_observed"

        if capa_hits:
            evidence.append(f"CAPA matched capability rule(s) at {entry}: {', '.join(capa_hits[:4])}.")

        # Overall malicious-logic verdict for this function
        if is_crt_stub:
            verdict = "benign_or_crt_helper"
            confidence = "low"
        elif c2_status.startswith("confirmed") or crypto_status.startswith("confirmed"):
            verdict = "confirmed_indicator_pattern"
            confidence = "high" if (asm_blk and c_text) else "medium"
        elif purpose_tags:
            verdict = "suspicious_malicious_logic"
            confidence = "medium" if (len(purpose_tags) >= 2 or (asm_blk and c_text)) else "low"
        else:
            verdict = "supporting_utility"
            confidence = "low"

        # Only include functions with notable analysis or ASM/C coverage (bounded cleanly)
        is_notable = bool(purpose_tags or capa_hits or asm_blk or c_text)
        if not is_notable:
            continue

        entry_record = {
            "name": fname,
            "entry": entry,
            "size": size,
            "cross_review": {
                "has_disassembly": asm_blk is not None,
                "assembly_instruction_count": len(asm_blk["lines"]) if asm_blk else 0,
                "has_decompiled_c": bool(c_text),
                "decompiled_file": c_path.name if c_path else None,
                "called_functions_count": len(called_raw),
                "non_zeroing_bitwise_asm_ops": len(asm_bit_ops),
                "c_xor_loop_detected": has_c_xor_loop,
            },
            "c2_communication": c2_status,
            "config_or_payload_encryption": crypto_status,
            "persistence_or_evasion": persist_status,
            "purpose_tags": purpose_tags,
            "malicious_logic_verdict": verdict,
            "confidence": confidence,
            "evidence": evidence,
            "called_apis": sorted(c2_apis + crypto_apis + cfg_res_apis + persist_apis + exec_apis),
            "referenced_strings": interesting_c_strings[:15],
            "capa_matches": capa_hits[:10],
        }
        analyzed.append(entry_record)
        if "c2_communication" in purpose_tags:
            c2_candidates.append(
                {
                    "name": fname,
                    "entry": entry,
                    "status": c2_status,
                    "confidence": confidence,
                    "evidence": evidence[:5],
                }
            )
        if "config_or_payload_encryption" in purpose_tags:
            crypto_candidates.append(
                {
                    "name": fname,
                    "entry": entry,
                    "status": crypto_status,
                    "confidence": confidence,
                    "evidence": evidence[:5],
                }
            )
        if "persistence_or_evasion" in purpose_tags:
            persist_candidates.append(
                {
                    "name": fname,
                    "entry": entry,
                    "status": persist_status,
                    "confidence": confidence,
                    "evidence": evidence[:5],
                }
            )

    # Rank suspicious/confirmed functions first for downstream consumers
    verdict_rank = {"confirmed_indicator_pattern": 3, "suspicious_malicious_logic": 2, "supporting_utility": 1, "benign_or_crt_helper": 0}
    analyzed.sort(key=lambda r: (verdict_rank.get(r["malicious_logic_verdict"], 0), len(r["evidence"]), r["size"]), reverse=True)

    return {
        "schema_version": "1.0",
        "available": True,
        "analyzed_function_count": len(analyzed),
        "malicious_logic_candidate_count": sum(
            1 for r in analyzed if r["malicious_logic_verdict"] in ("confirmed_indicator_pattern", "suspicious_malicious_logic")
        ),
        "c2_candidate_functions": c2_candidates[:25],
        "config_encryption_candidate_functions": crypto_candidates[:25],
        "persistence_or_evasion_candidate_functions": persist_candidates[:25],
        "functions": analyzed[:150],
        "limitation": (
            "Static Ghidra assembly/C attribution highlights functions containing C2, crypto/config, and persistence "
            "evidence patterns; obfuscated API resolution or indirect calls may require manual reverse engineering."
        ),
    }


class GhidraAnalyzer:
    """Runs NSA Ghidra Headless Analyzer and exports structured artifacts."""

    def __init__(self, config: dict[str, Any], base_dir: Path, logger: logging.Logger) -> None:
        self.config = config
        self.base_dir = base_dir
        self.logger = logger
        self.tools_cfg = config.get("tools", {})

    def run(self, sample_path: Path, workspace_dir: Path, evidence_dir: Path) -> CollectorResult:
        """Analyze sample using Ghidra Headless into evidence/ghidra/."""
        res = CollectorResult(name="ghidra")
        ghidra_dir = evidence_dir / "ghidra"
        decompiled_dir = ghidra_dir / "decompiled"
        ghidra_dir.mkdir(parents=True, exist_ok=True)
        decompiled_dir.mkdir(parents=True, exist_ok=True)

        headless_bin = resolve_tool_path(
            self.tools_cfg.get("ghidra_headless"),
            self.base_dir,
            ["analyzeHeadless.bat", "analyzeHeadless"],
        )
        ghidra_mcp_dir = resolve_path(self.tools_cfg.get("ghidra_mcp_dir"), self.base_dir)
        mcp_status = inspect_ghidra_mcp_status(ghidra_mcp_dir=ghidra_mcp_dir, headless_bin=headless_bin)
        res.summary["ghidra_mcp"] = mcp_status

        if mcp_status["repo_cloned"]:
            res.tool_versions["ghidra_mcp"] = (
                "repo cloned (plugin_installed=%s, deps=%s, runtime_verified=False)"
                % (
                    mcp_status["plugin_installed_in_ghidra_extensions"],
                    mcp_status["bridge_python_deps_available"],
                )
            )
            if not mcp_status["plugin_installed_in_ghidra_extensions"]:
                res.limitations.append(
                    "GhidraMCP repository is cloned, but Ghidra GUI plugin extension was not detected and runtime was not verified."
                )
        else:
            res.tool_versions["ghidra_mcp"] = "not cloned"
            res.limitations.append(
                "GhidraMCP not cloned; headless analysis runs independently offline."
            )

        hashes_path = evidence_dir / "static" / "hashes.json"
        if hashes_path.is_file():
            try:
                hdoc = json.loads(hashes_path.read_text(encoding="utf-8-sig"))
                ident = hdoc.get("file_identification", {}) if isinstance(hdoc, dict) else {}
                fmt_family = str(ident.get("format_family") or "")
                detected_type = str(ident.get("detected_type") or hdoc.get("file_type") or fmt_family)
                if fmt_family in NON_BINARY_FORMAT_FAMILIES:
                    msg = f"Ghidra Headless binary disassembly is not applicable for sample format '{detected_type}'."
                    (ghidra_dir / "analysis.log").write_text(msg + "\n", encoding="utf-8")
                    res.artifacts.append("ghidra/analysis.log")
                    res.limitations.append(msg)
                    res.summary["export_assessment"] = "unsupported_sample_format"
                    res.summary["unsupported_format_family"] = fmt_family
                    return res.finish(STATUS_SKIPPED)
            except (OSError, ValueError):
                pass

        if not headless_bin:
            res.summary["export_assessment"] = "unavailable_tool"
            res.limitations.append("Ghidra analyzeHeadless binary not found.")
            return res.finish(STATUS_UNAVAILABLE)

        script_dir = resolve_path(self.tools_cfg.get("ghidra_script_dir"), self.base_dir)
        post_script_name = str(self.tools_cfg.get("ghidra_export_script") or "GhidraExport.java").strip()
        if not script_dir or not (script_dir / post_script_name).is_file():
            res.summary["export_assessment"] = "unavailable_script"
            res.limitations.append(f"Ghidra export script scripts/{post_script_name} not found.")
            return res.finish(STATUS_UNAVAILABLE)

        res.tool_versions["ghidra_headless"] = str(headless_bin)
        res.tool_versions["ghidra_post_script"] = post_script_name
        project_dir = workspace_dir / "ghidra_project"
        project_dir.mkdir(parents=True, exist_ok=True)
        project_name = f"malbox_{workspace_dir.name}"
        raw_t = self.config.get("ghidra_timeout_seconds", 300)
        timeout = 300.0 if isinstance(raw_t, bool) or not isinstance(raw_t, (int, float)) else max(1.0, float(raw_t))

        cmd = [
            str(headless_bin),
            str(project_dir),
            project_name,
            "-import",
            str(sample_path),
            "-overwrite",
            "-scriptPath",
            str(script_dir),
            "-postScript",
            post_script_name,
            str(ghidra_dir),
            "-deleteProject",
        ]

        self.logger.info("[SANDBOX] Running Ghidra Headless analysis (timeout=%ds)...", int(timeout))
        cmd_res = run_subprocess_safe(cmd, timeout=timeout)

        log_content = (
            f"Command: {' '.join(cmd)}\n"
            f"Return code: {cmd_res['returncode']}\n"
            f"Timed out: {cmd_res['timed_out']}\n"
            f"Error: {cmd_res['error']}\n\n"
            f"=== STDOUT ===\n{cmd_res['stdout']}\n\n"
            f"=== STDERR ===\n{cmd_res['stderr']}\n"
        )
        (ghidra_dir / "analysis.log").write_text(log_content, encoding="utf-8", errors="replace")
        res.artifacts.append("ghidra/analysis.log")

        # Ensure temporary Ghidra project directory is cleaned from workspace.
        shutil.rmtree(project_dir, ignore_errors=True)

        functions_json = ghidra_dir / "functions.json"
        disassembly_txt = ghidra_dir / "disassembly.txt"
        parsed: dict[str, Any] = {}
        functions_valid = False

        if functions_json.is_file():
            res.artifacts.append("ghidra/functions.json")
            try:
                raw_obj = json.loads(functions_json.read_text(encoding="utf-8-sig"))
                if not isinstance(raw_obj, dict) or not isinstance(raw_obj.get("functions"), list):
                    raise ValueError("ghidra/functions.json missing object root or 'functions' list")
                parsed = raw_obj
                functions_valid = True
            except ValueError as exc:
                res.errors.append(f"Invalid JSON in ghidra/functions.json: {exc}")
                res.summary["export_assessment"] = "failed_export"
                return res.finish(STATUS_FAILED)

        if disassembly_txt.is_file():
            res.artifacts.append("ghidra/disassembly.txt")

        decompiled_files = sorted(decompiled_dir.glob("*.c"))
        for c_file in decompiled_files[:40]:
            res.artifacts.append(f"ghidra/decompiled/{c_file.name}")

        combined_log_text = f"{cmd_res['stdout']}\n{cmd_res['stderr']}"
        log_script_failure = bool(_LOG_FAILURE_RE.search(combined_log_text))

        if functions_valid:
            func_list = parsed.get("functions", [])
            total_func_count = _parse_nonneg_int(parsed.get("total_function_count", len(func_list)))
            exported_func_count = _parse_nonneg_int(parsed.get("exported_function_count", len(func_list)))
            non_ext_count = _parse_nonneg_int(
                parsed.get(
                    "non_external_function_count",
                    sum(1 for f in func_list if isinstance(f, dict) and not f.get("is_external")),
                )
            )
            decomp_candidates_raw = parsed.get("decompilable_candidate_count")
            if decomp_candidates_raw is None:
                decomp_candidates_raw = sum(
                    1 for f in func_list if isinstance(f, dict) and not f.get("is_external") and not f.get("is_thunk")
                )
            decomp_candidates = _parse_nonneg_int(decomp_candidates_raw)
            decomp_failed = _parse_nonneg_int(parsed.get("decompile_failed_count", 0))
            declared_decomp_count = (
                _parse_nonneg_int(parsed["decompiled_function_count"])
                if "decompiled_function_count" in parsed
                else None
            )
            declared_disasm_count = (
                _parse_nonneg_int(parsed["disassembled_function_count"])
                if "disassembled_function_count" in parsed
                else None
            )
            if (
                total_func_count is None
                or exported_func_count is None
                or non_ext_count is None
                or decomp_candidates is None
                or decomp_failed is None
                or ("decompiled_function_count" in parsed and declared_decomp_count is None)
                or ("disassembled_function_count" in parsed and declared_disasm_count is None)
            ):
                res.errors.append("Invalid or negative count metadata in ghidra/functions.json.")
                res.summary["export_assessment"] = "failed_export"
                return res.finish(STATUS_FAILED)

            decomp_ok = bool(parsed.get("decompiler_initialized", True))
            trunc_flags = {
                "functions_truncated": bool(parsed.get("functions_truncated", False)),
                "imports_truncated": bool(parsed.get("imports_truncated", False)),
                "exports_truncated": bool(parsed.get("exports_truncated", False)),
                "strings_truncated": bool(parsed.get("strings_truncated", False)),
                "disassembly_truncated": bool(parsed.get("disassembly_truncated", False)),
                "decompiled_truncated": bool(parsed.get("decompiled_truncated", False)),
            }
            truncated_categories = [k.replace("_truncated", "") for k, v in trunc_flags.items() if v]
            any_truncated = bool(truncated_categories)

            res.summary.update(
                {
                    "export_script": parsed.get("export_script", post_script_name),
                    "function_count": total_func_count,
                    "exported_function_count": exported_func_count,
                    "non_external_function_count": non_ext_count,
                    "decompilable_candidate_count": decomp_candidates,
                    "decompiled_function_count": len(decompiled_files),
                    "decompiler_initialized": decomp_ok,
                    "decompile_failed_count": decomp_failed,
                    "any_truncated": any_truncated,
                    "truncated_categories": truncated_categories,
                    **trunc_flags,
                    "import_count": parsed.get("total_import_count", len(parsed.get("imports", []))),
                    "export_count": parsed.get("total_export_count", len(parsed.get("exports", []))),
                    "string_count": parsed.get("total_string_count", len(parsed.get("strings", []))),
                    "disassembly_available": disassembly_txt.is_file(),
                    "export_caps": parsed.get(
                        "export_caps",
                        {
                            "max_functions_json": 10000,
                            "max_imports": 2000,
                            "max_exports": 500,
                            "max_strings": 3000,
                            "max_disassembled_functions": 80,
                            "max_instructions_per_function": 200,
                            "max_decompiled_functions": 40,
                        },
                    ),
                }
            )
        else:
            func_list = []
            total_func_count = 0
            exported_func_count = 0
            non_ext_count = 0
            decomp_candidates = 0
            decomp_ok = False
            decomp_failed = 0
            declared_decomp_count = None
            declared_disasm_count = None
            any_truncated = False
            truncated_categories = []

        if cmd_res["timed_out"]:
            res.errors.append(f"Ghidra Headless timed out after {int(timeout)}s.")
            res.summary["export_assessment"] = "partial_export" if functions_valid else "failed_export"
            return res.finish(STATUS_PARTIAL if functions_valid else STATUS_FAILED)

        if cmd_res["returncode"] != 0:
            res.errors.append(cmd_res["error"] or f"Ghidra exited with code {cmd_res['returncode']}.")
            res.summary["export_assessment"] = "partial_export" if functions_valid else "failed_export"
            return res.finish(STATUS_PARTIAL if functions_valid else STATUS_FAILED)

        if log_script_failure:
            res.errors.append("Ghidra Headless log recorded script compilation or runtime errors despite exit code 0.")
            res.summary["export_assessment"] = "partial_export" if functions_valid else "failed_export"
            return res.finish(STATUS_PARTIAL if functions_valid else STATUS_FAILED)

        if not functions_valid:
            if "unsupported" in combined_log_text.lower() or "no load spec" in combined_log_text.lower():
                res.limitations.append("Ghidra loader reported unsupported or unrecognized binary format.")
                res.summary["export_assessment"] = "unsupported_sample_format"
                return res.finish(STATUS_UNAVAILABLE)
            res.errors.append("Ghidra finished without producing functions.json.")
            res.summary["export_assessment"] = "failed_export"
            return res.finish(STATUS_FAILED)

        contradiction_msg, contradiction_status = _assess_ghidra_consistency(
            total_func_count=total_func_count,
            exported_func_count=exported_func_count,
            func_list_len=len(func_list),
            non_ext_count=non_ext_count,
            decomp_candidates=decomp_candidates,
            decomp_ok=decomp_ok,
            decomp_failed=decomp_failed,
            declared_decomp_count=declared_decomp_count,
            declared_disasm_count=declared_disasm_count,
            disassembly_txt=disassembly_txt,
            decompiled_file_count=len(decompiled_files),
        )
        if contradiction_msg:
            res.errors.append(contradiction_msg)
            res.summary["export_assessment"] = contradiction_status or "failed_export"
            return res.finish(STATUS_FAILED)

        # Perform evidence-backed assembly + C function cross-review for C2 & config encryption
        capa_doc: dict[str, Any] | None = None
        capa_path = evidence_dir / "static" / "capa.json"
        if capa_path.is_file():
            try:
                loaded_capa = json.loads(capa_path.read_text(encoding="utf-8-sig", errors="replace"))
                if isinstance(loaded_capa, dict):
                    capa_doc = loaded_capa
            except ValueError:
                capa_doc = None
        fn_analysis = analyze_exported_functions(ghidra_dir=ghidra_dir, capa_doc=capa_doc)
        write_json(ghidra_dir / "function_analysis.json", fn_analysis)
        res.artifacts.append("ghidra/function_analysis.json")
        res.summary["function_analysis_artifact"] = "ghidra/function_analysis.json"
        res.summary["malicious_logic_candidate_count"] = fn_analysis.get("malicious_logic_candidate_count", 0)
        res.summary["c2_candidate_functions"] = fn_analysis.get("c2_candidate_functions", [])
        res.summary["config_encryption_candidate_functions"] = fn_analysis.get(
            "config_encryption_candidate_functions", []
        )

        if non_ext_count > 0 and (
            not disassembly_txt.is_file()
            or disassembly_txt.stat().st_size == 0
            or (declared_disasm_count is not None and declared_disasm_count == 0)
        ):
            res.limitations.append("Ghidra produced functions.json without expected disassembly.txt output.")
            res.summary["export_assessment"] = "partial_export"
            return res.finish(STATUS_PARTIAL)

        if declared_decomp_count is not None and declared_decomp_count != len(decompiled_files):
            res.limitations.append(
                f"Contradictory Ghidra decompilation output: metadata declared {declared_decomp_count} decompiled function(s), but {len(decompiled_files)} .c artifact(s) exist on disk."
            )
            res.summary["export_assessment"] = "partial_export"
            return res.finish(STATUS_PARTIAL)

        if decomp_candidates > 0 and len(decompiled_files) == 0:
            if not decomp_ok:
                reason = "Ghidra decompiler failed to initialize for decompilable functions."
            elif decomp_failed > 0:
                reason = f"Ghidra decompiler failed on all {decomp_failed} attempted candidate(s); 0 C artifacts generated."
            else:
                reason = (
                    f"Ghidra metadata reported {decomp_candidates} eligible decompilable function(s) "
                    "and 0 recorded decompilation failures, yet no .c artifacts were generated."
                )
            res.limitations.append(reason)
            res.summary["export_assessment"] = "partial_export"
            return res.finish(STATUS_PARTIAL)

        if total_func_count == 0 or (decomp_candidates == 0 and len(decompiled_files) == 0):
            res.limitations.append(
                "Ghidra analysis completed with no non-thunk/non-external functions eligible for C decompilation (legitimately absent)."
            )
            res.summary["export_assessment"] = "complete_no_decompilable_functions"
            return res.finish(STATUS_COMPLETED)

        if any_truncated:
            res.limitations.append(
                f"Ghidra export output reached configured caps ({', '.join(truncated_categories)}); complete results truncated."
            )
            res.summary["export_assessment"] = "completed_truncated"
            return res.finish(STATUS_COMPLETED)

        res.summary["export_assessment"] = "completed_full"
        return res.finish(STATUS_COMPLETED)
