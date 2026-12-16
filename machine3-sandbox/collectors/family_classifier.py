"""Offline code, YARA, API, string, and CAPA-based malware family classifier.

Attribution strictly evaluates observed code, YARA rule metadata, DIE detections,
embedded string artifacts, and capability combinations. It never infers malware
family from submitted filenames alone.
"""

from __future__ import annotations

from typing import Any


def _extract_capa_rule_names(capa_doc: dict[str, Any] | None) -> list[str]:
    if not isinstance(capa_doc, dict):
        return []
    rules = capa_doc.get("rules")
    if not isinstance(rules, dict):
        return []
    return [str(k) for k in rules.keys() if k]


def _extract_imported_api_names(imports_doc: dict[str, Any] | None) -> set[str]:
    apis: set[str] = set()
    if not isinstance(imports_doc, dict):
        return apis
    for dll_entry in imports_doc.get("imported_dlls") or []:
        if not isinstance(dll_entry, dict):
            continue
        for fn in dll_entry.get("functions") or []:
            if isinstance(fn, dict) and fn.get("name"):
                apis.add(str(fn["name"]))
    return apis


def _extract_strings_set(strings_text: str | None, floss_doc: dict[str, Any] | None) -> list[str]:
    lines: list[str] = []
    if strings_text:
        lines.extend(s.strip() for s in strings_text.splitlines() if s.strip())
    elif isinstance(floss_doc, dict):
        for s in floss_doc.get("static_strings") or []:
            if isinstance(s, str) and s.strip():
                lines.append(s.strip())
        for key in ("decoded_strings", "stack_strings"):
            for item in floss_doc.get(key) or []:
                if isinstance(item, dict) and item.get("string"):
                    lines.append(str(item["string"]).strip())
                elif isinstance(item, str) and item.strip():
                    lines.append(item.strip())
    return lines


def classify_malware_family(
    *,
    yara_doc: dict[str, Any] | None = None,
    pe_doc: dict[str, Any] | None = None,
    imports_doc: dict[str, Any] | None = None,
    capa_doc: dict[str, Any] | None = None,
    floss_doc: dict[str, Any] | None = None,
    die_doc: dict[str, Any] | None = None,
    ghidra_analysis_doc: dict[str, Any] | None = None,
    strings_text: str | None = None,
    dns_doc: dict[str, Any] | None = None,
    fs_doc: dict[str, Any] | None = None,
    reg_doc: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Identify malware family and behavioral archetype strictly from code & telemetry signals."""
    candidates: list[dict[str, Any]] = []
    apis = _extract_imported_api_names(imports_doc)
    apis_lower = {a.lower() for a in apis}
    capa_rules = _extract_capa_rule_names(capa_doc)
    capa_lower = " | ".join(capa_rules).lower()
    raw_strings = _extract_strings_set(strings_text, floss_doc)
    strings_blob_lower = "\n".join(raw_strings[:5000]).lower()

    # 1. Explicit YARA family metadata matches (highest specificity)
    if isinstance(yara_doc, dict):
        for match in yara_doc.get("matches") or []:
            if not isinstance(match, dict):
                continue
            meta = match.get("meta") if isinstance(match.get("meta"), dict) else {}
            fam = str(meta.get("family") or "").strip()
            cat = str(meta.get("category") or "Malware Signature").strip()
            if not fam:
                rule_name = str(match.get("rule") or "")
                if rule_name.startswith("MalBox_Family_"):
                    fam = rule_name.replace("MalBox_Family_", "").split("_")[0]
            if fam and fam.lower() != "upx":
                candidates.append(
                    {
                        "family": fam,
                        "category": cat,
                        "match_type": "yara_family_rule",
                        "confidence": "high",
                        "score": 90,
                        "sources": ["yara"],
                        "matched_evidence": [
                            f"YARA rule '{match.get('rule')}' matched binary content (meta.family={fam})."
                        ],
                    }
                )

    # 2. Code / API / String signature verification for documented families (never relies on filename!)
    brb_evidence: list[str] = []
    brb_score = 0
    if "brbconfig.tmp" in strings_blob_lower:
        brb_evidence.append("Embedded config staging string 'brbconfig.tmp' found in binary strings.")
        brb_score += 45
    if "\nconfig\n" in f"\n{strings_blob_lower}\n":
        brb_evidence.append("Resource/section identifier 'CONFIG' present in binary strings.")
        brb_score += 15
    if "mozilla/4.0 (compatible; msie 8.0; windows nt 6.1; trident/4.0)" in strings_blob_lower:
        brb_evidence.append("Hardcoded legacy HTTP User-Agent string present in binary.")
        brb_score += 15
    has_wincrypt = any(k in apis_lower for k in ("cryptderivekey", "cryptdecrypt", "cryptacquirecontextw", "cryptacquirecontexta"))
    has_wininet = any(k in apis_lower for k in ("httpsendrequesta", "httpsendrequestw", "internetopena", "internetopenw"))
    if has_wincrypt and has_wininet:
        brb_evidence.append("Imports combine WinCrypt (CryptDeriveKey/CryptDecrypt) and WinINet HTTP C2 APIs.")
        brb_score += 20
    # Dynamic behavioral corroboration from observed artifacts (still independent of filename)
    if isinstance(dns_doc, dict):
        for q in dns_doc.get("queries") or []:
            if "brb." in str(q.get("query_name") or "").lower():
                brb_evidence.append(f"Observed dynamic DNS query '{q.get('query_name')}' matching config bot pattern.")
                brb_score += 10
                break
    if isinstance(fs_doc, dict):
        for ch in fs_doc.get("changes") or []:
            if "brbconfig.tmp" in str(ch.get("path") or "").lower():
                brb_evidence.append(f"Observed dropped temp config artifact '{ch.get('path')}'.")
                brb_score += 15
                break
    if isinstance(reg_doc, dict):
        for ind in reg_doc.get("persistence_indicators") or []:
            if "brbbot" in str(ind.get("target_object") or "").lower():
                brb_evidence.append(f"Observed registry Run persistence key '{ind.get('target_object')}'.")
                brb_score += 10
                break

    if brb_score >= 60:
        existing = next((c for c in candidates if c["family"].lower() == "brbbot"), None)
        if existing:
            existing["score"] = min(100, max(existing["score"], brb_score))
            existing["sources"] = sorted(set(existing["sources"] + ["static_code_api", "strings"]))
            existing["matched_evidence"].extend(brb_evidence)
            existing["match_type"] = "corroborated_static_and_dynamic" if isinstance(dns_doc, dict) else existing["match_type"]
        else:
            candidates.append(
                {
                    "family": "Brbbot",
                    "category": "Backdoor / HTTP Bot",
                    "match_type": "code_and_api_signature",
                    "confidence": "high" if brb_score >= 75 else "medium",
                    "score": min(100, brb_score),
                    "sources": ["static_code_api", "strings", "dynamic_corroboration"] if isinstance(dns_doc, dict) else ["static_code_api", "strings"],
                    "matched_evidence": brb_evidence,
                }
            )

    # XMRig Miner code/string profile
    xmrig_hits = [s for s in ("xmrig", "randomx", "mining.submit", "stratum+tcp://", "donate-level") if s in strings_blob_lower]
    if len(xmrig_hits) >= 3:
        candidates.append(
            {
                "family": "XMRig",
                "category": "Cryptominer",
                "match_type": "code_and_string_signature",
                "confidence": "medium",
                "score": 70,
                "sources": ["strings"],
                "matched_evidence": [f"Miner protocol/strings present: {', '.join(xmrig_hits)}"],
            }
        )

    # Mimikatz code/string profile
    mimi_hits = [s for s in ("gentilkiwi", "sekurlsa::", "lsadump::", "kerberos::") if s in strings_blob_lower]
    if len(mimi_hits) >= 2:
        candidates.append(
            {
                "family": "Mimikatz",
                "category": "Credential Access",
                "match_type": "code_and_string_signature",
                "confidence": "high",
                "score": 85,
                "sources": ["strings"],
                "matched_evidence": [f"Mimikatz module strings present: {', '.join(mimi_hits)}"],
            }
        )

    # 3. High-level behavioral/capability archetype tags (honest fallback when no named family matches)
    behavior_profile: list[str] = []
    archetype_evidence: list[str] = []

    has_crypto_signal = has_wincrypt or any(k in capa_lower for k in ("rc4", "encrypt", "decrypt", "crypt", "aes", "xor"))
    if has_crypto_signal:
        behavior_profile.append("cryptographic_routines_or_config_encryption")
        archetype_evidence.append("CAPA/WinAPI indicates symmetric crypto or hashing routines.")

    has_http_c2 = has_wininet or any(k in apis_lower for k in ("winhttpopen", "winhttpsendrequest", "urldownloadtofilea", "urldownloadtofilew")) or "http client" in capa_lower
    has_socket_c2 = any(k in apis_lower for k in ("wsastartup", "connect", "send", "recv", "wsaconnect")) or "socket" in capa_lower
    if has_http_c2:
        behavior_profile.append("http_c2_communication_capability")
        archetype_evidence.append("Imports/CAPA include WinINet/WinHTTP HTTP request capabilities.")
    elif has_socket_c2:
        behavior_profile.append("raw_socket_communication_capability")
        archetype_evidence.append("Imports/CAPA include Winsock TCP/UDP socket capabilities.")

    has_injection = any(k in apis_lower for k in ("virtualallocex", "writeprocessmemory", "createremotethread", "ntcreatethreadex", "queueuserapc"))
    if has_injection:
        behavior_profile.append("process_injection_capability")
        archetype_evidence.append("Imports include cross-process memory/thread injection APIs.")

    has_reg_persistence = any(k in apis_lower for k in ("regsetvalueexa", "regsetvalueexw", "createservicea", "createservicew")) or "registry" in capa_lower
    if has_reg_persistence:
        behavior_profile.append("persistence_registry_or_service_capability")
        archetype_evidence.append("Imports/CAPA include registry or Windows service persistence APIs.")

    if isinstance(ghidra_analysis_doc, dict):
        if ghidra_analysis_doc.get("c2_candidate_functions"):
            behavior_profile.append("ghidra_c2_function_candidates")
        if ghidra_analysis_doc.get("config_encryption_candidate_functions"):
            behavior_profile.append("ghidra_config_encryption_candidates")

    # Add DIE compiler/packer note as context, never as family unless matched above
    die_hits: list[str] = []
    if isinstance(die_doc, dict):
        for det in die_doc.get("detections") or []:
            if isinstance(det, dict) and det.get("name"):
                die_hits.append(f"{det.get('type') or 'Tool'}: {det.get('name')}")

    candidates.sort(key=lambda c: c.get("score", 0), reverse=True)
    primary = candidates[0] if candidates else None

    if primary:
        detected_family = primary["family"]
        family_category = primary["category"]
        confidence = primary["confidence"]
        source = primary["match_type"]
    elif has_crypto_signal and (has_http_c2 or has_socket_c2):
        detected_family = None
        family_category = "Generic Encrypted-Config C2 Bot / Backdoor (Archetype)"
        confidence = "low"
        source = "behavioral_archetype"
    elif has_injection:
        detected_family = None
        family_category = "Generic Injector / Loader (Archetype)"
        confidence = "low"
        source = "behavioral_archetype"
    elif has_http_c2 or has_socket_c2:
        detected_family = None
        family_category = "Generic Network Client / Implant (Archetype)"
        confidence = "low"
        source = "behavioral_archetype"
    else:
        detected_family = None
        family_category = "Unclassified (No offline family signature matched)"
        confidence = "none"
        source = "unmatched"

    return {
        "schema_version": "1.0",
        "detected_family": detected_family,
        "family_category": family_category,
        "confidence": confidence,
        "source": source,
        "filename_used_for_attribution": False,
        "candidates": candidates,
        "behavior_profile": sorted(set(behavior_profile)),
        "archetype_evidence": archetype_evidence,
        "die_context": die_hits[:10],
        "limitation": (
            "Family attribution relies strictly on offline MalBox YARA rules, imported APIs, CAPA capabilities, "
            "embedded strings, and observed behavior. Submitted filenames are never used for attribution. "
            "No cloud AV databases are queried."
        ),
    }
