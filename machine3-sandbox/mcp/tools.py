"""Evidence-scoped read-only query functions backing the MalBox MCP server."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

SANDBOX_ROOT = Path(__file__).resolve().parent.parent
if str(SANDBOX_ROOT) not in sys.path:
    sys.path.append(str(SANDBOX_ROOT))

from collectors.ghidra_analysis import (  # noqa: E402
    _map_decompiled_files,
    _normalize_hex_addr,
    analyze_exported_functions,
    parse_disassembly_blocks,
)


def _load_config(config_path: Path) -> dict[str, Any]:
    if not config_path.is_file():
        return {"evidence_dir": "./evidence", "workspace_dir": "./workspace"}
    with config_path.open("r", encoding="utf-8-sig") as fh:
        return json.load(fh)


def _resolve_dir(raw_path: str, base_dir: Path) -> Path:
    candidate = Path(raw_path)
    return candidate if candidate.is_absolute() else (base_dir / candidate).resolve()


class EvidenceStore:
    """Safely resolves and queries job evidence strictly within configured evidence_dir."""

    def __init__(self, sandbox_dir: Path, config_path: Path | None = None) -> None:
        self.sandbox_dir = sandbox_dir.resolve()
        self.config_path = config_path or (self.sandbox_dir / "config.json")
        self.config = _load_config(self.config_path)
        self.evidence_root = _resolve_dir(str(self.config.get("evidence_dir", "./evidence")), self.sandbox_dir)
        self.workspace_root = _resolve_dir(str(self.config.get("workspace_dir", "./workspace")), self.sandbox_dir)

    def _job_dir(self, job_id: str) -> Path:
        if not job_id or "/" in job_id or "\\" in job_id or ".." in job_id:
            raise ValueError(f"Invalid job_id: {job_id!r}")
        target = (self.evidence_root / job_id).resolve()
        if self.evidence_root not in target.parents:
            raise ValueError(f"Job directory outside evidence root: {job_id!r}")
        if not target.is_dir():
            raise FileNotFoundError(f"Evidence directory not found for job_id: {job_id}")
        return target

    @staticmethod
    def _read_json(path: Path) -> Any:
        if not path.is_file():
            return {"available": False, "missing_file": path.name}
        try:
            return json.loads(path.read_text(encoding="utf-8-sig", errors="replace"))
        except ValueError as exc:
            return {"available": False, "error": f"Invalid JSON in {path.name}: {exc}"}

    @staticmethod
    def _bounded(items: list[Any], limit: int) -> list[Any]:
        safe_limit = max(1, min(int(limit), 1000))
        return items[:safe_limit]

    def get_analysis_status(self, job_id: str | None = None) -> dict[str, Any]:
        dirty_marker = self.workspace_root / ".dirty_state"
        sandbox_state = "RESTORE_REQUIRED" if dirty_marker.exists() else "READY"
        result: dict[str, Any] = {
            "sandbox_state_on_disk": sandbox_state,
            "dirty_marker_present": dirty_marker.exists(),
        }
        if job_id:
            job_dir = self._job_dir(job_id)
            manifest = self._read_json(job_dir / "manifest.json")
            result["job_id"] = job_id
            result["final_status"] = manifest.get("final_status")
            result["collector_status"] = manifest.get("collector_status", {})
        return result

    def get_sample_metadata(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        return {
            "job_id": job_id,
            "manifest": self._read_json(job_dir / "manifest.json"),
            "hashes": self._read_json(job_dir / "static" / "hashes.json"),
            "pe_info": self._read_json(job_dir / "static" / "pe_info.json"),
        }

    def get_static_analysis(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        static_dir = job_dir / "static"
        strings_path = static_dir / "strings.txt"
        strings_preview: list[str] = []
        if strings_path.is_file():
            strings_preview = strings_path.read_text(encoding="utf-8-sig", errors="replace").splitlines()[:150]
        return {
            "job_id": job_id,
            "hashes": self._read_json(static_dir / "hashes.json"),
            "pe_info": self._read_json(static_dir / "pe_info.json"),
            "imports": self._read_json(static_dir / "imports.json"),
            "exports": self._read_json(static_dir / "exports.json"),
            "floss": self._read_json(static_dir / "floss.json"),
            "capa": self._read_json(static_dir / "capa.json"),
            "yara": self._read_json(static_dir / "yara.json"),
            "die": self._read_json(static_dir / "die.json"),
            "family": self._read_json(static_dir / "family.json"),
            "strings_preview": strings_preview,
        }

    def get_process_tree(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        return self._read_json(job_dir / "dynamic" / "process" / "process_tree.json")

    def get_process_events(self, job_id: str, limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "process" / "process_events.json")
        if "events" in doc and isinstance(doc["events"], list):
            doc["events"] = self._bounded(doc["events"], limit)
        return doc

    def get_network_connections(self, job_id: str, limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "network" / "connections.json")
        if "connections" in doc and isinstance(doc["connections"], list):
            doc["connections"] = self._bounded(doc["connections"], limit)
        return doc

    def get_dns_queries(self, job_id: str, limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "network" / "dns.json")
        if "queries" in doc and isinstance(doc["queries"], list):
            doc["queries"] = self._bounded(doc["queries"], limit)
        return doc

    def get_memory_summary(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        mem_dir = job_dir / "dynamic" / "memory"
        doc = self._read_json(mem_dir / "memory_usage.json")
        if "ram_usage_samples" in doc and isinstance(doc["ram_usage_samples"], list):
            doc["ram_usage_samples"] = doc["ram_usage_samples"][:50]
        return doc

    def get_filesystem_changes(self, job_id: str, limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "filesystem" / "changes.json")
        if "changes" in doc and isinstance(doc["changes"], list):
            doc["changes"] = self._bounded(doc["changes"], limit)
        return doc

    def get_registry_changes(self, job_id: str, limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "registry" / "changes.json")
        if "changes" in doc and isinstance(doc["changes"], list):
            doc["changes"] = self._bounded(doc["changes"], limit)
        return doc

    def get_windows_events(self, job_id: str, channel: str = "all", limit: int = 200) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "dynamic" / "eventlogs" / "events_summary.json")
        safe_limit = max(1, min(int(limit), 500))
        if channel and channel != "all":
            key = f"{channel.lower()}_events_preview"
            return {
                "job_id": job_id,
                "channel": channel,
                "events": (doc.get(key, []) or [])[:safe_limit],
                "channels_metadata": doc.get("channels", {}),
            }
        return doc

    @staticmethod
    def _extract_analysis_log_errors(analysis_log: Path) -> list[str]:
        if not analysis_log.is_file():
            return []
        errors: list[str] = []
        for line in analysis_log.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            low = line.lower()
            if any(tok in low for tok in ("error", "cannot find symbol", "script does not exist", "exception")):
                errors.append(line.strip()[:240])
            if len(errors) >= 12:
                break
        return errors

    def get_ghidra_results(
        self,
        job_id: str,
        function_name: str | None = None,
        include_decompiled: bool = False,
        include_disassembly: bool = False,
        include_analysis: bool = True,
    ) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        ghidra_dir = job_dir / "ghidra"
        funcs_doc = self._read_json(ghidra_dir / "functions.json")
        decompiled_dir = ghidra_dir / "decompiled"
        decompiled_files = (
            sorted(p.name for p in decompiled_dir.glob("*.c")) if decompiled_dir.is_dir() else []
        )

        all_functions = funcs_doc.get("functions", []) if isinstance(funcs_doc, dict) else []
        selected_functions = all_functions
        needle = (function_name or "").strip().lower()
        norm_needle = _normalize_hex_addr(needle) if needle else ""
        if needle:
            selected_functions = [
                f for f in all_functions
                if needle in str(f.get("name", "")).lower()
                or (norm_needle and norm_needle == _normalize_hex_addr(f.get("entry")))
            ]

        result: dict[str, Any] = {
            "job_id": job_id,
            "functions_available": isinstance(funcs_doc, dict) and isinstance(funcs_doc.get("functions"), list),
            "export_script": funcs_doc.get("export_script") if isinstance(funcs_doc, dict) else None,
            "program_name": funcs_doc.get("program_name") if isinstance(funcs_doc, dict) else None,
            "entry_points": funcs_doc.get("entry_points", []) if isinstance(funcs_doc, dict) else [],
            "function_count": (
                funcs_doc.get("total_function_count", len(funcs_doc.get("functions", [])))
                if isinstance(funcs_doc, dict)
                else 0
            ),
            "total_function_count": (
                funcs_doc.get("total_function_count", len(funcs_doc.get("functions", [])))
                if isinstance(funcs_doc, dict)
                else 0
            ),
            "functions_truncated": bool(funcs_doc.get("functions_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "total_import_count": funcs_doc.get("total_import_count") if isinstance(funcs_doc, dict) else None,
            "imports_truncated": bool(funcs_doc.get("imports_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "total_export_count": funcs_doc.get("total_export_count") if isinstance(funcs_doc, dict) else None,
            "exports_truncated": bool(funcs_doc.get("exports_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "total_string_count": funcs_doc.get("total_string_count") if isinstance(funcs_doc, dict) else None,
            "strings_truncated": bool(funcs_doc.get("strings_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "disassembled_function_count": funcs_doc.get("disassembled_function_count") if isinstance(funcs_doc, dict) else None,
            "disassembly_truncated": bool(funcs_doc.get("disassembly_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "disassembly_available": (ghidra_dir / "disassembly.txt").is_file(),
            "decompiled_function_count": funcs_doc.get("decompiled_function_count") if isinstance(funcs_doc, dict) else None,
            "decompiled_truncated": bool(funcs_doc.get("decompiled_truncated", False)) if isinstance(funcs_doc, dict) else False,
            "export_caps": funcs_doc.get("export_caps") if isinstance(funcs_doc, dict) else None,
            "functions": selected_functions[:100],
            "imports": (funcs_doc.get("imports", []) if isinstance(funcs_doc, dict) else [])[:150],
            "exports": (funcs_doc.get("exports", []) if isinstance(funcs_doc, dict) else [])[:150],
            "decompiled_files": decompiled_files[:100],
        }

        if not result["functions_available"]:
            result["analysis_log_errors"] = self._extract_analysis_log_errors(ghidra_dir / "analysis.log")

        if include_decompiled and decompiled_dir.is_dir():
            snippets: dict[str, str] = {}
            decomp_map = _map_decompiled_files(decompiled_dir, all_functions)
            matched_paths: list[Path] = []
            if needle:
                for fn in selected_functions[:10]:
                    ent_norm = _normalize_hex_addr(fn.get("entry"))
                    p = decomp_map.get(f"addr:{ent_norm}") or decomp_map.get(f"name:{str(fn.get('name') or '').lower()}")
                    if p and p not in matched_paths:
                        matched_paths.append(p)
                for fname in decompiled_files:
                    if needle in fname.lower() or (norm_needle and norm_needle in fname.lower()):
                        p = decompiled_dir / fname
                        if p not in matched_paths:
                            matched_paths.append(p)
            else:
                matched_paths = [decompiled_dir / fname for fname in decompiled_files[:10]]
            for p in matched_paths[:10]:
                snippets[p.name] = p.read_text(encoding="utf-8-sig", errors="replace")[:8000]
            result["decompiled_snippets"] = snippets

        if include_disassembly and (ghidra_dir / "disassembly.txt").is_file():
            asm_blocks = parse_disassembly_blocks(ghidra_dir / "disassembly.txt")
            asm_snippets: dict[str, str] = {}
            for blk in asm_blocks:
                blk_name = str(blk.get("name") or "")
                blk_entry = str(blk.get("entry") or "")
                if needle and needle not in blk_name.lower() and norm_needle != blk.get("norm_entry"):
                    continue
                asm_snippets[f"{blk_name}@{blk_entry}"] = "\n".join(blk.get("lines", []))[:10000]
                if len(asm_snippets) >= 10:
                    break
            result["disassembly_snippets"] = asm_snippets

        if include_analysis and result["functions_available"]:
            analysis_path = ghidra_dir / "function_analysis.json"
            if analysis_path.is_file():
                analysis_doc = self._read_json(analysis_path)
            else:
                capa_raw = self._read_json(job_dir / "static" / "capa.json")
                analysis_doc = analyze_exported_functions(
                    ghidra_dir=ghidra_dir,
                    capa_doc=capa_raw if isinstance(capa_raw, dict) else None,
                )
            if isinstance(analysis_doc, dict) and analysis_doc.get("available"):
                fn_records = analysis_doc.get("functions", [])
                if needle:
                    fn_records = [
                        r for r in fn_records
                        if needle in str(r.get("name", "")).lower()
                        or (norm_needle and norm_needle == _normalize_hex_addr(r.get("entry")))
                    ]
                result["function_analysis"] = {
                    "analyzed_function_count": analysis_doc.get("analyzed_function_count", 0),
                    "malicious_logic_candidate_count": analysis_doc.get("malicious_logic_candidate_count", 0),
                    "c2_candidate_functions": analysis_doc.get("c2_candidate_functions", []),
                    "config_encryption_candidate_functions": analysis_doc.get("config_encryption_candidate_functions", []),
                    "persistence_or_evasion_candidate_functions": analysis_doc.get("persistence_or_evasion_candidate_functions", []),
                    "matched_functions": fn_records[:25],
                }

        return result

    def inspect_ghidra_function(self, job_id: str, function_query: str) -> dict[str, Any]:
        """Inspect one function or address across Ghidra assembly, decompiled C, and malicious/C2 conclusions."""
        query = (function_query or "").strip()
        if not query:
            raise ValueError("function_query must be a non-empty function name or address.")
        res = self.get_ghidra_results(
            job_id=job_id,
            function_name=query,
            include_decompiled=True,
            include_disassembly=True,
            include_analysis=True,
        )
        return {
            "job_id": job_id,
            "query": query,
            "functions_available": res.get("functions_available", False),
            "analysis_log_errors": res.get("analysis_log_errors", []),
            "matched_function_metadata": res.get("functions", [])[:5],
            "disassembly_snippets": res.get("disassembly_snippets", {}),
            "decompiled_snippets": res.get("decompiled_snippets", {}),
            "function_analysis": res.get("function_analysis", {}),
        }

    def get_behavioral_graph(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        return self._read_json(job_dir / "behavioral_graph.json")

    def get_yara_matches(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        return self._read_json(job_dir / "static" / "yara.json")

    def get_analysis_timeline(self, job_id: str, limit: int = 300) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        doc = self._read_json(job_dir / "timeline.json")
        if "events" in doc and isinstance(doc["events"], list):
            doc["events"] = self._bounded(doc["events"], limit)
        return doc

    def list_evidence(self, job_id: str | None = None) -> dict[str, Any]:
        if not job_id:
            if not self.evidence_root.is_dir():
                return {"jobs": []}
            jobs = sorted(p.name for p in self.evidence_root.iterdir() if p.is_dir())
            return {"evidence_root": str(self.evidence_root), "jobs": jobs}

        job_dir = self._job_dir(job_id)
        files = sorted(
            p.relative_to(job_dir).as_posix() for p in job_dir.rglob("*") if p.is_file()
        )
        return {"job_id": job_id, "file_count": len(files), "files": files}

    def get_evidence_summary(self, job_id: str) -> dict[str, Any]:
        job_dir = self._job_dir(job_id)
        report_path = job_dir / "report.md"
        report_md = report_path.read_text(encoding="utf-8-sig", errors="replace") if report_path.is_file() else ""
        return {
            "job_id": job_id,
            "summary": self._read_json(job_dir / "summary.json"),
            "family": self._read_json(job_dir / "static" / "family.json"),
            "attack_mapping": self._read_json(job_dir / "attack_mapping.json"),
            "behavioral_graph": self._read_json(job_dir / "behavioral_graph.json"),
            "report_markdown": report_md,
        }
