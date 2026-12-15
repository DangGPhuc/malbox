"""Registry change monitor correlating Sysmon (EID 12, 13, 14) and Procmon."""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any

from collectors.common import (
    STATUS_COMPLETED,
    STATUS_PARTIAL,
    STATUS_SKIPPED,
    STATUS_UNAVAILABLE,
    CollectorResult,
    write_json,
)

PERSISTENCE_KEY_PATTERNS = (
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

# Benign OS / WinINet / Winsock subkeys frequently opened/read by any networked Windows binary
BENIGN_SERVICE_PARAMETER_SUBKEYS = (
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

BENIGN_OS_CONFIG_SUBKEYS = (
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

_READ_ONLY_ACCESS_RE = re.compile(
    r"Desired Access:\s*(?:Read|Query Value|Enumerate Sub Keys|Notify|Maximum Allowed)(?:\s*,|$)",
    re.IGNORECASE,
)
_WRITE_INDICATORS_RE = re.compile(
    r"(?:SetValue|CreateValue|DeleteValue|DeleteKey|REG_CREATED_NEW_KEY|All Access|Write|Set Value)",
    re.IGNORECASE,
)


def _safe_int(val: Any) -> int | None:
    try:
        return int(val)
    except (TypeError, ValueError):
        return None


def _is_benign_registry_noise(item: dict[str, Any]) -> str | None:
    """Return a concise noise category if the registry event is benign OS/WinINet/MalBox chatter."""
    target = str(item.get("target_object") or "")
    lower = target.lower()
    op = str(item.get("operation") or "").strip().lower()
    details = str(item.get("details") or "").strip()
    source = str(item.get("source") or "").strip().lower()

    is_explicit_write = op in {"setvalue", "regsetvalue", "deletevalue", "regdeletevalue", "deletekey", "regdeletekey"} or bool(
        details and ("reg_created_new_key" in details.lower() or (source == "sysmon_eid13" and details))
    )
    is_read_or_existing_open = (
        (source == "sysmon_eid12" and op == "createkey" and not details)
        or (
            "reg_opened_existing_key" in details.lower()
            and "reg_created_new_key" not in details.lower()
            and not is_explicit_write
        )
        or (
            bool(_READ_ONLY_ACCESS_RE.search(details))
            and not bool(_WRITE_INDICATORS_RE.search(details))
            and not is_explicit_write
        )
    )

    # Filter MalBox sandbox workspace housekeeping (e.g. PendingFileRenameOperations on workspace logs/dumps)
    if "pendingfilerenameoperations" in lower and ("malbox\\workspace" in details.lower() or "procmon" in details.lower()):
        return "malbox_workspace_housekeeping"

    # Winsock / WinINet initialization always probes Tcpip/Winsock2/Dnscache/NetBT parameters without persistence writes
    if any(sub in lower for sub in BENIGN_SERVICE_PARAMETER_SUBKEYS):
        # Preserve actual DNS / static service parameter writes if SetValue occurs cleanly with non-empty data
        if not is_explicit_write or op == "createkey":
            return "tcpip_winsock_parameters"

    # Generic Control\Session Manager read/open noise during WinINet/CRT init (preserve writes except malbox housekeeping)
    if "\\control\\session manager" in lower and not is_explicit_write and (is_read_or_existing_open or not details):
        return "benign_session_manager_read"

    # WinINet ZoneMap / IE zone policy reads triggered automatically by HttpSendRequest/InternetOpen
    if "\\internet settings\\zonemap" in lower and not is_explicit_write:
        return "zone_map_lookup"

    # Generic benign read-only OS config probes
    if any(sub in lower for sub in BENIGN_OS_CONFIG_SUBKEYS) and not is_explicit_write:
        return "benign_os_config_lookup"

    # Procmon RegCreateKey opening existing service keys read-only is not persistence modification
    if "\\currentcontrolset\\services" in lower and is_read_or_existing_open and "\\run" not in lower:
        return "read_only_service_lookup"

    return None


def _is_persistence_key(target_object: str) -> bool:
    """Return True if target_object matches persistence-relevant registry locations (excluding Tcpip stack noise)."""
    lower = (target_object or "").lower()
    if any(sub in lower for sub in BENIGN_SERVICE_PARAMETER_SUBKEYS):
        if "\\parameters\\servicedll" not in lower:
            return False
    return any(pattern in lower for pattern in PERSISTENCE_KEY_PATTERNS)


def _is_persistence_event(item: dict[str, Any]) -> bool:
    """Evaluate persistence relevance conservatively using both key path and write/create semantics."""
    if _is_benign_registry_noise(item) is not None:
        return False
    target = str(item.get("target_object") or "")
    if not _is_persistence_key(target):
        return False
    op = str(item.get("operation") or "").strip().lower()
    details = str(item.get("details") or "").strip().lower()
    source = str(item.get("source") or "").strip().lower()
    # Read-only RegCreateKey/RegOpenKey without creating a new key or setting ImagePath/Run value is not a persistence hit
    if (
        source != "sysmon_eid13"
        and op in {"regcreatekey", "regopenkey", "createkey", "openkey"}
        and not details
    ):
        return False
    if "reg_opened_existing_key" in details and op in {"regcreatekey", "regopenkey"} and "reg_created_new_key" not in details:
        return False
    if _READ_ONLY_ACCESS_RE.search(details) and not _WRITE_INDICATORS_RE.search(details):
        return False
    return True


def filter_registry_changes(
    raw_changes: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, int], list[dict[str, Any]]]:
    """Separate genuine registry activity & persistence hits from benign OS/WinINet configuration noise."""
    filtered_changes: list[dict[str, Any]] = []
    persistence_hits: list[dict[str, Any]] = []
    noise_summary: dict[str, int] = {}
    noise_samples: list[dict[str, Any]] = []

    for item in raw_changes:
        if not isinstance(item, dict):
            continue
        noise_reason = _is_benign_registry_noise(item)
        if noise_reason is not None:
            noise_summary[noise_reason] = noise_summary.get(noise_reason, 0) + 1
            if len(noise_samples) < 25:
                sample = dict(item)
                sample["noise_reason"] = noise_reason
                sample["is_persistence_related"] = False
                noise_samples.append(sample)
            continue

        cleaned = dict(item)
        is_pers = _is_persistence_event(cleaned)
        cleaned["is_persistence_related"] = is_pers
        filtered_changes.append(cleaned)
        if is_pers:
            persistence_hits.append(cleaned)

    return filtered_changes, persistence_hits, noise_summary, noise_samples


class RegistryMonitor:
    """Extracts registry creation, modification, deletion, and persistence indicators."""

    REG_PROCMON_OPS = {
        "RegCreateKey",
        "RegSetValue",
        "RegDeleteKey",
        "RegDeleteValue",
        "RegRenameKey",
    }

    def __init__(self, config: dict[str, Any], base_dir: Path, logger: logging.Logger) -> None:
        self.config = config
        self.base_dir = base_dir
        self.logger = logger
        self.result = CollectorResult(name="registry_monitor")

    def finalize(
        self,
        evidence_dir: Path,
        sysmon_events: list[dict[str, Any]],
        procmon_rows: list[dict[str, str]],
        tracked_pids: set[int],
        sysmon_available: bool = False,
        procmon_available: bool = False,
        skipped: bool = False,
        skip_reason: str = "",
    ) -> CollectorResult:
        """Correlate registry operations for tracked PIDs into dynamic/registry/changes.json."""
        reg_dir = evidence_dir / "dynamic" / "registry"
        reg_dir.mkdir(parents=True, exist_ok=True)

        if skipped:
            reason = skip_reason or "Dynamic sample execution did not run."
            write_json(
                reg_dir / "changes.json",
                {
                    "collected": False,
                    "not_collected_reason": reason,
                    "change_count": 0,
                    "persistence_indicator_count": 0,
                    "persistence_indicators": [],
                    "changes": [],
                },
            )
            self.result.artifacts.append("dynamic/registry/changes.json")
            self.result.limitations.append(reason)
            self.result.summary = {"collected": False}
            return self.result.finish(STATUS_SKIPPED)

        changes: list[dict[str, Any]] = []
        persistence_hits: list[dict[str, Any]] = []

        for ev in sysmon_events:
            eid = ev.get("event_id")
            if eid not in (12, 13, 14):
                continue
            data = ev.get("data", {})
            pid = _safe_int(data.get("ProcessId"))
            if pid not in tracked_pids:
                continue

            target = data.get("TargetObject", "")
            entry = {
                "timestamp": ev.get("time_created") or data.get("UtcTime") or "",
                "source": f"sysmon_eid{eid}",
                "operation": data.get("EventType") or f"registry_eid{eid}",
                "target_object": target,
                "details": data.get("Details") or data.get("NewName") or "",
                "pid": pid,
                "process": os.path.basename(data.get("Image", "")),
                "is_persistence_related": _is_persistence_key(target),
            }
            changes.append(entry)
            if entry["is_persistence_related"]:
                persistence_hits.append(entry)

        for row in procmon_rows:
            op = row.get("Operation", "")
            if op not in self.REG_PROCMON_OPS:
                continue
            target = row.get("Path", "")
            entry = {
                "timestamp": row.get("Time of Day", ""),
                "source": "procmon",
                "operation": op,
                "target_object": target,
                "details": row.get("Detail", ""),
                "pid": _safe_int(row.get("PID")),
                "process": row.get("Process Name", ""),
                "result": row.get("Result", ""),
                "is_persistence_related": _is_persistence_key(target),
            }
            changes.append(entry)
            if entry["is_persistence_related"]:
                persistence_hits.append(entry)

        changes.sort(key=lambda item: str(item.get("timestamp") or ""))
        raw_change_count = len(changes)
        filtered_changes, persistence_hits, noise_summary, noise_samples = filter_registry_changes(changes)
        noise_filtered_count = sum(noise_summary.values())
        write_json(
            reg_dir / "changes.json",
            {
                "collected": sysmon_available or procmon_available,
                "change_count": len(filtered_changes),
                "raw_change_count": raw_change_count,
                "noise_filtered_count": noise_filtered_count,
                "noise_filter_summary": noise_summary,
                "filtered_noise_samples": noise_samples,
                "persistence_indicator_count": len(persistence_hits),
                "persistence_indicators": persistence_hits[:500],
                "changes": filtered_changes[:5000],
            },
        )
        self.result.artifacts.append("dynamic/registry/changes.json")
        self.result.summary = {
            "collected": sysmon_available or procmon_available,
            "registry_event_count": len(changes),
            "persistence_indicator_count": len(persistence_hits),
            "sysmon_available": sysmon_available,
            "procmon_available": procmon_available,
        }

        if not sysmon_available and not procmon_available:
            self.result.limitations.append(
                "Neither Sysmon nor Procmon registry telemetry was available."
            )
            return self.result.finish(STATUS_UNAVAILABLE)
        if not sysmon_available or not procmon_available:
            if not sysmon_available:
                self.result.limitations.append("Sysmon registry events unavailable.")
            if not procmon_available:
                self.result.limitations.append("Procmon registry export unavailable.")
            return self.result.finish(STATUS_PARTIAL)
        return self.result.finish(STATUS_COMPLETED)
