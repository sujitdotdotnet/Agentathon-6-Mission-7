"""
Pure A2A v1.0 (Agent2Agent) JSON-RPC 2.0 client for SecAgents.

Uses only the Python standard library and ``httpx`` (no ``mcp`` dependency):
  - Discovers the remote Agent Card at ``/.well-known/agent-card.json``
  - Sends ``SendMessage`` tasks with ``ROLE_USER`` parts to the JSON-RPC v1.0 endpoint
  - Polls ``GetTask`` when a task is returned in a non-terminal state
  - Extracts Markdown and structured JSON artifacts and normalizes risk/finding metrics
"""

from __future__ import annotations

import json
import os
import re
import time
import uuid
from typing import Any

import httpx

DEFAULT_A2A_BASE_URL = "https://secagents-mcp.onrender.com"
AGENT_CARD_PATH = "/.well-known/agent-card.json"

SEVERITY_RANK = {"NONE": 0, "INFO": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

TERMINAL_TASK_STATES = {
    "TASK_STATE_COMPLETED",
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_CANCELLED",
    "TASK_STATE_REJECTED",
    "completed",
    "failed",
    "canceled",
    "cancelled",
    "rejected",
}
FAILED_TASK_STATES = {
    "TASK_STATE_FAILED",
    "TASK_STATE_CANCELED",
    "TASK_STATE_CANCELLED",
    "TASK_STATE_REJECTED",
    "failed",
    "canceled",
    "cancelled",
    "rejected",
}


class SecAgentsA2AError(RuntimeError):
    """Raised when an A2A discovery, transport, or JSON-RPC operation fails."""

    def __init__(
        self,
        message: str,
        *,
        code: int | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status_code = status_code


def resolve_base_url(base_url: str | None = None) -> str:
    """Resolve and normalize the SecAgents base URL (without trailing /a2a or card path)."""
    raw = (
        base_url
        or os.environ.get("SECAGENTS_A2A_BASE_URL")
        or os.environ.get("SECAGENTS_A2A_URL")
        or DEFAULT_A2A_BASE_URL
    ).strip()
    if not raw:
        raw = DEFAULT_A2A_BASE_URL
    raw = raw.rstrip("/")
    for suffix in (AGENT_CARD_PATH, "/.well-known/agent.json", "/a2a"):
        if raw.lower().endswith(suffix):
            raw = raw[: -len(suffix)].rstrip("/")
    return raw


def is_secagents_configured() -> bool:
    """Return True when a non-placeholder SECAGENTS_API_KEY is configured."""
    token = os.environ.get("SECAGENTS_API_KEY", "").strip()
    return bool(token) and not token.startswith("your-")


def build_headers(
    api_key: str | None = None,
    auth_header: str | None = None,
    auth_prefix: str | None = None,
) -> dict[str, str]:
    """Build authentication headers without ever printing or logging secret values."""
    token = (os.environ.get("SECAGENTS_API_KEY", "") if api_key is None else api_key).strip()
    if not token:
        return {}
    header = (
        os.environ.get("SECAGENTS_AUTH_HEADER", "Authorization")
        if auth_header is None
        else auth_header
    ).strip()
    if not header:
        header = "Authorization"
    if auth_prefix is None:
        raw_prefix = os.environ.get("SECAGENTS_AUTH_PREFIX", "").strip()
        if raw_prefix.lower() == "none":
            prefix = ""
        elif raw_prefix:
            prefix = raw_prefix if raw_prefix.endswith(" ") else f"{raw_prefix} "
        else:
            prefix = "Bearer " if header.lower() == "authorization" else ""
    else:
        prefix = auth_prefix
    return {header: f"{prefix}{token}"}


def discover_agent_card(
    base_url: str | None = None,
    timeout: float = 30.0,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Fetch and parse the public A2A Agent Card from ``/.well-known/agent-card.json``."""
    resolved = resolve_base_url(base_url)
    card_url = f"{resolved}{AGENT_CARD_PATH}"

    def _fetch(http_client: httpx.Client) -> httpx.Response:
        return http_client.get(card_url, timeout=timeout, headers={"Accept": "application/json"})

    try:
        if client is not None:
            resp = _fetch(client)
        else:
            with httpx.Client(follow_redirects=True) as owned_client:
                resp = _fetch(owned_client)
    except httpx.HTTPError as exc:
        raise SecAgentsA2AError(f"Failed to fetch A2A Agent Card from {card_url}: {exc}") from exc

    if resp.status_code != 200:
        raise SecAgentsA2AError(
            f"Agent Card discovery returned HTTP {resp.status_code} from {card_url}: {resp.text[:300]}",
            status_code=resp.status_code,
        )

    try:
        card = resp.json()
    except ValueError as exc:
        raise SecAgentsA2AError(f"Agent Card at {card_url} is not valid JSON: {exc}") from exc

    if not isinstance(card, dict):
        raise SecAgentsA2AError(f"Agent Card at {card_url} must be a JSON object.")

    endpoint_url = ""
    protocol_version = str(card.get("protocolVersion", ""))
    interfaces = card.get("supportedInterfaces")
    if isinstance(interfaces, list):
        chosen: dict[str, Any] | None = None
        for iface in interfaces:
            if not isinstance(iface, dict) or not iface.get("url"):
                continue
            binding = str(iface.get("protocolBinding", "")).upper()
            pver = str(iface.get("protocolVersion", ""))
            if binding == "JSONRPC" and pver.startswith("1."):
                chosen = iface
                break
            if binding == "JSONRPC" and chosen is None:
                chosen = iface
        if chosen is None:
            for iface in interfaces:
                if isinstance(iface, dict) and iface.get("url"):
                    chosen = iface
                    break
        if chosen is not None:
            endpoint_url = str(chosen["url"]).strip()
            protocol_version = str(chosen.get("protocolVersion", protocol_version)).strip()

    if not endpoint_url:
        endpoint_url = str(card.get("url", "")).strip() or f"{resolved}/a2a"
    if not protocol_version:
        protocol_version = "1.0"

    return {
        "card": card,
        "card_url": card_url,
        "endpoint_url": endpoint_url,
        "protocol_version": protocol_version,
        "name": str(card.get("name", "SecAgents")),
        "version": str(card.get("version", "")),
        "description": str(card.get("description", "")),
        "capabilities": card.get("capabilities", {}),
        "skills": card.get("skills", []) if isinstance(card.get("skills"), list) else [],
    }


def build_assessment_prompt(
    code: str = "",
    repo_url: str = "",
    filename: str | None = None,
    requirements: str = "",
    dockerfile: str = "",
    config: str = "",
    demo_mode: bool = False,
    is_private: bool = False,
) -> str:
    """Build an A2A user prompt without mixing a public GitHub URL and bundled source files."""
    if demo_mode:
        return "Run the demo scenario."

    clean_repo = (repo_url or "").strip()
    clean_code = (code or "").strip()

    # Never mix public GitHub URL with '### FILE:' code bundle (SecAgents rejects that combination).
    if clean_repo and not is_private and not clean_code:
        sections = [f"Assess the public GitHub repository {clean_repo}."]
        if requirements.strip():
            sections.append(f"### FILE: requirements.txt\n{requirements.strip()}")
        if config.strip():
            sections.append(f"### CONFIG\n{config.strip()}")
        if dockerfile.strip():
            sections.append(f"### FILE: Dockerfile\n{dockerfile.strip()}")
        return "\n\n".join(sections)

    sections = []
    if clean_code:
        sections.append("Perform a comprehensive security assessment of the following source files:")
        if "### FILE:" in clean_code:
            sections.append(clean_code)
        else:
            fname = (filename or "input.iac").strip() or "input.iac"
            sections.append(f"### FILE: {fname}\n{clean_code}")
    if requirements.strip():
        sections.append(f"### FILE: requirements.txt\n{requirements.strip()}")
    if dockerfile.strip():
        sections.append(f"### FILE: Dockerfile\n{dockerfile.strip()}")
    if config.strip():
        sections.append(f"### CONFIG\n{config.strip()}")

    if not sections:
        if clean_repo:
            return f"Assess the public GitHub repository {clean_repo}."
        raise ValueError("Provide source code, a repository URL, or demo_mode=True.")

    return "\n\n".join(sections)


def build_a2a_message(
    prompt_text: str,
    data_payload: dict[str, Any] | None = None,
    message_id: str | None = None,
) -> dict[str, Any]:
    """Construct an A2A v1.0 Message object with ``ROLE_USER`` and structured parts."""
    parts: list[dict[str, Any]] = [{"text": prompt_text}]
    if data_payload is not None:
        parts.append({"data": data_payload, "mediaType": "application/json"})
    return {
        "messageId": message_id or str(uuid.uuid4()),
        "role": "ROLE_USER",
        "parts": parts,
    }


def _extract_parts_content(
    parts: list[Any],
    raw_texts: list[str],
    markdown_candidates: list[tuple[int, str]],
    data_items: list[Any],
) -> None:
    for part in parts:
        if not isinstance(part, dict):
            continue
        media_type = str(part.get("mediaType") or part.get("mimeType") or "").lower()

        if "data" in part and part["data"] is not None:
            data_items.append(part["data"])
            continue

        text = part.get("text")
        if isinstance(text, str) and text.strip():
            stripped = text.strip()
            raw_texts.append(stripped)

            parsed_json: Any = None
            if "application/json" in media_type or (
                (stripped.startswith("{") and stripped.endswith("}"))
                or (stripped.startswith("[") and stripped.endswith("]"))
            ):
                try:
                    parsed_json = json.loads(stripped)
                except ValueError:
                    parsed_json = None

            if isinstance(parsed_json, (dict, list)):
                data_items.append(parsed_json)
            else:
                # Prefer explicit text/markdown parts, then longer text blocks.
                priority = 2 if "markdown" in media_type else 1
                markdown_candidates.append((priority, stripped))


def extract_a2a_artifacts(rpc_result: dict[str, Any]) -> dict[str, Any]:
    """Normalize A2A v1.0 ``result.task``, ``result.message``, or flat task responses."""
    task_obj: dict[str, Any] = {}
    if isinstance(rpc_result.get("task"), dict):
        task_obj = rpc_result["task"]
    elif isinstance(rpc_result, dict) and (
        "status" in rpc_result or "artifacts" in rpc_result or "contextId" in rpc_result
    ):
        task_obj = rpc_result

    task_id = str(task_obj.get("id", "") or "")
    context_id = str(task_obj.get("contextId", "") or "")
    status_obj = task_obj.get("status") if isinstance(task_obj.get("status"), dict) else {}
    state = str(status_obj.get("state", "") or "")
    artifacts = task_obj.get("artifacts") if isinstance(task_obj.get("artifacts"), list) else []

    raw_texts: list[str] = []
    markdown_candidates: list[tuple[int, str]] = []
    data_items: list[Any] = []

    for artifact in artifacts:
        if isinstance(artifact, dict) and isinstance(artifact.get("parts"), list):
            _extract_parts_content(artifact["parts"], raw_texts, markdown_candidates, data_items)

    status_message = status_obj.get("message")
    if isinstance(status_message, dict) and isinstance(status_message.get("parts"), list):
        _extract_parts_content(status_message["parts"], raw_texts, markdown_candidates, data_items)

    if isinstance(rpc_result.get("message"), dict):
        direct_msg = rpc_result["message"]
        if isinstance(direct_msg.get("parts"), list):
            _extract_parts_content(direct_msg["parts"], raw_texts, markdown_candidates, data_items)
        if not state:
            state = "TASK_STATE_COMPLETED"
        if not context_id:
            context_id = str(direct_msg.get("contextId", "") or "")

    history = task_obj.get("history")
    if isinstance(history, list):
        for msg in history:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role", "")).upper()
            if "AGENT" in role and isinstance(msg.get("parts"), list):
                _extract_parts_content(msg["parts"], raw_texts, markdown_candidates, data_items)

    markdown_candidates.sort(key=lambda item: (item[0], len(item[1])), reverse=True)
    markdown_text = markdown_candidates[0][1] if markdown_candidates else ""

    structured_data: Any = None
    if len(data_items) == 1:
        structured_data = data_items[0]
    elif len(data_items) > 1:
        structured_data = data_items

    return {
        "task_id": task_id,
        "context_id": context_id,
        "state": state,
        "artifacts": artifacts,
        "markdown_text": markdown_text,
        "structured_data": structured_data,
        "raw_texts": raw_texts,
    }


def _collect_strings(obj: Any, out: list[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_strings(item, out)


def _walk_structured(
    obj: Any,
    seen_findings: set[str],
    top_findings: list[dict[str, Any]],
    counts: dict[str, int],
    risks: list[str],
    owasp_scores: list[float],
    compliance_gaps: list[str],
    containment_actions: list[str],
    kev_hits: list[str],
) -> None:
    if isinstance(obj, dict):
        for key, value in obj.items():
            lk = key.lower()
            if lk in {"overall_risk", "risk_rating", "risk_level", "overall_severity"} and isinstance(value, str):
                norm = value.strip().upper()
                for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"):
                    if label in norm:
                        risks.append(label)
                        break
            elif lk in {"overall_score", "owasp_score"} and isinstance(value, (int, float)) and not isinstance(value, bool):
                owasp_scores.append(float(value))
            elif lk in {"critical_count", "critical", "num_critical"} and isinstance(value, int) and not isinstance(value, bool):
                counts["CRITICAL"] = max(counts["CRITICAL"], value)
            elif lk in {"high_count", "high", "num_high"} and isinstance(value, int) and not isinstance(value, bool):
                counts["HIGH"] = max(counts["HIGH"], value)
            elif lk in {"medium_count", "medium", "num_medium"} and isinstance(value, int) and not isinstance(value, bool):
                counts["MEDIUM"] = max(counts["MEDIUM"], value)
            elif lk in {"low_count", "low", "num_low"} and isinstance(value, int) and not isinstance(value, bool):
                counts["LOW"] = max(counts["LOW"], value)
            elif lk in {"severity_counts", "by_severity", "counts_by_severity"} and isinstance(value, dict):
                for sk, sv in value.items():
                    if isinstance(sv, int) and not isinstance(sv, bool):
                        skey = sk.strip().upper()
                        if skey in counts:
                            counts[skey] = max(counts[skey], sv)
            elif lk in {"kev_hits", "known_exploited"} and isinstance(value, list):
                for item in value:
                    cid = str(item).strip().upper()
                    if CVE_RE.fullmatch(cid) and cid not in kev_hits:
                        kev_hits.append(cid)
            elif lk == "severity" and isinstance(value, str):
                sval = value.strip().upper()
                if sval in counts:
                    title = str(
                        obj.get("title")
                        or obj.get("name")
                        or obj.get("rule")
                        or obj.get("check")
                        or obj.get("cve")
                        or obj.get("cve_id")
                        or obj.get("description")
                        or obj.get("summary")
                        or ""
                    ).strip()
                    finding_id = str(
                        obj.get("id")
                        or obj.get("finding_id")
                        or obj.get("cve")
                        or obj.get("cve_id")
                        or title
                        or json.dumps(obj, sort_keys=True, default=str)
                    )
                    dedup_key = f"{sval}::{finding_id}"
                    if dedup_key not in seen_findings:
                        seen_findings.add(dedup_key)
                        if title:
                            top_findings.append(
                                {
                                    "id": str(obj.get("id") or obj.get("cve") or obj.get("cve_id") or "")[:40],
                                    "severity": sval,
                                    "title": title[:160],
                                    "description": str(obj.get("description") or obj.get("summary") or "")[:500],
                                    "domain": str(obj.get("domain") or obj.get("category") or obj.get("section") or "secagents"),
                                    "remediation": str(obj.get("remediation") or obj.get("fix") or obj.get("recommendation") or "")[:400],
                                    "cis_reference": str(obj.get("cis_reference") or obj.get("cwe") or obj.get("owasp") or obj.get("control") or "")[:120],
                                    "line_number": obj.get("line_number") if isinstance(obj.get("line_number"), int) else None,
                                    "code_snippet": str(obj.get("code_snippet") or obj.get("snippet") or "")[:300] or None,
                                }
                            )
                        cve_val = str(obj.get("cve") or obj.get("cve_id") or obj.get("id") or "").upper()
                        if CVE_RE.fullmatch(cve_val) and (
                            obj.get("in_kev") or obj.get("known_exploited") or obj.get("exploited")
                        ):
                            if cve_val not in kev_hits:
                                kev_hits.append(cve_val)
            elif lk in {"failed_checks", "gaps"} and isinstance(value, list):
                for item in value:
                    if isinstance(item, dict) and item.get("title"):
                        text = str(item["title"]).strip()
                        if text and text not in compliance_gaps:
                            compliance_gaps.append(text[:140])
                    elif isinstance(item, str) and item.strip() and item.strip() not in compliance_gaps:
                        compliance_gaps.append(item.strip()[:140])
            elif lk == "actions" and isinstance(value, list):
                for item in value:
                    if isinstance(item, dict) and item.get("action"):
                        text = str(item["action"]).strip()
                        if text and text not in containment_actions:
                            containment_actions.append(text[:140])
                    elif isinstance(item, str) and item.strip() and item.strip() not in containment_actions:
                        containment_actions.append(item.strip()[:140])

        for value in obj.values():
            if isinstance(value, (dict, list)):
                _walk_structured(
                    value,
                    seen_findings,
                    top_findings,
                    counts,
                    risks,
                    owasp_scores,
                    compliance_gaps,
                    containment_actions,
                    kev_hits,
                )
    elif isinstance(obj, list):
        for item in obj:
            _walk_structured(
                item,
                seen_findings,
                top_findings,
                counts,
                risks,
                owasp_scores,
                compliance_gaps,
                containment_actions,
                kev_hits,
            )


def _extract_text_metrics(text: str, counts: dict[str, int], risks: list[str]) -> None:
    risk_match = re.search(
        r"(?:overall[\s_-]*risk|risk[\s_-]*(?:rating|level))\s*[:=|*\-]+\s*\*{0,2}(CRITICAL|HIGH|MEDIUM|LOW|INFO|NONE)\b",
        text,
        re.IGNORECASE,
    )
    if risk_match:
        risks.append(risk_match.group(1).upper())

    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        for pattern in (
            rf"\b{sev}\b\s*(?:findings?|issues?|vulnerabilities|cves?)?\s*[:=|*\-]+\s*\**(\d+)\b",
            rf"\**(\d+)\**\s+{sev}\b",
        ):
            for match in re.finditer(pattern, text, re.IGNORECASE):
                counts[sev] = max(counts[sev], int(match.group(1)))


def extract_cves(payloads: list[str], limit: int = 20) -> list[str]:
    """Extract unique CVE identifiers in order of appearance."""
    found: list[str] = []
    seen: set[str] = set()
    for text in payloads:
        for match in CVE_RE.finditer(text or ""):
            cid = match.group(0).upper()
            if cid not in seen:
                seen.add(cid)
                found.append(cid)
                if len(found) >= limit:
                    return found
    return found


def evaluate_a2a_response(
    markdown_text: str = "",
    structured_data: Any = None,
    raw_payloads: list[str] | None = None,
) -> dict[str, Any]:
    """Derive normalized risk, severity counts, findings, CVEs, gaps, and gate flags."""
    seen_findings: set[str] = set()
    top_findings: list[dict[str, Any]] = []
    counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    risks: list[str] = []
    owasp_scores: list[float] = []
    compliance_gaps: list[str] = []
    containment_actions: list[str] = []
    kev_hits: list[str] = []

    if isinstance(structured_data, (dict, list)):
        _walk_structured(
            structured_data,
            seen_findings,
            top_findings,
            counts,
            risks,
            owasp_scores,
            compliance_gaps,
            containment_actions,
            kev_hits,
        )

    text_sources: list[str] = []
    if markdown_text:
        text_sources.append(markdown_text)
    if raw_payloads:
        text_sources.extend(raw_payloads)
    if structured_data is not None:
        _collect_strings(structured_data, text_sources)

    for text in [markdown_text, *(raw_payloads or [])]:
        if text:
            _extract_text_metrics(text, counts, risks)

    for sev in counts:
        seen_for_sev = sum(1 for item in seen_findings if item.startswith(f"{sev}::"))
        counts[sev] = max(counts[sev], seen_for_sev)

    top_findings.sort(key=lambda f: SEVERITY_RANK.get(str(f.get("severity", "")).upper(), 0), reverse=True)
    total_findings = sum(counts.values())

    if risks:
        overall_risk = max(risks, key=lambda r: SEVERITY_RANK.get(r, 0))
    elif counts["CRITICAL"] > 0:
        overall_risk = "CRITICAL"
    elif counts["HIGH"] > 0:
        overall_risk = "HIGH"
    elif counts["MEDIUM"] > 0:
        overall_risk = "MEDIUM"
    elif counts["LOW"] > 0:
        overall_risk = "LOW"
    else:
        overall_risk = "UNKNOWN"

    has_blocking = (
        counts["CRITICAL"] > 0
        or counts["HIGH"] > 0
        or overall_risk in {"CRITICAL", "HIGH"}
    )
    has_any = total_findings > 0 or has_blocking

    cves = extract_cves(text_sources)

    return {
        "overall_risk": overall_risk,
        "critical_count": counts["CRITICAL"],
        "high_count": counts["HIGH"],
        "medium_count": counts["MEDIUM"],
        "low_count": counts["LOW"],
        "total_findings": total_findings,
        "owasp_score": owasp_scores[0] if owasp_scores else None,
        "has_blocking_findings": has_blocking,
        "has_any_findings": has_any,
        "top_findings": top_findings[:25],
        "compliance_gaps": compliance_gaps[:15],
        "containment_actions": containment_actions[:15],
        "cves": cves,
        "kev_hits": kev_hits,
    }


def a2a_findings_to_audit_dicts(
    summary: dict[str, Any],
    structured_data: Any = None,
) -> list[dict[str, Any]]:
    """Convert normalized A2A findings into Mission 7 ``AuditFinding``-compatible dicts."""
    valid_severities = {"critical", "high", "medium", "low"}
    findings: list[dict[str, Any]] = []

    raw_items = summary.get("top_findings") if isinstance(summary, dict) else []
    if isinstance(raw_items, list):
        for item in raw_items:
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity", "medium")).strip().lower()
            if sev not in valid_severities:
                sev = "low"
            title = str(item.get("title", "SecAgents Finding")).strip()
            if not title:
                continue
            fid = str(item.get("id", "")).strip()
            full_title = f"{fid} - {title}" if fid and fid not in title else title
            findings.append(
                {
                    "domain": str(item.get("domain") or "secagents").strip().lower(),
                    "severity": sev,
                    "title": full_title,
                    "description": str(item.get("description") or "").strip(),
                    "line_number": item.get("line_number") if isinstance(item.get("line_number"), int) else None,
                    "code_snippet": item.get("code_snippet") or None,
                    "remediation": str(item.get("remediation") or "").strip() or None,
                    "cis_reference": str(item.get("cis_reference") or "").strip() or None,
                }
            )

    if not findings and isinstance(summary, dict):
        risk = str(summary.get("overall_risk", "UNKNOWN")).upper()
        sev = risk.lower() if risk.lower() in valid_severities else "low"
        total = int(summary.get("total_findings", 0) or 0)
        if total > 0 or risk in {"CRITICAL", "HIGH", "MEDIUM"}:
            findings.append(
                {
                    "domain": "secagents",
                    "severity": sev,
                    "title": f"SecAgents A2A Assessment ({risk} Risk)",
                    "description": (
                        f"SecAgents A2A reported {total} finding(s): "
                        f"C={summary.get('critical_count', 0)}, "
                        f"H={summary.get('high_count', 0)}, "
                        f"M={summary.get('medium_count', 0)}, "
                        f"L={summary.get('low_count', 0)}."
                    ),
                    "line_number": None,
                    "code_snippet": None,
                    "remediation": "Review the full SecAgents A2A report for detailed remediation steps.",
                    "cis_reference": None,
                }
            )
    return findings


def _post_jsonrpc(
    http_client: httpx.Client,
    endpoint_url: str,
    headers: dict[str, str],
    method: str,
    params: dict[str, Any],
    timeout: float,
) -> dict[str, Any]:
    req_headers = {"Content-Type": "application/json", "Accept": "application/json", **headers}
    payload = {
        "jsonrpc": "2.0",
        "id": str(uuid.uuid4()),
        "method": method,
        "params": params,
    }
    try:
        resp = http_client.post(endpoint_url, headers=req_headers, json=payload, timeout=timeout)
    except httpx.HTTPError as exc:
        raise SecAgentsA2AError(f"A2A {method} transport error: {exc}") from exc

    if resp.status_code != 200:
        raise SecAgentsA2AError(
            f"A2A {method} returned HTTP {resp.status_code}: {resp.text[:400]}",
            status_code=resp.status_code,
        )

    try:
        body = resp.json()
    except ValueError as exc:
        raise SecAgentsA2AError(f"A2A {method} returned invalid JSON: {exc}") from exc

    if not isinstance(body, dict):
        raise SecAgentsA2AError(f"A2A {method} response must be a JSON object.")

    if "error" in body and body["error"] is not None:
        err = body["error"]
        if isinstance(err, dict):
            code = err.get("code") if isinstance(err.get("code"), int) else None
            msg = str(err.get("message", err))
        else:
            code = None
            msg = str(err)
        raise SecAgentsA2AError(f"A2A {method} JSON-RPC error: {msg}", code=code)

    result = body.get("result")
    if not isinstance(result, dict):
        raise SecAgentsA2AError(f"A2A {method} response is missing a result object.")
    return result


def send_a2a_assessment(
    code: str = "",
    repo_url: str = "",
    filename: str | None = None,
    requirements: str = "",
    dockerfile: str = "",
    config: str = "",
    demo_mode: bool = False,
    is_private: bool = False,
    base_url: str | None = None,
    api_key: str | None = None,
    timeout: float = 300.0,
    max_attempts: int = 3,
    retry_base_delay: float = 15.0,
    poll_interval: float = 5.0,
    max_poll_seconds: float = 300.0,
    client: httpx.Client | None = None,
) -> dict[str, Any]:
    """Run a SecAgents security assessment end-to-end via pure A2A v1.0 JSON-RPC."""
    token = (os.environ.get("SECAGENTS_API_KEY", "") if api_key is None else api_key).strip()
    if not token or token.startswith("your-"):
        raise SecAgentsA2AError(
            "SECAGENTS_API_KEY is not configured. Set it in your environment or GitHub Actions secrets.",
            status_code=401,
        )

    prompt_text = build_assessment_prompt(
        code=code,
        repo_url=repo_url,
        filename=filename,
        requirements=requirements,
        dockerfile=dockerfile,
        config=config,
        demo_mode=demo_mode,
        is_private=is_private,
    )
    message = build_a2a_message(prompt_text)
    headers = build_headers(api_key=token)

    def _execute(http_client: httpx.Client) -> dict[str, Any]:
        last_err: SecAgentsA2AError | None = None
        for attempt in range(1, max(1, max_attempts) + 1):
            try:
                agent_info = discover_agent_card(
                    base_url=base_url,
                    timeout=min(timeout, 60.0),
                    client=http_client,
                )
                endpoint_url = agent_info["endpoint_url"]
                rpc_result = _post_jsonrpc(
                    http_client,
                    endpoint_url,
                    headers,
                    "SendMessage",
                    {"message": message},
                    timeout=timeout,
                )
                extracted = extract_a2a_artifacts(rpc_result)
                state = extracted["state"]
                task_id = extracted["task_id"]

                # Poll GetTask when the agent returns a non-terminal asynchronous task.
                if task_id and state and state not in TERMINAL_TASK_STATES:
                    deadline = time.monotonic() + max_poll_seconds
                    while state not in TERMINAL_TASK_STATES and time.monotonic() < deadline:
                        if poll_interval > 0:
                            time.sleep(poll_interval)
                        poll_result = _post_jsonrpc(
                            http_client,
                            endpoint_url,
                            headers,
                            "GetTask",
                            {"id": task_id},
                            timeout=min(timeout, 60.0),
                        )
                        extracted = extract_a2a_artifacts(poll_result)
                        state = extracted["state"]
                    if state not in TERMINAL_TASK_STATES:
                        raise SecAgentsA2AError(
                            f"A2A task {task_id} did not reach a terminal state (last state: {state})."
                        )

                if state in FAILED_TASK_STATES:
                    detail = extracted["markdown_text"] or (
                        extracted["raw_texts"][0] if extracted["raw_texts"] else state
                    )
                    raise SecAgentsA2AError(f"A2A task ended in state {state}: {detail[:300]}")

                summary = evaluate_a2a_response(
                    markdown_text=extracted["markdown_text"],
                    structured_data=extracted["structured_data"],
                    raw_payloads=extracted["raw_texts"],
                )
                return {
                    "protocol": f"a2a-{agent_info['protocol_version']}",
                    "agent": {
                        "name": agent_info["name"],
                        "version": agent_info["version"],
                        "description": agent_info["description"],
                        "card_url": agent_info["card_url"],
                        "endpoint_url": endpoint_url,
                        "skills": [
                            {"id": s.get("id"), "name": s.get("name")}
                            for s in agent_info.get("skills", [])
                            if isinstance(s, dict)
                        ],
                    },
                    "endpoint_url": endpoint_url,
                    "task_id": extracted["task_id"],
                    "context_id": extracted["context_id"],
                    "state": state or "TASK_STATE_COMPLETED",
                    "markdown": extracted["markdown_text"],
                    "structured_data": extracted["structured_data"],
                    "artifacts": extracted["artifacts"],
                    "summary": summary,
                }
            except SecAgentsA2AError as exc:
                last_err = exc
                # Do not retry client/auth/JSON-RPC errors.
                if exc.status_code is not None and 400 <= exc.status_code < 500:
                    raise
                if exc.code is not None:
                    raise
                if attempt < max_attempts:
                    wait_seconds = attempt * retry_base_delay
                    if wait_seconds > 0:
                        time.sleep(wait_seconds)
                    continue
                raise

        raise last_err or SecAgentsA2AError("A2A assessment failed.")

    if client is not None:
        return _execute(client)
    with httpx.Client(follow_redirects=True) as owned_client:
        return _execute(owned_client)
