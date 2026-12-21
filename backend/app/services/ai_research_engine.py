from __future__ import annotations

import json
import logging
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


logger = logging.getLogger("backend.ai_research")

AI_RESEARCH_TIMEOUT_SECONDS = float(os.getenv("AI_RESEARCH_TIMEOUT_SECONDS", "5.0"))


def query_threatfox_ioc(ioc_value: str) -> dict[str, Any]:
    """Query abuse.ch ThreatFox API for known IOCs (URLs, domains, IPs, SHA-256)."""
    if not ioc_value:
        return {"status": "not_checked", "malware": None, "threat_type": None, "confidence": 0}
    payload = json.dumps({"query": "search_ioc", "search_term": ioc_value}).encode("utf-8")
    req = urllib.request.Request(
        "https://threatfox-api.abuse.ch/api/v1/",
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "VulnTrackAI-Research/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read(32768).decode("utf-8", errors="ignore"))
            q_status = str(data.get("query_status", "unknown"))
            if q_status == "ok" and isinstance(data.get("data"), list) and data["data"]:
                hit = data["data"][0]
                return {
                    "status": "listed",
                    "malware": hit.get("malware_printable") or hit.get("malware"),
                    "threat_type": hit.get("threat_type_desc") or hit.get("threat_type"),
                    "confidence": int(hit.get("confidence_level") or 75),
                }
            if q_status == "no_result":
                return {"status": "clean", "malware": None, "threat_type": None, "confidence": 0}
            return {"status": q_status, "malware": None, "threat_type": None, "confidence": 0}
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return {"status": "unavailable", "malware": None, "threat_type": None, "confidence": 0}


def research_web_presence(query: str) -> dict[str, Any]:
    """Research where a domain or software artifact is mentioned on the public web via DuckDuckGo."""
    cleaned = (query or "").strip()
    if not cleaned:
        return {"checked": False, "summary": None, "source_url": None, "related_topics": []}

    url = (
        "https://api.duckduckgo.com/?"
        + urllib.parse.urlencode({"q": cleaned, "format": "json", "no_html": "1", "skip_disambig": "1"})
    )
    req = urllib.request.Request(url, headers={"User-Agent": "VulnTrackAI-Research/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
            abstract = (data.get("AbstractText") or "").strip()
            abstract_url = (data.get("AbstractURL") or "").strip() or None
            heading = (data.get("Heading") or "").strip() or None
            related: list[str] = []
            for topic in data.get("RelatedTopics") or []:
                if isinstance(topic, dict) and topic.get("Text"):
                    related.append(str(topic["Text"])[:140])
                if len(related) >= 3:
                    break
            summary = abstract or (related[0] if related else None)
            return {
                "checked": True,
                "heading": heading,
                "summary": summary,
                "source_url": abstract_url,
                "related_topics": related,
            }
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return {"checked": False, "heading": None, "summary": None, "source_url": None, "related_topics": []}


def synthesize_ai_verdict(
    *,
    target_type: str,
    target: str,
    risk_level: str,
    score: int,
    reasons: list[str],
    trust_signals: list[str],
    provenance: dict[str, Any],
    web_research: dict[str, Any],
    allow_llm: bool = True,
) -> dict[str, Any]:
    """Produce a structured AI research assessment, optionally enriched by OpenRouter/OpenAI."""
    evidence_bundle = {
        "target_type": target_type,
        "target": target,
        "current_risk_level": risk_level,
        "risk_score": score,
        "reasons": reasons[:8],
        "trust_signals": trust_signals[:6],
        "provenance": provenance,
        "web_research": web_research,
    }

    if allow_llm:
        llm_result = _try_llm_research(evidence_bundle)
        if llm_result is not None:
            return llm_result

    return _deterministic_ai_synthesis(evidence_bundle)


def _try_llm_research(evidence: dict[str, Any]) -> dict[str, Any] | None:
    openrouter_key = (os.getenv("OPENROUTER_API_KEY") or "").strip()
    openai_key = (os.getenv("OPENAI_API_KEY") or "").strip()
    api_key = openrouter_key or openai_key
    if not api_key:
        return None

    endpoint = (
        "https://openrouter.ai/api/v1/chat/completions"
        if openrouter_key
        else "https://api.openai.com/v1/chat/completions"
    )
    model = os.getenv(
        "AI_RESEARCH_MODEL",
        "openai/gpt-4o-mini" if openrouter_key else "gpt-4o-mini",
    )

    prompt = (
        "You are a senior cybersecurity threat-intelligence analyst. "
        "Given the following scan telemetry, web research, and provenance, return strict JSON with keys: "
        "filter_verdict ('SAFE', 'RISKY', or 'MALICIOUS'), "
        "where_found (1-2 sentences describing where this target belongs or was found on the web), "
        "reasoning (2-3 sentences explaining why it is safe, risky, or malicious), "
        "and recommended_action (short imperative action). Evidence:\n"
        + json.dumps(evidence, default=str)
    )

    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
    ).encode("utf-8")

    req = urllib.request.Request(
        endpoint,
        data=body,
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "VulnTrackAI-Research/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=AI_RESEARCH_TIMEOUT_SECONDS) as resp:
            raw = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
            content = raw["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            return {
                "engine": f"LLM ({model})",
                "filter_verdict": str(parsed.get("filter_verdict") or "RISKY").upper(),
                "where_found": str(parsed.get("where_found") or "").strip(),
                "reasoning": str(parsed.get("reasoning") or "").strip(),
                "recommended_action": str(parsed.get("recommended_action") or "").strip(),
            }
    except Exception as exc:
        logger.debug("LLM research fallback to deterministic synthesizer: %s", exc)
        return None


def _deterministic_ai_synthesis(evidence: dict[str, Any]) -> dict[str, Any]:
    target_type = evidence["target_type"]
    target = evidence["target"]
    risk_level = evidence["current_risk_level"]
    reasons = evidence["reasons"]
    trust_signals = evidence["trust_signals"]
    provenance = evidence["provenance"]
    web_research = evidence["web_research"] or {}

    belongs_to = provenance.get("belongs_to") or "Unverified / Independent Origin"
    web_summary = web_research.get("summary")
    web_source = web_research.get("source_url")

    if web_summary:
        where_found = f"Web research links this {target_type} to {belongs_to}: {web_summary[:180]}"
        if web_source:
            where_found += f" (Source: {web_source})"
    elif target_type == "url":
        domain = provenance.get("registrable_domain") or target
        where_found = (
            f"Domain '{domain}' resolves to {belongs_to}"
            + (f" ({provenance.get('page_title')})" if provenance.get("page_title") else "")
            + "."
        )
    else:
        where_found = (
            f"File '{target}' identified as {provenance.get('detected_file_type', 'Unknown')} "
            f"with publisher '{belongs_to}'."
        )

    if risk_level == "malicious":
        filter_verdict = "MALICIOUS"
        reasoning = (
            f"Filtered as MALICIOUS because high-confidence threat indicators triggered: {', '.join(reasons[:4])}. "
            "Do not open or execute this asset."
        )
        action = "Block and quarantine immediately."
    elif risk_level in {"suspicious", "low_risk"}:
        filter_verdict = "RISKY"
        reasoning = (
            f"Filtered as RISKY ({risk_level.replace('_', ' ')}) due to unverified provenance or warning signals: "
            f"{', '.join(reasons[:4]) if reasons else 'insufficient publisher/domain reputation'}."
        )
        action = "Hold for manual security review before trusting."
    else:
        filter_verdict = "SAFE"
        reasoning = (
            f"Filtered as SAFE with {len(trust_signals)} verified trust signals "
            f"({', '.join(trust_signals[:3]) if trust_signals else 'clean behavioral & OSINT checks'}) and zero malicious hits."
        )
        action = "Allow with standard monitoring."

    return {
        "engine": "VulnTrack AI Multi-Signal Synthesizer",
        "filter_verdict": filter_verdict,
        "where_found": where_found,
        "reasoning": reasoning,
        "recommended_action": action,
    }
