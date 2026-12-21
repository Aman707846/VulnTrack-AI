from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import base64
import io
import ipaddress
import json
import math
import os
import re
import socket
import ssl
from typing import Any
import urllib.error
import urllib.parse
import urllib.request
import zipfile

from backend.app.services.ai_research_engine import (
    query_threatfox_ioc,
    research_web_presence,
    synthesize_ai_verdict,
)


OSINT_TIMEOUT_SECONDS = float(os.getenv("THREAT_OSINT_TIMEOUT_SECONDS", "3.0"))
OSINT_LIVE_ENABLED = os.getenv("THREAT_OSINT_LIVE_ENABLED", "true").lower() in {
    "1",
    "true",
    "yes",
    "on",
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "click",
    "cam",
    "loan",
    "work",
    "support",
    "icu",
    "buzz",
    "rest",
    "fit",
    "quest",
    "cfd",
    "sbs",
}

URL_SHORTENER_HOSTS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "is.gd",
    "rb.gy",
    "ow.ly",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "buff.ly",
}

BRAND_PROVENANCE_CATALOG: dict[str, dict[str, str]] = {
    "google.com": {"owner": "Google LLC", "category": "Cloud, Search & Productivity"},
    "github.com": {"owner": "GitHub, Inc. (Microsoft)", "category": "Developer Platform & Code Hosting"},
    "microsoft.com": {"owner": "Microsoft Corporation", "category": "Enterprise Software & Cloud"},
    "vercel.com": {"owner": "Vercel Inc.", "category": "Frontend Cloud & Hosting"},
    "cloudflare.com": {"owner": "Cloudflare, Inc.", "category": "CDN, DNS & Security"},
    "amazon.com": {"owner": "Amazon.com, Inc.", "category": "E-Commerce & Cloud"},
    "apple.com": {"owner": "Apple Inc.", "category": "Consumer Hardware & Services"},
    "paypal.com": {"owner": "PayPal Holdings, Inc.", "category": "Online Payments"},
    "stripe.com": {"owner": "Stripe, Inc.", "category": "Payment Infrastructure"},
    "openai.com": {"owner": "OpenAI, L.L.C.", "category": "AI Platform"},
    "python.org": {"owner": "Python Software Foundation", "category": "Programming Language & Packaging"},
    "pypi.org": {"owner": "Python Software Foundation", "category": "Python Package Index"},
    "npmjs.com": {"owner": "npm, Inc. (GitHub)", "category": "JavaScript Package Registry"},
    "mozilla.org": {"owner": "Mozilla Foundation", "category": "Web Browser & Open Source"},
    "ubuntu.com": {"owner": "Canonical Ltd.", "category": "Linux Distribution"},
    "adobe.com": {"owner": "Adobe Inc.", "category": "Creative & Document Software"},
    "dropbox.com": {"owner": "Dropbox, Inc.", "category": "Cloud Storage"},
    "linkedin.com": {"owner": "LinkedIn Corporation", "category": "Professional Network"},
    "facebook.com": {"owner": "Meta Platforms, Inc.", "category": "Social Platform"},
    "instagram.com": {"owner": "Meta Platforms, Inc.", "category": "Social Platform"},
    "whatsapp.com": {"owner": "Meta Platforms, Inc.", "category": "Messaging"},
    "netflix.com": {"owner": "Netflix, Inc.", "category": "Streaming Media"},
    "chase.com": {"owner": "JPMorgan Chase & Co.", "category": "Banking & Financial Services"},
    "bankofamerica.com": {"owner": "Bank of America Corporation", "category": "Banking & Financial Services"},
    "wellsfargo.com": {"owner": "Wells Fargo & Company", "category": "Banking & Financial Services"},
}

HIGH_RISK_DECEPTIVE_PATH_TOKENS = (
    "seed-phrase",
    "wallet-connect",
    "connect-wallet",
    "claim-airdrop",
    "verify-account",
    "confirm-identity",
    "webscr",
    "unlock-account",
    "suspended-account",
    "billing-update",
    "invoice-download",
)

OPEN_REDIRECT_PARAMS = {"redirect", "redirect_uri", "next", "url", "return", "return_to", "dest", "continue"}

_MAGIC_SIGNATURES: tuple[tuple[bytes, str, set[str]], ...] = (
    (b"MZ", "Windows PE Executable (EXE/DLL)", {".exe", ".dll", ".scr", ".sys", ".cpl", ".ocx", ".msi"}),
    (b"\x7fELF", "Linux ELF Executable", {".elf", ".so", ".bin", ""}),
    (b"\xcf\xfa\xed\xfe", "macOS Mach-O Binary", {".dylib", ".bin", ""}),
    (b"\xfe\xed\xfa\xcf", "macOS Mach-O Binary", {".dylib", ".bin", ""}),
    (b"%PDF-", "PDF Document", {".pdf"}),
    (b"PK\x03\x04", "ZIP / Office OpenXML Archive", {".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk", ".whl"}),
    (b"Rar!\x1a\x07", "RAR Archive", {".rar"}),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip Archive", {".7z"}),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "Microsoft OLE2 / MSI / Legacy Office", {".doc", ".xls", ".ppt", ".msi", ".msg"}),
    (b"\x89PNG\r\n\x1a\n", "PNG Image", {".png"}),
    (b"\xff\xd8\xff", "JPEG Image", {".jpg", ".jpeg"}),
    (b"GIF87a", "GIF Image", {".gif"}),
    (b"GIF89a", "GIF Image", {".gif"}),
)

_HIGH_RISK_EXTENSIONS = {".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".hta", ".lnk", ".iso", ".img"}
_URL_REGEX = re.compile(r"https?://[^\s\"'<>)\]]{4,180}", re.IGNORECASE)
_IPV4_REGEX = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


@dataclass
class LiveUrlIntel:
    resolved_ips: list[str] = field(default_factory=list)
    is_private_ip: bool = False
    dns_resolved: bool = False
    tls_valid: bool | None = None
    tls_issuer: str | None = None
    tls_subject: str | None = None
    tls_expires_in_days: int | None = None
    rdap_registrar: str | None = None
    domain_age_days: int | None = None
    http_status: int | None = None
    final_url: str | None = None
    redirect_chain: list[str] = field(default_factory=list)
    page_title: str | None = None
    has_password_form: bool = False
    has_wallet_prompt: bool = False
    redirect_cross_domain: bool = False
    external_form_post: bool = False
    obfuscated_js_found: bool = False
    threatfox_status: str = "not_checked"
    threatfox_malware: str | None = None
    web_research: dict[str, Any] = field(default_factory=dict)
    urlhaus_status: str = "not_checked"
    urlhaus_threat: str | None = None
    urlhaus_tags: list[str] = field(default_factory=list)
    virustotal_malicious: int = 0
    virustotal_suspicious: int = 0
    virustotal_harmless: int = 0
    virustotal_checked: bool = False
    feeds_checked: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FileDeepInspection:
    detected_file_type: str
    declared_extension: str
    extension_spoofed: bool
    shannon_entropy: float
    high_entropy_packed: bool
    embedded_urls: list[str] = field(default_factory=list)
    embedded_ips: list[str] = field(default_factory=list)
    macro_markers_found: bool = False
    download_cradle_found: bool = False
    encoded_payload_found: bool = False
    infostealer_markers_found: bool = False
    shadow_copy_deletion_found: bool = False
    suspicious_archive_members: list[str] = field(default_factory=list)
    threatfox_status: str = "not_checked"
    threatfox_malware: str | None = None
    web_research: dict[str, Any] = field(default_factory=dict)
    malwarebazaar_status: str = "not_checked"
    malwarebazaar_signature: str | None = None
    virustotal_malicious: int = 0
    virustotal_suspicious: int = 0
    virustotal_harmless: int = 0
    virustotal_checked: bool = False
    feeds_checked: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def is_live_osint_enabled() -> bool:
    return OSINT_LIVE_ENABLED and os.getenv("THREAT_OSINT_LIVE_ENABLED", "true").lower() in {
        "1",
        "true",
        "yes",
        "on",
    }


def extract_registrable_domain(hostname: str) -> str:
    cleaned = hostname.strip().lower().rstrip(".")
    if not cleaned:
        return ""
    parts = [part for part in cleaned.split(".") if part]
    if len(parts) <= 2:
        return cleaned
    if parts[-1] in {"uk", "au", "jp", "in", "br", "za"} and parts[-2] in {"co", "com", "org", "net", "gov", "edu", "ac"} and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def detect_homograph_or_punycode(hostname: str) -> list[str]:
    signals: list[str] = []
    lowered = hostname.lower()
    if "xn--" in lowered:
        signals.append("Punycode (IDN) domain detected — verify against homograph impersonation")
    if any(ord(ch) > 127 for ch in hostname):
        signals.append("Non-ASCII Unicode characters in hostname (potential IDN homograph)")
    return signals


def detect_open_redirect_param(query: str) -> bool:
    if not query:
        return False
    params = urllib.parse.parse_qs(query, keep_blank_values=False)
    for key, values in params.items():
        if key.lower() in OPEN_REDIRECT_PARAMS:
            for val in values:
                lowered = val.lower().strip()
                if lowered.startswith(("http://", "https://", "//")):
                    return True
    return False


def gather_live_url_intel(url: str, hostname: str, *, allow_network: bool = True) -> LiveUrlIntel:
    intel = LiveUrlIntel()
    if not allow_network or not is_live_osint_enabled() or not hostname:
        return intel

    registrable = extract_registrable_domain(hostname)

    def _dns_lookup() -> tuple[list[str], bool, bool]:
        try:
            infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
            ips: list[str] = []
            private_hit = False
            for info in infos:
                addr = info[4][0]
                if addr not in ips:
                    ips.append(addr)
                try:
                    ip_obj = ipaddress.ip_address(addr)
                    if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved or ip_obj.is_link_local:
                        private_hit = True
                except ValueError:
                    pass
            return ips[:5], True, private_hit
        except OSError:
            return [], False, False

    def _tls_lookup() -> tuple[bool | None, str | None, str | None, int | None]:
        if not url.lower().startswith("https://"):
            return None, None, None, None
        ctx = ssl.create_default_context()
        try:
            with socket.create_connection((hostname, 443), timeout=OSINT_TIMEOUT_SECONDS) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    if not cert:
                        return True, None, None, None
                    issuer_parts = [v for part in cert.get("issuer", ()) for k, v in part if k in {"organizationName", "commonName"}]
                    subject_parts = [v for part in cert.get("subject", ()) for k, v in part if k == "commonName"]
                    not_after = cert.get("notAfter")
                    days_left: int | None = None
                    if not_after:
                        try:
                            exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
                        except ValueError:
                            pass
                    return True, (issuer_parts[0] if issuer_parts else None), (subject_parts[0] if subject_parts else None), days_left
        except ssl.SSLError:
            return False, None, None, None
        except OSError:
            return None, None, None, None

    def _rdap_lookup() -> tuple[str | None, int | None]:
        if not registrable or _is_ip_literal(hostname):
            return None, None
        req = urllib.request.Request(
            f"https://rdap.org/domain/{urllib.parse.quote(registrable)}",
            headers={"Accept": "application/rdap+json, application/json", "User-Agent": "VulnTrackAI-OSINT/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
                data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return None, None

        age_days: int | None = None
        for event in data.get("events", []):
            if str(event.get("eventAction", "")).lower() == "registration":
                date_str = str(event.get("eventDate", ""))
                try:
                    reg_dt = datetime.fromisoformat(date_str.replace("Z", "+00:00"))
                    age_days = max(0, (datetime.now(timezone.utc) - reg_dt).days)
                except ValueError:
                    pass
                break

        registrar: str | None = None
        for entity in data.get("entities", []):
            roles = [str(r).lower() for r in entity.get("roles", [])]
            if "registrar" in roles:
                vcard = entity.get("vcardArray")
                if isinstance(vcard, list) and len(vcard) > 1 and isinstance(vcard[1], list):
                    for item in vcard[1]:
                        if isinstance(item, list) and len(item) >= 4 and item[0] == "fn":
                            registrar = str(item[3])
                            break
                if not registrar and entity.get("handle"):
                    registrar = str(entity["handle"])
                break
        return registrar, age_days

    def _http_probe() -> tuple[int | None, str | None, list[str], str | None, bool, bool, bool, bool, bool]:
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "VulnTrackAI-SecurityScanner/1.0",
                "Accept": "text/html,application/xhtml+xml,*/*;q=0.8",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
                status_code = getattr(resp, "status", None)
                final_url = resp.geturl()
                final_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
                cross_domain = bool(
                    final_host
                    and registrable
                    and extract_registrable_domain(final_host) != registrable
                )
                content_type = str(resp.headers.get("Content-Type", "")).lower()
                body = ""
                if "html" in content_type or "text" in content_type:
                    body = resp.read(65536).decode("utf-8", errors="ignore")
                title_match = re.search(r"<title[^>]*>(.*?)</title>", body, re.IGNORECASE | re.DOTALL)
                title = re.sub(r"\s+", " ", title_match.group(1)).strip()[:120] if title_match else None
                lowered_body = body.lower()
                has_pw = 'type="password"' in lowered_body or "type='password'" in lowered_body
                has_wallet = any(tok in lowered_body for tok in ("connect wallet", "seed phrase", "metamask", "phantom wallet"))
                obfuscated_js = any(tok in lowered_body for tok in ("eval(atob(", "document.write(unescape(", "fromcharcode("))
                external_form = False
                if has_pw:
                    for action_match in re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', lowered_body):
                        if action_match.startswith(("http://", "https://")):
                            action_host = (urllib.parse.urlparse(action_match).hostname or "").lower()
                            if action_host and extract_registrable_domain(action_host) != registrable:
                                external_form = True
                                break
                chain = [url] if final_url == url else [url, final_url]
                return status_code, final_url, chain, title, has_pw, has_wallet, cross_domain, external_form, obfuscated_js
        except urllib.error.HTTPError as exc:
            return exc.code, getattr(exc, "url", url), [url], None, False, False, False, False, False
        except (urllib.error.URLError, TimeoutError, OSError):
            return None, None, [], None, False, False, False, False, False

    def _urlhaus_lookup() -> tuple[str, str | None, list[str]]:
        payload = urllib.parse.urlencode({"url": url}).encode("utf-8")
        req = urllib.request.Request(
            "https://urlhaus-api.abuse.ch/v1/url/",
            data=payload,
            headers={"User-Agent": "VulnTrackAI-OSINT/1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
                data = json.loads(resp.read(32768).decode("utf-8", errors="ignore"))
                q_status = str(data.get("query_status", "unknown"))
                if q_status == "ok":
                    threat = str(data.get("threat") or "malware_distribution")
                    tags = [str(t) for t in (data.get("tags") or []) if t]
                    return "listed", threat, tags[:6]
                if q_status == "no_results":
                    return "clean", None, []
                return q_status, None, []
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return "unavailable", None, []

    def _vt_url_lookup() -> tuple[bool, int, int, int]:
        api_key = (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()
        if not api_key:
            return False, 0, 0, 0
        import base64

        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")
        req = urllib.request.Request(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers={"x-apikey": api_key, "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
                data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
                stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
                return (
                    True,
                    int(stats.get("malicious", 0) or 0),
                    int(stats.get("suspicious", 0) or 0),
                    int(stats.get("harmless", 0) or 0),
                )
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
            return False, 0, 0, 0

    with ThreadPoolExecutor(max_workers=8) as pool:
        f_dns = pool.submit(_dns_lookup)
        f_tls = pool.submit(_tls_lookup)
        f_rdap = pool.submit(_rdap_lookup)
        f_http = pool.submit(_http_probe)
        f_uh = pool.submit(_urlhaus_lookup)
        f_vt = pool.submit(_vt_url_lookup)
        f_tf = pool.submit(query_threatfox_ioc, registrable or hostname)
        f_web = pool.submit(research_web_presence, registrable or hostname)

        intel.resolved_ips, intel.dns_resolved, intel.is_private_ip = f_dns.result()
        intel.tls_valid, intel.tls_issuer, intel.tls_subject, intel.tls_expires_in_days = f_tls.result()
        intel.rdap_registrar, intel.domain_age_days = f_rdap.result()
        (
            intel.http_status,
            intel.final_url,
            intel.redirect_chain,
            intel.page_title,
            intel.has_password_form,
            intel.has_wallet_prompt,
            intel.redirect_cross_domain,
            intel.external_form_post,
            intel.obfuscated_js_found,
        ) = f_http.result()
        intel.urlhaus_status, intel.urlhaus_threat, intel.urlhaus_tags = f_uh.result()
        (
            intel.virustotal_checked,
            intel.virustotal_malicious,
            intel.virustotal_suspicious,
            intel.virustotal_harmless,
        ) = f_vt.result()
        tf_result = f_tf.result()
        intel.threatfox_status = tf_result["status"]
        intel.threatfox_malware = tf_result["malware"]
        intel.web_research = f_web.result()

    intel.feeds_checked = ["DNS/IP", "TLS", "RDAP", "HTTP Probe"]
    if intel.urlhaus_status != "unavailable":
        intel.feeds_checked.append("URLhaus (abuse.ch)")
    if intel.threatfox_status != "unavailable":
        intel.feeds_checked.append("ThreatFox (abuse.ch)")
    if intel.web_research.get("checked"):
        intel.feeds_checked.append("Web Research")
    if intel.virustotal_checked:
        intel.feeds_checked.append("VirusTotal v3")
    return intel


def inspect_file_deep(
    filename: str,
    file_bytes: bytes,
    sha256: str,
    *,
    allow_network: bool = True,
) -> FileDeepInspection:
    ext = _file_extension(filename)
    detected_type, expected_exts = _detect_magic_type(file_bytes, ext)
    extension_spoofed = bool(expected_exts and ext and ext not in expected_exts and ext != ".bin")
    entropy = round(_shannon_entropy(file_bytes), 3)
    high_entropy_packed = bool(len(file_bytes) >= 256 and entropy >= 7.25 and ext in _HIGH_RISK_EXTENSIONS | {".dll", ".bin", ".dat"})

    decoded = file_bytes[:262144].decode("utf-8", errors="ignore")
    embedded_urls = _dedupe_preserve(_URL_REGEX.findall(decoded))[:8]
    embedded_ips = [
        ip for ip in _dedupe_preserve(_IPV4_REGEX.findall(decoded))
        if _is_public_ipv4(ip)
    ][:8]

    lowered = decoded.lower()
    macro_markers = any(tok in lowered for tok in ("autoopen", "document_open", "workbook_open", "vba", "wscript.shell", "shell.application"))
    download_cradle = any(
        tok in lowered
        for tok in (
            "invoke-webrequest",
            "downloadstring(",
            "downloadfile(",
            "urlmon",
            "urldownloadtofile",
            "bitsadmin",
            "certutil -urlcache",
            "curl http",
            "wget http",
        )
    )
    encoded_payload = _detect_encoded_powershell_payload(decoded)
    infostealer_markers = any(
        tok in lowered
        for tok in (
            "login data",
            "local state",
            "cookies.sqlite",
            "appdata\\roaming\\metamask",
            "appdata\\roaming\\exodus",
            "lsass.exe",
            "sam\\domains",
            "discord\\local storage",
        )
    )
    shadow_copy_deletion = any(
        tok in lowered
        for tok in (
            "vssadmin delete shadows",
            "wbadmin delete catalog",
            "bcdedit /set {default} recoveryenabled no",
            "wmic shadowcopy delete",
        )
    )
    suspicious_archive_members = _inspect_archive_members(file_bytes, ext)

    mb_status = "not_checked"
    mb_sig: str | None = None
    tf_status = "not_checked"
    tf_sig: str | None = None
    web_research: dict[str, Any] = {}
    vt_checked = False
    vt_mal = 0
    vt_susp = 0
    vt_harm = 0
    feeds_checked = ["Magic Bytes", "Shannon Entropy", "Embedded IOCs", "Archive & Payload Scan"]

    if allow_network and is_live_osint_enabled() and sha256:
        with ThreadPoolExecutor(max_workers=4) as pool:
            f_mb = pool.submit(_query_malwarebazaar, sha256)
            f_vt = pool.submit(_query_virustotal_file, sha256)
            f_tf = pool.submit(query_threatfox_ioc, sha256)
            f_web = pool.submit(research_web_presence, os.path.splitext(filename)[0])
            mb_status, mb_sig = f_mb.result()
            vt_checked, vt_mal, vt_susp, vt_harm = f_vt.result()
            tf_res = f_tf.result()
            tf_status, tf_sig = tf_res["status"], tf_res["malware"]
            web_research = f_web.result()

        if mb_status != "unavailable":
            feeds_checked.append("MalwareBazaar (abuse.ch)")
        if tf_status != "unavailable":
            feeds_checked.append("ThreatFox (abuse.ch)")
        if web_research.get("checked"):
            feeds_checked.append("Web Research")
        if vt_checked:
            feeds_checked.append("VirusTotal v3")

    return FileDeepInspection(
        detected_file_type=detected_type,
        declared_extension=ext or "none",
        extension_spoofed=extension_spoofed,
        shannon_entropy=entropy,
        high_entropy_packed=high_entropy_packed,
        embedded_urls=embedded_urls,
        embedded_ips=embedded_ips,
        macro_markers_found=macro_markers,
        download_cradle_found=download_cradle,
        encoded_payload_found=encoded_payload,
        infostealer_markers_found=infostealer_markers,
        shadow_copy_deletion_found=shadow_copy_deletion,
        suspicious_archive_members=suspicious_archive_members,
        threatfox_status=tf_status,
        threatfox_malware=tf_sig,
        web_research=web_research,
        malwarebazaar_status=mb_status,
        malwarebazaar_signature=mb_sig,
        virustotal_malicious=vt_mal,
        virustotal_suspicious=vt_susp,
        virustotal_harmless=vt_harm,
        virustotal_checked=vt_checked,
        feeds_checked=feeds_checked,
    )


def build_url_intelligence_report(
    *,
    url: str,
    hostname: str,
    risk_level: str,
    score: int,
    reasons: list[str],
    trust_signals: list[str],
    live_intel: LiveUrlIntel,
    typosquat_target: str | None = None,
) -> dict[str, Any]:
    registrable = extract_registrable_domain(hostname)
    brand_info = BRAND_PROVENANCE_CATALOG.get(registrable)

    risk_probability = max(2, min(99, int(score))) if score > 0 else (3 if risk_level == "safe" else 25)
    safe_probability = 100 - risk_probability

    provenance = {
        "target_type": "url",
        "hostname": hostname or "unknown",
        "registrable_domain": registrable or "unknown",
        "belongs_to": brand_info["owner"] if brand_info else (live_intel.rdap_registrar or "Unverified / Independent Domain"),
        "category": brand_info["category"] if brand_info else "Unclassified Web Domain",
        "resolved_ips": live_intel.resolved_ips,
        "tls_valid": live_intel.tls_valid,
        "tls_issuer": live_intel.tls_issuer,
        "registrar": live_intel.rdap_registrar,
        "domain_age_days": live_intel.domain_age_days,
        "final_url": live_intel.final_url or url,
        "page_title": live_intel.page_title,
    }

    matches: list[dict[str, str]] = []
    if brand_info and not typosquat_target:
        matches.append(
            {
                "source": "Verified Brand Registry",
                "status": "safe_match",
                "detail": f"Exact match to {registrable} ({brand_info['owner']}).",
            }
        )
    if typosquat_target:
        matches.append(
            {
                "source": "Brand Impersonation / Typosquatting Filter",
                "status": "danger_match",
                "detail": f"Lookalike domain resembles '{typosquat_target}'.",
            }
        )
    if live_intel.urlhaus_status == "listed":
        matches.append(
            {
                "source": "URLhaus Victim & Malware Feed (abuse.ch)",
                "status": "danger_match",
                "detail": f"Reported active threat ({live_intel.urlhaus_threat or 'malware'}) — tags: {', '.join(live_intel.urlhaus_tags) or 'none'}.",
            }
        )
    elif live_intel.urlhaus_status == "clean":
        matches.append(
            {
                "source": "URLhaus Victim & Malware Feed (abuse.ch)",
                "status": "safe_match",
                "detail": "0 active malware or victim reports found in URLhaus.",
            }
        )
    if live_intel.virustotal_checked:
        vt_status = "danger_match" if live_intel.virustotal_malicious > 0 else ("warning_match" if live_intel.virustotal_suspicious > 0 else "safe_match")
        matches.append(
            {
                "source": "VirusTotal Multi-Engine Consensus",
                "status": vt_status,
                "detail": f"{live_intel.virustotal_malicious} malicious, {live_intel.virustotal_suspicious} suspicious, {live_intel.virustotal_harmless} harmless engines.",
            }
        )
    if live_intel.threatfox_status == "listed":
        matches.append(
            {
                "source": "ThreatFox IOC Database (abuse.ch)",
                "status": "danger_match",
                "detail": f"Domain/IOC matched malware family: {live_intel.threatfox_malware or 'confirmed IOC'}.",
            }
        )
    elif live_intel.threatfox_status == "clean":
        matches.append(
            {
                "source": "ThreatFox IOC Database (abuse.ch)",
                "status": "safe_match",
                "detail": "0 ThreatFox IOC records for this domain.",
            }
        )
    if live_intel.web_research.get("summary"):
        matches.append(
            {
                "source": "Web Presence Research",
                "status": "safe_match" if brand_info else "warning_match",
                "detail": str(live_intel.web_research["summary"])[:180],
            }
        )
    for sig in trust_signals[:3]:
        matches.append({"source": "Trust Verification", "status": "safe_match", "detail": sig})
    for reason in reasons[:5]:
        matches.append({"source": "Threat Filter", "status": "danger_match" if risk_level == "malicious" else "warning_match", "detail": reason})

    community_reviews = _build_url_community_reviews(
        hostname=hostname,
        registrable=registrable,
        brand_info=brand_info,
        live_intel=live_intel,
        reasons=reasons,
        risk_level=risk_level,
        safe_probability=safe_probability,
    )
    ai_research = synthesize_ai_verdict(
        target_type="url",
        target=url,
        risk_level=risk_level,
        score=score,
        reasons=reasons,
        trust_signals=trust_signals,
        provenance=provenance,
        web_research=live_intel.web_research,
        allow_llm=is_live_osint_enabled(),
    )

    return {
        "safe_probability": safe_probability,
        "risk_probability": risk_probability,
        "decision": "Safe to proceed with standard caution" if risk_level == "safe" else ("Block / Do not open" if risk_level == "malicious" else "Proceed with caution — verify before trusting"),
        "provenance": provenance,
        "matches": matches,
        "community_reviews": community_reviews,
        "ai_research": ai_research,
        "feeds_checked": live_intel.feeds_checked,
    }


def build_file_intelligence_report(
    *,
    filename: str,
    sha256: str,
    risk_level: str,
    score: int,
    reasons: list[str],
    trust_signals: list[str],
    signature: dict[str, Any],
    deep: FileDeepInspection,
) -> dict[str, Any]:
    risk_probability = max(2, min(99, int(score))) if score > 0 else (4 if risk_level == "safe" else 28)
    safe_probability = 100 - risk_probability

    provenance = {
        "target_type": "file",
        "filename": filename,
        "sha256": sha256,
        "detected_file_type": deep.detected_file_type,
        "declared_extension": deep.declared_extension,
        "extension_spoofed": deep.extension_spoofed,
        "shannon_entropy": deep.shannon_entropy,
        "belongs_to": signature.get("publisher") or ("Unsigned / Unverified Publisher"),
        "signature_status": signature.get("status") or "not_checked",
        "signature_trusted": bool(signature.get("is_trusted_publisher")),
        "embedded_urls_count": len(deep.embedded_urls),
        "embedded_ips_count": len(deep.embedded_ips),
    }

    matches: list[dict[str, str]] = []
    if deep.malwarebazaar_status == "listed":
        matches.append(
            {
                "source": "MalwareBazaar Threat Feed (abuse.ch)",
                "status": "danger_match",
                "detail": f"SHA-256 matched known malware family: {deep.malwarebazaar_signature or 'confirmed malware'}.",
            }
        )
    elif deep.malwarebazaar_status == "clean":
        matches.append(
            {
                "source": "MalwareBazaar Threat Feed (abuse.ch)",
                "status": "safe_match",
                "detail": "SHA-256 has 0 known malware submissions in MalwareBazaar.",
            }
        )
    if deep.virustotal_checked:
        vt_status = "danger_match" if deep.virustotal_malicious > 0 else ("warning_match" if deep.virustotal_suspicious > 0 else "safe_match")
        matches.append(
            {
                "source": "VirusTotal Multi-Engine Consensus",
                "status": vt_status,
                "detail": f"{deep.virustotal_malicious} malicious, {deep.virustotal_suspicious} suspicious, {deep.virustotal_harmless} harmless engines.",
            }
        )
    if deep.extension_spoofed:
        matches.append(
            {
                "source": "Magic-Byte File Integrity Check",
                "status": "danger_match",
                "detail": f"File header is '{deep.detected_file_type}' but extension is '{deep.declared_extension}' (extension spoofing).",
            }
        )
    if signature.get("is_trusted_publisher"):
        matches.append(
            {
                "source": "Authenticode / Publisher Certificate",
                "status": "safe_match",
                "detail": f"Verified signature from {signature.get('publisher')}.",
            }
        )
    if deep.threatfox_status == "listed":
        matches.append(
            {
                "source": "ThreatFox IOC Database (abuse.ch)",
                "status": "danger_match",
                "detail": f"File hash matched ThreatFox malware family: {deep.threatfox_malware or 'confirmed IOC'}.",
            }
        )
    if deep.suspicious_archive_members:
        matches.append(
            {
                "source": "Archive Inner-File Inspection",
                "status": "danger_match",
                "detail": f"Suspicious files inside archive: {', '.join(deep.suspicious_archive_members[:4])}.",
            }
        )
    if deep.embedded_urls:
        matches.append(
            {
                "source": "Embedded Network IOCs",
                "status": "warning_match",
                "detail": f"Found {len(deep.embedded_urls)} embedded URL(s): {', '.join(deep.embedded_urls[:2])}.",
            }
        )
    for sig in trust_signals[:3]:
        matches.append({"source": "Trust Verification", "status": "safe_match", "detail": sig})
    for reason in reasons[:5]:
        matches.append({"source": "Behavior & Payload Filter", "status": "danger_match" if risk_level == "malicious" else "warning_match", "detail": reason})

    community_reviews = _build_file_community_reviews(
        deep=deep,
        signature=signature,
        reasons=reasons,
        risk_level=risk_level,
        safe_probability=safe_probability,
    )
    ai_research = synthesize_ai_verdict(
        target_type="file",
        target=filename,
        risk_level=risk_level,
        score=score,
        reasons=reasons,
        trust_signals=trust_signals,
        provenance=provenance,
        web_research=deep.web_research,
        allow_llm=is_live_osint_enabled(),
    )

    return {
        "safe_probability": safe_probability,
        "risk_probability": risk_probability,
        "decision": "Safe — verified integrity and no malware indicators" if risk_level == "safe" else ("Quarantine / Do not execute" if risk_level == "malicious" else "Do not run until publisher and contents are verified"),
        "provenance": provenance,
        "matches": matches,
        "community_reviews": community_reviews,
        "ai_research": ai_research,
        "feeds_checked": deep.feeds_checked,
    }


def _build_url_community_reviews(
    *,
    hostname: str,
    registrable: str,
    brand_info: dict[str, str] | None,
    live_intel: LiveUrlIntel,
    reasons: list[str],
    risk_level: str,
    safe_probability: int,
) -> dict[str, Any]:
    victim_reports: list[str] = []
    positive_signals: list[str] = []

    if live_intel.urlhaus_status == "listed":
        victim_reports.append(
            f"Active victim/abuse report in URLhaus ({live_intel.urlhaus_threat or 'malware distribution'})."
        )
    elif live_intel.urlhaus_status == "clean":
        positive_signals.append("No active abuse reports in URLhaus community feed.")

    if live_intel.virustotal_checked:
        if live_intel.virustotal_malicious > 0:
            victim_reports.append(
                f"Flagged by {live_intel.virustotal_malicious} security vendors on VirusTotal."
            )
        else:
            positive_signals.append(
                f"0/{live_intel.virustotal_harmless + live_intel.virustotal_malicious} VirusTotal engines flagged this URL."
            )

    if live_intel.domain_age_days is not None:
        if live_intel.domain_age_days < 30:
            victim_reports.append(
                f"Newly registered domain ({live_intel.domain_age_days} days old) — common pattern in phishing/scam victim reports."
            )
        elif live_intel.domain_age_days >= 365:
            positive_signals.append(
                f"Established domain history ({live_intel.domain_age_days} days since registration)."
            )

    if brand_info and not reasons:
        positive_signals.append(f"Recognized official domain belonging to {brand_info['owner']}.")

    if live_intel.has_password_form and not brand_info:
        victim_reports.append("Hosts a password/credential form on an unverified domain (phishing victim pattern).")
    if live_intel.has_wallet_prompt and not brand_info:
        victim_reports.append("Requests crypto wallet connection or seed phrase (drainer/scam victim pattern).")

    for r in reasons[:3]:
        if r not in victim_reports:
            victim_reports.append(r)

    if risk_level == "malicious":
        consensus = "High Victim Risk — Do Not Trust"
    elif risk_level in {"suspicious", "low_risk"}:
        consensus = "Mixed / Unverified — Caution Advised"
    else:
        consensus = "Community & Reputation Safe"

    return {
        "consensus": consensus,
        "safe_chance_percent": safe_probability,
        "risk_chance_percent": 100 - safe_probability,
        "victim_risk_signals": victim_reports,
        "positive_trust_signals": positive_signals,
        "summary": (
            f"{safe_probability}% chance safe / {100 - safe_probability}% risk based on "
            f"{len(live_intel.feeds_checked)} live checks and {len(reasons)} threat filters for {hostname or registrable}."
        ),
    }


def _build_file_community_reviews(
    *,
    deep: FileDeepInspection,
    signature: dict[str, Any],
    reasons: list[str],
    risk_level: str,
    safe_probability: int,
) -> dict[str, Any]:
    victim_reports: list[str] = []
    positive_signals: list[str] = []

    if deep.malwarebazaar_status == "listed":
        victim_reports.append(
            f"Confirmed malware submission in MalwareBazaar ({deep.malwarebazaar_signature or 'known malware'})."
        )
    elif deep.malwarebazaar_status == "clean":
        positive_signals.append("SHA-256 hash not reported as malware in MalwareBazaar.")

    if deep.virustotal_checked:
        if deep.virustotal_malicious > 0:
            victim_reports.append(f"Flagged by {deep.virustotal_malicious} AV/EDR engines on VirusTotal.")
        else:
            positive_signals.append("0 VirusTotal detections for this file hash.")

    if signature.get("is_trusted_publisher"):
        positive_signals.append(f"Digitally signed by trusted publisher: {signature.get('publisher')}.")
    elif deep.declared_extension in _HIGH_RISK_EXTENSIONS:
        victim_reports.append("Executable/script has no verified trusted publisher signature.")

    if deep.extension_spoofed:
        victim_reports.append(
            f"Extension spoofing detected ({deep.declared_extension} disguising {deep.detected_file_type})."
        )
    if deep.high_entropy_packed:
        victim_reports.append(
            f"High entropy ({deep.shannon_entropy}) suggests packed, encrypted, or obfuscated payload."
        )

    for r in reasons[:3]:
        if r not in victim_reports:
            victim_reports.append(r)

    if risk_level == "malicious":
        consensus = "High Malware / Victim Risk — Quarantine"
    elif risk_level in {"suspicious", "low_risk"}:
        consensus = "Unverified / Risky — Manual Review Required"
    else:
        consensus = "Verified Safe"

    return {
        "consensus": consensus,
        "safe_chance_percent": safe_probability,
        "risk_chance_percent": 100 - safe_probability,
        "victim_risk_signals": victim_reports,
        "positive_trust_signals": positive_signals,
        "summary": (
            f"{safe_probability}% chance safe / {100 - safe_probability}% risk based on "
            f"{len(deep.feeds_checked)} deep checks ({deep.detected_file_type}, entropy {deep.shannon_entropy})."
        ),
    }


def _query_malwarebazaar(sha256: str) -> tuple[str, str | None]:
    payload = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
    req = urllib.request.Request(
        "https://mb-api.abuse.ch/api/v1/",
        data=payload,
        headers={"User-Agent": "VulnTrackAI-OSINT/1.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
            data = json.loads(resp.read(32768).decode("utf-8", errors="ignore"))
            q_status = str(data.get("query_status", "unknown"))
            if q_status == "ok":
                entries = data.get("data") or []
                sig = entries[0].get("signature") if entries else None
                return "listed", sig
            if q_status == "hash_not_found":
                return "clean", None
            return q_status, None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return "unavailable", None


def _query_virustotal_file(sha256: str) -> tuple[bool, int, int, int]:
    api_key = (os.getenv("VIRUSTOTAL_API_KEY") or "").strip()
    if not api_key:
        return False, 0, 0, 0
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{sha256}",
        headers={"x-apikey": api_key, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=OSINT_TIMEOUT_SECONDS) as resp:
            data = json.loads(resp.read(65536).decode("utf-8", errors="ignore"))
            stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return (
                True,
                int(stats.get("malicious", 0) or 0),
                int(stats.get("suspicious", 0) or 0),
                int(stats.get("harmless", 0) or 0),
            )
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return False, 0, 0, 0


def _detect_magic_type(file_bytes: bytes, ext: str) -> tuple[str, set[str]]:
    if not file_bytes:
        return "Empty File", set()
    for signature, label, allowed_exts in _MAGIC_SIGNATURES:
        if file_bytes.startswith(signature):
            return label, allowed_exts
    if ext in {".ps1", ".bat", ".cmd", ".vbs", ".js", ".py", ".sh", ".txt", ".json", ".xml", ".html", ".csv"}:
        return f"Text / Script ({ext})", {ext}
    return "Generic / Unknown Binary", set()


def _file_extension(filename: str) -> str:
    idx = filename.rfind(".")
    if idx == -1:
        return ""
    return filename[idx:].lower().strip()


def _is_ip_literal(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


def _is_public_ipv4(ip: str) -> bool:
    try:
        obj = ipaddress.ip_address(ip)
        return not (obj.is_private or obj.is_loopback or obj.is_reserved or obj.is_multicast or obj.is_unspecified)
    except ValueError:
        return False


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[:131072]
    counts = [0] * 256
    for byte in sample:
        counts[byte] += 1
    total = len(sample)
    entropy = 0.0
    for count in counts:
        if count:
            p = count / total
            entropy -= p * math.log2(p)
    return entropy


def _detect_encoded_powershell_payload(decoded_text: str) -> bool:
    if not decoded_text:
        return False
    for b64_candidate in re.findall(r"[A-Za-z0-9+/]{32,}={0,2}", decoded_text)[:6]:
        try:
            raw = base64.b64decode(b64_candidate, validate=True)
        except Exception:
            continue
        for encoding in ("utf-16le", "utf-8"):
            try:
                text = raw.decode(encoding, errors="ignore").lower()
            except Exception:
                continue
            if any(tok in text for tok in ("iex", "invoke-expression", "downloadstring", "http://", "https://", "wscript")):
                return True
    return False


def _inspect_archive_members(file_bytes: bytes, ext: str) -> list[str]:
    if not file_bytes or ext not in {".zip", ".jar", ".docx", ".xlsx", ".pptx", ".apk"}:
        if not file_bytes.startswith(b"PK\x03\x04"):
            return []
    suspicious: list[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(file_bytes)) as zf:
            for info in zf.infolist()[:100]:
                name = info.filename
                lowered = name.lower()
                if lowered.endswith(tuple(_HIGH_RISK_EXTENSIONS)) or lowered.endswith("vbaproject.bin"):
                    suspicious.append(name)
                elif "." in lowered.rsplit("/", 1)[-1]:
                    parts = lowered.rsplit("/", 1)[-1].split(".")
                    if len(parts) >= 3 and f".{parts[-1]}" in _HIGH_RISK_EXTENSIONS:
                        suspicious.append(name)
    except Exception:
        return []
    return suspicious[:10]


def _dedupe_preserve(items: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out
