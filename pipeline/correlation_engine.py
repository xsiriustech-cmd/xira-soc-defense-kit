"""
================================================================================
XIRA-SOC Defense Kit // MITRE ATT&CK Threat Correlation Engine
================================================================================
[TR] NE İÇİN YAZILDI?
     Gelen güvenlik olaylarını kayar zaman penceresi (Sliding Window) ve
     OWASP/Honeypot/DDoS sezgisel imzalarıyla analiz eder, MITRE ATT&CK
     tekniklerine (T1110.001, T1595, T1498, T1190, T1059) eşler ve 0-100 arası
     risk skoru hesaplar. Harici veritabanı bağımlılığı olmadan tek başına çalışır.

[EN] WHY WAS IT WRITTEN?
     Stateful sliding-window & heuristic threat correlation engine mapping
     Honeypot probes, L7 DDoS/Rate-Limit floods, Brute-Force campaigns, and
     OWASP web attacks (RCE, SQLi, Path Traversal, XSS) to MITRE ATT&CK tactics
     and composite 0-100 risk scores with zero external dependencies.
================================================================================
"""

import os
import re
import threading
import time
from collections import defaultdict
from typing import Dict, List, Optional, Tuple


class CorrelationEngine:
    """
    [TR] Güvenlik olaylarını analiz eden ve MITRE ATT&CK matrisine eşleyen motor.
    [EN] Threat correlation engine mapping telemetry events to MITRE ATT&CK tactics.
    """

    SQLI_PATTERNS = [
        re.compile(r"(\%27)|(\')|(\-\-)|(\%23)|(#)", re.IGNORECASE),
        re.compile(r"\b(SELECT|UNION|INSERT|DELETE|UPDATE|DROP|ALTER)\b.*\b(FROM|INTO|TABLE|DATABASE)\b", re.IGNORECASE),
        re.compile(r"\bOR\b\s+[\'\"]?\w+[\'\"]?\s*=\s*[\'\"]?\w+", re.IGNORECASE),
        re.compile(r"\bSLEEP\s*\(\s*\d+\s*\)", re.IGNORECASE),
        re.compile(r"\bINFORMATION_SCHEMA\b", re.IGNORECASE),
    ]

    XSS_PATTERNS = [
        re.compile(r"<script.*?>.*?</script>", re.IGNORECASE | re.DOTALL),
        re.compile(r"javascript\s*:", re.IGNORECASE),
        re.compile(r"on(load|error|click|mouseover)\s*=", re.IGNORECASE),
        re.compile(r"document\.(cookie|location|write)", re.IGNORECASE),
    ]

    PATH_TRAVERSAL_PATTERNS = [
        re.compile(r"(\.\./|\.\.\\){2,}", re.IGNORECASE),
        re.compile(r"/etc/(passwd|shadow|hosts|group)", re.IGNORECASE),
        re.compile(r"(boot\.ini|win\.ini|windows/system32)", re.IGNORECASE),
    ]

    RCE_PATTERNS = [
        re.compile(r";\s*(whoami|id|uname|cat|ls|pwd|curl|wget)\b", re.IGNORECASE),
        re.compile(r"\|\s*(nc|ncat|bash|sh|cmd|powershell)\b", re.IGNORECASE),
        re.compile(r"powershell(\.exe)?\s+(-enc|-encodedcommand)", re.IGNORECASE),
    ]

    def __init__(self) -> None:
        self.brute_force_window = int(os.getenv("BRUTE_FORCE_WINDOW_SECONDS", "60"))
        self.brute_force_threshold = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))
        self._auth_failed_history: Dict[str, List[float]] = defaultdict(list)
        self._port_probes_history: Dict[str, Dict[int, float]] = defaultdict(dict)
        self._lock = threading.Lock()

    def analyze_event(
        self,
        source_ip: str,
        service: str,
        raw_payload: str,
        dest_port: int = 443,
        abuse_score: int = 0,
    ) -> Tuple[str, str, int, str, Optional[str]]:
        """
        [TR] Gelen olayı sınıflandırır: (event_type, severity, risk_score, description, mitre_code)
        [EN] Classifies incoming event into: (event_type, severity, risk_score, description, mitre_code)
        """
        payload = raw_payload or ""
        service_upper = (service or "").upper().strip()
        now = time.time()

        # 1. Sentinel Honeypot Decoy Probe (evaluated before SQLi quotes regex)
        if service_upper == "SENTINEL_HONEYPOT" or "DECOY SCAN TRIPPED" in payload.upper():
            risk = min(100, 85 + int(abuse_score * 0.10))
            return (
                "HONEYPOT_PROBE",
                "HIGH",
                risk,
                "Unauthorized reconnaissance probe tripped a Sentinel Honeypot decoy route.",
                "T1595",
            )

        # 2. L7 DDoS / Rate-Limit Flood & Fail2Ban Firewall Bans
        if service_upper in ("NGINX_DDOS", "RATE_LIMIT", "DDOS"):
            return (
                "DDOS_RATE_LIMIT",
                "CRITICAL",
                92,
                "Excessive HTTP request flood triggered L7 rate-limit containment.",
                "T1498",
            )

        if service_upper == "FAIL2BAN":
            return (
                "FAIL2BAN_BAN",
                "HIGH",
                90,
                "OS firewall (Fail2Ban) autonomously banned attacking source IP.",
                "T1110",
            )

        # 3. Admin Vault Brute-Force Sliding Window
        if service_upper == "VAULT_AUTH":
            with self._lock:
                window_start = now - self.brute_force_window
                recent = [ts for ts in self._auth_failed_history[source_ip] if ts > window_start]
                recent.append(now)
                self._auth_failed_history[source_ip] = recent
                attempts = len(recent)

                if attempts >= self.brute_force_threshold:
                    return (
                        "ADMIN_BRUTE_FORCE",
                        "CRITICAL",
                        95,
                        f"Admin vault brute-force detected ({attempts} failed attempts in {self.brute_force_window}s).",
                        "T1110.001",
                    )
                return (
                    "VAULT_AUTH_FAILED",
                    "HIGH",
                    55,
                    f"Failed operator authentication attempt ({attempts}/{self.brute_force_threshold}).",
                    "T1110",
                )

        # 4. OWASP Web Attacks (RCE -> SQLi -> LFI -> XSS)
        for pat in self.RCE_PATTERNS:
            if pat.search(payload):
                return (
                    "REMOTE_CODE_EXECUTION",
                    "CRITICAL",
                    min(100, 95 + int(abuse_score * 0.05)),
                    "Unauthorized remote command execution (RCE) payload detected.",
                    "T1059",
                )

        for pat in self.SQLI_PATTERNS:
            if pat.search(payload):
                return (
                    "SQL_INJECTION",
                    "HIGH",
                    min(100, 85 + int(abuse_score * 0.10)),
                    "SQL injection (SQLi) extraction payload detected.",
                    "T1190",
                )

        for pat in self.PATH_TRAVERSAL_PATTERNS:
            if pat.search(payload):
                return (
                    "PATH_TRAVERSAL",
                    "HIGH",
                    min(100, 80 + int(abuse_score * 0.10)),
                    "Directory traversal / sensitive local file inclusion (LFI) attempt.",
                    "T1083",
                )

        for pat in self.XSS_PATTERNS:
            if pat.search(payload):
                return (
                    "XSS_ATTACK",
                    "MEDIUM",
                    min(100, 70 + int(abuse_score * 0.10)),
                    "Cross-Site Scripting (XSS) payload injection detected.",
                    "T1059.007",
                )

        # 5. SSH / Auth Brute-Force Sliding Window
        if service_upper in ("SSH", "AUTH", "FTP", "LOGIN") or "failed password" in payload.lower():
            with self._lock:
                window_start = now - self.brute_force_window
                recent = [ts for ts in self._auth_failed_history[source_ip] if ts > window_start]
                recent.append(now)
                self._auth_failed_history[source_ip] = recent
                attempts = len(recent)
                if attempts >= self.brute_force_threshold:
                    return (
                        "SSH_BRUTE_FORCE",
                        "CRITICAL" if attempts >= 10 else "HIGH",
                        min(100, 85 + min(15, (attempts - self.brute_force_threshold) * 3)),
                        f"SSH credential brute-force campaign ({attempts} failures in {self.brute_force_window}s).",
                        "T1110.001",
                    )
                return ("AUTH_FAILED", "LOW", 20, f"Failed login attempt ({attempts}/{self.brute_force_threshold}).", None)

        # 6. Multi-Port Reconnaissance Scan
        with self._lock:
            probes = {p: ts for p, ts in self._port_probes_history[source_ip].items() if (now - ts) < 60}
            probes[dest_port] = now
            self._port_probes_history[source_ip] = probes
            if len(probes) >= 5:
                return ("PORT_SCAN", "MEDIUM", 65, f"Reconnaissance port scan across {len(probes)} ports in 60s.", "T1046")

        return ("NORMAL", "LOW", 5, "Routine telemetry traffic.", None)


correlation_engine = CorrelationEngine()
