"""
================================================================================
XIRA-SOC Defense Kit // Fail2Ban (SSH & Nginx L7 DDoS) -> Telegram Watcher
================================================================================
[TR] NE İÇİN YAZILDI?
     Linux sunucudaki Fail2Ban jail'lerini (sshd, nginx-auth-bruteforce,
     nginx-rate-limit) 1 dakikalık cron ile salt-okunur tarar; YENİ yasaklanan
     saldırgan IP'leri yerel önbellekli Geo/ISP istihbaratıyla zenginleştirerek
     Telegram SOAR botuna anlık bildirir.

[EN] WHY WAS IT WRITTEN?
     Standalone, read-only cron watcher monitoring Fail2Ban jails (SSH brute-force,
     admin auth brute-force, and Nginx L7 DDoS/rate-limit bans). Enriches newly
     banned IPs via a local JSON Threat Intel cache (conserving external API quotas)
     and dispatches structured MITRE ATT&CK alerts to Telegram.
================================================================================
"""

import json
import os
import re
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Set

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

env_path = ROOT_DIR / ".env"
if env_path.exists():
    for raw_line in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

from core.telegram_notifier import telegram_notifier

STATE_FILE = Path(os.getenv("F2B_WATCHER_STATE_FILE", "/tmp/xira_soc_f2b_state.json"))
INTEL_CACHE_FILE = Path(os.getenv("THREAT_INTEL_CACHE_FILE", "/tmp/xira_soc_ip_cache.json"))

JAILS_CONFIG = {
    os.getenv("F2B_JAIL_SSH", "sshd"): {
        "alert_type": "SSH_BRUTE_FORCE",
        "severity": "HIGH",
        "mitre": "T1110.001",
        "desc": "SSH credential brute-force campaign automatically banned by Fail2Ban.",
        "is_ssh": True,
    },
    os.getenv("F2B_JAIL_AUTH", "nginx-auth-bruteforce"): {
        "alert_type": "ADMIN_BRUTE_FORCE",
        "severity": "CRITICAL",
        "mitre": "T1110.001",
        "desc": "Admin authentication brute-force automatically banned by Fail2Ban.",
        "is_ssh": False,
    },
    os.getenv("F2B_JAIL_DDOS", "nginx-rate-limit"): {
        "alert_type": "DDOS_RATE_LIMIT",
        "severity": "CRITICAL",
        "mitre": "T1498",
        "desc": "Excessive HTTP request / L7 DDoS flood auto-banned by Nginx & Fail2Ban.",
        "is_ssh": False,
    },
}


def _enrich_ip_cached(ip: str) -> Dict[str, Any]:
    """
    [TR] IP adresini önce yerel JSON önbellekte arar; yoksa ip-api.com ile zenginleştirir.
    [EN] Checks local JSON cache before querying ip-api.com to conserve external API quotas.
    """
    cache: Dict[str, Any] = {}
    if INTEL_CACHE_FILE.exists():
        try:
            cache = json.loads(INTEL_CACHE_FILE.read_text(encoding="utf-8"))
        except Exception:
            cache = {}

    if ip in cache:
        return cache[ip]

    info = {"country_code": "", "country_name": "", "city": "", "isp": ""}
    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,country,countryCode,city,isp"
        req = urllib.request.Request(url, headers={"User-Agent": "XIRA-SOC-DefenseKit/1.0"})
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            if data.get("status") == "success":
                info = {
                    "country_code": data.get("countryCode", ""),
                    "country_name": data.get("country", ""),
                    "city": data.get("city", ""),
                    "isp": data.get("isp", ""),
                }
                cache[ip] = info
                if len(cache) > 5000:
                    cache = dict(list(cache.items())[-3000:])
                INTEL_CACHE_FILE.write_text(json.dumps(cache), encoding="utf-8")
    except Exception:
        pass
    return info


def _get_banned_ips(jail: str) -> List[str]:
    """
    [TR] Fail2Ban jail'indeki aktif yasaklı IP listesini salt-okunur okur.
    [EN] Reads currently banned IPs from the specified Fail2Ban jail.
    """
    try:
        proc = subprocess.run(
            ["fail2ban-client", "status", jail],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        if proc.returncode != 0:
            return []
        m = re.search(r"Banned IP list:\s*(.*)", proc.stdout)
        if not m or not m.group(1).strip():
            return []
        return [ip.strip() for ip in m.group(1).strip().split() if ip.strip()]
    except Exception:
        return []


def run_once() -> Dict[str, int]:
    """
    [TR] Tüm izlenen jail'leri tarar; yeni banlar için zenginleştirilmiş Telegram alarmı yollar.
    [EN] Scans monitored Fail2Ban jails and dispatches enriched Telegram alerts on new bans.
    """
    alert_ssh_bans = os.getenv("TELEGRAM_ALERT_SSH_BANS", "false").strip().lower() in ("1", "true", "yes")
    first_run = not STATE_FILE.exists()
    prev_state: Dict[str, List[str]] = {}
    if not first_run:
        try:
            prev_state = json.loads(STATE_FILE.read_text(encoding="utf-8"))
        except Exception:
            prev_state = {}

    new_state: Dict[str, List[str]] = {}
    alerts_sent = 0

    for jail, meta in JAILS_CONFIG.items():
        current_ips = _get_banned_ips(jail)
        new_state[jail] = current_ips
        prev_set: Set[str] = set(prev_state.get(jail, []))

        if first_run:
            continue
        if meta["is_ssh"] and not alert_ssh_bans:
            continue

        for ip in current_ips:
            if ip not in prev_set and not telegram_notifier.is_whitelisted(ip):
                intel = _enrich_ip_cached(ip)
                sent = telegram_notifier.notify_security_alert(
                    alert_type=meta["alert_type"],
                    severity=meta["severity"],
                    source_ip=ip,
                    service=f"FAIL2BAN:{jail}",
                    description=meta["desc"],
                    country_name=intel.get("country_name", ""),
                    country_code=intel.get("country_code", ""),
                    city=intel.get("city", ""),
                    isp=intel.get("isp", ""),
                    mitre_code=meta["mitre"],
                    raw_payload=f"fail2ban jail={jail} action=BAN ip={ip}",
                )
                if sent:
                    alerts_sent += 1

    try:
        STATE_FILE.write_text(json.dumps(new_state, indent=2), encoding="utf-8")
    except Exception as exc:
        print(f"[XIRA-SOC F2B Watcher] State write warning: {exc}", file=sys.stderr)

    if alerts_sent > 0:
        time.sleep(3.0)

    return {"first_run": int(first_run), "alerts_sent": alerts_sent}


if __name__ == "__main__":
    print(json.dumps(run_once()))
