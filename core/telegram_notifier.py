"""
================================================================================
XIRA-SOC Defense Kit // Non-Blocking Telegram SOAR Alert Notifier
================================================================================
[TR] NE İÇİN YAZILDI?
     Gerçek zamanlı güvenlik alarmlarını (SSH Brute-Force, L7 DDoS/Rate-Limit,
     Admin Brute-Force, Honeypot taramaları, OWASP saldırıları ve SOAR karantina)
     ana uygulamayı asla bloklamadan arka plan daemon thread üzerinden Telegram'a
     iletir. IP bazlı soğuma (cooldown) ve operatör beyaz listesi (whitelist) sunar.

[EN] WHY WAS IT WRITTEN?
     Dispatches real-time Blue Team / SOAR security alerts (SSH Brute-Force,
     L7 DDoS/Rate-Limit, Admin Brute-Force, Honeypot probes, OWASP attacks,
     and SOAR containment) to Telegram on non-blocking daemon threads with
     per-(category, IP) anti-spam cooldowns and operator IP whitelisting.
================================================================================
"""

import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Any, Dict, Optional, Set, Tuple

from core.data_sanity_guard import DataSanityGuard


class TelegramAlertNotifier:
    """
    [TR] Hata toleranslı, spam korumalı asenkron Telegram SOAR bildirim yöneticisi.
    [EN] Fault-tolerant, cooldown-protected asynchronous Telegram SOAR notifier.
    """

    DEFAULT_COOLDOWNS: Dict[str, int] = {
        "VAULT_AUTH_FAILED": 60,
        "ADMIN_BRUTE_FORCE": 180,
        "HONEYPOT_PROBE": 900,
        "DDOS_RATE_LIMIT": 300,
        "SSH_BRUTE_FORCE": 300,
        "SQL_INJECTION": 300,
        "REMOTE_CODE_EXECUTION": 180,
        "PATH_TRAVERSAL": 300,
        "XSS_ATTACK": 300,
        "SOAR_QUARANTINE": 300,
        "FAIL2BAN_BAN": 300,
    }

    def __init__(self) -> None:
        self._cooldown_lock = threading.Lock()
        self._last_sent: Dict[Tuple[str, str], float] = {}

    @staticmethod
    def _clean(val: Any, max_len: int = 200) -> str:
        """
        [TR] Metni DataSanityGuard.sanitize_payload ile temizler ve HTML kaçışı uygular.
        [EN] Sanitizes text via DataSanityGuard and escapes Telegram HTML entities.
        """
        if val is None:
            return ""
        text = DataSanityGuard.sanitize_payload(str(val)).strip()[:max_len]
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    @staticmethod
    def get_whitelisted_ips() -> Set[str]:
        """
        [TR] OPERATOR_WHITELIST_IPS ortam değişkeninden güvenli IP listesini okur.
        [EN] Loads operator-whitelisted IPs from OPERATOR_WHITELIST_IPS plus loopback defaults.
        """
        raw = os.getenv("OPERATOR_WHITELIST_IPS", "").strip()
        ips: Set[str] = {"127.0.0.1", "::1", "localhost"}
        if raw:
            for item in raw.split(","):
                cleaned = item.strip()
                if cleaned:
                    ips.add(cleaned)
        return ips

    def is_whitelisted(self, ip_address: Optional[str]) -> bool:
        """
        [TR] IP adresinin operatör beyaz listesinde olup olmadığını kontrol eder.
        [EN] Returns True if the IP belongs to the operator whitelist.
        """
        if not ip_address:
            return False
        return str(ip_address).strip() in self.get_whitelisted_ips()

    @staticmethod
    def is_configured() -> bool:
        """
        [TR] TELEGRAM_BOT_TOKEN ve TELEGRAM_CHAT_ID ortam değişkenleri tanımlı mı kontrol eder.
        [EN] Returns True when both TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID are set.
        """
        return bool(
            os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
            and os.getenv("TELEGRAM_CHAT_ID", "").strip()
        )

    def _should_send(self, category: str, dedup_key: str) -> bool:
        """
        [TR] Aynı (kategori, IP) çifti için soğuma süresi içinde tekrarlı uyarıyı bastırır.
        [EN] Suppresses duplicate alerts within the per-(category, IP) cooldown window.
        """
        cooldown = self.DEFAULT_COOLDOWNS.get(category, 300)
        if cooldown <= 0:
            return True

        now = time.time()
        key = (category, dedup_key)
        with self._cooldown_lock:
            last = self._last_sent.get(key, 0.0)
            if (now - last) < cooldown:
                return False
            self._last_sent[key] = now
            if len(self._last_sent) > 2000:
                cutoff = now - 3600
                self._last_sent = {k: ts for k, ts in self._last_sent.items() if ts >= cutoff}
            return True

    def _post_telegram_sync(self, html_text: str, timeout: float = 4.0) -> Tuple[bool, str]:
        """
        [TR] Telegram Bot API sendMessage ucuna senkron HTTPS POST gönderir.
        [EN] Issues a synchronous HTTPS POST to the Telegram sendMessage endpoint.
        """
        token = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        if not token or not chat_id:
            return False, "Missing TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID."

        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body = json.dumps({
            "chat_id": chat_id,
            "text": html_text[:3900],
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }).encode("utf-8")

        req = urllib.request.Request(
            url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "User-Agent": "XIRA-SOC-DefenseKit/1.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return (True, "OK") if resp.status == 200 else (False, f"HTTP {resp.status}")
        except urllib.error.HTTPError as err:
            return False, f"HTTP {err.code}"
        except Exception as exc:
            print(f"[XIRA-SOC TelegramNotifier] Send warning: {exc}", file=sys.stderr)
            return False, str(exc)

    def _dispatch_async(self, html_text: str) -> None:
        """
        [TR] Ana iş parçacığını bloklamadan arka plan daemon thread ile bildirim yollar.
        [EN] Dispatches Telegram notifications asynchronously via a daemon thread.
        """
        if not self.is_configured():
            return
        threading.Thread(
            target=self._post_telegram_sync,
            args=(html_text, 4.0),
            daemon=True,
        ).start()

    def notify_security_alert(
        self,
        alert_type: str,
        severity: str,
        source_ip: str,
        service: str = "HTTP",
        description: str = "",
        country_name: str = "",
        country_code: str = "",
        city: str = "",
        isp: str = "",
        abuse_score: Optional[int] = None,
        device_label: str = "",
        mitre_code: Optional[str] = None,
        incident_code: Optional[str] = None,
        raw_payload: str = "",
    ) -> bool:
        """
        [TR] Zenginleştirilmiş (Ülke, Şehir, ISP, Abuse, MITRE ATT&CK) güvenlik alarmını gönderir.
        [EN] Sends an enriched security alert (Geo, ISP, Abuse, MITRE ATT&CK) to Telegram.
        """
        if not self.is_configured() or self.is_whitelisted(source_ip):
            return False

        cat = (alert_type or "SECURITY_ALERT").upper().strip()
        if not self._should_send(cat, str(source_ip or "unknown")):
            return False

        sev = (severity or "HIGH").upper()
        icon_map = {
            "VAULT_AUTH_FAILED": "🔐",
            "ADMIN_BRUTE_FORCE": "🚨",
            "HONEYPOT_PROBE": "🍯",
            "DDOS_RATE_LIMIT": "🌊",
            "SSH_BRUTE_FORCE": "🔥",
            "FAIL2BAN_BAN": "🧱",
            "SOAR_QUARANTINE": "🛡️",
            "SQL_INJECTION": "💉",
            "REMOTE_CODE_EXECUTION": "☠️",
        }
        icon = icon_map.get(cat, "🚨")
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")

        loc_parts = []
        cc_clean = self._clean(country_code, 8)
        cn_clean = self._clean(country_name, 40)
        city_clean = self._clean(city, 40)
        if cc_clean and cn_clean:
            loc_parts.append(f"{cc_clean} {cn_clean}")
        elif cn_clean or cc_clean:
            loc_parts.append(cn_clean or cc_clean)
        if city_clean and city_clean.lower() not in ("unknown", "n/a", "none"):
            loc_parts.append(city_clean)
        loc = f" ({' / '.join(loc_parts)})" if loc_parts else ""

        lines = [
            f"{icon} <b>XIRA-SOC SECURITY ALERT</b>",
            f"<b>Type:</b> <code>{self._clean(cat, 50)}</code> | <b>Severity:</b> <b>{self._clean(sev, 20)}</b>",
            f"<b>Source IP:</b> <code>{self._clean(source_ip, 50)}</code>{loc}",
            f"<b>Service:</b> <code>{self._clean(service, 40)}</code>",
        ]

        isp_clean = self._clean(isp, 70)
        net_parts = []
        if isp_clean and isp_clean.lower() not in ("unknown", "n/a", "none"):
            net_parts.append(f"<b>Network (ISP):</b> {isp_clean}")
        if abuse_score is not None:
            try:
                net_parts.append(f"<b>Abuse:</b> <code>{int(abuse_score)}/100</code>")
            except Exception:
                pass
        if net_parts:
            lines.append("🌐 " + " | ".join(net_parts))

        dev_clean = self._clean(device_label, 80)
        if dev_clean and dev_clean.lower() not in ("unknown", "n/a", "none"):
            lines.append(f"📱 <b>Client / Device:</b> <code>{dev_clean}</code>")

        if mitre_code:
            lines.append(f"<b>MITRE ATT&amp;CK:</b> <code>{self._clean(mitre_code, 30)}</code>")
        if incident_code:
            lines.append(f"<b>Incident ID:</b> <code>{self._clean(incident_code, 40)}</code>")
        if description:
            lines.append(f"<b>Detail:</b> {self._clean(description, 220)}")
        if raw_payload:
            lines.append(f"<b>Trace:</b> <code>{self._clean(raw_payload, 140)}</code>")
        lines.append(f"<i>⏱ {now_str}</i>")

        self._dispatch_async("\n".join(lines))
        return True

    def send_test_ping(self) -> Dict[str, Any]:
        """
        [TR] Telegram bot bağlantısını doğrulamak için senkron test mesajı gönderir.
        [EN] Sends a synchronous connectivity verification message to Telegram.
        """
        now_str = datetime.now(timezone.utc).strftime("%d.%m.%Y %H:%M:%S UTC")
        msg = (
            "✅ <b>XIRA-SOC Defense Kit — Telegram SOAR Engine ACTIVE</b>\n"
            "• 🛡️ Real-time alerts: Brute-Force, L7 DDoS, Honeypot, OWASP &amp; Fail2Ban\n"
            f"<i>⏱ {now_str}</i>"
        )
        ok, detail = self._post_telegram_sync(msg, timeout=5.0)
        return {"success": ok, "detail": detail}


telegram_notifier = TelegramAlertNotifier()
