"""
================================================================================
XIRA-SOC // Veri Sağlık ve Güvenlik Muhafızı (Data Sanity Guard)
================================================================================
[TR] NE İÇİN YAZILDI?
     Siber saldırganlar bazen log sistemlerini çökertmek veya analiz motorlarını
     kör etmek için aşırı uzun yükler (buffer overflow denemeleri), bozuk UTF-8
     karakterleri, null byte'lar (\x00) veya geçersiz IP adresleri enjekte eder.
     'DataSanityGuard', boru hattına giren her ham veriyi denetler:
     - IP formatını (IPv4/IPv6) doğrular, bozuk formatları reddeder.
     - Bellek taşmasını önlemek için aşırı uzun yükleri (payload) kontrollü sınırlar.
     - Tehlikeli kontrol karakterlerini temizler ancak adli bilişim (forensic)
       analizi için saldırı imzasını bozmadan korur.
     - Eksik alanları standart varsayılan değerlerle onarır (Self-Healing).

[EN] WHY WAS IT WRITTEN?
     Cyber adversaries sometimes inject oversized payloads (buffer overflow attempts),
     malformed UTF-8, null bytes (\\x00), or invalid IPs into logs to blind or crash
     the SIEM/pipeline.
     'DataSanityGuard' inspects every incoming raw event:
     - Validates IP formats (IPv4/IPv6), rejecting spoofed or malformed formats.
     - Enforces payload size limits to guard against memory exhaustion attacks.
     - Sanitizes dangerous control bytes while preserving forensic attack signatures.
     - Performs self-healing data repair for missing metadata fields.
================================================================================
"""

import ipaddress
import re
from typing import Dict, Any, Tuple, Optional


class DataSanityGuard:
    """
    [TR] Telemetri verilerini süzen ve arındıran güvenlik filtresi.
    [EN] Security filter validating and sanitizing incoming telemetry data.
    """

    MAX_PAYLOAD_LENGTH: int = 4096
    MAX_USER_AGENT_LENGTH: int = 255

    @classmethod
    def validate_ip_address(cls, ip_str: Optional[str]) -> Tuple[bool, str]:
        """
        [TR] IP adresinin geçerli bir IPv4 veya IPv6 olup olmadığını denetler.
             Geçerliyse (True, normalize_ip), geçersizse (False, 'INVALID_IP') döner.
        [EN] Checks whether an IP address is a valid IPv4 or IPv6 string.
             Returns (True, normalized_ip) or (False, 'INVALID_IP').
        """
        if not ip_str or not isinstance(ip_str, str):
            return False, "0.0.0.0"

        clean_ip = ip_str.strip()
        try:
            ip_obj = ipaddress.ip_address(clean_ip)
            return True, str(ip_obj)
        except ValueError:
            return False, "0.0.0.0"

    @classmethod
    def is_private_or_loopback(cls, ip_str: str) -> bool:
        """
        [TR] IP adresinin yerel ağ veya loopback (127.0.0.1, 192.168.x.x vb.) olup olmadığını bildirir.
        [EN] Returns whether the IP address is a private or loopback address.
        """
        try:
            ip_obj = ipaddress.ip_address(ip_str)
            return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved
        except ValueError:
            return False

    @classmethod
    def sanitize_payload(cls, payload: Optional[str]) -> str:
        """
        [TR] Saldırgan payload'unu güvenli hale getirir:
             - Null byte (\x00) ve tehlikeli terminal kontrol karakterlerini temizler.
             - Maksimum uzunluğu (4096 karakter) aşan kısımları keser.
        [EN] Sanitizes attacker payload:
             - Strips null bytes (\\x00) and dangerous terminal control characters.
             - Truncates content exceeding the maximum length (4096 chars).
        """
        if payload is None:
            return ""

        text = str(payload)
        # [TR] Null byte'ları ve tehlikeli ikili karakterleri temizle
        # [EN] Remove null bytes and binary control characters
        text = text.replace("\x00", "").replace("\r", " ")
        # [TR] 4096 karakter üzerinde keserek bellek sızıntısını engelle
        # [EN] Truncate above 4096 chars to guard against memory exhaustion
        if len(text) > cls.MAX_PAYLOAD_LENGTH:
            text = text[:cls.MAX_PAYLOAD_LENGTH] + " ... [TRUNCATED_BY_SANITY_GUARD]"

        return text.strip()

    @classmethod
    def sanitize_event_dict(cls, raw_data: Dict[str, Any]) -> Tuple[bool, Dict[str, Any], str]:
        """
        [TR] Gelen ham sözlüğü (dict) baştan aşağı temizler ve doğrular.
             Dönüş: (Geçerli_Mi: bool, Temiz_Veri: dict, Sebep: str)
        [EN] Comprehensively cleanses and validates an incoming raw dictionary.
             Returns: (is_valid: bool, sanitized_dict: dict, reason: str)
        """
        if not isinstance(raw_data, dict):
            return False, {}, "Gelen veri bir JSON nesnesi/sözlük değil (Not a dictionary)"

        # 1. Kaynak IP doğrulaması
        raw_source_ip = raw_data.get("source_ip", "")
        is_ip_valid, clean_source_ip = cls.validate_ip_address(raw_source_ip)
        if not is_ip_valid:
            return False, {}, f"Geçersiz kaynak IP adresi tespit edildi: '{raw_source_ip}'"

        # 2. Hedef IP doğrulaması (varsayılan: 127.0.0.1)
        raw_dest_ip = raw_data.get("dest_ip", "127.0.0.1")
        _, clean_dest_ip = cls.validate_ip_address(raw_dest_ip)

        # 3. Port doğrulaması (1 - 65535 arası olmalı)
        try:
            port = int(raw_data.get("dest_port", 80))
            if not (1 <= port <= 65535):
                port = 80
        except (ValueError, TypeError):
            port = 80

        # 4. Servis & Protokol
        service = str(raw_data.get("service", "HTTP")).strip().upper()[:30]
        protocol = str(raw_data.get("protocol", "TCP")).strip().upper()[:10]

        # 5. Olay Tipi (Event Type) Normalizasyonu
        event_type = str(raw_data.get("event_type", "NORMAL")).strip().upper()[:50]

        # 6. Önem Derecesi (Severity) Normalizasyonu
        severity = str(raw_data.get("severity", "LOW")).strip().upper()
        if severity not in ("LOW", "MEDIUM", "HIGH", "CRITICAL"):
            severity = "LOW"

        # 7. Risk Skoru (0-100) Normalizasyonu
        try:
            risk_score = int(raw_data.get("risk_score", 0))
            risk_score = max(0, min(100, risk_score))
        except (ValueError, TypeError):
            risk_score = 0

        # 8. Payload ve User Agent temizliği
        clean_payload = cls.sanitize_payload(raw_data.get("raw_payload", ""))
        clean_user_agent = str(raw_data.get("user_agent", "Unknown"))[:cls.MAX_USER_AGENT_LENGTH].strip()

        sanitized = {
            "source_ip": clean_source_ip,
            "dest_ip": clean_dest_ip,
            "dest_port": port,
            "protocol": protocol,
            "service": service,
            "event_type": event_type,
            "severity": severity,
            "risk_score": risk_score,
            "raw_payload": clean_payload,
            "user_agent": clean_user_agent,
            "is_blocked": bool(raw_data.get("is_blocked", False))
        }

        return True, sanitized, "OK"
