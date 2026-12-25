# 🛡️ XIRA-SOC Defense Kit — Autonomous Blue Team & Telegram SOAR Pipeline

> Lightweight, zero-dependency Python 3 Blue Team defense toolkit for Linux VPS production servers: **MITRE ATT&CK Threat Correlation**, **Zero-Crash Payload Sanitization**, **Fail2Ban (SSH & L7 DDoS) Monitoring**, **Cached Geo/ISP Enrichment**, **Key-Only SSH Hardening**, and **Non-Blocking Telegram SOAR Alerting**.

![XIRA-SOC Live Production Telegram Alerts](assets/xira_soc_live_alerts_linkedin.png)

---

## 🎯 Why This Project Exists

Passive security logs do not protect live production infrastructure. **XIRA-SOC Defense Kit** distills the core reusable defensive modules from a live Zero-Trust Linux production deployment into a clean, auditable, zero-bloat Python toolkit:

* **Zero Blocking / Zero Downtime:** Every Telegram alert dispatches on a daemon thread with strict 4-second timeouts — upstream notification hiccups never delay live application traffic.
* **Zero Alert Fatigue:** Built-in per-`(category, source_ip)` cooldown windows, `OPERATOR_WHITELIST_IPS`, and toggleable SSH noise filtering (`TELEGRAM_ALERT_SSH_BANS=false` by default while Fail2Ban keeps banning silently).
* **Zero Crash Payload Guard:** Every incoming payload passes through `DataSanityGuard` to strip null bytes (`\x00`), reject malformed IPs, and cap buffer sizes before analysis.
* **Quota-Conserving Threat Intel:** Local IP cache prevents repeated external Geo/ISP lookups on noisy repeat offenders.

---

## 🏗️ Zero-Trust Defense Architecture

![XIRA-SOC Zero-Trust Architecture](assets/xsirius_zero_trust_architecture_linkedin.png)

### Mapped MITRE ATT&CK Detections

| Detection Type | MITRE ATT&CK | Severity | Automated Action |
| :--- | :---: | :---: | :--- |
| **SSH Credential Brute-Force** | `T1110.001` | `HIGH` | Fail2Ban OS Firewall Ban + Key-Only SSH Hardening |
| **Admin Vault Brute-Force** | `T1110.001` | `CRITICAL` | Sliding Window Lockout + Instant Telegram SOAR Alert |
| **L7 DDoS / Rate-Limit Flood** | `T1498` | `CRITICAL` | Nginx `limit_req` + Fail2Ban Auto-Ban + Telegram Alert |
| **Sentinel Honeypot Decoy Probe** | `T1595` | `HIGH` | Deceptive 404 Trap + Immediate Telegram Alert |
| **Remote Code Execution (RCE)** | `T1059` | `CRITICAL` | Correlation Engine Signature + SOAR Containment |
| **SQL Injection (SQLi)** | `T1190` | `HIGH` | Correlation Engine Signature + SOAR Containment |
| **Path Traversal / LFI** | `T1083` | `HIGH` | Correlation Engine Signature + SOAR Containment |

---

## 📂 Repository Structure

```text
xira-soc-defense-kit/
├── core/
│   ├── data_sanity_guard.py          # IPv4/IPv6 validation, null-byte & buffer overflow guard
│   └── telegram_notifier.py          # Non-blocking Telegram SOAR notifier with cooldown & whitelist
├── pipeline/
│   └── correlation_engine.py         # Sliding-window + OWASP + Honeypot MITRE ATT&CK classifier
├── scripts/
│   └── fail2ban_telegram_watcher.py  # Read-only Fail2Ban cron watcher with cached Geo/ISP lookup
├── deployment/
│   ├── 01-key-only-ssh.conf          # OpenSSH drop-in disabling password authentication
│   └── fail2ban-jails.example.conf   # Example SSH + Nginx Auth + L7 Rate-Limit jails
├── assets/
│   ├── xira_soc_live_alerts_linkedin.png
│   └── xsirius_zero_trust_architecture_linkedin.png
└── .env.example
```

---

## ⚡ Quick Start (3 Steps — Pure Python 3 Stdlib)

### 1. Clone & Configure Environment
```bash
git clone https://github.com/xsiriustech-cmd/xira-soc-defense-kit.git
cd xira-soc-defense-kit
cp .env.example .env
chmod 600 .env
# Edit .env and fill in TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, and OPERATOR_WHITELIST_IPS
```

### 2. Verify Telegram Connectivity
```bash
python3 -c "from core.telegram_notifier import telegram_notifier; print(telegram_notifier.send_test_ping())"
```

### 3. Enable 1-Minute Fail2Ban Watcher Cron (Linux VPS)
```bash
# First run silently seeds currently banned IPs (no historical spam)
python3 scripts/fail2ban_telegram_watcher.py

# Add cron entry (/etc/cron.d/xira-soc-fail2ban):
# * * * * * root /usr/bin/python3 /opt/xira-soc-defense-kit/scripts/fail2ban_telegram_watcher.py >/dev/null 2>&1
```

### 4. Apply Key-Only SSH Hardening (Optional — Verify SSH Key First!)
```bash
sudo cp deployment/01-key-only-ssh.conf /etc/ssh/sshd_config.d/01-key-only-ssh.conf
sudo sshd -t && sudo systemctl reload ssh
```

---

## 🔐 OPSEC & Responsible Disclosure Note

This public repository contains **strictly sanitized, reusable defensive modules**. All production endpoints, stealth administrative routes, server IPs, API keys, and credentials are excluded, and external attacker IP octets in documentation screenshots are masked.

Built by **[Xsirius Technology](https://xsirius.tech)** — MIT Licensed.
