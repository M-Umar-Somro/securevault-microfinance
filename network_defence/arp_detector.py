"""
SecureVault LAN Network Defence: ARP-Spoofing & MAC-Cloning Detector.

Works natively on Windows (parses `arp -a` every 2 seconds — zero driver install
needed), so IT Operations can run it on the SecureVault server with minimal
maintenance burden.

Detection vs. False-Alarm Threshold Design (explicitly justified in Design Note):
  * Rule 1 — Protected Static Host Change (IMMEDIATE CRITICAL):
      Any MAC address change for the default gateway or SecureVault server IP
      triggers an immediate CRITICAL alert. Static infrastructure MACs do not
      legitimately change during business hours -> near-zero false positives.
  * Rule 2 — Duplicate MAC / MAC Cloning (IMMEDIATE CRITICAL):
      Two or more distinct active LAN IPs resolving to the SAME unicast MAC
      address (ignoring broadcast ff-ff-ff-ff-ff-ff and multicast 01-00-5e-*)
      indicates an active MITM ARP-poisoning host.
  * Rule 3 — Rapid Churn on Dynamic Clients (THRESHOLD = 2 flips in 60s):
      A single MAC change on a non-gateway DHCP workstation is logged as INFO
      only (avoids false alarms from Wi-Fi/Ethernet dock switching or DHCP lease
      reassignment). Only >= 2 MAC changes for the same IP within 60 seconds
      escalates to WARNING/ALERT.

Usage:
  python network_defence/arp_detector.py --simulate-spoof   # safe live-demo simulation
  python network_defence/arp_detector.py --gateway 192.168.10.1 --server 192.168.10.10
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path

ARP_LINE_RE = re.compile(
    r"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})\s+(\w+)"
)


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_multicast_or_broadcast(mac: str) -> bool:
    m = mac.lower().replace("-", ":")
    if m == "ff:ff:ff:ff:ff:ff":
        return True
    first_octet = int(m.split(":")[0], 16)
    return bool(first_octet & 1)  # LSB of first octet = 1 means multicast


def read_windows_arp_table() -> dict[str, str]:
    """Read current IPv4 -> MAC mappings from Windows `arp -a`."""
    out = subprocess.check_output(["arp", "-a"], text=True, stderr=subprocess.DEVNULL)
    table: dict[str, str] = {}
    for line in out.splitlines():
        m = ARP_LINE_RE.match(line)
        if not m:
            continue
        ip, mac, kind = m.group(1), m.group(2).lower().replace("-", ":"), m.group(3).lower()
        if kind == "static" and is_multicast_or_broadcast(mac):
            continue
        if is_multicast_or_broadcast(mac):
            continue
        table[ip] = mac
    return table


class ArpSpoofDetector:
    """Stateful ARP anomaly detector with explicit false-alarm thresholds."""

    def __init__(
        self,
        protected_ips: set[str] | None = None,
        churn_window_sec: int = 60,
        churn_threshold: int = 2,
        log_file: Path | None = None,
    ):
        self.protected_ips = protected_ips or set()
        self.churn_window_sec = churn_window_sec
        self.churn_threshold = churn_threshold
        self.log_file = log_file

        self.known_ip_to_mac: dict[str, str] = {}
        self.flip_history: dict[str, deque[float]] = defaultdict(deque)

    def _emit(self, severity: str, rule: str, message: str) -> dict:
        event = {"timestamp": utc_now(), "severity": severity, "rule": rule, "message": message}
        print(f"[{event['timestamp']}] [{severity:8s}] ({rule}) {message}")
        if self.log_file:
            self.log_file.parent.mkdir(parents=True, exist_ok=True)
            with self.log_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(event) + "\n")
        return event

    def inspect_snapshot(self, table: dict[str, str], now_ts: float | None = None) -> list[dict]:
        now = now_ts if now_ts is not None else time.time()
        alerts: list[dict] = []

        # Rule 1 & Rule 3: IP -> MAC changes
        for ip, mac in table.items():
            prev = self.known_ip_to_mac.get(ip)
            if prev is None:
                self.known_ip_to_mac[ip] = mac
                continue
            if prev != mac:
                self.known_ip_to_mac[ip] = mac
                if ip in self.protected_ips:
                    alerts.append(
                        self._emit(
                            "CRITICAL",
                            "PROTECTED_HOST_MAC_CHANGE",
                            f"Protected host {ip} changed MAC {prev} -> {mac}! Possible ARP spoofing / MITM.",
                        )
                    )
                else:
                    dq = self.flip_history[ip]
                    dq.append(now)
                    while dq and (now - dq[0]) > self.churn_window_sec:
                        dq.popleft()
                    if len(dq) >= self.churn_threshold:
                        alerts.append(
                            self._emit(
                                "WARNING",
                                "RAPID_MAC_CHURN",
                                f"Dynamic host {ip} changed MAC {len(dq)} times in {self.churn_window_sec}s "
                                f"({prev} -> {mac}). Exceeds false-alarm threshold.",
                            )
                        )
                    else:
                        self._emit(
                            "INFO",
                            "SINGLE_CLIENT_MAC_CHANGE",
                            f"Non-critical host {ip} changed MAC {prev} -> {mac} (suppressed; below alert threshold).",
                        )

        # Rule 2: Duplicate unicast MAC across multiple IPs (classic MITM signature)
        mac_to_ips: dict[str, list[str]] = defaultdict(list)
        for ip, mac in table.items():
            if not is_multicast_or_broadcast(mac):
                mac_to_ips[mac].append(ip)
        for mac, ips in mac_to_ips.items():
            if len(ips) >= 2:
                alerts.append(
                    self._emit(
                        "CRITICAL",
                        "DUPLICATE_MAC_SPOOFING",
                        f"MAC {mac} is claiming multiple IPs {sorted(ips)} — classic ARP-spoofing MITM!",
                    )
                )

        return alerts


def run_simulation():
    """Safe, reproducible ARP-spoofing demo without injecting raw packets onto campus Wi-Fi."""
    print("=== SecureVault ARP-Spoofing Detection Simulation ===")
    print("Protected static hosts: Gateway 192.168.10.1, Server 192.168.10.10\n")
    det = ArpSpoofDetector(protected_ips={"192.168.10.1", "192.168.10.10"})

    # Baseline clean office LAN (3 machines + router)
    baseline = {
        "192.168.10.1":  "aa:bb:cc:00:00:01",  # Office Gateway
        "192.168.10.10": "aa:bb:cc:00:00:10",  # SecureVault Server
        "192.168.10.21": "aa:bb:cc:00:00:21",  # Loan Officer Workstation
        "192.168.10.22": "aa:bb:cc:00:00:22",  # Auditor Workstation
    }
    print("[Step 1] Learning clean baseline ARP table...")
    assert det.inspect_snapshot(baseline, now_ts=1000.0) == []
    print("         Baseline clean (0 alerts).\n")

    # Benign event: Workstation switches from Wi-Fi to USB-Ethernet dock (1 MAC change)
    benign = dict(baseline)
    benign["192.168.10.21"] = "aa:bb:cc:00:99:21"
    print("[Step 2] Benign event: Loan Officer laptop docks to Ethernet (1 MAC change)...")
    alerts = det.inspect_snapshot(benign, now_ts=1010.0)
    assert len(alerts) == 0, "Benign single workstation MAC change should NOT raise false alarm!"
    print("         Result: Logged as INFO only — 0 false alarms.\n")

    # Attack event: Rogue device (de:ad:be:ef:66:66) poisons gateway 192.168.10.1 & server 192.168.10.10
    attack = dict(benign)
    attack["192.168.10.1"] = "de:ad:be:ef:66:66"
    attack["192.168.10.10"] = "de:ad:be:ef:66:66"
    print("[Step 3] Simulated ARP-Spoofing MITM attack (rogue MAC claims Gateway + Server)...")
    alerts = det.inspect_snapshot(attack, now_ts=1020.0)
    assert len(alerts) >= 2
    print(f"\n[+] Detection verified: {len(alerts)} CRITICAL alert(s) raised; 0 false alarms on benign roaming.")


def main():
    parser = argparse.ArgumentParser(description="SecureVault Windows ARP-Spoofing Detector")
    parser.add_argument("--simulate-spoof", action="store_true", help="Run safe offline ARP-spoof demo")
    parser.add_argument("--gateway", default="", help="Default gateway IP to protect")
    parser.add_argument("--server", default="", help="SecureVault server IP to protect")
    parser.add_argument("--interval", type=float, default=2.0, help="Polling interval in seconds")
    parser.add_argument("--log", type=Path, default=Path("instance/arp_alerts.jsonl"))
    args = parser.parse_args()

    if args.simulate_spoof:
        run_simulation()
        return

    protected = {ip for ip in (args.gateway, args.server) if ip}
    det = ArpSpoofDetector(protected_ips=protected, log_file=args.log)
    print(f"[*] Monitoring Windows ARP table every {args.interval}s (protected={sorted(protected) or 'auto'})...")
    print("    Press Ctrl+C to stop.")
    try:
        while True:
            table = read_windows_arp_table()
            det.inspect_snapshot(table)
            time.sleep(args.interval)
    except KeyboardInterrupt:
        print("\n[*] Stopped ARP monitor.")


if __name__ == "__main__":
    main()
