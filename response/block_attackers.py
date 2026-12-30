#!/usr/bin/env python3
"""Response mechanism for Suricata: read alerts from eve.json and block attacker IPs."""
import argparse
import ipaddress
import json
import subprocess
import time
from datetime import datetime

EVE_LOG = "/var/log/suricata/eve.json"
ACTION_LOG = "response_actions.log"
# Local rules that trigger a block (rule 1000001, ping detection, is log-only)
BLOCK_SIDS = {1000002, 1000003, 1000004, 1000005}
# Never block these addresses: this VM, the gateway and loopback
WHITELIST = {"10.0.2.3", "10.0.2.2", "127.0.0.1"}

blocked = set()


def log_action(text):
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {text}"
    print(line, flush=True)
    with open(ACTION_LOG, "a") as f:
        f.write(line + "\n")


def valid_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def block_ip(ip, dry_run):
    if ip in blocked:
        return
    blocked.add(ip)
    if dry_run:
        log_action(f"DRY-RUN would block {ip}")
        return
    check = ["iptables", "-C", "INPUT", "-s", ip, "-j", "DROP"]
    add = ["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"]
    if subprocess.run(check, capture_output=True).returncode == 0:
        log_action(f"{ip} was already blocked")
        return
    result = subprocess.run(add, capture_output=True, text=True)
    if result.returncode == 0:
        log_action(f"BLOCKED {ip} (firewall rule added)")
    else:
        log_action(f"FAILED to block {ip}: {result.stderr.strip()}")


def follow(path):
    with open(path, "r") as f:
        f.seek(0, 2)  # start at the end, so only new alerts are handled
        while True:
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line


def main():
    parser = argparse.ArgumentParser(description="Auto-block attackers from Suricata alerts")
    parser.add_argument("--dry-run", action="store_true",
                        help="only print what would be blocked")
    args = parser.parse_args()
    log_action(f"Monitoring {EVE_LOG} (dry-run={args.dry_run}). Press Ctrl+C to stop.")
    try:
        for line in follow(EVE_LOG):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("event_type") != "alert":
                continue
            alert = event["alert"]
            sid = alert.get("signature_id", 0)
            src = event.get("src_ip", "")
            if sid < 1000000:      # only react to our own local rules
                continue
            log_action(f"ALERT sid={sid} '{alert.get('signature')}' from {src}")
            if sid not in BLOCK_SIDS or not valid_ip(src):
                continue
            if src in WHITELIST:
                log_action(f"Not blocking {src} (whitelisted)")
                continue
            block_ip(src, args.dry_run)
    except KeyboardInterrupt:
        log_action("Stopped.")


if __name__ == "__main__":
    main()
