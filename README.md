# CodeAlpha_NetworkIntrusionDetectionSystem

A network intrusion detection system (NIDS) built with **Suricata 8.0.9** on Kali Linux, completed for the CodeAlpha Cyber Security Internship (Task 4).

## What it does
- Monitors live traffic on the lab network (`10.0.2.0/24`, interface `eth0`) with Suricata
- Loads the Emerging Threats Open rule set (about 53,800 rules) and 5 custom rules written for this project
- Raises alerts when suspicious activity is detected
- Responds automatically: a Python script reads the alerts and blocks the attacker's IP address with `iptables`
- Shows the alerts in a simple HTML dashboard

## Custom detection rules (`rules/local.rules`)
| SID | Detects |
|---|---|
| 1000001 | ICMP echo request (ping) |
| 1000002 | TCP SYN port scan (20 SYN packets in 5 seconds from one source) |
| 1000003 | Path traversal (`../`) in the raw HTTP URI |
| 1000004 | SQL injection pattern (`union` followed by `select`) in the URI |
| 1000005 | Possible SSH brute force (5 connection attempts to port 22 in 30 seconds) |

All five rules were tested with safe traffic and produced alerts. Rule 1000003 needed `http.uri.raw`, because Suricata normalizes `../` out of the standard `http.uri` buffer.

## Response mechanism (`response/block_attackers.py`)
- Follows Suricata's `eve.json` log and reacts to alerts from rules 1000002 to 1000005
- Blocks the attacking IP with an `iptables` DROP rule
- Never blocks the whitelisted addresses (this VM, the gateway and loopback)
- Writes every action to `response_actions.log`
- Has a `--dry-run` option that only prints what would be blocked

In the demo, a temporary second address (`10.0.2.99`) acted as the attacker. It triggered the SSH brute force rule and was blocked, while an alert from the whitelisted VM address was logged but not blocked.

## Dashboard (`dashboard/make_dashboard.py`)
Reads `eve.json` and builds `alerts_dashboard.html` with three charts: top alert types (custom rules in red), alerts over time, and top source IPs. It uses only the Python standard library.

## How to reproduce
    sudo apt install suricata -y
    sudo suricata-update
    sudo cp rules/local.rules /var/lib/suricata/rules/local.rules
    # add "- local.rules" under rule-files in /etc/suricata/suricata.yaml
    # set HOME_NET to your network, e.g. "[10.0.2.0/24]"
    sudo suricata -c /etc/suricata/suricata.yaml -i eth0 -D
    sudo python3 response/block_attackers.py
    sudo python3 dashboard/make_dashboard.py

Wait about 60 seconds after starting Suricata, because it loads all the rules first.

## Screenshots
## Screenshots
Alert summary for the 5 custom rules:

![Alert summary](screenshots/alert_summary.png)

Alert details (time, rule, source and target):

![Alert detail](screenshots/alerts_detail.png)

Response script blocking the attacker 10.0.2.99:

![Attacker blocked](screenshots/response_blocked.png)

The whitelist protects my own VM (10.0.2.3):

![Whitelist](screenshots/response_whitelist.png)

Firewall rule created by the response script:

![Firewall rule](screenshots/firewall_block.png)

Dashboard (alert types, time and sources):

![Dashboard part 1](screenshots/dashboard.png)
![Dashboard part 2](screenshots/dashboard_2.png)

## Notes and limits
- Lab use only. All test traffic stayed on my own VM and its network gateway.
- Suricata ran in IDS mode (it detects and alerts). The response script adds the blocking step.
- Automatic blocking can cause false positives, so the whitelist matters in real use.

## Files
- `rules/local.rules`: custom detection rules
- `response/block_attackers.py`: response script
- `dashboard/make_dashboard.py`: dashboard generator
- `sample_alerts.txt`: sample alerts from the demo
- `response_actions.log`: log of response actions, if present
